//! Local-only YouTube strategy selection. Trial profiles never touch the saved selection.
use crate::{menu, runtime::Runtime, zapret_ctl::ZapretSettings};
use parking_lot::Mutex;
use serde::Serialize;
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpStream, ToSocketAddrs},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::{Notify, OwnedMutexGuard};

const PROBE_HOST: &str = "www.youtube.com";
const PROBE_PATH: &str = "/watch?v=dQw4w9WgXcQ";
const BUSY: &str = "Zapret занят. Дождитесь завершения операции.";

#[derive(Clone, Default, Serialize)]
pub(crate) struct Progress {
    running: bool,
    stopping: bool,
    index: usize,
    total: usize,
    message: String,
    winner: Option<String>,
}

#[derive(Default)]
pub(crate) struct Picker {
    exclusive: Arc<tokio::sync::Mutex<()>>,
    state: Mutex<Progress>,
    cancel: Notify,
}

impl Picker {
    pub fn reserve(&self) -> Result<OwnedMutexGuard<()>, String> {
        self.exclusive
            .clone()
            .try_lock_owned()
            .map_err(|_| BUSY.into())
    }
    pub fn status(&self) -> Progress {
        self.state.lock().clone()
    }
    pub fn stop(&self) {
        let mut state = self.state.lock();
        if state.running {
            state.stopping = true;
            self.cancel.notify_waiters();
        }
    }
    pub async fn stop_and_wait(&self) {
        self.stop();
        let _guard = self.exclusive.lock().await;
    }
    fn check(&self) -> Result<(), String> {
        if self.state.lock().stopping {
            Err("Подбор остановлен.".into())
        } else {
            Ok(())
        }
    }
    async fn interruptible<T>(
        &self,
        work: impl std::future::Future<Output = Result<T, String>>,
    ) -> Result<T, String> {
        let signal = self.cancel.notified();
        self.check()?;
        tokio::select! {
            _=signal=>Err("Подбор остановлен.".into()),
            result=work=>result,
        }
    }
    pub fn start(rt: Arc<Runtime>) -> Result<Progress, String> {
        let guard = rt.youtube.reserve()?;
        let dpi = rt.dpi_status();
        if !dpi.active {
            return Err("Сначала включите Zapret.".into());
        }
        let base = &rt.config.base_dir;
        let mut settings = ZapretSettings::load(base);
        let current = if settings.youtube_strategy.trim().is_empty() {
            dpi.strategy.clone()
        } else {
            settings.youtube_strategy.trim().to_string()
        };
        let names = candidates(
            &current,
            menu::discover_zapret_strategies(base)
                .into_iter()
                .map(|(name, _)| name),
        );
        let initial = Progress {
            running: true,
            total: names.len(),
            message: "Проверяем YouTube…".into(),
            ..Default::default()
        };
        *rt.youtube.state.lock() = initial.clone();
        tokio::spawn(async move {
            let _guard = guard;
            let picker = &rt.youtube;
            let result = picker.search(&rt, &names).await;
            let error = {
                let mut state = picker.state.lock();
                match result {
                    Ok((name, bytes)) if !state.stopping => {
                        settings.youtube_strategy =
                            if name == dpi.strategy { String::new() } else { name.clone() };
                        match settings.save(&rt.config.base_dir) {
                            Ok(()) => {
                                state.message = format!(
                                    "Выбрана {name} для YouTube. Основная стратегия не изменена. Проверено {} КБ.",
                                    bytes / 1024
                                );
                                state.winner = Some(name);
                                state.running = false;
                                return;
                            }
                            Err(e) => e,
                        }
                    }
                    Ok(_) => "Подбор остановлен.".into(),
                    Err(e) => e,
                }
            };
            picker.state.lock().message = format!("Возвращаем {}…", dpi.strategy);
            let message = match switch_saved(&rt).await {
                Ok(()) => format!("{error} Восстановлена основная стратегия {}.", dpi.strategy),
                Err(e) => format!("{error} Не удалось вернуть {}. {e}", dpi.strategy),
            };
            let mut state = picker.state.lock();
            state.message = message;
            state.running = false;
            state.stopping = false;
        });
        Ok(initial)
    }

    async fn search(&self, rt: &Runtime, names: &[String]) -> Result<(String, usize), String> {
        let mut last = String::new();
        for (i, name) in names.iter().enumerate() {
            self.check()?;
            {
                let mut state = self.state.lock();
                state.index = i + 1;
                state.message = format!("Проверяем {name}…");
            }
            // Never interrupt a driver restart midway, even on cancellation.
            if i > 0 {
                if let Err(e) = switch(rt, name).await {
                    last = e;
                    continue;
                }
            }
            let mut bytes = 0;
            for pass in 1..=2 {
                self.state.lock().message = format!("{name} · проверка YouTube {pass}/2");
                match self.interruptible(probe()).await {
                    Ok(size) => bytes += size,
                    Err(e) => {
                        last = e;
                        break;
                    }
                }
                if pass == 2 && rt.dpi_status().active {
                    return Ok((name.clone(), bytes));
                }
            }
        }
        self.check()?;
        Err(format!("Рабочая стратегия не найдена. {last}"))
    }
}

fn candidates(active: &str, names: impl Iterator<Item = String>) -> Vec<String> {
    std::iter::once(active.to_owned())
        .chain(names.filter(|n| n != active))
        .collect()
}

async fn switch(rt: &Runtime, name: &str) -> Result<(), String> {
    let dpi = rt.dpi.clone();
    let name = name.to_owned();
    tokio::task::spawn_blocking(move || dpi.apply_profile(Some(&name)))
        .await
        .map_err(|_| "Сбой перезапуска Zapret.")??;
    Ok(())
}

async fn switch_saved(rt: &Runtime) -> Result<(), String> {
    let dpi = rt.dpi.clone();
    tokio::task::spawn_blocking(move || dpi.apply_profile(None))
        .await
        .map_err(|_| "Сбой перезапуска Zapret.")??;
    Ok(())
}

async fn probe() -> Result<usize, String> {
    tokio::task::spawn_blocking(native_probe)
        .await
        .map_err(|_| "Сбой проверки YouTube.".to_string())?
}

fn native_probe() -> Result<usize, String> {
    let (status, body) = https_get(PROBE_HOST, PROBE_PATH, 2_500_000)
        .map_err(|e| format!("YouTube недоступен: {e}"))?;
    if status != 200 {
        return Err(format!("YouTube вернул HTTP {status}."));
    }
    if !playability_ok(&body) {
        return Err("YouTube не подтвердил доступность видео.".into());
    }
    let host = extract_googlevideo_host(&body)
        .unwrap_or_else(|| "redirector.googlevideo.com".to_string());
    let (video_status, _) =
        https_get(&host, "/", 4096).map_err(|e| format!("Видеосервер недоступен: {e}"))?;
    if !(100..=599).contains(&video_status) {
        return Err("Видеосервер вернул некорректный ответ.".into());
    }
    Ok(body.len())
}

fn https_get(host: &str, path: &str, limit: usize) -> Result<(u16, Vec<u8>), String> {
    let addrs: Vec<SocketAddr> = (host, 443)
        .to_socket_addrs()
        .map_err(|e| format!("DNS: {e}"))?
        .collect();
    let addr = addrs
        .iter()
        .copied()
        .find(|a| a.is_ipv4())
        .or_else(|| addrs.first().copied())
        .ok_or_else(|| "DNS не вернул адрес".to_string())?;
    let tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(3))
        .map_err(|e| format!("TCP: {e}"))?;
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(3)));
    let connector = native_tls::TlsConnector::new().map_err(|e| format!("TLS: {e}"))?;
    let mut tls = connector
        .connect(host, tcp)
        .map_err(|e| format!("TLS: {e}"))?;
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36\r\nAccept: text/html,application/xhtml+xml,*/*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
    );
    tls.write_all(request.as_bytes())
        .map_err(|e| format!("Отправка: {e}"))?;
    let started = Instant::now();
    let mut raw = Vec::new();
    let mut buf = [0u8; 16384];
    loop {
        if started.elapsed() > Duration::from_secs(8) {
            return Err("Тайм-аут ответа".into());
        }
        match tls.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if raw.len() >= limit {
                    break;
                }
            }
            Err(e) => return Err(format!("Чтение: {e}")),
        }
    }
    parse_http_response(&raw)
}

fn parse_http_response(raw: &[u8]) -> Result<(u16, Vec<u8>), String> {
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "Пустой HTTP-ответ".to_string())?;
    let head = String::from_utf8_lossy(&raw[..header_end]);
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| "Некорректный HTTP-ответ".to_string())?;
    Ok((status, raw[header_end + 4..].to_vec()))
}

fn playability_ok(body: &[u8]) -> bool {
    let text = String::from_utf8_lossy(body);
    let Some(pos) = text.find("\"playabilityStatus\"") else {
        return false;
    };
    let tail = &text[pos..text.len().min(pos + 300)];
    tail.contains("\"status\":\"OK\"")
}

fn extract_googlevideo_host(body: &[u8]) -> Option<String> {
    const SUFFIX: &[u8] = b".googlevideo.com";
    let mut fallback = None;
    let mut i = 0;
    while i + SUFFIX.len() <= body.len() {
        if &body[i..i + SUFFIX.len()] != SUFFIX {
            i += 1;
            continue;
        }
        let end = i + SUFFIX.len();
        if end < body.len()
            && (body[end].is_ascii_alphanumeric() || body[end] == b'-' || body[end] == b'.')
        {
            i += 1;
            continue;
        }
        let mut start = i;
        while start > 0 {
            let b = body[start - 1];
            if b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.' {
                start -= 1;
            } else {
                break;
            }
        }
        if let Ok(host) = std::str::from_utf8(&body[start..end]) {
            let host = host.trim_matches('.');
            let prefix = host.strip_suffix(".googlevideo.com").unwrap_or("");
            if !prefix.is_empty()
                && !prefix.starts_with('.')
                && !prefix.ends_with('.')
                && !prefix.contains("..")
                && host.len() <= 253
                && prefix.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.'
                })
            {
                if prefix.contains("---") {
                    return Some(host.to_string());
                }
                if fallback.is_none() {
                    fallback = Some(host.to_string());
                }
            }
        }
        i += 1;
    }
    fallback
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn current_is_first_and_only_tried_once() {
        assert_eq!(
            candidates("B", ["A", "B", "C"].into_iter().map(String::from)),
            ["B", "A", "C"]
        );
    }
    #[test]
    fn finds_streaming_host_and_rejects_lookalikes() {
        let page = br#"{"signatureCipher":"url=https%3A%2F%2Frr1---sn-test.googlevideo.com%2Fvideoplayback"} "https://rr3---sn-test.googlevideo.com/videoplayback""#;
        assert_eq!(
            extract_googlevideo_host(page).as_deref(),
            Some("rr1---sn-test.googlevideo.com")
        );
        assert_eq!(
            extract_googlevideo_host(b"rr1---sn-test.googlevideo.com/videoplayback").as_deref(),
            Some("rr1---sn-test.googlevideo.com")
        );
        assert_eq!(extract_googlevideo_host(b"googlevideo.com"), None);
        assert_eq!(
            extract_googlevideo_host(b"rr1.googlevideo.com.evil.example"),
            None
        );
        assert_eq!(extract_googlevideo_host(b"notgooglevideo.com"), None);
        assert_eq!(extract_googlevideo_host(b"foo..googlevideo.com"), None);
    }
    #[test]
    fn detects_video_playability_status() {
        assert!(playability_ok(
            br#"xx"playabilityStatus":{"status":"OK","playableInEmbed":true}yy"#
        ));
        assert!(!playability_ok(
            br#""playabilityStatus":{"status":"LOGIN_REQUIRED"}"#
        ));
        assert!(!playability_ok(b"no player data"));
    }

    #[tokio::test]
    async fn cancellation_and_exclusion() {
        let picker = Picker::default();
        let guard = picker.reserve().unwrap();
        assert!(picker.reserve().is_err());
        picker.state.lock().running = true;
        let running = picker.interruptible(std::future::pending::<Result<(), String>>());
        let (result, ()) = tokio::join!(running, async {
            tokio::task::yield_now().await;
            picker.stop();
        });
        assert!(result.is_err());
        assert!(picker.interruptible(async { Ok(()) }).await.is_err());
        drop(guard);
        assert!(picker.reserve().is_ok());
    }

    #[tokio::test]
    #[ignore = "requires live YouTube"]
    async fn live_youtube_probe() {
        for _ in 0..2 {
            let bytes = probe().await.unwrap();
            println!("probed YouTube page: {bytes} bytes");
            assert!(bytes > 10_000);
        }
    }
}

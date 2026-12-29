//! Unified in-process runtime: one bridge process owns the panel, HTTP proxy,
//! SOCKS5, Telegram gateway and the supervised Zapret DPI child.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock, Weak};
use std::time::{Duration, Instant};

#[cfg(windows)]
use std::os::windows::io::AsRawHandle;
#[cfg(windows)]
use std::os::windows::process::CommandExt;

use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use tokio::task::JoinHandle;

use crate::faketls::TgGatewayConfig;
use crate::metrics::ProxyMetrics;
use crate::proxy::ProxySwitches;
use crate::router::SmartRouter;
use crate::{faketls, logger, menu, socks5, win32, zapret_ctl};

pub const BRIDGE_SETTINGS_FILENAME: &str = "bridge_settings.json";
pub const WINWS_LOG_FILENAME: &str = "winws.log";

pub const DEFAULT_BIND_ADDR: &str = "0.0.0.0";
pub const DEFAULT_HTTP_PORT: u16 = 8080;
pub const DEFAULT_SOCKS5_PORT: u16 = 1080;
pub const DEFAULT_TELEGRAM_PORT: u16 = 1443;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x08000000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GatewayPorts {
    pub http: u16,
    pub socks5: u16,
    pub telegram: u16,
}

impl Default for GatewayPorts {
    fn default() -> Self {
        Self {
            http: DEFAULT_HTTP_PORT,
            socks5: DEFAULT_SOCKS5_PORT,
            telegram: DEFAULT_TELEGRAM_PORT,
        }
    }
}

/// Inbound firewall rules derived from the active ports, never from constants in the UI.
pub fn firewall_rules(ports: GatewayPorts) -> Vec<(String, String)> {
    vec![
        (
            format!("Zapret TV Bridge ({})", ports.http),
            ports.http.to_string(),
        ),
        (
            format!("Zapret TV Bridge SOCKS5 ({})", ports.socks5),
            ports.socks5.to_string(),
        ),
        (
            format!("Zapret TV Bridge Telegram ({})", ports.telegram),
            ports.telegram.to_string(),
        ),
    ]
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct BridgeSettings {
    pub zapret_enabled: bool,
    pub http_enabled: bool,
    pub socks5_enabled: bool,
    pub telegram_enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_listen: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub socks5_listen: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub telegram_listen: Option<String>,
}

impl Default for BridgeSettings {
    fn default() -> Self {
        Self {
            zapret_enabled: true,
            http_enabled: true,
            socks5_enabled: true,
            telegram_enabled: true,
            http_listen: None,
            socks5_listen: None,
            telegram_listen: None,
        }
    }
}

impl BridgeSettings {
    pub fn load(base_dir: &Path) -> Self {
        let path = base_dir.join(BRIDGE_SETTINGS_FILENAME);
        std::fs::read_to_string(path)
            .ok()
            .and_then(|raw| serde_json::from_str::<Self>(raw.trim_start_matches('\u{feff}')).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, base_dir: &Path) -> Result<(), String> {
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| format!("Ошибка сериализации настроек шлюза: {e}"))?;
        let path = base_dir.join(BRIDGE_SETTINGS_FILENAME);
        let tmp = base_dir.join(format!("{BRIDGE_SETTINGS_FILENAME}.tmp"));
        std::fs::write(&tmp, json)
            .map_err(|e| format!("Не удалось записать настройки ({}): {e}", tmp.display()))?;
        std::fs::rename(&tmp, &path)
            .or_else(|_| {
                std::fs::copy(&tmp, &path)?;
                let _ = std::fs::remove_file(&tmp);
                Ok::<(), std::io::Error>(())
            })
            .map_err(|e| format!("Не удалось сохранить настройки шлюза: {e}"))
    }
}

#[derive(Debug, Clone)]
pub struct RuntimeConfig {
    pub base_dir: PathBuf,
    pub settings: BridgeSettings,
    pub http_listen: SocketAddr,
    pub socks5_listen: SocketAddr,
    pub telegram_listen: SocketAddr,
    /// True when addresses came from environment overrides (CI and isolated tests):
    /// background legacy-service takeover and Zapret auto-start are skipped.
    pub isolated: bool,
}

impl RuntimeConfig {
    pub fn defaults(base_dir: &Path) -> Self {
        let any = Ipv4Addr::UNSPECIFIED;
        Self {
            base_dir: base_dir.to_path_buf(),
            settings: BridgeSettings::default(),
            http_listen: SocketAddr::from((any, DEFAULT_HTTP_PORT)),
            socks5_listen: SocketAddr::from((any, DEFAULT_SOCKS5_PORT)),
            telegram_listen: SocketAddr::from((any, DEFAULT_TELEGRAM_PORT)),
            isolated: false,
        }
    }

    pub fn resolve(base_dir: &Path) -> Result<Self, String> {
        let settings = BridgeSettings::load(base_dir);
        let env_http = env_value("BRIDGE_PROXY_ADDR");
        let env_socks = env_value("BRIDGE_SOCKS5_ADDR");
        let env_tg = env_value("BRIDGE_TG_ADDR");
        let env_tg_port = env_value("BRIDGE_TG_PORT");
        let isolated = env_http.is_some()
            || env_socks.is_some()
            || env_tg.is_some()
            || env_tg_port.is_some();

        let http_listen = resolve_listen_addr(
            "http_listen",
            "BRIDGE_PROXY_ADDR",
            env_http.as_deref(),
            settings.http_listen.as_deref(),
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, DEFAULT_HTTP_PORT)),
        )?;
        let socks5_listen = resolve_listen_addr(
            "socks5_listen",
            "BRIDGE_SOCKS5_ADDR",
            env_socks.as_deref(),
            settings.socks5_listen.as_deref(),
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, DEFAULT_SOCKS5_PORT)),
        )?;
        let telegram_listen = if let Some(addr) = env_tg.as_deref() {
            parse_listen_addr("BRIDGE_TG_ADDR", addr)?
        } else if let Some(port) = env_tg_port.as_deref() {
            let port: u16 = port
                .parse()
                .map_err(|_| format!("BRIDGE_TG_PORT: некорректный порт '{port}'"))?;
            if port == 0 {
                return Err("BRIDGE_TG_PORT: порт 0 недопустим".into());
            }
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, port))
        } else {
            resolve_listen_addr(
                "telegram_listen",
                "BRIDGE_TG_ADDR",
                None,
                settings.telegram_listen.as_deref(),
                SocketAddr::from((Ipv4Addr::UNSPECIFIED, DEFAULT_TELEGRAM_PORT)),
            )?
        };

        Ok(Self {
            base_dir: base_dir.to_path_buf(),
            settings,
            http_listen,
            socks5_listen,
            telegram_listen,
            isolated,
        })
    }

    pub fn ports(&self) -> GatewayPorts {
        GatewayPorts {
            http: self.http_listen.port(),
            socks5: self.socks5_listen.port(),
            telegram: self.telegram_listen.port(),
        }
    }
}

fn env_value(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn parse_listen_addr(label: &str, raw: &str) -> Result<SocketAddr, String> {
    let addr: SocketAddr = raw
        .trim()
        .parse()
        .map_err(|_| format!("{label}: некорректный адрес '{raw}' (ожидается IP:порт)"))?;
    if addr.port() == 0 {
        return Err(format!("{label}: порт 0 недопустим"));
    }
    Ok(addr)
}

fn resolve_listen_addr(
    field: &str,
    env_name: &str,
    env_raw: Option<&str>,
    stored_raw: Option<&str>,
    default: SocketAddr,
) -> Result<SocketAddr, String> {
    if let Some(raw) = env_raw {
        return parse_listen_addr(env_name, raw);
    }
    if let Some(raw) = stored_raw {
        return parse_listen_addr(field, raw);
    }
    Ok(default)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ComponentId {
    Zapret,
    Http,
    Socks5,
    Telegram,
}

impl ComponentId {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "zapret" | "dpi" => Some(Self::Zapret),
            "http" | "http_proxy" | "gateway" => Some(Self::Http),
            "socks5" | "socks" => Some(Self::Socks5),
            "telegram" | "tg" => Some(Self::Telegram),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Zapret => "zapret",
            Self::Http => "http",
            Self::Socks5 => "socks5",
            Self::Telegram => "telegram",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Zapret => "Zapret",
            Self::Http => "HTTP-прокси",
            Self::Socks5 => "SOCKS5",
            Self::Telegram => "Telegram",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ComponentStatus {
    pub id: String,
    pub label: String,
    pub enabled: bool,
    pub active: bool,
    pub endpoint: String,
    pub detail: String,
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct DpiStatus {
    pub active: bool,
    pub strategy: String,
    pub error: Option<String>,
}

struct RunningDpi {
    child: Child,
    job: Option<win32::JobGuard>,
    strategy: String,
    args: String,
    #[allow(dead_code)]
    started_at: Instant,
}

impl Drop for RunningDpi {
    fn drop(&mut self) {
        if let Some(job) = &self.job {
            job.terminate(1);
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(any(windows, test))]
fn start_with_windivert<T>(
    mut state: impl FnMut() -> Result<Option<u32>, i32>,
    mut launch: impl FnMut() -> Result<T, (bool, String)>,
    mut sleep: impl FnMut(Duration),
) -> Result<T, String> {
    const SERVICE_STOP_PENDING: u32 = 3;
    const ERROR_SERVICE_MARKED_FOR_DELETE: i32 = 1072;
    // The old handle can close after winws exits. Never delete or enable a shared driver.
    let mut polls = 100;
    let mut delays = [250, 500, 1000].into_iter();
    loop {
        while matches!(
            state(),
            Ok(Some(SERVICE_STOP_PENDING)) | Err(ERROR_SERVICE_MARKED_FOR_DELETE)
        ) {
            if polls == 0 {
                return Err("Windows не завершила остановку WinDivert за 10 секунд. Проверьте состояние службы WinDivert и повторите запуск.".into());
            }
            polls -= 1;
            sleep(Duration::from_millis(100));
        }
        match launch() {
            Ok(run) => return Ok(run),
            Err((false, message)) => return Err(message),
            Err((true, message)) => match delays.next() {
                Some(ms) => sleep(Duration::from_millis(ms)),
                None => return Err(message),
            },
        }
    }
}

#[cfg(any(windows, test))]
fn retry_windivert(code: Option<i32>, output: &[u8]) -> bool {
    code == Some(34)
        && String::from_utf8_lossy(output)
            .to_ascii_lowercase()
            .contains("windivert: error opening filter")
}

#[cfg(windows)]
fn launch_winws(
    base_dir: &Path,
    winws_exe: &Path,
    parsed_args: &str,
    selected_name: &str,
) -> Result<RunningDpi, (bool, String)> {
    let log_path = base_dir.join(WINWS_LOG_FILENAME);
    let log = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&log_path)
        .ok();
    let mut cmd = Command::new(winws_exe);
    cmd.args(zapret_ctl::split_command_line(parsed_args))
        .current_dir(base_dir)
        .stdin(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW);
    let logging = log.is_some();
    if let Some(file) = log {
        if let Ok(clone) = file.try_clone() {
            cmd.stdout(Stdio::from(clone));
        } else {
            cmd.stdout(Stdio::null());
        }
        cmd.stderr(Stdio::from(file));
    } else {
        cmd.stdout(Stdio::null()).stderr(Stdio::null());
    }

    let child = cmd
        .spawn()
        .map_err(|e| (false, format!("Не удалось запустить winws.exe: {e}")))?;
    let job = match win32::JobGuard::kill_on_close() {
        Some(job) => {
            if job.assign(child.as_raw_handle() as isize) {
                Some(job)
            } else {
                eprintln!("[Zapret] Could not bind winws.exe to the parent job object");
                None
            }
        }
        None => None,
    };

    let mut run = RunningDpi {
        child,
        job,
        strategy: selected_name.to_owned(),
        args: parsed_args.to_owned(),
        started_at: Instant::now(),
    };
    std::thread::sleep(Duration::from_millis(900));
    let status = match run.child.try_wait() {
        Ok(None) => return Ok(run),
        Ok(Some(status)) => status,
        Err(e) => return Err((false, format!("Не удалось проверить winws.exe: {e}"))),
    };
    let bytes = if logging {
        std::fs::read(log_path).unwrap_or_default()
    } else {
        Vec::new()
    };
    let retry = retry_windivert(status.code(), &bytes);
    let code = status
        .code()
        .map(|c| c.to_string())
        .unwrap_or_else(|| "неизвестен".into());
    let output = zapret_ctl::collect_winws_output(&bytes, b"");
    let detail = if output.is_empty() {
        "winws.exe ничего не вывел: чаще всего это отсутствующий bin\\WinDivert64.sys, нехватка прав или конфликт с другим DPI.".to_string()
    } else {
        format!("Вывод winws.exe: {output}")
    };
    Err((retry, format!("Стратегия «{selected_name}» не запустилась: winws.exe завершился сразу после старта (код {code}). {detail}")))
}

pub struct DpiManager {
    base_dir: PathBuf,
    lifecycle: Mutex<()>,
    inner: Mutex<Option<RunningDpi>>,
    last_error: Mutex<Option<String>>,
}

impl DpiManager {
    pub fn new(base_dir: &Path) -> Self {
        Self {
            base_dir: base_dir.to_path_buf(),
            lifecycle: Mutex::new(()),
            inner: Mutex::new(None),
            last_error: Mutex::new(None),
        }
    }

    pub fn note_error(&self, message: String) {
        *self.last_error.lock() = Some(message);
    }

    pub fn status(&self) -> DpiStatus {
        let mut guard = self.inner.lock();
        if let Some(run) = guard.as_mut() {
            match run.child.try_wait() {
                Ok(None) => {
                    return DpiStatus {
                        active: true,
                        strategy: run.strategy.clone(),
                        error: None,
                    };
                }
                Ok(Some(status)) => {
                    let strategy = run.strategy.clone();
                    let code = status
                        .code()
                        .map(|c| c.to_string())
                        .unwrap_or_else(|| "неизвестен".into());
                    *guard = None;
                    let error = format!(
                        "winws.exe завершился (код {code}). Стратегия «{strategy}» больше не активна."
                    );
                    *self.last_error.lock() = Some(error.clone());
                    return DpiStatus {
                        active: false,
                        strategy: String::new(),
                        error: Some(error),
                    };
                }
                Err(e) => {
                    *guard = None;
                    let error = format!("Не удалось проверить winws.exe: {e}");
                    *self.last_error.lock() = Some(error.clone());
                    return DpiStatus {
                        active: false,
                        strategy: String::new(),
                        error: Some(error),
                    };
                }
            }
        }
        DpiStatus {
            active: false,
            strategy: String::new(),
            error: self.last_error.lock().clone(),
        }
    }

    pub fn active_args(&self) -> Option<String> {
        let mut guard = self.inner.lock();
        let run = guard.as_mut()?;
        match run.child.try_wait() {
            Ok(None) => Some(run.args.clone()),
            _ => None,
        }
    }

    pub fn stop(&self) {
        let _guard = self.lifecycle.lock();
        self.stop_locked();
    }

    fn stop_locked(&self) {
        if let Some(run) = self.inner.lock().take() {
            drop(run);
        }
        *self.last_error.lock() = None;
    }

    pub fn take_over_legacy(&self) -> Result<(), String> {
        take_over_legacy_service(&self.base_dir)
    }

    /// Starts winws.exe as a supervised child of this process. Replaces the old
    /// independent Windows service: stops and deletes the legacy `zapret` service
    /// when it belongs to this installation, then launches the DPI engine directly.
    pub fn apply(&self) -> Result<String, String> {
        self.apply_profile(None)
    }

    pub(crate) fn apply_profile(&self, trial: Option<&str>) -> Result<String, String> {
        #[cfg(not(windows))]
        {
            let msg = "Движок Zapret доступен только в ОС Windows.".to_string();
            self.note_error(msg.clone());
            return Err(msg);
        }
        #[cfg(windows)]
        {
            if !menu::is_admin() {
                let msg = "Для запуска движка Zapret нужны права Администратора (перезапустите шлюз от имени Администратора).".to_string();
                self.note_error(msg.clone());
                return Err(msg);
            }
            let _guard = self.lifecycle.lock();
            if let Err(error) = self.take_over_legacy() {
                self.note_error(error.clone());
                return Err(error);
            }
            self.stop_locked();

            let base_dir = self.base_dir.as_path();
            let strategies = menu::discover_zapret_strategies(base_dir);
            if strategies.is_empty() {
                let msg = "В папке presets не найдено ни одного .bat файла стратегии.".to_string();
                self.note_error(msg.clone());
                return Err(msg);
            }
            let mut settings = zapret_ctl::ZapretSettings::load(base_dir);
            if let Some(name) = trial {
                settings.youtube_strategy = name.into();
            }
            let query = if settings.selected_strategy.trim().is_empty() {
                strategies[0].0.clone()
            } else {
                settings.selected_strategy.trim().to_string()
            };
            let clean_low = query.to_lowercase();
            let Some((selected_name, selected_bat)) = strategies.iter().find(|(name, _)| {
                let n = name.to_lowercase();
                n == clean_low || n == format!("general ({clean_low})")
            }) else {
                let msg = format!("Стратегия '{query}' не найдена в папке presets.");
                self.note_error(msg.clone());
                return Err(msg);
            };
            let selected_name = selected_name.clone();
            let selected_bat = selected_bat.clone();

            let winws_exe = [
                base_dir.join("bin").join("winws.exe"),
                base_dir.join("winws.exe"),
            ]
            .into_iter()
            .find(|p| p.exists());
            let Some(winws_exe) = winws_exe else {
                let msg = "Исполняемый файл bin\\winws.exe не найден.".to_string();
                self.note_error(msg.clone());
                return Err(msg);
            };
            let bin_dir = winws_exe.parent().unwrap_or(base_dir);
            let lists_dir = base_dir.join("lists");
            if !lists_dir.is_dir() {
                let msg = format!("Папка списков не найдена: {}", lists_dir.display());
                self.note_error(msg.clone());
                return Err(msg);
            }
            let Some(parsed_args) = zapret_ctl::build_strategy_args_with_settings(
                base_dir,
                &selected_bat,
                bin_dir,
                &lists_dir,
                &settings,
            ) else {
                let msg = format!("Не удалось разобрать параметры запуска из '{selected_name}'.");
                self.note_error(msg.clone());
                return Err(msg);
            };

            if parsed_args.contains("--dpi-desync-fooling=ts") {
                let _ = zapret_ctl::enable_tcp_timestamps();
            }
            if settings.warn_on_tls_risky_strategy {
                if let Some(problems) = zapret_ctl::startup_risk_of_args(&parsed_args) {
                    logger::append_daemon_log(
                        base_dir,
                        &format!("[Zapret] {}", zapret_ctl::startup_risk_hint(&problems)),
                    );
                }
                if let Some(reasons) = zapret_ctl::tls_risk_of_args(&parsed_args) {
                    logger::append_daemon_log(
                        base_dir,
                        &format!("[Zapret] {}", zapret_ctl::tls_risk_hint(&reasons)),
                    );
                }
            }

            cleanup_stale_winws(base_dir);

            let run = start_with_windivert(
                || win32::service_state("WinDivert"),
                || launch_winws(base_dir, &winws_exe, &parsed_args, &selected_name),
                std::thread::sleep,
            )
            .inspect_err(|msg| self.note_error(msg.clone()))?;

            if trial.is_none() && settings.selected_strategy != selected_name {
                settings.selected_strategy = selected_name.clone();
                let _ = settings.save(base_dir);
            }
            *self.inner.lock() = Some(run);
            *self.last_error.lock() = None;
            Ok(selected_name)
        }
    }
}

/// Stops and deletes the legacy independent `zapret` Windows service when its
/// ImagePath belongs to this installation. Foreign services are left alone.
pub fn take_over_legacy_service(base_dir: &Path) -> Result<(), String> {
    #[cfg(not(windows))]
    {
        let _ = base_dir;
        Ok(())
    }
    #[cfg(windows)]
    {
        match win32::service_state("zapret") {
            Ok(None) => Ok(()),
            Ok(Some(_)) => {
                if !menu::is_admin() {
                    return Err(
                        "Обнаружена старая служба zapret. Запустите шлюз от имени Администратора, чтобы передать движок в единый процесс.".into(),
                    );
                }
                let image = win32::reg_get_sz(
                    win32::HKEY_LOCAL_MACHINE,
                    r"System\CurrentControlSet\Services\zapret",
                    "ImagePath",
                )
                .unwrap_or_default();
                if !legacy_service_owned_by(base_dir, &image) {
                    return Err(format!(
                        "Служба zapret установлена не из этой папки (ImagePath: {image}). Остановите и удалите её вручную: sc stop zapret && sc delete zapret."
                    ));
                }
                if !menu::stop_zapret_service_only() {
                    return Err("Не удалось остановить старую службу zapret перед запуском единого процесса.".into());
                }
                if !win32::service_delete("zapret") {
                    return Err("Не удалось удалить старую службу zapret из диспетчера служб.".into());
                }
                for _ in 0..40 {
                    match win32::service_state("zapret") {
                        Ok(None) | Err(1072) => return Ok(()),
                        _ => std::thread::sleep(Duration::from_millis(100)),
                    }
                }
                Err("Старая служба zapret помечена к удалению, но ещё видна. Перезагрузите Windows или повторите запуск.".into())
            }
            // ERROR_SERVICE_MARKED_FOR_DELETE: already removed and only waiting for handles to close.
            Err(1072) => Ok(()),
            Err(code) => Err(format!(
                "Не удалось проверить старую службу zapret (код {code}). Запустите шлюз от имени Администратора."
            )),
        }
    }
}

#[cfg(windows)]
fn legacy_service_owned_by(base_dir: &Path, image_path: &str) -> bool {
    let trimmed = image_path.trim();
    let image_token = if let Some(rest) = trimmed.strip_prefix('"') {
        rest.split('"').next().unwrap_or(rest)
    } else {
        trimmed.split_whitespace().next().unwrap_or(trimmed)
    };
    let candidates = [
        base_dir.join("bin").join("winws.exe"),
        base_dir.join("winws.exe"),
    ];
    // Canonical paths equal even when the old service stored `bin\..\bin\winws.exe`.
    if let Ok(image_canonical) = Path::new(image_token).canonicalize() {
        if candidates
            .iter()
            .any(|candidate| candidate.canonicalize().ok().as_ref() == Some(&image_canonical))
        {
            return true;
        }
    }
    // Fallback for a deleted target: lexical comparison of normalized paths.
    let normalize = |raw: &str| raw.replace('/', "\\").to_ascii_lowercase();
    let image_low = normalize(image_token);
    candidates.iter().any(|candidate| {
        let candidate_low = normalize(&candidate.to_string_lossy());
        image_low == candidate_low
    })
}

#[cfg(windows)]
fn cleanup_stale_winws(base_dir: &Path) {
    let candidates: Vec<PathBuf> = [
        base_dir.join("bin").join("winws.exe"),
        base_dir.join("winws.exe"),
    ]
    .into_iter()
    .filter(|path| path.is_file())
    .collect();
    if candidates.is_empty() {
        return;
    }
    let Ok(processes) = win32::process_ids_by_name(&["winws.exe"]) else {
        return;
    };
    for (pid, _) in processes {
        if pid != std::process::id() && win32::process_matches(pid, &candidates) {
            let _ = win32::kill_owned_process(pid, &candidates);
        }
    }
}

pub struct Runtime {
    pub config: RuntimeConfig,
    settings: RwLock<BridgeSettings>,
    pub(crate) dpi: Arc<DpiManager>,
    pub(crate) youtube: crate::youtube::Picker,
    router: Arc<SmartRouter>,
    metrics: Arc<ProxyMetrics>,
    tg_secret: [u8; 16],
    tg_masking: Option<String>,
    switches: ProxySwitches,
    http_enabled: AtomicBool,
    socks5_enabled: AtomicBool,
    telegram_enabled: AtomicBool,
    socks5_active: AtomicBool,
    telegram_active: AtomicBool,
    socks5_listener: tokio::sync::Mutex<Option<JoinHandle<()>>>,
    telegram_listener: tokio::sync::Mutex<Option<JoinHandle<()>>>,
    errors: Mutex<HashMap<String, String>>,
}

fn active_runtime_cell() -> &'static StdMutex<Option<Weak<Runtime>>> {
    static CELL: OnceLock<StdMutex<Option<Weak<Runtime>>>> = OnceLock::new();
    CELL.get_or_init(|| StdMutex::new(None))
}

fn set_active_runtime(runtime: &Arc<Runtime>) {
    let mut guard = active_runtime_cell()
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    *guard = Some(Arc::downgrade(runtime));
}

fn active_runtime() -> Option<Arc<Runtime>> {
    active_runtime_cell()
        .lock()
        .ok()
        .and_then(|guard| guard.as_ref().and_then(Weak::upgrade))
}

/// Called by the router's background reload thread after it writes new hostlist entries.
pub fn restart_active_dpi_if_running() -> bool {
    let Some(runtime) = active_runtime() else {
        return false;
    };
    if !runtime.is_enabled(ComponentId::Zapret) || !runtime.dpi.status().active {
        return false;
    }
    let Ok(_guard) = runtime.youtube.reserve() else {
        return false;
    };
    match runtime.dpi.apply() {
        Ok(_) => true,
        Err(error) => {
            logger::append_daemon_log(
                &runtime.config.base_dir,
                &format!("[SmartRouter] Zapret reload failed: {error}"),
            );
            false
        }
    }
}

impl Runtime {
    pub fn new(
        config: RuntimeConfig,
        router: Arc<SmartRouter>,
        metrics: Arc<ProxyMetrics>,
        tg_secret: [u8; 16],
        tg_masking: Option<String>,
    ) -> Arc<Self> {
        let settings = config.settings.clone();
        let switches = ProxySwitches::new(settings.http_enabled, settings.socks5_enabled);
        let runtime = Arc::new(Self {
            dpi: Arc::new(DpiManager::new(&config.base_dir)),
            youtube: Default::default(),
            settings: RwLock::new(settings.clone()),
            http_enabled: AtomicBool::new(settings.http_enabled),
            socks5_enabled: AtomicBool::new(settings.socks5_enabled),
            telegram_enabled: AtomicBool::new(settings.telegram_enabled),
            socks5_active: AtomicBool::new(false),
            telegram_active: AtomicBool::new(false),
            socks5_listener: tokio::sync::Mutex::new(None),
            telegram_listener: tokio::sync::Mutex::new(None),
            errors: Mutex::new(HashMap::new()),
            router,
            metrics,
            tg_secret,
            tg_masking,
            switches,
            config,
        });
        set_active_runtime(&runtime);
        runtime
    }

    pub fn switches(&self) -> ProxySwitches {
        self.switches.clone()
    }

    pub fn ports(&self) -> GatewayPorts {
        self.config.ports()
    }

    pub fn settings(&self) -> BridgeSettings {
        self.settings.read().clone()
    }

    pub fn is_enabled(&self, id: ComponentId) -> bool {
        match id {
            ComponentId::Zapret => self.settings.read().zapret_enabled,
            ComponentId::Http => self.http_enabled.load(Ordering::Relaxed),
            ComponentId::Socks5 => self.socks5_enabled.load(Ordering::Relaxed),
            ComponentId::Telegram => self.telegram_enabled.load(Ordering::Relaxed),
        }
    }

    pub fn is_active(&self, id: ComponentId) -> bool {
        match id {
            ComponentId::Zapret => self.dpi.status().active,
            ComponentId::Http => self.http_enabled.load(Ordering::Relaxed),
            ComponentId::Socks5 => self.socks5_active.load(Ordering::Relaxed),
            ComponentId::Telegram => self.telegram_active.load(Ordering::Relaxed),
        }
    }

    pub fn http_enabled(&self) -> bool {
        self.http_enabled.load(Ordering::Relaxed)
    }

    pub fn dpi_status(&self) -> DpiStatus {
        self.dpi.status()
    }

    pub fn active_dpi_args(&self) -> Option<String> {
        self.dpi.active_args()
    }

    fn clear_error(&self, id: ComponentId) {
        self.errors.lock().remove(id.as_str());
    }

    fn message_for(&self, id: ComponentId, enabled: bool, strategy: &str) -> String {
        let addresses = self.config.ports();
        match (id, enabled) {
            (ComponentId::Zapret, true) => format!("Zapret включён: {strategy}."),
            (ComponentId::Zapret, false) => "Zapret выключен.".into(),
            (ComponentId::Http, true) => {
                format!("HTTP-прокси включён на {}.", self.config.http_listen)
            }
            (ComponentId::Http, false) => format!(
                "HTTP-прокси выключен; панель и PAC остаются доступны на {}.",
                self.config.http_listen
            ),
            (ComponentId::Socks5, true) => {
                format!("SOCKS5 включён на {}.", self.config.socks5_listen)
            }
            (ComponentId::Socks5, false) => {
                format!("SOCKS5 выключен (порт {} закрыт).", addresses.socks5)
            }
            (ComponentId::Telegram, true) => format!(
                "Telegram-шлюз включён на {}.",
                self.config.telegram_listen
            ),
            (ComponentId::Telegram, false) => format!(
                "Telegram-шлюз выключен (порт {} закрыт).",
                addresses.telegram
            ),
        }
    }

    async fn stop_listener(slot: &tokio::sync::Mutex<Option<JoinHandle<()>>>) {
        let mut guard = slot.lock().await;
        if let Some(task) = guard.take() {
            task.abort();
            let _ = task.await;
        }
    }

    async fn switch_socks5(&self, enabled: bool) -> Result<(), String> {
        if enabled {
            let listener = socks5::bind_socks5_listener(self.config.socks5_listen)
                .map_err(|e| {
                    format!(
                        "Не удалось открыть SOCKS5 на {}: {e}",
                        self.config.socks5_listen
                    )
                })?;
            let mut slot = self.socks5_listener.lock().await;
            if let Some(old) = slot.take() {
                old.abort();
                let _ = old.await;
            }
            let router = Arc::clone(&self.router);
            let metrics = Arc::clone(&self.metrics);
            let task = tokio::spawn(async move {
                let _ = socks5::run_socks5_accept_loop(listener, router, metrics).await;
            });
            *slot = Some(task);
            self.socks5_active.store(true, Ordering::Relaxed);
            self.socks5_enabled.store(true, Ordering::Relaxed);
            self.switches.socks5.store(true, Ordering::Relaxed);
        } else {
            Self::stop_listener(&self.socks5_listener).await;
            self.socks5_active.store(false, Ordering::Relaxed);
            self.socks5_enabled.store(false, Ordering::Relaxed);
            self.switches.socks5.store(false, Ordering::Relaxed);
        }
        Ok(())
    }

    async fn switch_telegram(&self, enabled: bool) -> Result<(), String> {
        if enabled {
            let listener = tokio::net::TcpListener::bind(self.config.telegram_listen)
                .await
                .map_err(|e| {
                    format!(
                        "Не удалось открыть Telegram-шлюз на {}: {e}",
                        self.config.telegram_listen
                    )
                })?;
            let mut slot = self.telegram_listener.lock().await;
            if let Some(old) = slot.take() {
                old.abort();
                let _ = old.await;
            }
            let config = TgGatewayConfig::new(
                self.config.telegram_listen,
                self.tg_secret,
                self.tg_masking.clone(),
            );
            let metrics = Arc::clone(&self.metrics);
            let task = tokio::spawn(async move {
                let _ = faketls::run_tg_gateway_with_listener(listener, config, metrics).await;
            });
            *slot = Some(task);
            self.telegram_active.store(true, Ordering::Relaxed);
            self.telegram_enabled.store(true, Ordering::Relaxed);
        } else {
            Self::stop_listener(&self.telegram_listener).await;
            self.telegram_active.store(false, Ordering::Relaxed);
            self.telegram_enabled.store(false, Ordering::Relaxed);
        }
        Ok(())
    }

    /// Enables or disables one component at runtime and persists the choice.
    pub async fn set_component(
        &self,
        id: ComponentId,
        enabled: bool,
    ) -> Result<String, String> {
        let _guard = if id == ComponentId::Zapret {
            Some(self.youtube.reserve()?)
        } else {
            None
        };
        let old_settings = self.settings.read().clone();
        let currently_enabled = match id {
            ComponentId::Zapret => old_settings.zapret_enabled,
            ComponentId::Http => old_settings.http_enabled,
            ComponentId::Socks5 => old_settings.socks5_enabled,
            ComponentId::Telegram => old_settings.telegram_enabled,
        };
        if currently_enabled == enabled && self.is_active(id) == enabled {
            self.clear_error(id);
            let strategy = self.dpi.status().strategy;
            return Ok(self.message_for(id, enabled, &strategy));
        }

        let mut next_settings = old_settings.clone();
        match id {
            ComponentId::Zapret => next_settings.zapret_enabled = enabled,
            ComponentId::Http => next_settings.http_enabled = enabled,
            ComponentId::Socks5 => next_settings.socks5_enabled = enabled,
            ComponentId::Telegram => next_settings.telegram_enabled = enabled,
        }
        next_settings.save(&self.config.base_dir)?;

        let outcome: Result<String, String> = match id {
            ComponentId::Http => {
                self.http_enabled.store(enabled, Ordering::Relaxed);
                self.switches
                    .http
                    .store(enabled, Ordering::Relaxed);
                Ok(String::new())
            }
            ComponentId::Socks5 => self.switch_socks5(enabled).await.map(|_| String::new()),
            ComponentId::Telegram => self.switch_telegram(enabled).await.map(|_| String::new()),
            ComponentId::Zapret => {
                let dpi = Arc::clone(&self.dpi);
                let joined = tokio::task::spawn_blocking(move || {
                    if enabled {
                        dpi.apply()
                    } else {
                        dpi.stop();
                        Ok(String::new())
                    }
                })
                .await;
                match joined {
                    Ok(result) => result.map(|strategy| if enabled { strategy } else { String::new() }),
                    Err(e) => Err(format!("Сбой задачи управления Zapret: {e}")),
                }
            }
        };

        match outcome {
            Ok(strategy) => {
                *self.settings.write() = next_settings;
                self.clear_error(id);
                Ok(self.message_for(id, enabled, &strategy))
            }
            Err(error) => {
                let _ = old_settings.save(&self.config.base_dir);
                if id == ComponentId::Http {
                    self.http_enabled
                        .store(old_settings.http_enabled, Ordering::Relaxed);
                    self.switches
                        .http
                        .store(old_settings.http_enabled, Ordering::Relaxed);
                }
                self.errors.lock().insert(id.as_str().to_string(), error.clone());
                Err(error)
            }
        }
    }

    pub fn component_statuses(&self) -> Vec<ComponentStatus> {
        let settings = self.settings();
        let dpi = self.dpi.status();
        let errors = self.errors.lock().clone();
        let ports = self.config.ports();

        let zapret_error = if settings.zapret_enabled {
            dpi.error.clone().or_else(|| errors.get("zapret").cloned())
        } else {
            None
        };
        let zapret_detail = if dpi.active {
            format!("Активен · стратегия {}", dpi.strategy)
        } else if settings.zapret_enabled {
            match &zapret_error {
                Some(error) => format!("Включён, но движок не запущен: {error}"),
                None => "Включён, движок ещё не запущен".into(),
            }
        } else {
            "Выключен".into()
        };

        let http_error = errors.get("http").cloned();
        let http_detail = if self.http_enabled() {
            format!("Прокси включён · {}", self.config.http_listen)
        } else {
            format!(
                "Прокси выключен · панель и PAC доступны на {}",
                self.config.http_listen
            )
        };

        let socks_active = self.socks5_active.load(Ordering::Relaxed);
        let socks_error = if settings.socks5_enabled {
            errors.get("socks5").cloned()
        } else {
            None
        };
        let socks_detail = if socks_active {
            format!("Работает · {}", self.config.socks5_listen)
        } else if settings.socks5_enabled {
            match &socks_error {
                Some(error) => format!("Включён, но порт не открыт: {error}"),
                None => format!("Включён, порт {} ещё не открыт", ports.socks5),
            }
        } else {
            format!("Выключен · порт {}", ports.socks5)
        };

        let tg_active = self.telegram_active.load(Ordering::Relaxed);
        let tg_error = if settings.telegram_enabled {
            errors.get("telegram").cloned()
        } else {
            None
        };
        let tg_detail = if tg_active {
            format!("Работает · {}", self.config.telegram_listen)
        } else if settings.telegram_enabled {
            match &tg_error {
                Some(error) => format!("Включён, но порт не открыт: {error}"),
                None => format!("Включён, порт {} ещё не открыт", ports.telegram),
            }
        } else {
            format!("Выключен · порт {}", ports.telegram)
        };

        vec![
            ComponentStatus {
                id: ComponentId::Zapret.as_str().into(),
                label: ComponentId::Zapret.label().into(),
                enabled: settings.zapret_enabled,
                active: dpi.active,
                endpoint: "winws.exe".into(),
                detail: zapret_detail,
                error: zapret_error,
            },
            ComponentStatus {
                id: ComponentId::Http.as_str().into(),
                label: ComponentId::Http.label().into(),
                enabled: settings.http_enabled,
                active: settings.http_enabled,
                endpoint: self.config.http_listen.to_string(),
                detail: http_detail,
                error: http_error,
            },
            ComponentStatus {
                id: ComponentId::Socks5.as_str().into(),
                label: ComponentId::Socks5.label().into(),
                enabled: settings.socks5_enabled,
                active: socks_active,
                endpoint: self.config.socks5_listen.to_string(),
                detail: socks_detail,
                error: socks_error,
            },
            ComponentStatus {
                id: ComponentId::Telegram.as_str().into(),
                label: ComponentId::Telegram.label().into(),
                enabled: settings.telegram_enabled,
                active: tg_active,
                endpoint: self.config.telegram_listen.to_string(),
                detail: tg_detail,
                error: tg_error,
            },
        ]
    }

    /// Applies saved component choices at daemon startup. Binding failures leave the
    /// panel alive and are reported per component so the user can retry from the UI.
    pub async fn start_enabled(&self) {
        if !self.config.isolated {
            let dpi = Arc::clone(&self.dpi);
            let base_dir = self.config.base_dir.clone();
            let zapret_wanted = self.is_enabled(ComponentId::Zapret);
            let result = tokio::task::spawn_blocking(move || -> Result<(), String> {
                take_over_legacy_service(&base_dir)?;
                if zapret_wanted {
                    dpi.apply().map(|_| ())
                } else {
                    Ok(())
                }
            })
            .await;
            let failure = match result {
                Ok(Ok(())) => None,
                Ok(Err(error)) => Some(error),
                Err(join_error) => Some(format!("Сбой запуска движка Zapret: {join_error}")),
            };
            if let Some(error) = failure {
                self.dpi.note_error(error.clone());
                self.errors.lock().insert("zapret".into(), error.clone());
                logger::append_daemon_log(
                    &self.config.base_dir,
                    &format!("Zapret startup: {error}"),
                );
            }
        }

        for id in [ComponentId::Socks5, ComponentId::Telegram] {
            if self.is_enabled(id) {
                if let Err(error) = self.set_component(id, true).await {
                    logger::append_daemon_log(
                        &self.config.base_dir,
                        &format!("{} startup: {error}", id.as_str()),
                    );
                }
            }
        }
    }

    pub fn restart_zapret_sync(&self) -> Result<String, String> {
        if !self.is_enabled(ComponentId::Zapret) {
            return Err("Zapret выключен переключателем компонентов.".into());
        }
        self.dpi.apply()
    }

    pub fn stop_zapret_sync(&self) -> Result<String, String> {
        let old_settings = self.settings.read().clone();
        let mut next = old_settings.clone();
        next.zapret_enabled = false;
        next.save(&self.config.base_dir)?;
        self.dpi.stop();
        *self.settings.write() = next;
        self.clear_error(ComponentId::Zapret);
        Ok(self.message_for(ComponentId::Zapret, false, ""))
    }

    pub async fn shutdown(&self) {
        self.youtube.stop_and_wait().await;
        Self::stop_listener(&self.socks5_listener).await;
        Self::stop_listener(&self.telegram_listener).await;
        self.socks5_active.store(false, Ordering::Relaxed);
        self.telegram_active.store(false, Ordering::Relaxed);
        let dpi = Arc::clone(&self.dpi);
        let _ = tokio::task::spawn_blocking(move || dpi.stop()).await;
    }
}

/// Minimal local HTTP request for CLI commands that control an already running daemon.
pub fn local_api_request(
    config: &RuntimeConfig,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> Result<(u16, String), String> {
    let ip = match config.http_listen.ip() {
        IpAddr::V4(v4) if v4.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(v6) if v6.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        other => other,
    };
    let addr = SocketAddr::new(ip, config.http_listen.port());
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2))
        .map_err(|e| format!("Шлюз не отвечает на {addr}: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let host = if addr.is_ipv6() {
        format!("[{}]:{}", addr.ip(), addr.port())
    } else {
        addr.to_string()
    };
    let payload = body.unwrap_or("");
    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nAccept: application/json\r\n"
    );
    if body.is_some() {
        request.push_str("Content-Type: application/json\r\n");
        request.push_str(&format!("Content-Length: {}\r\n", payload.len()));
    }
    request.push_str("\r\n");
    if !payload.is_empty() {
        request.push_str(payload);
    }
    stream
        .write_all(request.as_bytes())
        .map_err(|e| format!("Не удалось отправить запрос шлюзу: {e}"))?;
    let mut raw = Vec::new();
    stream
        .read_to_end(&mut raw)
        .map_err(|e| format!("Не удалось прочитать ответ шлюза: {e}"))?;
    let text = String::from_utf8_lossy(&raw);
    let (head, body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| "Некорректный HTTP-ответ шлюза".to_string())?;
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| "Не удалось разобрать статус ответа шлюза".to_string())?;
    Ok((status, body.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restart_waits_for_driver_removal_and_recovers_from_filter_race() {
        let mut states = [Ok(Some(3)), Err(1072), Ok(None), Ok(Some(3)), Ok(Some(4))].into_iter();
        let mut launches = 0;
        let mut waits = Vec::new();
        let result = start_with_windivert(
            || states.next().unwrap(),
            || {
                launches += 1;
                if launches == 1 {
                    let retry = retry_windivert(
                        Some(34),
                        b"windivert: error opening filter: service disabled",
                    );
                    Err((retry, "driver".into()))
                } else {
                    Ok("ALT12")
                }
            },
            |delay| waits.push(delay.as_millis()),
        );
        assert_eq!(result.unwrap(), "ALT12");
        assert_eq!(waits, [100, 100, 250, 100]);
    }

    #[test]
    fn driver_wait_and_filter_retries_are_bounded() {
        let mut waited = Duration::ZERO;
        let timeout = start_with_windivert::<()>(
            || Ok(Some(3)),
            || panic!("driver still stopping"),
            |delay| waited += delay,
        );
        assert!(timeout.unwrap_err().contains("WinDivert"));
        assert_eq!(waited, Duration::from_secs(10));

        let mut attempts = 0;
        let failed = start_with_windivert::<()>(
            || Ok(None),
            || {
                attempts += 1;
                Err((true, format!("failure {attempts}")))
            },
            |_| {},
        );
        assert_eq!(failed.unwrap_err(), "failure 4");
    }

    #[test]
    fn unrelated_errors_are_reported_immediately() {
        assert!(!retry_windivert(Some(34), b"invalid arguments"));
        assert!(!retry_windivert(
            Some(1),
            b"windivert: error opening filter"
        ));
        let failed = start_with_windivert::<()>(
            || Ok(Some(4)),
            || Err((false, "bad strategy".into())),
            |_| panic!("unexpected retry"),
        );
        assert_eq!(failed.unwrap_err(), "bad strategy");
    }

    #[cfg(windows)]
    #[test]
    fn windows_child_retries_filter_error_then_restarts_cleanly() {
        // Exercise real process handles and log redirection without touching the live driver.
        let dir = std::env::temp_dir().join(format!("ztb-restart-{}", rand::random::<u64>()));
        std::fs::create_dir(&dir).unwrap();
        let system = PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32");
        let manager = DpiManager::new(&dir);
        let mut first = true;
        for strategy in ["ALT12", "ALT", "ALT"] {
            let run = start_with_windivert(
                || Ok(None),
                || {
                    if first {
                        first = false;
                        return launch_winws(
                            &dir,
                            &system.join("cmd.exe"),
                            "/d /c echo windivert: error opening filter & exit /b 34",
                            strategy,
                        );
                    }
                    launch_winws(&dir, &system.join("ping.exe"), "-n 10 127.0.0.1", strategy)
                },
                std::thread::sleep,
            )
            .unwrap();
            *manager.inner.lock() = Some(run);
            assert_eq!(manager.status().strategy, strategy);
            manager.stop();
            assert!(!manager.status().active);
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    fn free_port() -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    }

    #[test]
    fn bridge_settings_partial_json_keeps_enabled_defaults() {
        let dir = std::env::temp_dir().join(format!(
            "ztb_runtime_settings_{}_{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join(BRIDGE_SETTINGS_FILENAME),
            format!(
                "\u{feff}{}",
                r#"{"socks5_enabled":false,"http_listen":"127.0.0.1:18080"}"#
            ),
        )
        .unwrap();
        let loaded = BridgeSettings::load(&dir);
        assert!(loaded.zapret_enabled);
        assert!(loaded.http_enabled);
        assert!(!loaded.socks5_enabled);
        assert!(loaded.telegram_enabled);
        assert_eq!(loaded.http_listen.as_deref(), Some("127.0.0.1:18080"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn runtime_toggles_socks5_and_telegram_and_persists_state() {
        let dir = std::env::temp_dir().join(format!(
            "ztb_runtime_toggle_{}_{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let http_port = free_port();
        let socks_port = free_port();
        let tg_port = free_port();
        let mut config = RuntimeConfig::defaults(&dir);
        config.isolated = true;
        config.http_listen = format!("127.0.0.1:{http_port}").parse().unwrap();
        config.socks5_listen = format!("127.0.0.1:{socks_port}").parse().unwrap();
        config.telegram_listen = format!("127.0.0.1:{tg_port}").parse().unwrap();
        config.settings.socks5_enabled = false;
        config.settings.telegram_enabled = false;
        config.settings.save(&dir).unwrap();

        let router = Arc::new(SmartRouter::new(&dir));
        let metrics = Arc::new(ProxyMetrics::new());
        let runtime = Runtime::new(config, router, metrics, [0x42; 16], None);

        let statuses = runtime.component_statuses();
        assert!(!statuses.iter().find(|c| c.id == "socks5").unwrap().active);
        assert!(!statuses.iter().find(|c| c.id == "telegram").unwrap().active);

        // A failed enable must not leave the saved flag flipped on disk.
        let occupied = std::net::TcpListener::bind(("127.0.0.1", socks_port)).unwrap();
        assert!(runtime.set_component(ComponentId::Socks5, true).await.is_err());
        assert!(!BridgeSettings::load(&dir).socks5_enabled);
        assert!(!runtime.is_enabled(ComponentId::Socks5));
        drop(occupied);

        runtime
            .set_component(ComponentId::Socks5, true)
            .await
            .unwrap();
        let connected = tokio::net::TcpStream::connect(("127.0.0.1", socks_port))
            .await
            .is_ok();
        assert!(connected, "SOCKS5 listener must open when enabled");
        runtime
            .set_component(ComponentId::Telegram, true)
            .await
            .unwrap();
        let connected = tokio::net::TcpStream::connect(("127.0.0.1", tg_port))
            .await
            .is_ok();
        assert!(connected, "Telegram listener must open when enabled");

        runtime
            .set_component(ComponentId::Socks5, false)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            tokio::net::TcpStream::connect(("127.0.0.1", socks_port))
                .await
                .is_err(),
            "SOCKS5 port must close when disabled"
        );
        runtime
            .set_component(ComponentId::Telegram, false)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            tokio::net::TcpStream::connect(("127.0.0.1", tg_port))
                .await
                .is_err(),
            "Telegram port must close when disabled"
        );

        runtime
            .set_component(ComponentId::Http, false)
            .await
            .unwrap();
        assert!(!runtime.http_enabled());
        assert!(!runtime.is_active(ComponentId::Http));
        let saved = BridgeSettings::load(&dir);
        assert!(!saved.socks5_enabled);
        assert!(!saved.telegram_enabled);
        assert!(!saved.http_enabled);

        runtime
            .set_component(ComponentId::Http, true)
            .await
            .unwrap();
        runtime.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn legacy_service_ownership_accepts_parent_segments_and_quotes() {
        let dir = std::env::temp_dir().join(format!(
            "ztb_legacy_own_{}_{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        let base = dir.join("app");
        std::fs::create_dir_all(base.join("bin")).unwrap();
        std::fs::write(base.join("bin").join("winws.exe"), b"stub").unwrap();
        let owned = format!(
            "\"{}\\bin\\..\\bin\\winws.exe\" --wf-tcp=80,443",
            base.display()
        );
        assert!(legacy_service_owned_by(&base, &owned));
        let foreign = format!("\"{}\\other\\bin\\winws.exe\" --wf-tcp=80", dir.display());
        assert!(!legacy_service_owned_by(&base, &foreign));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn firewall_rules_follow_configured_ports() {
        let rules = firewall_rules(GatewayPorts {
            http: 18080,
            socks5: 11080,
            telegram: 15443,
        });
        assert_eq!(rules.len(), 3);
        assert_eq!(rules[0].0, "Zapret TV Bridge (18080)");
        assert_eq!(rules[1].1, "11080");
        assert_eq!(rules[2].0, "Zapret TV Bridge Telegram (15443)");
    }
}

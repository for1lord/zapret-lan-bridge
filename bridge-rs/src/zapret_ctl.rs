//! Web Control Center backend for Zapret configuration, runtime overrides,
//! fake payload management, proxy-isolated endpoint testing, and system diagnostics.

use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::menu;
use crate::win32;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x08000000;

pub const SETTINGS_FILENAME: &str = "zapret_settings.json";
pub const RUNTIME_IPSET_FILENAME: &str = "ipset-winws-mode.dat";
pub const RUNTIME_GOOGLE_NARROW_FILENAME: &str = "list-google-narrow.dat";

/// Domains omitted from `winws.exe`'s Google hostlist when `google_narrow_mode` is enabled,
/// matching Flowseal 1.10.3+ so YouTube TCP 443 splits do not disrupt Google Search or static APIs.
/// `/proxy.pac` continues to read `lists/list-google.txt` untouched for Smart TV / mobile routing.
const GOOGLE_NARROW_EXCLUDED: &[&str] = &[
    "google.com",
    "www.google.com",
    "gstatic.com",
    "fonts.gstatic.com",
    "storage.googleapis.com",
    "doubleclick.net",
    "googleadservices.com",
    "googlesyndication.com",
    "googletagmanager.com",
    "googletagservices.com",
    "googleusercontent.com",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GameFilterMode {
    Disabled,
    All,
    Tcp,
    Udp,
}

impl Default for GameFilterMode {
    fn default() -> Self {
        Self::All
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IpsetMode {
    Loaded,
    None,
    Any,
}

impl Default for IpsetMode {
    fn default() -> Self {
        Self::Loaded
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ZapretSettings {
    pub selected_strategy: String,
    pub game_filter_mode: GameFilterMode,
    pub game_tcp_ports: String,
    pub game_udp_ports: String,
    pub ipset_mode: IpsetMode,
    pub youtube_ws_enabled: bool,
    pub google_narrow_mode: bool,
    pub hostlist_auto_enabled: bool,
    /// Collect per-device request statistics shown in the panel ("Запросы устройств").
    ///
    /// Off by default: it costs a lock and a map update on every single proxied request, which is
    /// wasted work on a gateway that only needs to forward bytes.
    pub domain_tracking_enabled: bool,
    /// Warn when a preset cannot start, or can disturb the client's TLS handshake (see
    /// [`startup_risk_of_args`] and [`tls_risk_of_args`]).
    ///
    /// Two different symptoms live here. A preset whose arguments get mangled never starts at all
    /// (the `FAKE TLS AUTO` family, whose `=^!` value was being split). A preset that fakes the
    /// handshake can start and still break phones and TVs while the PC works. Both are warnings, not
    /// blocks, because it is the user's machine.
    pub warn_on_tls_risky_strategy: bool,
}

impl Default for ZapretSettings {
    fn default() -> Self {
        Self {
            selected_strategy: String::new(),
            game_filter_mode: GameFilterMode::All,
            game_tcp_ports: "1024-65535".to_string(),
            game_udp_ports: "1024-65535".to_string(),
            ipset_mode: IpsetMode::Loaded,
            youtube_ws_enabled: false,
            google_narrow_mode: false,
            hostlist_auto_enabled: true,
            domain_tracking_enabled: false,
            warn_on_tls_risky_strategy: true,
        }
    }
}

impl ZapretSettings {
    pub fn load(base_dir: &Path) -> Self {
        let path = base_dir.join(SETTINGS_FILENAME);
        if let Ok(raw) = std::fs::read_to_string(&path) {
            if let Ok(mut parsed) = serde_json::from_str::<Self>(&raw) {
                if validate_port_spec(&parsed.game_tcp_ports).is_err() {
                    parsed.game_tcp_ports = "1024-65535".to_string();
                }
                if validate_port_spec(&parsed.game_udp_ports).is_err() {
                    parsed.game_udp_ports = "1024-65535".to_string();
                }
                return parsed;
            }
        }

        // Legacy fallback: check `lists/game_filter.disabled` if `zapret_settings.json` doesn't exist yet.
        let mut settings = Self::default();
        if base_dir.join("lists").join("game_filter.disabled").exists() {
            settings.game_filter_mode = GameFilterMode::Disabled;
        }
        settings
    }

    pub fn save(&self, base_dir: &Path) -> Result<(), String> {
        let tcp = validate_port_spec(&self.game_tcp_ports)?;
        let udp = validate_port_spec(&self.game_udp_ports)?;
        let mut clean = self.clone();
        clean.game_tcp_ports = tcp;
        clean.game_udp_ports = udp;

        let json = serde_json::to_string_pretty(&clean)
            .map_err(|e| format!("Ошибка сериализации настроек: {e}"))?;
        let path = base_dir.join(SETTINGS_FILENAME);
        let tmp = base_dir.join(format!("{SETTINGS_FILENAME}.tmp"));
        std::fs::write(&tmp, json)
            .map_err(|e| format!("Не удалось записать настройки ({}): {e}", tmp.display()))?;
        std::fs::rename(&tmp, &path).or_else(|_| {
            std::fs::copy(&tmp, &path)?;
            let _ = std::fs::remove_file(&tmp);
            Ok::<(), std::io::Error>(())
        }).map_err(|e| format!("Не удалось сохранить настройки: {e}"))?;

        // Sync legacy marker for external batch compatibility.
        let legacy_disabled = base_dir.join("lists").join("game_filter.disabled");
        if clean.game_filter_mode == GameFilterMode::Disabled {
            if base_dir.join("lists").is_dir() {
                let _ = std::fs::write(&legacy_disabled, "");
            }
        } else {
            let _ = std::fs::remove_file(&legacy_disabled);
        }

        Ok(())
    }

    /// Resolves `(GameFilterTCP, GameFilterUDP)` for `winws.exe`.
    /// Port `12` is the upstream inert placeholder that keeps disabled filters syntactically valid.
    pub fn effective_game_ports(&self) -> (String, String) {
        let tcp = validate_port_spec(&self.game_tcp_ports).unwrap_or_else(|_| "1024-65535".into());
        let udp = validate_port_spec(&self.game_udp_ports).unwrap_or_else(|_| "1024-65535".into());
        match self.game_filter_mode {
            GameFilterMode::Disabled => ("12".to_string(), "12".to_string()),
            GameFilterMode::All => (tcp, udp),
            GameFilterMode::Tcp => (tcp, "12".to_string()),
            GameFilterMode::Udp => ("12".to_string(), udp),
        }
    }
}

/// Validates a comma-separated list of ports or port ranges (`1024-65535`, `1024-1934,1936-65535`, `443`).
pub fn validate_port_spec(spec: &str) -> Result<String, String> {
    let mut normalized = Vec::new();
    for raw_part in spec.split(',') {
        let part = raw_part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some((start_s, end_s)) = part.split_once('-') {
            let start: u16 = start_s
                .trim()
                .parse()
                .map_err(|_| format!("Некорректный начальный порт в диапазоне '{part}'"))?;
            let end: u16 = end_s
                .trim()
                .parse()
                .map_err(|_| format!("Некорректный конечный порт в диапазоне '{part}'"))?;
            if start == 0 || end == 0 || start > end {
                return Err(format!("Некорректный диапазон портов '{part}' (ожидается 1..=65535 и начало <= конец)"));
            }
            if start == end {
                normalized.push(start.to_string());
            } else {
                normalized.push(format!("{start}-{end}"));
            }
        } else {
            let port: u16 = part
                .parse()
                .map_err(|_| format!("Некорректный номер порта '{part}'"))?;
            if port == 0 {
                return Err("Порт 0 недопустим".to_string());
            }
            normalized.push(port.to_string());
        }
    }

    if normalized.is_empty() {
        return Err("Укажите хотя бы один порт или диапазон (например, 1024-65535)".to_string());
    }
    Ok(normalized.join(","))
}

/// Materializes runtime `.dat` list overrides in `base_dir` (outside `lists/*.txt` so SmartRouter
/// and `/proxy.pac` caches are never invalidated or altered).
pub fn prepare_runtime_lists(
    base_dir: &Path,
    lists_dir: &Path,
    settings: &ZapretSettings,
) -> (PathBuf, PathBuf) {
    // `winws.exe` (`--hostlist-auto`) and `SmartRouter` both append discovered hosts to this file.
    // Create it up-front so the filter always has a valid (possibly empty) hostlist to watch.
    let user_list = lists_dir.join("list-general-user.txt");
    if !user_list.exists() {
        let _ = std::fs::write(&user_list, "# Auto-discovered blocked domains\n");
    }

    let ipset_path = match settings.ipset_mode {
        IpsetMode::Loaded => lists_dir.join("ipset-all.txt"),
        IpsetMode::None => {
            let p = base_dir.join(RUNTIME_IPSET_FILENAME);
            let _ = std::fs::write(&p, "203.0.113.113/32\n");
            p
        }
        IpsetMode::Any => {
            let p = base_dir.join(RUNTIME_IPSET_FILENAME);
            let _ = std::fs::write(&p, "0.0.0.0/0\n");
            p
        }
    };

    let google_path = if settings.google_narrow_mode {
        let src = lists_dir.join("list-google.txt");
        let dst = base_dir.join(RUNTIME_GOOGLE_NARROW_FILENAME);
        let excluded: HashSet<&str> = GOOGLE_NARROW_EXCLUDED.iter().copied().collect();
        let mut filtered = String::new();
        if let Ok(raw) = std::fs::read_to_string(&src) {
            for line in raw.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                let lower = trimmed.to_ascii_lowercase();
                if !excluded.contains(lower.as_str()) {
                    filtered.push_str(&lower);
                    filtered.push('\n');
                }
            }
        }
        if filtered.is_empty() {
            filtered.push_str("googlevideo.com\nyoutube.com\nyoutu.be\nytimg.com\n");
        }
        let _ = std::fs::write(&dst, filtered);
        dst
    } else {
        lists_dir.join("list-google.txt")
    };

    (ipset_path, google_path)
}

/// Builds the full `winws.exe` argument string for a `.bat` preset with all `ZapretSettings` applied.
pub fn build_strategy_args_with_settings(
    base_dir: &Path,
    bat_path: &Path,
    bin_dir: &Path,
    lists_dir: &Path,
    settings: &ZapretSettings,
) -> Option<String> {
    let content = std::fs::read_to_string(bat_path).ok()?;

    let bin_str = format!("{}\\", bin_dir.to_string_lossy().trim_end_matches('\\'));
    let lists_str = format!("{}\\", lists_dir.to_string_lossy().trim_end_matches('\\'));
    let (game_tcp, game_udp) = settings.effective_game_ports();
    let (ipset_override, google_override) = prepare_runtime_lists(base_dir, lists_dir, settings);

    let default_ipset_token = format!("{lists_str}ipset-all.txt");
    let default_google_token = format!("{lists_str}list-google.txt");

    let mut replaced = content
        .replace("%GameFilterTCP%", &game_tcp)
        .replace("%GameFilterUDP%", &game_udp)
        .replace("%GameFilter%", &game_tcp)
        .replace("%BIN%", &bin_str)
        .replace("%LISTS%", &lists_str);

    if settings.ipset_mode != IpsetMode::Loaded {
        replaced = replaced.replace(&default_ipset_token, &ipset_override.to_string_lossy());
    }
    if settings.google_narrow_mode {
        replaced = replaced.replace(&default_google_token, &google_override.to_string_lossy());
    }

    replaced = replaced.replace("\r\n", "\n");

    let mut capture = false;
    let mut winws_lines = Vec::new();
    for line in replaced.lines() {
        let stripped = line.trim();
        if stripped.contains("winws.exe") {
            capture = true;
        }
        if capture {
            winws_lines.push(stripped);
            if !stripped.ends_with('^') {
                break;
            }
        }
    }
    if winws_lines.is_empty() {
        return None;
    }

    // Only the line-continuation caret goes away: it always ends a fragment. A caret in the
    // middle (`--dpi-desync-fake-tls=^!`) means "empty value" and must survive, otherwise the
    // argument becomes `--dpi-desync-fake-tls=` plus a stray `!` and winws.exe refuses to start.
    let joined = winws_lines
        .iter()
        .map(|line| line.strip_suffix('^').unwrap_or(line).trim_end())
        .collect::<Vec<_>>()
        .join(" ");
    let full_cmd = joined.as_str();
    let pos = full_cmd
        .as_bytes()
        .windows("winws.exe".len())
        .position(|w| w.eq_ignore_ascii_case(b"winws.exe"))?;
    let after = full_cmd[pos + "winws.exe".len()..].trim();
    let cleaned_after = after.trim_start_matches(|c| c == '"' || c == '\'').trim();
    let mut collapsed = collapse_ws_preserve_quotes(cleaned_after);
    if collapsed.is_empty() {
        return None;
    }

    if settings.youtube_ws_enabled {
        collapsed = inject_youtube_ws_flags(&collapsed);
    }
    if settings.hostlist_auto_enabled {
        collapsed = inject_hostlist_auto_flags(&collapsed, lists_dir);
    }

    Some(collapsed)
}

/// Enables `winws.exe` auto hostlist detection (`--hostlist-auto`) for traffic from the gateway PC.
///
/// A dedicated observer profile is appended at the END of the chain. Two reasons:
///  * an `--hostlist-auto` profile always wins as soon as its L3/L4/L7 filter matches, so upgrading
///    one of the preset's own TCP profiles in place would shadow the `--ipset=` strategies that
///    follow it (Discord, games, IP-only blocks) and silently disable their desync;
///  * as the last profile it only sees traffic that no other strategy matched — exactly the
///    "unknown host that may be blocked" case — so existing behaviour is untouched.
///
/// The profile watches `lists/list-general-user.txt` (`--hostlist` + `--hostlist-auto` on the same
/// file, like upstream `<HOSTLIST>` mode) and desynchronises hosts as soon as they are learned.
/// Fake payloads are inherited from the previous profile by `winws.exe` itself, so they stay valid
/// `bin\\*.bin` files of this package and no extra file filter is needed here.
/// `list-exclude*.txt` / `ipset-exclude*.txt` are honoured, and UDP traffic is not touched.
///
/// Two deliberate choices keep auto-detection from breaking a site that already works:
///  * the desync is a plain `multisplit` with `--dpi-desync-split-pos=1` — the same trick the
///    working preset profiles use. The earlier `fake,multidisorder` + `midsld` + `badseq` +
///    `repeats=6` chain is far more aggressive: it corrupts subdomains that used to answer
///    normally, so a page kept loading its HTML while every image/CDN host stalled;
///  * `--filter-tcp=80,443,8443` also covers the alternate HTTPS ports sites use for assets.
///
/// The observer is a last-resort fallback, so the fail threshold is raised to 5 in a 120 s window:
/// one flaky CDN host no longer means "the domain is blocked".
pub fn inject_hostlist_auto_flags(args: &str, lists_dir: &Path) -> String {
    if args.contains("--hostlist-auto=") {
        return args.to_string();
    }

    let lists_str = format!("{}\\", lists_dir.to_string_lossy().trim_end_matches('\\'));
    let user_list = format!("{lists_str}list-general-user.txt");
    let mut extra = format!("--filter-tcp=80,443,8443 --hostlist=\"{user_list}\"");
    extra.push_str(&format!(" --hostlist-auto=\"{user_list}\""));
    extra.push_str(" --hostlist-auto-fail-threshold=5");
    extra.push_str(" --hostlist-auto-fail-time=120");
    extra.push_str(" --hostlist-auto-retrans-threshold=3");
    for name in [
        "list-exclude.txt",
        "list-exclude-user.txt",
        "ipset-exclude.txt",
        "ipset-exclude-user.txt",
    ] {
        if lists_dir.join(name).is_file() {
            let flag = if name.starts_with("ipset") {
                "--ipset-exclude"
            } else {
                "--hostlist-exclude"
            };
            extra.push_str(&format!(" {flag}=\"{lists_str}{name}\""));
        }
    }
    extra.push_str(" --dpi-desync=multisplit");
    extra.push_str(" --dpi-desync-split-pos=1");

    let trimmed = args.trim_end();
    if trimmed.is_empty() {
        return extra;
    }
    format!("{trimmed} --new {extra}")
}

/// Injects `winws.exe` v1 `YouTube WS` parameters:
/// - Global `--ipcache-hostname=1` before the first `--filter-` profile so SYN-level `wssize` works on cached Google Video IPs.
/// - `--wssize=1:6` inside the TCP 443 Google hostlist profile (splits ServerHello without crippling TCP window scale).
pub fn inject_youtube_ws_flags(args: &str) -> String {
    let mut out = args.to_string();

    if !out.contains("--ipcache-hostname=") {
        if let Some(idx) = out.find("--filter-") {
            out.insert_str(idx, "--ipcache-hostname=1 ");
        } else {
            out = format!("--ipcache-hostname=1 {out}");
        }
    }

    let mut segments: Vec<String> = out.split(" --new ").map(|s| s.to_string()).collect();
    for seg in &mut segments {
        let is_tcp_443 = seg.contains("--filter-tcp=443") || seg.contains("--filter-tcp=80,443");
        let is_google_list =
            seg.contains("list-google.txt") || seg.contains(RUNTIME_GOOGLE_NARROW_FILENAME);
        if is_tcp_443 && is_google_list && !seg.contains("--wssize=") {
            seg.push_str(" --wssize=1:6");
        }
    }
    segments.join(" --new ")
}

fn collapse_ws_preserve_quotes(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut in_quote: Option<char> = None;
    let mut pending_space = false;
    for ch in input.chars() {
        if let Some(q) = in_quote {
            out.push(ch);
            if ch == q {
                in_quote = None;
            }
            continue;
        }
        if ch == '"' || ch == '\'' {
            if pending_space && !out.is_empty() {
                out.push(' ');
            }
            pending_space = false;
            in_quote = Some(ch);
            out.push(ch);
            continue;
        }
        if ch.is_whitespace() {
            pending_space = !out.is_empty();
            continue;
        }
        if pending_space {
            out.push(' ');
            pending_space = false;
        }
        out.push(ch);
    }
    out
}

/// Checks whether Windows TCP timestamps are enabled (`netsh interface tcp show global`).
pub fn check_tcp_timestamps_enabled() -> Option<bool> {
    if !cfg!(windows) {
        return None;
    }
    let mut cmd = Command::new("netsh");
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    let out = cmd.args(["interface", "tcp", "show", "global"]).output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout).to_lowercase();
    for line in text.lines() {
        if line.contains("timestamps") || line.contains("отметки времени") {
            if line.contains("enabled") || line.contains("включено") || line.contains("да") {
                return Some(true);
            }
            if line.contains("disabled") || line.contains("отключено") || line.contains("нет") {
                return Some(false);
            }
        }
    }
    None
}

/// Enables Windows global TCP timestamps (`netsh interface tcp set global timestamps=enabled`).
/// Required by `tcp_ts` / `--dpi-desync-fooling=ts` strategies.
pub fn enable_tcp_timestamps() -> Result<(), String> {
    if !cfg!(windows) {
        return Err("Настройка TCP timestamps доступна только в Windows.".to_string());
    }
    if !menu::is_admin() {
        return Err("Для включения TCP timestamps требуются права Администратора.".to_string());
    }
    let mut cmd = Command::new("netsh");
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    let out = cmd
        .args(["interface", "tcp", "set", "global", "timestamps=enabled"])
        .output()
        .map_err(|e| format!("Не удалось запустить netsh: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "Команда netsh завершилась с кодом {:?}",
            out.status.code()
        ))
    }
}

/// Explains *why* a strategy did not start, instead of only saying that it did not.
///
/// The service gives no output of its own: `winws.exe` starts as a child, prints why it refuses the
/// arguments, and exits; the SCM only records a stop with an error code. Running the same command
/// once by hand turns that silence into the actual message (a missing `WinDivert64.sys`, an
/// unparsable `--filter`, an unknown `--dpi-desync` value, a locked fake blob) plus the exit code.
fn strategy_failure_message(
    base_dir: &Path,
    strategy: &str,
    winws_exe: &Path,
    args: &str,
) -> String {
    let mut message = format!("Стратегия «{strategy}» не запустилась: winws.exe завершился сразу после старта.");
    if let Some(state) = crate::win32::service_state("zapret").ok().flatten() {
        message.push_str(&format!(" Состояние службы Zapret: {state}."));
    }

    let output = {
        let mut cmd = Command::new(winws_exe);
        #[cfg(windows)]
        cmd.creation_flags(CREATE_NO_WINDOW);
        cmd.args(split_command_line(args)).current_dir(base_dir).output()
    };

    match output {
        Ok(out) => {
            let code = out
                .status
                .code()
                .map(|c| c.to_string())
                .unwrap_or_else(|| "неизвестен".to_string());
            let text = collect_winws_output(&out.stdout, &out.stderr);
            message.push_str(&format!(" Код выхода: {code}."));
            if !text.is_empty() {
                message.push_str(" Вывод winws.exe: ");
                message.push_str(&text);
            } else {
                message.push_str(" winws.exe ничего не вывел: чаще всего это отсутствующий или не подписанный bin\\WinDivert64.sys, либо ошибка в аргументах стратегии.");
            }
        }
        Err(e) => {
            message.push_str(&format!(" Не удалось запустить winws.exe для проверки: {e}."));
        }
    }

    // The service log and the driver state answer the two remaining cases.
    if let Some(driver) = crate::win32::service_state("WinDivert").ok().flatten() {
        message.push_str(&format!(" Драйвер WinDivert: состояние {driver}."));
    } else {
        message.push_str(" Драйвер WinDivert не зарегистрирован: установите пакет заново (bin\\WinDivert64.sys).");
    }
    if let Some(event) = recent_windivert_log() {
        message.push_str(&format!(" Журнал Windows: {event}"));
    }
    message
}

/// Splits a `winws.exe` argument string the way the Windows command line parser does.
///
/// Quotes are removed and their content kept together, so a path with a space stays one argument;
/// this is what the service itself receives, so the manual run reproduces it exactly.
fn split_command_line(args: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut in_quote = false;
    let mut started = false;
    for ch in args.chars() {
        match ch {
            '"' => {
                in_quote = !in_quote;
                started = true;
            }
            c if c.is_whitespace() && !in_quote => {
                if started || !current.is_empty() {
                    out.push(std::mem::take(&mut current));
                    started = false;
                }
            }
            c => {
                current.push(c);
                started = true;
            }
        }
    }
    if started || !current.is_empty() {
        out.push(current);
    }
    out
}

/// Takes the last few lines of `winws.exe` output: the error is at the end, the banner at the start.
fn collect_winws_output(stdout: &[u8], stderr: &[u8]) -> String {
    let mut lines: Vec<String> = String::from_utf8_lossy(stdout)
        .lines()
        .chain(String::from_utf8_lossy(stderr).lines())
        .map(|line| line.trim().to_string())
        .filter(|line| !line.is_empty())
        .collect();
    while lines.len() > 6 {
        lines.remove(0);
    }
    let joined = lines.join(" | ");
    if joined.chars().count() > 600 {
        joined.chars().take(600).collect()
    } else {
        joined
    }
}

/// Reads the newest "Application" log record about WinDivert or winws.
///
/// The service itself discards the child's output, but WinDivert reports its own failures to the
/// Windows event log (unsigned driver, blocked by policy, service start failure). That message is
/// usually the whole answer to "the strategy does not start", and it survives the process.
fn recent_windivert_log() -> Option<String> {
    let mut cmd = Command::new("powershell");
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    let out = cmd
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "$e = Get-WinEvent -FilterHashtable @{LogName='Application'; StartTime=(Get-Date).AddMinutes(-10)} -ErrorAction SilentlyContinue | Where-Object { $_.ProviderName -like '*WinDivert*' -or $_.Message -like '*WinDivert*' -or $_.Message -like '*winws*' } | Select-Object -First 1; if ($e) { Write-Output ($e.TimeCreated.ToString('HH:mm:ss') + ' ' + ($e.Message -replace '\\s+', ' ')) }",
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if text.is_empty() {
        return None;
    }
    Some(if text.chars().count() > 400 {
        text.chars().take(400).collect()
    } else {
        text
    })
}

/// Preset flags that make `winws` refuse to start.
///
/// `--dpi-desync-fake-tls=^!` in the `FAKE TLS AUTO` presets means "send an empty fake". The caret
/// is part of the value, not a line continuation, so any preprocessing that treats `^` as a line
/// break turns the argument into `--dpi-desync-fake-tls=` plus a stray `!`, and `winws.exe` exits
/// immediately: the service never reaches RUNNING. That is the whole "TLS AUTO does not start"
/// symptom, and it explains why every FAKE TLS AUTO preset failed while ALT11 worked.
///
/// Returns a plain-words explanation, or `None` when the arguments look usable.
pub fn startup_risk_of_args(args: &str) -> Option<String> {
    let mut problems: Vec<&str> = Vec::new();
    // An option that lost its value, optionally followed by the orphaned token.
    if args.contains("--dpi-desync-fake-tls= ") || args.ends_with("--dpi-desync-fake-tls=") {
        problems.push("потеряно значение --dpi-desync-fake-tls");
    }
    if args.split_whitespace().any(|token| token == "!") {
        problems.push("лишний токен «!» в аргументах");
    }
    if problems.is_empty() {
        None
    } else {
        Some(problems.join(", "))
    }
}

/// Short, human answer for the panel and the console.
pub fn startup_risk_hint(problems: &str) -> String {
    format!(
        "Аргументы стратегии выглядят повреждёнными ({problems}): winws.exe не запустится, и служба \
         Zapret останется остановленной. Выберите стратегию заново или обновите версию, где значение \
         «^!» сохраняется."
    )
}

/// Explains *why* a strategy did not start, instead of only saying that it did not.
///
/// The service gives no output of its own: `winws.exe` starts as a child, prints why it refuses the
/// arguments, and exits; the SCM only records a stop with an error code. Running the same command
/// once by hand turns that silence into the actual message (a missing `WinDivert64.sys`, an
/// unparsable `--filter`, an unknown `--dpi-desync` value, a locked fake blob) plus the exit code.
fn strategy_failure_message(
    base_dir: &Path,
    strategy: &str,
    winws_exe: &Path,
    args: &str,
) -> String {
    let mut message = format!("Стратегия «{strategy}» не запустилась: winws.exe завершился сразу после старта.");
    if let Some(state) = crate::win32::service_state("zapret").ok().flatten() {
        message.push_str(&format!(" Состояние службы Zapret: {state}."));
    }

    let output = {
        let mut cmd = Command::new(winws_exe);
        #[cfg(windows)]
        cmd.creation_flags(CREATE_NO_WINDOW);
        cmd.args(split_command_line(args)).current_dir(base_dir).output()
    };

    match output {
        Ok(out) => {
            let code = out
                .status
                .code()
                .map(|c| c.to_string())
                .unwrap_or_else(|| "неизвестен".to_string());
            let text = collect_winws_output(&out.stdout, &out.stderr);
            message.push_str(&format!(" Код выхода: {code}."));
            if !text.is_empty() {
                message.push_str(" Вывод winws.exe: ");
                message.push_str(&text);
            } else {
                message.push_str(" winws.exe ничего не вывел: чаще всего это отсутствующий или не подписанный bin\\WinDivert64.sys, либо ошибка в аргументах стратегии.");
            }
        }
        Err(e) => {
            message.push_str(&format!(" Не удалось запустить winws.exe для проверки: {e}."));
        }
    }

    // The service log and the driver state answer the two remaining cases.
    if let Some(driver) = crate::win32::service_state("WinDivert").ok().flatten() {
        message.push_str(&format!(" Драйвер WinDivert: состояние {driver}."));
    } else {
        message.push_str(" Драйвер WinDivert не зарегистрирован: установите пакет заново (bin\\WinDivert64.sys).");
    }
    if let Some(event) = recent_windivert_log() {
        message.push_str(&format!(" Журнал Windows: {event}"));
    }
    message
}

/// Splits a `winws.exe` argument string the way the Windows command line parser does.
///
/// Quotes are removed and their content kept together, so a path with a space stays one argument;
/// this is what the service itself receives, so the manual run reproduces it exactly.
fn split_command_line(args: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut in_quote = false;
    let mut started = false;
    for ch in args.chars() {
        match ch {
            '"' => {
                in_quote = !in_quote;
                started = true;
            }
            c if c.is_whitespace() && !in_quote => {
                if started || !current.is_empty() {
                    out.push(std::mem::take(&mut current));
                    started = false;
                }
            }
            c => {
                current.push(c);
                started = true;
            }
        }
    }
    if started || !current.is_empty() {
        out.push(current);
    }
    out
}

/// Takes the last few lines of `winws.exe` output: the error is at the end, the banner at the start.
fn collect_winws_output(stdout: &[u8], stderr: &[u8]) -> String {
    let mut lines: Vec<String> = String::from_utf8_lossy(stdout)
        .lines()
        .chain(String::from_utf8_lossy(stderr).lines())
        .map(|line| line.trim().to_string())
        .filter(|line| !line.is_empty())
        .collect();
    while lines.len() > 6 {
        lines.remove(0);
    }
    let joined = lines.join(" | ");
    if joined.chars().count() > 600 {
        joined.chars().take(600).collect()
    } else {
        joined
    }
}

/// Reads the newest "Application" log record about WinDivert or winws.
///
/// The service itself discards the child's output, but WinDivert reports its own failures to the
/// Windows event log (unsigned driver, blocked by policy, service start failure). That message is
/// usually the whole answer to "the strategy does not start", and it survives the process.
fn recent_windivert_log() -> Option<String> {
    let mut cmd = Command::new("powershell");
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    let out = cmd
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "$e = Get-WinEvent -FilterHashtable @{LogName='Application'; StartTime=(Get-Date).AddMinutes(-10)} -ErrorAction SilentlyContinue | Where-Object { $_.ProviderName -like '*WinDivert*' -or $_.Message -like '*WinDivert*' -or $_.Message -like '*winws*' } | Select-Object -First 1; if ($e) { Write-Output ($e.TimeCreated.ToString('HH:mm:ss') + ' ' + ($e.Message -replace '\\s+', ' ')) }",
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if text.is_empty() {
        return None;
    }
    Some(if text.chars().count() > 400 {
        text.chars().take(400).collect()
    } else {
        text
    })
}

/// Preset flags that make `winws` hand the client a fake TLS handshake instead of the server's.
///
/// Why they break phones and not the PC:
///  * `--dpi-desync-fake-tls-mod=...sni=...` rewrites the injected ClientHello and, on some builds,
///    the one that reaches the server - the certificate then no longer matches, and iOS/Safari
///    reports "connection is not private" / `ERR_SSL_PROTOCOL_ERROR` while YouTube (a different
///    profile/chain) keeps working;
///  * `--dpi-desync-fooling=badseq` sends a deliberately wrong sequence number; the client stack
///    tolerates it, a phone's does not always.
///
/// Returns the reason in plain words, or `None` when the preset only splits/fakes in a way that
/// leaves the real handshake intact (ALT11, ALT12's `fake-tls-mod=none`, ALT2, ALT13...).
pub fn tls_risk_of_args(args: &str) -> Option<String> {
    let mut reasons: Vec<&str> = Vec::new();
    if args.contains("fake-tls-mod=") {
        let has_none_only = args
            .match_indices("fake-tls-mod=")
            .all(|(idx, _)| args[idx + "fake-tls-mod=".len()..].starts_with("none"));
        if !has_none_only {
            reasons.push("подмена ClientHello (fake-tls-mod)");
        }
    }
    if args.contains("fooling=badseq") {
        reasons.push("фальшивый номер последовательности (badseq)");
    }
    if args.contains("dpi-desync=multidisorder") {
        reasons.push("переупорядочивание пакетов (multidisorder)");
    }
    if reasons.is_empty() {
        None
    } else {
        Some(reasons.join(", "))
    }
}

/// Short, human answer for the panel and the console.
pub fn tls_risk_hint(reasons: &str) -> String {
    format!(
        "Стратегия может ломать TLS на телефонах и ТВ: {reasons}. На ПК и YouTube это обычно не видно, \
         а на iPhone появляется ERR_SSL_PROTOCOL_ERROR. Если сайт не открывается на телефоне — выберите \
         стратегию без «FAKE TLS AUTO», например ALT11."
    )
}

/// Applies `settings` and installs/restarts the `zapret` Windows service with the selected strategy.
pub fn apply_zapret_service(base_dir: &Path, settings: &mut ZapretSettings) -> Result<String, String> {
    if !cfg!(windows) {
        return Err("Управление системной службой Zapret доступно только в ОС Windows.".to_string());
    }
    if !menu::is_admin() {
        return Err("Требуются права Администратора (запустите шлюз от имени Администратора).".to_string());
    }

    let strategies = menu::discover_zapret_strategies(base_dir);
    if strategies.is_empty() {
        return Err("В папке presets не найдено ни одного .bat файла стратегии.".to_string());
    }

    let (_, current_reg_strat) = menu::get_zapret_service_status();
    let target_query = if !settings.selected_strategy.trim().is_empty() {
        settings.selected_strategy.trim().to_string()
    } else if !current_reg_strat.trim().is_empty() {
        current_reg_strat.trim().to_string()
    } else {
        strategies[0].0.clone()
    };

    let clean_low = target_query.to_lowercase();
    let matched = strategies
        .iter()
        .find(|(name, _)| {
            let n = name.to_lowercase();
            n == clean_low || n == format!("general ({clean_low})")
        })
        .ok_or_else(|| format!("Стратегия '{target_query}' не найдена в папке presets."))?;

    let selected_name = matched.0.clone();
    let selected_bat = matched.1.clone();
    settings.selected_strategy = selected_name.clone();
    settings.save(base_dir)?;

    let winws_exe = [
        base_dir.join("bin").join("winws.exe"),
        base_dir.join("winws.exe"),
    ]
    .into_iter()
    .find(|p| p.exists())
    .ok_or_else(|| "Исполняемый файл bin\\winws.exe не найден.".to_string())?;

    let bin_dir = winws_exe.parent().unwrap_or(base_dir);
    let lists_dir = base_dir.join("lists");
    if !lists_dir.is_dir() {
        return Err(format!("Папка списков не найдена: {}", lists_dir.display()));
    }

    let parsed_args = build_strategy_args_with_settings(
        base_dir,
        &selected_bat,
        bin_dir,
        &lists_dir,
        settings,
    )
    .ok_or_else(|| format!("Не удалось разобрать параметры запуска из '{}'.", selected_name))?;

    if parsed_args.contains("--dpi-desync-fooling=ts") {
        let _ = enable_tcp_timestamps();
    }
    // Reported, not refused: the preset is the user's choice, but the consequence must be visible
    // before they spend an evening debugging a phone.
    if settings.warn_on_tls_risky_strategy {
        if let Some(problems) = startup_risk_of_args(&parsed_args) {
            eprintln!("[!] {}", startup_risk_hint(&problems));
        }
        if let Some(reasons) = tls_risk_of_args(&parsed_args) {
            eprintln!("[!] {}", tls_risk_hint(&reasons));
        }
    }

    let full_bin_path = format!("\"{}\" {}", winws_exe.to_string_lossy(), parsed_args);

    // The WinDivert driver is left in place: the next winws.exe reuses it.
    if !menu::stop_zapret_service_only() {
        return Err("Не удалось остановить текущую службу Zapret перед перенастройкой.".to_string());
    }
    if !win32::configure_zapret_service(&full_bin_path) {
        return Err("Не удалось обновить конфигурацию службы Zapret в SCM.".to_string());
    }

    #[cfg(windows)]
    {
        let _ = win32::reg_set_sz(
            win32::HKEY_LOCAL_MACHINE,
            r"System\CurrentControlSet\Services\zapret",
            "zapret-discord-youtube",
            &selected_name,
        );
        let mut sc = Command::new("sc");
        sc.creation_flags(CREATE_NO_WINDOW);
        let _ = sc
            .args([
                "failure",
                "zapret",
                "reset=",
                "86400",
                "actions=",
                "restart/2000/restart/5000//",
            ])
            .output();
    }

    if !win32::service_start("zapret") {
        return Err("Не удалось запустить службу Zapret. Проверьте драйвер WinDivert.".to_string());
    }

    // The failure this catches matters: with a wrong argument file the service accepts the start and
    // immediately stops, and then the panel shows a red dot with nothing explaining why.
    if !win32::service_wait_running("zapret", Duration::from_secs(12))
        && !win32::is_process_running("winws.exe")
    {
        return Err(strategy_failure_message(
            base_dir,
            &selected_name,
            &winws_exe,
            &parsed_args,
        ));
    }

    Ok(selected_name)
}

#[derive(Debug, Clone, Serialize)]
pub struct FakeBlobInfo {
    pub filename: String,
    pub size: u64,
    pub sha256_short: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ActiveFakesStatus {
    pub available: Vec<FakeBlobInfo>,
    pub active_discord_udp: Option<String>,
    pub active_game_udp: Option<String>,
}

fn file_sha256_hex(path: &Path) -> Option<String> {
    let bytes = std::fs::read(path).ok()?;
    let digest = Sha256::digest(&bytes);
    Some(hex::encode(digest))
}

/// Lists `.bin` payload templates in `bin/` and matches `ACTIVE_DISCORD_UDP.bin` / `ACTIVE_GAME_UDP.bin` by SHA-256.
pub fn inspect_active_fakes(base_dir: &Path) -> ActiveFakesStatus {
    let bin_dir = base_dir.join("bin");
    let discord_hash = file_sha256_hex(&bin_dir.join("ACTIVE_DISCORD_UDP.bin"));
    let game_hash = file_sha256_hex(&bin_dir.join("ACTIVE_GAME_UDP.bin"));

    let mut available = Vec::new();
    let mut active_discord_udp = None;
    let mut active_game_udp = None;

    if let Ok(entries) = std::fs::read_dir(&bin_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()).map(|s| s.eq_ignore_ascii_case("bin")) != Some(true) {
                continue;
            }
            let Some(fname) = path.file_name().and_then(|s| s.to_str()).map(|s| s.to_string()) else {
                continue;
            };
            let upper = fname.to_ascii_uppercase();
            if upper.starts_with("ACTIVE_") {
                continue;
            }
            let Ok(meta) = entry.metadata() else { continue };
            let Some(full_hash) = file_sha256_hex(&path) else { continue };
            if discord_hash.as_deref() == Some(full_hash.as_str()) {
                active_discord_udp = Some(fname.clone());
            }
            if game_hash.as_deref() == Some(full_hash.as_str()) {
                active_game_udp = Some(fname.clone());
            }
            available.push(FakeBlobInfo {
                filename: fname,
                size: meta.len(),
                sha256_short: full_hash.chars().take(12).collect(),
            });
        }
    }

    available.sort_by(|a, b| a.filename.to_lowercase().cmp(&b.filename.to_lowercase()));
    ActiveFakesStatus {
        available,
        active_discord_udp,
        active_game_udp,
    }
}

fn copy_candidate_fake(bin_dir: &Path, source_name: &str, target_active: &str) -> Result<(), String> {
    let trimmed = source_name.trim();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
        || !trimmed.to_ascii_lowercase().ends_with(".bin")
        || trimmed.to_ascii_uppercase().starts_with("ACTIVE_")
    {
        return Err(format!("Некорректное имя .bin файла: '{trimmed}'"));
    }
    let src = bin_dir.join(trimmed);
    if !src.is_file() {
        return Err(format!("Файл шаблона '{}' не найден в папке bin.", trimmed));
    }
    let dst = bin_dir.join(target_active);
    std::fs::copy(&src, &dst)
        .map(|_| ())
        .map_err(|e| format!("Не удалось обновить {target_active}: {e}"))
}

/// Replaces `ACTIVE_DISCORD_UDP.bin` and/or `ACTIVE_GAME_UDP.bin` from chosen templates in `bin/`.
pub fn update_active_fakes(
    base_dir: &Path,
    discord_bin: Option<&str>,
    game_bin: Option<&str>,
) -> Result<ActiveFakesStatus, String> {
    let bin_dir = base_dir.join("bin");
    if !bin_dir.is_dir() {
        return Err("Папка bin не найдена.".to_string());
    }
    if let Some(d) = discord_bin.filter(|s| !s.trim().is_empty()) {
        copy_candidate_fake(&bin_dir, d, "ACTIVE_DISCORD_UDP.bin")?;
    }
    if let Some(g) = game_bin.filter(|s| !s.trim().is_empty()) {
        copy_candidate_fake(&bin_dir, g, "ACTIVE_GAME_UDP.bin")?;
    }
    Ok(inspect_active_fakes(base_dir))
}

#[derive(Debug, Clone, Serialize)]
pub struct DiagnosticItem {
    pub id: String,
    pub title: String,
    pub level: String, // "ok" | "warn" | "error"
    pub detail: String,
}

/// State of one inbound firewall rule, read as flags instead of localized text.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct InboundRuleState {
    pub name: String,
    pub port: String,
    pub exists: bool,
    pub allows_inbound: bool,
    pub allows_tcp: bool,
    pub network_private: bool,
    pub network_public: bool,
    pub network_domain: bool,
}

impl InboundRuleState {
    /// A rule only helps a phone when it allows TCP inbound on at least one LAN profile.
    pub fn effective(&self) -> bool {
        self.exists && self.allows_inbound && self.allows_tcp && (self.network_private || self.network_public)
    }

    fn usable_on_public(&self) -> bool {
        self.effective() && self.network_public
    }
}

/// All states together, so the caller can tell "no rule" from "rule blocked on a public network".
#[derive(Debug, Clone, Default)]
pub struct InboundRulesState {
    pub rules: Vec<InboundRuleState>,
}

impl InboundRulesState {
    pub fn all_ok(&self) -> bool {
        !self.rules.is_empty() && self.rules.iter().all(InboundRuleState::usable_on_public)
    }

    pub fn any_missing(&self) -> bool {
        self.rules.iter().filter(|rule| !rule.exists).count() > 0
    }

    /// Explains the state in terms a user can act on.
    pub fn describe(&self, pac_url: &str) -> String {
        if self.rules.is_empty() {
            return "Правила брандмауэра не проверены.".into();
        }
        if self.all_ok() {
            return format!(
                "Правила для 8080/1080/1443 есть и действуют для частного и общедоступного профиля. Проверьте с телефона: {pac_url} должен открываться."
            );
        }
        let private_only: Vec<&str> = self
            .rules
            .iter()
            .filter(|rule| rule.effective() && !rule.network_public)
            .map(|rule| rule.port.as_str())
            .collect();
        let missing: Vec<&str> = self
            .rules
            .iter()
            .filter(|rule| !rule.exists)
            .map(|rule| rule.port.as_str())
            .collect();
        if !private_only.is_empty() && missing.is_empty() {
            return format!(
                "Правила для портов {} есть, но действуют только для «частной» сети. Если Windows считает Wi-Fi общедоступной, телефон блокируется — нажмите «Открыть порты».",
                private_only.join(", ")
            );
        }
        if !missing.is_empty() {
            return format!(
                "Нет правил брандмауэра для портов {}. Нажмите «Открыть порты» (или ZapretTVBridge.exe --firewall), иначе телефон не увидит шлюз.",
                missing.join(", ")
            );
        }
        "Правила брандмауэра есть, но не пропускают входящие TCP-подключения. Пересоздайте их: «Открыть порты».".into()
    }
}

/// Parses `netsh advfirewall firewall show rule name=... verbose` output.
///
/// The output is localized, so the parser keys on the VALUE ("Inbound", "Allow", "TCP",
/// "Private") rather than on the field names. Reading only for the words "Public" or
/// "Общедоступ" - as an earlier version did - mixes up profiles and produces false alarms.
pub fn parse_inbound_rule(output: &str, name: &str, port: &str) -> InboundRuleState {
    let _ = port;
    let mut state = InboundRuleState {
        name: name.to_string(),
        port: port.to_string(),
        ..Default::default()
    };
    for line in output.lines() {
        let Some((_, value)) = line.split_once(':') else {
            continue;
        };
        for token in value.split(',') {
            let token = token.trim();
            if token.eq_ignore_ascii_case("inbound") || token == "Входящее" {
                state.allows_inbound = true;
            } else if token.eq_ignore_ascii_case("allow") || token == "Разрешить" {
                // netsh prints "Allow" alone or together with the profiles.
                state.allows_inbound = true;
            } else if token.eq_ignore_ascii_case("tcp") {
                state.allows_tcp = true;
            } else if token.eq_ignore_ascii_case("yes") || token == "Да" {
                state.exists = true;
            } else if token.eq_ignore_ascii_case("private") || token == "Частный" {
                state.network_private = true;
            } else if token.eq_ignore_ascii_case("public") || token == "Общедоступный" {
                state.network_public = true;
            } else if token.eq_ignore_ascii_case("domain") || token == "Домен" {
                state.network_domain = true;
            }
        }
    }
    // Presence is proven by the flags netsh prints for a real rule ("Enabled: Yes", profiles);
    // the error text for a missing rule also contains the rule name and port, so the port must
    // never be used as evidence.
    if state.network_private || state.network_public || state.network_domain {
        state.exists = true;
    }
    state
}

/// Reads the three gateway rules from the firewall.
pub fn inspect_inbound_rules() -> InboundRulesState {
    let mut rules = Vec::new();
    for (name, port) in [
        ("Zapret TV Bridge (8080)", "8080"),
        ("Zapret TV Bridge SOCKS5 (1080)", "1080"),
        ("Zapret TV Bridge Telegram (1443)", "1443"),
    ] {
        let mut cmd = Command::new("netsh");
        #[cfg(windows)]
        cmd.creation_flags(CREATE_NO_WINDOW);
        let out = cmd
            .args([
                "advfirewall",
                "firewall",
                "show",
                "rule",
                &format!("name={name}"),
                "verbose",
            ])
            .output();
        let text = out
            .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
            .unwrap_or_default();
        rules.push(parse_inbound_rule(&text, name, port));
    }
    InboundRulesState { rules }
}

/// Builds an Apple `.mobileconfig` that makes iOS use the gateway PAC.
///
/// The natural payload for "everything through our proxy" is `com.apple.proxy.http.global`, but
/// Apple allows it **only on supervised devices**: on a phone bought at a shop the install fails with
/// "этот профиль может быть установлен только на контролируемое устройство". A Wi-Fi payload, on
/// the other hand, installs by hand on any device, so it carries the per-network proxy (PAC URL)
/// and, when the user gives them, the Wi-Fi name and password.
pub fn apple_wifi_proxy_profile(
    pac_url: &str,
    wifi_ssid: Option<&str>,
    wifi_password: Option<&str>,
) -> String {
    let escaped = |value: &str| {
        value
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
    };
    let pac_url = escaped(pac_url);
    let password = wifi_password.map(escaped).unwrap_or_default();
    // `SSID_STR` is what makes the payload a network: without it iOS refuses the profile (an
    // `DomainName` is the only substitute and it does not describe a home network). `Any` matches
    // WPA/WPA2/WPA3 without pinning a cipher, and the password is only there so the profile can
    // join the network by itself.
    let ssid = ssid_for_profile(wifi_ssid);
    let password_keys = if password.is_empty() {
        String::new()
    } else {
        format!("            <key>Password</key>\n            <string>{password}</string>\n")
    };
    let wifi_keys = format!(
        r#"            <key>AutoJoin</key>
            <true/>
            <key>EncryptionType</key>
            <string>Any</string>
{password_keys}            <key>ProxyType</key>
            <string>Auto</string>
            <key>ProxyPACURL</key>
            <string>{pac_url}</string>
            <key>ProxyPACFallbackAllowed</key>
            <true/>
            <key>SSID_STR</key>
            <string>{ssid}</string>
"#
    );
    let (root_uuid, root_identifier) = profile_identity(&pac_url);
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>PayloadContent</key>
    <array>
        <dict>
{wifi_keys}            <key>PayloadDescription</key>
            <string>Настройки Wi-Fi с автоматическим прокси {pac_url}</string>
            <key>PayloadDisplayName</key>
            <string>Zapret LAN Bridge — прокси в Wi-Fi</string>
            <key>PayloadIdentifier</key>
            <string>{root_identifier}.wifi</string>
            <key>PayloadType</key>
            <string>com.apple.wifi.managed</string>
            <key>PayloadUUID</key>
            <string>{root_uuid}</string>
            <key>PayloadVersion</key>
            <integer>1</integer>
        </dict>
    </array>
    <key>PayloadDescription</key>
    <string>Прописывает в настройки Wi-Fi автоматический прокси через шлюз. Работает на обычном iPhone, без управления устройством.</string>
    <key>PayloadDisplayName</key>
    <string>Zapret LAN Bridge (PAC {pac_url})</string>
    <key>PayloadIdentifier</key>
    <string>{root_identifier}</string>
    <key>PayloadOrganization</key>
    <string>Zapret LAN Bridge</string>
    <key>PayloadRemovalDisallowed</key>
    <false/>
    <key>PayloadType</key>
    <string>Configuration</string>
    <key>PayloadUUID</key>
    <string>{root_uuid}</string>
    <key>PayloadVersion</key>
    <integer>1</integer>
</dict>
</plist>
"#
    )
}

/// The Wi-Fi network this machine is connected to, if any (`netsh wlan show interfaces`).
///
/// Used as the default name for an iOS profile: the gateway is usually on the same Wi-Fi the phone
/// uses, so the profile can be valid even before the user types anything.
pub fn current_wifi_ssid() -> Option<String> {
    if !cfg!(windows) {
        return None;
    }
    let mut cmd = Command::new("netsh");
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    let out = cmd.args(["wlan", "show", "interfaces"]).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        // Localised Windows: "SSID" (English) or "SSID" again in the Russian build, but the field
        // name never starts with "BSSID", which describes the access point instead.
        let trimmed = line.trim();
        let lower = trimmed.to_lowercase();
        if lower.starts_with("bssid") {
            continue;
        }
        if let Some((_, value)) = trimmed.split_once(':') {
            if lower.starts_with("ssid") {
                let value = value.trim();
                if !value.is_empty() {
                    return Some(value.to_string());
                }
            }
        }
    }
    None
}

/// The network name a profile must carry to be valid.
///
/// iOS rejects a Wi-Fi payload without `SSID_STR`, so a blank value would produce a file that fails
/// during install. Callers must have a name; when they do not, the gateway's own Wi-Fi network is
/// the best guess available on the machine that serves the profile.
fn ssid_for_profile(ssid: Option<&str>) -> String {
    let name = ssid.map(str::trim).filter(|value| !value.is_empty());
    let name = name
        .map(str::to_string)
        .or_else(current_wifi_ssid)
        .unwrap_or_else(|| "Wi-Fi".to_string());
    name.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Deterministic profile identity (UUID v4 shaped), so reinstalling **updates** the profile instead
/// of adding a second one that fights with the first.
fn profile_identity(seed: &str) -> (String, String) {
    let digest = Sha256::digest(seed.as_bytes());
    let hexed = hex::encode(&digest[..16]);
    let uuid = format!(
        "{}-{}-{}-{}-{}",
        &hexed[0..8],
        &hexed[8..12],
        &hexed[12..16],
        &hexed[16..20],
        &hexed[20..32]
    );
    (uuid, format!("lan.zapret.bridge.wifi.{}", &hexed[16..28]))
}

/// Runs non-destructive system & conflict diagnostics inspired by Flowseal `service.bat` (up to `2.0.0`).
pub fn run_system_diagnostics(base_dir: &Path) -> Vec<DiagnosticItem> {
    let mut items = Vec::new();

    if !cfg!(windows) {
        items.push(DiagnosticItem {
            id: "os".into(),
            title: "Среда выполнения".into(),
            level: "warn".into(),
            detail: "Диагностика служб Windows и WinDivert работает в полном объёме только на ОС Windows.".into(),
        });
        return items;
    }

    // 1. Admin privileges
    let admin = menu::is_admin();
    items.push(DiagnosticItem {
        id: "admin".into(),
        title: "Права Администратора".into(),
        level: if admin { "ok".into() } else { "warn".into() },
        detail: if admin {
            "Процесс запущен с правами Администратора (управление службой Zapret доступно).".into()
        } else {
            "Шлюз запущен без прав Администратора. Чтение статуса работает, но переустановка службы потребует перезапуска от имени Администратора.".into()
        },
    });

    // 2. Base Filtering Engine (BFE)
    let bfe_running = matches!(win32::service_state("BFE"), Ok(Some(4)));
    items.push(DiagnosticItem {
        id: "bfe".into(),
        title: "Служба фильтрации BFE".into(),
        level: if bfe_running { "ok".into() } else { "error".into() },
        detail: if bfe_running {
            "Служба Base Filtering Engine активна (RUNNING).".into()
        } else {
            "Служба BFE не запущена! Без неё драйвер WinDivert и служба Zapret работать не смогут.".into()
        },
    });

    // 3. TCP Timestamps
    match check_tcp_timestamps_enabled() {
        Some(true) => items.push(DiagnosticItem {
            id: "tcp_timestamps".into(),
            title: "TCP Timestamps".into(),
            level: "ok".into(),
            detail: "Глобальные метки времени TCP включены (совместимо со всеми стратегиями).".into(),
        }),
        Some(false) => items.push(DiagnosticItem {
            id: "tcp_timestamps".into(),
            title: "TCP Timestamps".into(),
            level: "warn".into(),
            detail: "TCP timestamps отключены в Windows. Нажмите «Включить TCP Timestamps» для корректной работы стратегий с параметром ts.".into(),
        }),
        None => {}
    }

    // 4. AdGuard conflict
    let adguard = win32::is_process_running("AdguardSvc.exe");
    items.push(DiagnosticItem {
        id: "adguard".into(),
        title: "Проверка AdGuard".into(),
        level: if adguard { "warn".into() } else { "ok".into() },
        detail: if adguard {
            "Обнаружен процесс AdguardSvc.exe. Сетевой драйвер AdGuard может конфликтовать с голосовыми каналами Discord и QUIC.".into()
        } else {
            "Конфликтующий процесс AdGuard не обнаружен.".into()
        },
    });

    // 5. Competing WinDivert / DPI / VPN services (`GoodbyeDPI`, `HappService`, etc.)
    let competing = [
        ("GoodbyeDPI", "GoodbyeDPI"),
        ("discordfix_zapret", "discordfix_zapret"),
        ("winws1", "winws1"),
        ("winws2", "winws2"),
        ("HappService", "VPN HappService"),
        ("TracSrvWrapper", "Check Point TracSrvWrapper"),
        ("EPWD", "Check Point EPWD"),
    ];
    let mut active_conflicts = Vec::new();
    for (svc, label) in competing {
        if let Ok(Some(state)) = win32::service_state(svc) {
            if state != 1 {
                active_conflicts.push(label);
            }
        }
    }

    // Check Killer / SmartByte / Intel Connectivity via `sc query` output once.
    let mut sc = Command::new("sc");
    #[cfg(windows)]
    sc.creation_flags(CREATE_NO_WINDOW);
    if let Ok(out) = sc.arg("query").output() {
        let text = String::from_utf8_lossy(&out.stdout).to_ascii_lowercase();
        if text.contains("killer") {
            active_conflicts.push("Killer Network Service");
        }
        if text.contains("smartbyte") {
            active_conflicts.push("SmartByte Network Service");
        }
        if text.contains("intel") && text.contains("connectivity") {
            active_conflicts.push("Intel Connectivity Network Service");
        }
        if text.contains("happservice") && !active_conflicts.contains(&"VPN HappService") {
            active_conflicts.push("VPN HappService");
        }
    }

    items.push(DiagnosticItem {
        id: "conflicts".into(),
        title: "Конфликтующие сетевые службы".into(),
        level: if active_conflicts.is_empty() {
            "ok".into()
        } else {
            "error".into()
        },
        detail: if active_conflicts.is_empty() {
            "Конфликтующих служб (Killer, SmartByte, Intel Connectivity, Check Point, HappService, GoodbyeDPI) не найдено.".into()
        } else {
            format!(
                "Обнаружены активные службы, способные перехватывать трафик WinDivert: {}.",
                active_conflicts.join(", ")
            )
        },
    });

    // 6. OneDrive path warning
    let path_low = base_dir.to_string_lossy().to_ascii_lowercase();
    if path_low.contains("onedrive") {
        items.push(DiagnosticItem {
            id: "onedrive".into(),
            title: "Расположение папки".into(),
            level: "warn".into(),
            detail: "Папка программы находится внутри каталога OneDrive — облачная синхронизация может блокировать файлы драйвера и списков.".into(),
        });
    }

    // 7. Hosts file check for stale hardcoded YouTube entries
    if let Ok(windir) = std::env::var("WINDIR") {
        let hosts_path = PathBuf::from(windir).join(r"System32\drivers\etc\hosts");
        if let Ok(hosts_raw) = std::fs::read_to_string(&hosts_path) {
            let has_yt = hosts_raw.lines().any(|line| {
                let t = line.trim();
                !t.starts_with('#')
                    && (t.to_ascii_lowercase().contains("youtube.com")
                        || t.to_ascii_lowercase().contains("googlevideo.com")
                        || t.to_ascii_lowercase().contains("youtu.be"))
            });
            if has_yt {
                items.push(DiagnosticItem {
                    id: "hosts_yt".into(),
                    title: "Файл Windows hosts (YouTube)".into(),
                    level: "warn".into(),
                    detail: "В файле hosts найдены ручные записи для youtube.com / googlevideo.com — устаревшие IP часто мешают загрузке видео.".into(),
                });
            }
        }
    }

    // 8. What a LAN device actually gets: the PAC must be reachable and the proxy must connect.
    let lan_ip = crate::pac::get_local_ip();
    let pac_url = format!("http://{lan_ip}:8080/proxy.pac");
    let pac_ok = TcpStream::connect_timeout(
        &format!("{lan_ip}:8080")
            .parse()
            .unwrap_or_else(|_| std::net::SocketAddr::from(([192, 168, 0, 1], 8080))),
        Duration::from_millis(1200),
    )
    .is_ok();
    // Firewall: a phone on an "Общедоступная" network cannot reach the gateway at all, which is
    // what "auto and manual both fail" looks like.
    let rules = inspect_inbound_rules();
    items.push(DiagnosticItem {
        id: "lan_firewall".into(),
        title: "Доступ с телефона и телевизора".into(),
        level: if rules.all_ok() {
            "ok".into()
        } else if rules.any_missing() {
            "error".into()
        } else {
            "warn".into()
        },
        detail: rules.describe(&pac_url),
    });
    items.push(DiagnosticItem {
        id: "lan_network".into(),
        title: "Сеть, к которой подключён ПК".into(),
        level: "ok".into(),
        detail: format!(
            "Локальный адрес: {lan_ip}. Телефон должен быть в той же сети (тот же Wi-Fi), тогда шлюз виден по адресу {pac_url}. На iPhone прокси включается только вручную: Настройки → Wi-Fi → ⓘ у сети → «Настройка прокси» → «Автоматически» → {pac_url}. Профиль с сайта шлюза помогает, но Apple разрешает глобальный прокси только на управляемых устройствах."
        ),
    });
    items.push(DiagnosticItem {
        id: "lan_pac".into(),
        title: "PAC для телефона и телевизора".into(),
        level: if pac_ok { "ok".into() } else { "error".into() },
        detail: if pac_ok {
            format!(
                "Шлюз отвечает на LAN-адресе, PAC доступен по {pac_url}. Если телефон его не получает, проверьте, что он в той же сети и не в режиме «только мобильные данные»."
            )
        } else {
            format!(
                "Порт 8080 не отвечает на {lan_ip}. Проверьте правило брандмауэра для частной сети: без него телефон не получит PAC и не сможет ходить через шлюз."
            )
        },
    });

    // 9. Autostart: without it the bridge (and an enabled PC PAC) disappears after a reboot.
    let autostart = menu::is_startup_enabled();
    items.push(DiagnosticItem {
        id: "autostart".into(),
        title: "Автозапуск при входе в Windows".into(),
        level: if autostart { "ok".into() } else { "warn".into() },
        detail: if autostart {
            match menu::startup_task_last_result() {
                Some((0 | 267008, when)) => format!(
                    "Задача Планировщика Zapret_TV_Bridge найдена: шлюз стартует автоматически. Последний запуск: {when} — успешно."
                ),
                // 267011 = 0x41303, "the task has not yet run": the logon simply has not happened
                // since the task was created, which is not a failure.
                Some((267011, _)) => "Задача Zapret_TV_Bridge создана. Она выполнится при следующем входе в Windows — сейчас она ещё ни разу не запускалась.".to_string(),
                Some((code, when)) => format!(
                    "Задача Zapret_TV_Bridge есть, но последний запуск ({when}) завершился кодом {code}. Нажмите «Включить автозапуск», чтобы пересоздать задачу, и перезагрузитесь."
                ),
                None => "Задача Планировщика Zapret_TV_Bridge найдена: шлюз стартует автоматически.".into(),
            }
        } else {
            "Автозапуск не настроен: после перезагрузки шлюз не поднимется сам, и локальная панель, PAC и прокси на 8080 будут недоступны. Нажмите «Включить автозапуск».".into()
        },
    });

    items
}

#[derive(Debug, Clone, Serialize)]
pub struct ProbeTargetResult {
    pub name: String,
    pub host: String,
    pub ok: bool,
    pub status: String,
    pub latency_ms: u64,
}

/// Runs a fast proxy-isolated direct TCP + TLS + HTTP HEAD probe across key targets
/// (`TcpStream` + `native_tls` connects directly to resolved socket addresses, ignoring system HTTP/PAC proxies,
/// matching Flowseal 2.0.0's `--noproxy "*"` test isolation).
pub fn probe_connectivity_direct() -> Vec<ProbeTargetResult> {
    let https_targets: &[(&str, &str, &str)] = &[
        ("Discord Web", "discord.com", "/"),
        ("Discord Gateway", "gateway.discord.gg", "/"),
        ("Discord CDN", "cdn.discordapp.com", "/"),
        ("YouTube Web", "www.youtube.com", "/"),
        ("YouTube Short", "youtu.be", "/"),
        ("YouTube Images", "i.ytimg.com", "/"),
        ("Google Video Redirector", "redirector.googlevideo.com", "/"),
        ("Google Search", "www.google.com", "/"),
        ("Cloudflare", "www.cloudflare.com", "/"),
    ];

    let mut handles = Vec::new();
    for &(name, host, path) in https_targets {
        let name = name.to_string();
        let host = host.to_string();
        let path = path.to_string();
        handles.push(std::thread::spawn(move || probe_https_one(&name, &host, &path)));
    }

    let dns_targets: &[(&str, &str)] = &[
        ("Cloudflare DNS (TCP :443)", "1.1.1.1"),
        ("Google DNS (TCP :443)", "8.8.8.8"),
    ];
    for &(name, ip_s) in dns_targets {
        let name = name.to_string();
        let ip_s = ip_s.to_string();
        handles.push(std::thread::spawn(move || probe_tcp_ip(&name, &ip_s, 443)));
    }

    let mut results = Vec::with_capacity(handles.len());
    for h in handles {
        if let Ok(r) = h.join() {
            results.push(r);
        }
    }
    results
}

fn probe_tcp_ip(name: &str, ip_s: &str, port: u16) -> ProbeTargetResult {
    let started = Instant::now();
    let Ok(ip) = ip_s.parse::<IpAddr>() else {
        return ProbeTargetResult {
            name: name.into(),
            host: ip_s.into(),
            ok: false,
            status: "IP parse error".into(),
            latency_ms: 0,
        };
    };
    let addr = SocketAddr::new(ip, port);
    match TcpStream::connect_timeout(&addr, Duration::from_millis(2500)) {
        Ok(_) => ProbeTargetResult {
            name: name.into(),
            host: ip_s.into(),
            ok: true,
            status: "TCP OK".into(),
            latency_ms: started.elapsed().as_millis() as u64,
        },
        Err(e) => ProbeTargetResult {
            name: name.into(),
            host: ip_s.into(),
            ok: false,
            status: format!("Timeout / {e}"),
            latency_ms: started.elapsed().as_millis() as u64,
        },
    }
}

#[cfg(test)]
mod firewall_rule_tests {
    use super::*;

    // Real `netsh advfirewall firewall show rule name="Zapret TV Bridge (8080)" verbose` output,
    // Russian locale, rule created for the private profile only.
    const PRIVATE_ONLY: &str = r#"
Правило:
----------------------------------------------------------------------
Имя правила:                          Zapret TV Bridge (8080)
----------------------------------------------------------------------
Включено:                             Да
Направление:                          Входящее
Профили:                              Частный
Группирование:                        Нет
ЛокальныйIP:                          Любой
УдаленныйIP:                          Локальная подсеть
Протокол:                             TCP
Локальныйпорт:                        8080
---------------------------------------------------------------------
"#;

    #[test]
    fn private_only_rule_is_not_reported_as_missing() {
        // A rule that exists but omits the public profile was reported as "not found", which sent
        // the user to a page that already had the rule. The port must be read as a state.
        let state = parse_inbound_rule(PRIVATE_ONLY, "Zapret TV Bridge (8080)", "8080");
        assert!(state.exists);
        assert!(state.effective());
        assert!(!state.network_public);
        let all = InboundRulesState {
            rules: vec![state],
        };
        assert!(!all.all_ok());
        assert!(!all.any_missing());
        let text = all.describe("http://192.168.3.2:8080/proxy.pac");
        assert!(text.contains("частной"), "unexpected: {text}");
        assert!(!text.contains("Нет правил"), "unexpected: {text}");
    }

    #[test]
    fn both_profiles_are_reported_ok() {
        let both = PRIVATE_ONLY.replace("Профили:                              Частный", "Профили:                              Частный, Общедоступный");
        let state = parse_inbound_rule(&both, "Zapret TV Bridge (8080)", "8080");
        assert!(state.network_private && state.network_public && state.effective());
        let all = InboundRulesState { rules: vec![state] };
        assert!(all.all_ok());
        assert!(!all.any_missing());
    }

    #[test]
    fn missing_rule_is_reported_as_missing() {
        let error = "Правило с указанным именем не найдено: Zapret TV Bridge (8080).";
        let state = parse_inbound_rule(error, "Zapret TV Bridge (8080)", "8080");
        assert!(!state.exists);
        assert!(!state.effective());
        let all = InboundRulesState { rules: vec![state] };
        assert!(all.any_missing());
        assert!(all.describe("http://192.168.3.2:8080/proxy.pac").contains("Нет правил"));
    }
}

#[cfg(test)]
mod apple_profile_tests {
    use super::*;

    #[test]
    fn wifi_profile_is_installable_without_supervision() {
        let profile =
            apple_wifi_proxy_profile("http://192.168.3.2:8080/proxy.pac", Some("Home"), None);
        // The global HTTP proxy payload is supervised-only: on a personal iPhone the install fails
        // with "profile can only be installed on a managed device".
        assert!(!profile.contains("com.apple.proxy.http.global"));
        assert!(profile.contains("<string>com.apple.wifi.managed</string>"));
        // `SSID_STR` is mandatory: without it iOS rejects the payload with the SSID_STR error.
        assert!(profile.contains("<key>SSID_STR</key>"));
        assert!(profile.contains("<string>Home</string>"));
        assert!(profile.contains("<key>ProxyPACURL</key>"));
        assert!(profile.contains("<string>http://192.168.3.2:8080/proxy.pac</string>"));
        assert!(profile.contains("<string>Any</string>"));
        // Balanced structure, otherwise iOS silently refuses the profile.
        assert_eq!(profile.matches("<dict>").count(), profile.matches("</dict>").count());
        assert_eq!(profile.matches("<array>").count(), profile.matches("</array>").count());
        assert!(!profile.contains("127.0.0.1"));
    }

    #[test]
    fn wifi_profile_never_ships_an_empty_network_name() {
        // A blank name (or a missing one) must still produce a valid payload.
        for name in [None, Some(""), Some("   ")] {
            let profile =
                apple_wifi_proxy_profile("http://192.168.3.2:8080/proxy.pac", name, None);
            let ssid = profile
                .lines()
                .skip_while(|line| !line.contains("SSID_STR"))
                .nth(1)
                .unwrap()
                .trim();
            assert!(ssid.starts_with("<string>"), "{ssid}");
            assert_ne!(ssid, "<string></string>");
        }
    }

    #[test]
    fn wifi_profile_identity_is_stable() {
        // Reinstalling must update the existing profile instead of adding a second, conflicting one.
        let pac = "http://192.168.3.2:8080/proxy.pac";
        let once = apple_wifi_proxy_profile(pac, Some("Home"), None);
        assert_eq!(once, apple_wifi_proxy_profile(pac, Some("Home"), None));
        let uuid_line = once
            .lines()
            .skip_while(|line| !line.contains("PayloadUUID"))
            .nth(1)
            .unwrap()
            .trim();
        assert!(uuid_line.starts_with("<string>"), "{uuid_line}");
        assert_eq!(uuid_line.matches('-').count(), 4);
        // A moved gateway is a different profile.
        assert_ne!(
            once,
            apple_wifi_proxy_profile("http://192.168.3.7:8080/proxy.pac", Some("Home"), None)
        );
    }

    #[test]
    fn wifi_profile_escapes_the_network_name() {
        let profile =
            apple_wifi_proxy_profile("http://192.168.3.2:8080/proxy.pac", Some("A&B<c>"), Some("pw&1"));
        assert!(profile.contains("<string>A&amp;B&lt;c&gt;</string>"));
        assert!(profile.contains("<string>pw&amp;1</string>"));
        // No password, no empty `<string></string>` that iOS could read as a network password.
        let open = apple_wifi_proxy_profile("http://192.168.3.2:8080/proxy.pac", Some("Home"), None);
        assert!(!open.contains("<key>Password</key>"));
    }
}

/// Probes one host the way a LAN device reaches it: through the gateway's HTTP proxy.
///
/// The diagnostics run on the gateway itself, where every request works even if the phone is on a
/// direct connection, so a separate proxy path has to be exercised explicitly - this is what tells
/// "the site is broken" apart from "the phone is not using the gateway for this host".
pub fn probe_through_proxy(
    name: &str,
    host: &str,
    proxy_host: &str,
    proxy_port: u16,
) -> ProbeTargetResult {
    let started = Instant::now();
    let target = format!("{host}:443");
    let request = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
    let connect = TcpStream::connect_timeout(
        &format!("{proxy_host}:{proxy_port}")
            .parse()
            .unwrap_or_else(|_| std::net::SocketAddr::from(([127, 0, 0, 1], proxy_port))),
        Duration::from_millis(2500),
    );
    let mut stream = match connect {
        Ok(stream) => stream,
        Err(e) => {
            return ProbeTargetResult {
                name: name.into(),
                host: host.into(),
                ok: false,
                status: format!("Шлюз недоступен: {e}"),
                latency_ms: started.elapsed().as_millis() as u64,
            }
        }
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(6000)));
    if let Err(e) = stream.write_all(request.as_bytes()) {
        return ProbeTargetResult {
            name: name.into(),
            host: host.into(),
            ok: false,
            status: format!("CONNECT не отправлен: {e}"),
            latency_ms: started.elapsed().as_millis() as u64,
        };
    }
    let mut buf = [0u8; 512];
    let n = match stream.read(&mut buf) {
        Ok(n) => n,
        Err(e) => {
            return ProbeTargetResult {
                name: name.into(),
                host: host.into(),
                ok: false,
                status: format!("Нет ответа от шлюза: {e}"),
                latency_ms: started.elapsed().as_millis() as u64,
            }
        }
    };
    let head = String::from_utf8_lossy(&buf[..n]);
    let first_line = head.lines().next().unwrap_or("").trim().to_string();
    if first_line.contains(" 200") {
        ProbeTargetResult {
            name: name.into(),
            host: host.into(),
            ok: true,
            status: "CONNECT 200 — шлюз соединяется".into(),
            latency_ms: started.elapsed().as_millis() as u64,
        }
    } else {
        ProbeTargetResult {
            name: name.into(),
            host: host.into(),
            ok: false,
            status: if first_line.is_empty() {
                "Пустой ответ шлюза".into()
            } else {
                first_line
            },
            latency_ms: started.elapsed().as_millis() as u64,
        }
    }
}

fn probe_https_one(name: &str, host: &str, path: &str) -> ProbeTargetResult {
    let started = Instant::now();
    let addrs: Vec<SocketAddr> = match (host, 443u16).to_socket_addrs() {
        Ok(it) => it.collect(),
        Err(e) => {
            return ProbeTargetResult {
                name: name.into(),
                host: host.into(),
                ok: false,
                status: format!("DNS ошибка: {e}"),
                latency_ms: started.elapsed().as_millis() as u64,
            }
        }
    };

    let Some(addr) = addrs.iter().copied().find(|a| a.is_ipv4()).or_else(|| addrs.first().copied()) else {
        return ProbeTargetResult {
            name: name.into(),
            host: host.into(),
            ok: false,
            status: "DNS пустой ответ".into(),
            latency_ms: started.elapsed().as_millis() as u64,
        };
    };

    let tcp = match TcpStream::connect_timeout(&addr, Duration::from_millis(3000)) {
        Ok(s) => s,
        Err(e) => {
            return ProbeTargetResult {
                name: name.into(),
                host: host.into(),
                ok: false,
                status: format!("TCP ошибка: {e}"),
                latency_ms: started.elapsed().as_millis() as u64,
            }
        }
    };
    let _ = tcp.set_read_timeout(Some(Duration::from_millis(3200)));
    let _ = tcp.set_write_timeout(Some(Duration::from_millis(2500)));

    let connector = match native_tls::TlsConnector::new() {
        Ok(c) => c,
        Err(e) => {
            return ProbeTargetResult {
                name: name.into(),
                host: host.into(),
                ok: false,
                status: format!("TLS init: {e}"),
                latency_ms: started.elapsed().as_millis() as u64,
            }
        }
    };

    let mut tls = match connector.connect(host, tcp) {
        Ok(s) => s,
        Err(e) => {
            return ProbeTargetResult {
                name: name.into(),
                host: host.into(),
                ok: false,
                status: format!("TLS сбой: {e}"),
                latency_ms: started.elapsed().as_millis() as u64,
            }
        }
    };

    let req = format!(
        "HEAD {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n"
    );
    if let Err(e) = tls.write_all(req.as_bytes()) {
        return ProbeTargetResult {
            name: name.into(),
            host: host.into(),
            ok: false,
            status: format!("Send ошибка: {e}"),
            latency_ms: started.elapsed().as_millis() as u64,
        };
    }

    let mut buf = [0u8; 256];
    match tls.read(&mut buf) {
        Ok(n) if n > 0 => {
            let head = String::from_utf8_lossy(&buf[..n]);
            let first_line = head.lines().next().unwrap_or("TLS OK").trim();
            let code = first_line
                .split_whitespace()
                .nth(1)
                .unwrap_or("OK")
                .to_string();
            ProbeTargetResult {
                name: name.into(),
                host: host.into(),
                ok: true,
                status: format!("HTTP {code}"),
                latency_ms: started.elapsed().as_millis() as u64,
            }
        }
        Ok(_) => ProbeTargetResult {
            name: name.into(),
            host: host.into(),
            ok: false,
            status: "Пустой ответ (EOF)".into(),
            latency_ms: started.elapsed().as_millis() as u64,
        },
        Err(e) => ProbeTargetResult {
            name: name.into(),
            host: host.into(),
            ok: false,
            status: format!("Read таймаут: {e}"),
            latency_ms: started.elapsed().as_millis() as u64,
        },
    }
}

const MANAGED_HOSTS_BEGIN: &str = "# >>> ZAPRET-LAN-BRIDGE MANAGED HOSTS >>>";
const MANAGED_HOSTS_END: &str = "# <<< ZAPRET-LAN-BRIDGE MANAGED HOSTS <<<";

const MANAGED_HOSTS_ENTRIES: &[(&str, &str)] = &[
    // Discord Media & Updates
    ("162.159.138.232", "discord.com"),
    ("162.159.137.232", "updates.discord.com"),
    ("162.159.138.232", "media.discordapp.net"),
    ("162.159.138.232", "images-ext-1.discordapp.net"),
    ("162.159.138.232", "images-ext-2.discordapp.net"),
    ("162.159.138.232", "cdn.discordapp.com"),
    // Telegram Web & Desktop
    ("149.154.167.220", "my.telegram.org"),
    ("149.154.167.220", "desktop.telegram.org"),
    ("149.154.167.220", "oauth.telegram.org"),
    ("149.154.167.220", "core.telegram.org"),
    ("149.154.167.220", "telegram.org"),
    ("149.154.167.220", "t.me"),
    ("149.154.167.220", "api.telegram.org"),
    ("149.154.167.220", "web.telegram.org"),
    ("149.154.167.220", "venus.web.telegram.org"),
    ("149.154.167.220", "vesta.web.telegram.org"),
    ("149.154.167.220", "kws2.web.telegram.org"),
    ("149.154.167.220", "kws4.web.telegram.org"),
    ("149.154.167.220", "zws2.web.telegram.org"),
    ("149.154.167.220", "zws4.web.telegram.org"),
    // BattlEye CDN
    ("185.229.190.148", "cdn.battleye.com"),
    ("185.229.190.148", "battleye.becdn.net"),
];

/// Pure helper that idempotently updates the managed hosts block inside `hosts` text.
pub fn merge_managed_hosts_content(existing: &str) -> String {
    let normalized = existing.replace("\r\n", "\n");
    let mut kept_lines = Vec::new();
    let mut inside_managed = false;
    for line in normalized.lines() {
        if line.trim() == MANAGED_HOSTS_BEGIN {
            inside_managed = true;
            continue;
        }
        if line.trim() == MANAGED_HOSTS_END {
            inside_managed = false;
            continue;
        }
        if !inside_managed {
            kept_lines.push(line);
        }
    }

    while kept_lines.last().is_some_and(|l| l.trim().is_empty()) {
        kept_lines.pop();
    }

    let mut out = kept_lines.join("\r\n");
    if !out.is_empty() {
        out.push_str("\r\n\r\n");
    }
    out.push_str(MANAGED_HOSTS_BEGIN);
    out.push_str("\r\n");
    for &(ip, host) in MANAGED_HOSTS_ENTRIES {
        out.push_str(ip);
        out.push(' ');
        out.push_str(host);
        out.push_str("\r\n");
    }
    out.push_str(MANAGED_HOSTS_END);
    out.push_str("\r\n");
    out
}

/// Applies Discord + Telegram + BattlEye DNS entries to `%WINDIR%\System32\drivers\etc\hosts` and flushes DNS.
pub fn apply_windows_hosts_update() -> Result<usize, String> {
    if !cfg!(windows) {
        return Err("Обновление системного файла hosts доступно только в Windows.".to_string());
    }
    if !menu::is_admin() {
        return Err("Для записи в системный файл hosts требуются права Администратора.".to_string());
    }
    let windir = std::env::var("WINDIR").unwrap_or_else(|_| r"C:\Windows".to_string());
    let hosts_path = PathBuf::from(windir).join(r"System32\drivers\etc\hosts");
    let existing = std::fs::read_to_string(&hosts_path).unwrap_or_default();
    let updated = merge_managed_hosts_content(&existing);
    std::fs::write(&hosts_path, updated)
        .map_err(|e| format!("Не удалось записать {}: {e}", hosts_path.display()))?;

    let mut cmd = Command::new("ipconfig");
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    let _ = cmd.arg("/flushdns").output();

    Ok(MANAGED_HOSTS_ENTRIES.len())
}

/// Clears `Cache`, `Code Cache`, and `GPUCache` across Discord Stable, PTB, Canary, and Development.
pub fn clear_discord_caches() -> Result<Vec<String>, String> {
    if !cfg!(windows) {
        return Err("Очистка кэша клиента Discord доступна только в Windows.".to_string());
    }
    let appdata = std::env::var("APPDATA")
        .map_err(|_| "Переменная окружения APPDATA не найдена.".to_string())?;
    let root = PathBuf::from(appdata);

    let editions = [
        ("Discord.exe", "Discord Stable", "discord"),
        ("DiscordPTB.exe", "Discord PTB", "discordptb"),
        ("DiscordCanary.exe", "Discord Canary", "discordcanary"),
        ("DiscordDevelopment.exe", "Discord Development", "discorddevelopment"),
    ];

    let mut cleared = Vec::new();
    let mut found_any_install = false;

    for (exe, label, folder) in editions {
        let dir = root.join(folder);
        if !dir.is_dir() {
            continue;
        }
        found_any_install = true;

        if win32::is_process_running(exe) {
            let mut tk = Command::new("taskkill");
            #[cfg(windows)]
            tk.creation_flags(CREATE_NO_WINDOW);
            let _ = tk.args(["/IM", exe, "/F"]).output();
            std::thread::sleep(Duration::from_millis(350));
        }

        let mut removed_subdirs = 0usize;
        for sub in ["Cache", "Code Cache", "GPUCache"] {
            let target = dir.join(sub);
            if target.exists() && std::fs::remove_dir_all(&target).is_ok() {
                removed_subdirs += 1;
            }
        }
        cleared.push(format!("{label} (очищено разделов: {removed_subdirs})"));
    }

    if !found_any_install {
        return Err("Установленные клиенты Discord в папке %APPDATA% не обнаружены.".to_string());
    }

    Ok(cleared)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_port_spec_accepts_ranges_and_rejects_bad_inputs() {
        assert_eq!(validate_port_spec("1024-65535").unwrap(), "1024-65535");
        assert_eq!(
            validate_port_spec(" 1024-1934 , 1936-65535 , 443 ").unwrap(),
            "1024-1934,1936-65535,443"
        );
        assert_eq!(validate_port_spec("2053-2053").unwrap(), "2053");
        assert!(validate_port_spec("").is_err());
        assert!(validate_port_spec("0-100").is_err());
        assert!(validate_port_spec("5000-2000").is_err());
        assert!(validate_port_spec("70000").is_err());
        assert!(validate_port_spec("abc").is_err());
    }

    #[test]
    fn test_effective_game_ports_modes() {
        let mut s = ZapretSettings {
            selected_strategy: String::new(),
            game_filter_mode: GameFilterMode::All,
            game_tcp_ports: "1024-1934,1936-65535".into(),
            game_udp_ports: "1024-65535".into(),
            ipset_mode: IpsetMode::Loaded,
            youtube_ws_enabled: false,
            google_narrow_mode: false,
            hostlist_auto_enabled: true,
            domain_tracking_enabled: false,
            warn_on_tls_risky_strategy: true,
        };
        assert_eq!(
            s.effective_game_ports(),
            ("1024-1934,1936-65535".into(), "1024-65535".into())
        );

        s.game_filter_mode = GameFilterMode::Tcp;
        assert_eq!(
            s.effective_game_ports(),
            ("1024-1934,1936-65535".into(), "12".into())
        );

        s.game_filter_mode = GameFilterMode::Udp;
        assert_eq!(s.effective_game_ports(), ("12".into(), "1024-65535".into()));

        s.game_filter_mode = GameFilterMode::Disabled;
        assert_eq!(s.effective_game_ports(), ("12".into(), "12".into()));
    }

    #[test]
    fn risky_tls_presets_are_recognised_and_safe_ones_are_not() {
        // The exact difference the user hit: FAKE TLS AUTO broke the phone, ALT11 worked.
        let risky = "--filter-tcp=443 --dpi-desync=fake,multidisorder --dpi-desync-fooling=badseq --dpi-desync-fake-tls=0x00000000 --dpi-desync-fake-tls-mod=rnd,dupsid,sni=www.google.com";
        let reasons = tls_risk_of_args(risky).expect("FAKE TLS AUTO must be flagged");
        assert!(reasons.contains("fake-tls-mod"), "{reasons}");
        assert!(reasons.contains("badseq"), "{reasons}");

        let safe = "--filter-tcp=443 --dpi-desync=fake,multisplit --dpi-desync-split-seqovl=681 --dpi-desync-split-pos=1 --dpi-desync-fooling=ts --dpi-desync-repeats=8 --dpi-desync-fake-tls=\"bin/tls_clienthello_www_google_com.bin\"";
        assert_eq!(tls_risk_of_args(safe), None);

        // `fake-tls-mod=none` is not a rewrite, so ALT12 is fine.
        let none_mod = "--dpi-desync=fake,multisplit --dpi-desync-fake-tls-mod=none";
        assert_eq!(tls_risk_of_args(none_mod), None);
        // ...but a mixed chain with a real rewrite is not.
        assert!(tls_risk_of_args(
            "--dpi-desync-fake-tls-mod=none --dpi-desync-fake-tls-mod=dupsid"
        )
        .is_some());

        let hint = tls_risk_hint("badseq");
        assert!(hint.contains("ERR_SSL_PROTOCOL_ERROR"));
        assert!(hint.contains("ALT11"));
    }

    #[test]
    fn mangled_arguments_are_reported_as_unstartable() {
        // What the old preprocessing produced for `--dpi-desync-fake-tls=^!`.
        let broken = "--filter-tcp=443 --dpi-desync=fake --dpi-desync-fake-tls= ! --dpi-desync-fake-tls-mod=rnd";
        let problems = startup_risk_of_args(broken).expect("must be flagged");
        assert!(problems.contains("--dpi-desync-fake-tls"), "{problems}");
        assert!(problems.contains("!"), "{problems}");
        assert!(startup_risk_hint(&problems).contains("не запустится"));
        // A value that survived is fine, even though it starts with a caret.
        assert_eq!(
            startup_risk_of_args("--dpi-desync-fake-tls=^! --dpi-desync-fake-tls=0x00000000"),
            None
        );
        assert_eq!(startup_risk_of_args("--dpi-desync=fake,multisplit"), None);
    }

    #[test]
    fn tls_auto_preset_keeps_its_empty_fake_tls_value() {
        // `--dpi-desync-fake-tls=^!` means "send an empty fake": the caret is part of the value, not
        // a line continuation. Turning it into a space produced `--dpi-desync-fake-tls=` plus a
        // stray `!`, and winws.exe refused to start - which is why every FAKE TLS AUTO preset failed
        // while ALT11 worked.
        let dir = std::env::temp_dir().join(format!("ztb_caret_{:016x}", rand::random::<u64>()));
        let lists = dir.join("lists");
        std::fs::create_dir_all(&lists).unwrap();
        let bat = dir.join("general (FAKE TLS AUTO).bat");
        std::fs::write(
            &bat,
            "@echo off\r\nstart \"zapret\" /min \"%BIN%winws.exe\" --wf-tcp=80,443 ^\r\n\
             --filter-tcp=443 --dpi-desync=fake --dpi-desync-fake-tls=0x00000000 --dpi-desync-fake-tls=^! ^\r\n\
             --dpi-desync-fake-tls-mod=rnd,dupsid,sni=www.google.com\r\n",
        )
        .unwrap();
        let settings = ZapretSettings::default();
        let args = build_strategy_args_with_settings(&dir, &bat, &dir, &lists, &settings).unwrap();
        assert!(args.contains("--dpi-desync-fake-tls=^!"), "{args}");
        assert!(!args.contains("--dpi-desync-fake-tls= "), "{args}");
        // Only line continuations are gone; no fragment may start with a stray caret.
        assert!(!args.contains(" ^ "), "{args}");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn manual_winws_rerun_gets_the_same_arguments() {
        // The failure report re-runs winws.exe to capture its message, so the split must reproduce
        // exactly what the service received: quoted paths stay one argument, quotes disappear.
        let args = "--wf-tcp=80,443 --hostlist=\"C:\\Zapret Folder\\lists\\list.txt\" --new --filter-tcp=443 --dpi-desync=fake";
        let parts = split_command_line(args);
        assert_eq!(
            parts,
            vec![
                "--wf-tcp=80,443",
                "--hostlist=C:\\Zapret Folder\\lists\\list.txt",
                "--new",
                "--filter-tcp=443",
                "--dpi-desync=fake",
            ]
        );
        assert!(split_command_line("   ").is_empty());
    }

    #[test]
    fn winws_output_keeps_the_tail_and_is_bounded() {
        let stdout = b"banner\nstart\n";
        let stderr = b"error: couldn't open WinDivert64.sys\n";
        let text = collect_winws_output(stdout, stderr);
        assert!(text.contains("WinDivert64.sys"));
        assert!(text.contains("banner"));
        let long: Vec<u8> = (0..200).flat_map(|i| format!("line{i}\n").into_bytes()).collect();
        assert!(collect_winws_output(&long, b"").chars().count() <= 600);
    }

    #[test]
    fn test_build_strategy_args_applies_ws_ipset_and_google_narrow_without_touching_lists() {
        let tmp = std::env::temp_dir().join(format!("ztb_ctl_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let bin_dir = tmp.join("bin");
        let lists_dir = tmp.join("lists");
        let presets_dir = tmp.join("presets");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(&lists_dir).unwrap();
        std::fs::create_dir_all(&presets_dir).unwrap();

        let orig_google = "youtube.com\ngooglevideo.com\ngoogle.com\nwww.google.com\ngstatic.com\n";
        std::fs::write(lists_dir.join("list-google.txt"), orig_google).unwrap();
        std::fs::write(lists_dir.join("ipset-all.txt"), "1.2.3.0/24\n").unwrap();

        let bat = presets_dir.join("general (ALT14).bat");
        std::fs::write(
            &bat,
            "@echo off\r\nstart \"zapret\" /min \"%BIN%winws.exe\" --wf-tcp=80,443,%GameFilterTCP% --wf-udp=443,%GameFilterUDP% ^\r\n--filter-udp=443 --hostlist=\"%LISTS%list-general.txt\" --hostlist=\"%LISTS%list-general-user.txt\" --dpi-desync=fake --new ^\r\n--filter-tcp=443 --hostlist=\"%LISTS%list-google.txt\" --dpi-desync=fake,multidisorder --new ^\r\n--filter-tcp=80,443 --hostlist=\"%LISTS%list-general.txt\" --hostlist=\"%LISTS%list-general-user.txt\" --hostlist-exclude=\"%LISTS%list-exclude.txt\" --dpi-desync=fake,multidisorder --new ^\r\n--filter-udp=%GameFilterUDP% --ipset=\"%LISTS%ipset-all.txt\" --dpi-desync=fake\r\n",
        )
        .unwrap();

        let settings = ZapretSettings {
            selected_strategy: "general (ALT14)".into(),
            game_filter_mode: GameFilterMode::Tcp,
            game_tcp_ports: "1024-1934,1936-65535".into(),
            game_udp_ports: "1024-65535".into(),
            ipset_mode: IpsetMode::Any,
            youtube_ws_enabled: true,
            google_narrow_mode: true,
            hostlist_auto_enabled: true,
            domain_tracking_enabled: false,
            warn_on_tls_risky_strategy: true,
        };

        let args =
            build_strategy_args_with_settings(&tmp, &bat, &bin_dir, &lists_dir, &settings).unwrap();
        assert!(args.contains("--ipcache-hostname=1 --filter-udp=443"));
        assert!(args.contains("--wssize=1:6"));
        assert!(args.contains("--wf-tcp=80,443,1024-1934,1936-65535"));
        assert!(args.contains("--wf-udp=443,12"));
        assert!(args.contains(RUNTIME_IPSET_FILENAME));
        assert!(args.contains(RUNTIME_GOOGLE_NARROW_FILENAME));
        assert!(args.contains("--hostlist-auto="));
        assert!(args.contains("--hostlist-auto-fail-threshold=5"));
        // The detector is appended as the LAST profile: preset profile order stays untouched, so
        // the `--ipset=` strategies are not shadowed by an auto profile earlier in the chain.
        let segs: Vec<&str> = args.split(" --new ").collect();
        assert_eq!(segs.len(), 5);
        let last = segs.last().unwrap();
        assert!(last.contains("--filter-tcp=80,443,8443") && last.contains("--hostlist-auto="));
        for seg in &segs[..segs.len() - 1] {
            assert!(
                !seg.contains("--hostlist-auto="),
                "auto detector must not shadow earlier profiles: {seg}"
            );
        }
        // Exclusion lists that exist on disk are attached to the detector profile.
        std::fs::write(lists_dir.join("list-exclude.txt"), "ok.com\n").unwrap();
        let with_exclude =
            build_strategy_args_with_settings(&tmp, &bat, &bin_dir, &lists_dir, &settings).unwrap();
        let exclude_last = with_exclude.split(" --new ").last().unwrap();
        assert!(exclude_last.contains("--hostlist-auto="));
        assert!(exclude_last.contains("--hostlist-exclude="));

        // Disabling `hostlist_auto_enabled` preserves regular `--hostlist=` on TCP too
        let mut no_auto = settings.clone();
        no_auto.hostlist_auto_enabled = false;
        let args_no_auto =
            build_strategy_args_with_settings(&tmp, &bat, &bin_dir, &lists_dir, &no_auto).unwrap();
        assert!(!args_no_auto.contains("--hostlist-auto="));

        // Ensure original `lists/list-google.txt` is completely untouched for `/proxy.pac`!
        assert_eq!(
            std::fs::read_to_string(lists_dir.join("list-google.txt")).unwrap(),
            orig_google
        );
        let narrow = std::fs::read_to_string(tmp.join(RUNTIME_GOOGLE_NARROW_FILENAME)).unwrap();
        let narrow_lines: Vec<&str> = narrow.lines().collect();
        assert!(narrow_lines.contains(&"youtube.com"));
        assert!(narrow_lines.contains(&"googlevideo.com"));
        assert!(!narrow_lines.contains(&"google.com"));
        assert!(!narrow_lines.contains(&"www.google.com"));
        assert!(!narrow_lines.contains(&"gstatic.com"));

        let ipset_any = std::fs::read_to_string(tmp.join(RUNTIME_IPSET_FILENAME)).unwrap();
        assert_eq!(ipset_any.trim(), "0.0.0.0/0");

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_hostlist_auto_defaults_to_enabled_for_partial_settings_json() {
        // `zapret_settings.json` written by older builds has no `hostlist_auto_enabled` key.
        let raw = r#"{"selected_strategy":"general (ALT14)","game_filter_mode":"all","game_tcp_ports":"1024-65535","game_udp_ports":"1024-65535","ipset_mode":"loaded","youtube_ws_enabled":false,"google_narrow_mode":false}"#;
        let parsed: ZapretSettings = serde_json::from_str(raw).unwrap();
        assert!(parsed.hostlist_auto_enabled);
        assert!(ZapretSettings::default().hostlist_auto_enabled);
        // An explicit opt-out must survive the round-trip.
        let off: ZapretSettings =
            serde_json::from_str(r#"{"hostlist_auto_enabled":false}"#).unwrap();
        assert!(!off.hostlist_auto_enabled);
    }

    #[test]
    fn test_inject_hostlist_auto_flags_appends_last_observer_profile() {
        let dir = std::env::temp_dir().join(format!("ztb_auto_inject_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let lists_dir = dir.join("lists");
        std::fs::create_dir_all(&lists_dir).unwrap();
        std::fs::write(lists_dir.join("list-exclude.txt"), "github.com\n").unwrap();

        let args = "--wf-tcp=80,443 --wf-udp=443 \
            --filter-udp=443 --hostlist=\"L\\list-general.txt\" --dpi-desync=fake --new \
            --filter-tcp=80,443 --ipset=\"L\\ipset-all.txt\" --dpi-desync=syndata,multidisorder";
        let injected = inject_hostlist_auto_flags(args, &lists_dir);
        let segs: Vec<&str> = injected.split(" --new ").collect();
        assert_eq!(segs.len(), 3);
        assert_eq!(injected.matches("--hostlist-auto=").count(), 1);
        assert!(injected.starts_with(args), "existing strategies must stay intact");
        let last = *segs.last().unwrap();
        assert!(last.contains("--filter-tcp=80,443,8443"));
        assert!(last.contains("list-general-user.txt"));
        assert!(last.contains("--hostlist-auto-fail-threshold=5"));
        assert!(last.contains("--hostlist-auto-fail-time=120"));
        assert!(last.contains("--hostlist-auto-retrans-threshold=3"));
        assert!(last.contains("--hostlist-exclude="), "exclusions must be honoured");
        assert!(last.contains("list-exclude.txt"));
        // Same file as `--hostlist` so learned hosts are desynchronised on the next attempt.
        assert!(last.contains("--hostlist=\"") && last.contains("--hostlist-auto=\""));
        // A mild desync identical to the working preset profiles: no `multidisorder`, no
        // `midsld`, no `badseq`, no repeats, so a resolved subdomain cannot be corrupted.
        assert!(last.contains("--dpi-desync=multisplit"));
        assert!(last.contains("--dpi-desync-split-pos=1"));
        assert!(!last.contains("multidisorder"));
        assert!(!last.contains("midsld"));
        assert!(!last.contains("badseq"));
        assert!(!last.contains("--dpi-desync-repeats"));
        assert!(!segs[0].contains("--hostlist-auto="), "UDP profile stays unchanged");

        // Idempotent: already-configured arguments are not extended twice.
        assert_eq!(inject_hostlist_auto_flags(&injected, &lists_dir), injected);

        // Without exclusion files the profile is still valid.
        let bare = inject_hostlist_auto_flags(args, &dir);
        assert!(!bare.contains("--hostlist-exclude="));
        assert!(bare.contains("--hostlist-auto="));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_prepare_runtime_lists_creates_shared_user_hostlist() {
        let tmp = std::env::temp_dir().join(format!("ztb_user_list_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let lists_dir = tmp.join("lists");
        std::fs::create_dir_all(&lists_dir).unwrap();

        let settings = ZapretSettings::default();
        prepare_runtime_lists(&tmp, &lists_dir, &settings);
        assert!(lists_dir.join("list-general-user.txt").is_file());

        // Existing user rules must never be truncated by the runtime preparation step.
        std::fs::write(lists_dir.join("list-general-user.txt"), "keep-me.org\n").unwrap();
        prepare_runtime_lists(&tmp, &lists_dir, &settings);
        assert_eq!(
            std::fs::read_to_string(lists_dir.join("list-general-user.txt")).unwrap(),
            "keep-me.org\n"
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_merge_managed_hosts_is_idempotent() {
        let base = "127.0.0.1 localhost\r\n";
        let once = merge_managed_hosts_content(base);
        let twice = merge_managed_hosts_content(&once);
        assert_eq!(once, twice);
        assert!(twice.contains("127.0.0.1 localhost"));
        assert!(twice.contains("updates.discord.com"));
        assert!(twice.contains("desktop.telegram.org"));
    }

    #[test]
    fn test_active_fakes_matching_and_replacement() {
        let tmp = std::env::temp_dir().join(format!("ztb_fakes_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let bin = tmp.join("bin");
        std::fs::create_dir_all(&bin).unwrap();

        std::fs::write(bin.join("stun.bin"), b"STUN_ONE").unwrap();
        std::fs::write(bin.join("stun2.bin"), b"STUN_TWO").unwrap();
        std::fs::write(bin.join("ACTIVE_DISCORD_UDP.bin"), b"STUN_ONE").unwrap();
        std::fs::write(bin.join("ACTIVE_GAME_UDP.bin"), b"STUN_TWO").unwrap();

        let status = inspect_active_fakes(&tmp);
        assert_eq!(status.available.len(), 2);
        assert_eq!(status.active_discord_udp.as_deref(), Some("stun.bin"));
        assert_eq!(status.active_game_udp.as_deref(), Some("stun2.bin"));

        let updated = update_active_fakes(&tmp, Some("stun2.bin"), Some("stun.bin")).unwrap();
        assert_eq!(updated.active_discord_udp.as_deref(), Some("stun2.bin"));
        assert_eq!(updated.active_game_udp.as_deref(), Some("stun.bin"));
        assert!(update_active_fakes(&tmp, Some("../evil.bin"), None).is_err());

        let _ = std::fs::remove_dir_all(&tmp);
    }
}

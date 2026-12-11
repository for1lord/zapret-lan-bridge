use crate::{pac, win32};
use std::path::{Path, PathBuf};
use std::process::Command;

#[cfg(windows)]
use std::os::windows::process::CommandExt;

/// Windows Creation Flags
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x08000000;
#[cfg(windows)]
const CREATE_NEW_PROCESS_GROUP: u32 = 0x00000200;

/// Checks if current process is running with Administrator privileges.
pub fn is_admin() -> bool {
    #[cfg(windows)]
    {
        #[link(name = "shell32")]
        extern "system" {
            fn IsUserAnAdmin() -> i32;
        }
        unsafe { IsUserAnAdmin() != 0 }
    }
    #[cfg(not(windows))]
    {
        true
    }
}

/// Reruns current executable with Administrator privileges via UAC if not already elevated.
pub fn ensure_admin(args: &[String]) {
    #[cfg(windows)]
    {
        if is_admin() {
            return;
        }
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;

        #[link(name = "shell32")]
        extern "system" {
            fn ShellExecuteW(
                hwnd: isize,
                lpOperation: *const u16,
                lpFile: *const u16,
                lpParameters: *const u16,
                lpDirectory: *const u16,
                nShowCmd: i32,
            ) -> isize;
        }

        if let Ok(exe) = std::env::current_exe() {
            let exe_wide: Vec<u16> = exe
                .as_os_str()
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            let op_wide: Vec<u16> = OsStr::new("runas")
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            let params = args
                .iter()
                .map(|a| format!("\"{}\"", a))
                .collect::<Vec<_>>()
                .join(" ");
            let params_wide: Vec<u16> = OsStr::new(&params)
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();

            let ret = unsafe {
                ShellExecuteW(
                    0,
                    op_wide.as_ptr(),
                    exe_wide.as_ptr(),
                    params_wide.as_ptr(),
                    std::ptr::null(),
                    1,
                )
            };
            if ret > 32 {
                std::process::exit(0);
            }
        }
    }
}

/// Pauses and waits for user to press Enter.
pub fn pause_menu() {
    println!("\n   Нажмите Enter для возврата в меню...");
    let mut buf = String::new();
    let _ = std::io::stdin().read_line(&mut buf);
}

/// Pauses before program exit.
pub fn pause_exit() {
    println!("\n   Нажмите Enter для закрытия окна...");
    let mut buf = String::new();
    let _ = std::io::stdin().read_line(&mut buf);
}

fn read_pid(path: &Path) -> Option<u32> {
    std::fs::read_to_string(path).ok()?.trim().parse().ok()
}

fn bridge_candidates() -> Vec<PathBuf> {
    std::env::current_exe().into_iter().collect()
}

pub fn tg_exe_candidates(base_dir: &Path) -> [PathBuf; 2] {
    [
        base_dir.join("bin/tgwsproxy.exe"),
        base_dir.join("tgwsproxy.exe"),
    ]
}

/// Checks the PID published after the bridge binds its listeners; a busy port
/// or a stale PID assigned to another executable is not proof of readiness.
pub fn is_bridge_running(base_dir: &Path) -> (bool, Option<u32>) {
    let pid = read_pid(&base_dir.join("tv_proxy.pid"))
        .filter(|&pid| win32::process_matches(pid, &bridge_candidates()));
    (pid.is_some(), pid)
}

pub fn stop_recorded_process(pid_file: &Path, candidates: &[PathBuf]) -> bool {
    if let Some(pid) = read_pid(pid_file) {
        if win32::process_matches(pid, candidates) && !win32::kill_owned_process(pid, candidates) {
            eprintln!("[!] Не удалось остановить процесс [PID: {pid}].");
            return false;
        }
    }
    match std::fs::remove_file(pid_file) {
        Ok(()) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Err(e) => {
            eprintln!("[!] Не удалось удалить {}: {e}", pid_file.display());
            false
        }
    }
}

/// Checks whether Telegram Proxy (builtin or tgwsproxy) is active on the configured port.
pub fn is_tg_proxy_running_on_port(base_dir: &Path, tg_port: u16) -> (bool, Option<u32>) {
    let pid_file = base_dir.join("tg_proxy.pid");
    if let Some(pid) =
        read_pid(&pid_file).filter(|&pid| win32::process_matches(pid, &tg_exe_candidates(base_dir)))
    {
        return (true, Some(pid));
    }

    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], tg_port));
    if std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(120)).is_ok() {
        return (true, None);
    }

    (false, None)
}

/// Checks whether Telegram Proxy (tgwsproxy) is running (via PID file or port 1443 probe).
pub fn is_tg_proxy_running(base_dir: &Path) -> (bool, Option<u32>) {
    is_tg_proxy_running_on_port(base_dir, 1443)
}

/// Formats a raw Telegram secret (`32 hex`, `dd...`, or `ee...` FakeTLS masking secret) for `tg://proxy` links.
pub fn format_telegram_secret(raw: &str) -> String {
    let raw = raw.trim();
    if crate::faketls::parse_secret(raw).is_err() {
        return String::new();
    }
    let canonical = raw.to_ascii_lowercase();
    if canonical.len() == 32 {
        format!("dd{canonical}")
    } else {
        canonical
    }
}

/// Fast zero-process Win32 query of the `zapret` service state and active strategy via SCM and Registry.
#[cfg(windows)]
pub fn query_zapret_service_fast() -> Option<(bool, String)> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;

    #[link(name = "advapi32")]
    extern "system" {
        fn RegOpenKeyExW(
            hKey: isize,
            lpSubKey: *const u16,
            ulOptions: u32,
            samDesired: u32,
            phkResult: *mut isize,
        ) -> i32;
        fn RegQueryValueExW(
            hKey: isize,
            lpValueName: *const u16,
            lpReserved: *const u32,
            lpType: *mut u32,
            lpData: *mut u8,
            lpcbData: *mut u32,
        ) -> i32;
        fn RegCloseKey(hKey: isize) -> i32;
    }

    const HKEY_LOCAL_MACHINE: isize = 0x80000002u32 as i32 as isize;
    const KEY_QUERY_VALUE: u32 = 0x0001;

    let mut strategy = String::new();
    let subkey: Vec<u16> = OsStr::new(r"System\CurrentControlSet\Services\zapret")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let val_name: Vec<u16> = OsStr::new("zapret-discord-youtube")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let mut hkey: isize = 0;
    if unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey.as_ptr(), 0, KEY_QUERY_VALUE, &mut hkey) }
        == 0
        && hkey != 0
    {
        let mut buf = [0u16; 256];
        let mut cb_data: u32 = (buf.len() * 2) as u32;
        let mut reg_type: u32 = 0;
        let rc = unsafe {
            RegQueryValueExW(
                hkey,
                val_name.as_ptr(),
                std::ptr::null(),
                &mut reg_type,
                buf.as_mut_ptr() as *mut u8,
                &mut cb_data,
            )
        };
        if rc == 0 && cb_data >= 2 {
            let u16_len = (cb_data as usize) / 2;
            let slice = &buf[..u16_len];
            let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
            strategy = String::from_utf16_lossy(&slice[..end]).trim().to_string();
        }
        unsafe { RegCloseKey(hkey) };
    }

    let state = win32::service_state("zapret").ok()?;
    // A service in `START_PENDING` (2) - or one that a just-switched strategy has not brought up yet
    // - has `winws.exe` working already; calling that "stopped" made the panel disagree with the
    // reality of a strategy that was applied two seconds ago.
    let running = matches!(state, Some(2) | Some(3) | Some(4));
    Some((running, strategy))
}

#[cfg(not(windows))]
pub fn query_zapret_service_fast() -> Option<(bool, String)> {
    None
}

/// Checks Zapret Windows service status and active strategy preset.
pub fn get_zapret_service_status() -> (bool, String) {
    if let Some((running, strategy)) = query_zapret_service_fast() {
        if running {
            return (true, strategy);
        }
        // Service not running in SCM: quick zero-spawn Win32 check for standalone winws.exe
        if win32::is_process_running("winws.exe") {
            return (true, strategy);
        }
        return (false, strategy);
    }

    let mut is_running = false;
    let mut strategy = String::new();

    // Query registry for active strategy
    let reg_output = Command::new("reg")
        .args([
            "query",
            r"HKLM\System\CurrentControlSet\Services\zapret",
            "/v",
            "zapret-discord-youtube",
        ])
        .output();

    if let Ok(out) = reg_output {
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            if line.contains("zapret-discord-youtube") && line.contains("REG_SZ") {
                let parts: Vec<&str> = line.split("REG_SZ").collect();
                if parts.len() >= 2 {
                    strategy = parts[1].trim().to_string();
                }
            }
        }
    }

    // Query sc.exe for service status
    let sc_output = Command::new("sc").args(["query", "zapret"]).output();
    if let Ok(out) = sc_output {
        let text = String::from_utf8_lossy(&out.stdout).to_uppercase();
        if text.contains("RUNNING") || text.contains(": 4") {
            is_running = true;
        }
    }

    // Fallback: check winws.exe process natively
    if !is_running && win32::is_process_running("winws.exe") {
        is_running = true;
    }

    (is_running, strategy)
}

/// Checks whether autostart is configured via Registry Run, Startup shortcut, or Scheduled Task.
pub fn is_startup_enabled() -> bool {
    let appdata = std::env::var("APPDATA").unwrap_or_default();
    let startup_dir =
        PathBuf::from(&appdata).join(r"Microsoft\Windows\Start Menu\Programs\Startup");
    if startup_dir.join("Zapret_TV_Bridge.lnk").exists()
        || startup_dir.join("Zapret_TV_Bridge.vbs").exists()
    {
        return true;
    }

    #[cfg(windows)]
    {
        for value_name in ["ZapretTVBridge", "Zapret_TV_Bridge", "ZapretBridge"] {
            if win32::reg_value_exists(
                win32::HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Run",
                value_name,
            ) || win32::reg_value_exists(
                win32::HKEY_LOCAL_MACHINE,
                r"Software\Microsoft\Windows\CurrentVersion\Run",
                value_name,
            ) {
                return true;
            }
        }
    }

    ["Zapret_TV_Bridge", "ZapretTVBridge"].iter().any(|name| {
        Command::new("schtasks")
            .args(["/query", "/tn", name])
            .output()
            .is_ok_and(|out| out.status.success())
    })
}

/// Waits for a confirmed SCM state; a standalone winws.exe is not a service.
fn wait_for_zapret(running: bool) -> bool {
    (0..40).any(|_| {
        match (running, win32::service_state("zapret")) {
            (true, Ok(Some(4))) | (false, Ok(None | Some(1))) => return true,
            _ => {}
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
        false
    })
}

/// Unloads WinDivert kernel drivers best-effort so `WinDivert64.sys` is unlocked for deletion/updates.
fn unload_windivert_drivers() {
    for drv in ["WinDivert", "WinDivert14"] {
        let _ = win32::service_stop(drv);
        let _ = win32::service_delete(drv);
    }
    std::thread::sleep(std::time::Duration::from_millis(150));
}

/// Stops the Zapret service and leaves the WinDivert driver alone.
///
/// Used whenever the service must simply come back: a restart, a strategy switch, a hostlist reload.
/// The driver is a kernel service owned by this machine and is not part of restarting `winws.exe`.
pub fn stop_zapret_service_only() -> bool {
    match win32::service_state("zapret") {
        Ok(None | Some(1)) => true,
        Ok(Some(_)) => {
            let _ = win32::service_stop("zapret");
            wait_for_zapret(false)
        }
        Err(_) => false,
    }
}

/// Stops the service **and removes the WinDivert drivers**, so `WinDivert64.sys` is unlocked.
///
/// Only for situations where the file really has to be replaced or the install is going away
/// (update, remove-all). Deleting the drivers is destructive and asynchronous: a `winws.exe` that
/// runs a moment later cannot reopen them and exits with "unable to open the WinDivert driver",
/// which is how a freshly applied strategy ended up STOPPED right after it was reported as started.
pub fn stop_zapret_service_gracefully() -> bool {
    let stopped = stop_zapret_service_only();
    if stopped {
        unload_windivert_drivers();
    }
    stopped
}

/// Strips NTFS `Zone.Identifier` ("Mark of the Web") streams from `base_dir` executables
/// and scripts so Windows Attachment Manager (`WScript.Shell` / ShellExecute) never shows
/// an "Open File - Security Warning" confirmation dialog at Windows logon.
pub fn unblock_package_executables(base_dir: &Path) {
    let mut dirs = vec![base_dir.to_path_buf(), base_dir.join("bin"), base_dir.join("presets")];
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            dirs.push(parent.to_path_buf());
        }
    }
    for dir in dirs {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let ext = path
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if matches!(ext.as_str(), "exe" | "dll" | "sys" | "bat" | "cmd" | "vbs") {
                let ads = format!("{}:Zone.Identifier", path.to_string_lossy());
                let _ = std::fs::remove_file(&ads);
            }
        }
    }
}

/// Removes all legacy and current autostart / Task Scheduler entries for Zapret Bridge.
pub fn cleanup_legacy_startup_entries(base_dir: &Path) {
    let local_appdata = std::env::var("LOCALAPPDATA").unwrap_or_default();
    let vbs_path = PathBuf::from(&local_appdata)
        .join("ZapretTVBridge")
        .join("bridge_autostart.vbs");
    let repo_vbs = base_dir.join("bridge_autostart.vbs");

    let appdata = std::env::var("APPDATA").unwrap_or_default();
    let startup_dir =
        PathBuf::from(&appdata).join(r"Microsoft\Windows\Start Menu\Programs\Startup");
    let shortcut_path = startup_dir.join("Zapret_TV_Bridge.lnk");
    let startup_vbs = startup_dir.join("Zapret_TV_Bridge.vbs");

    #[cfg(windows)]
    {
        for value_name in ["ZapretTVBridge", "Zapret_TV_Bridge", "ZapretBridge"] {
            win32::reg_delete_value(
                win32::HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Run",
                value_name,
            );
            win32::reg_delete_value(
                win32::HKEY_LOCAL_MACHINE,
                r"Software\Microsoft\Windows\CurrentVersion\Run",
                value_name,
            );
        }
    }

    for task_name in ["Zapret_TV_Bridge", "ZapretTVBridge"] {
        let mut cmd = Command::new("schtasks");
        #[cfg(windows)]
        cmd.creation_flags(CREATE_NO_WINDOW);
        let _ = cmd.args(["/delete", "/tn", task_name, "/f"]).output();
    }

    let _ = std::fs::remove_file(&shortcut_path);
    let _ = std::fs::remove_file(&startup_vbs);
    if let Ok(entries) = std::fs::read_dir(&startup_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if name.contains("zapret") && name.contains("bridge") {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
    let _ = std::fs::remove_file(&vbs_path);
    let _ = std::fs::remove_file(&repo_vbs);
}

/// Checks GitHub Releases for a newer version (`brief` prints only if an update exists).
pub fn cmd_check_update(brief: bool) {
    if !brief {
        println!("\n[*] Проверка обновлений на GitHub...");
    }
    match crate::updater::check_for_updates_cached(!brief) {
        crate::updater::UpdateCheckResult::UpdateAvailable { current, release } => {
            if brief {
                println!(
                    "  [!] Доступно обновление: {} (установлена v{}) -- выберите пункт 9!",
                    release.tag_name, current
                );
            } else {
                println!(
                    "  [+] Найдена новая версия: {} (текущая: v{})",
                    release.tag_name, current
                );
                println!("      Архив: {}", release.asset_name);
                println!("      Ссылка: {}", release.html_url);
            }
        }
        crate::updater::UpdateCheckResult::UpToDate { current, latest } => {
            if !brief {
                println!(
                    "  [OK] У вас установлена актуальная версия (v{} / {}).",
                    current, latest
                );
            }
        }
        crate::updater::UpdateCheckResult::Error(err) => {
            if !brief {
                println!("  [!] Не удалось проверить обновления: {}", err);
            }
        }
    }
}

/// Downloads and applies a newer release from GitHub, replacing old scheduled tasks cleanly.
pub fn cmd_self_update(base_dir: &Path) -> bool {
    if !is_admin() {
        println!("\n[!] Ошибка: Для самообновления служб требуются права Администратора.");
        return false;
    }

    println!("\n  ==================================================");
    println!("  ПРОВЕРКА И УСТАНОВКА ОБНОВЛЕНИЯ");
    println!("  ==================================================");
    println!("[*] Запрос актуального релиза на GitHub...");

    match crate::updater::check_for_updates_cached(true) {
        crate::updater::UpdateCheckResult::UpdateAvailable { current, release } => {
            println!(
                "[+] Доступна новая версия: {} (текущая: v{})",
                release.tag_name, current
            );
            match crate::updater::perform_self_update(base_dir, &release) {
                Ok(()) => {
                    println!(
                        "[+] Обновлятор запущен. Программа перезапустится автоматически."
                    );
                    std::process::exit(0);
                }
                Err(e) => {
                    println!("[!] Ошибка при обновлении: {}", e);
                    false
                }
            }
        }
        crate::updater::UpdateCheckResult::UpToDate { current, latest } => {
            println!(
                "[OK] Установлена актуальная версия: v{} (релиз {}).",
                current, latest
            );
            true
        }
        crate::updater::UpdateCheckResult::Error(e) => {
            println!("[!] Не удалось проверить обновления: {}", e);
            false
        }
    }
}

/// Discovers available strategy presets in presets folder.
pub fn discover_zapret_strategies(base_dir: &Path) -> Vec<(String, PathBuf)> {
    let presets_dir = base_dir.join("presets");
    let mut strategies = Vec::new();

    if presets_dir.exists() {
        if let Ok(entries) = std::fs::read_dir(&presets_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) == Some("bat") {
                    let name = path
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or("")
                        .to_string();
                    if !name.to_lowercase().starts_with("service") {
                        strategies.push((name, path));
                    }
                }
            }
        }
    }

    // Sort with "general (ALT)" prioritized, then ALT numbers, then "general", then others
    strategies.sort_by(|(a_name, _), (b_name, _)| {
        let a_low = a_name.to_lowercase();
        let b_low = b_name.to_lowercase();

        let rank = |s: &str| -> (u8, u32) {
            if s == "general (alt)" {
                (1, 1)
            } else if s.starts_with("general (alt") && s.ends_with(')') {
                let num_str = &s[12..s.len() - 1];
                let num = num_str.parse::<u32>().unwrap_or(99);
                (1, num)
            } else if s == "general" {
                (2, 0)
            } else if s.contains("exp") {
                (3, 0)
            } else if s.contains("fake tls") {
                (4, 0)
            } else {
                (5, 0)
            }
        };

        rank(&a_low)
            .cmp(&rank(&b_low))
            .then_with(|| a_low.cmp(&b_low))
    });

    strategies
}

/// Parses winws.exe arguments from a strategy .bat file.
pub fn parse_strategy_args(bat_path: &Path, bin_dir: &Path, lists_dir: &Path) -> Option<String> {
    let content = std::fs::read_to_string(bat_path).ok()?;

    let bin_str = format!("{}\\", bin_dir.to_string_lossy().trim_end_matches('\\'));
    let lists_str = format!("{}\\", lists_dir.to_string_lossy().trim_end_matches('\\'));

    let (game_tcp, game_udp) = game_filter_ports(lists_dir);
    let mut replaced = content
        .replace("%GameFilterTCP%", &game_tcp)
        .replace("%GameFilterUDP%", &game_udp)
        .replace("%GameFilter%", &game_tcp)
        .replace("%BIN%", &bin_str)
        .replace("%LISTS%", &lists_str);

    // Normalize Windows CRLF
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

    // Trailing `^` continues the line; `^X` escapes X (`^!` -> `!`), because the presets run with
    // delayed expansion. Both are batch syntax and must be undone before winws.exe sees them.
    let joined = winws_lines
        .iter()
        .map(|line| {
            let line = line.trim_end();
            let line = line.strip_suffix('^').unwrap_or(line).trim_end();
            crate::zapret_ctl::unescape_batch_caret(line)
        })
        .collect::<Vec<_>>()
        .join(" ");
    let full_cmd = joined.as_str();
    if let Some(pos) = find_ignore_ascii_case(&full_cmd, "winws.exe") {
        let after = full_cmd[pos + "winws.exe".len()..].trim();
        let cleaned_after = after.trim_start_matches(|c| c == '"' || c == '\'').trim();
        let collapsed = collapse_ws_preserve_quotes(cleaned_after);
        if !collapsed.is_empty() {
            return Some(collapsed);
        }
    }

    None
}

/// Wide game ports, unless `lists/game_filter.disabled` is present.
/// Port 12 is only the upstream placeholder that keeps a disabled filter syntactically valid.
fn game_filter_ports(lists_dir: &Path) -> (String, String) {
    if lists_dir.join("game_filter.disabled").exists() {
        ("12".to_string(), "12".to_string())
    } else {
        ("1024-65535".to_string(), "1024-65535".to_string())
    }
}

fn find_ignore_ascii_case(haystack: &str, needle: &str) -> Option<usize> {
    haystack
        .as_bytes()
        .windows(needle.len())
        .position(|window| window.eq_ignore_ascii_case(needle.as_bytes()))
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

/// Main Interactive Console Manager for Zapret & TV Bridge.
pub fn run_interactive_menu(base_dir: &PathBuf) {
    // Automatically ensure Zapret service is running if registered
    sync_zapret_service_for_base_dir(base_dir);
    crate::updater::trigger_background_update_check();

    loop {
        // Clear console screen on Windows
        let _ = Command::new("cmd").args(&["/c", "cls"]).status();

        let (zapret_running, zapret_strat) = get_zapret_service_status();
        let zapret_label = if zapret_running {
            if !zapret_strat.is_empty() {
                format!("[RUNNING - {}]", zapret_strat)
            } else {
                "[RUNNING]".to_string()
            }
        } else {
            "[STOPPED]".to_string()
        };

        let (bridge_running, bridge_pid) = is_bridge_running(base_dir);
        let bridge_label = if bridge_running {
            if let Some(pid) = bridge_pid {
                format!("[RUNNING - PID: {}]", pid)
            } else {
                "[RUNNING - Active on :8080]".to_string()
            }
        } else {
            "[STOPPED]".to_string()
        };

        let local_ip = pac::get_local_ip();
        let host_port = format!("{}:8080", local_ip);

        let secret_file = base_dir.join("tg_secret.txt");
        let tg_secret = std::fs::read_to_string(&secret_file)
            .unwrap_or_default()
            .trim()
            .to_string();

        let startup_enabled = is_startup_enabled();
        let startup_status = if startup_enabled {
            "[enabled]"
        } else {
            "[disabled]"
        };

        println!();
        println!("  ==================================================");
        println!(
            "  ZAPRET TV & MOBILE BRIDGE MANAGER v{} (Rust Core)",
            env!("CARGO_PKG_VERSION")
        );
        println!("  ==================================================");
        if let Some(rel) = crate::updater::peek_cached_update() {
            println!(
                "  [!] ДОСТУПНО ОБНОВЛЕНИЕ: {} (нажмите 9 для установки)",
                rel.tag_name
            );
            println!("  --------------------------------------------------");
        }
        println!("  Служба Zapret:         {}", zapret_label);
        println!("  Шлюз для ТВ/Мобильных: {}", bridge_label);
        if bridge_running {
            println!("  Адрес шлюза:           http://{}/", host_port);
            println!("  PAC URL:               http://{}/proxy.pac", host_port);
            println!("  Smart TV:              IP {}  Port 8080", local_ip);
            if !tg_secret.is_empty() {
                let link_secret = format_telegram_secret(&tg_secret);
                let (tg_running, tg_pid) = is_tg_proxy_running(base_dir);
                let tg_tag = if tg_running {
                    if let Some(p) = tg_pid {
                        format!(" [PID: {}]", p)
                    } else {
                        "".to_string()
                    }
                } else {
                    " [STOPPED]".to_string()
                };
                println!(
                    "  Telegram (tgwsproxy):  tg://proxy?server={}&port=1443&secret={}{}",
                    local_ip, link_secret, tg_tag
                );
            }
        }
        println!("  Папка программы:       {}", base_dir.display());
        println!("  --------------------------------------------------");
        println!();
        println!("  :: УПРАВЛЕНИЕ СЛУЖБАМИ");
        println!("     1. Установить и запустить службы [Выбор стратегии Zapret]");
        println!("     2. Остановить и удалить службы (включая старые копии)");
        println!("     3. Проверить статус и адреса для подключения (ТВ / Смартфон)");
        println!();
        println!("  :: НАСТРОЙКИ");
        println!(
            "     4. Автозагрузка Windows              {}",
            startup_status
        );
        println!("     5. Открыть веб-панель в браузере");
        println!("     6. Оптимизировать скорость браузеров (Parallel Downloading & DoH)");
        println!("     7. Перезапустить шлюз (Restart Bridge)");
        println!("     8. Синхронизировать базу правил (660,000+ доменов)");
        println!("     9. Проверить обновления и обновить программу (Auto-Update)");
        println!();
        println!("  --------------------------------------------------");
        println!("     0. Выход");
        println!("  --------------------------------------------------");
        println!();
        print!("   Выберите пункт [0-9]: ");
        use std::io::Write;
        let _ = std::io::stdout().flush();

        let mut input = String::new();
        match std::io::stdin().read_line(&mut input) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }

        let choice = input.trim();
        match choice {
            "0" => break,
            "1" => {
                cmd_install_all(base_dir, None);
                pause_menu();
            }
            "2" => {
                cmd_remove_all(base_dir);
                pause_menu();
            }
            "3" => {
                cmd_status(base_dir);
                pause_menu();
            }
            "4" => {
                cmd_toggle_startup(base_dir);
                pause_menu();
            }
            "5" => {
                cmd_open_browser(&format!("http://{}/", host_port));
            }
            "6" => {
                cmd_optimize_browsers();
                pause_menu();
            }
            "7" => {
                cmd_restart(base_dir);
                pause_menu();
            }
            "8" => {
                cmd_sync_rules(base_dir);
                pause_menu();
            }
            "9" => {
                cmd_self_update(base_dir);
                pause_menu();
            }
            _ => {}
        }
    }
}

/// Installs Zapret service with selected strategy preset, starts Bridge daemon, and applies firewall rules.
pub fn cmd_install_all(base_dir: &Path, chosen_strategy: Option<&str>) -> bool {
    if !is_admin() {
        println!("\n[!] Ошибка: Для установки служб требуются права Администратора.");
        return false;
    }

    let success = cmd_install_strategy(base_dir, chosen_strategy);
    if !success {
        return false;
    }

    // The daemon loads the same registry value and would answer this question on its own, but by then
    // the answer is only in a log: asking the SCM again after the start reports what really happened,
    // and a stopped service here would otherwise be discovered by the user, not by us.
    println!("\n[*] Перезапуск локального шлюза для Smart TV и мобильных устройств...");
    if !cmd_stop(base_dir) || !cmd_start(base_dir) || !cmd_firewall() {
        eprintln!(
            "[!] Установка завершена не полностью. Проверьте ошибки выше и повторите запуск."
        );
        return false;
    }
    // Install implies autostart: a gateway that does not come back after a reboot looks broken,
    // and an enabled PC PAC would then point at a dead proxy.
    if !cmd_startup(true, base_dir) {
        eprintln!(
            "[!] Служба и шлюз запущены, но задачу автозапуска создать не удалось.\
             Повторите: ZapretTVBridge.exe --startup-enable"
        );
        return false;
    }
    let (zapret_running, strategy) = get_zapret_service_status();
    if zapret_running {
        println!("[+] Служба Zapret и шлюз запущены, входящие правила для частной сети добавлены.");
        cmd_status(base_dir);
        return true;
    }

    // Do not report a configuration that is not running: print the status (which shows the truth)
    // and name the one command that reproduces the failure in full.
    eprintln!(
        "[!] Служба Zapret не работает{}, хотя стратегия была применена.\
         Запустите ZapretTVBridge.exe --status для подробностей.",
        if strategy.is_empty() {
            String::new()
        } else {
            format!(" (стратегия [{strategy}])")
        }
    );
    cmd_status(base_dir);
    false
}

/// Ensures Zapret service is running if installed in the system.
pub fn ensure_zapret_service_running() -> bool {
    let (running, _) = get_zapret_service_status();
    if running {
        return true;
    }
    let _ = win32::service_start("zapret");
    std::thread::sleep(std::time::Duration::from_millis(500));
    let (running_after, _) = get_zapret_service_status();
    running_after
}

/// Ensures the installed `zapret` Windows service belong to this `base_dir` and matches
/// `ZapretSettings` (e.g. migrating an already-installed service to `--hostlist-auto` on startup).
pub fn sync_zapret_service_for_base_dir(base_dir: &Path) -> bool {
    #[cfg(windows)]
    {
        if is_admin() {
            let mut settings = crate::zapret_ctl::ZapretSettings::load(base_dir);
            if let Some(image_path) = win32::reg_get_sz(
                win32::HKEY_LOCAL_MACHINE,
                r"System\CurrentControlSet\Services\zapret",
                "ImagePath",
            ) {
                let winws_candidates = [
                    base_dir.join("bin").join("winws.exe"),
                    base_dir.join("winws.exe"),
                ];
                let image_low = image_path.to_lowercase();
                let owned_by_base = winws_candidates.iter().any(|cand| {
                    cand.exists()
                        && image_low.contains(&cand.to_string_lossy().to_lowercase())
                });
                let has_auto = image_low.contains("--hostlist-auto=");
                // Upgrade an existing service to `--hostlist-auto`, and also roll it back when the
                // user disabled automatic discovery, so the saved setting always matches the SCM.
                let needs_auto_sync = settings.hostlist_auto_enabled != has_auto
                    && image_low.contains("list-general-user.txt");
                if owned_by_base && needs_auto_sync {
                    if crate::zapret_ctl::apply_zapret_service(base_dir, &mut settings).is_ok() {
                        return true;
                    }
                }
            }
        }
    }
    let _ = base_dir;
    ensure_zapret_service_running()
}

/// Discovers strategies, prompts or selects one, configures Windows service zapret, and starts it.
pub fn cmd_install_strategy(base_dir: &Path, chosen_strategy: Option<&str>) -> bool {
    if !cfg!(windows) || !is_admin() {
        println!("\n[!] Для установки системной службы нужны Windows и права администратора.");
        return false;
    }

    let strategies = discover_zapret_strategies(base_dir);
    if strategies.is_empty() {
        println!("\n[!] Стратегии Zapret не найдены. Убедитесь, что папка 'presets' существует.");
        return false;
    }

    let mut selected_name = String::new();
    let mut selected_bat = PathBuf::new();

    if let Some(chosen) = chosen_strategy {
        let clean = chosen.trim().to_lowercase();
        if let Ok(idx) = clean.parse::<usize>() {
            if idx >= 1 && idx <= strategies.len() {
                selected_name = strategies[idx - 1].0.clone();
                selected_bat = strategies[idx - 1].1.clone();
            }
        } else {
            for (name, path) in &strategies {
                let name_low = name.to_lowercase();
                if name_low == clean || name_low == format!("general ({})", clean) {
                    selected_name = name.clone();
                    selected_bat = path.clone();
                    break;
                }
            }
        }
    }

    if selected_bat.as_os_str().is_empty() {
        println!("\n  ==================================================");
        println!("  ВЫБОР СТРАТЕГИИ ZAPRET ДЛЯ УСТАНОВКИ СЛУЖБЫ");
        println!("  ==================================================");
        for (i, (name, _)) in strategies.iter().enumerate() {
            println!("     {:2}. {}", i + 1, name);
        }
        println!("  --------------------------------------------------");
        println!("      0. Отмена");
        println!();
        print!(
            "  Выберите стратегию [1-{}, 0 для отмены]: ",
            strategies.len()
        );
        use std::io::Write;
        let _ = std::io::stdout().flush();

        let mut input = String::new();
        match std::io::stdin().read_line(&mut input) {
            Ok(0) | Err(_) => return false,
            Ok(_) => {}
        }

        let trimmed = input.trim();
        if trimmed == "0" || trimmed.is_empty() {
            return false;
        }

        if let Ok(idx) = trimmed.parse::<usize>() {
            if idx >= 1 && idx <= strategies.len() {
                selected_name = strategies[idx - 1].0.clone();
                selected_bat = strategies[idx - 1].1.clone();
            } else {
                println!("[!] Неверный номер стратегии.");
                return false;
            }
        } else {
            let clean = trimmed.to_lowercase();
            for (name, path) in &strategies {
                let name_low = name.to_lowercase();
                if name_low == clean || name_low == format!("general ({})", clean) {
                    selected_name = name.clone();
                    selected_bat = path.clone();
                    break;
                }
            }
            if selected_bat.as_os_str().is_empty() {
                println!("[!] Стратегия не найдена.");
                return false;
            }
        }
    }

    let winws_candidates = [
        base_dir.join("bin").join("winws.exe"),
        base_dir.join("winws.exe"),
    ];

    let mut winws_exe = None;
    for c in &winws_candidates {
        if c.exists() {
            winws_exe = Some(c.clone());
            break;
        }
    }

    let winws_exe = match winws_exe {
        Some(exe) => exe,
        None => {
            println!("[!] winws.exe не найден в папке bin. Установка невозможна.");
            return false;
        }
    };

    let bin_dir = winws_exe.parent().unwrap_or(base_dir);
    let lists_dir = base_dir.join("lists");
    if !lists_dir.exists() {
        println!("[!] Папка lists не найдена: {}", lists_dir.display());
        return false;
    }

    println!("\n[*] Применение стратегии: {}", selected_name);
    let mut settings = crate::zapret_ctl::ZapretSettings::load(base_dir);
    settings.selected_strategy = selected_name.clone();
    let _ = settings.save(base_dir);

    let parsed_args = match crate::zapret_ctl::build_strategy_args_with_settings(
        base_dir,
        &selected_bat,
        bin_dir,
        &lists_dir,
        &settings,
    )
    .or_else(|| parse_strategy_args(&selected_bat, bin_dir, &lists_dir))
    {
        Some(args) => args,
        None => {
            println!("[!] Не удалось разобрать параметры запуска из файла стратегии.");
            return false;
        }
    };

    if parsed_args.contains("--dpi-desync-fooling=ts") {
        let _ = crate::zapret_ctl::enable_tcp_timestamps();
    }
    if settings.warn_on_tls_risky_strategy {
        if let Some(problems) = crate::zapret_ctl::startup_risk_of_args(&parsed_args) {
            eprintln!("[!] {}", crate::zapret_ctl::startup_risk_hint(&problems));
        }
        if let Some(reasons) = crate::zapret_ctl::tls_risk_of_args(&parsed_args) {
            eprintln!("[!] {}", crate::zapret_ctl::tls_risk_hint(&reasons));
        }
    }

    let full_bin_path = format!("\"{}\" {}", winws_exe.to_string_lossy(), parsed_args);

    // The driver stays: it is reused by the next winws.exe, and removing it is what made the new
    // strategy die right after the switch.
    if !stop_zapret_service_only() {
        eprintln!("[!] Не удалось остановить службу Zapret.");
        return false;
    }

    if !win32::configure_zapret_service(&full_bin_path) {
        eprintln!("[!] Не удалось настроить службу Zapret в диспетчере служб Windows.");
        return false;
    }
    #[cfg(windows)]
    if !win32::reg_set_sz(
        win32::HKEY_LOCAL_MACHINE,
        r"System\CurrentControlSet\Services\zapret",
        "zapret-discord-youtube",
        &selected_name,
    ) {
        eprintln!("[!] Не удалось сохранить имя выбранной стратегии в реестре.");
        return false;
    }

    let _ = Command::new("sc")
        .args(&[
            "failure",
            "zapret",
            "reset=",
            "86400",
            "actions=",
            "restart/2000/restart/5000//",
        ])
        .output();

    if !win32::service_start("zapret") || !wait_for_zapret(true) {
        eprintln!("[!] Служба Zapret не перешла в состояние RUNNING. Проверьте WinDivert и журнал событий Windows.");
        return false;
    }
    println!("[+] Служба Zapret запущена со стратегией [{selected_name}].");
    true
}

/// Stops and removes Zapret Windows service and cleans up WinDivert drivers.
pub fn cmd_remove_strategy() -> bool {
    if !is_admin() {
        println!("\n[!] ОШИБКА: Для удаления службы Windows требуются права Администратора.");
        return false;
    }

    println!("\n[*] Остановка и удаление службы Zapret...");
    if !stop_zapret_service_only()
        || (win32::service_state("zapret") != Ok(None) && !win32::service_delete("zapret"))
    {
        eprintln!("[!] Не удалось удалить службу Zapret.");
        return false;
    }

    // The install is being removed, so now the driver may (and should) go: that is what unlocks
    // `bin\WinDivert64.sys` for the next version.
    unload_windivert_drivers();
    println!("[+] Служба Zapret успешно остановлена и удалена.");
    true
}

// A helper name (especially winws.exe) alone does not identify our install.
// Match the layout and launcher from the project's released packages.
#[cfg(any(windows, test))]
fn is_bridge_package_image(image: &Path, allowed_names: &[&str]) -> bool {
    let Some(name) = image.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    if !allowed_names
        .iter()
        .any(|allowed| name.eq_ignore_ascii_case(allowed))
    {
        return false;
    }
    let Some(dir) = image.parent() else {
        return false;
    };
    let root = if dir
        .file_name()
        .and_then(|part| part.to_str())
        .is_some_and(|part| part.eq_ignore_ascii_case("bin"))
    {
        let Some(root) = dir.parent() else {
            return false;
        };
        root
    } else {
        dir
    };
    if !root.join("lists").is_dir() || !root.join("presets").is_dir() {
        return false;
    }
    // Only inspect the launcher; never execute scripts from another folder.
    use std::io::Read;
    let Ok(launcher) = std::fs::File::open(root.join("service.bat")) else {
        return false;
    };
    let mut bytes = Vec::new();
    launcher.take(64 * 1024).read_to_end(&mut bytes).is_ok()
        && String::from_utf8_lossy(&bytes)
            .to_ascii_lowercase()
            .contains("zaprettvbridge.exe")
}

#[cfg(windows)]
fn stop_package_processes(names: &[&str]) -> bool {
    let processes = match win32::process_ids_by_name(names) {
        Ok(processes) => processes,
        Err(e) => {
            eprintln!("[!] Не удалось получить список процессов Windows: {e}");
            return false;
        }
    };
    let mut ok = true;
    for (pid, name) in processes {
        if pid == std::process::id() {
            continue;
        }
        let image = match win32::process_image_path(pid) {
            Ok(Some(image)) => image,
            Ok(None) => continue,
            Err(e) => {
                eprintln!("[!] Не удалось проверить путь {name} (PID {pid}); процесс не был остановлен: {e}");
                ok = false;
                continue;
            }
        };
        let canonical = match image.canonicalize() {
            Ok(path) => path,
            Err(e) => {
                eprintln!(
                    "[!] Не удалось проверить принадлежность {} (PID {pid}): {e}",
                    image.display()
                );
                ok = false;
                continue;
            }
        };
        if !is_bridge_package_image(&canonical, names) {
            continue;
        }
        if win32::kill_owned_process(pid, std::slice::from_ref(&canonical)) {
            println!(
                "[+] Остановлен процесс [PID {pid}]: {}",
                canonical.display()
            );
        } else if !matches!(win32::process_image_path(pid), Ok(None)) {
            eprintln!(
                "[!] Не удалось остановить {} [PID {pid}].",
                canonical.display()
            );
            ok = false;
        }
    }
    ok
}

#[cfg(not(windows))]
fn stop_package_processes(_names: &[&str]) -> bool {
    true
}

/// Removes the installation’s services, startup entries, and firewall rules.
pub fn cmd_remove_all(base_dir: &Path) -> bool {
    if !is_admin() {
        println!("\n[!] Ошибка: Для удаления служб требуются права Администратора.");
        return false;
    }

    println!("\n[*] Остановка и удаление всех служб...");
    cleanup_legacy_startup_entries(base_dir);
    let startup_removed = !is_startup_enabled();
    let bridge_stopped = cmd_stop(base_dir);
    // Stop owners first, so old daemons cannot respawn their Telegram helpers.
    let copies_stopped = stop_package_processes(&["ZapretTVBridge.exe", "ZapretTVBridge_old.exe"]);
    let telegram_stopped = stop_package_processes(&["tgwsproxy.exe"]);
    let service_removed = cmd_remove_strategy();
    // The SCM handles its own instance. This only cleans up a standalone winws
    // that belonged to an old Bridge package, rather than every Zapret on the PC.
    let zapret_processes_stopped = service_removed && stop_package_processes(&["winws.exe"]);
    for (name, _) in INBOUND_RULES {
        delete_firewall_rule(name);
    }
    delete_firewall_rule(LEGACY_QUIC_RULE);
    let ok = startup_removed
        && bridge_stopped
        && copies_stopped
        && telegram_stopped
        && zapret_processes_stopped;
    if ok {
        println!("[+] Службы и процессы найденных установок остановлены, автозапуск удалён.");
    } else {
        eprintln!("[!] Не удалось полностью остановить процессы или удалить службы и автозапуск.");
    }
    ok
}

/// Starts the bridge and waits for the spawned process to report readiness.
pub fn cmd_start(base_dir: &Path) -> bool {
    unblock_package_executables(base_dir);
    if let (true, Some(pid)) = is_bridge_running(base_dir) {
        println!("[i] Zapret TV Bridge уже запущен в фоне [PID: {pid}].");
        return true;
    }
    let mut cmd = match std::env::current_exe() {
        Ok(exe) => Command::new(exe),
        Err(e) => {
            eprintln!("[!] Не удалось определить путь к шлюзу: {e}");
            return false;
        }
    };
    cmd.arg("--daemon")
        .current_dir(base_dir)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP);

    println!("[*] Запуск Zapret TV & Mobile Bridge...");
    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(e) => {
            eprintln!("[!] Ошибка запуска фонового процесса: {e}");
            crate::logger::append_daemon_log(base_dir, &format!("start failed: spawn error: {e}"));
            return false;
        }
    };
    let pid_file = base_dir.join("tv_proxy.pid");
    let child_pid = child.id();
    for _ in 0..50 {
        match child.try_wait() {
            Ok(Some(status)) => {
                eprintln!("[!] Шлюз завершился до запуска: {status}. См. tv_proxy.log.");
                crate::logger::append_daemon_log(
                    base_dir,
                    &format!("start failed: daemon exited early: {status}"),
                );
                return false;
            }
            Err(e) => {
                eprintln!("[!] Не удалось проверить процесс шлюза: {e}");
                break;
            }
            Ok(None) if read_pid(&pid_file) == Some(child_pid) => {
                println!("[+] Шлюз запущен в фоне [PID: {child_pid}].");
                return true;
            }
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(200)),
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    eprintln!("[!] Шлюз не подтвердил запуск. Проверьте доступность портов и права записи в папку программы (tv_proxy.log).");
    crate::logger::append_daemon_log(
        base_dir,
        "start failed: daemon did not publish tv_proxy.pid in time",
    );
    false
}

#[cfg(windows)]
fn stop_dir_processes(base_dir: &Path, names: &[&str], err_label: &str) -> bool {
    let candidates: Vec<_> = names
        .iter()
        .flat_map(|name| [base_dir.join(name), base_dir.join("bin").join(name)])
        .collect();
    let processes = match win32::process_ids_by_name(names) {
        Ok(processes) => processes,
        Err(error) => {
            eprintln!("[!] Не удалось получить список процессов Windows: {error}");
            return false;
        }
    };
    for (pid, _) in processes {
        if pid != std::process::id()
            && win32::process_matches(pid, &candidates)
            && !win32::kill_owned_process(pid, &candidates)
            && win32::process_matches(pid, &candidates)
        {
            eprintln!("[!] {err_label} [PID {pid}].");
            return false;
        }
    }
    true
}

/// Stops any `tgwsproxy.exe` launcher and worker processes belonging to `base_dir`.
pub fn stop_tg_processes(base_dir: &Path) -> bool {
    let mut stopped =
        stop_recorded_process(&base_dir.join("tg_proxy.pid"), &tg_exe_candidates(base_dir));
    #[cfg(windows)]
    {
        stopped &= stop_dir_processes(
            base_dir,
            &["tgwsproxy.exe"],
            "Не удалось остановить дочерний процесс tgwsproxy",
        );
    }
    stopped
}

/// Stops only the processes owned by this installation.
pub fn cmd_stop(base_dir: &Path) -> bool {
    let mut bridge_stopped =
        stop_recorded_process(&base_dir.join("tv_proxy.pid"), &bridge_candidates());
    #[cfg(windows)]
    {
        bridge_stopped &= stop_dir_processes(
            base_dir,
            &["ZapretTVBridge.exe", "ZapretTVBridge_old.exe"],
            "Не удалось остановить процесс шлюза в этой папке",
        );
    }
    if !bridge_stopped {
        return false;
    }
    // A stopped bridge cannot serve `proxy.pac`, so leaving the PC pointed at it would look like
    // "the internet broke". Clearing the PAC keeps the stop reversible and offline-safe.
    if crate::system_proxy::is_enabled(base_dir) {
        let _ = win32::clear_system_proxy();
    }
    let tg_stopped = stop_tg_processes(base_dir);
    let _ = std::fs::remove_file(base_dir.join("tv_proxy.ip"));
    if tg_stopped {
        println!("[+] Zapret TV Bridge остановлен.");
    }
    tg_stopped
}

/// Stop untracked copies/children that can lock files in this update destination.
/// The updater has already stopped SCM and disabled autostart. Unlike remove-all,
/// this operation never stops executables from other installations.
pub fn cmd_stop_update_processes(base_dir: &Path) -> bool {
    #[cfg(windows)]
    {
        for names in [
            &["ZapretTVBridge.exe", "ZapretTVBridge_old.exe"][..],
            &["tgwsproxy.exe", "winws.exe"][..],
        ] {
            if !stop_dir_processes(base_dir, names, "Не удалось остановить процесс в папке обновления") {
                return false;
            }
        }
        true
    }
    #[cfg(not(windows))]
    {
        let _ = base_dir;
        false
    }
}

/// Restarts the bridge background daemon and refreshes services.
pub fn cmd_restart(base_dir: &Path) -> bool {
    println!("[*] Перезапуск сервисов...");
    if win32::service_state("zapret") == Ok(Some(4))
        && !(stop_zapret_service_only()
            && win32::service_start("zapret")
            && wait_for_zapret(true))
    {
        eprintln!("[!] Не удалось перезапустить службу Zapret.");
        return false;
    }
    cmd_stop(base_dir) && cmd_start(base_dir)
}

/// Displays bridge status, IP, port, and client setup links.
/// Prints the version line the console banner and the packaged smoke test both expect.
pub fn print_version() {
    println!(
        "ZAPRET TV & MOBILE BRIDGE MANAGER v{}",
        env!("CARGO_PKG_VERSION")
    );
}

pub fn cmd_status(base_dir: &Path) {
    let (is_running, pid) = is_bridge_running(base_dir);
    let (zapret_running, zapret_strat) = get_zapret_service_status();
    let startup_enabled = is_startup_enabled();
    let local_ip = pac::get_local_ip();

    let secret_file = base_dir.join("tg_secret.txt");
    let tg_secret = std::fs::read_to_string(&secret_file)
        .unwrap_or_default()
        .trim()
        .to_string();

    println!();
    println!("  ==================================================");
    println!("  ZAPRET TV & MOBILE BRIDGE -- СТАТУС СЕРВИСА");
    println!("  ==================================================");

    if zapret_running {
        let strat_str = if !zapret_strat.is_empty() {
            format!(" [{}]", zapret_strat)
        } else {
            "".to_string()
        };
        println!("  Служба Zapret:  АКТИВНА{}", strat_str);
    } else {
        println!("  Служба Zapret:  ОСТАНОВЛЕНА");
    }

    if is_running {
        let pid_str = if let Some(p) = pid {
            format!(" [PID: {}]", p)
        } else {
            "".to_string()
        };
        println!("  Мост [Bridge]:  АКТИВЕН{}", pid_str);
        println!("  Адрес:          http://{}:8080/", local_ip);
        println!("  PAC URL:        http://{}:8080/proxy.pac", local_ip);
        println!("  Smart TV:       IP {}  Порт 8080", local_ip);
        if !tg_secret.is_empty() {
            let link_secret = format_telegram_secret(&tg_secret);
            let (tg_running, tg_pid) = is_tg_proxy_running(base_dir);
            let tg_tag = if tg_running {
                if let Some(p) = tg_pid {
                    format!(" [АКТИВЕН - PID: {}]", p)
                } else {
                    " [АКТИВЕН]".to_string()
                }
            } else {
                " [ОСТАНОВЛЕН]".to_string()
            };
            println!(
                "  Telegram (tgwsproxy): tg://proxy?server={}&port=1443&secret={}{}",
                local_ip, link_secret, tg_tag
            );
        }
    } else {
        println!("  Мост [Bridge]:  ОСТАНОВЛЕН [Фоновый процесс не запущен]");
        println!("  Локальный IP:   {}", local_ip);
    }

    println!(
        "  Автозагрузка:   {}",
        if startup_enabled {
            "[Включена]"
        } else {
            "[ОТКЛЮЧЕНА — после перезагрузки шлюз не запустится. Включите: --startup-enable]"
        }
    );
    if startup_enabled {
        if let Some(last) = startup_task_last_result() {
            match last.0 {
                // 0 = success, 267008 = still running (the task action already returned).
                0 | 267008 => println!("  Автозапуск:     последний запуск {:?} — успешно", last.1),
                // 267011 = 0x41303, "the task has not yet run": not an error, just a logon that
                // has not happened since the task was created. Reporting it as a failure taught the
                // user to ignore the line that is supposed to warn them.
                267011 => println!(
                    "  Автозапуск:     задача создана, но ещё ни разу не выполнялась — войдите в Windows заново"
                ),
                code => println!(
                    "  Автозапуск:     последний запуск {:?} — ошибка Планировщика {code}",
                    last.1
                ),
            }
        }
    }
    println!("  --------------------------------------------------");
    println!();
}

/// Returns `DOMAIN\\User` of the account running this process, as `schtasks /ru` expects it.
fn current_user_account() -> Option<String> {
    let user = std::env::var("USERNAME").ok().filter(|u| !u.is_empty())?;
    match std::env::var("USERDOMAIN") {
        Ok(domain) if !domain.is_empty() && !domain.eq_ignore_ascii_case("WORKGROUP") => {
            Some(format!("{domain}\\{user}"))
        }
        _ => Some(user),
    }
}

/// Reads the exit code and finish time of the last `Zapret_TV_Bridge` task run.
///
/// A logon autostart is silent, so without this the user only sees "it did not start" with no way
/// to tell a missing task from a task whose action failed.
pub fn startup_task_last_result() -> Option<(i64, String)> {
    // `schtasks` prints field names in the system language, so the state is read through
    // PowerShell, whose property names do not depend on the Windows display language.
    let mut cmd = Command::new("powershell");
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    let out = cmd
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "$i = Get-ScheduledTaskInfo -TaskName 'Zapret_TV_Bridge' -ErrorAction Stop; \
             $t = if ($i.LastRunTime -and $i.LastRunTime.Year -gt 1999) { $i.LastRunTime.ToString('yyyy-MM-dd HH:mm') } else { '' }; \
             Write-Output ($i.LastTaskResult.ToString() + '|' + $t)",
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let line = text.lines().find(|l| l.contains('|'))?;
    let (code, when) = line.split_once('|')?;
    Some((
        code.trim().parse::<i64>().ok()?,
        if when.trim().is_empty() {
            "—".to_string()
        } else {
            when.trim().to_string()
        },
    ))
}

/// Toggles Windows autostart.
pub fn cmd_toggle_startup(base_dir: &Path) {
    let enabled = is_startup_enabled();
    cmd_startup(!enabled, base_dir);
}

/// Configures silent Windows logon autostart for Zapret service and Bridge daemon.
/// Registers a direct Task Scheduler `CreateProcess` action (no `WScript.Shell` / `ShellExecute`)
/// and clears NTFS `Zone.Identifier` streams so Windows never shows an `.exe` confirmation dialog.
pub fn cmd_startup(enable: bool, base_dir: &Path) -> bool {
    if !cfg!(windows) || !is_admin() {
        eprintln!("[!] Для настройки автозапуска нужна Windows и права администратора.");
        return false;
    }
    cleanup_legacy_startup_entries(base_dir);
    if !enable {
        let ok = !is_startup_enabled();
        if ok {
            println!("[+] Автозагрузка шлюза отключена.");
        } else {
            eprintln!("[!] Не удалось удалить запись автозапуска шлюза.");
        }
        return ok;
    }

    unblock_package_executables(base_dir);

    let Ok(exe) = std::env::current_exe() else {
        eprintln!("[!] Не удалось определить путь к шлюзу.");
        return false;
    };

    let _ = Command::new("sc")
        .args(["config", "zapret", "start=", "auto"])
        .output();
    let _ = Command::new("sc")
        .args(["config", "zapret", "depend=", "BFE/Tcpip"])
        .output();

    // Launch `ZapretTVBridge.exe --start` directly via Task Scheduler (`CreateProcess`, `ONLOGON`).
    // Unlike `wscript.exe` + `WScript.Shell.Run`, Task Scheduler does not go through
    // `ShellExecuteEx` / Attachment Manager, so Windows never displays an "Open File - Security
    // Warning" or UAC confirmation dialog on reboot, and `--start` spawns `--daemon` with
    // `CREATE_NO_WINDOW` (zero console flash).
    //
    // The task runs as the invoking user, not `SYSTEM`. The daemon writes `tv_proxy.pid`/`ip` and
    // logs into the program folder; a `SYSTEM`-run daemon inherits a different profile and cannot
    // inherit the desktop session, which is what makes a logon launch look like "nothing started"
    // even though the task succeeded. The account is only passed when it is known.
    let action = format!("\"{}\" --start", exe.display());
    let account = current_user_account();
    let mut attempts: Vec<Vec<String>> = Vec::new();
    if let Some(user) = &account {
        attempts.push(vec![
            "/create".into(),
            "/tn".into(),
            "Zapret_TV_Bridge".into(),
            "/tr".into(),
            action.clone(),
            "/sc".into(),
            "onlogon".into(),
            "/ru".into(),
            user.clone(),
            "/rl".into(),
            "highest".into(),
            "/f".into(),
        ]);
    }
    // No account or the interactive one failed: fall back to the SYSTEM task.
    attempts.push(vec![
        "/create".into(),
        "/tn".into(),
        "Zapret_TV_Bridge".into(),
        "/tr".into(),
        action.clone(),
        "/sc".into(),
        "onlogon".into(),
        "/ru".into(),
        "SYSTEM".into(),
        "/rl".into(),
        "highest".into(),
        "/f".into(),
    ]);
    let mut registered = false;
    for args in &attempts {
        let mut cmd = Command::new("schtasks");
        #[cfg(windows)]
        cmd.creation_flags(CREATE_NO_WINDOW);
        if command_succeeded(cmd.args(args), "Создание задачи автозапуска") {
            registered = true;
            break;
        }
    }
    if !registered {
        return false;
    }
    // Wait for the service to settle, so a strategy that dies on start is not reported as fine.
    let _ = win32::service_start_and_wait("zapret");
    println!("[+] Тихий автозапуск включён при входе в Windows (без окон подтверждения).");
    cmd_start(base_dir)
}

fn command_succeeded(cmd: &mut Command, action: &str) -> bool {
    match cmd.output() {
        Ok(output) if output.status.success() => true,
        Ok(output) => {
            eprintln!("[!] {action}: {}", output.status);
            false
        }
        Err(e) => {
            eprintln!("[!] {action}: {e}");
            false
        }
    }
}

const INBOUND_RULES: [(&str, &str); 3] = [
    ("Zapret TV Bridge (8080)", "8080"),
    ("Zapret TV Bridge SOCKS5 (1080)", "1080"),
    ("Zapret TV Bridge Telegram (1443)", "1443"),
];
const LEGACY_QUIC_RULE: &str = "Zapret TV Bridge - Block QUIC (UDP 443)";

fn delete_firewall_rule(name: &str) {
    let _ = Command::new("netsh")
        .args([
            "advfirewall",
            "firewall",
            "delete",
            "rule",
            &format!("name={name}"),
        ])
        .output();
}

/// Opens the default bridge ports on private LANs.
pub fn cmd_firewall() -> bool {
    if !cfg!(windows) || !is_admin() {
        eprintln!("[!] Для настройки брандмауэра нужна Windows и права администратора.");
        return false;
    }
    let Ok(exe) = std::env::current_exe() else {
        eprintln!("[!] Не удалось определить путь к шлюзу.");
        return false;
    };
    // Telegram may bind in a separate bundled executable, so its port cannot
    // be restricted to the bridge image alone.
    let program = format!("program={}", exe.display());
    delete_firewall_rule(LEGACY_QUIC_RULE);
    let mut ok = true;
    for (name, port) in INBOUND_RULES {
        delete_firewall_rule(name);
        let mut cmd = Command::new("netsh");
        cmd.args([
            "advfirewall",
            "firewall",
            "add",
            "rule",
            &format!("name={name}"),
            "dir=in",
            "action=allow",
            "protocol=TCP",
            &format!("localport={port}"),
            // Both profiles: Windows classifies a fresh Wi-Fi as "public" until the user marks it
            // private, and a phone on the same router is then silently blocked from the gateway.
            "profile=private,public",
            "remoteip=localsubnet",
        ]);
        if port != "1443" {
            cmd.arg(&program);
        }
        ok &= command_succeeded(&mut cmd, &format!("Правило брандмауэра для TCP {port}"));
    }
    if ok {
        println!("[+] Добавлены правила TCP 8080, 1080 и 1443 для локальной сети (частный и общедоступный профиль).");
    }
    ok
}

pub fn cmd_fix_proxy() {
    let base_dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    cmd_fix_proxy_at(&base_dir);
}

/// Toggles the opt-in PC PAC proxy from the command line.
pub fn cmd_set_pc_proxy(base_dir: &Path, enabled: bool) -> bool {
    let port = std::env::var("BRIDGE_PROXY_ADDR")
        .ok()
        .and_then(|addr| addr.rsplit(':').next()?.parse::<u16>().ok())
        .unwrap_or(8080);
    match crate::system_proxy::set_enabled(base_dir, port, enabled) {
        Ok(msg) => {
            println!("[+] {msg}");
            true
        }
        Err(err) => {
            eprintln!("[!] {err}");
            false
        }
    }
}

/// Same as [`cmd_fix_proxy`], with an explicit installation directory.
pub fn cmd_fix_proxy_at(base_dir: &Path) {
    // Clears the opt-in PC PAC switch too, so the daemon cannot re-apply it on the next start.
    if crate::system_proxy::is_enabled(base_dir) {
        let _ = std::fs::remove_file(base_dir.join(crate::system_proxy::FLAG_FILE));
    }
    #[cfg(windows)]
    {
        win32::clear_system_proxy();
    }

    println!("[+] Системный прокси Windows очищен (прямое подключение).");
}

/// Opens URL in default system browser.
pub fn cmd_open_browser(url: &str) {
    win32::open_url(url);
}

/// Performs network latency diagnostics tests.
pub fn cmd_test() {
    println!();
    println!("  ==================================================");
    println!("  ДИАГНОСТИКА СЕТИ И DNS-OVER-HTTPS (DoH)");
    println!("  ==================================================");

    let targets = [
        ("Cloudflare DNS (1.1.1.1:53)", "1.1.1.1:53"),
        ("Google DNS (8.8.8.8:53)", "8.8.8.8:53"),
        ("Local Gateway / Proxy (127.0.0.1:8080)", "127.0.0.1:8080"),
    ];

    for (name, addr_str) in &targets {
        if let Ok(addr) = addr_str.parse::<std::net::SocketAddr>() {
            let t0 = std::time::Instant::now();
            match std::net::TcpStream::connect_timeout(
                &addr,
                std::time::Duration::from_millis(1500),
            ) {
                Ok(_) => {
                    let lat = t0.elapsed().as_secs_f64() * 1000.0;
                    println!("  [OK]   {:<38}  Задержка: {:.1} мс", name, lat);
                }
                Err(e) => {
                    println!("  [FAIL] {:<38}  Ошибка: {}", name, e);
                }
            }
        }
    }
    println!("  --------------------------------------------------");
    println!();
}

/// Chromium-based browser profile target definition.
struct BrowserTarget {
    name: &'static str,
    relative_path: &'static str,
    is_roaming: bool,
}

const BROWSER_TARGETS: &[BrowserTarget] = &[
    BrowserTarget {
        name: "Microsoft Edge",
        relative_path: r"Microsoft\Edge\User Data\Local State",
        is_roaming: false,
    },
    BrowserTarget {
        name: "Google Chrome",
        relative_path: r"Google\Chrome\User Data\Local State",
        is_roaming: false,
    },
    BrowserTarget {
        name: "Brave Browser",
        relative_path: r"BraveSoftware\Brave-Browser\User Data\Local State",
        is_roaming: false,
    },
    BrowserTarget {
        name: "Yandex Browser",
        relative_path: r"Yandex\YandexBrowser\User Data\Local State",
        is_roaming: false,
    },
    BrowserTarget {
        name: "Vivaldi",
        relative_path: r"Vivaldi\User Data\Local State",
        is_roaming: false,
    },
    BrowserTarget {
        name: "Chromium",
        relative_path: r"Chromium\User Data\Local State",
        is_roaming: false,
    },
    BrowserTarget {
        name: "Opera",
        relative_path: r"Opera Software\Opera Stable\Local State",
        is_roaming: true,
    },
    BrowserTarget {
        name: "Opera GX",
        relative_path: r"Opera Software\Opera GX Stable\Local State",
        is_roaming: true,
    },
];

/// Updates a Chromium Local State JSON string to ensure `enable-parallel-downloading@1`
/// is present in `browser.enabled_labs_experiments`.
/// Returns `(updated_json_string, modified_bool)`.
pub fn enable_parallel_downloading_in_json(
    content: &str,
) -> Result<(String, bool), serde_json::Error> {
    let mut val: serde_json::Value = serde_json::from_str(content)?;
    let mut modified = false;

    if let serde_json::Value::Object(ref mut root) = val {
        let browser_entry = root
            .entry("browser")
            .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()));

        if let serde_json::Value::Object(ref mut browser_map) = browser_entry {
            let experiments_entry = browser_map
                .entry("enabled_labs_experiments")
                .or_insert_with(|| serde_json::Value::Array(Vec::new()));

            if let serde_json::Value::Array(ref mut exp_arr) = experiments_entry {
                let initial_len = exp_arr.len();
                exp_arr.retain(|x| {
                    x.as_str() != Some("enable-parallel-downloading@2")
                        && x.as_str() != Some("enable-quic@1")
                });
                if exp_arr.len() != initial_len {
                    modified = true;
                }

                if !exp_arr
                    .iter()
                    .any(|x| x.as_str() == Some("enable-parallel-downloading@1"))
                {
                    exp_arr.push(serde_json::Value::String(
                        "enable-parallel-downloading@1".to_string(),
                    ));
                    modified = true;
                }

                if !exp_arr.iter().any(|x| x.as_str() == Some("enable-quic@2")) {
                    exp_arr.push(serde_json::Value::String("enable-quic@2".to_string()));
                    modified = true;
                }
            }
        }
    }

    if modified {
        let new_content = serde_json::to_string(&val)?;
        Ok((new_content, true))
    } else {
        Ok((content.to_string(), false))
    }
}

/// Scans installed Chromium-based browsers across all user profiles and automatically enables
/// multi-threaded parallel downloading (`enable-parallel-downloading@1`) to eliminate throughput drops.
pub fn cmd_optimize_browsers() -> usize {
    println!();
    println!("  ==================================================");
    println!("  ОПТИМИЗАЦИЯ СКОРОСТИ ЗАГРУЗКИ В БРАУЗЕРАХ");
    println!("  (Параллельная многопоточная загрузка Chromium)");
    println!("  ==================================================");

    let mut roots: Vec<(PathBuf, bool)> = Vec::new();

    if let Ok(local_appdata) = std::env::var("LOCALAPPDATA") {
        roots.push((PathBuf::from(local_appdata), false));
    }
    if let Ok(appdata) = std::env::var("APPDATA") {
        roots.push((PathBuf::from(appdata), true));
    }

    #[cfg(windows)]
    {
        if let Ok(entries) = std::fs::read_dir(r"C:\Users") {
            for entry in entries.flatten() {
                let user_dir = entry.path();
                if user_dir.is_dir() {
                    let local = user_dir.join("AppData").join("Local");
                    if local.is_dir() {
                        roots.push((local, false));
                    }
                    let roaming = user_dir.join("AppData").join("Roaming");
                    if roaming.is_dir() {
                        roots.push((roaming, true));
                    }
                }
            }
        }
    }

    let mut processed_paths = std::collections::HashSet::new();
    let mut modified_count = 0;
    let mut found_count = 0;

    for (root_dir, is_roaming) in &roots {
        for target in BROWSER_TARGETS {
            if target.is_roaming == *is_roaming {
                let state_file = root_dir.join(target.relative_path);
                if state_file.is_file() {
                    let canonical = state_file
                        .canonicalize()
                        .unwrap_or_else(|_| state_file.clone());
                    if !processed_paths.insert(canonical) {
                        continue;
                    }

                    found_count += 1;
                    match std::fs::read_to_string(&state_file) {
                        Ok(content) => match enable_parallel_downloading_in_json(&content) {
                            Ok((new_content, changed)) => {
                                if changed {
                                    let bak_file = state_file.with_extension("bak");
                                    let _ = std::fs::copy(&state_file, &bak_file);
                                    if std::fs::write(&state_file, new_content).is_ok() {
                                        println!("  [+] {}: многопоточная параллельная загрузка успешно включена!", target.name);
                                        modified_count += 1;
                                    } else {
                                        println!(
                                            "  [!] {}: ошибка записи файла Local State",
                                            target.name
                                        );
                                    }
                                } else {
                                    println!(
                                        "  [*] {}: многопоточная загрузка уже была активна",
                                        target.name
                                    );
                                }
                            }
                            Err(e) => {
                                println!("  [!] {}: ошибка структуры JSON ({})", target.name, e);
                            }
                        },
                        Err(e) => {
                            println!("  [!] {}: ошибка чтения файла ({})", target.name, e);
                        }
                    }
                }
            }
        }
    }

    if found_count == 0 {
        println!("  [*] Совместимые Chromium браузеры не найдены.");
    } else {
        println!("  --------------------------------------------------");
        println!(
            "  [+] Обработано браузеров: {}, оптимизировано новых: {}",
            found_count, modified_count
        );

        #[cfg(windows)]
        {
            let browser_exes = [
                "msedge.exe",
                "chrome.exe",
                "brave.exe",
                "browser.exe",
                "opera.exe",
                "vivaldi.exe",
            ];
            let running = win32::find_running_exes(&browser_exes);
            if !running.is_empty() {
                println!();
                println!(
                    "  [!] Внимание: Обнаружены открытые браузеры ({}).",
                    running.join(", ")
                );
                println!(
                    "      Для вступления изменений в силу закройте и снова откройте браузер."
                );
            }
        }
        #[cfg(windows)]
        {
            // Configure Post-Quantum TLS policy (disables Kyber to allow TLS ClientHello desynchronization)
            for pol_key in [
                r"SOFTWARE\Policies\Microsoft\Edge",
                r"SOFTWARE\Policies\Google\Chrome",
            ] {
                win32::reg_set_dword(
                    win32::HKEY_LOCAL_MACHINE,
                    pol_key,
                    "PostQuantumKeyAgreementEnabled",
                    0,
                );
                // Remove DoH policies to preserve local ISP CDN caching for video streaming
                win32::reg_delete_value(win32::HKEY_LOCAL_MACHINE, pol_key, "DnsOverHttpsMode");
                win32::reg_delete_value(
                    win32::HKEY_LOCAL_MACHINE,
                    pol_key,
                    "DnsOverHttpsTemplates",
                );
            }
        }
    }
    println!("  --------------------------------------------------\n");
    modified_count
}

fn normalize_domain(raw: &str) -> Option<String> {
    let mut d = raw.trim().to_ascii_lowercase();
    if let Some(rest) = d.strip_prefix("https://") {
        d = rest.to_string();
    } else if let Some(rest) = d.strip_prefix("http://") {
        d = rest.to_string();
    }
    if let Some(idx) = d.find([':', '/']) {
        d.truncate(idx);
    }
    let d = d.trim_matches('.').to_string();
    if d.is_empty() || !d.contains('.') {
        return None;
    }
    let labels: Vec<&str> = d.split('.').collect();
    if labels.len() == 4
        && labels
            .iter()
            .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
    {
        return None;
    }
    const IGNORED: &[&str] = &[
        ".local",
        ".lan",
        ".home",
        ".internal",
        ".in-addr.arpa",
        ".ip6.arpa",
    ];
    if IGNORED.iter().any(|suffix| d.ends_with(suffix)) {
        return None;
    }
    Some(d)
}

fn load_domain_file(path: &Path, into: &mut std::collections::HashSet<String>) {
    let Ok(text) = std::fs::read_to_string(path) else {
        return;
    };
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(domain) = normalize_domain(line) {
            into.insert(domain);
        }
    }
}

fn domains_from_packed_json(path: &Path) -> std::collections::HashSet<String> {
    let mut domains = std::collections::HashSet::new();
    let Ok(text) = std::fs::read_to_string(path) else {
        return domains;
    };
    let Ok(data) = serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(&text) else {
        println!("  [!] Не удалось прочитать {}", path.display());
        return domains;
    };
    for (key, value) in data {
        let Ok(width) = key.parse::<usize>() else {
            continue;
        };
        if width == 0 {
            continue;
        }
        let Some(packed) = value.as_str() else {
            continue;
        };
        let mut offset = 0;
        while offset + width <= packed.len()
            && packed.is_char_boundary(offset)
            && packed.is_char_boundary(offset + width)
        {
            let slice = &packed[offset..offset + width];
            offset += width;
            if let Some(domain) = normalize_domain(slice.trim()) {
                domains.insert(domain);
            }
        }
    }
    domains
}

/// Writes `lists/list-general.txt` from the local rule database. No Python.
pub fn sync_hostlists(base_dir: &Path) -> std::io::Result<usize> {
    let lists_dir = base_dir.join("lists");
    std::fs::create_dir_all(&lists_dir)?;
    let mut exclude = std::collections::HashSet::new();
    load_domain_file(&lists_dir.join("list-exclude.txt"), &mut exclude);
    load_domain_file(&lists_dir.join("list-exclude-user.txt"), &mut exclude);

    let mut domains = std::collections::HashSet::new();
    load_domain_file(&lists_dir.join("list-general.txt"), &mut domains);
    let kept = domains.len();
    println!("  [*] Сохранено {kept} существующих доменов из list-general.txt");
    let from_json = domains_from_packed_json(&base_dir.join("routing_rules.json"));
    println!(
        "  [+] Из локальной базы извлечено {} доменов",
        from_json.len()
    );
    domains.extend(from_json);
    domains.retain(|d| !exclude.contains(d));

    let mut cleaned: Vec<String> = domains.into_iter().collect();
    cleaned.sort();
    let gen_path = lists_dir.join("list-general.txt");
    let tmp_path = lists_dir.join("list-general.txt.tmp");
    {
        use std::io::Write;
        let file = std::fs::File::create(&tmp_path)?;
        let mut writer = std::io::BufWriter::new(file);
        writeln!(
            writer,
            "# Auto-generated comprehensive domain list by Zapret TV Bridge"
        )?;
        writeln!(writer, "# Total domains: {}", cleaned.len())?;
        writeln!(writer)?;
        for domain in &cleaned {
            writeln!(writer, "{domain}")?;
        }
        writer.flush()?;
    }
    std::fs::rename(&tmp_path, &gen_path)?;
    Ok(cleaned.len())
}

/// Synchronizes the rule database and restarts the Zapret service. Does not call Python.
pub fn cmd_sync_rules(base_dir: &Path) -> bool {
    if !is_admin() {
        eprintln!("[!] Для синхронизации правил требуются права администратора.");
        return false;
    }
    println!();
    println!("  ==================================================");
    println!("  СИНХРОНИЗАЦИЯ БАЗЫ ПРАВИЛ (660,000+ ДОМЕНОВ)");
    println!("  ==================================================");
    println!("  [*] Запуск синка базы правил...");

    match sync_hostlists(base_dir) {
        Ok(count) => {
            println!("  [+] База правил обновлена: {count} доменов");
            println!("  [*] Перезапуск службы Zapret для применения новых правил...");
            if stop_zapret_service_only()
                && win32::service_start("zapret")
                && wait_for_zapret(true)
            {
                println!("  [+] Служба Zapret перезапущена.");
                true
            } else {
                println!("  [!] Служба Zapret не запустилась. Списки уже записаны.");
                false
            }
        }
        Err(e) => {
            eprintln!("  [!] Не удалось записать списки: {e}");
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_cleanup_requires_the_bridge_package_layout() {
        let temp = std::env::temp_dir().join(format!("ztb_legacy_cleanup_{}", std::process::id()));
        let legacy = temp.join("old Bridge");
        let unrelated = temp.join("other zapret distribution");
        for root in [&legacy, &unrelated] {
            for folder in ["bin", "lists", "presets"] {
                std::fs::create_dir_all(root.join(folder)).unwrap();
            }
        }
        std::fs::write(
            legacy.join("service.bat"),
            "@echo off\r\nset BRIDGE_EXE=bin\\ZapretTVBridge.exe\r\n",
        )
        .unwrap();
        std::fs::write(unrelated.join("service.bat"), "@echo off\r\nwinws.exe\r\n").unwrap();

        assert!(is_bridge_package_image(
            &legacy.join("bin/ZapretTVBridge.exe"),
            &["ZapretTVBridge.exe", "ZapretTVBridge_old.exe"]
        ));
        assert!(is_bridge_package_image(
            &legacy.join("bin/ZapretTVBridge_old.exe"),
            &["ZapretTVBridge.exe", "ZapretTVBridge_old.exe"]
        ));
        assert!(is_bridge_package_image(
            &legacy.join("ZapretTVBridge_old.exe"),
            &["ZapretTVBridge.exe", "ZapretTVBridge_old.exe"]
        ));
        assert!(is_bridge_package_image(
            &legacy.join("bin/winws.exe"),
            &["winws.exe"]
        ));
        assert!(is_bridge_package_image(
            &legacy.join("bin/TgWsProxy.exe"),
            &["tgwsproxy.exe"]
        ));
        assert!(!is_bridge_package_image(
            &unrelated.join("bin/winws.exe"),
            &["winws.exe"]
        ));
        assert!(!is_bridge_package_image(
            &unrelated.join("ZapretTVBridge.exe"),
            &["ZapretTVBridge.exe", "ZapretTVBridge_old.exe"]
        ));
        assert!(!is_bridge_package_image(
            &legacy.join("bin/other.exe"),
            &["ZapretTVBridge.exe", "ZapretTVBridge_old.exe"]
        ));
        assert!(!is_bridge_package_image(
            &legacy.join("nested/bin/winws.exe"),
            &["winws.exe"]
        ));
        std::fs::remove_dir_all(temp).unwrap();
    }

    #[cfg(any(windows, target_os = "linux"))]
    #[test]
    fn stale_pid_does_not_identify_bridge() {
        let dir = std::env::temp_dir().join(format!("ztb_stale_pid_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let pid_file = dir.join("tv_proxy.pid");
        std::fs::write(&pid_file, "invalid\n").unwrap();
        assert_eq!(is_bridge_running(&dir), (false, None));
        assert!(stop_recorded_process(&pid_file, &bridge_candidates()));
        assert!(!pid_file.exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_enable_parallel_downloading_empty_json() {
        let raw = "{}";
        let (updated, changed) = enable_parallel_downloading_in_json(raw).expect("should succeed");
        assert!(changed);
        let parsed: serde_json::Value = serde_json::from_str(&updated).unwrap();
        let exp = parsed["browser"]["enabled_labs_experiments"]
            .as_array()
            .unwrap();
        assert_eq!(exp.len(), 2);
        assert!(exp.iter().any(|v| v == "enable-parallel-downloading@1"));
        assert!(exp.iter().any(|v| v == "enable-quic@2"));
    }

    #[test]
    fn test_sync_hostlists_merges_packed_json_without_python() {
        let dir = std::env::temp_dir().join(format!("ztb-sync-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("lists")).unwrap();
        std::fs::write(dir.join("lists").join("list-general.txt"), "keep.example\n").unwrap();
        std::fs::write(dir.join("lists").join("list-exclude.txt"), "bad.example\n").unwrap();
        std::fs::write(
            dir.join("routing_rules.json"),
            r#"{"11":"example.combad.example"}"#,
        )
        .unwrap();

        let count = sync_hostlists(&dir).unwrap();
        let text = std::fs::read_to_string(dir.join("lists").join("list-general.txt")).unwrap();
        assert_eq!(count, 2);
        assert!(text.contains("keep.example"));
        assert!(text.contains("example.com"));
        assert!(!text.contains("bad.example"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_normalize_domain_rejects_addresses_and_local_names() {
        assert_eq!(
            normalize_domain("https://YouTube.com/watch"),
            Some("youtube.com".to_string())
        );
        assert_eq!(
            normalize_domain("  Example.COM. "),
            Some("example.com".to_string())
        );
        assert_eq!(normalize_domain("10.1.2.3"), None);
        assert_eq!(normalize_domain("printer.local"), None);
        assert_eq!(normalize_domain("nosuffix"), None);
    }

    #[test]
    fn test_enable_parallel_downloading_already_present() {
        let raw = r#"{"browser":{"enabled_labs_experiments":["enable-parallel-downloading@1","enable-quic@2"]}}"#;
        let (_updated, changed) = enable_parallel_downloading_in_json(raw).expect("should succeed");
        assert!(!changed);
    }

    #[test]
    fn test_enable_parallel_downloading_replaces_disabled() {
        let raw = r#"{"browser":{"enabled_labs_experiments":["enable-parallel-downloading@2","enable-quic@1","other-flag@1"]}}"#;
        let (updated, changed) = enable_parallel_downloading_in_json(raw).expect("should succeed");
        assert!(changed);
        let parsed: serde_json::Value = serde_json::from_str(&updated).unwrap();
        let exp = parsed["browser"]["enabled_labs_experiments"]
            .as_array()
            .unwrap();
        assert_eq!(exp.len(), 3);
        assert!(exp.iter().any(|v| v == "enable-parallel-downloading@1"));
        assert!(!exp.iter().any(|v| v == "enable-parallel-downloading@2"));
        assert!(exp.iter().any(|v| v == "enable-quic@2"));
        assert!(!exp.iter().any(|v| v == "enable-quic@1"));
        assert!(exp.iter().any(|v| v == "other-flag@1"));
    }

    #[cfg(windows)]
    #[test]
    fn test_unblock_package_executables_strips_zone_identifier_ads() {
        let dir = std::env::temp_dir().join(format!("ztb_unblock_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let bin = dir.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let dummy_exe = bin.join("dummy.exe");
        std::fs::write(&dummy_exe, b"MZ").unwrap();
        let ads = format!("{}:Zone.Identifier", dummy_exe.to_string_lossy());
        if std::fs::write(&ads, b"[ZoneTransfer]\r\nZoneId=3\r\n").is_ok() {
            assert!(std::fs::metadata(&ads).is_ok());
            unblock_package_executables(&dir);
            assert!(std::fs::metadata(&ads).is_err());
            assert!(dummy_exe.is_file());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod startup_tests {
    use super::*;

    #[test]
    fn logon_task_runs_as_the_invoking_user_not_system() {
        // `--start` writes tv_proxy.pid and the log next to the program; a SYSTEM task would run
        // in another profile and silently fail, so the interactive account must be preferred.
        let account = current_user_account();
        assert!(account.is_none() || !account.as_deref().unwrap().eq_ignore_ascii_case("SYSTEM"));
    }

    #[test]
    fn user_account_is_qualified_for_schtasks() {
        let user = std::env::var("USERNAME").unwrap_or_default();
        let account = current_user_account().expect("account");
        assert!(account.ends_with(&user));
        assert!(!account.starts_with("WORKGROUP\\"));
    }
}

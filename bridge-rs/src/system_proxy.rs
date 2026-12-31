//! Opt-in Windows system proxy (PAC) for the gateway PC itself.
//!
//! LAN clients reach the bridge through `proxy.pac`, but the gateway PC has always been forced
//! onto a direct connection (`fix_browsers.reg`, `--fix-proxy`), i.e. its own traffic left through
//! `winws.exe` only. That asymmetry is visible to users: a site that opens through the bridge on a
//! phone renders a "slow, half-empty" page in the PC browser, because the browser resolves names
//! with the system DNS and hopes the DPI desync is enough for every subdomain and every port.
//!
//! Enabling this option points the PC's WinINET proxy (Edge, Chrome, Yandex, Steam, launchers) at
//! `http://127.0.0.1:<port>/proxy.pac`, so the PC is routed by exactly the same rules, the same
//! DoH/DoT resolver and the same fallback IPs as the rest of the LAN.

use std::path::{Path, PathBuf};

use crate::win32;

/// File flag: the PC system proxy was explicitly turned on by the user.
pub const FLAG_FILE: &str = "system_proxy.enabled";
/// Written only when the bridge itself temporarily clears the PAC (stop/exit) while keeping
/// [`FLAG_FILE`], so the next start may restore it. If the PAC disappears without this marker,
/// the user (or Windows) switched it off and the daemon must not turn it back on.
pub const SUSPENDED_FILE: &str = "system_proxy.suspended";

/// The loopback PAC URL used by the gateway PC.
///
/// Always loopback on purpose: if the LAN address changes or the cable is unplugged, the PAC URL
/// keeps resolving instead of silently breaking every browser request on the PC.
pub fn pac_url(proxy_port: u16) -> String {
    format!("http://127.0.0.1:{proxy_port}/proxy.pac")
}

fn flag_path(base_dir: &Path) -> PathBuf {
    base_dir.join(FLAG_FILE)
}

fn suspended_path(base_dir: &Path) -> PathBuf {
    base_dir.join(SUSPENDED_FILE)
}

/// True when the user enabled the option (persisted next to `zapret_settings.json`).
pub fn is_enabled(base_dir: &Path) -> bool {
    flag_path(base_dir).is_file()
}

/// True when the Windows user registry already points at our PAC URL.
pub fn is_active(proxy_port: u16) -> bool {
    win32::system_pac_url().as_deref() == Some(pac_url(proxy_port).as_str())
}

fn is_our_pac_url(url: &str) -> bool {
    let Some(port) = url
        .strip_prefix("http://127.0.0.1:")
        .and_then(|rest| rest.strip_suffix("/proxy.pac"))
    else {
        return false;
    };
    !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit())
}

#[derive(Debug, PartialEq, Eq)]
enum SyncAction {
    Keep,
    Apply,
    Disable,
}

fn decide_sync(current: Option<&str>, suspended: bool, desired: &str) -> SyncAction {
    if current == Some(desired) {
        return SyncAction::Keep;
    }
    if suspended || current.is_some_and(is_our_pac_url) {
        return SyncAction::Apply;
    }
    // The flag exists, but Windows has no PAC of ours and we did not suspend it ourselves:
    // the user or another tool switched the script off. Honour that instead of re-enabling.
    SyncAction::Disable
}

/// Temporarily removes the PAC because the bridge is stopping. The opt-in flag is kept so the
/// next start restores the PAC, and the marker records that this removal was intentional.
pub fn suspend(base_dir: &Path) {
    if !cfg!(windows) || !is_enabled(base_dir) {
        return;
    }
    let _ = std::fs::write(suspended_path(base_dir), "suspended\n");
    let _ = win32::clear_system_proxy();
}

/// Enables or disables the option and applies it to the Windows registry immediately.
pub fn set_enabled(base_dir: &Path, proxy_port: u16, enabled: bool) -> Result<String, String> {
    if !cfg!(windows) {
        return Err("Системный прокси ПК настраивается только в Windows.".to_string());
    }

    if enabled {
        let url = pac_url(proxy_port);
        if !win32::set_system_pac(&url) {
            return Err(
                "Не удалось записать настройки прокси Windows (AutoConfigURL).".to_string()
            );
        }
        std::fs::write(flag_path(base_dir), format!("{url}\n"))
            .map_err(|e| format!("PAC включён, но не удалось сохранить флаг: {e}"))?;
        let _ = std::fs::remove_file(suspended_path(base_dir));
        Ok(format!(
            "Прокси ПК включён: системный прокси Windows указывает на {url}. \
             Браузер на этом ПК теперь идёт тем же путём, что и телефон."
        ))
    } else {
        // Remove the flag first: even if clearing the registry fails, a reboot must never
        // re-apply the PAC from a stale opt-in file.
        match std::fs::remove_file(flag_path(base_dir)) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!(
                    "Не удалось удалить флаг системного прокси: {e}"
                ))
            }
        }
        let _ = std::fs::remove_file(suspended_path(base_dir));
        if !win32::clear_system_proxy() {
            return Err(
                "Флаг снят, но не удалось очистить системный прокси Windows (AutoConfigURL).".to_string(),
            );
        }
        Ok(
            "Прокси ПК выключен: Windows снова использует прямое подключение, трафик ПК \
             обрабатывает только winws.exe."
                .to_string(),
        )
    }
}

/// Re-applies the PAC URL when the daemon starts after the bridge itself suspended it (or when
/// the configured port changed). If Windows has no PAC and the bridge did not suspend it, the
/// user/tool switched the script off, so the stale flag is dropped instead of forcing it back on.
pub fn sync_on_start(base_dir: &Path, proxy_port: u16) {
    if !cfg!(windows) {
        return;
    }
    let flag = flag_path(base_dir);
    let suspended = suspended_path(base_dir);
    if !flag.is_file() {
        let _ = std::fs::remove_file(&suspended);
        // The option is off in the panel: never leave our PAC active in Windows (for example
        // after a crash, an update or an old build that did not clean it up).
        if win32::system_pac_url().as_deref().is_some_and(is_our_pac_url) {
            let _ = win32::clear_system_proxy();
        }
        return;
    }
    let desired = pac_url(proxy_port);
    let current = win32::system_pac_url();
    match decide_sync(current.as_deref(), suspended.is_file(), &desired) {
        SyncAction::Keep => {
            let _ = std::fs::remove_file(&suspended);
        }
        SyncAction::Apply => {
            if win32::set_system_pac(&desired) {
                let _ = std::fs::write(&flag, format!("{desired}\n"));
                let _ = std::fs::remove_file(&suspended);
            }
        }
        SyncAction::Disable => {
            let _ = std::fs::remove_file(&flag);
            let _ = std::fs::remove_file(&suspended);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pac_url_is_loopback_and_port_specific() {
        assert_eq!(pac_url(8080), "http://127.0.0.1:8080/proxy.pac");
        assert_eq!(pac_url(18080), "http://127.0.0.1:18080/proxy.pac");
    }

    #[test]
    fn enabled_state_follows_the_flag_file() {
        let dir = std::env::temp_dir().join(format!(
            "ztb_sysproxy_{:016x}",
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(!is_enabled(&dir));

        std::fs::write(flag_path(&dir), "x\n").unwrap();
        assert!(is_enabled(&dir));

        std::fs::remove_file(flag_path(&dir)).unwrap();
        assert!(!is_enabled(&dir));

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn sync_keeps_current_pac_and_updates_only_our_old_url() {
        let desired = pac_url(8080);
        assert_eq!(decide_sync(Some(&desired), false, &desired), SyncAction::Keep);
        assert_eq!(
            decide_sync(Some(&pac_url(18080)), false, &desired),
            SyncAction::Apply
        );
        assert_eq!(decide_sync(None, true, &desired), SyncAction::Apply);
        assert_eq!(
            decide_sync(Some("http://192.168.1.2:8080/proxy.pac"), false, &desired),
            SyncAction::Disable
        );
    }

    #[test]
    fn sync_does_not_reenable_pac_switched_off_in_windows() {
        let desired = pac_url(8080);
        assert_eq!(decide_sync(None, false, &desired), SyncAction::Disable);
        assert_eq!(
            decide_sync(Some("http://127.0.0.1:8080/other.pac"), false, &desired),
            SyncAction::Disable
        );
        assert_eq!(decide_sync(Some(""), false, &desired), SyncAction::Disable);
    }

    #[test]
    fn our_pac_url_is_identified_by_loopback_port() {
        assert!(is_our_pac_url("http://127.0.0.1:8080/proxy.pac"));
        assert!(is_our_pac_url("http://127.0.0.1:18080/proxy.pac"));
        assert!(!is_our_pac_url("http://127.0.0.1:/proxy.pac"));
        assert!(!is_our_pac_url("http://192.168.1.2:8080/proxy.pac"));
        assert!(!is_our_pac_url("http://127.0.0.1:8080/other.pac"));
    }

    #[cfg(not(windows))]
    #[test]
    fn set_enabled_is_rejected_outside_windows() {
        let dir = std::env::temp_dir().join(format!(
            "ztb_sysproxy_reject_{:016x}",
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let res = set_enabled(&dir, 8080, true);
        assert!(res.is_err());
        assert!(!is_enabled(&dir));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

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

use std::path::Path;

use crate::win32;

/// File flag: the PC system proxy was explicitly turned on by the user.
pub const FLAG_FILE: &str = "system_proxy.enabled";

/// The loopback PAC URL used by the gateway PC.
///
/// Always loopback on purpose: if the LAN address changes or the cable is unplugged, the PAC URL
/// keeps resolving instead of silently breaking every browser request on the PC.
pub fn pac_url(proxy_port: u16) -> String {
    format!("http://127.0.0.1:{proxy_port}/proxy.pac")
}

fn flag_path(base_dir: &Path) -> std::path::PathBuf {
    base_dir.join(FLAG_FILE)
}

/// True when the user enabled the option (persisted next to `zapret_settings.json`).
pub fn is_enabled(base_dir: &Path) -> bool {
    flag_path(base_dir).is_file()
}

/// True when the Windows user registry already points at our PAC URL.
pub fn is_active(proxy_port: u16) -> bool {
    win32::system_pac_url().as_deref() == Some(pac_url(proxy_port).as_str())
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
        Ok(format!(
            "Прокси ПК включён: системный прокси Windows указывает на {url}. \
             Браузер на этом ПК теперь идёт тем же путём, что и телефон."
        ))
    } else {
        if !win32::clear_system_proxy() {
            return Err(
                "Не удалось отключить системный прокси Windows (нет прав на реестр).".to_string(),
            );
        }
        let _ = std::fs::remove_file(flag_path(base_dir));
        Ok(
            "Прокси ПК выключен: Windows снова использует прямое подключение, трафик ПК \
             обрабатывает только winws.exe."
                .to_string(),
        )
    }
}

/// Re-applies the PAC URL when the daemon starts.
///
/// Windows tools (`restore_network_defaults.bat`, group policies, third-party cleaners) reset
/// `AutoConfigURL`, and the bridge port can change, so the registry is refreshed on every start
/// instead of trusting the value written when the user flipped the switch.
pub fn sync_on_start(base_dir: &Path, proxy_port: u16) {
    if !cfg!(windows) || !is_enabled(base_dir) {
        return;
    }
    if is_active(proxy_port) {
        return;
    }
    let _ = win32::set_system_pac(&pac_url(proxy_port));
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
    fn set_enabled_is_rejected_outside_windows() {
        let dir = std::env::temp_dir().join(format!(
            "ztb_sysproxy_reject_{:016x}",
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let res = set_enabled(&dir, 8080, true);
        if cfg!(windows) {
            // Windows CI has no reliable HKCU write guarantee in every environment;
            // only assert the flag is never written when the registry write failed.
            if res.is_err() {
                assert!(!is_enabled(&dir));
            }
        } else {
            assert!(res.is_err());
            assert!(!is_enabled(&dir));
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

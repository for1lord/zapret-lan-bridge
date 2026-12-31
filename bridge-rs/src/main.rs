use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use zapret_tv_bridge_rs::{faketls, logger, menu, metrics, proxy, router, runtime, zapret_ctl};

/// Multi-threaded Tokio runtime configuration builder enforcing 4 worker threads
/// for minimal memory footprint (7-12 MB) on Windows IOCP.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let base_dir = get_base_dir();
    menu::unblock_package_executables(&base_dir);
    let args: Vec<String> = std::env::args().collect();

    // 1. Help & Version
    if args.iter().any(|a| a == "--help" || a == "-h") {
        print_help();
        return Ok(());
    }
    if args.iter().any(|a| a == "--version" || a == "-v") {
        // One format for both callers: the packaged smoke test compares this line with Cargo.toml
        // before a release is published, so it must not drift from the console banner.
        menu::print_version();
        return Ok(());
    }

    // 2. Standalone subcommands
    if args.iter().any(|a| a == "--status") {
        menu::cmd_status(&base_dir);
        return Ok(());
    }
    if args.iter().any(|a| a == "--start") {
        return command_result(menu::cmd_start(&base_dir));
    }
    if args.iter().any(|a| a == "--stop") {
        return command_result(menu::cmd_stop(&base_dir));
    }
    if args.iter().any(|a| a == "--stop-update-processes") {
        return command_result(menu::cmd_stop_update_processes(&base_dir));
    }
    if args.iter().any(|a| a == "--restart") {
        return command_result(menu::cmd_restart(&base_dir));
    }
    if args.iter().any(|a| a == "--test") {
        menu::cmd_test_at(&base_dir);
        return Ok(());
    }
    if args.iter().any(|a| a == "--firewall") {
        return command_result(menu::cmd_firewall_for(&base_dir));
    }
    if args.iter().any(|a| a == "--fix-proxy") {
        menu::cmd_fix_proxy_at(&base_dir);
        return Ok(());
    }
    if args.iter().any(|a| a == "--pc-proxy-enable") {
        return command_result(menu::cmd_set_pc_proxy(&base_dir, true));
    }
    if args.iter().any(|a| a == "--pc-proxy-disable") {
        return command_result(menu::cmd_set_pc_proxy(&base_dir, false));
    }
    if args
        .iter()
        .any(|a| a == "--optimize-browsers" || a == "--fix-browsers")
    {
        menu::cmd_optimize_browsers();
        return Ok(());
    }
    if args
        .iter()
        .any(|a| a == "--parse-rules" || a == "--sync-rules")
    {
        return command_result(menu::cmd_sync_rules(&base_dir));
    }
    if args.iter().any(|a| a == "--startup-enable") {
        return command_result(menu::cmd_startup(true, &base_dir));
    }
    if args.iter().any(|a| a == "--startup-disable") {
        return command_result(menu::cmd_startup(false, &base_dir));
    }
    if let Some(pos) = args.iter().position(|a| a == "--install-all") {
        let strat = args.get(pos + 1).map(|s| s.as_str());
        return command_result(menu::cmd_install_all(&base_dir, strat));
    }
    if args.iter().any(|a| a == "--remove-all") {
        return command_result(menu::cmd_remove_all(&base_dir));
    }
    if let Some(pos) = args.iter().position(|a| a == "--install-strategy") {
        let strat = args.get(pos + 1).map(|s| s.as_str());
        return command_result(menu::cmd_install_strategy(&base_dir, strat));
    }
    if args.iter().any(|a| a == "--stop-service") {
        return command_result(menu::is_admin() && menu::stop_zapret_service_gracefully());
    }
    if args.iter().any(|a| a == "--remove-service") {
        return command_result(menu::cmd_remove_strategy());
    }
    if args.iter().any(|a| a == "--check-update") {
        menu::cmd_check_update(false);
        return Ok(());
    }
    if args.iter().any(|a| a == "--check-update-brief") {
        menu::cmd_check_update(true);
        return Ok(());
    }
    if args.iter().any(|a| a == "--update" || a == "--self-update") {
        return command_result(menu::cmd_self_update(&base_dir));
    }
    if let Some(pos) = args.iter().position(|a| a == "--install-zip") {
        // The path is optional: without it the newest downloaded `zapret-lan-bridge-v*.zip` is
        // searched for in the install/shell folders, so no machine-specific path is needed.
        let path = args
            .get(pos + 1)
            .filter(|arg| !arg.starts_with("--"))
            .map(std::path::PathBuf::from);
        return match zapret_tv_bridge_rs::updater::install_from_zip_or_find(
            &base_dir,
            path.as_deref(),
        ) {
            Ok(()) => Ok(()),
            Err(err) => {
                eprintln!("[!] {err}");
                command_result(false)
            }
        };
    }

    // 3. Interactive Menu Mode
    // Default when double-clicked in Windows Explorer or run without arguments in an interactive console
    let is_daemon = args.iter().any(|a| a == "--daemon");
    let is_foreground = args.iter().any(|a| a == "--server" || a == "--foreground");
    let explicit_menu = args.iter().any(|a| a == "--menu");
    let has_custom_addr_env = std::env::var_os("BRIDGE_PROXY_ADDR").is_some()
        || std::env::var_os("BRIDGE_SOCKS5_ADDR").is_some()
        || std::env::var_os("BRIDGE_TG_ADDR").is_some()
        || std::env::var_os("BRIDGE_TG_PORT").is_some();

    if explicit_menu
        || (!is_daemon
            && !is_foreground
            && args.len() <= 1
            && !has_custom_addr_env
            && is_stdin_terminal())
    {
        menu::ensure_admin(&["--menu".to_string()]);
        menu::run_interactive_menu(&base_dir);
        return Ok(());
    }

    // 4. Daemon or Foreground Server runtime
    if is_daemon {
        zapret_tv_bridge_rs::win32::detach_daemon_console();
    }
    let tokio_runtime = tokio::runtime::Builder::new_multi_thread()
        .thread_name("bridge-worker")
        .thread_stack_size(2 * 1024 * 1024)
        .enable_all()
        .build()?;

    let res = tokio_runtime.block_on(async_main(base_dir.clone(), is_daemon));
    if let Err(e) = res {
        if is_daemon {
            logger::append_daemon_log(&base_dir, &format!("Startup/runtime failure: {e}"));
        }
        eprintln!("\n[!] Ошибка запуска шлюза: {}", e);
        if !is_daemon && is_stdin_terminal() {
            menu::pause_exit();
        }
        std::process::exit(1);
    }

    Ok(())
}

fn is_stdin_terminal() -> bool {
    #[cfg(windows)]
    {
        #[link(name = "kernel32")]
        extern "system" {
            fn GetStdHandle(nStdHandle: u32) -> isize;
            fn GetConsoleMode(hConsoleHandle: isize, lpMode: *mut u32) -> i32;
        }
        const STD_INPUT_HANDLE: u32 = -10i32 as u32;
        let handle = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
        if handle == 0 || handle == -1 {
            return false;
        }
        let mut mode: u32 = 0;
        unsafe { GetConsoleMode(handle, &mut mode) != 0 }
    }
    #[cfg(not(windows))]
    {
        true
    }
}

fn command_result(ok: bool) -> Result<(), Box<dyn std::error::Error>> {
    if !ok {
        std::process::exit(1);
    }
    Ok(())
}

fn normalize_path(path: PathBuf) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(component.as_os_str());
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}

fn get_base_dir() -> PathBuf {
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|p| p.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."));

    let chosen = if exe_dir.join("lists").exists() {
        exe_dir
    } else if exe_dir.join("..").join("lists").exists() {
        exe_dir.join("..")
    } else if exe_dir.join("..").join("..").join("lists").exists() {
        exe_dir.join("..").join("..")
    } else {
        std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
    };
    normalize_path(chosen)
}

fn print_help() {
    println!(
        "Zapret TV & Mobile Bridge (Rust Native Core) v{}",
        env!("CARGO_PKG_VERSION")
    );
    println!("Usage: ZapretTVBridge [OPTIONS]\n");
    println!("One process hosts the panel, HTTP/PAC proxy, SOCKS5, Telegram gateway and supervises winws.exe.");
    println!("Component switches live in the browser panel and in bridge_settings.json.\n");
    println!("Options:");
    println!("  --menu             Launch interactive console manager (default if double-clicked)");
    println!("  --daemon           Run silently as background daemon");
    println!("  --server           Run in foreground server mode");
    println!("  --status           Display unified bridge status");
    println!("  --start            Start background bridge daemon");
    println!("  --stop             Stop running bridge daemon");
    println!("  --restart          Restart running bridge daemon");
    println!("  --install-all [S]  Save strategy, start single process and autostart");
    println!("  --remove-all       Stop the bridge and remove legacy services/autostart");
    println!("  --startup-enable   Enable Windows Startup");
    println!("  --startup-disable  Disable Windows Startup");
    println!("  --firewall         Configure Windows Firewall rules for configured ports");
    println!("  --fix-proxy        Reset Windows system proxy");
    println!("  --pc-proxy-enable  Route this PC through the gateway PAC (like a phone)");
    println!("  --pc-proxy-disable Turn the PC PAC proxy off (direct + winws only)");
    println!(
        "  --optimize-browsers Enable multi-threaded parallel downloading in Chromium browsers"
    );
    println!("  --check-update     Check GitHub Releases for a newer version");
    println!("  --update           Download and install the latest release (replaces old tasks)");
    println!("  --install-zip [PATH] Install a downloaded release ZIP (auto-detected if PATH is omitted)");
    println!("  --test             Run network latency and DNS tests");
    println!("  -h, --help         Print help information");
    println!("  -v, --version      Print version information\n");
    println!("Configuration files (in the program folder):");
    println!("  bridge_settings.json  Component switches and listen addresses");
    println!("  zapret_settings.json  Selected strategy, IPSet mode, GameFilter, tracking\n");
    println!("Environment Variables:");
    println!(
        "  BRIDGE_PROXY_ADDR  Panel + HTTP proxy address (default: {}:{})",
        runtime::DEFAULT_BIND_ADDR,
        runtime::DEFAULT_HTTP_PORT
    );
    println!(
        "  BRIDGE_SOCKS5_ADDR Dedicated SOCKS5 address (default: {}:{})",
        runtime::DEFAULT_BIND_ADDR,
        runtime::DEFAULT_SOCKS5_PORT
    );
    println!(
        "  BRIDGE_TG_ADDR     Telegram gateway address (default: {}:{})",
        runtime::DEFAULT_BIND_ADDR,
        runtime::DEFAULT_TELEGRAM_PORT
    );
    println!(
        "  BRIDGE_TG_PORT     Telegram port shortcut (default: {})",
        runtime::DEFAULT_TELEGRAM_PORT
    );
    println!("  BRIDGE_TG_SECRET   Hex secret (32, 34 with 'dd', or 34+domain with 'ee')");
    println!("  BRIDGE_TG_MASKING  Optional FakeTLS masking domain");
    println!("  BRIDGE_TLS_SPLIT   auto (default), always, or off (ClientHello fragmentation)");
}

struct PidCleanup {
    pid_file: PathBuf,
    ip_file: PathBuf,
    base_dir: PathBuf,
}

impl Drop for PidCleanup {
    fn drop(&mut self) {
        // The PAC we may have installed points at a listener that is going away. Leaving it in
        // place makes every browser request on the PC hang until the proxy times out, which users
        // read as "the internet broke". Clearing it degrades to a direct connection instead;
        // the suspended marker lets the next start restore the user's opt-in.
        zapret_tv_bridge_rs::system_proxy::suspend(&self.base_dir);
        let _ = std::fs::remove_file(&self.ip_file);
        let _ = std::fs::remove_file(&self.pid_file);
    }
}

async fn async_main(base_dir: PathBuf, is_daemon: bool) -> Result<(), Box<dyn std::error::Error>> {
    // Rotate oversized runtime logs on startup (2 MB cap -> .old)
    logger::rotate_all_logs(&base_dir, logger::DEFAULT_MAX_LOG_BYTES);

    let runtime_config = runtime::RuntimeConfig::resolve(&base_dir)?;
    if !runtime_config.isolated {
        // Per-request tracking is opt-in; honour the saved setting from the very first request.
        metrics::set_domain_tracking(
            zapret_ctl::ZapretSettings::load(&base_dir).domain_tracking_enabled,
        );
    }

    if !is_daemon {
        println!("=====================================================");
        println!("  Zapret TV & Mobile Bridge - Native Rust Core");
        println!("=====================================================");
        println!("[*] Base directory: {:?}", base_dir);
    }

    let http_addr: SocketAddr = runtime_config.http_listen;
    let socks5_addr: SocketAddr = runtime_config.socks5_listen;
    let tg_addr: SocketAddr = runtime_config.telegram_listen;

    // Bind the primary listener BEFORE writing PID/IP files so a duplicate instance never
    // clobbers or kills an already-running daemon. SOCKS5 and Telegram are opened and closed
    // by the runtime switches after the panel is up.
    let http_listener = match zapret_tv_bridge_rs::socks5::bind_proxy_listener(http_addr) {
        Ok(listener) => listener,
        Err(e) => {
            eprintln!("\n[!] Ошибка: Порт {} занят или недоступен: {}", http_addr, e);
            eprintln!("    Возможно, шлюз уже запущен в фоновом режиме.");
            eprintln!("    Используйте: ZapretTVBridge.exe --status или ZapretTVBridge.exe --restart");
            return Err(format!("HTTP proxy port {} bind failed: {}", http_addr, e).into());
        }
    };

    let router = Arc::new(router::SmartRouter::new(&base_dir));
    router::arm_service_reload();
    let metrics = Arc::new(metrics::ProxyMetrics::new());

    let secret_file = base_dir.join("tg_secret.txt");
    let tg_secret_str = match std::env::var("BRIDGE_TG_SECRET") {
        Ok(secret) => secret,
        Err(std::env::VarError::NotPresent) => match std::fs::read_to_string(&secret_file) {
            Ok(secret) => secret,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let random: [u8; 16] = rand::random();
                let secret = hex::encode(random);
                std::fs::write(&secret_file, &secret)?;
                secret
            }
            Err(e) => return Err(format!("Не удалось прочитать tg_secret.txt: {e}").into()),
        },
        Err(_) => return Err("BRIDGE_TG_SECRET должен быть ASCII hex".into()),
    };
    let (tg_secret, tg_masking) = faketls::parse_secret(&tg_secret_str).map_err(|e| {
        format!("Некорректный секрет Telegram (tg_secret.txt / BRIDGE_TG_SECRET): {e}")
    })?;
    let tg_masking = match std::env::var("BRIDGE_TG_MASKING") {
        Ok(name) if faketls::valid_masking_domain(&name) => Some(name),
        Ok(_) | Err(std::env::VarError::NotUnicode(_)) => {
            return Err("Некорректный BRIDGE_TG_MASKING".into())
        }
        Err(std::env::VarError::NotPresent) => tg_masking,
    };

    // Older builds launched tgwsproxy.exe as an external helper. Stop only tracked helpers from
    // this installation folder before the in-process Telegram gateway binds its port.
    let _ = menu::stop_tg_processes(&base_dir);

    let start_time = std::time::Instant::now();
    let default_ip = zapret_tv_bridge_rs::pac::get_local_ip();
    let tg_link_secret = menu::format_telegram_secret(&tg_secret_str);

    let runtime = runtime::Runtime::new(
        runtime_config.clone(),
        Arc::clone(&router),
        Arc::clone(&metrics),
        tg_secret,
        tg_masking,
    );

    let mut web_config = zapret_tv_bridge_rs::web::WebConfig::new(
        http_addr.port(),
        default_ip.clone(),
        base_dir.clone(),
        tg_addr.port(),
        tg_link_secret,
        start_time,
    );
    web_config.socks5_port = socks5_addr.port();
    web_config.runtime = Some(Arc::clone(&runtime));
    let web_router = zapret_tv_bridge_rs::web::create_web_router_with_router(
        Arc::clone(&metrics),
        web_config,
        Some(Arc::clone(&router)),
    );

    // Register PID and IP files with RAII cleanup only AFTER the primary socket is bound.
    let pid_file = base_dir.join("tv_proxy.pid");
    let ip_file = base_dir.join("tv_proxy.ip");
    let _cleanup = PidCleanup {
        pid_file: pid_file.clone(),
        ip_file: ip_file.clone(),
        base_dir: base_dir.clone(),
    };
    logger::append_daemon_log(
        &base_dir,
        &format!(
            "Unified bridge started [PID {}]: HTTP {}, SOCKS5 {}, TG {}",
            std::process::id(),
            http_addr,
            socks5_addr,
            tg_addr
        ),
    );

    // Restore the opt-in PC PAC proxy after our own stop/start or a port change. If Windows has
    // no PAC because the user switched the script off, sync_on_start drops the stale flag
    // instead of re-enabling it behind the user's back.
    if !runtime_config.isolated {
        zapret_tv_bridge_rs::system_proxy::sync_on_start(&base_dir, http_addr.port());
    }

    // Periodic housekeeping: 2 MB log auto-rotation + expired DNS cache pruning
    zapret_tv_bridge_rs::updater::trigger_background_update_check();
    let hk_base_dir = base_dir.clone();
    let _housekeeping_handle = tokio::spawn(async move {
        let mut interval = tokio::time::interval(tokio::time::Duration::from_secs(60));
        interval.tick().await;
        loop {
            interval.tick().await;
            logger::rotate_all_logs(&hk_base_dir, logger::DEFAULT_MAX_LOG_BYTES);
            zapret_tv_bridge_rs::dns::GLOBAL_DNS_CACHE.prune_expired();
        }
    });

    // Universal listener: panel, PAC and HTTP proxy share one port; SOCKS5 is also accepted here
    // when enabled. The panel stays reachable even if both proxy switches are off.
    let r1 = Arc::clone(&router);
    let m1 = Arc::clone(&metrics);
    let w1 = web_router.clone();
    let switches = runtime.switches();
    let mut http_handle = tokio::spawn(async move {
        if let Err(e) = proxy::run_proxy_accept_loop_with_switches(
            http_listener, r1, m1, w1, switches,
        )
        .await
        {
            eprintln!("[Proxy] Universal listener notice on {http_addr}: {e}");
            Err(e)
        } else {
            Ok(())
        }
    });

    // Publish PID/IP as soon as the listener is up. Cold-boot startup of Zapret/WinDivert can
    // take longer than the old `--start` wait, and a timeout used to kill a healthy daemon.
    // Components continue starting inside this process and report status through the panel.
    std::fs::write(&ip_file, format!("{}:{}", default_ip, http_addr.port()))?;
    std::fs::write(&pid_file, std::process::id().to_string())?;

    // Start the rest of the components inside this process according to bridge_settings.json.
    runtime.start_enabled().await;

    if !is_daemon {
        let components = runtime.component_statuses();
        println!(
            "[*] Ready. Panel: http://{}:{}/ (single process, PID {})",
            default_ip,
            http_addr.port(),
            std::process::id()
        );
        for component in components {
            println!("    {:<12} {}", component.label, component.detail);
        }
    }

    if is_daemon {
        tokio::select! {
            res = &mut http_handle => {
                eprintln!("[Daemon Exit] Panel/HTTP listener stopped with: {res:?}");
                runtime.shutdown().await;
                return Err("Panel/HTTP listener stopped".into());
            }
        }
    } else {
        tokio::select! {
            res = &mut http_handle => {
                eprintln!("\n[!] Ошибка: основной порт {} недоступен: {:?}", http_addr, res);
                if is_stdin_terminal() {
                    menu::pause_exit();
                }
                runtime.shutdown().await;
                return Err("Panel/HTTP listener stopped".into());
            }
            sig = tokio::signal::ctrl_c() => {
                if let Err(e) = sig {
                    eprintln!("[Warning] Error awaiting Ctrl+C signal: {e}");
                }
                println!("\n[*] Сигнал остановки получен. Завершение сессий...");
            }
        }
    }

    // Immediately abort the listener so no new connections are accepted during drain.
    http_handle.abort();
    runtime.shutdown().await;

    let drain_start = std::time::Instant::now();
    let drain_timeout = std::time::Duration::from_secs(3);
    while metrics
        .active_connections
        .load(std::sync::atomic::Ordering::Relaxed)
        > 0
        && drain_start.elapsed() < drain_timeout
    {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }

    if !is_daemon {
        println!("[*] Шлюз остановлен.");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::normalize_path;
    use std::path::PathBuf;

    #[test]
    fn base_path_is_normalized_without_parent_segments() {
        let path = PathBuf::from(r"C:\Apps\bridge\bin\..").join("bin").join("..");
        assert_eq!(normalize_path(path), PathBuf::from(r"C:\Apps\bridge"));
        assert_eq!(
            normalize_path(PathBuf::from(r"C:\Apps\bridge\bin\..")),
            PathBuf::from(r"C:\Apps\bridge")
        );
    }
}

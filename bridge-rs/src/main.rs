use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use zapret_tv_bridge_rs::{logger, menu, metrics, proxy, router, socks5, zapret_ctl};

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
        menu::cmd_test();
        return Ok(());
    }
    if args.iter().any(|a| a == "--firewall") {
        return command_result(menu::cmd_firewall());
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
        || std::env::var_os("BRIDGE_TG_ADDR").is_some();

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
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .thread_name("bridge-worker")
        .thread_stack_size(2 * 1024 * 1024)
        .enable_all()
        .build()?;

    let res = runtime.block_on(async_main(base_dir.clone(), is_daemon));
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

fn get_base_dir() -> PathBuf {
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|p| p.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."));

    if exe_dir.join("lists").exists() {
        exe_dir
    } else if exe_dir.join("..").join("lists").exists() {
        exe_dir.join("..")
    } else if exe_dir.join("..").join("..").join("lists").exists() {
        exe_dir.join("..").join("..")
    } else {
        std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
    }
}

fn print_help() {
    println!(
        "Zapret TV & Mobile Bridge (Rust Native Core) v{}",
        env!("CARGO_PKG_VERSION")
    );
    println!("Usage: ZapretTVBridge [OPTIONS]\n");
    println!("Options:");
    println!("  --menu             Launch interactive console manager (default if double-clicked)");
    println!("  --daemon           Run silently as background daemon");
    println!("  --server           Run in foreground server mode");
    println!("  --status           Display bridge and service status");
    println!("  --start            Start background bridge daemon");
    println!("  --stop             Stop running bridge daemon");
    println!("  --restart          Restart running bridge daemon");
    println!("  --install-all [S]  Install Zapret service with strategy and start Bridge");
    println!("  --remove-all       Stop and remove Zapret service and Bridge");
    println!("  --startup-enable   Enable Windows Startup");
    println!("  --startup-disable  Disable Windows Startup");
    println!("  --firewall         Configure Windows Firewall rules");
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
    println!("Environment Variables:");
    println!("  BRIDGE_PROXY_ADDR  Universal proxy address (default: 0.0.0.0:8080)");
    println!("  BRIDGE_SOCKS5_ADDR Dedicated SOCKS5 address (default: 0.0.0.0:1080)");
    println!("  BRIDGE_TG_PORT     Telegram Gateway port (default: 1443)");
    println!("  BRIDGE_TG_SECRET   Hex secret (32, 34 with 'dd', or 34+domain with 'ee')");
    println!("  BRIDGE_TG_ENGINE   auto (default), builtin, or external");
    println!("  BRIDGE_TG_MEDIA_H2 Set to 1 to re-enable HTTP/2 media in the external engine");
    println!("  BRIDGE_TG_CF_PROXY Optional Cloudflare domain or *.workers.dev fallback");
    println!("  BRIDGE_TLS_SPLIT   auto (default), always, or off (ClientHello fragmentation)");
}

struct PidCleanup {
    pid_file: PathBuf,
    ip_file: PathBuf,
    base_dir: PathBuf,
}

impl Drop for PidCleanup {
    fn drop(&mut self) {
        stop_recorded_tg_pid(&self.base_dir);
        // The PAC we may have installed points at a listener that is going away. Leaving it in
        // place makes every browser request on the PC hang until the proxy times out, which users
        // read as "the internet broke". Clearing it degrades to a direct connection instead.
        if zapret_tv_bridge_rs::system_proxy::is_enabled(&self.base_dir) {
            zapret_tv_bridge_rs::win32::clear_system_proxy();
        }
        let _ = std::fs::remove_file(&self.ip_file);
        let _ = std::fs::remove_file(&self.pid_file);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TgEngine {
    /// Built-in gateway. No extra packages or processes.
    Builtin,
    /// Bundled tgwsproxy.exe when the file is present, otherwise the built-in gateway.
    Auto,
    /// Always the bundled executable.
    External,
}

fn selected_tg_engine() -> TgEngine {
    match std::env::var("BRIDGE_TG_ENGINE")
        .ok()
        .map(|v| v.trim().to_ascii_lowercase())
        .as_deref()
    {
        Some("external") | Some("exe") => TgEngine::External,
        Some("builtin") | Some("rust") => TgEngine::Builtin,
        _ => TgEngine::Auto,
    }
}

fn stop_recorded_tg_pid(base_dir: &std::path::Path) {
    let _ = menu::stop_tg_processes(base_dir);
}

fn spawn_builtin_gateway(
    tg_addr: SocketAddr,
    tg_secret: [u8; 16],
    tg_masking: Option<String>,
    metrics: Arc<metrics::ProxyMetrics>,
    is_daemon: bool,
    tg_port: u16,
) -> tokio::task::JoinHandle<Result<(), std::io::Error>> {
    if !is_daemon {
        println!("[*] Telegram gateway (встроенный, без Python) слушает 0.0.0.0:{tg_port}");
    }
    let tg_config =
        zapret_tv_bridge_rs::faketls::TgGatewayConfig::new(tg_addr, tg_secret, tg_masking);
    tokio::spawn(async move {
        if let Err(e) = zapret_tv_bridge_rs::faketls::run_tg_gateway(tg_config, metrics).await {
            eprintln!("[TgGateway] listener notice on {tg_addr}: {e}");
            Err(e)
        } else {
            Ok(())
        }
    })
}

fn tgws_media_h2_enabled(value: Option<&str>) -> bool {
    value.is_some_and(|value| value.trim() == "1")
}

fn spawn_tgws_exe(
    exe: &std::path::Path,
    addr: SocketAddr,
    secret: &str,
    base: &std::path::Path,
    media_h2: bool,
) -> std::io::Result<std::process::Child> {
    let mut cmd = std::process::Command::new(exe);
    cmd.args([
        "--host",
        &addr.ip().to_string(),
        "--port",
        &addr.port().to_string(),
        "--secret",
        secret,
    ]);
    for dc in TG_DC_ENDPOINTS {
        cmd.arg("--dc-ip").arg(dc);
    }
    // The H2 media fallback can return HTTP 404 even while WebSocket media works.
    if !media_h2 {
        cmd.arg("--no-h2");
    }
    let log = base.join("tg_proxy.log");
    if let Some(path) = log.to_str() {
        cmd.args(["--log-file", path]);
    }
    cmd.current_dir(base);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000);
    }
    cmd.spawn()
}

const TG_DC_ENDPOINTS: &[&str] = &[
    "2:149.154.167.220",
    "4:149.154.167.220",
];

async fn async_main(base_dir: PathBuf, is_daemon: bool) -> Result<(), Box<dyn std::error::Error>> {
    // Rotate oversized runtime logs on startup (2 MB cap -> .old)
    logger::rotate_all_logs(&base_dir, logger::DEFAULT_MAX_LOG_BYTES);

    // Automatically ensure Zapret service is started if installed (skip in isolated custom-addr tests)
    if std::env::var_os("BRIDGE_PROXY_ADDR").is_none() {
        menu::sync_zapret_service_for_base_dir(&base_dir);
        // Per-request tracking is opt-in; honour the saved setting from the very first request.
        metrics::set_domain_tracking(zapret_ctl::ZapretSettings::load(&base_dir).domain_tracking_enabled);
    }

    if !is_daemon {
        println!("=====================================================");
        println!("  Zapret TV & Mobile Bridge - Native Rust Core");
        println!("=====================================================");
        println!("[*] Base directory: {:?}", base_dir);
    }

    let http_addr: SocketAddr = std::env::var("BRIDGE_PROXY_ADDR")
        .unwrap_or_else(|_| "0.0.0.0:8080".to_string())
        .parse()?;
    let socks5_addr: SocketAddr = std::env::var("BRIDGE_SOCKS5_ADDR")
        .unwrap_or_else(|_| "0.0.0.0:1080".to_string())
        .parse()?;

    // Bind primary proxy and SOCKS5 listeners BEFORE writing PID/IP files
    // so a duplicate instance never clobbers or kills an already-running daemon!
    let http_listener = match socks5::bind_proxy_listener(http_addr) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("\n[!] Ошибка: Порт {} занят или недоступен: {}", http_addr, e);
            eprintln!("    Возможно, служба шлюза уже запущена в фоновом режиме.");
            eprintln!("    Используйте: ZapretTVBridge.exe --status или ZapretTVBridge.exe --restart");
            return Err(format!("HTTP proxy port {} bind failed: {}", http_addr, e).into());
        }
    };

    let socks5_listener = match socks5::bind_socks5_listener(socks5_addr) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("\n[!] Ошибка: Порт SOCKS5 {} недоступен: {}", socks5_addr, e);
            return Err(format!("SOCKS5 port {} bind failed: {}", socks5_addr, e).into());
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
    let (tg_secret, tg_masking) = zapret_tv_bridge_rs::faketls::parse_secret(&tg_secret_str)
        .map_err(|e| {
            format!("Некорректный секрет Telegram (tg_secret.txt / BRIDGE_TG_SECRET): {e}")
        })?;
    let tg_masking = match std::env::var("BRIDGE_TG_MASKING") {
        Ok(name) if zapret_tv_bridge_rs::faketls::valid_masking_domain(&name) => Some(name),
        Ok(_) | Err(std::env::VarError::NotUnicode(_)) => {
            return Err("Некорректный BRIDGE_TG_MASKING".into())
        }
        Err(std::env::VarError::NotPresent) => tg_masking,
    };

    let tg_port: u16 = std::env::var("BRIDGE_TG_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(1443);

    let tg_addr: SocketAddr = std::env::var("BRIDGE_TG_ADDR")
        .ok()
        .and_then(|a| a.parse().ok())
        .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], tg_port)));

    let start_time = std::time::Instant::now();
    let default_ip = zapret_tv_bridge_rs::pac::get_local_ip();

    // Register PID and IP files with RAII cleanup only AFTER sockets are exclusively bound
    let pid_file = base_dir.join("tv_proxy.pid");
    let ip_file = base_dir.join("tv_proxy.ip");
    let tg_pid_file = base_dir.join("tg_proxy.pid");
    let _cleanup = PidCleanup {
        pid_file: pid_file.clone(),
        ip_file: ip_file.clone(),
        base_dir: base_dir.clone(),
    };
    logger::append_daemon_log(
        &base_dir,
        &format!(
            "Bridge started [PID {}]: HTTP {}, SOCKS5 {}, TG {}",
            std::process::id(),
            http_addr,
            socks5_addr,
            tg_addr
        ),
    );

    // Re-apply the opt-in PC PAC proxy. `restore_network_defaults.bat`, group policies and
    // third-party cleaners reset `AutoConfigURL`, and the proxy port can change between runs.
    if std::env::var_os("BRIDGE_PROXY_ADDR").is_none() {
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

    // The bundled helper expects exactly 32 hex digits; keep FakeTLS masking
    // secrets on the built-in path so the advertised link remains valid.
    let tg_process_secret = hex::encode(tg_secret);
    let tg_link_secret = menu::format_telegram_secret(&tg_secret_str);

    let web_config = zapret_tv_bridge_rs::web::WebConfig::new(
        http_addr.port(),
        default_ip.clone(),
        base_dir.clone(),
        tg_addr.port(),
        tg_link_secret,
        start_time,
    );
    let web_router = zapret_tv_bridge_rs::web::create_web_router_with_router(
        Arc::clone(&metrics),
        web_config,
        Some(Arc::clone(&router)),
    );

    // 1. Universal listener on port 8080 (HTTP CONNECT + SOCKS5 via 1-byte peek + Web Server)
    let r1 = Arc::clone(&router);
    let m1 = Arc::clone(&metrics);
    let w1 = web_router.clone();
    let mut _http_handle = tokio::spawn(async move {
        if let Err(e) = proxy::run_proxy_accept_loop(http_listener, r1, m1, w1).await {
            eprintln!("[Proxy] Universal autodetect listener notice on {http_addr}: {e}");
            Err(e)
        } else {
            Ok(())
        }
    });

    // 2. Dedicated SOCKS5 listener on port 1080
    let r2 = Arc::clone(&router);
    let m2 = Arc::clone(&metrics);
    let mut _socks5_handle = tokio::spawn(async move {
        if let Err(e) = socks5::run_socks5_accept_loop(socks5_listener, r2, m2).await {
            eprintln!("[Proxy] Dedicated SOCKS5 listener notice on {socks5_addr}: {e}");
            Err(e)
        } else {
            Ok(())
        }
    });

    std::fs::write(&ip_file, format!("{}:{}", default_ip, http_addr.port()))?;
    std::fs::write(&pid_file, std::process::id().to_string())?;

    // 3. Telegram Proxy (Flowseal tg-ws-proxy WebSocket Bridge or internal FakeTLS fallback)
    let standalone_tg_exe = menu::tg_exe_candidates(&base_dir)
        .into_iter()
        .find(|p| p.is_file());

    let engine = selected_tg_engine();
    let media_h2 = tgws_media_h2_enabled(std::env::var("BRIDGE_TG_MEDIA_H2").ok().as_deref());
    let prefer_exe = engine != TgEngine::Builtin && tg_masking.is_none();
    if engine == TgEngine::External && !prefer_exe {
        logger::append_daemon_log(
            &base_dir,
            "Using the built-in Telegram engine for a masking-domain secret",
        );
    }

    // Terminate any stale process from a prior run before checking the port
    stop_recorded_tg_pid(&base_dir);

    let port_already_in_use = std::net::TcpListener::bind(tg_addr).is_err();

    let mut _tg_handle = if port_already_in_use {
        let managed_exe = zapret_tv_bridge_rs::win32::is_process_running("tgwsproxy.exe");
        let msg = if managed_exe {
            format!("Telegram port {tg_port} already in use by tgwsproxy.exe without tracked PID; verify tg_secret.txt or run --restart")
        } else {
            format!("Telegram port {tg_port} already in use by another process; built-in TG gateway did not bind")
        };
        logger::append_daemon_log(&base_dir, &msg);
        if !is_daemon {
            if managed_exe {
                println!("[*] Telegram WS Proxy уже активен на {}", tg_addr);
            } else {
                eprintln!("[!] Порт Telegram {} уже занят сторонним процессом.", tg_addr);
            }
        }
        tokio::spawn(std::future::pending::<Result<(), std::io::Error>>())
    } else if let Some(exe_path) = standalone_tg_exe.filter(|_| prefer_exe) {
        match spawn_tgws_exe(&exe_path, tg_addr, &tg_process_secret, &base_dir, media_h2) {
            Ok(child) => {
                let c_pid = child.id();
                let _ = std::fs::write(&tg_pid_file, c_pid.to_string());
                if !is_daemon {
                    println!(
                        "[*] Telegram WS Proxy (tgwsproxy standalone) запущен на {} [PID: {}]",
                        tg_addr, c_pid
                    );
                }
                let pid_file_copy = tg_pid_file.clone();
                let exe_bg = exe_path.clone();
                let secret_bg = tg_process_secret.clone();
                let base_bg = base_dir.clone();
                let metrics_fb = Arc::clone(&metrics);
                let masking_fb = tg_masking.clone();
                tokio::spawn(async move {
                    let mut child = child;
                    let mut fast_exits = 0u32;
                    let mut spawned_at = std::time::Instant::now();
                    loop {
                        tokio::time::sleep(tokio::time::Duration::from_millis(1500)).await;
                        match child.try_wait() {
                            Ok(None) => {}
                            other => {
                                if spawned_at.elapsed() < std::time::Duration::from_secs(30) {
                                    fast_exits += 1;
                                } else {
                                    fast_exits = 1;
                                }
                                if fast_exits >= 3 {
                                    eprintln!("[TgWsProxy] standalone exited ({other:?}) 3 times rapidly; switching to built-in Rust FakeTLS gateway");
                                    let _ = std::fs::remove_file(&pid_file_copy);
                                    let fb_cfg = zapret_tv_bridge_rs::faketls::TgGatewayConfig::new(
                                        tg_addr,
                                        tg_secret,
                                        masking_fb,
                                    );
                                    return zapret_tv_bridge_rs::faketls::run_tg_gateway(
                                        fb_cfg,
                                        metrics_fb,
                                    )
                                    .await;
                                }
                                eprintln!("[TgWsProxy] process stopped ({other:?}). Restarting in 3s; HTTP proxy stays up");
                                tokio::time::sleep(tokio::time::Duration::from_secs(3)).await;
                                match spawn_tgws_exe(
                                    &exe_bg, tg_addr, &secret_bg, &base_bg, media_h2,
                                ) {
                                    Ok(next) => {
                                        let _ =
                                            std::fs::write(&pid_file_copy, next.id().to_string());
                                        child = next;
                                        spawned_at = std::time::Instant::now();
                                    }
                                    Err(e) => eprintln!("[TgWsProxy] restart failed: {e}"),
                                }
                            }
                        }
                    }
                })
            }
        Err(e) => {
            eprintln!(
                "[TgWsProxy] Failed to spawn standalone tgwsproxy via {:?}: {}",
                exe_path, e
            );
            spawn_builtin_gateway(
                tg_addr,
                tg_secret,
                tg_masking.clone(),
                Arc::clone(&metrics),
                is_daemon,
                tg_port,
            )
        }
    }
    } else {
        spawn_builtin_gateway(
            tg_addr,
            tg_secret,
            tg_masking.clone(),
            Arc::clone(&metrics),
            is_daemon,
            tg_port,
        )
    };

    if !is_daemon {
        println!(
            "[*] Ready for 4K video streaming, low-latency proxying, and Telegram MTProto Gateway."
        );
        println!(
            "[*] Autodetect proxy: {}, Dedicated SOCKS5: {}, TG Gateway: 0.0.0.0:{}",
            http_addr, socks5_addr, tg_port
        );
    }

    // Coordinated execution with startup fault detection and clean listener abort
    if is_daemon {
        let mut tg_restarts = 0u32;
        let mut tg_started = std::time::Instant::now();
        loop {
            tokio::select! {
                res = &mut _http_handle => {
                    eprintln!("[Daemon Exit] HTTP proxy listener stopped with: {res:?}");
                    return Err("HTTP proxy listener stopped".into());
                }
                res = &mut _socks5_handle => {
                    eprintln!("[Daemon Exit] SOCKS5 listener stopped with: {res:?}");
                    return Err("SOCKS5 listener stopped".into());
                }
                res = &mut _tg_handle => {
                    if tg_started.elapsed() >= std::time::Duration::from_secs(300) {
                        tg_restarts = 0;
                    }
                    tg_restarts += 1;
                    logger::append_daemon_log(&base_dir, &format!("TG gateway stopped: {res:?} (attempt {tg_restarts})"));
                    if tg_restarts > 3 {
                        logger::append_daemon_log(&base_dir, "TG gateway disabled after repeated failures; HTTP/SOCKS5 remain active");
                        _tg_handle = tokio::spawn(std::future::pending::<Result<(), std::io::Error>>());
                    } else {
                        tokio::time::sleep(tokio::time::Duration::from_secs(2)).await;
                        tg_started = std::time::Instant::now();
                        _tg_handle = spawn_builtin_gateway(
                            tg_addr,
                            tg_secret,
                            tg_masking.clone(),
                            Arc::clone(&metrics),
                            is_daemon,
                            tg_port,
                        );
                    }
                }
            }
        }
    } else {
        tokio::select! {
            res = &mut _http_handle => {
                eprintln!("\n[!] Ошибка: Порт {} занят или недоступен: {:?}", http_addr, res);
                eprintln!("    Возможно, служба шлюза уже запущена в фоновом режиме.");
                eprintln!("    Используйте: ZapretTVBridge.exe --status или ZapretTVBridge.exe --restart");
                if is_stdin_terminal() {
                    menu::pause_exit();
                }
                return Err("HTTP proxy listener stopped".into());
            }
            res = &mut _socks5_handle => {
                eprintln!("\n[!] Ошибка: Порт SOCKS5 {} недоступен: {:?}", socks5_addr, res);
                if is_stdin_terminal() {
                    menu::pause_exit();
                }
                return Err("SOCKS5 listener stopped".into());
            }
            sig = tokio::signal::ctrl_c() => {
                if let Err(e) = sig {
                    eprintln!("[Warning] Error awaiting Ctrl+C signal: {e}");
                }
                println!("\n[*] Сигнал остановки получен. Завершение сессий...");
            }
        }
    }

    // Immediately abort listener tasks so no new connections are accepted during drain
    _http_handle.abort();
    _socks5_handle.abort();
    _tg_handle.abort();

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
        println!("[*] Служба остановлена.");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::tgws_media_h2_enabled;

    #[test]
    fn external_media_h2_is_opt_in() {
        for setting in [None, Some(""), Some("0"), Some("typo")] {
            assert!(!tgws_media_h2_enabled(setting));
        }
        assert!(tgws_media_h2_enabled(Some("1")));
    }
}

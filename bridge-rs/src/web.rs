//! Embedded Axum Web Server, Asset Delivery, and Dashboard UI.

use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use axum::{
    body::{to_bytes, Body},
    extract::{Request, State},
    http::{header::HOST, uri::Authority, HeaderMap, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::get,
    Extension, Json, Router,
};
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tower::ServiceExt;

use crate::metrics::{MetricsSnapshot, ProxyMetrics};
use crate::pac;

pub const DEFAULT_SUPERCELL_MOBILECONFIG: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>PayloadContent</key>
    <array>
        <dict>
            <key>DNSSettings</key>
            <dict>
                <key>DNSProtocol</key>
                <string>HTTPS</string>
                <key>ServerURL</key>
                <string>https://dns.comss.one/dns-query</string>
            </dict>
            <key>OnDemandRules</key>
            <array>
                <dict>
                    <key>Action</key>
                    <string>Connect</string>
                    <key>InterfaceTypeMatch</key>
                    <string>WiFi</string>
                </dict>
                <dict>
                    <key>Action</key>
                    <string>Connect</string>
                    <key>InterfaceTypeMatch</key>
                    <string>Cellular</string>
                </dict>
                <dict>
                    <key>Action</key>
                    <string>Disconnect</string>
                </dict>
            </array>
            <key>PayloadDescription</key>
            <string>Настройка DNS over HTTPS для прямого подключения в Brawl Stars, Clash Royale и Clash of Clans</string>
            <key>PayloadDisplayName</key>
            <string>COMSS Gaming DNS (Brawl Stars &amp; Clash Royale)</string>
            <key>PayloadIdentifier</key>
            <string>com.apple.dnsSettings.managed.comss.gaming</string>
            <key>PayloadType</key>
            <string>com.apple.dnsSettings.managed</string>
            <key>PayloadUUID</key>
            <string>C5B28A14-9E3F-4D78-812C-3A0F56B7D891</string>
            <key>PayloadVersion</key>
            <integer>1</integer>
            <key>ProhibitDisablement</key>
            <false/>
        </dict>
    </array>
    <key>PayloadDescription</key>
    <string>Игровой DNS-профиль для подключения в Clash Royale, Brawl Stars и Clash of Clans</string>
    <key>PayloadDisplayName</key>
    <string>Supercell Gaming DNS (Clash Royale / Brawl Stars)</string>
    <key>PayloadIdentifier</key>
    <string>com.supercell.gaming.dns.profile</string>
    <key>PayloadOrganization</key>
    <string>COMSS.ONE</string>
    <key>PayloadRemovalDisallowed</key>
    <false/>
    <key>PayloadType</key>
    <string>Configuration</string>
    <key>PayloadUUID</key>
    <string>F721A0C9-5D83-4E61-B91A-82E054C137F4</string>
    <key>PayloadVersion</key>
    <integer>1</integer>
</dict>
</plist>
"#;

pub const DEFAULT_NULLS_MOBILECONFIG: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>PayloadContent</key>
    <array>
        <dict>
            <key>DNSSettings</key>
            <dict>
                <key>DNSProtocol</key>
                <string>TLS</string>
                <key>ServerName</key>
                <string>dns.nullsproxy.com</string>
            </dict>
            <key>OnDemandRules</key>
            <array>
                <dict>
                    <key>Action</key>
                    <string>Connect</string>
                    <key>InterfaceTypeMatch</key>
                    <string>WiFi</string>
                </dict>
                <dict>
                    <key>Action</key>
                    <string>Connect</string>
                    <key>InterfaceTypeMatch</key>
                    <string>Cellular</string>
                </dict>
                <dict>
                    <key>Action</key>
                    <string>Disconnect</string>
                </dict>
            </array>
            <key>PayloadDescription</key>
            <string>Настройка DNS over TLS (Null's Proxy) для Supercell игр</string>
            <key>PayloadDisplayName</key>
            <string>Null's Proxy Gaming DNS (DoT)</string>
            <key>PayloadIdentifier</key>
            <string>com.apple.dnsSettings.managed.nullsproxy.gaming</string>
            <key>PayloadType</key>
            <string>com.apple.dnsSettings.managed</string>
            <key>PayloadUUID</key>
            <string>B21CE26F-66C9-42DF-873E-B7D3A2865539</string>
            <key>PayloadVersion</key>
            <integer>1</integer>
            <key>ProhibitDisablement</key>
            <false/>
        </dict>
    </array>
    <key>PayloadDescription</key>
    <string>Официальный профиль Null's Proxy для Supercell игр</string>
    <key>PayloadDisplayName</key>
    <string>Null's Proxy DNS (Brawl Stars)</string>
    <key>PayloadIdentifier</key>
    <string>com.nullsproxy.dns.profile</string>
    <key>PayloadOrganization</key>
    <string>Null's Team</string>
    <key>PayloadRemovalDisallowed</key>
    <false/>
    <key>PayloadType</key>
    <string>Configuration</string>
    <key>PayloadUUID</key>
    <string>9CBFD31C-60F3-47CA-B1EA-C74895BA64DB</string>
    <key>PayloadVersion</key>
    <integer>1</integer>
</dict>
</plist>
"#;

pub const DEFAULT_YANDEX_MOBILECONFIG: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>PayloadContent</key>
    <array>
        <dict>
            <key>DNSSettings</key>
            <dict>
                <key>DNSProtocol</key>
                <string>TLS</string>
                <key>ServerName</key>
                <string>common.dot.dns.yandex.net</string>
            </dict>
            <key>OnDemandRules</key>
            <array>
                <dict>
                    <key>Action</key>
                    <string>Connect</string>
                    <key>InterfaceTypeMatch</key>
                    <string>WiFi</string>
                </dict>
                <dict>
                    <key>Action</key>
                    <string>Connect</string>
                    <key>InterfaceTypeMatch</key>
                    <string>Cellular</string>
                </dict>
                <dict>
                    <key>Action</key>
                    <string>Disconnect</string>
                </dict>
            </array>
            <key>PayloadDescription</key>
            <string>Шифрованный DNS over TLS (Яндекс DNS) для защиты от подмены ответов провайдером</string>
            <key>PayloadDisplayName</key>
            <string>Yandex Safe DNS (DoT)</string>
            <key>PayloadIdentifier</key>
            <string>com.apple.dnsSettings.managed.yandex.dot</string>
            <key>PayloadType</key>
            <string>com.apple.dnsSettings.managed</string>
            <key>PayloadUUID</key>
            <string>A8E4B210-4D3C-489B-9E12-7F3A11C9D001</string>
            <key>PayloadVersion</key>
            <integer>1</integer>
            <key>ProhibitDisablement</key>
            <false/>
        </dict>
    </array>
    <key>PayloadDescription</key>
    <string>Профиль шифрованного DNS (DNS-over-TLS) от Яндекса для iPhone и iPad</string>
    <key>PayloadDisplayName</key>
    <string>Yandex Safe DNS (DoT)</string>
    <key>PayloadIdentifier</key>
    <string>com.zapretbridge.yandex.dns.profile</string>
    <key>PayloadOrganization</key>
    <string>Zapret TV Bridge</string>
    <key>PayloadRemovalDisallowed</key>
    <false/>
    <key>PayloadType</key>
    <string>Configuration</string>
    <key>PayloadUUID</key>
    <string>E3C71920-6B5A-4A4E-8F21-9A0C44E8B002</string>
    <key>PayloadVersion</key>
    <integer>1</integer>
</dict>
</plist>
"#;

#[derive(Clone)]
pub struct WebConfig {
    pub proxy_port: u16,
    pub socks5_port: u16,
    pub default_ip: String,
    pub base_dir: PathBuf,
    pub tg_port: u16,
    pub tg_secret: String,
    pub start_time: Instant,
    pub runtime: Option<Arc<crate::runtime::Runtime>>,
}

impl std::fmt::Debug for WebConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebConfig")
            .field("proxy_port", &self.proxy_port)
            .field("socks5_port", &self.socks5_port)
            .field("default_ip", &self.default_ip)
            .field("base_dir", &self.base_dir)
            .field("tg_port", &self.tg_port)
            .field("has_runtime", &self.runtime.is_some())
            .finish()
    }
}

impl Default for WebConfig {
    fn default() -> Self {
        Self {
            proxy_port: crate::runtime::DEFAULT_HTTP_PORT,
            socks5_port: crate::runtime::DEFAULT_SOCKS5_PORT,
            default_ip: pac::get_local_ip(),
            base_dir: PathBuf::from("."),
            tg_port: crate::runtime::DEFAULT_TELEGRAM_PORT,
            tg_secret: String::new(),
            start_time: Instant::now(),
            runtime: None,
        }
    }
}

impl WebConfig {
    pub fn new(
        proxy_port: u16,
        default_ip: String,
        base_dir: PathBuf,
        tg_port: u16,
        tg_secret: String,
        start_time: Instant,
    ) -> Self {
        Self {
            proxy_port,
            socks5_port: crate::runtime::DEFAULT_SOCKS5_PORT,
            default_ip,
            base_dir,
            tg_port,
            tg_secret,
            start_time,
            runtime: None,
        }
    }

    pub fn default_with_port(proxy_port: u16) -> Self {
        let mut cfg = Self::default();
        cfg.proxy_port = proxy_port;
        cfg
    }
}

pub struct WebState {
    pub metrics: Arc<ProxyMetrics>,
    pub config: WebConfig,
    pub router: Option<Arc<crate::router::SmartRouter>>,
    contours_cache: parking_lot::RwLock<Option<(Instant, ContoursStatus)>>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct ContoursStatus {
    pub zapret_active: bool,
    pub zapret_strategy: String,
    pub gateway_active: bool,
    pub http_port: u16,
    pub socks5_port: u16,
    pub socks5_active: bool,
    pub tg_active: bool,
    pub tg_port: u16,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct SystemStatusResponse {
    pub contours: ContoursStatus,
    pub stats: StatsResponse,
    #[serde(default)]
    pub update_version: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct RulesListResponse {
    pub target: Vec<String>,
    pub exclude: Vec<String>,
}

#[derive(Deserialize, Debug)]
pub struct AddRuleRequest {
    pub domain: String,
    pub mode: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct AddRuleResponse {
    pub ok: bool,
    pub domain: String,
    pub mode: String,
    pub message: String,
}

impl WebState {
    pub fn contours_status(&self) -> ContoursStatus {
        const CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(2);
        {
            let guard = self.contours_cache.read();
            if let Some((taken_at, ref cached)) = *guard {
                if taken_at.elapsed() < CACHE_TTL {
                    return cached.clone();
                }
            }
        }

        let fresh = if let Some(runtime) = self.config.runtime.as_ref() {
            let dpi = runtime.dpi_status();
            let ports = runtime.ports();
            ContoursStatus {
                zapret_active: dpi.active,
                zapret_strategy: dpi.strategy,
                gateway_active: runtime.http_enabled(),
                http_port: ports.http,
                socks5_port: ports.socks5,
                socks5_active: runtime.is_active(crate::runtime::ComponentId::Socks5),
                tg_active: runtime.is_active(crate::runtime::ComponentId::Telegram),
                tg_port: ports.telegram,
            }
        } else {
            let (zapret_active, zapret_strategy) =
                crate::menu::query_zapret_service_fast().unwrap_or((false, String::new()));
            let socks5_active =
                crate::access::is_tcp_port_listening(self.config.socks5_port);
            let tg_active = crate::access::is_tcp_port_listening(self.config.tg_port);
            ContoursStatus {
                zapret_active,
                zapret_strategy,
                gateway_active: true,
                http_port: self.config.proxy_port,
                socks5_port: self.config.socks5_port,
                socks5_active,
                tg_active,
                tg_port: self.config.tg_port,
            }
        };

        *self.contours_cache.write() = Some((Instant::now(), fresh.clone()));
        fresh
    }
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct HealthResponse {
    pub status: String,
    pub service: String,
    pub version: String,
    pub uptime_seconds: u64,
    pub uptime_secs: u64,
    pub metrics: MetricsSnapshot,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct StatsResponse {
    pub active_connections: u64,
    pub total_connections: u64,
    pub bytes_client_to_remote: u64,
    pub bytes_remote_to_client: u64,
    pub errors_count: u64,
    pub uptime_seconds: u64,
    /// Recent requests per LAN device, newest first (see `PeerLog`).
    pub peers: Vec<crate::metrics::PeerActivity>,
}

/// Creates the Axum router for local requests (without mutable domain rules API).
pub fn create_web_router(metrics: Arc<ProxyMetrics>, config: WebConfig) -> Router {
    create_web_router_with_router(metrics, config, None)
}

/// Creates the Axum router with live access to `SmartRouter` for runtime rule edits.
pub fn create_web_router_with_router(
    metrics: Arc<ProxyMetrics>,
    config: WebConfig,
    smart_router: Option<Arc<crate::router::SmartRouter>>,
) -> Router {
    let state = Arc::new(WebState {
        metrics,
        config,
        router: smart_router,
        contours_cache: parking_lot::RwLock::new(None),
    });
    Router::new()
        .route("/health", get(health_handler))
        .route("/health/", get(health_handler))
        .route("/favicon.ico", get(favicon_handler))
        .route("/bridge-ui/nunito-latin.woff2", get(dashboard_latin_font))
        .route(
            "/bridge-ui/nunito-cyrillic.woff2",
            get(dashboard_cyrillic_font),
        )
        .route("/proxy.pac", get(pac_handler))
        .route("/proxy.pac/", get(pac_handler))
        .route("/anticensority.pac", get(pac_handler))
        .route("/anticensority.pac/", get(pac_handler))
        .route("/pac", get(pac_handler))
        .route("/pac/", get(pac_handler))
        .route("/wpad.dat", get(pac_handler))
        .route("/wpad.dat/", get(pac_handler))
        .route("/PROXY.PAC", get(pac_handler))
        .route("/Proxy.Pac", get(pac_handler))
        .route(
            "/supercell.mobileconfig",
            get(mobileconfig_supercell_handler),
        )
        .route(
            "/brawlstars.mobileconfig",
            get(mobileconfig_supercell_handler),
        )
        .route(
            "/clashroyale.mobileconfig",
            get(mobileconfig_supercell_handler),
        )
        .route("/comss.mobileconfig", get(mobileconfig_supercell_handler))
        .route("/nullsproxy.mobileconfig", get(mobileconfig_nulls_handler))
        .route("/yandexdns.mobileconfig", get(mobileconfig_yandex_handler))
        .route("/dns.mobileconfig", get(mobileconfig_yandex_handler))
        // iOS has no PAC field in Settings; this profile installs the same PAC the PC uses.
        .route("/iphone.mobileconfig", get(mobileconfig_iphone_handler))
        .route("/apple.mobileconfig", get(mobileconfig_iphone_handler))
        .route("/api/stats", get(stats_handler))
        .route("/api/stats/", get(stats_handler))
        .route("/stats", get(stats_handler))
        .route("/api/status", get(system_status_handler))
        .route("/api/status/", get(system_status_handler))
        .route("/api/rules", get(rules_list_handler).post(rules_add_handler))
        .route("/api/rules/", get(rules_list_handler).post(rules_add_handler))
        .route(
            "/api/zapret/config",
            get(zapret_config_get_handler).post(zapret_config_post_handler),
        )
        .route(
            "/api/zapret/fakes",
            axum::routing::post(zapret_fakes_post_handler),
        )
        .route(
            "/api/zapret/youtube",
            get(youtube_status).post(youtube_action),
        )
        .route(
            "/api/zapret/probe",
            axum::routing::post(zapret_probe_post_handler),
        )
        .route(
            "/api/zapret/tools",
            axum::routing::post(zapret_tools_post_handler),
        )
        .route(
            "/api/components",
            get(components_get_handler).post(components_post_handler),
        )
        .route("/", get(dashboard_handler))
        .route("/index.html", get(dashboard_handler))
        .fallback(fallback_404)
        .with_state(state)
}

async fn health_handler(State(state): State<Arc<WebState>>) -> Json<HealthResponse> {
    let elapsed = state.config.start_time.elapsed().as_secs();
    Json(HealthResponse {
        status: "ok".to_string(),
        service: "ZapretTVBridge".to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        uptime_seconds: elapsed,
        uptime_secs: elapsed,
        metrics: state.metrics.snapshot(),
    })
}

async fn favicon_handler() -> Response {
    StatusCode::NO_CONTENT.into_response()
}

async fn pac_handler(State(state): State<Arc<WebState>>, req: Request) -> Response {
    let host_header = req.headers().get("host").and_then(|v| v.to_str().ok());
    let (host, port) = pac::resolve_proxy_target(
        host_header,
        None,
        &state.config.default_ip,
        state.config.proxy_port,
    );

    let script = match state.config.runtime.as_ref() {
        Some(runtime) if !runtime.http_enabled() => pac::generate_direct_pac().to_string(),
        _ => pac::generate_served_pac(&host, port, &state.config.base_dir),
    };
    let cl = script.len().to_string();
    (
        [
            (
                "Content-Type",
                "application/x-ns-proxy-autoconfig; charset=utf-8",
            ),
            ("Cache-Control", "no-cache, no-store, must-revalidate"),
            ("Pragma", "no-cache"),
            ("Expires", "0"),
            ("Content-Length", cl.as_str()),
        ],
        script,
    )
        .into_response()
}

async fn serve_mobileconfig(
    state: Arc<WebState>,
    req: Request,
    disk_filename: &str,
    embedded_default: &str,
    download_filename: &str,
) -> Response {
    let disk_path = state.config.base_dir.join(disk_filename);
    let content = if disk_path.exists() {
        tokio::fs::read_to_string(&disk_path)
            .await
            .unwrap_or_else(|_| embedded_default.to_string())
    } else {
        embedded_default.to_string()
    };

    let disposition = mobileconfig_disposition(req.headers(), download_filename);

    let cl = content.len().to_string();
    (
        [
            (
                "Content-Type",
                "application/x-apple-aspen-config; charset=utf-8",
            ),
            ("Content-Disposition", disposition.as_str()),
            ("Cache-Control", "no-cache, no-store, must-revalidate"),
            ("Content-Length", cl.as_str()),
        ],
        content,
    )
        .into_response()
}

async fn mobileconfig_supercell_handler(
    State(state): State<Arc<WebState>>,
    req: Request,
) -> Response {
    serve_mobileconfig(
        state,
        req,
        "supercell.mobileconfig",
        DEFAULT_SUPERCELL_MOBILECONFIG,
        "Supercell_Gaming_COMSS.mobileconfig",
    )
    .await
}

/// `inline` for Apple devices, `attachment` for everyone else.
///
/// iOS only offers the install sheet when Safari is allowed to render the file itself; with
/// `attachment` the profile silently lands in "Files" and never reaches Settings. Android, Windows
/// and Linux have no install sheet, so there a download is the only useful answer.
fn mobileconfig_disposition(headers: &HeaderMap, download_filename: &str) -> String {
    let ua = headers
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    let is_apple = ["iphone", "ipad", "ipod", "macintosh", "darwin"]
        .iter()
        .any(|needle| ua.contains(needle));
    if is_apple {
        format!("inline; filename=\"{download_filename}\"")
    } else {
        format!("attachment; filename=\"{download_filename}\"")
    }
}

async fn mobileconfig_iphone_handler(
    State(state): State<Arc<WebState>>,
    req: Request,
) -> Response {
    let query = req.uri().query().unwrap_or("");
    let headers = req.headers().clone();
    let host_header = headers.get("host").and_then(|v| v.to_str().ok());
    let (host, port) = pac::resolve_proxy_target(
        host_header,
        None,
        &state.config.default_ip,
        state.config.proxy_port,
    );

    // `?download=1` yields the file itself; a plain link yields the instructions page, so the
    // hand-off on an iPhone is one tap instead of a file stranded in "Files".
    if !query.split('&').any(|part| part == "download=1") {
        let lang = headers
            .get("accept-language")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let page = profile_help_page(&host, port, lang);
        let cl = page.len().to_string();
        return (
            [
                ("Content-Type", "text/html; charset=utf-8"),
                ("Cache-Control", "no-cache, no-store, must-revalidate"),
                ("Content-Length", cl.as_str()),
            ],
            page,
        )
            .into_response();
    }
    let ssid = query_param(query, "ssid");
    let password = query_param(query, "pw");
    let pac_url = format!("http://{host}:{port}/proxy.pac");
    let profile = crate::zapret_ctl::apple_wifi_proxy_profile(
        &pac_url,
        ssid.as_deref(),
        password.as_deref(),
    );
    let cl = profile.len().to_string();
    let disposition = mobileconfig_disposition(&headers, "zapret-lan-bridge.mobileconfig");
    (
        [
            // No charset: iOS matches the MIME type exactly before offering the install sheet.
            ("Content-Type", "application/x-apple-aspen-config"),
            ("Content-Disposition", disposition.as_str()),
            ("Cache-Control", "no-cache, no-store, must-revalidate"),
            ("Content-Length", cl.as_str()),
        ],
        profile,
    )
        .into_response()
}

/// Percent-decodes one query parameter, so an SSID with spaces or Cyrillic survives the round trip.
fn query_param(query: &str, name: &str) -> Option<String> {
    let raw = query
        .split('&')
        .find_map(|part| part.strip_prefix(&format!("{name}=")))?;
    let mut out = Vec::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'+' => out.push(b' '),
            b'%' if index + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[index + 1..index + 3]).ok()?;
                out.push(u8::from_str_radix(hex, 16).ok()?);
                index += 2;
            }
            byte => out.push(byte),
        }
        index += 1;
    }
    let decoded = String::from_utf8(out).ok()?;
    if decoded.is_empty() {
        None
    } else {
        Some(decoded)
    }
}

/// The page an iPhone gets from `/iphone.mobileconfig`.
///
/// Two things shaped it. Apple's global proxy payload is supervised-only ("этот профиль может быть
/// установлен только на контролируемое устройство"), so the profile carries a Wi-Fi payload
/// instead; and a Wi-Fi payload needs the network name (`SSID_STR`) to be a valid profile at all,
/// so the page asks for it before handing over the file. The PAC address is also shown in full,
/// because Settings -> Wi-Fi -> Configure Proxy -> Automatic is the path that needs no profile.
fn profile_help_page(host: &str, port: u16, lang: &str) -> String {
    let ru = lang.starts_with("ru");
    let pac_url = format!("http://{host}:{port}/proxy.pac");
    let profile_endpoint = format!("http://{host}:{port}/iphone.mobileconfig");
    let (title, intro, form_heading, ssid_label, pw_label, button, pac_heading, pac_steps,
         hint) = if ru {
        (
            "Прокси для iPhone",
            "iPhone не открывал сайты, потому что прокси в iOS включается иначе, чем на Android. Ниже два способа — начните с любого.",
            "Профиль для вашей Wi-Fi (одним касанием)",
            "Имя вашей Wi-Fi сети",
            "Пароль Wi-Fi (если сеть открытая — оставьте пустым)",
            "Установить профиль",
            "Без профиля: вручную в настройках",
            format!(
                r#"<li>Настройки → <b>Wi-Fi</b> → нажмите <b>ⓘ</b> у вашей сети.</li>
<li>Внизу: <b>Настройка прокси</b> → <b>Автоматически</b>.</li>
<li>В поле «URL» вставьте: <code>{pac_url}</code></li>
<li>«Сохранить» → откройте сайт в Safari.</li>"#
            ),
            "Профиль прописывает прокси в настройки указанной сети; пароль нужен, только чтобы профиль сразу подключил эту сеть. Через мобильную сеть прокси в Wi-Fi не работает.",
        )
    } else {
        (
            "Proxy for iPhone",
            "The iPhone could not open the sites because iOS configures a proxy differently from Android. Two ways are below - start with either.",
            "Profile for your Wi-Fi (one tap)",
            "Your Wi-Fi network name",
            "Wi-Fi password (leave empty for an open network)",
            "Install profile",
            "Without a profile: set it by hand",
            format!(
                r#"<li>Settings → <b>Wi-Fi</b> → tap <b>ⓘ</b> next to your network.</li>
<li>At the bottom: <b>Configure Proxy</b> → <b>Automatic</b>.</li>
<li>In the "URL" field paste: <code>{pac_url}</code></li>
<li>"Save" → open the site in Safari.</li>"#
            ),
            "The profile writes the proxy into that network's settings; the password only lets the profile join the network itself. A Wi-Fi proxy does not apply to mobile data.",
        )
    };
    format!(
        r#"<!DOCTYPE html>
<html lang="{lang}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<style>
body{{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;margin:0;padding:24px;background:#0f1216;color:#e6e9ef;line-height:1.55}}
main{{max-width:34rem;margin:0 auto}}
h1{{font-size:1.35rem;margin:0 0 .5rem}}
h2{{font-size:1rem;margin:1.6rem 0 .5rem;color:#e6e9ef}}
p{{margin:0 0 1rem;color:#b6bfcc}}
form{{margin:1rem 0 0}}
label{{display:block;margin:.7rem 0 .25rem;font-size:.9rem;color:#8b95a5}}
input{{width:100%;box-sizing:border-box;padding:.7rem .8rem;border-radius:.5rem;border:1px solid #2b333e;background:#161b22;color:#e6e9ef;font-size:1rem}}
button{{width:100%;margin-top:1rem;padding:.85rem 1rem;border:0;border-radius:.6rem;background:#2f81f7;color:#fff;font-weight:600;font-size:1rem}}
ol{{padding-left:1.2rem;margin:0}}
li{{margin:.45rem 0}}
code{{background:#1b2129;padding:.15rem .35rem;border-radius:.3rem;word-break:break-all;font-size:.9em}}
small{{display:block;margin-top:1.4rem;color:#8b95a5}}
.host{{margin:0 0 1rem;color:#8b95a5;font-size:.9rem}}
</style>
</head>
<body><main>
<h1>{title}</h1>
<p>{intro}</p>
<p class="host">Шлюз: <b>{host}:{port}</b></p>
<h2>{form_heading}</h2>
<form method="get" action="{profile_endpoint}">
<input type="hidden" name="download" value="1">
<label for="ssid">{ssid_label}</label>
<input id="ssid" name="ssid" required autocapitalize="off" autocorrect="off" spellcheck="false" placeholder="HomeWiFi">
<label for="pw">{pw_label}</label>
<input id="pw" name="pw" type="text" autocapitalize="off" autocorrect="off" spellcheck="false">
<button type="submit">{button}</button>
</form>
<h2>{pac_heading}</h2>
<ol>{pac_steps}</ol>
<small>{hint}</small>
</main></body>
</html>
"#
    )
}

async fn mobileconfig_nulls_handler(
    State(state): State<Arc<WebState>>,
    req: Request,
) -> Response {
    serve_mobileconfig(
        state,
        req,
        "nullsproxy.mobileconfig",
        DEFAULT_NULLS_MOBILECONFIG,
        "NullsProxy_Gaming.mobileconfig",
    )
    .await
}

async fn mobileconfig_yandex_handler(
    State(state): State<Arc<WebState>>,
    req: Request,
) -> Response {
    serve_mobileconfig(
        state,
        req,
        "yandexdns.mobileconfig",
        DEFAULT_YANDEX_MOBILECONFIG,
        "Yandex_Safe_DNS_DoT.mobileconfig",
    )
    .await
}

async fn stats_handler(State(state): State<Arc<WebState>>) -> Json<StatsResponse> {
    let snap = state.metrics.snapshot();
    let uptime = state.config.start_time.elapsed().as_secs();
    Json(StatsResponse {
        active_connections: snap.active_connections,
        total_connections: snap.total_connections,
        bytes_client_to_remote: snap.bytes_client_to_remote,
        bytes_remote_to_client: snap.bytes_remote_to_client,
        errors_count: snap.errors_count,
        uptime_seconds: uptime,
        peers: state.metrics.peers.snapshot(),
    })
}

async fn system_status_handler(State(state): State<Arc<WebState>>) -> Json<SystemStatusResponse> {
    let snap = state.metrics.snapshot();
    let uptime = state.config.start_time.elapsed().as_secs();
    let contours = state.contours_status();
    let update_version = crate::updater::peek_cached_update().map(|r| r.tag_name);
    Json(SystemStatusResponse {
        contours,
        stats: StatsResponse {
            active_connections: snap.active_connections,
            total_connections: snap.total_connections,
            bytes_client_to_remote: snap.bytes_client_to_remote,
            bytes_remote_to_client: snap.bytes_remote_to_client,
            errors_count: snap.errors_count,
            uptime_seconds: uptime,
            peers: state.metrics.peers.snapshot(),
        },
        update_version,
    })
}

async fn rules_list_handler(State(state): State<Arc<WebState>>) -> Response {
    let Some(ref router) = state.router else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(RulesListResponse {
                target: Vec::new(),
                exclude: Vec::new(),
            }),
        )
            .into_response();
    };
    let (target, exclude) = router.list_user_rules();
    Json(RulesListResponse { target, exclude }).into_response()
}

#[derive(Clone, Copy)]
struct WebPeer(std::net::SocketAddr);

fn is_same_host_ip(ip: std::net::IpAddr, default_ip: &str) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            v4.is_loopback()
                || default_ip.parse::<std::net::IpAddr>() == Ok(std::net::IpAddr::V4(v4))
                || crate::access::local_ipv4_addrs().contains(&v4)
        }
        std::net::IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6
                    .to_ipv4_mapped()
                    .is_some_and(|v4| is_same_host_ip(std::net::IpAddr::V4(v4), default_ip))
                || default_ip.parse::<std::net::IpAddr>() == Ok(std::net::IpAddr::V6(v6))
        }
    }
}

fn same_machine_host(headers: &HeaderMap, default_ip: &str) -> bool {
    let mut values = headers.get_all(HOST).iter();
    let first = values.next().and_then(|value| value.to_str().ok());
    values.next().is_none()
        && first
            .and_then(|value| value.parse::<Authority>().ok())
            .is_some_and(|authority| {
                let host = authority.host();
                host.eq_ignore_ascii_case("localhost")
                    || host
                        .trim_matches(['[', ']'])
                        .parse::<std::net::IpAddr>()
                        .is_ok_and(|ip| is_same_host_ip(ip, default_ip))
            })
}

fn no_cross_origin_write(headers: &HeaderMap) -> bool {
    let mut origins = headers.get_all(axum::http::header::ORIGIN).iter();
    let Some(origin) = origins.next() else {
        return true;
    }; // Local CLI clients do not send Origin.
    if origins.next().is_some() {
        return false;
    }
    let Some(host) = headers.get(HOST).and_then(|host| host.to_str().ok()) else {
        return false;
    };
    origin.to_str().is_ok_and(|value| {
        value
            .strip_prefix("http://")
            .is_some_and(|authority| authority.eq_ignore_ascii_case(host))
    })
}

fn is_local_admin_request(
    peer: Option<Extension<WebPeer>>,
    headers: &HeaderMap,
    default_ip: &str,
    is_write: bool,
) -> bool {
    peer.is_some_and(|Extension(WebPeer(addr))| is_same_host_ip(addr.ip(), default_ip))
        && same_machine_host(headers, default_ip)
        && (!is_write || no_cross_origin_write(headers))
}

#[derive(Serialize)]
struct ZapretConfigResponse {
    ok: bool,
    service_active: bool,
    zapret_enabled: bool,
    active_strategy: String,
    http_port: u16,
    socks5_port: u16,
    telegram_port: u16,
    /// Set when the applied preset can break the TLS handshake of phones/TVs (see
    /// `tls_risk_of_args`). Empty when the preset is safe.
    tls_risk: String,
    strategies: Vec<String>,
    settings: crate::zapret_ctl::ZapretSettings,
    fakes: crate::zapret_ctl::ActiveFakesStatus,
    diagnostics: Vec<crate::zapret_ctl::DiagnosticItem>,
    /// Opt-in: the gateway PC itself uses `http://127.0.0.1:<port>/proxy.pac`.
    pc_proxy_enabled: bool,
    pc_proxy_active: bool,
    /// Loopback PAC used by the PC itself (`http://127.0.0.1:<port>/proxy.pac`).
    pc_proxy_pac_url: String,
    /// Same PAC on the LAN address, for phones and TVs that need an explicit IP.
    pc_proxy_lan_url: String,
    /// `false` means the bridge does not come back after a Windows reboot.
    autostart_enabled: bool,
    /// A newer release archive was found locally and can be installed with one click.
    update_zip_available: Option<String>,
}

#[derive(Deserialize)]
struct SaveZapretConfigRequest {
    #[serde(default)]
    apply_service: bool,
    #[serde(default)]
    settings: crate::zapret_ctl::ZapretSettings,
    /// Omitted by older dashboards: keep the current PC proxy mode untouched.
    #[serde(default)]
    pc_proxy_enabled: Option<bool>,
}

#[derive(Serialize)]
struct SimpleActionResponse {
    ok: bool,
    message: String,
}

#[derive(Deserialize)]
struct UpdateFakesRequest {
    discord_udp: Option<String>,
    game_udp: Option<String>,
    #[serde(default)]
    restart_service: bool,
}

#[derive(Serialize)]
struct UpdateFakesResponse {
    ok: bool,
    message: String,
    fakes: Option<crate::zapret_ctl::ActiveFakesStatus>,
}

#[derive(Serialize)]
struct ProbeResponse {
    ok: bool,
    results: Vec<crate::zapret_ctl::ProbeTargetResult>,
}

#[derive(Deserialize)]
struct ToolActionRequest {
    action: String,
}

async fn zapret_config_get_handler(
    State(state): State<Arc<WebState>>,
    peer: Option<Extension<WebPeer>>,
    headers: HeaderMap,
) -> Response {
    if !is_local_admin_request(peer, &headers, &state.config.default_ip, false) {
        return (
            StatusCode::FORBIDDEN,
            Json(SimpleActionResponse {
                ok: false,
                message: "Раздел управления Zapret доступен только в браузере на самом ПК со шлюзом.".into(),
            }),
        )
            .into_response();
    }

    let base_dir = state.config.base_dir.clone();
    let proxy_port = state.config.proxy_port;
    let socks5_port = state.config.socks5_port;
    let tg_port = state.config.tg_port;
    let lan_ip = state.config.default_ip.clone();
    let runtime = state.config.runtime.clone();
    let resp = tokio::task::spawn_blocking(move || {
        let (service_active, active_strategy, zapret_enabled, active_args) =
            if let Some(rt) = runtime.as_ref() {
                let dpi = rt.dpi_status();
                (
                    dpi.active,
                    dpi.strategy,
                    rt.is_enabled(crate::runtime::ComponentId::Zapret),
                    rt.active_dpi_args(),
                )
            } else {
                let (active, strategy) =
                    crate::menu::query_zapret_service_fast().unwrap_or((false, String::new()));
                let args = crate::win32::reg_get_sz(
                    crate::win32::HKEY_LOCAL_MACHINE,
                    r"System\CurrentControlSet\Services\zapret",
                    "ImagePath",
                );
                (active, strategy, true, args)
            };
        let ports = runtime
            .as_ref()
            .map(|rt| rt.ports())
            .unwrap_or(crate::runtime::GatewayPorts {
                http: proxy_port,
                socks5: socks5_port,
                telegram: tg_port,
            });
        let strategies = crate::menu::discover_zapret_strategies(&base_dir)
            .into_iter()
            .map(|(name, _)| name)
            .collect();
        let settings = crate::zapret_ctl::ZapretSettings::load(&base_dir);
        let fakes = crate::zapret_ctl::inspect_active_fakes(&base_dir);
        let diagnostics = crate::zapret_ctl::run_system_diagnostics(&base_dir, ports);
        // The applied preset is what the running winws.exe was started with, so the risk is read
        // from the live child arguments, not from the .bat that may have been edited since.
        let tls_risk = active_args
            .map(|image| {
                if let Some(problems) = crate::zapret_ctl::startup_risk_of_args(&image) {
                    // Args that cannot start winws.exe are the more severe answer.
                    crate::zapret_ctl::startup_risk_hint(&problems)
                } else {
                    crate::zapret_ctl::tls_risk_of_args(&image)
                        .map(|reasons| crate::zapret_ctl::tls_risk_hint(&reasons))
                        .unwrap_or_default()
                }
            })
            .unwrap_or_default();
        ZapretConfigResponse {
            ok: true,
            service_active,
            zapret_enabled,
            active_strategy,
            http_port: ports.http,
            socks5_port: ports.socks5,
            telegram_port: ports.telegram,
            tls_risk,
            strategies,
            settings,
            fakes,
            diagnostics,
            pc_proxy_enabled: crate::system_proxy::is_enabled(&base_dir),
            pc_proxy_active: crate::system_proxy::is_active(proxy_port),
            pc_proxy_pac_url: crate::system_proxy::pac_url(proxy_port),
            pc_proxy_lan_url: {
                let host = crate::pac::usable_proxy_host(&lan_ip, "127.0.0.1");
                format!("http://{host}:{proxy_port}/proxy.pac")
            },
            autostart_enabled: crate::menu::is_startup_enabled(),
            update_zip_available: crate::updater::find_release_zip(
                &base_dir,
                Some(crate::updater::CURRENT_VERSION),
            )
            .and_then(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .map(|n| n.to_string())
            }),
        }
    })
    .await;

    match resp {
        Ok(data) => Json(data).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(SimpleActionResponse {
                ok: false,
                message: format!("Внутренняя ошибка: {e}"),
            }),
        )
            .into_response(),
    }
}

async fn zapret_config_post_handler(
    State(state): State<Arc<WebState>>,
    peer: Option<Extension<WebPeer>>,
    headers: HeaderMap,
    Json(payload): Json<SaveZapretConfigRequest>,
) -> Response {
    if !is_local_admin_request(peer, &headers, &state.config.default_ip, true) {
        return (
            StatusCode::FORBIDDEN,
            Json(SimpleActionResponse {
                ok: false,
                message: "Изменение конфигурации Zapret доступно только в браузере на самом ПК со шлюзом.".into(),
            }),
        )
            .into_response();
    }

    let reservation = match reserve_zapret(&state) {
        Ok(guard) => guard,
        Err(response) => return response.into_response(),
    };
    let base_dir = state.config.base_dir.clone();
    let apply_service = payload.apply_service;
    let proxy_port = state.config.proxy_port;
    let pc_proxy_enabled = payload.pc_proxy_enabled;
    let runtime = state.config.runtime.clone();
    let settings = payload.settings;

    let res = tokio::task::spawn_blocking(move || -> Result<String, String> {
        let _guard = reservation;
        settings.save(&base_dir)?;
        // Applied immediately: the checkbox must take effect without restarting the bridge.
        crate::metrics::set_domain_tracking(settings.domain_tracking_enabled);
        let lists_dir = base_dir.join("lists");
        if lists_dir.is_dir() {
            let _ = crate::zapret_ctl::prepare_runtime_lists(&base_dir, &lists_dir, &settings);
        }
        // The PC system proxy is independent of the `winws.exe` service, so it is applied even
        // when the user only saves settings without restarting Zapret.
        let mut pc_proxy_msg = None;
        if let Some(enabled) = pc_proxy_enabled {
            if enabled != crate::system_proxy::is_enabled(&base_dir) {
                pc_proxy_msg = Some(crate::system_proxy::set_enabled(
                    &base_dir,
                    proxy_port,
                    enabled,
                )?);
                // A PAC that outlives the bridge makes the PC look offline after a reboot, so
                // turning the PC proxy on also guarantees the bridge comes back automatically.
                if enabled
                    && cfg!(windows)
                    && crate::menu::is_admin()
                    && !crate::menu::is_startup_enabled()
                    && crate::menu::cmd_startup(true, &base_dir)
                {
                    pc_proxy_msg = Some(format!(
                        "{} Автозапуск включён: после перезагрузки шлюз и PAC поднимутся сами.",
                        pc_proxy_msg.unwrap_or_default()
                    ));
                }
            }
        }
        let mut message = if apply_service {
            let rt = runtime
                .as_ref()
                .ok_or_else(|| "Движок Zapret доступен только в запущенном шлюзе.".to_string())?;
            if rt.is_enabled(crate::runtime::ComponentId::Zapret) {
                let applied = rt.restart_zapret_sync()?;
                format!("Профиль сохранён и движок Zapret перезапущен со стратегией [{applied}].")
            } else {
                "Профиль сохранён. Zapret выключен — включите его переключателем компонентов."
                    .to_string()
            }
        } else {
            "Профиль настроек сохранён в zapret_settings.json.".to_string()
        };
        if let Some(extra) = pc_proxy_msg {
            message.push(' ');
            message.push_str(&extra);
        }
        Ok(message)
    })
    .await;

    // Invalidate contours cache so status badge updates immediately.
    *state.contours_cache.write() = None;

    match res {
        Ok(Ok(msg)) => Json(SimpleActionResponse {
            ok: true,
            message: msg,
        })
        .into_response(),
        Ok(Err(err)) => (
            StatusCode::BAD_REQUEST,
            Json(SimpleActionResponse {
                ok: false,
                message: err,
            }),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(SimpleActionResponse {
                ok: false,
                message: format!("Сбой задачи: {e}"),
            }),
        )
            .into_response(),
    }
}

async fn zapret_fakes_post_handler(
    State(state): State<Arc<WebState>>,
    peer: Option<Extension<WebPeer>>,
    headers: HeaderMap,
    Json(payload): Json<UpdateFakesRequest>,
) -> Response {
    if !is_local_admin_request(peer, &headers, &state.config.default_ip, true) {
        return (
            StatusCode::FORBIDDEN,
            Json(UpdateFakesResponse {
                ok: false,
                message: "Замена шаблонов доступна только в браузере на самом ПК со шлюзом.".into(),
                fakes: None,
            }),
        )
            .into_response();
    }

    let reservation = match reserve_zapret(&state) {
        Ok(guard) => guard,
        Err(response) => return response.into_response(),
    };
    let base_dir = state.config.base_dir.clone();
    let runtime = state.config.runtime.clone();
    let res = tokio::task::spawn_blocking(move || -> Result<(crate::zapret_ctl::ActiveFakesStatus, String), String> {
        let _guard = reservation;
        let fakes = crate::zapret_ctl::update_active_fakes(
            &base_dir,
            payload.discord_udp.as_deref(),
            payload.game_udp.as_deref(),
        )?;
        if payload.restart_service {
            if let Some(rt) = runtime.as_ref() {
                if rt.is_enabled(crate::runtime::ComponentId::Zapret) {
                    return match rt.restart_zapret_sync() {
                        Ok(strat) => Ok((
                            fakes,
                            format!("Шаблоны заменены, движок Zapret перезапущен [{strat}]."),
                        )),
                        Err(error) => Ok((
                            fakes,
                            format!("Шаблоны заменены, но перезапустить Zapret не удалось: {error}"),
                        )),
                    };
                }
            }
        }
        Ok((
            fakes,
            "Активные шаблоны в папке bin/ успешно обновлены.".to_string(),
        ))
    })
    .await;

    *state.contours_cache.write() = None;

    match res {
        Ok(Ok((fakes, message))) => Json(UpdateFakesResponse {
            ok: true,
            message,
            fakes: Some(fakes),
        })
        .into_response(),
        Ok(Err(message)) => (
            StatusCode::BAD_REQUEST,
            Json(UpdateFakesResponse {
                ok: false,
                message,
                fakes: None,
            }),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(UpdateFakesResponse {
                ok: false,
                message: format!("Внутренняя ошибка: {e}"),
                fakes: None,
            }),
        )
            .into_response(),
    }
}

fn reserve_zapret(
    state: &WebState,
) -> Result<Option<tokio::sync::OwnedMutexGuard<()>>, (StatusCode, Json<SimpleActionResponse>)> {
    state
        .config
        .runtime
        .as_ref()
        .map(|rt| rt.youtube.reserve())
        .transpose()
        .map_err(|message| {
            (
                StatusCode::CONFLICT,
                Json(SimpleActionResponse { ok: false, message }),
            )
        })
}

async fn youtube_status(
    State(state): State<Arc<WebState>>,
    peer: Option<Extension<WebPeer>>,
    headers: HeaderMap,
) -> Response {
    if !is_local_admin_request(peer, &headers, &state.config.default_ip, false) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Some(rt) = &state.config.runtime else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    Json(rt.youtube.status()).into_response()
}

#[derive(Deserialize)]
struct YoutubeAction {
    action: String,
}

async fn youtube_action(
    State(state): State<Arc<WebState>>,
    peer: Option<Extension<WebPeer>>,
    headers: HeaderMap,
    Json(request): Json<YoutubeAction>,
) -> Response {
    let fail = |code: StatusCode, message: &str| {
        (
            code,
            Json(SimpleActionResponse {
                ok: false,
                message: message.into(),
            }),
        )
            .into_response()
    };
    if !is_local_admin_request(peer, &headers, &state.config.default_ip, true) {
        return fail(StatusCode::FORBIDDEN, "Подбор доступен на ПК со шлюзом.");
    }
    let Some(rt) = &state.config.runtime else {
        return fail(StatusCode::SERVICE_UNAVAILABLE, "Шлюз не запущен.");
    };
    match request.action.as_str() {
        "start" => match crate::youtube::Picker::start(rt.clone()) {
            Ok(progress) => Json(progress).into_response(),
            Err(message) => fail(StatusCode::CONFLICT, &message),
        },
        "stop" => {
            rt.youtube.stop();
            Json(rt.youtube.status()).into_response()
        }
        _ => fail(StatusCode::BAD_REQUEST, "Неизвестное действие."),
    }
}

async fn zapret_probe_post_handler(
    State(state): State<Arc<WebState>>,
    peer: Option<Extension<WebPeer>>,
    headers: HeaderMap,
) -> Response {
    if !is_local_admin_request(peer, &headers, &state.config.default_ip, true) {
        return (
            StatusCode::FORBIDDEN,
            Json(SimpleActionResponse {
                ok: false,
                message: "Проверка соединений доступна только в браузере на самом ПК со шлюзом.".into(),
            }),
        )
            .into_response();
    }

    let res = tokio::task::spawn_blocking(crate::zapret_ctl::probe_connectivity_direct).await;
    match res {
        Ok(results) => Json(ProbeResponse { ok: true, results }).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(SimpleActionResponse {
                ok: false,
                message: format!("Ошибка теста: {e}"),
            }),
        )
            .into_response(),
    }
}

async fn zapret_tools_post_handler(
    State(state): State<Arc<WebState>>,
    peer: Option<Extension<WebPeer>>,
    headers: HeaderMap,
    Json(payload): Json<ToolActionRequest>,
) -> Response {
    if !is_local_admin_request(peer, &headers, &state.config.default_ip, true) {
        return (
            StatusCode::FORBIDDEN,
            Json(SimpleActionResponse {
                ok: false,
                message: "Системные инструменты доступны только в браузере на самом ПК со шлюзом.".into(),
            }),
        )
            .into_response();
    }

    let reservation = match reserve_zapret(&state) {
        Ok(guard) => guard,
        Err(response) => return response.into_response(),
    };
    let base_dir = state.config.base_dir.clone();
    let runtime = state.config.runtime.clone();
    let action = payload.action.trim().to_ascii_lowercase();
    let res = tokio::task::spawn_blocking(move || -> Result<String, String> {
        let _guard = reservation;
        match action.as_str() {
            "update_hosts" => {
                let n = crate::zapret_ctl::apply_windows_hosts_update()?;
                Ok(format!(
                    "Файл hosts обновлён ({n} записей Discord/Telegram/BattlEye) и DNS-кэш сброшен."
                ))
            }
            "clear_discord_cache" => {
                let cleared = crate::zapret_ctl::clear_discord_caches()?;
                Ok(format!("Готово: {}.", cleared.join(", ")))
            }
            "enable_tcp_timestamps" => {
                crate::zapret_ctl::enable_tcp_timestamps()?;
                Ok("Глобальные метки TCP Timestamps успешно включены.".to_string())
            }
            "open_firewall" => {
                if !cfg!(windows) || !crate::menu::is_admin() {
                    return Err("Требуются ОС Windows и права Администратора.".to_string());
                }
                let ports = runtime
                    .as_ref()
                    .map(|rt| rt.ports())
                    .unwrap_or_else(|| crate::runtime::RuntimeConfig::defaults(&base_dir).ports());
                if crate::menu::cmd_firewall_for(&base_dir) {
                    Ok(format!(
                        "Порты {}/{}/{} открыты для локальной сети (частный и общедоступный профиль).",
                        ports.http, ports.socks5, ports.telegram
                    ))
                } else {
                    Err("Не удалось добавить правила брандмауэра.".to_string())
                }
            }
            "stop_service" => {
                let rt = runtime
                    .as_ref()
                    .ok_or_else(|| "Шлюз не запущен в этом процессе.".to_string())?;
                rt.stop_zapret_sync()
            }
            "restart_zapret" => {
                let rt = runtime
                    .as_ref()
                    .ok_or_else(|| "Шлюз не запущен в этом процессе.".to_string())?;
                rt.restart_zapret_sync()
                    .map(|strategy| format!("Движок Zapret перезапущен [{strategy}]."))
            }
            "install_update" => {
                if !cfg!(windows) || !crate::menu::is_admin() {
                    return Err("Требуются ОС Windows и права Администратора.".to_string());
                }
                crate::updater::install_from_zip_or_find(&base_dir, None)?;
                Ok(
                    "Установщик запущен в отдельном окне: шлюз будет остановлен, файлы заменены, \
                     после чего новая версия стартует сама."
                        .to_string(),
                )
            }
            "enable_autostart" => {
                if !cfg!(windows) || !crate::menu::is_admin() {
                    return Err("Требуются ОС Windows и права Администратора.".to_string());
                }
                if crate::menu::cmd_startup(true, &base_dir) {
                    // Recreating the task fixes a task whose action failed at the last logon.
                    Ok(
                        "Автозапуск включён: шлюз будет стартовать вместе с Windows. \
                         Перезагрузитесь, чтобы проверить."
                            .to_string(),
                    )
                } else {
                    Err("Не удалось создать задачу автозапуска в Планировщике Windows.".to_string())
                }
            }
            "sync_rules" => {
                let count = crate::menu::sync_hostlists(&base_dir)
                    .map_err(|e| format!("Ошибка синхронизации списков: {e}"))?;
                if let Some(rt) = runtime.as_ref() {
                    if rt.is_enabled(crate::runtime::ComponentId::Zapret) {
                        return match rt.restart_zapret_sync() {
                            Ok(strategy) => Ok(format!(
                                "База доменов синхронизирована ({count} записей). Zapret перезапущен [{strategy}]."
                            )),
                            Err(error) => Ok(format!(
                                "База доменов синхронизирована ({count} записей). Перезапуск Zapret не выполнен: {error}"
                            )),
                        };
                    }
                }
                Ok(format!("База доменов синхронизирована ({count} записей)."))
            }
            _ => Err(format!("Неизвестная операция: '{action}'")),
        }
    })
    .await;

    *state.contours_cache.write() = None;

    match res {
        Ok(Ok(message)) => Json(SimpleActionResponse { ok: true, message }).into_response(),
        Ok(Err(message)) => (
            StatusCode::BAD_REQUEST,
            Json(SimpleActionResponse { ok: false, message }),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(SimpleActionResponse {
                ok: false,
                message: format!("Внутренняя ошибка: {e}"),
            }),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct ComponentToggleRequest {
    id: String,
    enabled: bool,
}

#[derive(Serialize)]
struct ComponentsResponse {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    message: Option<String>,
    components: Vec<crate::runtime::ComponentStatus>,
}

async fn components_get_handler(
    State(state): State<Arc<WebState>>,
    peer: Option<Extension<WebPeer>>,
    headers: HeaderMap,
) -> Response {
    if !is_local_admin_request(peer, &headers, &state.config.default_ip, false) {
        return (
            StatusCode::FORBIDDEN,
            Json(ComponentsResponse {
                ok: false,
                message: Some(
                    "Управление компонентами доступно только в браузере на самом ПК со шлюзом."
                        .into(),
                ),
                components: Vec::new(),
            }),
        )
            .into_response();
    }
    let Some(runtime) = state.config.runtime.as_ref() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ComponentsResponse {
                ok: false,
                message: Some("Шлюз не запущен в этом процессе.".into()),
                components: Vec::new(),
            }),
        )
            .into_response();
    };
    Json(ComponentsResponse {
        ok: true,
        message: None,
        components: runtime.component_statuses(),
    })
    .into_response()
}

async fn components_post_handler(
    State(state): State<Arc<WebState>>,
    peer: Option<Extension<WebPeer>>,
    headers: HeaderMap,
    Json(payload): Json<ComponentToggleRequest>,
) -> Response {
    if !is_local_admin_request(peer, &headers, &state.config.default_ip, true) {
        return (
            StatusCode::FORBIDDEN,
            Json(ComponentsResponse {
                ok: false,
                message: Some(
                    "Переключать компоненты можно только в браузере на самом ПК со шлюзом."
                        .into(),
                ),
                components: Vec::new(),
            }),
        )
            .into_response();
    }
    let Some(runtime) = state.config.runtime.as_ref() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ComponentsResponse {
                ok: false,
                message: Some("Шлюз не запущен в этом процессе.".into()),
                components: Vec::new(),
            }),
        )
            .into_response();
    };
    let Some(id) = crate::runtime::ComponentId::parse(&payload.id) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(ComponentsResponse {
                ok: false,
                message: Some(format!("Неизвестный компонент: '{}'", payload.id)),
                components: runtime.component_statuses(),
            }),
        )
            .into_response();
    };
    let result = runtime.set_component(id, payload.enabled).await;
    *state.contours_cache.write() = None;
    let components = runtime.component_statuses();
    match result {
        Ok(message) => Json(ComponentsResponse {
            ok: true,
            message: Some(message),
            components,
        })
        .into_response(),
        Err(message) => (
            StatusCode::BAD_REQUEST,
            Json(ComponentsResponse {
                ok: false,
                message: Some(message),
                components,
            }),
        )
            .into_response(),
    }
}

async fn rules_add_handler(
    State(state): State<Arc<WebState>>,
    peer: Option<Extension<WebPeer>>,
    headers: HeaderMap,
    Json(payload): Json<AddRuleRequest>,
) -> Response {
    // The peer comes from the accepted socket, not from forwarded headers.
    if !is_local_admin_request(peer, &headers, &state.config.default_ip, true) {
        return (
            StatusCode::FORBIDDEN,
            Json(AddRuleResponse {
                ok: false,
                domain: String::new(),
                mode: payload.mode,
                message: "Изменение правил доступно только в браузере на самом ПК со шлюзом.".into(),
            }),
        )
            .into_response();
    }
    let Some(ref router) = state.router else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(AddRuleResponse {
                ok: false,
                domain: String::new(),
                mode: payload.mode,
                message: "Роутер недоступен".to_string(),
            }),
        )
            .into_response();
    };
    let exclude = match payload.mode.trim().to_ascii_lowercase().as_str() {
        "exclude" | "direct" => true,
        "target" | "route" | "" => false,
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                Json(AddRuleResponse {
                    ok: false,
                    domain: String::new(),
                    mode: payload.mode,
                    message: "Режим должен быть target или exclude".to_string(),
                }),
            )
                .into_response();
        }
    };
    let mode_label = if exclude { "exclude" } else { "target" }.to_string();
    match router.add_user_domain(&payload.domain, exclude) {
        Ok(domain) => Json(AddRuleResponse {
            ok: true,
            domain,
            mode: mode_label,
            message: "Правило сохранено и применено. Поддомены этого сайта и адреса, на которые                       они ведут (превью, плеер, CDN), теперь тоже идут через шлюз — перезагрузите                       страницу с очисткой кэша (Ctrl+F5)."
                .to_string(),
        })
        .into_response(),
        Err(msg) => (
            StatusCode::BAD_REQUEST,
            Json(AddRuleResponse {
                ok: false,
                domain: payload.domain,
                mode: mode_label,
                message: msg.to_string(),
            }),
        )
            .into_response(),
    }
}

async fn dashboard_latin_font() -> impl IntoResponse {
    dashboard_font(include_bytes!("dashboard/nunito-latin.woff2"))
}

async fn dashboard_cyrillic_font() -> impl IntoResponse {
    dashboard_font(include_bytes!("dashboard/nunito-cyrillic.woff2"))
}

fn dashboard_font(bytes: &'static [u8]) -> impl IntoResponse {
    (
        [
            ("Content-Type", "font/woff2"),
            ("Cache-Control", "public, max-age=86400"),
        ],
        bytes,
    )
}

fn dashboard_host(headers: &HeaderMap, config: &WebConfig) -> (String, u16, bool) {
    // Reject malformed authorities rather than passing Host text through to links.
    let mut values = headers.get_all(HOST).iter();
    let authority = values
        .next()
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<Authority>().ok())
        .filter(|host| {
            values.next().is_none()
                && !host.as_str().contains('@')
                && (host.port().is_some() || host.as_str() == host.host())
        });
    let fallback = pac::usable_proxy_host(&config.default_ip, "127.0.0.1");
    let Some(authority) = authority else {
        return (fallback, config.proxy_port, false);
    };
    let host = authority.host().trim_matches(['[', ']']);
    let ip = host.parse::<std::net::IpAddr>();
    let clean = pac::usable_proxy_host(authority.host(), "");
    // Only local-style authorities get a credential-bearing link. A public
    // hostname redirected at the listening socket must not expose it.
    let hostname = host.to_ascii_lowercase();
    let local = !clean.is_empty()
        && if let Ok(addr) = ip {
            addr.to_string() == config.default_ip || crate::access::is_local_host(host)
        } else {
            !hostname.contains('.')
                || [".local", ".lan", ".internal", ".home.arpa"]
                    .iter()
                    .any(|suffix| hostname.ends_with(suffix))
        };
    let port = authority.port_u16().unwrap_or(config.proxy_port);
    let advertised = if !local
        || ip.is_ok_and(|addr| addr.is_loopback() || addr.is_unspecified())
        || hostname == "localhost"
    {
        fallback
    } else {
        clean
    };
    (advertised, port, local)
}

async fn dashboard_handler(State(state): State<Arc<WebState>>, req: Request) -> Response {
    let (host, port, local_host) = dashboard_host(req.headers(), &state.config);
    let peer = req.extensions().get::<WebPeer>().map(|peer| peer.0);
    let can_edit = state.router.is_some()
        && peer.is_some_and(|addr| is_same_host_ip(addr.ip(), &state.config.default_ip))
        && same_machine_host(req.headers(), &state.config.default_ip);
    let secret = if local_host
        && peer.is_some_and(|addr| {
            crate::access::peer_allowed(addr) || is_same_host_ip(addr.ip(), &state.config.default_ip)
        })
    {
        state.config.tg_secret.as_str()
    } else {
        ""
    };
    let update = crate::updater::peek_cached_update().map(|release| release.tag_name);
    let components = state
        .config
        .runtime
        .as_ref()
        .map(|runtime| runtime.component_statuses());
    let contours = state.contours_status();
    (
        [
            ("Cache-Control", "no-store"),
            ("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"),
            ("Referrer-Policy", "no-referrer"),
        ],
        Html(render_dashboard_html(
            &host,
            port,
            secret,
            can_edit,
            state.config.start_time.elapsed().as_secs(),
            &state.metrics.snapshot(),
            &contours,
            components.as_deref(),
            update.as_deref(),
        )),
    ).into_response()
}

async fn fallback_404() -> (StatusCode, [(&'static str, &'static str); 2], &'static str) {
    (
        StatusCode::NOT_FOUND,
        [
            ("Content-Type", "text/plain; charset=utf-8"),
            ("Connection", "close"),
        ],
        "404 Not Found",
    )
}

/// Dispatches an inbound HTTP request to the Axum web router and writes response to client.
pub async fn handle_local_request(
    mut client: TcpStream,
    method: &str,
    path: &str,
    headers: &[httparse::Header<'_>],
    body_payload: &[u8],
    router: Router,
) -> io::Result<()> {
    let absolute = path
        .parse::<axum::http::Uri>()
        .ok()
        .filter(|uri| uri.scheme().is_some());
    let clean_uri = absolute
        .as_ref()
        .map(|uri| uri.path_and_query().map(|pq| pq.as_str()).unwrap_or("/"))
        .unwrap_or(path);
    let authority = absolute.as_ref().and_then(|uri| uri.authority());
    let mut req_builder = axum::http::Request::builder().method(method).uri(clean_uri);
    if let Ok(peer) = client.peer_addr() {
        req_builder = req_builder.extension(WebPeer(peer));
    }
    if let Some(host) = authority {
        req_builder = req_builder.header(HOST, host.as_str());
    }
    for h in headers.iter() {
        if let Ok(name) = axum::http::header::HeaderName::from_bytes(h.name.as_bytes()) {
            if name != HOST || authority.is_none() {
                req_builder = req_builder.header(name, h.value);
            }
        }
    }

    let body = if body_payload.is_empty() {
        Body::empty()
    } else {
        Body::from(body_payload.to_vec())
    };

    let req = match req_builder.body(body) {
        Ok(r) => r,
        Err(e) => {
            let err_resp =
                "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = client.write_all(err_resp.as_bytes()).await;
            let _ = client.flush().await;
            return Err(io::Error::new(io::ErrorKind::InvalidInput, e));
        }
    };

    let resp = router
        .oneshot(req)
        .await
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());

    write_response(&mut client, resp).await
}

/// Serializes an Axum HTTP response to an async byte stream.
pub async fn write_response<S: AsyncWriteExt + Unpin>(
    stream: &mut S,
    response: Response,
) -> io::Result<()> {
    let status = response.status();
    let reason = status.canonical_reason().unwrap_or("");
    let (parts, body) = response.into_parts();
    let body_bytes = to_bytes(body, 16 * 1024 * 1024)
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;

    let mut out = format!("HTTP/1.1 {} {}\r\n", status.as_u16(), reason);
    let mut has_content_length = false;
    let mut has_connection = false;

    for (name, val) in parts.headers.iter() {
        if name.as_str().eq_ignore_ascii_case("content-length") {
            has_content_length = true;
        }
        if name.as_str().eq_ignore_ascii_case("connection") {
            has_connection = true;
        }
        out.push_str(name.as_str());
        out.push_str(": ");
        out.push_str(val.to_str().unwrap_or(""));
        out.push_str("\r\n");
    }

    if status != StatusCode::NO_CONTENT && !has_content_length {
        out.push_str(&format!("Content-Length: {}\r\n", body_bytes.len()));
    }
    if !has_connection {
        out.push_str("Connection: close\r\n");
    }
    out.push_str("\r\n");

    stream.write_all(out.as_bytes()).await?;
    if !body_bytes.is_empty() {
        stream.write_all(&body_bytes).await?;
    }
    stream.flush().await?;
    Ok(())
}

fn escape_html(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn format_bytes_human(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if bytes < 1024 {
        format!("{bytes} Б")
    } else if b < MB {
        format!("{:.1} КБ", b / KB)
    } else if b < GB {
        format!("{:.2} МБ", b / MB)
    } else {
        format!("{:.2} ГБ", b / GB)
    }
}

fn format_uptime_human(secs: u64) -> String {
    let h = secs / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    if h > 0 {
        format!("{h}ч {m:02}м {s:02}с")
    } else if m > 0 {
        format!("{m}м {s:02}с")
    } else {
        format!("{s}с")
    }
}

// Replace each marker once; user-supplied strings are HTML-escaped before insertion
// and cannot be interpreted as additional template markers.
fn render_template(template: &str, fields: &[(&str, &str)]) -> String {
    let mut parts = template.split("@@");
    let mut output = String::with_capacity(template.len());
    while let Some(text) = parts.next() {
        output.push_str(text);
        if let Some(key) = parts.next() {
            if let Some((_, value)) = fields.iter().find(|(name, _)| *name == key) {
                output.push_str(value);
            } else {
                debug_assert!(false, "Unknown dashboard field: {key}");
            }
        }
    }
    output
}

#[allow(clippy::too_many_arguments)]
fn render_dashboard_html(
    host: &str,
    proxy_port: u16,
    tg_secret: &str,
    can_edit: bool,
    uptime_secs: u64,
    metrics: &MetricsSnapshot,
    contours: &ContoursStatus,
    components: Option<&[crate::runtime::ComponentStatus]>,
    update: Option<&str>,
) -> String {
    let address = escape_html(&format!("{host}:{proxy_port}"));
    let tg_secret = crate::menu::format_telegram_secret(tg_secret);
    let telegram = if tg_secret.is_empty() {
        String::from("<p class=\"hint\">Ссылка недоступна. Проверьте адрес шлюза и настройки Telegram.</p>")
    } else {
        let port = contours.tg_port;
        let server = host.trim_matches(['[', ']']).replace(':', "%3A");
        let link = format!("tg://proxy?server={server}&port={port}&secret={tg_secret}");
        render_template(
            include_str!("dashboard/telegram.html"),
            &[
                ("TG_ADDRESS", &escape_html(&format!("{host}:{port}"))),
                ("TG_LINK", &escape_html(&link)),
            ],
        )
    };
    let rule_form = if can_edit {
        include_str!("dashboard/rules.html")
    } else {
        "<p class=\"hint\">Менять правила можно только на ПК со шлюзом.</p>"
    };
    let zapret_panel = if can_edit {
        render_template(
            include_str!("dashboard/zapret_panel.html"),
            &[(
                "ZC_PC_PAC",
                &escape_html(&crate::system_proxy::pac_url(proxy_port)),
            )],
        )
    } else {
        "<section class=\"panel zapret-center\" id=\"zapret-center\" aria-labelledby=\"zapret-center-title\"><div class=\"panel-head\"><span class=\"tile accent\"><svg class=\"icon\" aria-hidden=\"true\"><use href=\"#i-chip\"/></svg></span><div><h3 id=\"zapret-center-title\">Управление Zapret</h3></div></div><p class=\"hint\">Для настройки и диагностики откройте панель на ПК со шлюзом.</p></section>".to_string()
    };
    let state = |active| if active { "up" } else { "" };
    let state_text = |active| {
        if active {
            "Работает"
        } else {
            "Остановлен"
        }
    };
    let sidebar_editable = components.is_some() && can_edit;
    let sidebar_disabled = if sidebar_editable { "" } else { "disabled" };
    let sidebar_checked = |id: &str| {
        if components
            .and_then(|list| list.iter().find(|component| component.id == id))
            .map(|component| component.enabled)
            .unwrap_or(false)
        {
            "checked"
        } else {
            ""
        }
    };
    render_template(
        include_str!("dashboard/index.html"),
        &[
            ("CSS", include_str!("dashboard/style.css")),
            ("JS", include_str!("dashboard/app.js")),
            ("ADDRESS", &address),
            ("ZAPRET", state(contours.zapret_active)),
            ("ZAPRET_TEXT", state_text(contours.zapret_active)),
            ("STRATEGY", &escape_html(&contours.zapret_strategy)),
            ("SOCKS", state(contours.socks5_active)),
            ("SOCKS_TEXT", state_text(contours.socks5_active)),
            ("TG", state(contours.tg_active)),
            ("TG_TEXT", state_text(contours.tg_active)),
            (
                "SIDEBAR_CAN_EDIT",
                if sidebar_editable { "true" } else { "false" },
            ),
            ("SIDEBAR_DISABLED", sidebar_disabled),
            ("SIDEBAR_ZAPRET_CHECKED", sidebar_checked("zapret")),
            ("SIDEBAR_HTTP_CHECKED", sidebar_checked("http")),
            ("SIDEBAR_SOCKS5_CHECKED", sidebar_checked("socks5")),
            ("SIDEBAR_TELEGRAM_CHECKED", sidebar_checked("telegram")),
            ("VERSION", env!("CARGO_PKG_VERSION")),
            ("ACTIVE", &metrics.active_connections.to_string()),
            ("TOTAL", &metrics.total_connections.to_string()),
            ("DOWN", &format_bytes_human(metrics.bytes_remote_to_client)),
            ("UP", &format_bytes_human(metrics.bytes_client_to_remote)),
            ("UPTIME", &format_uptime_human(uptime_secs)),
            ("TELEGRAM", &telegram),
            ("ZAPRET_PANEL", &zapret_panel),
            ("RULE_FORM", rule_form),
            (
                "UPDATE_HIDDEN",
                if update.is_some() { "" } else { "hidden" },
            ),
            ("UPDATE", &escape_html(update.unwrap_or_default())),
        ],
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::Request;

    #[tokio::test]
    async fn test_create_web_router_health() {
        let metrics = Arc::new(ProxyMetrics::new());
        let config = WebConfig::default();
        let router = create_web_router(metrics, config);

        let req = Request::builder()
            .uri("/health")
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let body_bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
        let json: HealthResponse = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(json.status, "ok");
        assert_eq!(json.service, "ZapretTVBridge");
    }

    #[tokio::test]
    async fn test_create_web_router_favicon() {
        let metrics = Arc::new(ProxyMetrics::new());
        let config = WebConfig::default();
        let router = create_web_router(metrics, config);

        let req = Request::builder()
            .uri("/favicon.ico")
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);
    }

    #[tokio::test]
    async fn test_create_web_router_pac() {
        let metrics = Arc::new(ProxyMetrics::new());
        let config = WebConfig::default_with_port(8080);
        let router = create_web_router(metrics, config);

        let req = Request::builder()
            .uri("/proxy.pac")
            .header("host", "192.168.1.150:8080")
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get("content-type").unwrap(),
            "application/x-ns-proxy-autoconfig; charset=utf-8"
        );

        let body_bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
        let script = String::from_utf8(body_bytes.to_vec()).unwrap();
        assert!(script.contains("PROXY 192.168.1.150:8080; DIRECT"));
    }

    #[test]
    fn ios_gets_an_installable_profile_not_a_download() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "user-agent",
            "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15".parse().unwrap(),
        );
        assert!(mobileconfig_disposition(&headers, "p.mobileconfig").starts_with("inline"));
        headers.insert("user-agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)".parse().unwrap());
        assert!(mobileconfig_disposition(&headers, "p.mobileconfig").starts_with("attachment"));
        // A browser that sends no user agent still gets the file rather than an error.
        assert!(mobileconfig_disposition(&HeaderMap::new(), "p.mobileconfig").starts_with("attachment"));
    }

    #[tokio::test]
    async fn iphone_profile_link_offers_an_install_page() {
        let metrics = Arc::new(ProxyMetrics::new());
        let config = WebConfig::default_with_port(8080);
        let router = create_web_router(metrics, config);

        // Plain link: instructions plus the install button, instead of a bare file download.
        let req = Request::builder()
            .uri("/iphone.mobileconfig")
            .header("host", "192.168.1.150:8080")
            .body(Body::empty())
            .unwrap();
        let resp = router.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(resp
            .headers()
            .get("content-type")
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("text/html"));
        let body = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
        let page = String::from_utf8(body.to_vec()).unwrap();
        // The form posts to the same endpoint with download=1 and the network name.
        assert!(page.contains("action=\"http://192.168.1.150:8080/iphone.mobileconfig\""));
        assert!(page.contains("name=\"download\" value=\"1\""));
        // The PAC address is the way that works on an unsupervised iPhone, so it must be on the page.
        assert!(page.contains("http://192.168.1.150:8080/proxy.pac"));
        // A Wi-Fi payload without a network name is rejected by iOS, so the page asks for it.
        assert!(page.contains("name=\"ssid\""));
        assert!(page.contains("required"));

        // The button itself returns the profile, inline for an iPhone.
        let req = Request::builder()
            .uri("/iphone.mobileconfig?download=1")
            .header("host", "192.168.1.150:8080")
            .header(
                "user-agent",
                "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X)",
            )
            .body(Body::empty())
            .unwrap();
        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get("content-type").unwrap(),
            "application/x-apple-aspen-config"
        );
        assert!(resp
            .headers()
            .get("content-disposition")
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("inline"));
    }

    #[tokio::test]
    async fn profile_takes_the_wi_fi_name_from_the_link() {
        let metrics = Arc::new(ProxyMetrics::new());
        let config = WebConfig::default_with_port(8080);
        let router = create_web_router(metrics, config);

        let req = Request::builder()
            .uri("/iphone.mobileconfig?download=1&ssid=Home%20Net&pw=pa+ss")
            .header("host", "192.168.1.150:8080")
            .header("user-agent", "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4)")
            .body(Body::empty())
            .unwrap();
        let resp = router.oneshot(req).await.unwrap();
        let body = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
        let profile = String::from_utf8(body.to_vec()).unwrap();
        assert!(profile.contains("<string>Home Net</string>"));
        assert!(profile.contains("<string>pa ss</string>"));
        assert!(profile.contains("<key>SSID_STR</key>"));
        assert!(profile.contains("<key>ProxyPACURL</key>"));
        assert!(profile.contains("http://192.168.1.150:8080/proxy.pac"));
        // Never the supervised-only payload: it fails to install on a personal iPhone.
        assert!(!profile.contains("com.apple.proxy.http.global"));
    }

    #[tokio::test]
    async fn test_create_web_router_mobileconfig() {
        let metrics = Arc::new(ProxyMetrics::new());
        let config = WebConfig::default();
        let router = create_web_router(metrics, config);

        let req = Request::builder()
            .uri("/supercell.mobileconfig")
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get("content-type").unwrap(),
            "application/x-apple-aspen-config; charset=utf-8"
        );

        let body_bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
        let text = String::from_utf8(body_bytes.to_vec()).unwrap();
        assert!(text.contains("PayloadType"));
        assert!(text.contains("dns.comss.one"));
    }

    #[tokio::test]
    async fn test_create_web_router_yandex_mobileconfig() {
        let metrics = Arc::new(ProxyMetrics::new());
        let config = WebConfig::default();
        let router = create_web_router(metrics, config);

        let req = Request::builder()
            .uri("/yandexdns.mobileconfig")
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get("content-type").unwrap(),
            "application/x-apple-aspen-config; charset=utf-8"
        );

        let body_bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
        let text = String::from_utf8(body_bytes.to_vec()).unwrap();
        assert!(text.contains("PayloadType"));
        assert!(text.contains("common.dot.dns.yandex.net"));
        assert!(text.contains("<string>TLS</string>"));
    }

    #[tokio::test]
    async fn test_create_web_router_dashboard_android_supercell() {
        let metrics = Arc::new(ProxyMetrics::new());
        let config = WebConfig::default_with_port(8080);
        let router = create_web_router(metrics, config);

        let req = Request::builder()
            .uri("/")
            .header("host", "192.168.1.150:8080")
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get("content-type").unwrap(),
            "text/html; charset=utf-8"
        );

        let body_bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
        let html = String::from_utf8(body_bytes.to_vec()).unwrap();
        assert!(html.contains("Clash Royale &amp; Brawl Stars"));
        assert!(html.contains("dns.nullsproxy.com"));
        assert!(html.contains("dns.comss.one"));
        assert!(html.contains("sc-tab-android"));
        assert!(html.contains("sc-tab-ios"));
        assert!(html.contains("Настройка") || html.contains("НАСТРОЙКА УСТРОЙСТВ"));
        assert!(html.contains("cnt-zapret"));
        assert!(html.contains("cnt-gateway"));
        assert!(html.contains("cnt-tg"));
    }

    #[tokio::test]
    async fn test_create_web_router_system_status_contours() {
        let metrics = Arc::new(ProxyMetrics::new());
        let config = WebConfig::default_with_port(8080);
        let router = create_web_router(metrics, config);

        let req = Request::builder()
            .uri("/api/status")
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body_bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
        let parsed: SystemStatusResponse = serde_json::from_slice(&body_bytes).unwrap();
        assert!(parsed.contours.gateway_active);
        assert_eq!(parsed.contours.http_port, 8080);
        assert_eq!(parsed.contours.tg_port, 1443);
    }

    #[tokio::test]
    async fn dashboard_serves_telegram_on_the_lan_address_without_unlocking_rules() {
        let mut config = WebConfig::default_with_port(8080);
        config.default_ip = "192.168.1.2".into();
        config.tg_secret = format!("ee{}", "01".repeat(15));
        let secret = config.tg_secret.clone();
        let app = create_web_router_with_router(
            Arc::new(ProxyMetrics::new()),
            config,
            Some(Arc::new(crate::router::SmartRouter::new("."))),
        );
        for (peer, host, show_link, edit) in [
            ("[fd00::99]:12345", "192.168.1.2:8080", true, false),
            ("[fd00::42]:12345", "bridge.lan:8080", true, false),
            ("192.168.1.2:12345", "192.168.1.2:8080", true, true),
            ("127.0.0.1:12345", "192.168.1.2:8080", true, true),
            ("127.0.0.1:12345", "127.0.0.1:8080", true, true),
            ("203.0.113.3:12345", "192.168.1.2:8080", false, false),
            ("127.0.0.1:12345", "unsafe'hostname.lan:8080", false, false),
            ("127.0.0.1:12345", "public.example:8080", false, false),
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri("/")
                        .header(HOST, host)
                        .extension(WebPeer(peer.parse().unwrap()))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.headers()["cache-control"], "no-store");
            let body = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
            let body = std::str::from_utf8(&body).unwrap();
            assert_eq!(body.contains(&secret), show_link, "{peer} / {host}");
            assert_eq!(body.contains("id=\"rule-form\""), edit);
            if show_link {
                let tg_host = if host.starts_with("bridge.lan") {
                    "bridge.lan"
                } else {
                    "192.168.1.2"
                };
                assert!(body.contains(&format!(
                    "tg://proxy?server={tg_host}&amp;port=1443&amp;secret=dd{secret}"
                )));
            }
            assert!(!body.contains("unsafe'hostname.lan"));
            assert!(!body.contains("@@"));
        }
    }

    #[tokio::test]
    async fn dashboard_fonts_are_served_from_the_bridge() {
        let app = create_web_router(Arc::new(ProxyMetrics::new()), WebConfig::default());
        for subset in ["latin", "cyrillic"] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(format!("/bridge-ui/nunito-{subset}.woff2"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.headers()["content-type"], "font/woff2");
            let body = to_bytes(response.into_body(), 65536).await.unwrap();
            assert!(body.starts_with(b"wOF2"));
        }
    }

    #[tokio::test]
    async fn test_web_router_rules_api() {
        let dir = std::env::temp_dir().join(format!("ztb_web_rules_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("lists")).unwrap();
        let smart_router = Arc::new(crate::router::SmartRouter::new(&dir));
        let metrics = Arc::new(ProxyMetrics::new());
        let config = WebConfig::default_with_port(8080);
        let app = create_web_router_with_router(metrics, config, Some(Arc::clone(&smart_router)));

        let make_post = |peer: &str, host: &str| {
            Request::builder()
                .method("POST")
                .uri("/api/rules")
                .header("host", host)
                .header("x-forwarded-for", "127.0.0.1")
                .header("content-type", "application/json")
                .extension(WebPeer(peer.parse().unwrap()))
                .body(Body::from(
                    r#"{"domain":"custom-test.org","mode":"target"}"#,
                ))
                .unwrap()
        };
        let mut cross_origin = make_post("127.0.0.1:12345", "127.0.0.1:8080");
        cross_origin.headers_mut().insert(
            axum::http::header::ORIGIN,
            "http://other.example".parse().unwrap(),
        );
        for req in [
            cross_origin,
            make_post("192.168.1.7:12345", "localhost:8080"),
            make_post("127.0.0.1:12345", "example.test:8080"),
        ] {
            assert_eq!(
                app.clone().oneshot(req).await.unwrap().status(),
                StatusCode::FORBIDDEN
            );
        }
        assert!(!smart_router.should_route("sub.custom-test.org").0);
        let post_req = make_post("127.0.0.1:12345", "127.0.0.1:8080");
        let post_resp = app.clone().oneshot(post_req).await.unwrap();
        assert_eq!(post_resp.status(), StatusCode::OK);
        assert!(smart_router.should_route("sub.custom-test.org").0);

        let get_req = Request::builder()
            .uri("/api/rules")
            .body(Body::empty())
            .unwrap();
        let get_resp = app.oneshot(get_req).await.unwrap();
        assert_eq!(get_resp.status(), StatusCode::OK);
        let body = to_bytes(get_resp.into_body(), 1024 * 1024).await.unwrap();
        let list: RulesListResponse = serde_json::from_slice(&body).unwrap();
        assert!(list.target.iter().any(|d| d == "custom-test.org"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_create_web_router_404() {
        let metrics = Arc::new(ProxyMetrics::new());
        let config = WebConfig::default();
        let router = create_web_router(metrics, config);

        let req = Request::builder()
            .uri("/unknown-route")
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn test_zapret_config_api_loopback_security_and_persistence() {
        let dir = std::env::temp_dir().join(format!("ztb_web_zapret_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("lists")).unwrap();
        std::fs::create_dir_all(dir.join("presets")).unwrap();
        std::fs::create_dir_all(dir.join("bin")).unwrap();
        std::fs::write(
            dir.join("presets").join("general (ALT14).bat"),
            "@echo off\r\nwinws.exe --wf-tcp=80,443\r\n",
        )
        .unwrap();
        std::fs::write(dir.join("bin").join("stun.bin"), b"STUN").unwrap();
        std::fs::write(dir.join("bin").join("ACTIVE_DISCORD_UDP.bin"), b"STUN").unwrap();

        let smart_router = Arc::new(crate::router::SmartRouter::new(&dir));
        let mut config = WebConfig::default_with_port(8080);
        config.default_ip = "192.168.1.2".into();
        config.base_dir = dir.clone();
        let app = create_web_router_with_router(
            Arc::new(ProxyMetrics::new()),
            config,
            Some(smart_router),
        );

        // External LAN device (e.g. phone/TV at 192.168.1.50) must be rejected on `/api/zapret/config`
        let lan_get = Request::builder()
            .uri("/api/zapret/config")
            .header(HOST, "192.168.1.2:8080")
            .extension(WebPeer("192.168.1.50:55000".parse().unwrap()))
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            app.clone().oneshot(lan_get).await.unwrap().status(),
            StatusCode::FORBIDDEN
        );

        // Same-PC browser opening the primary site (`http://192.168.1.2:8080/`) succeeds!
        let same_pc_lan_get = Request::builder()
            .uri("/api/zapret/config")
            .header(HOST, "192.168.1.2:8080")
            .extension(WebPeer("192.168.1.2:55001".parse().unwrap()))
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(same_pc_lan_get).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["ok"], true);
        assert!(json["strategies"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "general (ALT14)"));
        assert_eq!(json["fakes"]["active_discord_udp"], "stun.bin");

        // Same-PC POST via the single LAN site (`http://192.168.1.2:8080`) persists `zapret_settings.json`
        let post_save = Request::builder()
            .method("POST")
            .uri("/api/zapret/config")
            .header(HOST, "192.168.1.2:8080")
            .header("content-type", "application/json")
            .extension(WebPeer("192.168.1.2:55002".parse().unwrap()))
            .body(Body::from(
                r#"{"apply_service":false,"settings":{"selected_strategy":"general (ALT14)","youtube_strategy":"general (ALT)","game_filter_mode":"tcp","game_tcp_ports":"1024-1934,1936-65535","game_udp_ports":"1024-65535","ipset_mode":"any","youtube_ws_enabled":true,"google_narrow_mode":true}}"#,
            ))
            .unwrap();
        let save_resp = app.clone().oneshot(post_save).await.unwrap();
        assert_eq!(save_resp.status(), StatusCode::OK);

        let loaded = crate::zapret_ctl::ZapretSettings::load(&dir);
        assert_eq!(loaded.selected_strategy, "general (ALT14)");
        assert_eq!(loaded.youtube_strategy, "general (ALT)");
        assert!(loaded.youtube_ws_enabled);
        assert!(loaded.google_narrow_mode);
        assert_eq!(loaded.game_tcp_ports, "1024-1934,1936-65535");
        // Partial payload without `hostlist_auto_enabled` keeps automatic discovery enabled.
        assert!(loaded.hostlist_auto_enabled);

        // GET exposes the flag so the dashboard checkbox reflects the persisted state.
        let get_cfg = Request::builder()
            .uri("/api/zapret/config")
            .header(HOST, "192.168.1.2:8080")
            .extension(WebPeer("192.168.1.2:55003".parse().unwrap()))
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(get_cfg).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["settings"]["hostlist_auto_enabled"], true);
        // The PC PAC proxy is reported separately from the winws settings: the dashboard needs
        // both the persisted flag and whether Windows actually applies it.
        assert_eq!(json["pc_proxy_enabled"], false);
        assert_eq!(
            json["pc_proxy_pac_url"],
            format!("http://127.0.0.1:{}/proxy.pac", 8080)
        );
        assert!(json["pc_proxy_active"].is_boolean());
        // The LAN URL is what phones/TVs must use; the PC itself stays on loopback.
        assert_eq!(
            json["pc_proxy_lan_url"],
            "http://192.168.1.2:8080/proxy.pac"
        );

        // Explicit opt-out is persisted and reflected on reload.
        let post_off = Request::builder()
            .method("POST")
            .uri("/api/zapret/config")
            .header(HOST, "192.168.1.2:8080")
            .header("content-type", "application/json")
            .extension(WebPeer("192.168.1.2:55004".parse().unwrap()))
            .body(Body::from(
                r#"{"apply_service":false,"settings":{"selected_strategy":"general (ALT14)","hostlist_auto_enabled":false}}"#,
            ))
            .unwrap();
        assert_eq!(
            app.clone().oneshot(post_off).await.unwrap().status(),
            StatusCode::OK
        );
        assert!(!crate::zapret_ctl::ZapretSettings::load(&dir).hostlist_auto_enabled);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn components_api_toggles_http_proxy_and_keeps_panel_available() {
        let dir = std::env::temp_dir().join(format!(
            "ztb_web_components_{}_{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let free_port = || {
            std::net::TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port()
        };
        let http_port = free_port();
        let socks_port = free_port();
        let tg_port = free_port();
        let mut runtime_config = crate::runtime::RuntimeConfig::defaults(&dir);
        runtime_config.isolated = true;
        runtime_config.http_listen = format!("127.0.0.1:{http_port}").parse().unwrap();
        runtime_config.socks5_listen = format!("127.0.0.1:{socks_port}").parse().unwrap();
        runtime_config.telegram_listen = format!("127.0.0.1:{tg_port}").parse().unwrap();
        runtime_config.settings.socks5_enabled = false;
        runtime_config.settings.telegram_enabled = false;
        runtime_config.settings.save(&dir).unwrap();

        let router = Arc::new(crate::router::SmartRouter::new(&dir));
        let metrics = Arc::new(ProxyMetrics::new());
        let runtime = crate::runtime::Runtime::new(
            runtime_config,
            Arc::clone(&router),
            Arc::clone(&metrics),
            [0x11; 16],
            None,
        );
        let mut config = WebConfig::new(
            http_port,
            "127.0.0.1".into(),
            dir.clone(),
            tg_port,
            "dd00112233445566778899aabbccddeeff".into(),
            Instant::now(),
        );
        config.socks5_port = socks_port;
        config.runtime = Some(Arc::clone(&runtime));
        let app = create_web_router_with_router(metrics, config, Some(router));

        let local = |method: &str, uri: &str, body: Option<&str>| {
            let mut builder = Request::builder()
                .method(method)
                .uri(uri)
                .header(HOST, format!("127.0.0.1:{http_port}"))
                .extension(WebPeer("127.0.0.1:56000".parse().unwrap()));
            if body.is_some() {
                builder = builder.header("content-type", "application/json");
            }
            builder
                .body(body.map(|value| Body::from(value.to_string())).unwrap_or_else(Body::empty))
                .unwrap()
        };

        let url = "/api/zapret/youtube";
        let status = app.clone().oneshot(local("GET", url, None)).await.unwrap();
        assert_eq!(status.status(), StatusCode::OK);
        let body = to_bytes(status.into_body(), 4096).await.unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap()["running"],
            false
        );
        let start = || local("POST", url, Some(r#"{"action":"start"}"#));
        let mut remote = start();
        remote
            .extensions_mut()
            .insert(WebPeer("192.168.1.50:56001".parse().unwrap()));
        assert_eq!(
            app.clone().oneshot(remote).await.unwrap().status(),
            StatusCode::FORBIDDEN
        );
        let mut cross = start();
        cross
            .headers_mut()
            .insert("origin", "https://example.org".parse().unwrap());
        assert_eq!(
            app.clone().oneshot(cross).await.unwrap().status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            app.clone().oneshot(start()).await.unwrap().status(),
            StatusCode::CONFLICT
        );
        let guard = runtime.youtube.reserve().unwrap();
        let change = local(
            "POST",
            "/api/components",
            Some(r#"{"id":"zapret","enabled":true}"#),
        );
        assert!(!app
            .clone()
            .oneshot(change)
            .await
            .unwrap()
            .status()
            .is_success());
        drop(guard);

        let get = app
            .clone()
            .oneshot(local("GET", "/api/components", None))
            .await
            .unwrap();
        assert_eq!(get.status(), StatusCode::OK);
        let body = to_bytes(get.into_body(), 1024 * 1024).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let http = json["components"]
            .as_array()
            .unwrap()
            .iter()
            .find(|component| component["id"] == "http")
            .unwrap()
            .clone();
        assert_eq!(http["enabled"], true);
        assert_eq!(http["endpoint"], format!("127.0.0.1:{http_port}"));

        // Remote LAN clients cannot toggle components.
        let remote = Request::builder()
            .method("POST")
            .uri("/api/components")
            .header(HOST, format!("127.0.0.1:{http_port}"))
            .header("content-type", "application/json")
            .extension(WebPeer("192.168.1.50:56001".parse().unwrap()))
            .body(Body::from(r#"{"id":"http","enabled":false}"#))
            .unwrap();
        assert_eq!(
            app.clone().oneshot(remote).await.unwrap().status(),
            StatusCode::FORBIDDEN
        );

        let off = app
            .clone()
            .oneshot(local(
                "POST",
                "/api/components",
                Some(r#"{"id":"http","enabled":false}"#),
            ))
            .await
            .unwrap();
        assert_eq!(off.status(), StatusCode::OK);
        let body = to_bytes(off.into_body(), 1024 * 1024).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["ok"], true);
        assert_eq!(
            json["components"]
                .as_array()
                .unwrap()
                .iter()
                .find(|component| component["id"] == "http")
                .unwrap()["enabled"],
            false
        );
        let pac = app
            .clone()
            .oneshot(local("GET", "/proxy.pac", None))
            .await
            .unwrap();
        let pac_body = to_bytes(pac.into_body(), 1024 * 1024).await.unwrap();
        assert_eq!(
            std::str::from_utf8(&pac_body).unwrap(),
            crate::pac::generate_direct_pac()
        );
        let status = app
            .clone()
            .oneshot(local("GET", "/api/status", None))
            .await
            .unwrap();
        let body = to_bytes(status.into_body(), 1024 * 1024).await.unwrap();
        let parsed: SystemStatusResponse = serde_json::from_slice(&body).unwrap();
        assert!(!parsed.contours.gateway_active);

        // Panel remains served while the HTTP proxy component is off.
        let panel = app
            .clone()
            .oneshot(local("GET", "/", None))
            .await
            .unwrap();
        assert_eq!(panel.status(), StatusCode::OK);
        let panel_body = to_bytes(panel.into_body(), 1024 * 1024).await.unwrap();
        let html = std::str::from_utf8(&panel_body).unwrap();
        assert!(html.contains("id=\"components-sidebar\""));
        assert!(!html.contains("id=\"components\""));
        assert!(html.contains("data-component-toggle=\"http\""));
        assert!(html.contains("data-sidebar-service=\"http\""));
        assert!(html.contains("data-sidebar-toggle=\"http\""));
        assert!(!html.contains("@@"));

        let on = app
            .clone()
            .oneshot(local(
                "POST",
                "/api/components",
                Some(r#"{"id":"http","enabled":true}"#),
            ))
            .await
            .unwrap();
        assert_eq!(on.status(), StatusCode::OK);
        let pac = app
            .clone()
            .oneshot(local("GET", "/proxy.pac", None))
            .await
            .unwrap();
        let pac_body = to_bytes(pac.into_body(), 1024 * 1024).await.unwrap();
        assert!(std::str::from_utf8(&pac_body).unwrap().contains("PROXY"));

        runtime.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }
}

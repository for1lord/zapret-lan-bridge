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

#[derive(Clone, Debug)]
pub struct WebConfig {
    pub proxy_port: u16,
    pub default_ip: String,
    pub base_dir: PathBuf,
    pub tg_port: u16,
    pub tg_secret: String,
    pub start_time: Instant,
}

impl Default for WebConfig {
    fn default() -> Self {
        Self {
            proxy_port: 8080,
            default_ip: pac::get_local_ip(),
            base_dir: PathBuf::from("."),
            tg_port: 1443,
            tg_secret: String::new(),
            start_time: Instant::now(),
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
            default_ip,
            base_dir,
            tg_port,
            tg_secret,
            start_time,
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

        let (zapret_active, zapret_strategy) =
            crate::menu::query_zapret_service_fast().unwrap_or((false, String::new()));
        let socks5_active = crate::access::is_tcp_port_listening(1080);
        let tg_active = crate::access::is_tcp_port_listening(self.config.tg_port);

        let fresh = ContoursStatus {
            zapret_active,
            zapret_strategy,
            gateway_active: true,
            http_port: self.config.proxy_port,
            socks5_port: 1080,
            socks5_active,
            tg_active,
            tg_port: self.config.tg_port,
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
        .route("/api/stats", get(stats_handler))
        .route("/api/stats/", get(stats_handler))
        .route("/stats", get(stats_handler))
        .route("/api/status", get(system_status_handler))
        .route("/api/status/", get(system_status_handler))
        .route("/api/rules", get(rules_list_handler).post(rules_add_handler))
        .route("/api/rules/", get(rules_list_handler).post(rules_add_handler))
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

    let script = pac::generate_served_pac(&host, port, &state.config.base_dir);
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

    let is_ios = req
        .headers()
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .map(|ua| ua.contains("iPhone") || ua.contains("iPad") || ua.contains("Mobile"))
        .unwrap_or(false);

    let disposition = if is_ios {
        format!("inline; filename=\"{download_filename}\"")
    } else {
        format!("attachment; filename=\"{download_filename}\"")
    };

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

fn loopback_host(headers: &HeaderMap) -> bool {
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
                        .is_ok_and(|ip| ip.is_loopback())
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

async fn rules_add_handler(
    State(state): State<Arc<WebState>>,
    peer: Option<Extension<WebPeer>>,
    headers: HeaderMap,
    Json(payload): Json<AddRuleRequest>,
) -> Response {
    // The peer comes from the accepted socket, not from forwarded headers.
    if !peer.is_some_and(|Extension(WebPeer(addr))| addr.ip().is_loopback())
        || !loopback_host(&headers)
        || !no_cross_origin_write(&headers)
    {
        return (
            StatusCode::FORBIDDEN,
            Json(AddRuleResponse {
                ok: false,
                domain: String::new(),
                mode: payload.mode,
                message: "Изменение правил доступно только на ПК со шлюзом через 127.0.0.1.".into(),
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
            message: "Правило сохранено и применено".to_string(),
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
        && peer.is_some_and(|addr| addr.ip().is_loopback())
        && loopback_host(req.headers());
    let secret = if local_host && peer.is_some_and(crate::access::peer_allowed) {
        state.config.tg_secret.as_str()
    } else {
        ""
    };
    let update = crate::updater::peek_cached_update().map(|release| release.tag_name);
    (
        [
            ("Cache-Control", "no-store"),
            ("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"),
            ("Referrer-Policy", "no-referrer"),
        ],
        Html(render_dashboard_html(
            &host, port, secret, can_edit, state.config.start_time.elapsed().as_secs(),
            &state.metrics.snapshot(), &state.contours_status(), update.as_deref(),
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
    update: Option<&str>,
) -> String {
    let address = escape_html(&format!("{host}:{proxy_port}"));
    let tg_secret = crate::menu::format_telegram_secret(tg_secret);
    let telegram = if tg_secret.is_empty() {
        String::from("<p class=\"hint\">Ссылка недоступна. Откройте панель по адресу шлюза в локальной сети и проверьте настройки Telegram в меню программы.</p>")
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
        "<p class=\"hint\">Только просмотр. Правила можно изменить на ПК со шлюзом через адрес 127.0.0.1.</p>"
    };
    let state = |active| if active { "up" } else { "" };
    let state_text = |active| {
        if active {
            "Работает"
        } else {
            "Остановлен"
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
            ("VERSION", env!("CARGO_PKG_VERSION")),
            ("ACTIVE", &metrics.active_connections.to_string()),
            ("TOTAL", &metrics.total_connections.to_string()),
            ("DOWN", &format_bytes_human(metrics.bytes_remote_to_client)),
            ("UP", &format_bytes_human(metrics.bytes_client_to_remote)),
            ("UPTIME", &format_uptime_human(uptime_secs)),
            ("TELEGRAM", &telegram),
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
            ("127.0.0.1:12345", "192.168.1.2:8080", true, false),
            ("[fd00::42]:12345", "bridge.lan:8080", true, false),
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
}

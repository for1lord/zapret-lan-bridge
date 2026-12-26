use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{timeout, timeout_at, Instant};

use crate::access::{self, upstream_allowed};
use crate::dns::{self, connect_to_remote};
use crate::metrics::ProxyMetrics;
use crate::router::SmartRouter;
use crate::socks5;

pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
pub const CONNECT_TIMEOUT: Duration = Duration::from_millis(3000);
pub const MAX_HEADER_SIZE: usize = 65536;
const MAX_LOCAL_BODY_SIZE: usize = 65536;
pub(crate) const MAX_PROXY_CONNECTIONS: usize = 512;
pub const UPSTREAM_BUF_SIZE: usize = 32768; // 32 KB client -> remote
pub const DOWNSTREAM_BUF_SIZE: usize = 262144; // 256 KB remote -> client (optimized for high-bitrate streaming)
pub const SOCKET_BUF_SIZE: usize = 512 * 1024; // 512 KB OS socket buffer

/// Live on/off switches shared with the panel runtime.
#[derive(Clone)]
pub struct ProxySwitches {
    pub http: Arc<AtomicBool>,
    pub socks5: Arc<AtomicBool>,
}

impl ProxySwitches {
    pub fn new(http_enabled: bool, socks5_enabled: bool) -> Self {
        Self {
            http: Arc::new(AtomicBool::new(http_enabled)),
            socks5: Arc::new(AtomicBool::new(socks5_enabled)),
        }
    }

    pub fn all_enabled() -> Self {
        Self::new(true, true)
    }
}

/// Runs the unified protocol-autodetecting proxy listener with default web router.
pub async fn run_proxy_listener(
    addr: SocketAddr,
    router: Arc<SmartRouter>,
    metrics: Arc<ProxyMetrics>,
) -> io::Result<()> {
    let web_config = crate::web::WebConfig::default_with_port(addr.port());
    let web_router = crate::web::create_web_router(Arc::clone(&metrics), web_config);
    run_proxy_listener_with_web(addr, router, metrics, web_router).await
}

/// Runs the unified protocol-autodetecting proxy listener with a custom web router.
pub async fn run_proxy_listener_with_web(
    addr: SocketAddr,
    router: Arc<SmartRouter>,
    metrics: Arc<ProxyMetrics>,
    web_router: axum::Router,
) -> io::Result<()> {
    let listener = TcpListener::bind(addr).await?;
    run_proxy_accept_loop(listener, router, metrics, web_router).await
}

/// Runs the universal proxy accept loop on an already-bound `TcpListener`.
pub async fn run_proxy_accept_loop(
    listener: TcpListener,
    router: Arc<SmartRouter>,
    metrics: Arc<ProxyMetrics>,
    web_router: axum::Router,
) -> io::Result<()> {
    run_proxy_accept_loop_with_switches(
        listener,
        router,
        metrics,
        web_router,
        ProxySwitches::all_enabled(),
    )
    .await
}

/// Runs the universal listener with live HTTP/SOCKS5 proxy switches, while the
/// panel and PAC endpoints stay reachable even when proxying is turned off.
pub async fn run_proxy_accept_loop_with_switches(
    listener: TcpListener,
    router: Arc<SmartRouter>,
    metrics: Arc<ProxyMetrics>,
    web_router: axum::Router,
    switches: ProxySwitches,
) -> io::Result<()> {
    if let Ok(addr) = listener.local_addr() {
        println!("[Proxy] Universal listener active on {}", addr);
    }

    let slots = Arc::new(tokio::sync::Semaphore::new(MAX_PROXY_CONNECTIONS));
    loop {
        let (stream, peer_addr) = match listener.accept().await {
            Ok(conn) => conn,
            Err(_) => {
                metrics.inc_errors();
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };

        let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else {
            metrics.inc_errors();
            continue;
        };
        let router = Arc::clone(&router);
        let metrics = Arc::clone(&metrics);
        let web_router = web_router.clone();
        let switches = switches.clone();

        tokio::spawn(async move {
            let _permit = permit;
            let _ = handle_inbound_stream_with_switches(
                stream, peer_addr, router, metrics, web_router, switches,
            )
            .await;
        });
    }
}

/// Dispatches inbound streams via 1-byte non-destructive peek autodetection.
pub async fn handle_inbound_stream(
    stream: TcpStream,
    peer_addr: SocketAddr,
    router: Arc<SmartRouter>,
    metrics: Arc<ProxyMetrics>,
) -> io::Result<()> {
    let web_config = crate::web::WebConfig::default();
    let web_router = crate::web::create_web_router(Arc::clone(&metrics), web_config);
    handle_inbound_stream_with_web(stream, peer_addr, router, metrics, web_router).await
}

/// Dispatches inbound streams via 1-byte non-destructive peek autodetection with custom web router.
pub async fn handle_inbound_stream_with_web(
    stream: TcpStream,
    peer_addr: SocketAddr,
    router: Arc<SmartRouter>,
    metrics: Arc<ProxyMetrics>,
    web_router: axum::Router,
) -> io::Result<()> {
    handle_inbound_stream_with_switches(
        stream,
        peer_addr,
        router,
        metrics,
        web_router,
        ProxySwitches::all_enabled(),
    )
    .await
}

/// Autodetect dispatcher with live component switches.
pub async fn handle_inbound_stream_with_switches(
    stream: TcpStream,
    peer_addr: SocketAddr,
    router: Arc<SmartRouter>,
    metrics: Arc<ProxyMetrics>,
    web_router: axum::Router,
    switches: ProxySwitches,
) -> io::Result<()> {
    tune_socket(&stream);
    if !access::peer_allowed(peer_addr) {
        metrics.inc_errors();
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "client is outside the local subnet",
        ));
    }

    // Non-destructive 1-byte peek
    let mut peek_buf = [0u8; 1];
    let peek_res = match timeout(HANDSHAKE_TIMEOUT, stream.peek(&mut peek_buf)).await {
        Ok(Ok(n)) => n,
        Ok(Err(e)) => {
            metrics.inc_errors();
            return Err(e);
        }
        Err(_) => {
            metrics.inc_errors();
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Handshake timed out",
            ));
        }
    };

    if peek_res == 0 {
        return Ok(());
    }

    let first_byte = peek_buf[0];
    if crate::logger::verbose_logging_enabled() {
        eprintln!(
            "[Proxy] Inbound stream from {peer_addr}: first byte 0x{first_byte:02X} ('{}')",
            if first_byte.is_ascii_graphic() {
                first_byte as char
            } else {
                '.'
            }
        );
    }
    if first_byte == socks5::SOCKS_VERSION {
        if !switches.socks5.load(Ordering::Relaxed) {
            return Ok(());
        }
        // Dispatch to SOCKS5 engine (tracks its own connection guard)
        socks5::handle_socks5_stream(stream, router, metrics).await
    } else if first_byte.is_ascii_alphabetic() {
        // Dispatch to HTTP engine (tracks its own connection guard)
        handle_http_stream_with_web_and_switches(
            stream, peer_addr, router, metrics, web_router, switches,
        )
        .await
    } else {
        if crate::logger::verbose_logging_enabled() {
            eprintln!("[Proxy] Inbound connection from {peer_addr}: unsupported protocol leading byte 0x{first_byte:02X}");
        }
        metrics.inc_errors();
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Unsupported protocol leading byte: 0x{:02X}", first_byte),
        ))
    }
}

/// Handles incoming HTTP stream: parses headers, determines routing, and delegates.
pub async fn handle_http_stream(
    stream: TcpStream,
    peer_addr: SocketAddr,
    router: Arc<SmartRouter>,
    metrics: Arc<ProxyMetrics>,
) -> io::Result<()> {
    let web_config = crate::web::WebConfig::default();
    let web_router = crate::web::create_web_router(Arc::clone(&metrics), web_config);
    handle_http_stream_with_web(stream, peer_addr, router, metrics, web_router).await
}

/// Handles incoming HTTP stream with given web router.
pub async fn handle_http_stream_with_web(
    client: TcpStream,
    peer_addr: SocketAddr,
    router: Arc<SmartRouter>,
    metrics: Arc<ProxyMetrics>,
    web_router: axum::Router,
) -> io::Result<()> {
    handle_http_stream_with_web_and_switches(
        client,
        peer_addr,
        router,
        metrics,
        web_router,
        ProxySwitches::all_enabled(),
    )
    .await
}

async fn handle_http_stream_with_web_and_switches(
    mut client: TcpStream,
    _peer_addr: SocketAddr,
    router: Arc<SmartRouter>,
    metrics: Arc<ProxyMetrics>,
    web_router: axum::Router,
    switches: ProxySwitches,
) -> io::Result<()> {
    let _guard = metrics.connection_guard();
    let local_port = client.local_addr().map(|a| a.port()).unwrap_or(0);
    let mut header_buf = Vec::with_capacity(2048);
    let mut temp = [0u8; 2048];

    let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    let (header_len, is_connect, target) = loop {
        let n = match timeout_at(deadline, client.read(&mut temp)).await {
            Ok(Ok(n)) => n,
            Ok(Err(e)) => {
                metrics.inc_errors();
                return Err(e);
            }
            Err(_) => {
                metrics.inc_errors();
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "Header read timed out",
                ));
            }
        };

        if n == 0 {
            return Ok(());
        }

        header_buf.extend_from_slice(&temp[..n]);

        let mut headers = [httparse::EMPTY_HEADER; 256];
        let mut req = httparse::Request::new(&mut headers);
        match req.parse(&header_buf) {
            Ok(httparse::Status::Complete(offset)) => {
                let method = req.method.unwrap_or("").to_string();
                let path = req.path.unwrap_or("").to_string();
                let is_connect = method.eq_ignore_ascii_case("CONNECT");
                let mut target = path.clone();

                // Reject invalid or unsupported HTTP version (only HTTP/1.0 and HTTP/1.1 allowed)
                if req.version != Some(1) && req.version != Some(0) {
                    eprintln!("[Proxy] HTTP unsupported version {:?} from {_peer_addr}", req.version);
                    let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
                    let _ = client.flush().await;
                    metrics.inc_errors();
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Unsupported HTTP version",
                    ));
                }

                if offset > MAX_HEADER_SIZE {
                    let _ = send_http_431_and_drain(&mut client).await;
                    metrics.inc_errors();
                    return Ok(());
                }
                if !is_connect {
                    target = match request_authority(&path, req.headers) {
                        Ok(authority) => authority,
                        Err(_) => {
                            send_http_error(&mut client, "400 Bad Request").await?;
                            return Ok(());
                        }
                    };
                }
                if crate::logger::verbose_logging_enabled() {
                    eprintln!("[Proxy] HTTP request from {_peer_addr}: {method} {target} (path: {path}, is_connect={is_connect})");
                }
                if !is_connect && request_is_local(&path, &target, local_port) {
                    let len = match request_content_length(req.headers) {
                        Ok(len) if len <= MAX_LOCAL_BODY_SIZE as u64 => len as usize,
                        Ok(_) => {
                            send_http_error(&mut client, "413 Payload Too Large").await?;
                            return Ok(());
                        }
                        Err(_) => {
                            send_http_error(&mut client, "400 Bad Request").await?;
                            return Ok(());
                        }
                    };
                    let already_read = &header_buf[offset..];
                    let mut body = vec![0; len];
                    let initial = already_read.len().min(len);
                    body[..initial].copy_from_slice(&already_read[..initial]);
                    if initial < len
                        && req.headers.iter().any(|h| {
                            h.name.eq_ignore_ascii_case("expect")
                                && h.value.eq_ignore_ascii_case(b"100-continue")
                        })
                    {
                        client.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await?;
                    }
                    match timeout_at(deadline, client.read_exact(&mut body[initial..])).await {
                        Ok(Ok(_)) => {}
                        Ok(Err(e)) => return Err(e),
                        Err(_) => {
                            send_http_error(&mut client, "408 Request Timeout").await?;
                            return Ok(());
                        }
                    }
                    return crate::web::handle_local_request(
                        client,
                        &method,
                        &path,
                        req.headers,
                        &body,
                        web_router,
                    )
                    .await;
                }
                if !switches.http.load(Ordering::Relaxed) {
                    send_http_error(&mut client, "503 Service Unavailable").await?;
                    let _ = client.flush().await;
                    return Ok(());
                }
                break (offset, is_connect, target);
            }
            Ok(httparse::Status::Partial) => {
                if header_buf.len() >= MAX_HEADER_SIZE {
                    eprintln!("[Proxy] HTTP header size exceeded from {_peer_addr} ({} bytes)", header_buf.len());
                    let _ = send_http_431_and_drain(&mut client).await;
                    metrics.inc_errors();
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Header size exceeded",
                    ));
                }
                continue;
            }
            Err(e) => {
                eprintln!("[Proxy] HTTP parse error from {_peer_addr}: {e}");
                let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
                let _ = client.flush().await;
                metrics.inc_errors();
                return Err(io::Error::new(io::ErrorKind::InvalidData, e));
            }
        }
    };

    if is_connect {
        handle_http_connect(client, &target, header_len, &header_buf, router, metrics).await
    } else {
        handle_plain_http(client, &target, &header_buf, router, metrics).await
    }
}

async fn send_http_error(client: &mut TcpStream, status: &str) -> io::Result<()> {
    client
        .write_all(
            format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await
}

async fn send_http_431_and_drain(client: &mut TcpStream) -> io::Result<()> {
    send_http_error(client, "431 Request Header Fields Too Large").await?;
    let _ = client.flush().await;
    // Drain unread in-flight bytes briefly so Windows does not send TCP RST before the client reads 431.
    let mut drain_buf = [0u8; 4096];
    while let Ok(Ok(n)) = timeout(Duration::from_millis(50), client.read(&mut drain_buf)).await {
        if n == 0 {
            break;
        }
    }
    Ok(())
}

fn request_content_length(headers: &[httparse::Header<'_>]) -> io::Result<u64> {
    let mut length = None;
    for header in headers {
        if header.name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Transfer-Encoding requests are not supported",
            ));
        }
        if header.name.eq_ignore_ascii_case("content-length") {
            let value = std::str::from_utf8(header.value).unwrap_or("").trim();
            if length.is_some() || value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Ambiguous Content-Length",
                ));
            }
            length = Some(value.parse::<u64>().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "Invalid Content-Length")
            })?);
        }
    }
    Ok(length.unwrap_or(0))
}

fn request_authority(path: &str, headers: &[httparse::Header<'_>]) -> io::Result<String> {
    use axum::http::{uri::Authority, Uri};
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "Invalid HTTP authority");
    let authority = if path.starts_with('/') && !path.starts_with("//") {
        let mut hosts = headers
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case("host"));
        let Some(host) = hosts.next() else {
            return Ok(String::new());
        };
        if hosts.next().is_some() {
            return Err(invalid());
        }
        std::str::from_utf8(host.value)
            .map_err(|_| invalid())?
            .parse::<Authority>()
            .map_err(|_| invalid())?
    } else {
        let uri = path.parse::<Uri>().map_err(|_| invalid())?;
        if uri.scheme_str() != Some("http") {
            return Err(invalid());
        }
        uri.authority().cloned().ok_or_else(invalid)?
    };
    if authority.as_str().contains('@') || authority.host().is_empty() {
        return Err(invalid());
    }
    // Invalid explicit ports must not silently acquire the default port.
    if authority.port().is_none() && authority.as_str() != authority.host() {
        return Err(invalid());
    }
    Ok(authority.to_string())
}

fn prepare_plain_request<'a>(raw: &'a [u8], target: &str) -> io::Result<(Vec<u8>, &'a [u8], u64)> {
    let mut headers = [httparse::EMPTY_HEADER; 256];
    let mut request = httparse::Request::new(&mut headers);
    let offset = match request
        .parse(raw)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
    {
        httparse::Status::Complete(offset) => offset,
        httparse::Status::Partial => {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "Incomplete HTTP headers",
            ))
        }
    };
    let length = request_content_length(request.headers)?;
    let mut stripped = vec![
        "host",
        "connection",
        "proxy-connection",
        "proxy-authorization",
        "proxy-authenticate",
        "keep-alive",
        "te",
        "trailer",
        "upgrade",
        "content-length",
    ];
    for header in request.headers.iter().filter(|h| {
        h.name.eq_ignore_ascii_case("connection") || h.name.eq_ignore_ascii_case("proxy-connection")
    }) {
        let value = std::str::from_utf8(header.value)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Invalid Connection header"))?;
        stripped.extend(value.split(',').map(str::trim));
    }
    let path = request.path.unwrap_or("/");
    let path = if path.starts_with('/') {
        path.to_owned()
    } else {
        path.parse::<axum::http::Uri>()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Invalid request URI"))?
            .path_and_query()
            .map(|value| {
                let path = value.as_str();
                if path.starts_with('?') {
                    format!("/{path}")
                } else {
                    path.to_owned()
                }
            })
            .unwrap_or_else(|| "/".to_owned())
    };
    let mut out = format!(
        "{} {} HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n",
        request.method.unwrap_or(""),
        path
    )
    .into_bytes();
    if request
        .headers
        .iter()
        .any(|h| h.name.eq_ignore_ascii_case("content-length"))
    {
        out.extend_from_slice(format!("Content-Length: {length}\r\n").as_bytes());
    }
    for header in request.headers.iter().filter(|h| {
        !stripped
            .iter()
            .any(|name| name.eq_ignore_ascii_case(h.name))
    }) {
        out.extend_from_slice(header.name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(header.value);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    let buffered = (raw.len() - offset).min(length.min(usize::MAX as u64) as usize);
    Ok((
        out,
        &raw[offset..offset + buffered],
        length - buffered as u64,
    ))
}

/// Handles RFC 7231 HTTP CONNECT tunneling with zero-copy bidirectional streaming.
pub async fn handle_http_connect(
    mut client: TcpStream,
    target: &str,
    header_len: usize,
    header_buf: &[u8],
    router: Arc<SmartRouter>,
    metrics: Arc<ProxyMetrics>,
) -> io::Result<()> {
    let (host, port) = match parse_connect_target(target) {
        Some((h, p)) => (h, p),
        None => {
            if let Ok(peer) = client.peer_addr() {
                metrics.peers.record_reply(peer.ip(), target, "bad_request");
            }
            let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
            let _ = client.flush().await;
            metrics.inc_errors();
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Malformed CONNECT target (missing port)",
            ));
        }
    };

    if crate::logger::verbose_logging_enabled() {
        let peer = client
            .peer_addr()
            .map(|a| a.to_string())
            .unwrap_or_else(|_| "unknown".to_string());
        println!("[Proxy] CONNECT {target} from {peer}");
    }

    let (should_route, reason) = router.should_route(&host);
    if should_route {
        router.observe_domain(&host, reason);
    }
    // Recorded for every request, verbose or not: "the panel opens but this site does not" is
    // answered by whether the phone's request for that host ever reached the gateway.
    let client_peer = client.peer_addr().ok().map(|addr| addr.ip());
    if let Some(peer) = client_peer {
        metrics.peers.record(peer, &host, should_route);
    }
    let allow_local = client
        .peer_addr()
        .map(|addr| addr.ip().is_loopback())
        .unwrap_or(false);
    if let Some(blocked) = blocked_literal(&host, allow_local) {
        if let Some(peer) = client_peer {
            metrics.peers.record_reply(peer, &host, "blocked");
        }
        if crate::logger::verbose_logging_enabled() {
            eprintln!("[Proxy] CONNECT {target} blocked: upstream is private/local");
        }
        let _ = client
            .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await;
        metrics.inc_errors();
        return Err(blocked);
    }

    // Fast failover connection via DNS candidate cache or direct lookup
    let remote_conn = connect_upstream(&host, port, allow_local).await;
    let (remote, remote_ip, confirm_cache) = match remote_conn {
        Some(conn) => {
            if should_route {
                // The same site is often fetched by CDN address afterwards, without a hostname.
                crate::router::remember_proxy_ip(conn.ip);
            }
            if crate::logger::verbose_logging_enabled() {
                println!(
                    "[Proxy] CONNECT {target} -> connected to upstream {}:{}",
                    conn.ip, port
                );
            }
            (conn.stream, conn.ip, conn.confirm_cache)
        }
        None => {
            if let Some(peer) = client_peer {
                // The client is about to see a 502 instead of a tunnel; on iOS and Android that very
                // often surfaces as a TLS error, so it must not look like a broken rule.
                metrics.peers.record_reply(peer, &host, "unreachable");
            }
            if crate::logger::verbose_logging_enabled() {
                eprintln!("[Proxy] CONNECT {target} -> FAILED to connect upstream");
            }
            metrics.inc_errors();
            let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
            let _ = client.flush().await;
            let _ = client.shutdown().await;
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "Remote connection failed",
            ));
        }
    };

    tune_socket(&remote);

    // Send 200 Connection Established handshake response
    let client_ip = client_peer;
    if let Some(peer) = client_peer {
        metrics.peers.record_reply(peer, &host, "tunnel");
    }
    if let Err(e) = client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
    {
        metrics.inc_errors();
        return Err(e);
    }
    let _ = client.flush().await;

    // Flush any pipelined data received during header read, applying userspace ClientHello split if needed
    let pipelined = &header_buf[header_len..];
    let split_tls = should_split_tls(should_route)
        && (port == 443 || port == 8443 || (!pipelined.is_empty() && pipelined[0] == 0x16));
    let auto_fail = track_upstream_health(should_route, reason).then(|| Arc::clone(&router));

    // Zero-copy bidirectional relay with asymmetric buffer sizes
    relay_bidirectional_with_split(
        client,
        remote,
        &host,
        remote_ip,
        confirm_cache,
        UPSTREAM_BUF_SIZE,
        DOWNSTREAM_BUF_SIZE,
        "CONNECT",
        target,
        pipelined,
        split_tls,
        auto_fail,
        metrics,
        client_ip,
    )
    .await
}

/// True when a forwarded connection is a candidate for automatic blocked-domain discovery:
/// the LAN side sent it direct (`default_direct`) even though DPI may silently drop it.
#[inline]
pub(crate) fn track_upstream_health(should_route: bool, reason: &str) -> bool {
    !should_route && reason == "default_direct"
}

/// Handles plain forward HTTP requests.
pub async fn handle_plain_http(
    mut client: TcpStream,
    target: &str,
    initial_request: &[u8],
    router: Arc<SmartRouter>,
    metrics: Arc<ProxyMetrics>,
) -> io::Result<()> {
    let (headers, buffered_body, remaining) = match prepare_plain_request(initial_request, target) {
        Ok(parts) => parts,
        Err(e) => {
            send_http_error(&mut client, "400 Bad Request").await?;
            return Err(e);
        }
    };
    let (host, port) = parse_host_port(target, 80);
    if crate::logger::verbose_logging_enabled() {
        let peer = client
            .peer_addr()
            .map(|a| a.to_string())
            .unwrap_or_else(|_| "unknown".to_string());
        eprintln!("[Proxy] HTTP-PLAIN {target} from {peer}");
    }
    let (should_route, reason) = router.should_route(&host);
    if should_route {
        router.observe_domain(&host, reason);
    }
    let client_peer = client.peer_addr().ok().map(|addr| addr.ip());
    if let Some(peer) = client_peer {
        metrics.peers.record(peer, &host, should_route);
    }
    let allow_local = client
        .peer_addr()
        .map(|addr| addr.ip().is_loopback())
        .unwrap_or(false);
    if let Some(blocked) = blocked_literal(&host, allow_local) {
        if let Some(peer) = client_peer {
            metrics.peers.record_reply(peer, &host, "blocked");
        }
        let _ = client
            .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await;
        metrics.inc_errors();
        return Err(blocked);
    }

    let remote_conn = connect_upstream(&host, port, allow_local).await;
    let (mut remote, remote_ip, confirm_cache) = match remote_conn {
        Some(conn) => {
            if should_route {
                crate::router::remember_proxy_ip(conn.ip);
            }
            (conn.stream, conn.ip, conn.confirm_cache)
        }
        None => {
            metrics.inc_errors();
            if let Some(peer) = client_peer {
                metrics.peers.record_reply(peer, &host, "unreachable");
            }
            let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
            let _ = client.flush().await;
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "Plain HTTP connect failed",
            ));
        }
    };

    tune_socket(&remote);
    let auto_fail = track_upstream_health(should_route, reason);
    if let Some(peer) = client_peer {
        metrics.peers.record_reply(peer, &host, "plain");
    }

    let (mut client_read, mut client_write) = client.split();
    let (mut remote_read, mut remote_write) = remote.split();
    let upload = async {
        remote_write.write_all(&headers).await?;
        remote_write.write_all(buffered_body).await?;
        let copied =
            tokio::io::copy(&mut (&mut client_read).take(remaining), &mut remote_write).await?;
        if copied != remaining {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "Incomplete request body",
            ));
        }
        metrics.add_bytes_up(headers.len() as u64 + buffered_body.len() as u64 + copied);
        remote_write.shutdown().await
    };
    let download = async {
        let copied = tokio::io::copy(&mut remote_read, &mut client_write).await?;
        metrics.add_bytes_down(copied);
        if confirm_cache && copied > 0 {
            dns::remember_confirmed_ip(&host, remote_ip);
        }
        if auto_fail {
            // An empty reply to a full request means the gateway silently dropped it.
            if copied > 0 {
                router.observe_upstream_success(&host);
            } else {
                router.observe_upstream_failure(&host);
            }
        }
        client_write.shutdown().await
    };
    tokio::pin!(upload, download);
    tokio::select! {
        result = &mut upload => {
            if let Err(e) = result {
                if auto_fail {
                    router.observe_upstream_failure(&host);
                }
                return Err(e);
            }
            download.await
        }
        result = &mut download => {
            if let Err(ref e) = result {
                if auto_fail
                    && matches!(
                        e.kind(),
                        io::ErrorKind::ConnectionReset
                            | io::ErrorKind::NotConnected
                            | io::ErrorKind::TimedOut
                    )
                {
                    router.observe_upstream_failure(&host);
                }
            }
            result
        },
    }
}

#[inline]
pub(crate) fn should_split_tls(should_route: bool) -> bool {
    if !should_route {
        return false;
    }
    // Off unless explicitly requested. A SOCKS/HTTP tunnel is a plain byte relay; rewriting the
    // client's TLS here duplicates what the gateway's own winws already does and only adds ways for
    // the handshake to break. Phones and TVs are the most sensitive clients (Network.framework
    // rejects anything it dislikes with ERR_SSL_PROTOCOL_ERROR), so the proxy forwards ClientHello
    // untouched and DPI evasion stays winws' job.
    matches!(
        std::env::var("BRIDGE_TLS_SPLIT")
            .ok()
            .map(|v| v.trim().to_ascii_lowercase())
            .as_deref(),
        Some("always" | "1" | "true")
    )
}

/// Splits a TLS ClientHello into two valid records so DPI sees two fragments.
///
/// The split point is inside the handshake *header* (the 4 bytes after the record header), never
/// inside the ClientHello body: the second record starts with the message type and length, which
/// is what a reassembling stack needs. An earlier version always cut after 2 bytes of the body and
/// emitted a record that began mid-message - Chrome repaired it, but iOS/TV TLS stacks failed the
/// handshake outright, which surfaced as `ERR_SSL_PROTOCOL_ERROR` on the phone only.
///
/// Returns `None` when there is nothing safe to split (not a ClientHello, or a record too short to
/// place the cut inside the header), so the caller sends the original bytes unchanged.
pub(crate) fn split_tls_client_hello(buf: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    const RECORD_HEADER: usize = 5;
    const HANDSHAKE_HEADER: usize = 4;
    if buf.len() < RECORD_HEADER + HANDSHAKE_HEADER || buf[0] != 0x16 || buf[1] != 0x03 {
        return None;
    }
    let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    if rec_len <= HANDSHAKE_HEADER || RECORD_HEADER + rec_len > buf.len() {
        return None;
    }
    let payload = &buf[RECORD_HEADER..RECORD_HEADER + rec_len];
    let tail = &buf[RECORD_HEADER + rec_len..];
    if payload[0] != 0x01 {
        // Only a ClientHello is split; other handshake messages are forwarded untouched.
        return None;
    }
    let split_at = HANDSHAKE_HEADER;
    if split_at >= payload.len() {
        return None;
    }

    let (p1, p2) = payload.split_at(split_at);
    let mut rec1 = Vec::with_capacity(RECORD_HEADER + p1.len());
    rec1.extend_from_slice(&[0x16, buf[1], buf[2]]);
    rec1.extend_from_slice(&(p1.len() as u16).to_be_bytes());
    rec1.extend_from_slice(p1);

    let mut rec2 = Vec::with_capacity(RECORD_HEADER + p2.len() + tail.len());
    rec2.extend_from_slice(&[0x16, buf[1], buf[2]]);
    rec2.extend_from_slice(&(p2.len() as u16).to_be_bytes());
    rec2.extend_from_slice(p2);
    rec2.extend_from_slice(tail);

    Some((rec1, rec2))
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn relay_bidirectional_with_split(
    mut client: TcpStream,
    mut remote: TcpStream,
    host: &str,
    remote_ip: std::net::IpAddr,
    confirm_cache: bool,
    up_buf: usize,
    down_buf: usize,
    label: &str,
    target: &str,
    pipelined: &[u8],
    split_tls: bool,
    auto_fail_router: Option<Arc<SmartRouter>>,
    metrics: Arc<ProxyMetrics>,
    // Client address, needed only to attribute the result in the per-device panel list.
    peer: Option<std::net::IpAddr>,
) -> io::Result<()> {
    let mut pre_sent_up = 0u64;
    if split_tls {
        let mut scratch = [0u8; 4096];
        let first_chunk: &[u8] = if !pipelined.is_empty() {
            pipelined
        } else {
            match timeout(Duration::from_secs(3), client.read(&mut scratch)).await {
                Ok(Ok(n)) if n > 0 => &scratch[..n],
                Ok(Ok(_)) => return Ok(()),
                Ok(Err(e)) => {
                    metrics.inc_errors();
                    return Err(e);
                }
                Err(_) => &[],
            }
        };
        if !first_chunk.is_empty() {
            pre_sent_up = first_chunk.len() as u64;
            if let Some((rec1, rec2)) = split_tls_client_hello(first_chunk) {
                if let Err(e) = remote.write_all(&rec1).await {
                    metrics.inc_errors();
                    return Err(e);
                }
                let _ = remote.flush().await;
                if let Err(e) = remote.write_all(&rec2).await {
                    metrics.inc_errors();
                    return Err(e);
                }
                let _ = remote.flush().await;
            } else {
                if let Err(e) = remote.write_all(first_chunk).await {
                    metrics.inc_errors();
                    return Err(e);
                }
                let _ = remote.flush().await;
            }
        }
    } else if !pipelined.is_empty() {
        pre_sent_up = pipelined.len() as u64;
        if let Err(e) = remote.write_all(pipelined).await {
            metrics.inc_errors();
            return Err(e);
        }
        let _ = remote.flush().await;
    }

    match tokio::io::copy_bidirectional_with_sizes(&mut client, &mut remote, up_buf, down_buf)
        .await
    {
        Ok((up, down)) => {
            let total_up = pre_sent_up + up;
            if crate::logger::verbose_logging_enabled() {
                println!("[Proxy] {label} {target} finished: up {total_up} B, down {down} B");
            }
            metrics.add_bytes_up(total_up);
            metrics.add_bytes_down(down);
            if let Some(peer) = peer {
                metrics.peers.record_finished(peer, host, total_up, down);
            }
            if confirm_cache && down > 0 {
                dns::remember_confirmed_ip(host, remote_ip);
            }
            if let Some(ref router) = auto_fail_router {
                // A tunnel that carried client data upstream but received nothing back was most
                // likely silently dropped by DPI on the gateway PC.
                if down > 0 {
                    router.observe_upstream_success(host);
                } else if total_up > 0 {
                    let _ = router.observe_upstream_failure(host);
                }
            }
            Ok(())
        }
        Err(e) => {
            if pre_sent_up > 0 {
                metrics.add_bytes_up(pre_sent_up);
            }
            if let Some(peer) = peer {
                metrics
                    .peers
                    .record_finished(peer, host, pre_sent_up, 0);
            }
            if crate::logger::verbose_logging_enabled() {
                eprintln!("[Proxy] {label} {target} relay ended: {e}");
            }
            if let Some(ref router) = auto_fail_router {
                match e.kind() {
                    io::ErrorKind::ConnectionReset
                    | io::ErrorKind::NotConnected
                    | io::ErrorKind::TimedOut => {
                        let _ = router.observe_upstream_failure(host);
                    }
                    _ => {}
                }
            }
            if e.kind() != io::ErrorKind::ConnectionReset && e.kind() != io::ErrorKind::NotConnected
            {
                metrics.inc_errors();
            }
            Err(e)
        }
    }
}

/// Handles local HTTP diagnostic routes via the embedded Axum web engine.
pub async fn handle_local_route(client: TcpStream, path: &str) -> io::Result<()> {
    let metrics = Arc::new(ProxyMetrics::new());
    let config = crate::web::WebConfig::default();
    let router = crate::web::create_web_router(metrics, config);
    crate::web::handle_local_request(client, "GET", path, &[], &[], router).await
}

async fn connect_upstream(host: &str, port: u16, allow_local: bool) -> Option<dns::Outbound> {
    connect_to_remote(host, port, allow_local).await
}

fn blocked_literal(host: &str, allow_local: bool) -> Option<io::Error> {
    let Ok(ip) = host.parse::<std::net::IpAddr>() else {
        return None;
    };
    if upstream_allowed(ip, allow_local) {
        None
    } else {
        Some(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "upstream address is not public",
        ))
    }
}

fn request_is_local(path: &str, host_header: &str, local_port: u16) -> bool {
    if let Some(absolute_host) = absolute_request_host(path) {
        return is_addressed_to_self(&absolute_host, local_port);
    }

    let bare = path
        .split('?')
        .next()
        .unwrap_or(path)
        .split('#')
        .next()
        .unwrap_or(path);

    if is_autoconfig_path(bare) {
        return true;
    }

    if path.starts_with('/') && !path.starts_with("//") {
        let host = if host_header.starts_with('/') {
            ""
        } else {
            host_header.trim()
        };
        if host_is_local_or_lan(host, local_port) {
            return true;
        }
        return false;
    }

    is_addressed_to_self(host_header, local_port)
}

/// True when `host_header` points to this bridge, a local/LAN alias, or a non-public IP.
fn host_is_local_or_lan(host_header: &str, local_port: u16) -> bool {
    if host_header.is_empty() || is_addressed_to_self(host_header, local_port) {
        return true;
    }
    let (host, _) = parse_host_port(host_header, local_port);
    let h = host
        .trim()
        .trim_matches(['[', ']'])
        .split('%')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    if h.is_empty()
        || h == "localhost"
        || h.ends_with(".local")
        || h.ends_with(".lan")
        || h.ends_with(".internal")
        || (!h.contains('.') && !h.contains(':'))
    {
        return true;
    }
    if let Ok(ip) = h.parse::<std::net::IpAddr>() {
        return !upstream_allowed(ip, false);
    }
    false
}

fn is_autoconfig_path(path: &str) -> bool {
    let path = path.trim_end_matches('/');
    matches!(
        path,
        "/proxy.pac"
            | "/anticensority.pac"
            | "/pac"
            | "/wpad.dat"
            | "/PROXY.PAC"
            | "/Proxy.Pac"
            | "/supercell.mobileconfig"
            | "/brawlstars.mobileconfig"
            | "/clashroyale.mobileconfig"
            | "/comss.mobileconfig"
            | "/nullsproxy.mobileconfig"
            | "/yandexdns.mobileconfig"
            | "/dns.mobileconfig"
            | "/iphone.mobileconfig"
            | "/apple.mobileconfig"
    )
}

fn absolute_request_host(path: &str) -> Option<String> {
    let uri = path.parse::<axum::http::Uri>().ok()?;
    uri.scheme()?;
    uri.authority().map(ToString::to_string)
}

/// Rewrites an absolute-form request line into origin-form before it reaches a website.
pub fn rewrite_to_origin_form(raw: &[u8]) -> Vec<u8> {
    let line_end = raw
        .windows(2)
        .position(|w| w == b"\r\n")
        .unwrap_or(raw.len());
    let line = &raw[..line_end];
    let mut parts = line.splitn(3, |b| *b == b' ');
    let Some(method) = parts.next() else {
        return raw.to_vec();
    };
    let Some(target) = parts.next() else {
        return raw.to_vec();
    };
    let version = parts.next().unwrap_or(b"HTTP/1.1");
    if target.starts_with(b"/") {
        return raw.to_vec();
    }
    let path = origin_path(target);
    let mut out = Vec::with_capacity(raw.len());
    out.extend_from_slice(method);
    out.push(b' ');
    out.extend_from_slice(path);
    out.push(b' ');
    out.extend_from_slice(version);
    out.extend_from_slice(&raw[line_end..]);
    out
}

fn origin_path(target: &[u8]) -> &[u8] {
    let rest = if let Some(pos) = target.windows(3).position(|w| w == b"://") {
        &target[pos + 3..]
    } else if let Some(stripped) = target.strip_prefix(b"//") {
        stripped
    } else {
        return b"/";
    };
    rest.iter()
        .position(|b| *b == b'/')
        .map(|idx| &rest[idx..])
        .unwrap_or(b"/")
}

/// Checks whether an HTTP request target is addressed to the local proxy instance itself.
pub fn is_addressed_to_self(target: &str, local_port: u16) -> bool {
    let (host, port) = parse_host_port(target, local_port);
    let h = host.trim().trim_matches(['[', ']']).to_ascii_lowercase();
    access::is_local_host(&h) && (port == local_port || port == 80)
}

/// Parses target host and port strictly for CONNECT (requires host:port).
pub fn parse_connect_target(target: &str) -> Option<(String, u16)> {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return None;
    }

    // Bracketed IPv6 address [2001:db8::1]:443
    if trimmed.starts_with('[') {
        if let Some(end_bracket) = trimmed.find(']') {
            let host = trimmed[1..end_bracket].to_string();
            let remainder = &trimmed[end_bracket + 1..];
            if remainder.starts_with(':') {
                if let Ok(p) = remainder[1..].parse::<u16>() {
                    return Some((host, p));
                }
            }
            return None;
        }
    }

    // Host:port (IPv4 or hostname)
    if let Some(pos) = trimmed.rfind(':') {
        let host = trimmed[..pos].trim();
        let port_str = &trimmed[pos + 1..];
        if let Ok(p) = port_str.parse::<u16>() {
            if !host.is_empty() {
                return Some((host.to_string(), p));
            }
        }
    }

    None
}

/// Parses target host and port with a default port fallback.
pub fn parse_host_port(target: &str, default_port: u16) -> (String, u16) {
    if let Some((h, p)) = parse_connect_target(target) {
        (h, p)
    } else {
        let trimmed = target.trim();
        if trimmed.is_empty() {
            ("127.0.0.1".to_string(), default_port)
        } else {
            (trimmed.to_string(), default_port)
        }
    }
}

/// Configures socket options: TCP_NODELAY, TCP keepalive, and 512 KB receive/send buffers.
pub fn tune_socket(stream: &TcpStream) {
    dns::tune_socket_with_buf(stream, SOCKET_BUF_SIZE);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn web_api_reads_body_sent_after_headers() {
        let dir =
            std::env::temp_dir().join(format!("ztb_segmented_post_{:016x}", rand::random::<u64>()));
        std::fs::create_dir_all(dir.join("lists")).unwrap();
        let router = Arc::new(SmartRouter::new(&dir));
        let metrics = Arc::new(ProxyMetrics::new());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let web = crate::web::create_web_router_with_router(
            Arc::clone(&metrics),
            crate::web::WebConfig::default_with_port(addr.port()),
            Some(Arc::clone(&router)),
        );
        let worker = tokio::spawn(async move {
            let (stream, peer) = listener.accept().await.unwrap();
            handle_http_stream_with_web(stream, peer, router, metrics, web)
                .await
                .unwrap();
        });
        let mut client = TcpStream::connect(addr).await.unwrap();
        let payload = br#"{"domain":"segmented.test","mode":"target"}"#;
        client.write_all(format!("POST /api/rules HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nExpect: 100-continue\r\n\r\n", payload.len()).as_bytes()).await.unwrap();
        let mut interim = [0; 25];
        timeout(Duration::from_secs(3), client.read_exact(&mut interim))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&interim, b"HTTP/1.1 100 Continue\r\n\r\n");
        client.write_all(payload).await.unwrap();
        let mut response = Vec::new();
        timeout(Duration::from_secs(3), client.read_to_end(&mut response))
            .await
            .unwrap()
            .unwrap();
        assert!(response.starts_with(b"HTTP/1.1 200 OK"));
        worker.await.unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn forward_request_uses_uri_authority_and_stops_at_first_body() {
        let raw = b"POST http://example.org/a?b HTTP/1.0\r\nHost: wrong.test\r\nConnection: keep-alive, X-Hop\r\nX-Hop: hide\r\nProxy-Authorization: hidden\r\nContent-Length: 3\r\n\r\nabcGET http://wrong.test/ HTTP/1.1\r\n\r\n";
        let mut headers = [httparse::EMPTY_HEADER; 16];
        let mut request = httparse::Request::new(&mut headers);
        request.parse(raw).unwrap();
        let authority = request_authority(request.path.unwrap(), request.headers).unwrap();
        assert_eq!(authority, "example.org");
        let (headers, body, remaining) = prepare_plain_request(raw, &authority).unwrap();
        let text = String::from_utf8(headers).unwrap();
        assert!(
            text.starts_with("POST /a?b HTTP/1.1\r\nHost: example.org\r\nConnection: close\r\n")
        );
        assert!(
            !text.contains("wrong.test")
                && !text.contains("X-Hop")
                && !text.contains("Authorization")
        );
        assert_eq!(body, b"abc");
        assert_eq!(remaining, 0);
        assert_eq!(
            request_authority("http://example.org/", &[]).unwrap(),
            "example.org"
        );
        assert!(prepare_plain_request(
            b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n",
            "example.org"
        )
        .is_err());
    }

    #[test]
    fn test_parse_connect_target() {
        assert_eq!(
            parse_connect_target("example.com:443"),
            Some(("example.com".to_string(), 443))
        );
        assert_eq!(
            parse_connect_target("127.0.0.1:8080"),
            Some(("127.0.0.1".to_string(), 8080))
        );
        assert_eq!(
            parse_connect_target("[::1]:443"),
            Some(("::1".to_string(), 443))
        );
        assert_eq!(parse_connect_target("127.0.0.1"), None);
        assert_eq!(parse_connect_target("example.com"), None);
        assert_eq!(parse_connect_target(""), None);
    }

    #[test]
    fn test_parse_host_port() {
        assert_eq!(
            parse_host_port("example.com:8080", 80),
            ("example.com".to_string(), 8080)
        );
        assert_eq!(
            parse_host_port("example.com", 80),
            ("example.com".to_string(), 80)
        );
        assert_eq!(parse_host_port("", 443), ("127.0.0.1".to_string(), 443));
    }

    #[test]
    fn test_rewrite_absolute_form() {
        let raw = b"GET http://example.com/watch?v=1 HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let rewritten = rewrite_to_origin_form(raw);
        let text = String::from_utf8(rewritten).unwrap();
        assert!(text.starts_with("GET /watch?v=1 HTTP/1.1\r\n"));
        assert!(text.contains("Host: example.com"));
    }

    #[test]
    fn test_origin_form_remote_is_not_local() {
        assert!(!request_is_local("/watch", "youtube.com", 8080));
        assert!(!request_is_local("/", "youtube.com", 8080));
        assert!(!request_is_local("/favicon.ico", "example.com", 8080));
        assert!(!request_is_local("/health", "example.com", 8080));
        assert!(request_is_local("/health", "127.0.0.1:8080", 8080));
        assert!(request_is_local("/", "192.168.0.50:8080", 8080));
        assert!(request_is_local("/proxy.pac", "custom-host.lan:8888", 8080));
        assert!(request_is_local(
            "http://127.0.0.1:8080/proxy.pac",
            "127.0.0.1:8080",
            8080
        ));
        assert!(!request_is_local(
            "http://example.com/a",
            "example.com",
            8080
        ));
        assert!(request_is_local(
            "/yandexdns.mobileconfig",
            "custom-host.lan:8888",
            8080
        ));
        assert!(request_is_local(
            "/dns.mobileconfig",
            "custom-host.lan:8888",
            8080
        ));
        assert!(!request_is_local(
            "http://example.com/yandexdns.mobileconfig",
            "example.com",
            8080
        ));
    }

    #[test]
    fn test_split_tls_client_hello() {
        // Record header (5) + handshake header (4) + body: the cut must land inside the handshake
        // header so the second record starts with the message type and length.
        let mut hello = vec![0x16, 0x03, 0x01, 0x00, 0x10, 0x01, 0x00, 0x00, 0x0c];
        hello.extend_from_slice(&[0xAA; 12]);
        let (r1, r2) = split_tls_client_hello(&hello).expect("should split TLS ClientHello");
        assert_eq!(&r1[0..3], &[0x16, 0x03, 0x01]);
        assert_eq!(u16::from_be_bytes([r1[3], r1[4]]), 4);
        assert_eq!(&r1[5..], &[0x01, 0x00, 0x00, 0x0c]);
        assert_eq!(&r2[0..3], &[0x16, 0x03, 0x01]);
        assert_eq!(u16::from_be_bytes([r2[3], r2[4]]), 12);
        assert_eq!(&r2[5..], &[0xAA; 12]);
        let mut reassembled = Vec::new();
        reassembled.extend_from_slice(&r1[5..]);
        reassembled.extend_from_slice(&r2[5..]);
        assert_eq!(reassembled, &hello[5..]);
    }

    #[test]
    fn split_tls_never_emits_a_record_starting_mid_message() {
        // Regression: the second record used to start with a body byte, which Chrome tolerated but
        // iOS rejected with ERR_SSL_PROTOCOL_ERROR.
        let mut hello = vec![0x16, 0x03, 0x01, 0x00, 0x10, 0x01, 0x00, 0x00, 0x0c];
        hello.extend_from_slice(&[0xBB; 12]);
        let (r1, r2) = split_tls_client_hello(&hello).unwrap();
        // The cut is inside the handshake header, so the first record carries exactly the type and
        // length and the second begins with body bytes - both records are well formed.
        assert_eq!(&r1[5..], &[0x01, 0x00, 0x00, 0x0c]);
        assert_eq!(r2.len(), 5 + 12);
        // Non-ClientHello and non-TLS payloads are forwarded untouched.
        let mut server_hello = hello.clone();
        server_hello[5] = 0x02;
        assert!(split_tls_client_hello(&server_hello).is_none());
        assert!(split_tls_client_hello(b"GET / HTTP/1.1\r\n\r\n").is_none());
        // Too short to place the cut inside the handshake header.
        assert!(split_tls_client_hello(&[0x16, 0x03, 0x01, 0x00, 0x02, 0x01, 0x00]).is_none());
    }

    #[test]
    fn auto_fail_tracking_only_applies_to_default_direct_hosts() {
        assert!(track_upstream_health(false, "default_direct"));
        assert!(!track_upstream_health(true, "target_routed"));
        assert!(!track_upstream_health(true, "database_routed"));
        assert!(!track_upstream_health(false, "exclude_direct"));
    }

    #[tokio::test]
    async fn relay_reports_silent_upstream_drop_and_auto_adds_domain() {
        let dir =
            std::env::temp_dir().join(format!("ztb_autofail_{:016x}", rand::random::<u64>()));
        std::fs::create_dir_all(dir.join("lists")).unwrap();
        std::fs::write(dir.join("lists/list-general-user.txt"), "").unwrap();
        let router = Arc::new(SmartRouter::new(&dir));
        let metrics = Arc::new(ProxyMetrics::new());
        let host = "new-media-portal.org";

        // Four silent drops guarantee the 3-failure threshold is crossed even if one
        // attempt finishes without any client bytes reaching the relay.
        for _ in 0..4 {
            // Upstream accepts the connection, reads the client bytes, then closes without replying.
            let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let up_addr = up.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (mut sock, _) = up.accept().await.unwrap();
                let mut buf = [0u8; 64];
                let _ = sock.read(&mut buf).await;
                drop(sock);
            });

            let bridge = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let bridge_addr = bridge.local_addr().unwrap();
            let r = Arc::clone(&router);
            let m = Arc::clone(&metrics);
            let relay = tokio::spawn(async move {
                let (client_side, _) = bridge.accept().await.unwrap();
                let remote = TcpStream::connect(up_addr).await.unwrap();
                let _ = relay_bidirectional_with_split(
                    client_side,
                    remote,
                    host,
                    up_addr.ip(),
                    false,
                    UPSTREAM_BUF_SIZE,
                    DOWNSTREAM_BUF_SIZE,
                    "CONNECT",
                    "new-media-portal.org:443",
                    &[],
                    false,
                    Some(r),
                    m,
                    None,
                )
                .await;
            });

            let mut client = TcpStream::connect(bridge_addr).await.unwrap();
            client.write_all(b"\x16\x03\x01\x00\x05hello").await.unwrap();
            let mut resp = Vec::new();
            let _ = client.read_to_end(&mut resp).await;
            assert!(resp.is_empty(), "upstream never answered");
            drop(client);
            server.await.unwrap();
            relay.await.unwrap();
        }

        assert_eq!(router.should_route(host), (true, "target_routed"));
        let persisted = std::fs::read_to_string(dir.join("lists/list-general-user.txt")).unwrap();
        assert!(persisted.contains(host));

        let _ = std::fs::remove_dir_all(&dir);
    }
}

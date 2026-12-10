use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// One entry of "what did a LAN device ask the gateway for".
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PeerActivity {
    pub client: String,
    pub host: String,
    pub count: u64,
    pub routed: bool,
    /// Bytes the gateway sent upstream for this host.
    pub bytes_up: u64,
    /// Bytes that came back. Zero with non-zero `bytes_up` means the connection was opened but
    /// nothing returned - a dropped/reset tunnel, not a broken rule.
    pub bytes_down: u64,
    /// Connections still open right now.
    pub active: u64,
    /// How the gateway answered the client's proxy request: `tunnel` (CONNECT 200), `plain`, or the
    /// error it sent back instead (`blocked`, `unreachable`, `bad_request`). A client that reports a
    /// TLS error while this says `blocked`/`unreachable` is telling the truth about what reached it.
    pub reply: String,
    pub last_seen_secs: u64,
}

const PEER_LOG_CAPACITY: usize = 512;
const PEER_LOG_TTL: Duration = Duration::from_secs(900);

struct PeerEntry {
    client: String,
    host: String,
    count: u64,
    routed: bool,
    bytes_up: u64,
    bytes_down: u64,
    active: u64,
    reply: String,
    last_seen: Instant,
}

/// Bounded, self-expiring log of requests per `(client, host)`.
///
/// Needed because "the panel opens but that site does not" cannot be answered from the gateway
/// alone: the question is whether the phone's request for that host ever arrives, and whether it
/// was routed. The PC works either way, so its traffic proves nothing.
#[derive(Default)]
pub struct PeerLog {
    entries: Mutex<HashMap<(String, String), PeerEntry>>,
}

/// Whether per-request bookkeeping is enabled, mirroring `ZapretSettings::domain_tracking_enabled`.
static TRACKING_ENABLED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Sets whether [`PeerLog`] accepts new records. Off by default: the gateway only needs to forward.
pub fn set_domain_tracking(enabled: bool) {
    TRACKING_ENABLED.store(enabled, Ordering::Relaxed);
}

/// True when the panel's "Запросы устройств" list is being collected.
pub fn domain_tracking_enabled() -> bool {
    TRACKING_ENABLED.load(Ordering::Relaxed)
}

impl PeerLog {
    pub fn record(&self, client: IpAddr, host: &str, routed: bool) {
        if !domain_tracking_enabled() {
            return;
        }
        let host = host.trim().to_ascii_lowercase();
        if host.is_empty() || host.len() > 253 {
            return;
        }
        let key = (client.to_string(), host.clone());
        let Ok(mut entries) = self.entries.lock() else {
            return;
        };
        let now = Instant::now();
        if entries.len() >= PEER_LOG_CAPACITY && !entries.contains_key(&key) {
            entries.retain(|_, entry| now.duration_since(entry.last_seen) < PEER_LOG_TTL);
            if entries.len() >= PEER_LOG_CAPACITY {
                if let Some(oldest) = entries
                    .iter()
                    .min_by_key(|(_, entry)| entry.last_seen)
                    .map(|(key, _)| key.clone())
                {
                    entries.remove(&oldest);
                }
            }
        }
        let entry = entries.entry(key).or_insert_with(|| PeerEntry {
            client: client.to_string(),
            host: host.clone(),
            count: 0,
            routed,
            bytes_up: 0,
            bytes_down: 0,
            active: 0,
            reply: String::new(),
            last_seen: now,
        });
        entry.count += 1;
        entry.routed = routed;
        entry.active += 1;
        entry.last_seen = now;
    }

    /// Notes how the gateway answered this client, so a client-side error can be matched against the
    /// actual proxy reply ("connection is not private" while the gateway sent `403 blocked` is not a
    /// TLS problem at all).
    pub fn record_reply(&self, client: IpAddr, host: &str, reply: &str) {
        if !domain_tracking_enabled() {
            return;
        }
        let host = host.trim().to_ascii_lowercase();
        let key = (client.to_string(), host);
        let Ok(mut entries) = self.entries.lock() else {
            return;
        };
        if let Some(entry) = entries.get_mut(&key) {
            entry.reply = reply.to_string();
            entry.last_seen = Instant::now();
        }
    }

    /// Records the outcome of one finished request, so "routed" can be checked against "answered".
    pub fn record_finished(&self, client: IpAddr, host: &str, up: u64, down: u64) {
        // Deliberately not gated on the flag: a connection started while tracking was on must still
        // be counted out when it ends, otherwise `active` would stay stuck above zero.
        let host = host.trim().to_ascii_lowercase();
        let key = (client.to_string(), host);
        let Ok(mut entries) = self.entries.lock() else {
            return;
        };
        if let Some(entry) = entries.get_mut(&key) {
            entry.bytes_up = entry.bytes_up.saturating_add(up);
            entry.bytes_down = entry.bytes_down.saturating_add(down);
            entry.active = entry.active.saturating_sub(1);
            entry.last_seen = Instant::now();
        }
    }

    /// Most recent activity first, expired entries dropped.
    pub fn snapshot(&self) -> Vec<PeerActivity> {
        let Ok(mut entries) = self.entries.lock() else {
            return Vec::new();
        };
        let now = Instant::now();
        entries.retain(|_, entry| now.duration_since(entry.last_seen) < PEER_LOG_TTL);
        let mut list: Vec<PeerActivity> = entries
            .values()
            .map(|entry| PeerActivity {
                client: entry.client.clone(),
                host: entry.host.clone(),
                count: entry.count,
                routed: entry.routed,
                bytes_up: entry.bytes_up,
                bytes_down: entry.bytes_down,
                active: entry.active,
                reply: entry.reply.clone(),
                last_seen_secs: now.duration_since(entry.last_seen).as_secs(),
            })
            .collect();
        list.sort_by_key(|activity| activity.last_seen_secs);
        list
    }
}

/// Lock-free proxy performance and connection metrics.
pub struct ProxyMetrics {
    pub active_connections: AtomicU64,
    pub total_connections: AtomicU64,
    pub bytes_client_to_remote: AtomicU64,
    pub bytes_remote_to_client: AtomicU64,
    pub errors_count: AtomicU64,
    /// Per-device request log, see [`PeerLog`].
    pub peers: PeerLog,
}

impl Default for ProxyMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl ProxyMetrics {
    /// Creates a new `ProxyMetrics` instance with all counters initialized to zero.
    pub fn new() -> Self {
        Self {
            active_connections: AtomicU64::new(0),
            total_connections: AtomicU64::new(0),
            bytes_client_to_remote: AtomicU64::new(0),
            bytes_remote_to_client: AtomicU64::new(0),
            errors_count: AtomicU64::new(0),
            peers: PeerLog::default(),
        }
    }

    /// Increments upstream client-to-remote bytes transferred.
    #[inline]
    pub fn add_bytes_up(&self, bytes: u64) {
        self.bytes_client_to_remote
            .fetch_add(bytes, Ordering::Relaxed);
    }

    /// Increments downstream remote-to-client bytes transferred.
    #[inline]
    pub fn add_bytes_down(&self, bytes: u64) {
        self.bytes_remote_to_client
            .fetch_add(bytes, Ordering::Relaxed);
    }

    /// Increments the count of proxy errors encountered.
    #[inline]
    pub fn inc_errors(&self) {
        self.errors_count.fetch_add(1, Ordering::Relaxed);
    }

    /// Obtains an RAII connection guard that increments `active_connections`
    /// and `total_connections` on creation, and decrements `active_connections` on drop.
    pub fn connection_guard(self: &Arc<Self>) -> ConnectionGuard {
        ConnectionGuard::new(Arc::clone(self))
    }

    /// Alias for `connection_guard`.
    pub fn enter_connection(self: &Arc<Self>) -> ConnectionGuard {
        self.connection_guard()
    }

    /// Takes a point-in-time snapshot of all metric values.
    pub fn snapshot(&self) -> MetricsSnapshot {
        MetricsSnapshot {
            active_connections: self.active_connections.load(Ordering::Relaxed),
            total_connections: self.total_connections.load(Ordering::Relaxed),
            bytes_client_to_remote: self.bytes_client_to_remote.load(Ordering::Relaxed),
            bytes_remote_to_client: self.bytes_remote_to_client.load(Ordering::Relaxed),
            errors_count: self.errors_count.load(Ordering::Relaxed),
        }
    }
}

/// RAII guard that manages the lifetime of an active connection counter.
///
/// Increments `active_connections` and `total_connections` when created,
/// and automatically decrements `active_connections` when dropped.
pub struct ConnectionGuard {
    metrics: Arc<ProxyMetrics>,
}

impl ConnectionGuard {
    /// Creates a new `ConnectionGuard` tracking a connection.
    pub fn new(metrics: Arc<ProxyMetrics>) -> Self {
        metrics.active_connections.fetch_add(1, Ordering::Relaxed);
        metrics.total_connections.fetch_add(1, Ordering::Relaxed);
        Self { metrics }
    }
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.metrics
            .active_connections
            .fetch_sub(1, Ordering::Relaxed);
    }
}

/// Point-in-time telemetry snapshot suitable for serialization and diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub struct MetricsSnapshot {
    pub active_connections: u64,
    pub total_connections: u64,
    pub bytes_client_to_remote: u64,
    pub bytes_remote_to_client: u64,
    pub errors_count: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_metrics_counters() {
        let metrics = Arc::new(ProxyMetrics::new());
        assert_eq!(metrics.active_connections.load(Ordering::Relaxed), 0);
        assert_eq!(metrics.total_connections.load(Ordering::Relaxed), 0);
        assert_eq!(metrics.bytes_client_to_remote.load(Ordering::Relaxed), 0);
        assert_eq!(metrics.bytes_remote_to_client.load(Ordering::Relaxed), 0);
        assert_eq!(metrics.errors_count.load(Ordering::Relaxed), 0);

        metrics.add_bytes_up(1024);
        metrics.add_bytes_down(4096);
        metrics.inc_errors();

        let snap = metrics.snapshot();
        assert_eq!(snap.bytes_client_to_remote, 1024);
        assert_eq!(snap.bytes_remote_to_client, 4096);
        assert_eq!(snap.errors_count, 1);
        assert_eq!(snap.active_connections, 0);
        assert_eq!(snap.total_connections, 0);
    }

    #[test]
    fn test_raii_connection_guard() {
        let metrics = Arc::new(ProxyMetrics::new());
        assert_eq!(metrics.active_connections.load(Ordering::Relaxed), 0);
        assert_eq!(metrics.total_connections.load(Ordering::Relaxed), 0);

        {
            let guard1 = metrics.connection_guard();
            assert_eq!(metrics.active_connections.load(Ordering::Relaxed), 1);
            assert_eq!(metrics.total_connections.load(Ordering::Relaxed), 1);

            {
                let guard2 = metrics.enter_connection();
                assert_eq!(metrics.active_connections.load(Ordering::Relaxed), 2);
                assert_eq!(metrics.total_connections.load(Ordering::Relaxed), 2);
                drop(guard2);
            }

            assert_eq!(metrics.active_connections.load(Ordering::Relaxed), 1);
            assert_eq!(metrics.total_connections.load(Ordering::Relaxed), 2);
            drop(guard1);
        }

        assert_eq!(metrics.active_connections.load(Ordering::Relaxed), 0);
        assert_eq!(metrics.total_connections.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn test_snapshot_serialization() {
        let metrics = Arc::new(ProxyMetrics::new());
        metrics.add_bytes_up(500);
        metrics.add_bytes_down(1500);
        metrics.inc_errors();

        let snap = metrics.snapshot();
        let json_str = serde_json::to_string(&snap).expect("Serialization failed");
        let deserialized: MetricsSnapshot =
            serde_json::from_str(&json_str).expect("Deserialization failed");

        assert_eq!(snap, deserialized);
        assert_eq!(deserialized.bytes_client_to_remote, 500);
        assert_eq!(deserialized.bytes_remote_to_client, 1500);
        assert_eq!(deserialized.errors_count, 1);
    }
}

#[cfg(test)]
mod peer_log_tests {
    use super::*;

    #[test]
    fn records_per_client_and_host_without_growing_without_bound() {
        set_domain_tracking(true);
        let log = PeerLog::default();
        let phone: IpAddr = "192.168.3.7".parse().unwrap();
        let pc: IpAddr = "127.0.0.1".parse().unwrap();
        log.record(phone, "Example-Site.COM", false);
        log.record(phone, "example-site.com", true);
        log.record(pc, "example-site.com", true);

        let snapshot = log.snapshot();
        let phone_entry = snapshot
            .iter()
            .find(|entry| entry.client == "192.168.3.7")
            .expect("phone request recorded");
        // Same host case-insensitively, and routing follows the latest decision.
        assert_eq!(phone_entry.host, "example-site.com");
        assert_eq!(phone_entry.count, 2);
        assert!(phone_entry.routed);
        assert_eq!(snapshot.len(), 2);

        // Empty and absurdly long hosts are dropped instead of poisoning the UI.
        log.record(phone, "", true);
        log.record(phone, &"a".repeat(300), true);
        assert_eq!(log.snapshot().len(), 2);
    }

    #[test]
    fn capacity_is_enforced() {
        set_domain_tracking(true);
        let log = PeerLog::default();
        let phone: IpAddr = "192.168.3.7".parse().unwrap();
        for i in 0..(PEER_LOG_CAPACITY + 50) {
            log.record(phone, &format!("host{i}.example"), true);
        }
        assert!(log.snapshot().len() <= PEER_LOG_CAPACITY);
    }
}

#[cfg(test)]
mod tracking_switch_tests {
    use super::*;

    #[test]
    fn tracking_off_by_default_and_nothing_is_recorded() {
        // The gateway must not pay a lock per request unless the user asked for the panel list.
        set_domain_tracking(false);
        assert!(!domain_tracking_enabled());
        let log = PeerLog::default();
        log.record("192.168.3.7".parse().unwrap(), "example.com", true);
        log.record_finished("192.168.3.7".parse().unwrap(), "example.com", 100, 200);
        assert!(log.snapshot().is_empty());

        set_domain_tracking(true);
        assert!(domain_tracking_enabled());
        log.record("192.168.3.7".parse().unwrap(), "example.com", true);
        log.record_finished("192.168.3.7".parse().unwrap(), "example.com", 100, 200);
        let snapshot = log.snapshot();
        assert_eq!(snapshot.len(), 1);
        assert_eq!(snapshot[0].bytes_up, 100);
        assert_eq!(snapshot[0].bytes_down, 200);
        // An existing entry keeps the last answer the gateway gave for it.
        log.record_reply("192.168.3.7".parse().unwrap(), "example.com", "tunnel");
        assert_eq!(log.snapshot()[0].reply, "tunnel");
        log.record_reply("192.168.3.7".parse().unwrap(), "example.com", "blocked");
        assert_eq!(log.snapshot()[0].reply, "blocked");
        // A reply for an unknown host invents nothing.
        log.record_reply("192.168.3.7".parse().unwrap(), "nope.example", "tunnel");
        assert_eq!(log.snapshot().len(), 1);
        assert_eq!(snapshot[0].active, 0);
        set_domain_tracking(false);
    }
}

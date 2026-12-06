//! Self-Update Checker & Detached Installer for Zapret TV & Mobile Bridge.
//!
//! Queries GitHub Releases over native SChannel TLS (`api.github.com`), compares semantic
//! versions, downloads and verifies release archives, cleanly replaces legacy Windows Task
//! Scheduler entries, preserves user lists/secrets, and restarts services gracefully.

use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tokio_native_tls::native_tls;

pub const REPO_OWNER: &str = "for1lord";
pub const REPO_NAME: &str = "zapret-lan-bridge";
pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Prefix of every packaged archive; the version follows it (`zapret-lan-bridge-v1.40.zip`).
pub const RELEASE_ZIP_PREFIX: &str = "zapret-lan-bridge-";

const UPDATE_CACHE_TTL: Duration = Duration::from_secs(6 * 3600);

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReleaseInfo {
    pub tag_name: String,
    pub version: String,
    pub html_url: String,
    pub asset_name: String,
    pub download_url: String,
    pub asset_size: u64,
    pub asset_sha256: String,
    pub notes: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum UpdateCheckResult {
    UpToDate {
        current: String,
        latest: String,
    },
    UpdateAvailable {
        current: String,
        release: ReleaseInfo,
    },
    Error(String),
}

struct CachedCheck {
    checked_at: Instant,
    result: UpdateCheckResult,
}

static UPDATE_CACHE: Mutex<Option<CachedCheck>> = Mutex::new(None);

/// Parses versions like `"v1.20"`, `"1.19.0"`, or `"v1.20.3-rc1"` into `(major, minor, patch)`.
pub fn parse_version_tuple(raw: &str) -> Option<(u32, u32, u32)> {
    let trimmed = raw.trim().trim_start_matches(['v', 'V']);
    let core = trimmed.split(['-', '+']).next().unwrap_or("").trim();
    if core.is_empty() {
        return None;
    }
    let parts: Vec<&str> = core.split('.').collect();
    if parts.is_empty() || parts.len() > 3 {
        return None;
    }
    let major = parts[0].parse::<u32>().ok()?;
    let minor = if parts.len() >= 2 {
        parts[1].parse::<u32>().ok()?
    } else {
        0
    };
    let patch = if parts.len() >= 3 {
        parts[2].parse::<u32>().ok()?
    } else {
        0
    };
    Some((major, minor, patch))
}

/// Returns `true` strictly when `candidate` is newer than `current`.
pub fn is_newer_version(current: &str, candidate: &str) -> bool {
    match (parse_version_tuple(current), parse_version_tuple(candidate)) {
        (Some(cur), Some(cand)) => cand > cur,
        _ => false,
    }
}

/// Decodes a raw HTTP/1.1 response into `(status_code, body_bytes)`.
pub fn decode_http_response(raw: &[u8]) -> Result<(u16, Vec<u8>), String> {
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "Malformed HTTP response (no header terminator)".to_string())?;

    let header_str = std::str::from_utf8(&raw[..header_end])
        .map_err(|_| "Invalid UTF-8 in HTTP headers".to_string())?;
    let mut lines = header_str.lines();
    let status_line = lines
        .next()
        .ok_or_else(|| "Missing HTTP status line".to_string())?;
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("Invalid HTTP status line: {status_line}"))?;

    let mut is_chunked = false;
    let mut content_length = None;
    for (name, value) in lines.filter_map(|line| line.split_once(':')) {
        if name.eq_ignore_ascii_case("transfer-encoding") {
            if !value.trim().eq_ignore_ascii_case("chunked") || is_chunked {
                return Err("Unsupported transfer encoding".into());
            }
            is_chunked = true;
        } else if name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err("Duplicate Content-Length".into());
            }
            content_length = Some(
                value
                    .trim()
                    .parse::<usize>()
                    .map_err(|_| "Invalid Content-Length")?,
            );
        }
    }
    let body_raw = &raw[header_end + 4..];
    if !is_chunked {
        if content_length.is_some_and(|length| length != body_raw.len()) {
            return Err("Incomplete or oversized HTTP response body".into());
        }
        return Ok((status_code, body_raw.to_vec()));
    }
    if content_length.is_some() {
        return Err("Ambiguous HTTP response framing".into());
    }

    let mut decoded = Vec::new();
    let mut pos = 0usize;
    loop {
        let rel_crlf = body_raw[pos..]
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or("Missing HTTP chunk size or terminator")?;
        let size_line = std::str::from_utf8(&body_raw[pos..pos + rel_crlf])
            .map_err(|_| "Invalid chunk size encoding")?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let len = usize::from_str_radix(hex_part, 16).map_err(|_| "Invalid chunk length")?;
        pos += rel_crlf + 2;
        if len == 0 {
            let trailers = &body_raw[pos..];
            if trailers != b"\r\n" && !trailers.ends_with(b"\r\n\r\n") {
                return Err("Truncated HTTP chunked trailers".into());
            }
            return Ok((status_code, decoded));
        }
        let end = pos.checked_add(len).ok_or("Invalid chunk length")?;
        let body = body_raw
            .get(pos..end)
            .ok_or("Truncated chunked HTTP body")?;
        if body_raw.get(end..end.saturating_add(2)) != Some(b"\r\n") {
            return Err("Missing HTTP chunk delimiter".into());
        }
        decoded.extend_from_slice(body);
        pos = end + 2;
    }
}

fn stable_tag(tag: &str) -> Option<&str> {
    let version = tag.strip_prefix('v')?;
    let parts: Vec<_> = version.split('.').collect();
    ((2..=3).contains(&parts.len())
        && version.len() <= 32
        && parts.iter().all(|part| {
            !part.is_empty()
                && part.bytes().all(|byte| byte.is_ascii_digit())
                && part.parse::<u32>().is_ok()
        }))
    .then_some(version)
}

fn expected_release_url(tag: &str) -> String {
    format!(
        "https://github.com/{REPO_OWNER}/{REPO_NAME}/releases/download/{tag}/{REPO_NAME}-{tag}.zip"
    )
}

fn is_sha256(digest: &str) -> bool {
    digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Parses GitHub `/releases/latest` JSON payload into [`ReleaseInfo`].
pub fn parse_release_json(json_str: &str) -> Result<ReleaseInfo, String> {
    let val: serde_json::Value =
        serde_json::from_str(json_str).map_err(|e| format!("Invalid GitHub JSON: {e}"))?;

    let tag_name = val["tag_name"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Release tag_name missing".to_string())?
        .to_string();

    let version = stable_tag(&tag_name)
        .ok_or("Invalid stable release tag")?
        .to_string();
    let html_url = format!("https://github.com/{REPO_OWNER}/{REPO_NAME}/releases/tag/{tag_name}");
    let notes = val["body"].as_str().unwrap_or("").trim().to_string();
    let asset_name = format!("{REPO_NAME}-{tag_name}.zip");
    let download_url = expected_release_url(&tag_name);
    let asset = val["assets"]
        .as_array()
        .and_then(|assets| {
            assets.iter().find(|asset| {
                asset["name"].as_str() == Some(asset_name.as_str())
                    && asset["browser_download_url"].as_str() == Some(download_url.as_str())
            })
        })
        .ok_or("Expected ZIP asset is missing from GitHub release")?;
    let asset_size = asset["size"]
        .as_u64()
        .filter(|size| (102400..=512 * 1024 * 1024).contains(size))
        .ok_or("Invalid release ZIP size")?;
    let asset_sha256 = asset["digest"]
        .as_str()
        .and_then(|digest| digest.strip_prefix("sha256:"))
        .filter(|digest| is_sha256(digest))
        .ok_or("GitHub did not provide a valid release SHA-256; download the ZIP manually")?
        .to_ascii_lowercase();

    Ok(ReleaseInfo {
        tag_name,
        version,
        html_url,
        asset_name,
        download_url,
        asset_size,
        asset_sha256,
        notes,
    })
}

/// Performs a fast HTTPS GET to `api.github.com` using Windows native TLS.
pub fn fetch_latest_release() -> Result<ReleaseInfo, String> {
    let host = "api.github.com";
    let addrs: Vec<_> = (host, 443)
        .to_socket_addrs()
        .map_err(|e| format!("DNS resolution failed for {host}: {e}"))?
        .collect();
    let addr = addrs
        .into_iter()
        .find(|a| a.is_ipv4())
        .or_else(|| (host, 443).to_socket_addrs().ok()?.next())
        .ok_or_else(|| "No address found for api.github.com".to_string())?;

    let tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(4))
        .map_err(|e| format!("GitHub connection error: {e}"))?;
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(4)));

    let connector =
        native_tls::TlsConnector::new().map_err(|e| format!("TLS init error: {e}"))?;
    let mut tls = connector
        .connect(host, tcp)
        .map_err(|e| format!("TLS handshake error: {e}"))?;

    let req = format!(
        "GET /repos/{REPO_OWNER}/{REPO_NAME}/releases/latest HTTP/1.1\r\n\
         Host: {host}\r\n\
         User-Agent: ZapretTVBridge/{CURRENT_VERSION}\r\n\
         Accept: application/vnd.github+json\r\n\
         Connection: close\r\n\r\n"
    );
    tls.write_all(req.as_bytes())
        .map_err(|e| format!("HTTP send error: {e}"))?;
    tls.flush().map_err(|e| format!("HTTP flush error: {e}"))?;

    let mut raw = Vec::with_capacity(16 * 1024);
    let mut buf = [0u8; 4096];
    loop {
        match tls.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if raw.len() > 2 * 1024 * 1024 {
                    return Err("GitHub API response too large".to_string());
                }
            }
            Err(e) => return Err(format!("GitHub API read error: {e}")),
        }
    }

    let (status, body) = decode_http_response(&raw)?;
    if status != 200 {
        return Err(format!("GitHub API returned HTTP {status}"));
    }

    let body_str = std::str::from_utf8(&body)
        .map_err(|_| "GitHub API body is not valid UTF-8".to_string())?;
    parse_release_json(body_str)
}

/// Checks for a newer release on GitHub.
pub fn check_for_updates() -> UpdateCheckResult {
    match fetch_latest_release() {
        Ok(release) => {
            if is_newer_version(CURRENT_VERSION, &release.version) {
                UpdateCheckResult::UpdateAvailable {
                    current: CURRENT_VERSION.to_string(),
                    release,
                }
            } else {
                UpdateCheckResult::UpToDate {
                    current: CURRENT_VERSION.to_string(),
                    latest: release.version,
                }
            }
        }
        Err(err) => UpdateCheckResult::Error(err),
    }
}

/// Returns a cached update check result (refreshes every 6 hours unless `force` is true).
pub fn check_for_updates_cached(force: bool) -> UpdateCheckResult {
    if !force {
        if let Ok(guard) = UPDATE_CACHE.lock() {
            if let Some(cached) = guard.as_ref() {
                if cached.checked_at.elapsed() < UPDATE_CACHE_TTL {
                    return cached.result.clone();
                }
            }
        }
    }

    let result = check_for_updates();
    if !matches!(result, UpdateCheckResult::Error(_)) {
        if let Ok(mut guard) = UPDATE_CACHE.lock() {
            *guard = Some(CachedCheck {
                checked_at: Instant::now(),
                result: result.clone(),
            });
        }
    }
    result
}

/// Non-blocking cache probe used by the Web Dashboard without stalling page renders.
pub fn peek_cached_update() -> Option<ReleaseInfo> {
    if let Ok(guard) = UPDATE_CACHE.lock() {
        if let Some(cached) = guard.as_ref() {
            if cached.checked_at.elapsed() < UPDATE_CACHE_TTL {
                if let UpdateCheckResult::UpdateAvailable { release, .. } = &cached.result {
                    return Some(release.clone());
                }
            }
        }
    }
    None
}

/// Spawns a background update check once per cache TTL so the Web Dashboard can show new releases.
pub fn trigger_background_update_check() {
    let needs_check = UPDATE_CACHE
        .lock()
        .ok()
        .map(|guard| {
            guard
                .as_ref()
                .map(|c| c.checked_at.elapsed() >= UPDATE_CACHE_TTL)
                .unwrap_or(true)
        })
        .unwrap_or(false);
    if !needs_check {
        return;
    }
    std::thread::spawn(|| {
        let _ = check_for_updates_cached(false);
    });
}

fn verify_zip_file(path: &Path, size: u64, digest: &str) -> Result<(), String> {
    let mut file = std::fs::File::open(path).map_err(|e| format!("Archive missing: {e}"))?;
    let actual = file.metadata().map_err(|e| e.to_string())?.len();
    if actual != size {
        return Err(format!(
            "Размер ZIP не совпадает: ожидалось {size}, получено {actual}"
        ));
    }
    let mut sig = [0u8; 4];
    file.read_exact(&mut sig).map_err(|e| e.to_string())?;
    if sig != *b"PK\x03\x04" {
        return Err("Downloaded file is not a ZIP archive".into());
    }
    let mut hasher = Sha256::new();
    hasher.update(sig);
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buffer).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        hasher.update(&buffer[..n]);
    }
    if !hex::encode(hasher.finalize()).eq_ignore_ascii_case(digest) {
        return Err("SHA-256 архива не совпадает с данными релиза GitHub".into());
    }
    Ok(())
}

fn download_release_zip(release: &ReleaseInfo, dest: &Path) -> Result<(), String> {
    if stable_tag(&release.tag_name) != Some(release.version.as_str())
        || release.download_url != expected_release_url(&release.tag_name)
        || !is_sha256(&release.asset_sha256)
        || !(102400..=512 * 1024 * 1024).contains(&release.asset_size)
    {
        return Err("Invalid release metadata".into());
    }
    let success = Command::new("curl.exe")
        .args([
            "--disable",
            "--fail",
            "--show-error",
            "--silent",
            "--location",
            "--max-redirs",
            "4",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--connect-timeout",
            "15",
            "--max-time",
            "240",
            "--max-filesize",
        ])
        .arg(release.asset_size.to_string())
        .arg("--output")
        .arg(dest)
        .arg(&release.download_url)
        .status()
        .map_err(|e| format!("curl.exe недоступен: {e}; скачайте ZIP вручную"))?;
    if !success.success() {
        return Err(format!("Не удалось скачать архив: {success}"));
    }
    verify_zip_file(dest, release.asset_size, &release.asset_sha256)
}

#[cfg(windows)]
fn protected_update_dir() -> Result<PathBuf, String> {
    use std::ffi::c_void;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    #[repr(C)]
    struct Guid(u32, u16, u16, [u8; 8]);
    #[repr(C)]
    struct SecurityAttributes {
        length: u32,
        descriptor: *mut c_void,
        inherit_handle: i32,
    }
    #[link(name = "shell32")]
    extern "system" {
        fn SHGetKnownFolderPath(
            id: *const Guid,
            flags: u32,
            token: isize,
            path: *mut *mut u16,
        ) -> i32;
    }
    #[link(name = "ole32")]
    extern "system" {
        fn CoTaskMemFree(ptr: *mut c_void);
    }
    #[link(name = "advapi32")]
    extern "system" {
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl: *const u16,
            revision: u32,
            result: *mut *mut c_void,
            size: *mut u32,
        ) -> i32;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn CreateDirectoryW(path: *const u16, attrs: *const SecurityAttributes) -> i32;
        fn LocalFree(ptr: *mut c_void) -> *mut c_void;
    }

    // ProgramData allows creating a new directory, not modifying another administrator's directory.
    const PROGRAM_DATA: Guid = Guid(
        0x62ab5d82,
        0xfdc1,
        0x4dc3,
        [0xa9, 0xdd, 0x07, 0x0d, 0x1d, 0x49, 0x5d, 0x97],
    );
    let mut wide_path = std::ptr::null_mut();
    if unsafe { SHGetKnownFolderPath(&PROGRAM_DATA, 0, 0, &mut wide_path) } < 0
        || wide_path.is_null()
    {
        return Err("Не удалось найти ProgramData".into());
    }
    let parent = unsafe {
        let len = (0..).take_while(|&i| *wide_path.add(i) != 0).count();
        let path = std::ffi::OsString::from_wide(std::slice::from_raw_parts(wide_path, len));
        CoTaskMemFree(wide_path.cast());
        PathBuf::from(path)
    };
    let path = parent.join(format!(
        "ZapretBridge-update-{:032x}",
        rand::random::<u128>()
    ));
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let sddl: Vec<u16> = "O:BAG:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)"
        .encode_utf16()
        .chain([0])
        .collect();
    let mut descriptor = std::ptr::null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            1,
            &mut descriptor,
            std::ptr::null_mut(),
        )
    } == 0
    {
        return Err(format!(
            "Не удалось задать ACL обновления: {}",
            std::io::Error::last_os_error()
        ));
    }
    let attrs = SecurityAttributes {
        length: std::mem::size_of::<SecurityAttributes>() as u32,
        descriptor,
        inherit_handle: 0,
    };
    let created = unsafe { CreateDirectoryW(wide.as_ptr(), &attrs) } != 0;
    let error = std::io::Error::last_os_error();
    unsafe {
        LocalFree(descriptor);
    }
    if !created {
        return Err(format!(
            "Не удалось создать защищённую папку обновления: {error}"
        ));
    }
    Ok(path)
}

fn extract_zip_to_dir(zip_path: &Path, stage_dir: &Path) -> Result<PathBuf, String> {
    if stage_dir.exists() {
        let _ = std::fs::remove_dir_all(stage_dir);
    }
    std::fs::create_dir_all(stage_dir)
        .map_err(|e| format!("Cannot create staging directory: {e}"))?;

    let ps_cmd = format!(
        "$ErrorActionPreference = 'Stop'; Add-Type -AssemblyName System.IO.Compression.FileSystem; \
         [System.IO.Compression.ZipFile]::ExtractToDirectory('{}', '{}')",
        zip_path.to_string_lossy().replace('\'', "''"),
        stage_dir.to_string_lossy().replace('\'', "''")
    );
    let out = Command::new("powershell")
        .args(["-NoProfile", "-Command", &ps_cmd])
        .output()
        .map_err(|e| format!("Failed to invoke PowerShell ZIP extractor: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "ZIP extraction failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }

    // Handle either flat zip root or single nested folder
    if stage_dir.join("ZapretTVBridge.exe").exists()
        || stage_dir.join("bin").join("ZapretTVBridge.exe").exists()
    {
        return Ok(stage_dir.to_path_buf());
    }

    if let Ok(entries) = std::fs::read_dir(stage_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir()
                && (p.join("ZapretTVBridge.exe").exists()
                    || p.join("bin").join("ZapretTVBridge.exe").exists())
            {
                return Ok(p);
            }
        }
    }

    Err("Extracted archive does not contain ZapretTVBridge.exe".to_string())
}

/// Merges custom non-comment lines from `existing_file` into `staged_file` before copying.
fn merge_user_list_file(existing_file: &Path, staged_file: &Path) {
    let Ok(existing_text) = std::fs::read_to_string(existing_file) else {
        return;
    };
    let Ok(staged_text) = std::fs::read_to_string(staged_file) else {
        return;
    };

    let mut seen: HashSet<String> = staged_text
        .lines()
        .map(|l| l.trim().to_ascii_lowercase())
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();

    let mut extras = Vec::new();
    for line in existing_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let key = trimmed.to_ascii_lowercase();
        if seen.insert(key) {
            extras.push(trimmed.to_string());
        }
    }

    if extras.is_empty() {
        return;
    }

    let mut merged = staged_text;
    if !merged.ends_with('\n') {
        merged.push('\n');
    }
    for extra in extras {
        merged.push_str(&extra);
        merged.push('\n');
    }
    let _ = std::fs::write(staged_file, merged);
}

fn preserve_user_state_in_stage(base_dir: &Path, stage_root: &Path) {
    let secret = base_dir.join("tg_secret.txt");
    if secret.is_file() {
        let _ = std::fs::copy(&secret, stage_root.join("tg_secret.txt"));
    }

    // The PC PAC switch must survive the update: the installer copies the staged tree over the
    // installed one, so a missing flag would silently disable the PC proxy after upgrading.
    for fname in [
        crate::system_proxy::FLAG_FILE,
        crate::zapret_ctl::RUNTIME_IPSET_FILENAME,
        crate::zapret_ctl::RUNTIME_GOOGLE_NARROW_FILENAME,
    ] {
        let cur = base_dir.join(fname);
        if cur.is_file() {
            let _ = std::fs::copy(&cur, stage_root.join(fname));
        }
    }

    let settings = base_dir.join(crate::zapret_ctl::SETTINGS_FILENAME);
    if settings.is_file() {
        let _ = std::fs::copy(
            &settings,
            stage_root.join(crate::zapret_ctl::SETTINGS_FILENAME),
        );
    }

    for fname in [
        "list-general-user.txt",
        "list-exclude-user.txt",
        "ipset-exclude-user.txt",
    ] {
        let cur = base_dir.join("lists").join(fname);
        let staged = stage_root.join("lists").join(fname);
        if cur.is_file() && staged.is_file() {
            merge_user_list_file(&cur, &staged);
        }
    }
}

/// Builds the detached Windows `.cmd` updater script that cleanly stops services,
/// removes old Task Scheduler tasks, replaces program files, re-registers tasks, and restarts.
pub fn build_update_batch_script(
    stage_root: &Path,
    target_dir: &Path,
    zip_path: &Path,
    stage_base: &Path,
    had_startup: bool,
    strategy: Option<&str>,
    was_running: bool,
    version_label: &str,
    delete_zip: bool,
) -> String {
    let batch_path = |path: &Path| {
        path.to_string_lossy()
            .trim_end_matches('\\')
            .replace('%', "%%")
    };
    let stage_s = batch_path(stage_root);
    let target_s = batch_path(target_dir);
    let zip_s = batch_path(zip_path);
    let stage_base_s = batch_path(stage_base);

    // Always re-register the task: an updated install that stops autostarting looks broken, and a
    // PC PAC left enabled would point at a bridge that never comes back after a reboot.
    let _ = had_startup;
    // A user-supplied archive (`--install-zip`) belongs to the user; only self-update deletes it.
    let zip_cleanup_line = if delete_zip {
        format!("del /f /q \"{zip_s}\" >nul 2>&1\r\n")
    } else {
        String::new()
    };
    let startup_line = format!(
        "echo [*] Регистрация новой задачи в Планировщике заданий Windows...\r\n\
         \"%NEW_EXE%\" --startup-enable || goto :update_failed\r\n"
    );

    let strategy_line = if let Some(strat) = strategy.filter(|s| !s.trim().is_empty()) {
        format!(
            "echo [*] Обновление пути службы Zapret...\r\n\
             \"%NEW_EXE%\" --install-strategy \"{}\" || goto :update_failed\r\n",
            strat.replace('"', "").replace('%', "%%")
        )
    } else {
        String::new()
    };

    let start_line = if was_running {
        "echo [*] Запуск обновлённого шлюза...\r\n\
         \"%NEW_EXE%\" --firewall || goto :update_failed\r\n\
         \"%NEW_EXE%\" --start || goto :update_failed\r\n"
            .to_string()
    } else {
        String::new()
    };

    format!(
        "@echo off\r\n\
         setlocal DisableDelayedExpansion\r\n\
         chcp 65001 >nul 2>&1\r\n\
         title ОБНОВЛЕНИЕ ZAPRET TV ^& MOBILE BRIDGE {version_label}\r\n\
         echo.\r\n\
         echo ==================================================\r\n\
         echo   УСТАНОВКА ОБНОВЛЕНИЯ {version_label}\r\n\
         echo ==================================================\r\n\
         echo [*] Ожидание завершения текущего процесса...\r\n\
         timeout /t 2 /nobreak >nul\r\n\
         echo [*] Корректная остановка службы Zapret и шлюза...\r\n\
         set \"OLD_EXE={target_s}\\bin\\ZapretTVBridge.exe\"\r\n\
         if not exist \"%OLD_EXE%\" set \"OLD_EXE={target_s}\\ZapretTVBridge.exe\"\r\n\
         rem A failed disable must not abort the file swap: the task is re-registered after it.\r\n\
         \"%OLD_EXE%\" --startup-disable\r\n\
         \"%OLD_EXE%\" --stop-service || goto :update_failed\r\n\
         sc stop WinDivert >nul 2>&1\r\n\
         sc stop WinDivert14 >nul 2>&1\r\n\
         \"%OLD_EXE%\" --stop || goto :update_failed\r\n\
         \"%OLD_EXE%\" --stop-update-processes || goto :update_failed\r\n\
         echo [*] Копирование файлов новой версии...\r\n\
         \"%SystemRoot%\\System32\\robocopy.exe\" \"{stage_s}\" \"{target_s}\" /E /IS /IT /XJ /R:20 /W:1 /FP /NP\r\n\
         if errorlevel 8 call :swap_running_exe\r\n\
         if errorlevel 8 goto :update_failed\r\n\
         set \"NEW_EXE={target_s}\\bin\\ZapretTVBridge.exe\"\r\n\
         if not exist \"%NEW_EXE%\" set \"NEW_EXE={target_s}\\ZapretTVBridge.exe\"\r\n\
         {strategy_line}\
         {startup_line}\
         {start_line}\
         timeout /t 3 >nul\r\n\
         del /f /q \"{target_s}\\bin\\ZapretTVBridge_old.exe\" >nul 2>&1\r\n\
         {zip_cleanup_line}\
\
         rmdir /s /q \"{stage_base_s}\" >nul 2>&1\r\n\
         echo.\r\n\
         echo [+] Программа успешно обновлена до версии {version_label}!\r\n\
         timeout /t 3 >nul\r\n\
         del /f /q \"%~f0\" >nul 2>&1\r\n\
         exit /b 0\r\n\
         :swap_running_exe\r\n\
         rem A still-mapped copy keeps bin\\ZapretTVBridge.exe locked for writing. Windows allows\
         rem renaming a running image, so move it aside and retry. The renamed file is removed by\
         rem the success path once the new build has started.\
         echo [!] Файл bin\\ZapretTVBridge.exe занят, применяем отложенную замену...\r\n\
         if exist \"{target_s}\\bin\\ZapretTVBridge.exe\" move /y \"{target_s}\\bin\\ZapretTVBridge.exe\" \"{target_s}\\bin\\ZapretTVBridge_old.exe\" >nul 2>&1\r\n\
         timeout /t 3 /nobreak >nul\r\n\
         \"%SystemRoot%\\System32\\robocopy.exe\" \"{stage_s}\" \"{target_s}\" /E /IS /IT /XJ /R:20 /W:1 /FP /NP\r\n\
         if not errorlevel 8 exit /b 0\r\n\
         rem Last resort: the renamed copy is still mapped inside the bin folder of this install.\r\n\
         for %%F in (\"{target_s}\\bin\\ZapretTVBridge.exe\" \"{target_s}\\bin\\ZapretTVBridge_old.exe\") do (\r\n\
           \"%SystemRoot%\\System32\\taskkill.exe\" /f /t /fi \"IMAGENAME eq %%~nxF\" >nul 2>&1\r\n\
         )\r\n\
         timeout /t 3 /nobreak >nul\r\n\
         \"%SystemRoot%\\System32\\robocopy.exe\" \"{stage_s}\" \"{target_s}\" /E /IS /IT /XJ /R:20 /W:1 /FP /NP\r\n\
         if errorlevel 8 exit /b 8\r\n\
         exit /b 0\r\n\
         :update_failed\r\n\
         echo [!] Обновление не завершено. Проверьте ошибки выше. Архив и распакованные файлы сохранены.\r\n\
         echo [!] Если файл занят, закройте процессы этой установки или распакуйте ZIP в новую папку.\r\n\
         echo [!] Папка подготовленных файлов: \"{stage_s}\"\r\n\
         pause\r\n\
         exit /b 1\r\n"
    )
}

/// Directories that are searched for a downloaded release archive.
///
/// Every install lives in a different folder (`Desktop`, `D:\Programs`, ...), so nothing here may
/// be hardcoded: the search derives from the current install, the running executable and the
/// user's shell folders.
fn release_zip_search_dirs(base_dir: &Path) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = vec![base_dir.to_path_buf()];
    if let Ok(cwd) = std::env::current_dir() {
        dirs.push(cwd);
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            dirs.push(parent.to_path_buf());
            if let Some(grand) = parent.parent() {
                dirs.push(grand.to_path_buf());
            }
        }
    }
    if let Ok(profile) = std::env::var("USERPROFILE") {
        dirs.push(PathBuf::from(&profile).join("Downloads"));
        dirs.push(PathBuf::from(&profile).join("Desktop"));
        dirs.push(PathBuf::from(&profile).join("Documents"));
        dirs.push(PathBuf::from(&profile));
    }
    if let Ok(temp) = std::env::var("TEMP") {
        dirs.push(PathBuf::from(temp));
    }
    dirs.retain(|dir| dir.is_dir());
    dirs.dedup();
    dirs
}

/// Picks the newest `zapret-lan-bridge-v*.zip` among [`release_zip_search_dirs`].
///
/// `min_version` filters out archives that are not newer than the running build, so a stale
/// download left on disk can never be reinstalled by accident.
pub fn find_release_zip(base_dir: &Path, min_version: Option<&str>) -> Option<PathBuf> {
    let mut best: Option<(PathBuf, u64, std::time::SystemTime)> = None;
    for dir in release_zip_search_dirs(base_dir) {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if !name.starts_with(RELEASE_ZIP_PREFIX) || !name.ends_with(".zip") {
                continue;
            }
            let version = name
                .trim_start_matches(RELEASE_ZIP_PREFIX)
                .trim_start_matches('v')
                .trim_end_matches(".zip");
            if let Some(current) = min_version {
                if !is_newer_version(current, version) {
                    continue;
                }
            }
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            let size = meta.len();
            let time = meta.modified().unwrap_or(std::time::SystemTime::UNIX_EPOCH);
            let better = match best.as_ref() {
                None => true,
                Some((_, best_size, best_time)) => {
                    size > *best_size || (size == *best_size && time > *best_time)
                }
            };
            if better {
                best = Some((path, size, time));
            }
        }
    }
    best.map(|(path, _, _)| path)
}

/// Installs a release ZIP that the user already downloaded (`--install-zip`).
///
/// Unpacking the archive over the installed folder in Explorer fails whenever the bridge is
/// running: `bin\ZapretTVBridge.exe` is memory-mapped, so Windows refuses to replace the `bin`
/// directory and shows "Нет доступа к целевой папке". This reuses the same detached installer as
/// the self-update, which stops everything first, swaps the files, and restarts the bridge.
pub fn install_from_zip(base_dir: &Path, zip_path: &Path) -> Result<(), String> {
    if !cfg!(windows) {
        return Err("Установка из ZIP доступна только в Windows".into());
    }
    if !zip_path.is_file() {
        return Err(format!("Архив не найден: {}", zip_path.display()));
    }

    let temp_dir = protected_update_dir()?;
    let stage_base = temp_dir.join("package");
    let stage_root = extract_zip_to_dir(zip_path, &stage_base)?;
    preserve_user_state_in_stage(base_dir, &stage_root);

    let (zapret_running, active_strategy) = crate::menu::get_zapret_service_status();
    let (bridge_running, _) = crate::menu::is_bridge_running(base_dir);
    let strategy_to_apply = if !active_strategy.is_empty()
        && active_strategy
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b" ()_.-".contains(&b))
    {
        Some(active_strategy)
    } else {
        None
    };

    let cmd_content = build_update_batch_script(
        &stage_root,
        base_dir,
        zip_path,
        &stage_base,
        crate::menu::is_startup_enabled(),
        strategy_to_apply.as_deref(),
        bridge_running || zapret_running,
        "из ZIP",
        false,
    );
    let script_path = temp_dir.join("apply.cmd");
    std::fs::write(&script_path, cmd_content.as_bytes())
        .map_err(|e| format!("Не удалось записать сценарий установки: {e}"))?;

    println!("[*] Запуск установки из ZIP и замена задач Планировщика...");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NEW_CONSOLE: u32 = 0x00000010;
        Command::new("cmd.exe")
            .args(["/d", "/c"])
            .arg(&script_path)
            .creation_flags(CREATE_NEW_CONSOLE)
            .spawn()
            .map_err(|e| format!("Не удалось запустить установщик: {e}"))?;
    }
    Ok(())
}

/// Installs a local release archive without asking the user for a path.
///
/// With `None` the newest matching archive newer than the running build is searched for in the
/// install folder, the shell folders (`Downloads`, `Desktop`, `Documents`) and the temp folder.
/// This keeps `--install-zip` usable on any machine, whatever drive or user profile it lives in.
pub fn install_from_zip_or_find(base_dir: &Path, zip_path: Option<&Path>) -> Result<(), String> {
    let path = match zip_path {
        Some(path) if path.is_file() => path.to_path_buf(),
        Some(path) => return Err(format!("Архив не найден: {}", path.display())),
        None => find_release_zip(base_dir, Some(CURRENT_VERSION)).ok_or_else(|| {
            format!(
                "Не найден архив {RELEASE_ZIP_PREFIX}v*.zip новее текущей версии v{CURRENT_VERSION}. \
                 Скачайте архив из раздела Releases или укажите путь: --install-zip <путь к ZIP>"
            )
        })?,
    };
    println!("[+] Найден архив обновления: {}", path.display());
    install_from_zip(base_dir, &path)
}

/// Performs interactive or CLI self-update to `release`, replacing legacy scheduled tasks cleanly.
pub fn perform_self_update(base_dir: &Path, release: &ReleaseInfo) -> Result<(), String> {
    if !cfg!(windows) {
        return Err("Самообновление доступно только в Windows".into());
    }
    if !release
        .version
        .bytes()
        .all(|c| c.is_ascii_digit() || c == b'.')
        || parse_version_tuple(&release.version).is_none()
    {
        return Err("Самообновление ожидает стабильный релиз с числовой версией".into());
    }
    #[cfg(windows)]
    let temp_dir = protected_update_dir()?;
    #[cfg(not(windows))]
    let temp_dir = std::env::temp_dir();
    let zip_path = temp_dir.join("release.zip");
    let stage_base = temp_dir.join("package");
    println!(
        "[*] Скачивание {} ({:.2} МБ)...",
        release.asset_name,
        release.asset_size as f64 / (1024.0 * 1024.0)
    );
    download_release_zip(release, &zip_path)?;
    println!("[+] SHA-256 архива подтверждён. Распаковка...");

    let stage_root = extract_zip_to_dir(&zip_path, &stage_base)?;
    preserve_user_state_in_stage(base_dir, &stage_root);

    let had_startup = crate::menu::is_startup_enabled();
    let (zapret_running, active_strategy) = crate::menu::get_zapret_service_status();
    let (bridge_running, _) = crate::menu::is_bridge_running(base_dir);
    let strategy_to_apply = if !active_strategy.is_empty() {
        if !active_strategy
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b" ()_.-".contains(&b))
        {
            return Err("Недопустимое имя стратегии для автообновления".into());
        }
        Some(active_strategy)
    } else if zapret_running {
        Some("general (ALT12)".to_string())
    } else {
        None
    };

    let cmd_content = build_update_batch_script(
        &stage_root,
        base_dir,
        &zip_path,
        &stage_base,
        had_startup,
        strategy_to_apply.as_deref(),
        bridge_running || zapret_running,
        &format!("v{}", release.version),
        true,
    );

    let script_path = temp_dir.join("apply.cmd");
    std::fs::write(&script_path, cmd_content.as_bytes())
        .map_err(|e| format!("Failed to write updater script: {e}"))?;

    println!("[*] Запуск установщика обновления и замена задач Планировщика...");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NEW_CONSOLE: u32 = 0x00000010;
        Command::new("cmd.exe")
            .args(["/d", "/c"])
            .arg(&script_path)
            .creation_flags(CREATE_NEW_CONSOLE)
            .spawn()
            .map_err(|e| format!("Failed to launch updater script: {e}"))?;
    }
    #[cfg(not(windows))]
    {
        let _ = script_path;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_version_parsing_and_comparison() {
        assert_eq!(parse_version_tuple("v1.19"), Some((1, 19, 0)));
        assert_eq!(parse_version_tuple("1.20.0"), Some((1, 20, 0)));
        assert_eq!(parse_version_tuple("V2.0.1-beta"), Some((2, 0, 1)));
        assert_eq!(parse_version_tuple("invalid"), None);

        assert!(is_newer_version("1.19.0", "v1.20"));
        assert!(is_newer_version("1.19.0", "1.19.1"));
        assert!(is_newer_version("1.19.0", "v2.0"));
        assert!(!is_newer_version("1.19.0", "v1.19"));
        assert!(!is_newer_version("1.20.0", "v1.19"));
    }

    #[test]
    fn test_parse_release_json_selects_zip_asset() {
        let json = r#"{
            "tag_name": "v1.20",
            "html_url": "https://github.com/for1lord/zapret-lan-bridge/releases/tag/v1.20",
            "body": "Release notes",
            "assets": [
                {
                    "name": "checksums.txt",
                    "browser_download_url": "https://example.com/checksums.txt",
                    "size": 128
                },
                {
                    "name": "zapret-lan-bridge-v1.20.zip",
                    "browser_download_url": "https://github.com/for1lord/zapret-lan-bridge/releases/download/v1.20/zapret-lan-bridge-v1.20.zip",
                    "digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "size": 57000000
                }
            ]
        }"#;
        let info = parse_release_json(json).expect("valid json");
        assert_eq!(info.tag_name, "v1.20");
        assert_eq!(info.version, "1.20");
        assert_eq!(info.asset_name, "zapret-lan-bridge-v1.20.zip");
        assert_eq!(info.asset_size, 57000000);
        assert_eq!(info.asset_sha256, "a".repeat(64));
        assert!(parse_release_json(&json.replace(
            "https://github.com/for1lord/",
            "https://example.org/for1lord/"
        ))
        .is_err());
        assert!(parse_release_json(&json.replace("sha256:", "md5:")).is_err());
        assert!(parse_release_json(&json.replace("v1.20", "v1.20-invalid")).is_err());
    }

    #[test]
    fn test_decode_http_response_plain_and_chunked() {
        let plain = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
        let (st, body) = decode_http_response(plain).unwrap();
        assert_eq!(st, 200);
        assert_eq!(body, b"hello");

        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let (st2, body2) = decode_http_response(chunked).unwrap();
        assert_eq!(st2, 200);
        assert_eq!(body2, b"hello world");
    }

    #[test]
    fn zip_verification_requires_both_size_and_digest() {
        let path =
            std::env::temp_dir().join(format!("ztb_verify_{:016x}.zip", rand::random::<u64>()));
        let zip = b"PK\x03\x04fixture";
        let digest = hex::encode(Sha256::digest(zip));
        std::fs::write(&path, zip).unwrap();
        assert!(verify_zip_file(&path, zip.len() as u64, &digest).is_ok());
        assert!(verify_zip_file(&path, zip.len() as u64 + 1, &digest).is_err());
        assert!(verify_zip_file(&path, zip.len() as u64, &"0".repeat(64)).is_err());
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn truncated_http_responses_are_rejected() {
        assert!(decode_http_response(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nabc").is_err());
        assert!(decode_http_response(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n"
        )
        .is_err());
    }

    #[test]
    fn test_build_update_batch_script_replaces_tasks_and_stops_gracefully() {
        let script = build_update_batch_script(
            Path::new(r"C:\Temp\stage"),
            Path::new(r"C:\zapret-tv-bridge"),
            Path::new(r"C:\Temp\update.zip"),
            Path::new(r"C:\Temp\stage_base"),
            true,
            Some("general (ALT12)"),
            true,
            "v1.20",
            true,
        );
        assert!(script.contains("--stop-service || goto :update_failed"));
        assert!(script.contains("--stop || goto :update_failed"));
        // `--startup-disable` is best effort: a failure there must not abort the file swap.
        assert!(script.contains("--startup-disable"));
        assert!(!script.contains("--startup-disable || goto :update_failed"));
        // The binary swap must survive a still-running copy of the old build.
        assert!(script.contains("call :swap_running_exe"));
        assert!(script.contains(":swap_running_exe\r\n"));
        assert!(script.contains("move /y"));
        // Scoped kills only: a global `taskkill /im` would hit other installations.
        assert!(script.contains("/fi \"IMAGENAME eq"));
        assert!(!script.contains("/f /t /im ZapretTVBridge.exe"));
        assert!(script.contains("--install-strategy \"general (ALT12)\" || goto :update_failed"));
        assert!(script.contains("--startup-enable || goto :update_failed"));
        assert!(script.contains("--start || goto :update_failed"));
        assert!(script.contains("--stop-update-processes || goto :update_failed"));
        assert!(script.contains("/E /IS /IT /XJ /R:20 /W:1 /FP /NP"));
        assert!(script.contains("if errorlevel 8 goto :update_failed"));
        // Autostart is re-registered even when the previous install had it disabled.
        let without_startup = build_update_batch_script(
            Path::new("C:\\stage"),
            Path::new("C:\\target"),
            Path::new("C:\\tmp\\release.zip"),
            Path::new("C:\\tmp"),
            false,
            None,
            false,
            "v1.39.2",
            true,
        );
        assert!(without_startup.contains("--startup-enable"));
        // Self-update removes its own download; a user-supplied archive must be kept.
        assert!(script.contains("del /f /q"));
        let from_zip = build_update_batch_script(
            Path::new(r"C:\stage"),
            Path::new(r"C:\target"),
            Path::new(r"C:\Users\me\Downloads\zapret-lan-bridge-v1.39.3.zip"),
            Path::new(r"C:\tmp"),
            true,
            None,
            false,
            "из ZIP",
            false,
        );
        // The user's own archive must not be deleted by the installer.
        assert!(!from_zip.contains("Downloads"));
        assert!(script.contains(":update_failed\r\n"));
        assert!(
            script.find("--stop-service").unwrap()
                < script.find("--stop-update-processes").unwrap()
        );
        assert!(
            script.find("--stop-update-processes").unwrap() < script.find("robocopy.exe").unwrap()
        );
    }

    #[test]
    fn release_zip_discovery_ignores_stale_and_foreign_archives() {
        let dir = std::env::temp_dir().join(format!("ztb_findzip_{:016x}", rand::random::<u64>()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // Nothing yet: the search must not invent a path.
        assert!(find_release_zip(&dir, None).is_none());

        std::fs::write(dir.join("zapret-lan-bridge-v1.38.zip"), b"old").unwrap();
        std::fs::write(dir.join("unrelated-v9.99.zip"), b"x").unwrap();
        let found = find_release_zip(&dir, Some("1.37.0")).expect("newer archive");
        assert_eq!(found.file_name().unwrap(), "zapret-lan-bridge-v1.38.zip");

        // A stale archive must be filtered out when a minimum version is required.
        assert!(find_release_zip(&dir, Some("1.40.0")).is_none());

        std::fs::write(dir.join("zapret-lan-bridge-v1.41.zip"), b"newer-build").unwrap();
        let newest = find_release_zip(&dir, Some("1.37.0")).expect("newest archive");
        assert_eq!(newest.file_name().unwrap(), "zapret-lan-bridge-v1.41.zip");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_merge_user_list_file_preserves_custom_entries() {
        let dir = std::env::temp_dir().join(format!("ztb_merge_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let existing = dir.join("old.txt");
        let staged = dir.join("new.txt");
        std::fs::write(&existing, "# comment\nshared.example\ncustom-user.example\n").unwrap();
        std::fs::write(&staged, "shared.example\nnew-default.example\n").unwrap();

        merge_user_list_file(&existing, &staged);
        let merged = std::fs::read_to_string(&staged).unwrap();
        assert!(merged.contains("shared.example"));
        assert!(merged.contains("new-default.example"));
        assert!(merged.contains("custom-user.example"));
        assert_eq!(merged.matches("shared.example").count(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

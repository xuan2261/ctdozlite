//! Resilient streaming download, protocol-accurate ZDB4.0 AES-256-CBC decryption
//! (`[0, 4]` framing, `db_format` hex/base64 key derivation, 64 KiB reset-IV + continuous CBC
//! fallback), XZ/LZMA/TOC extraction, and transactional non-destructive SQLite ingestion for
//! Mobile Sync V1 (`.db.crypt`) containers.

use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use aes::cipher::{BlockDecryptMut, KeyIvInit};
use anyhow::{Context, Result};
use base64::Engine;
use md5::{Digest as _, Md5};
use reqwest::StatusCode;
use rsa::Pkcs1v15Encrypt;
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OpenFlags};
use serde_json::json;
use sha2::Sha256;

use crate::chat::Thread;
use crate::jsonl_import::canonicalize_thread_id;
use crate::message_model::MessageKind;
use crate::session::{is_trusted_zalo_download_host, Session};
use crate::store::{MessageStore, StoredMessage, StoredThread};

const DOWNLOAD_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const DOWNLOAD_READ_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_DOWNLOAD_ATTEMPTS: usize = 5;
const MAX_V2_DOWNLOAD_ATTEMPTS: usize = 3;
const MAX_REDIRECT_HOPS: usize = 5;
const MAX_RETRY_AFTER_SECS: u64 = 30;
const MAX_V1_ENCRYPTED_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_V1_DECOMPRESSED_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const MAX_TOC_FILES: usize = 100_000;
const MAX_TOC_NAME_LEN: usize = 4096;
const AES_CHUNK_SIZE: usize = 65_536;
const TOC_TO_XZ_SCAN_LIMIT: u64 = 64;
const DOWNLOAD_USER_AGENT: &str = "ZaloPC-win32-26.11.12";
const ZDB4_MAGIC: &[u8; 6] = b"ZDB4.0";
const XZ_HEADER_MAGIC: &[u8; 6] = b"\xFD7zXZ\0";
const SQLITE_HEADER_MAGIC: &[u8; 16] = b"SQLite format 3\0";

/// Optional metadata carried in the `syncmsg_info` control event for a Mobile Sync V1 container.
#[derive(Debug, Clone, Default)]
pub struct V1BackupMetadata {
    /// Display filename from `syncmsg_info.file_name`.
    pub file_name: String,
    /// Optional MD5 (32 hex) or SHA-256 (64 hex) checksum from `checksum_code` / `checksum`.
    pub checksum: String,
    /// RSA SPKI DER base64 public key echoed by the phone for this backup snapshot.
    pub public_key: String,
    /// Account owner's plain numeric mobile UID from `syncmsg_info.uid`.
    pub uid: Option<i64>,
    /// Declared compressed/encrypted file size in bytes from `syncmsg_info.file_size`.
    pub file_size: Option<u64>,
    /// Container format version from `db_info.db_format` (`1` = hex key text, `0` = base64 key text).
    pub db_format: Option<i64>,
    /// Declared total message count from `db_info.backup_db.msg_total` / `origin_db.msg_total`.
    pub msg_total: Option<u64>,
}

/// Download outcome metadata returned by [`download_sync_payload_to_file_detailed`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DownloadedSyncPayload {
    /// Final decoded byte count written to `dest_path`.
    pub bytes: u64,
    /// Response `Content-Type` header (lowercased, stripped of parameters).
    pub content_type: String,
    /// Response `Content-Encoding` header (lowercased).
    pub content_encoding: String,
}

/// RAII temporary workspace that unconditionally deletes decrypted mobile sync files on drop.
pub struct SyncTempDirGuard {
    path: PathBuf,
}

impl SyncTempDirGuard {
    /// Create a fresh CSPRNG-named temporary directory with private permissions (`0700` on Unix).
    ///
    /// # Errors
    /// Returns an error if random bytes cannot be generated or the directory cannot be created.
    pub fn create(prefix: &str) -> Result<Self> {
        let base = std::env::temp_dir();
        for _ in 0..8 {
            let mut rnd = [0u8; 12];
            getrandom::fill(&mut rnd)
                .map_err(|e| anyhow::anyhow!("không tạo được tên thư mục tạm an toàn: {e}"))?;
            let hex: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
            let candidate = base.join(format!("{prefix}_{hex}"));
            match std::fs::create_dir(&candidate) {
                Ok(()) => {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let _ = std::fs::set_permissions(
                            &candidate,
                            std::fs::Permissions::from_mode(0o700),
                        );
                    }
                    return Ok(Self { path: candidate });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e).context("không tạo được thư mục tạm đồng bộ"),
            }
        }
        anyhow::bail!("không thể cấp phát thư mục tạm đồng bộ duy nhất")
    }

    /// Path to the guarded temporary directory.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for SyncTempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Extracted per-conversation SQLite database produced from a `ZDB4.0` mobile backup container.
#[derive(Debug, Clone)]
pub struct ExtractedV1Db {
    /// Original sanitized filename inside the `ZDB4.0` table of contents (e.g. `12345.db` or `group_99.db`).
    pub toc_name: String,
    /// Temporary file path on disk inside the active `SyncTempDirGuard`.
    pub path: PathBuf,
    /// Numeric friend ID parsed from a 1-1 conversation filename (`<fid>.db` or `3_<my>_<fid>.db`).
    pub file_fid: Option<i64>,
    /// Numeric group ID parsed from a group conversation filename (`group_<gid>.db`, `g<gid>.db`, or `4_<my>_<gid>.db`).
    pub file_gid: Option<i64>,
    /// True when the TOC filename represents a group conversation.
    pub is_group: bool,
}

/// Unpacked manifest returned from streaming AES-256-CBC decryption and XZ/LZMA extraction.
#[derive(Debug)]
pub struct UnpackedZdb4 {
    /// Extracted SQLite files ready for `/api/znoise` lookup and database ingest.
    pub files: Vec<ExtractedV1Db>,
    /// All distinct positive `SenderId` and 1-1 `<fid>` values needing `/api/znoise` resolution.
    pub all_fids: Vec<i64>,
    /// Numeric friend IDs corresponding directly to 1-1 conversation files.
    pub file_fids: Vec<i64>,
    /// Numeric group IDs corresponding to group conversation files.
    pub gids: Vec<i64>,
}

/// Metadata required to map and persist messages from unpacked V1 SQLite databases.
#[derive(Debug, Clone, Default)]
pub struct V1IngestContext {
    /// Authenticated user's Zalo UIN (noised ID).
    pub my_uid: String,
    /// Authenticated user's display name for outgoing messages.
    pub my_name: String,
    /// Authenticated user's plain numeric mobile UID from `syncmsg_info.uid`, if known.
    pub own_plain_uid: Option<i64>,
    /// Mapping from numeric `SenderId` / `<fid>` to Zalo user UID string.
    pub fid_to_uid: HashMap<i64, String>,
    /// Mapping from TOC filename (`<fid>.db`, `group_<gid>.db`, `g<gid>.db`, etc.) to canonical `Thread.id`.
    pub id_map: HashMap<String, String>,
}

/// Outcome summary returned by transactional V1 database ingestion.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct V1IngestSummary {
    /// Number of new messages inserted via `INSERT OR IGNORE`.
    pub messages_imported: usize,
    /// Canonical thread IDs discovered and upserted into SQLite (`thread_id`, `is_group`).
    pub discovered_threads: Vec<(String, bool)>,
}

/// Constant-time equality over byte slices (for checksum and public-key comparisons).
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Build an optional `Cookie` header strictly for trusted Zalo/ZDN HTTPS download hosts,
/// collecting auth-domain session cookies (`chat.zalo.me`, `zpw_sek`, `zpw_uin`).
pub(crate) fn trusted_cookie_header(s: &Session, url: &str) -> Option<String> {
    s.zalo_download_cookie_header(url)
}

/// Open a private file (`0600` on Unix) for writing or appending streamed download chunks.
fn open_private_download_file(path: &Path, append: bool) -> Result<File> {
    let mut opts = OpenOptions::new();
    opts.create(true).write(true);
    if append {
        opts.append(true);
    } else {
        opts.truncate(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
        .with_context(|| format!("không mở được tệp tạm tải về: {}", path.display()))
}

/// Format a `reqwest::Error` with its full underlying transport cause chain while stripping the
/// request URL so signed CDN query tokens are never written to logs or UI messages.
fn format_reqwest_err(e: reqwest::Error) -> String {
    format!("{:#}", anyhow::Error::from(e.without_url()))
}

/// Parse an HTTP `Content-Range: bytes <start>-<end>/<total|*>` header into `(start, end, total)`,
/// rejecting malformed ranges where `end < start` or `total <= end`.
fn parse_content_range(header_val: &str) -> Option<(u64, u64, Option<u64>)> {
    let rest = header_val.trim().strip_prefix("bytes ")?;
    let (range_part, total_part) = rest.split_once('/')?;
    let (start_str, end_str) = range_part.split_once('-')?;
    let start = start_str.trim().parse::<u64>().ok()?;
    let end = end_str.trim().parse::<u64>().ok()?;
    if end < start {
        return None;
    }
    let total = if total_part.trim() == "*" {
        None
    } else {
        let parsed = total_part.trim().parse::<u64>().ok()?;
        if parsed <= end {
            return None;
        }
        Some(parsed)
    };
    Some((start, end, total))
}

/// Return `true` when an HTTP status code represents a transient backup download failure
/// (including `400`/`404` during async CDN preparation, matching Zalo PC / Zalos retry policy).
fn is_retryable_status(status: StatusCode) -> bool {
    status == StatusCode::BAD_REQUEST
        || status == StatusCode::NOT_FOUND
        || status == StatusCode::REQUEST_TIMEOUT
        || status == StatusCode::TOO_MANY_REQUESTS
        || status.is_server_error()
}

/// Parse a numeric `Retry-After` delta-seconds header capped at [`MAX_RETRY_AFTER_SECS`].
fn parse_retry_after_secs(headers: &reqwest::header::HeaderMap) -> Option<u64> {
    let raw = headers
        .get(reqwest::header::RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim();
    raw.parse::<u64>()
        .ok()
        .map(|s| s.min(MAX_RETRY_AFTER_SECS))
}

/// Apply standard Zalo PC backup download headers (no `Origin`/`Referer`, explicit no-cache and
/// `Sec-Fetch-*` headers matching Zalo PC Electron `net`).
fn apply_zalo_download_headers(
    req: reqwest::RequestBuilder,
    cookie_header: Option<&str>,
    range_start: Option<u64>,
) -> reqwest::RequestBuilder {
    let mut req = req
        .header("User-Agent", DOWNLOAD_USER_AGENT)
        .header("Cache-Control", "no-store, must-revalidate")
        .header("Pragma", "no-cache")
        .header("Expires", "0")
        .header("Sec-Fetch-Dest", "empty")
        .header("Sec-Fetch-Mode", "no-cors")
        .header("Sec-Fetch-Site", "none");
    if let Some(cookie) = cookie_header {
        req = req.header("Cookie", cookie);
    }
    if let Some(offset) = range_start {
        req = req.header("Range", format!("bytes={offset}-"));
    }
    req
}

/// RAII guard that removes a single temporary file when dropped unless explicitly disarmed.
struct TempFileCleanupGuard {
    path: Option<PathBuf>,
}

impl TempFileCleanupGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }
}

impl Drop for TempFileCleanupGuard {
    fn drop(&mut self) {
        if let Some(p) = self.path.take() {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// Classification for [`send_get_with_safe_redirects`] so policy/URL failures bail immediately
/// without sleeping through transient network retry backoff.
enum RedirectSendError {
    Transient(String),
    Fatal(anyhow::Error),
}

/// Execute a `GET` request following up to [`MAX_REDIRECT_HOPS`] explicit redirects, preventing
/// HTTPS downgrade and stripping session cookies whenever a redirect leaves trusted Zalo hosts.
async fn send_get_with_safe_redirects(
    client: &reqwest::Client,
    initial_url: &str,
    cookie_header: Option<&str>,
    range_start: Option<u64>,
) -> std::result::Result<reqwest::Response, RedirectSendError> {
    let initial_parsed = reqwest::Url::parse(initial_url)
        .context("đường dẫn tải gói đồng bộ không hợp lệ")
        .map_err(RedirectSendError::Fatal)?;
    if !matches!(initial_parsed.scheme(), "https" | "http") {
        return Err(RedirectSendError::Fatal(anyhow::anyhow!(
            "giao thức tải gói đồng bộ không được hỗ trợ"
        )));
    }
    let require_https = initial_parsed.scheme() == "https";
    let mut current_url = initial_parsed;

    for hop in 0..=MAX_REDIRECT_HOPS {
        let hop_cookie = if is_trusted_zalo_download_host(current_url.as_str()) {
            cookie_header
        } else {
            None
        };
        let req = apply_zalo_download_headers(
            client.get(current_url.clone()),
            hop_cookie,
            range_start,
        );
        let resp = req
            .send()
            .await
            .map_err(|e| RedirectSendError::Transient(format_reqwest_err(e)))?;
        let status = resp.status();
        if status.is_redirection() {
            if hop == MAX_REDIRECT_HOPS {
                return Err(RedirectSendError::Fatal(anyhow::anyhow!(
                    "quá nhiều lần chuyển hướng (HTTP {status}) khi tải gói đồng bộ"
                )));
            }
            let Some(loc_hdr) = resp.headers().get(reqwest::header::LOCATION) else {
                return Ok(resp);
            };
            let loc_str = loc_hdr
                .to_str()
                .context("header Location chuyển hướng không hợp lệ")
                .map_err(RedirectSendError::Fatal)?;
            let next_url = current_url
                .join(loc_str)
                .context("URL chuyển hướng không hợp lệ")
                .map_err(RedirectSendError::Fatal)?;
            if require_https && next_url.scheme() != "https" {
                return Err(RedirectSendError::Fatal(anyhow::anyhow!(
                    "chặn chuyển hướng hạ cấp sang HTTP không an toàn"
                )));
            }
            if !matches!(next_url.scheme(), "https" | "http") {
                return Err(RedirectSendError::Fatal(anyhow::anyhow!(
                    "giao thức chuyển hướng không được hỗ trợ"
                )));
            }
            current_url = next_url;
            continue;
        }
        return Ok(resp);
    }

    Err(RedirectSendError::Fatal(anyhow::anyhow!(
        "quá nhiều lần chuyển hướng khi tải gói đồng bộ"
    )))
}

/// Stream-decode a `gzip` (including concatenated multi-member streams) or `deflate` compressed
/// HTTP body file into `dest_path` with a strict [`max_bytes`] cap.
fn decode_compressed_download_file(
    raw_path: &Path,
    dest_path: &Path,
    encoding: &str,
    max_bytes: u64,
) -> Result<u64> {
    let src = File::open(raw_path).context("không mở được tệp nén tạm")?;
    let mut out = BufWriter::with_capacity(
        256 * 1024,
        open_private_download_file(dest_path, false)?,
    );
    let mut decoder: Box<dyn Read> = match encoding {
        "gzip" | "x-gzip" => Box::new(flate2::read::MultiGzDecoder::new(BufReader::new(src))),
        "deflate" => Box::new(flate2::read::ZlibDecoder::new(BufReader::new(src))),
        other => anyhow::bail!("không hỗ trợ Content-Encoding '{other}' khi tải gói đồng bộ"),
    };
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = decoder
            .read(&mut buf)
            .with_context(|| format!("giải nén HTTP Content-Encoding ({encoding}) thất bại"))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > max_bytes {
            anyhow::bail!("gói đồng bộ sau giải nén HTTP vượt giới hạn ({max_bytes} bytes)");
        }
        out.write_all(&buf[..n])?;
    }
    out.flush()?;
    Ok(total)
}

/// Verify a downloaded file against an optional hex MD5 (32 chars) or SHA-256 (64 chars) checksum.
/// Returns `Ok(None)` when `expected_checksum` is empty or has an unrecognized format.
pub fn verify_file_checksum(path: &Path, expected_checksum: &str) -> Result<Option<bool>> {
    let expected = expected_checksum.trim().to_ascii_lowercase();
    if expected.is_empty() || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(None);
    }
    let mut reader = BufReader::with_capacity(
        256 * 1024,
        File::open(path).context("không mở được tệp để kiểm tra checksum")?,
    );
    let mut buf = [0u8; 64 * 1024];
    match expected.len() {
        32 => {
            let mut hasher = Md5::new();
            loop {
                let n = reader.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
            let actual = format!("{:x}", hasher.finalize());
            Ok(Some(ct_eq(actual.as_bytes(), expected.as_bytes())))
        }
        64 => {
            let mut hasher = Sha256::new();
            loop {
                let n = reader.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
            let actual = format!("{:x}", hasher.finalize());
            Ok(Some(ct_eq(actual.as_bytes(), expected.as_bytes())))
        }
        _ => Ok(None),
    }
}

/// Inspect the leading bytes of a downloaded file to classify obvious non-binary HTTP error pages
/// (HTML, XML, JSON error envelopes) without logging raw payload content.
fn classify_raw_download_head(path: &Path, content_type: &str) -> &'static str {
    let Ok(mut f) = File::open(path) else {
        return "unreadable";
    };
    let mut head = [0u8; 64];
    let Ok(n) = f.read(&mut head) else {
        return "unreadable";
    };
    let slice = &head[..n];
    let trimmed = slice
        .iter()
        .position(|&b| !b.is_ascii_whitespace())
        .map(|i| &slice[i..])
        .unwrap_or(&[]);
    let lower_ascii: String = trimmed
        .iter()
        .take(24)
        .filter(|b| b.is_ascii())
        .map(|&b| (b as char).to_ascii_lowercase())
        .collect();

    if lower_ascii.starts_with("<!doctype html") || lower_ascii.starts_with("<html") {
        return "html";
    }
    if lower_ascii.starts_with("<?xml") || lower_ascii.starts_with("<error") {
        return "xml";
    }
    if lower_ascii.starts_with("{\"error")
        || lower_ascii.starts_with("{\"code\"")
        || lower_ascii.starts_with("{\"message\"")
        || (content_type.contains("json") && trimmed.starts_with(b"{"))
    {
        return "json_error";
    }
    if content_type.contains("text/html") {
        return "html";
    }
    if slice.starts_with(ZDB4_MAGIC) {
        return "plaintext_zdb4";
    }
    if slice.starts_with(SQLITE_HEADER_MAGIC) {
        return "sqlite";
    }
    if slice.starts_with(&[0x1f, 0x8b]) {
        return "gzip_magic";
    }
    if slice.starts_with(b"PK\x03\x04") {
        return "zip_magic";
    }
    "binary"
}

/// Stream a potentially large sync payload to `dest_path` using chunked reads, per-chunk
/// `read_timeout` (no short 35-second total cap), safe redirects, cookie-less fallback for
/// auth/400 rejections, bounded `Content-Encoding` decompression on the blocking pool,
/// HTTP `Range` resume, and `Content-Length` checks.
///
/// # Errors
/// Returns an error with the full underlying transport/HTTP cause chain if all attempts fail
/// or if the payload exceeds `max_bytes`.
pub async fn download_sync_payload_to_file_detailed<F>(
    client: &reqwest::Client,
    url: &str,
    cookie_header: Option<&str>,
    dest_path: &Path,
    max_bytes: u64,
    mut on_progress: F,
) -> Result<DownloadedSyncPayload>
where
    F: FnMut(u64, Option<u64>),
{
    let mut downloaded: u64 = 0;
    let mut expected_total: Option<u64> = None;
    let mut last_err = String::new();
    let mut use_cookie = cookie_header.is_some();
    let mut tried_without_cookie = false;
    let mut cookie_fallback_from_400 = false;
    let mut next_wait_secs: Option<u64> = None;

    for attempt in 1..=MAX_DOWNLOAD_ATTEMPTS {
        if crate::history_sync::PHONE_SYNC_CANCEL.load(Ordering::Relaxed) {
            anyhow::bail!("đã hủy tải gói đồng bộ theo yêu cầu người dùng");
        }
        if attempt > 1 {
            let backoff_secs = next_wait_secs
                .take()
                .unwrap_or_else(|| (1u64 << (attempt - 2).min(3)).min(8));
            if backoff_secs > 0 {
                tokio::time::sleep(Duration::from_secs(backoff_secs)).await;
            }
            if crate::history_sync::PHONE_SYNC_CANCEL.load(Ordering::Relaxed) {
                anyhow::bail!("đã hủy tải gói đồng bộ theo yêu cầu người dùng");
            }
        }

        let active_cookie = if use_cookie { cookie_header } else { None };
        let requested_resume = downloaded > 0;
        let range_start = if requested_resume { Some(downloaded) } else { None };

        let mut resp = match send_get_with_safe_redirects(client, url, active_cookie, range_start).await {
            Ok(r) => r,
            Err(RedirectSendError::Fatal(err)) => return Err(err),
            Err(RedirectSendError::Transient(detail)) => {
                crate::logger::log_sync(&format!(
                    "V1 download send error attempt={attempt}/{MAX_DOWNLOAD_ATTEMPTS} downloaded={downloaded} err={detail}"
                ));
                last_err = detail;
                continue;
            }
        };

        let status = resp.status();
        if status == StatusCode::RANGE_NOT_SATISFIABLE {
            if expected_total.is_some_and(|t| t > 0 && downloaded == t) {
                on_progress(downloaded, expected_total);
                return Ok(DownloadedSyncPayload {
                    bytes: downloaded,
                    ..Default::default()
                });
            }
            downloaded = 0;
            expected_total = None;
            last_err = format!("HTTP {status} khi tiếp tục tải (reset tải lại từ đầu)");
            continue;
        }

        if !status.is_success() {
            let msg = format!("HTTP {status}");
            if status == StatusCode::REQUEST_TIMEOUT
                || status == StatusCode::TOO_MANY_REQUESTS
                || status.is_server_error()
            {
                if status == StatusCode::TOO_MANY_REQUESTS
                    || status == StatusCode::SERVICE_UNAVAILABLE
                {
                    next_wait_secs = parse_retry_after_secs(resp.headers());
                }
                crate::logger::log_sync(&format!(
                    "V1 download transient status attempt={attempt}/{MAX_DOWNLOAD_ATTEMPTS} status={status}"
                ));
                last_err = msg;
                continue;
            }
            if matches!(
                status,
                StatusCode::BAD_REQUEST | StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
            ) && use_cookie
                && !tried_without_cookie
            {
                use_cookie = false;
                tried_without_cookie = true;
                cookie_fallback_from_400 = status == StatusCode::BAD_REQUEST;
                downloaded = 0;
                expected_total = None;
                next_wait_secs = Some(0);
                crate::logger::log_sync(&format!(
                    "V1 download {status} with cookies -> retrying once without cookies"
                ));
                last_err = msg;
                continue;
            }
            if cookie_fallback_from_400
                && !use_cookie
                && matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN)
            {
                use_cookie = true;
                cookie_fallback_from_400 = false;
                crate::logger::log_sync(&format!(
                    "V1 download {status} without cookies after 400 -> restoring cookies for retry"
                ));
                last_err = msg;
                continue;
            }
            if is_retryable_status(status) {
                crate::logger::log_sync(&format!(
                    "V1 download retryable status attempt={attempt}/{MAX_DOWNLOAD_ATTEMPTS} status={status}"
                ));
                last_err = msg;
                continue;
            }
            anyhow::bail!("máy chủ trả về {msg} khi tải gói đồng bộ");
        }

        let content_type = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.split(';').next().unwrap_or("").trim().to_ascii_lowercase())
            .unwrap_or_default();
        let content_encoding = resp
            .headers()
            .get(reqwest::header::CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty() && s != "identity")
            .unwrap_or_default();
        let is_http_compressed = !content_encoding.is_empty();

        let append_mode = if status == StatusCode::PARTIAL_CONTENT && requested_resume && !is_http_compressed {
            let valid_range = resp
                .headers()
                .get(reqwest::header::CONTENT_RANGE)
                .and_then(|v| v.to_str().ok())
                .and_then(parse_content_range);
            match valid_range {
                Some((start, _end, total)) if start == downloaded => {
                    let next_total = total.or_else(|| {
                        resp.content_length()
                            .and_then(|cl| downloaded.checked_add(cl))
                    });
                    if let (Some(prev), Some(curr)) = (expected_total, next_total) {
                        if prev != curr {
                            downloaded = 0;
                            expected_total = None;
                            last_err =
                                "kích thước gói thay đổi giữa các lần tiếp tục tải (tải lại từ đầu)"
                                    .into();
                            continue;
                        }
                    }
                    if expected_total.is_none() {
                        expected_total = next_total;
                    }
                    true
                }
                _ => {
                    downloaded = 0;
                    expected_total = None;
                    last_err = "máy chủ trả về Content-Range không khớp vị trí tiếp tục".into();
                    continue;
                }
            }
        } else {
            downloaded = 0;
            expected_total = resp.content_length();
            false
        };

        if expected_total.is_some_and(|t| t > max_bytes) {
            anyhow::bail!(
                "gói đồng bộ vượt giới hạn dung lượng cho phép ({} > {} bytes)",
                expected_total.unwrap_or(0),
                max_bytes
            );
        }

        let write_target = if is_http_compressed {
            dest_path.with_extension("http_encoded.tmp")
        } else {
            dest_path.to_path_buf()
        };
        let _encoded_guard = if is_http_compressed {
            Some(TempFileCleanupGuard::new(write_target.clone()))
        } else {
            None
        };
        let file = open_private_download_file(&write_target, append_mode)?;
        let mut writer = BufWriter::with_capacity(256 * 1024, file);
        let mut last_tick = Instant::now();
        let mut bytes_since_tick: u64 = 0;
        let mut stream_err: Option<String> = None;

        loop {
            if crate::history_sync::PHONE_SYNC_CANCEL.load(Ordering::Relaxed) {
                anyhow::bail!("đã hủy tải gói đồng bộ theo yêu cầu người dùng");
            }
            match resp.chunk().await {
                Ok(Some(chunk)) => {
                    let chunk_len = chunk.len() as u64;
                    if downloaded.saturating_add(chunk_len) > max_bytes {
                        anyhow::bail!(
                            "gói đồng bộ vượt giới hạn dung lượng cho phép ({max_bytes} bytes)"
                        );
                    }
                    writer
                        .write_all(&chunk)
                        .context("lỗi ghi dữ liệu gói đồng bộ xuống tệp tạm")?;
                    downloaded = downloaded.saturating_add(chunk_len);
                    bytes_since_tick = bytes_since_tick.saturating_add(chunk_len);
                    crate::history_sync::touch_mobile_sync_activity();
                    if bytes_since_tick >= 1024 * 1024 || last_tick.elapsed() >= Duration::from_secs(1) {
                        on_progress(downloaded, expected_total);
                        bytes_since_tick = 0;
                        last_tick = Instant::now();
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    let is_to = e.is_timeout();
                    let detail = format_reqwest_err(e);
                    crate::logger::log_sync(&format!(
                        "V1 download chunk error attempt={attempt}/{MAX_DOWNLOAD_ATTEMPTS} downloaded={downloaded} expected={expected_total:?} timeout={is_to} err={detail}"
                    ));
                    stream_err = Some(detail);
                    break;
                }
            }
        }

        writer
            .flush()
            .context("lỗi xả bộ đệm tệp tạm gói đồng bộ")?;
        drop(writer);

        if let Some(err_detail) = stream_err {
            if is_http_compressed {
                downloaded = 0;
                expected_total = None;
            }
            last_err = err_detail;
            continue;
        }

        if let Some(total) = expected_total {
            if downloaded != total {
                let detail = format!(
                    "gói tải về không khớp dung lượng ({downloaded}/{total} bytes, kết nối bị cắt sớm)"
                );
                crate::logger::log_sync(&format!(
                    "V1 download size mismatch attempt={attempt}/{MAX_DOWNLOAD_ATTEMPTS}: {detail}"
                ));
                if is_http_compressed || downloaded > total {
                    if !is_http_compressed {
                        let _ = std::fs::remove_file(&write_target);
                    }
                    downloaded = 0;
                    expected_total = None;
                }
                last_err = detail;
                continue;
            }
        }

        let final_bytes = if is_http_compressed {
            let raw_src = write_target.clone();
            let raw_dst = dest_path.to_path_buf();
            let enc = content_encoding.clone();
            tokio::task::spawn_blocking(move || {
                decode_compressed_download_file(&raw_src, &raw_dst, &enc, max_bytes)
            })
            .await
            .context("tác vụ giải nén HTTP Content-Encoding bị gián đoạn")??
        } else {
            downloaded
        };

        on_progress(final_bytes, if is_http_compressed { Some(final_bytes) } else { expected_total });
        return Ok(DownloadedSyncPayload {
            bytes: final_bytes,
            content_type,
            content_encoding,
        });
    }

    let expected_label = expected_total
        .map(|t| t.to_string())
        .unwrap_or_else(|| "?".to_string());
    anyhow::bail!(
        "tải gói đồng bộ thất bại sau {MAX_DOWNLOAD_ATTEMPTS} lần thử (đã nhận {downloaded}/{expected_label} bytes): {last_err}"
    )
}

/// Stream a potentially large sync payload to `dest_path`, returning the total downloaded bytes.
///
/// # Errors
/// Returns an error if all retry attempts fail or the payload exceeds `max_bytes`.
pub async fn download_sync_payload_to_file<F>(
    client: &reqwest::Client,
    url: &str,
    cookie_header: Option<&str>,
    dest_path: &Path,
    max_bytes: u64,
    on_progress: F,
) -> Result<u64>
where
    F: FnMut(u64, Option<u64>),
{
    Ok(download_sync_payload_to_file_detailed(
        client,
        url,
        cookie_header,
        dest_path,
        max_bytes,
        on_progress,
    )
    .await?
    .bytes)
}

/// Download a bounded Sync V2 payload (meta or message batch) with per-chunk `read_timeout`,
/// safe redirects, and automatic retries, avoiding `Session::http`'s 35-second total cap.
///
/// # Errors
/// Returns an error if all attempts fail, HTTP returns a non-success status, or the payload
/// exceeds `max_bytes`.
pub async fn download_sync_bytes_with_retry(
    s: &Session,
    url: &str,
    max_bytes: usize,
    stage_label: &str,
) -> Result<Vec<u8>> {
    let client = s
        .build_download_client(DOWNLOAD_CONNECT_TIMEOUT, DOWNLOAD_READ_TIMEOUT)
        .with_context(|| format!("không khởi tạo được HTTP client tải {stage_label}"))?;
    let cookie = trusted_cookie_header(s, url);
    let mut use_cookie = cookie.is_some();
    let mut tried_without_cookie = false;
    let mut cookie_fallback_from_400 = false;
    let mut next_wait_secs: Option<u64> = None;
    let mut last_err = String::new();

    for attempt in 1..=MAX_V2_DOWNLOAD_ATTEMPTS {
        if crate::history_sync::PHONE_SYNC_CANCEL.load(Ordering::Relaxed) {
            anyhow::bail!("đã hủy tải {stage_label} theo yêu cầu người dùng");
        }
        if attempt > 1 {
            let wait_secs = next_wait_secs
                .take()
                .unwrap_or_else(|| 1u64 << (attempt - 2));
            if wait_secs > 0 {
                tokio::time::sleep(Duration::from_secs(wait_secs)).await;
            }
            if crate::history_sync::PHONE_SYNC_CANCEL.load(Ordering::Relaxed) {
                anyhow::bail!("đã hủy tải {stage_label} theo yêu cầu người dùng");
            }
        }
        let active_cookie = if use_cookie { cookie.as_deref() } else { None };
        let mut resp = match send_get_with_safe_redirects(&client, url, active_cookie, None).await {
            Ok(r) => r,
            Err(RedirectSendError::Fatal(err)) => return Err(err),
            Err(RedirectSendError::Transient(detail)) => {
                last_err = detail;
                crate::logger::log_sync(&format!(
                    "V2 {stage_label} send error attempt={attempt}/{MAX_V2_DOWNLOAD_ATTEMPTS} err={last_err}"
                ));
                continue;
            }
        };
        let status = resp.status();
        if !status.is_success() {
            let msg = format!("HTTP {status}");
            if status == StatusCode::REQUEST_TIMEOUT
                || status == StatusCode::TOO_MANY_REQUESTS
                || status.is_server_error()
            {
                if status == StatusCode::TOO_MANY_REQUESTS
                    || status == StatusCode::SERVICE_UNAVAILABLE
                {
                    next_wait_secs = parse_retry_after_secs(resp.headers());
                }
                last_err = msg;
                continue;
            }
            if matches!(
                status,
                StatusCode::BAD_REQUEST | StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
            ) && use_cookie
                && !tried_without_cookie
            {
                use_cookie = false;
                tried_without_cookie = true;
                cookie_fallback_from_400 = status == StatusCode::BAD_REQUEST;
                next_wait_secs = Some(0);
                last_err = msg;
                continue;
            }
            if cookie_fallback_from_400
                && !use_cookie
                && matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN)
            {
                use_cookie = true;
                cookie_fallback_from_400 = false;
                last_err = msg;
                continue;
            }
            if is_retryable_status(status) {
                last_err = msg;
                continue;
            }
            anyhow::bail!("tải {stage_label} thất bại: {msg}");
        }
        let expected_len = resp.content_length();
        if expected_len.is_some_and(|n| n > max_bytes as u64) {
            anyhow::bail!("{stage_label} vượt quá giới hạn dung lượng ({max_bytes} bytes)");
        }
        let mut out = Vec::with_capacity(
            expected_len
                .and_then(|n| usize::try_from(n).ok())
                .map_or(0, |n| n.min(max_bytes)),
        );
        let mut chunk_err = None;
        loop {
            if crate::history_sync::PHONE_SYNC_CANCEL.load(Ordering::Relaxed) {
                anyhow::bail!("đã hủy tải {stage_label} theo yêu cầu người dùng");
            }
            match resp.chunk().await {
                Ok(Some(chunk)) => {
                    if out.len().saturating_add(chunk.len()) > max_bytes {
                        anyhow::bail!(
                            "{stage_label} vượt quá giới hạn dung lượng ({max_bytes} bytes)"
                        );
                    }
                    out.extend_from_slice(&chunk);
                    crate::history_sync::touch_mobile_sync_activity();
                }
                Ok(None) => break,
                Err(e) => {
                    chunk_err = Some(format_reqwest_err(e));
                    break;
                }
            }
        }
        if let Some(err_detail) = chunk_err {
            last_err = err_detail;
            crate::logger::log_sync(&format!(
                "V2 {stage_label} body error attempt={attempt}/{MAX_V2_DOWNLOAD_ATTEMPTS} got={} err={last_err}",
                out.len()
            ));
            continue;
        }
        if expected_len.is_some_and(|n| out.len() as u64 != n) {
            last_err = format!(
                "dữ liệu {stage_label} bị cắt sớm ({}/{} bytes)",
                out.len(),
                expected_len.unwrap_or(0)
            );
            continue;
        }
        return Ok(out);
    }

    anyhow::bail!(
        "tải {stage_label} thất bại sau {MAX_V2_DOWNLOAD_ATTEMPTS} lần thử: {last_err}"
    )
}

/// Parse a sanitized `ZDB4.0` TOC filename into `(file_fid, file_gid, is_group)`.
/// Supports `<fid>.db`, `group_<gid>.db`, `g<gid>.db`, `3_<my>_<fid>.db`, and `4_<my>_<gid>.db`.
pub(crate) fn parse_v1_thread_filename(safe_name: &str) -> (Option<i64>, Option<i64>, bool) {
    let trimmed = safe_name.trim_end_matches('\0').trim();
    let Some(stem) = trimmed.strip_suffix(".db").or_else(|| trimmed.strip_suffix(".DB")) else {
        return (None, None, false);
    };
    if let Some(gid_str) = stem.strip_prefix("group_") {
        if let Ok(gid) = gid_str.parse::<i64>() {
            if gid > 0 {
                return (None, Some(gid), true);
            }
        }
        return (None, None, true);
    }
    if let Some(gid_str) = stem.strip_prefix('g').or_else(|| stem.strip_prefix('G')) {
        if !gid_str.is_empty() && gid_str.bytes().all(|b| b.is_ascii_digit()) {
            if let Ok(gid) = gid_str.parse::<i64>() {
                if gid > 0 {
                    return (None, Some(gid), true);
                }
            }
        }
    }
    if let Some(rest) = stem.strip_prefix("3_") {
        if let Some((_, fid_str)) = rest.rsplit_once('_') {
            if let Ok(fid) = fid_str.parse::<i64>() {
                if fid > 0 {
                    return (Some(fid), None, false);
                }
            }
        }
    }
    if let Some(rest) = stem.strip_prefix("4_") {
        if let Some((_, gid_str)) = rest.rsplit_once('_') {
            if let Ok(gid) = gid_str.parse::<i64>() {
                if gid > 0 {
                    return (None, Some(gid), true);
                }
            }
        }
    }
    if !stem.is_empty() && stem.bytes().all(|b| b.is_ascii_digit()) {
        if let Ok(fid) = stem.parse::<i64>() {
            if fid > 0 {
                return (Some(fid), None, false);
            }
        }
    }
    (None, None, false)
}

/// Streaming writer that splits XZ/LZMA-decompressed `ZDB4.0` stream bytes directly into per-thread
/// SQLite files on disk without buffering the full decompressed payload in RAM.
struct TocSplittingWriter<'a> {
    temp_dir: &'a Path,
    toc: &'a [(String, usize)],
    max_total_bytes: u64,
    total_written: u64,
    entry_idx: usize,
    entry_written: usize,
    active_file: Option<BufWriter<File>>,
    extracted: Vec<ExtractedV1Db>,
}

impl<'a> TocSplittingWriter<'a> {
    fn new(temp_dir: &'a Path, toc: &'a [(String, usize)], max_total_bytes: u64) -> Self {
        Self {
            temp_dir,
            toc,
            max_total_bytes,
            total_written: 0,
            entry_idx: 0,
            entry_written: 0,
            active_file: None,
            extracted: Vec::new(),
        }
    }

    fn all_entries_complete(&self) -> bool {
        let mut idx = self.entry_idx;
        while idx < self.toc.len() && self.toc[idx].1 == 0 {
            idx += 1;
        }
        idx >= self.toc.len()
    }

    fn finish_active_file(&mut self) -> std::io::Result<()> {
        if let Some(mut writer) = self.active_file.take() {
            writer.flush()?;
        }
        Ok(())
    }

    fn open_current_entry_if_needed(&mut self) -> std::io::Result<()> {
        while self.entry_idx < self.toc.len() && self.toc[self.entry_idx].1 == 0 {
            self.entry_idx += 1;
            self.entry_written = 0;
        }
        if self.entry_idx >= self.toc.len() || self.active_file.is_some() {
            return Ok(());
        }
        let (ref name, _) = self.toc[self.entry_idx];
        if name.is_empty() {
            return Ok(());
        }
        let dest = self.temp_dir.join(format!("entry_{}.db", self.entry_idx));
        let file = open_private_download_file(&dest, false).map_err(std::io::Error::other)?;
        let (file_fid, file_gid, is_group) = parse_v1_thread_filename(name);
        self.extracted.push(ExtractedV1Db {
            toc_name: name.clone(),
            path: dest,
            file_fid,
            file_gid,
            is_group,
        });
        self.active_file = Some(BufWriter::with_capacity(64 * 1024, file));
        Ok(())
    }

    fn into_extracted(mut self) -> std::io::Result<Vec<ExtractedV1Db>> {
        self.finish_active_file()?;
        Ok(self.extracted)
    }
}

impl Write for TocSplittingWriter<'_> {
    fn write(&mut self, mut buf: &[u8]) -> std::io::Result<usize> {
        let orig_len = buf.len();
        let next_total = self.total_written.saturating_add(orig_len as u64);
        if next_total > self.max_total_bytes {
            return Err(std::io::Error::other(format!(
                "dữ liệu giải nén gói đồng bộ vượt giới hạn an toàn ({} bytes)",
                self.max_total_bytes
            )));
        }
        self.total_written = next_total;

        while !buf.is_empty() && self.entry_idx < self.toc.len() {
            self.open_current_entry_if_needed()?;
            if self.entry_idx >= self.toc.len() {
                break;
            }
            let entry_size = self.toc[self.entry_idx].1;
            let remaining = entry_size.saturating_sub(self.entry_written);
            let take = remaining.min(buf.len());
            if let Some(writer) = self.active_file.as_mut() {
                writer.write_all(&buf[..take])?;
            }
            self.entry_written += take;
            buf = &buf[take..];
            if self.entry_written >= entry_size {
                self.finish_active_file()?;
                self.entry_idx += 1;
                self.entry_written = 0;
            }
        }
        Ok(orig_len)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        if let Some(writer) = self.active_file.as_mut() {
            writer.flush()?;
        }
        Ok(())
    }
}

/// Compute standard IEEE CRC-32 using `flate2::Crc` for XZ 12-byte stream footer validation.
fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = flate2::Crc::new();
    crc.update(bytes);
    crc.sum()
}

/// Scan up to [`TOC_TO_XZ_SCAN_LIMIT`] bytes starting at `toc_end` for an XZ stream header.
fn locate_xz_start_near(file: &mut File, toc_end: u64, file_len: u64) -> Result<Option<u64>> {
    let scan_len = file_len
        .saturating_sub(toc_end)
        .min(TOC_TO_XZ_SCAN_LIMIT + XZ_HEADER_MAGIC.len() as u64) as usize;
    if scan_len < XZ_HEADER_MAGIC.len() {
        return Ok(None);
    }
    file.seek(SeekFrom::Start(toc_end))?;
    let mut buf = vec![0u8; scan_len];
    file.read_exact(&mut buf)?;
    Ok(buf
        .windows(XZ_HEADER_MAGIC.len())
        .position(|w| w == XZ_HEADER_MAGIC)
        .map(|off| toc_end + off as u64))
}

/// Locate the exact end offset (relative to `xz_start`) of the XZ stream inside `decrypted_file`,
/// matching 4-byte XZ alignment, `StreamFlags`, `"YZ"` magic, and 4-byte IEEE CRC-32 of the
/// 12-byte XZ footer across a 64 KiB (widened to 256 KiB if needed) tail window.
pub(crate) fn find_xz_stream_len(file: &mut File, xz_start: u64, file_len: u64) -> Result<u64> {
    let available = file_len.saturating_sub(xz_start);
    if available < 32 {
        anyhow::bail!("luồng XZ trong gói đồng bộ quá ngắn ({available} bytes)");
    }
    file.seek(SeekFrom::Start(xz_start))?;
    let mut header = [0u8; 12];
    file.read_exact(&mut header)
        .context("không đọc được phần đầu luồng XZ")?;
    if &header[..6] != XZ_HEADER_MAGIC {
        anyhow::bail!("không tìm thấy chữ ký XZ hợp lệ sau bảng mục lục ZDB4.0");
    }
    let stream_flags = [header[6], header[7]];

    let mut fallback_yz: Option<u64> = None;
    for max_window in [64 * 1024u64, 256 * 1024u64] {
        let tail_window = available.min(max_window) as usize;
        let tail_start = file_len - tail_window as u64;
        file.seek(SeekFrom::Start(tail_start))?;
        let mut tail = vec![0u8; tail_window];
        file.read_exact(&mut tail)
            .context("không đọc được phần cuối luồng XZ")?;

        for end in (2..=tail.len()).rev() {
            if &tail[end - 2..end] != b"YZ" {
                continue;
            }
            let abs_end = tail_start + end as u64;
            if abs_end < xz_start + 32 {
                break;
            }
            let rel_len = abs_end - xz_start;
            if fallback_yz.is_none() {
                fallback_yz = Some(rel_len);
            }
            if end >= 12
                && rel_len % 4 == 0
                && tail[end - 4..end - 2] == stream_flags
            {
                let stored_crc = u32::from_le_bytes([
                    tail[end - 12],
                    tail[end - 11],
                    tail[end - 10],
                    tail[end - 9],
                ]);
                if crc32_ieee(&tail[end - 8..end - 2]) == stored_crc {
                    return Ok(rel_len);
                }
            }
        }
        if tail_window as u64 >= available {
            break;
        }
    }

    Ok(fallback_yz.unwrap_or(available))
}

/// Derive a 32-byte AES-256 key from backup key text using Zalo PC `DbCross::deriveAes256Key`:
/// first 32 ASCII bytes, ASCII lowercase `'a'..='z'` uppercased, zero-padded if shorter.
pub(crate) fn derive_aes256_key_from_text(key_text: &str) -> [u8; 32] {
    let mut key = [0u8; 32];
    for (dst, &b) in key.iter_mut().zip(key_text.as_bytes().iter()) {
        *dst = b.to_ascii_uppercase();
    }
    key
}

/// Format raw key bytes as uppercase ASCII hex text (`db_format != 0`).
fn hex_upper_string(raw_key: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(raw_key.len().saturating_mul(2));
    for &b in raw_key {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

/// Build the deduplicated, priority-ordered AES-256 key candidates matching Zalo PC's
/// `db_format` key encoding rules (`hex` for `db_format != 0`, `base64` for `db_format == 0`),
/// plus direct ASCII and raw 32-byte fallbacks.
pub(crate) fn candidate_v1_aes_keys(
    raw_key: &[u8],
    db_format: Option<i64>,
) -> Vec<(&'static str, [u8; 32])> {
    if raw_key.is_empty() {
        return Vec::new();
    }
    let hex_key = derive_aes256_key_from_text(&hex_upper_string(raw_key));
    let b64_text = base64::engine::general_purpose::STANDARD.encode(raw_key);
    let b64_key = derive_aes256_key_from_text(&b64_text);

    let mut out: Vec<(&'static str, [u8; 32])> = Vec::with_capacity(4);
    let mut push_unique = |label: &'static str, candidate: [u8; 32]| {
        if !out.iter().any(|(_, existing)| existing == &candidate) {
            out.push((label, candidate));
        }
    };

    if db_format == Some(0) {
        push_unique("base64", b64_key);
        push_unique("hex", hex_key);
    } else {
        push_unique("hex", hex_key);
        push_unique("base64", b64_key);
    }

    if raw_key.len() >= 16 && raw_key.iter().all(|b| b.is_ascii_graphic()) {
        if let Ok(as_str) = std::str::from_utf8(raw_key) {
            push_unique("ascii", derive_aes256_key_from_text(as_str));
        }
    }

    if raw_key.len() == 32 {
        let mut raw32 = [0u8; 32];
        raw32.copy_from_slice(raw_key);
        push_unique("raw32", raw32);
    }

    out
}

/// Matched ciphertext framing and AES key discovered during the 64-byte header probe.
struct MatchedZdb4Layout {
    key_label: &'static str,
    key_32: [u8; 32],
    start_offset: u64,
    aligned_len: u64,
}

/// Probe `(key_candidate, start_offset in [0, 4])` against the first 64 ciphertext bytes to locate
/// the exact 6-byte `b"ZDB4.0"` magic without decrypting the whole file up front.
fn probe_zdb4_layout(
    crypt_path: &Path,
    crypt_len: u64,
    raw_key: &[u8],
    db_format: Option<i64>,
) -> Result<Option<MatchedZdb4Layout>> {
    type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;
    let iv_zero = [0u8; 16];
    let candidates = candidate_v1_aes_keys(raw_key, db_format);
    if candidates.is_empty() {
        return Ok(None);
    }
    let mut file = File::open(crypt_path).context("không mở được tệp gói đồng bộ để kiểm tra")?;
    let mut probe_buf = [0u8; 64];

    for (key_label, key_32) in candidates {
        for start_offset in [0u64, 4u64] {
            let avail = crypt_len.saturating_sub(start_offset);
            let aligned_len = avail - (avail % 16);
            if aligned_len < 16 {
                continue;
            }
            let probe_len = aligned_len.min(64) as usize;
            file.seek(SeekFrom::Start(start_offset))?;
            file.read_exact(&mut probe_buf[..probe_len])?;
            let dec = Aes256CbcDec::new(&key_32.into(), &iv_zero.into());
            if dec
                .decrypt_padded_mut::<cipher::block_padding::NoPadding>(&mut probe_buf[..probe_len])
                .is_ok()
                && probe_len >= ZDB4_MAGIC.len()
                && &probe_buf[..ZDB4_MAGIC.len()] == ZDB4_MAGIC
            {
                return Ok(Some(MatchedZdb4Layout {
                    key_label,
                    key_32,
                    start_offset,
                    aligned_len,
                }));
            }
        }
    }
    Ok(None)
}

/// Stream-decrypt starting at `layout.start_offset` from `crypt_path` into `decrypted_path` using
/// 64 KiB chunks (either resetting IV to zero per chunk or chaining IV continuously across chunks),
/// passing through any trailing `len % 16` unencrypted remainder bytes on unpadded containers.
fn stream_decrypt_zdb4_to_file(
    crypt_path: &Path,
    decrypted_path: &Path,
    layout: &MatchedZdb4Layout,
    continuous_cbc: bool,
) -> Result<u64> {
    type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;
    let mut src = File::open(crypt_path).context("không mở được tệp gói đồng bộ đã tải")?;
    src.seek(SeekFrom::Start(layout.start_offset))?;
    let mut reader = BufReader::with_capacity(AES_CHUNK_SIZE, src);
    let mut writer = BufWriter::with_capacity(
        AES_CHUNK_SIZE,
        open_private_download_file(decrypted_path, false)?,
    );

    let mut chunk = vec![0u8; AES_CHUNK_SIZE];
    let mut iv = [0u8; 16];
    let mut written = 0u64;

    loop {
        let mut filled = 0usize;
        while filled < AES_CHUNK_SIZE {
            let n = reader.read(&mut chunk[filled..])?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        if filled == 0 {
            break;
        }
        let aligned = filled - (filled % 16);
        if aligned > 0 {
            let next_iv = if continuous_cbc {
                let mut tail = [0u8; 16];
                tail.copy_from_slice(&chunk[aligned - 16..aligned]);
                tail
            } else {
                [0u8; 16]
            };
            let chunk_iv = if continuous_cbc { iv } else { [0u8; 16] };
            let dec = Aes256CbcDec::new(&layout.key_32.into(), &chunk_iv.into());
            dec.decrypt_padded_mut::<cipher::block_padding::NoPadding>(&mut chunk[..aligned])
                .map_err(|e| anyhow::anyhow!("giải mã AES-256-CBC thất bại: {e:?}"))?;
            iv = next_iv;
        }
        writer.write_all(&chunk[..filled])?;
        written = written.saturating_add(filled as u64);
    }
    writer.flush()?;
    Ok(written)
}

/// Return `true` when `path` begins with the 16-byte `SQLite format 3\0` header.
fn is_sqlite_header_file(path: &Path) -> bool {
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let mut hdr = [0u8; 16];
    f.read_exact(&mut hdr).is_ok() && &hdr == SQLITE_HEADER_MAGIC
}

/// Remove any extracted `entry_*.db` files from an unsuccessful unpack attempt before retrying.
fn clear_partial_extracted_entries(temp_dir: &Path) {
    let Ok(rd) = std::fs::read_dir(temp_dir) else {
        return;
    };
    for ent in rd.flatten() {
        let name = ent.file_name();
        let name_str = name.to_string_lossy();
        if name_str.starts_with("entry_") || name_str == "backup.db" {
            let _ = std::fs::remove_file(ent.path());
        }
    }
}

/// Infer a single-conversation thread identifier for a Layout B (`ZDB4.0` + direct XZ) SQLite
/// database when no TOC filename was present, using the optional container filename hint or a
/// unique positive `SenderId` inside `ChatContent`.
fn infer_layout_b_identity(
    db_path: &Path,
    name_hint: Option<&str>,
) -> Option<(String, Option<i64>, Option<i64>, bool)> {
    if let Some(hint) = name_hint {
        let cleaned = hint
            .trim()
            .strip_suffix(".crypt")
            .unwrap_or(hint.trim());
        let (fid, gid, is_group) = parse_v1_thread_filename(cleaned);
        if fid.is_some() || gid.is_some() {
            return Some((cleaned.to_string(), fid, gid, is_group));
        }
    }
    let conn = open_temp_v1_sqlite(db_path).ok()?;
    let sender_col = detect_sender_column(&conn)?;
    let query = format!("SELECT DISTINCT {sender_col} FROM ChatContent WHERE {sender_col} > 0 LIMIT 2");
    let mut stmt = conn.prepare(&query).ok()?;
    let senders: Vec<i64> = stmt
        .query_map([], |row| Ok(extract_i64(row.get_ref(0)?)))
        .ok()?
        .flatten()
        .flatten()
        .filter(|&id| id > 0)
        .collect();
    if senders.len() == 1 {
        let sid = senders[0];
        return Some((format!("{sid}.db"), Some(sid), None, false));
    }
    None
}

/// Parse an already-decrypted `ZDB4.0` file (Layout A multi-file TOC + XZ/LZMA or Layout B direct
/// stream) and extract valid SQLite conversation databases under `temp_dir`.
fn unpack_decrypted_zdb4(
    decrypted_path: &Path,
    dec_len: u64,
    temp_dir: &Path,
    name_hint: Option<&str>,
) -> Result<UnpackedZdb4> {
    let mut dec_file =
        File::open(decrypted_path).context("không mở được tệp ZDB4.0 đã giải mã")?;

    let mut hdr = [0u8; 18];
    dec_file
        .read_exact(&mut hdr)
        .context("phần đầu gói ZDB4.0 bị cắt cụt")?;
    if &hdr[..ZDB4_MAGIC.len()] != ZDB4_MAGIC {
        anyhow::bail!("gói đồng bộ không đúng định dạng ZDB4.0 (sai khóa hoặc dữ liệu hỏng)");
    }

    for direct_off in [6usize, 7usize] {
        if hdr[direct_off..].starts_with(XZ_HEADER_MAGIC) {
            let xz_start = direct_off as u64;
            let xz_len = find_xz_stream_len(&mut dec_file, xz_start, dec_len)?;
            dec_file.seek(SeekFrom::Start(xz_start))?;
            let mut xz_reader = BufReader::with_capacity(64 * 1024, dec_file.take(xz_len));
            let single_toc = vec![("backup.db".to_string(), MAX_V1_DECOMPRESSED_BYTES as usize)];
            let mut splitter =
                TocSplittingWriter::new(temp_dir, &single_toc, MAX_V1_DECOMPRESSED_BYTES);
            lzma_rs::xz_decompress(&mut xz_reader, &mut splitter)
                .context("giải nén luồng XZ trực tiếp (Layout B) thất bại")?;
            splitter
                .finish_active_file()
                .context("lỗi xả dữ liệu tệp SQLite từ luồng XZ trực tiếp (Layout B)")?;
            let Some(mut first) = splitter.extracted.into_iter().next() else {
                anyhow::bail!("gói ZDB4.0 trực tiếp (Layout B) không chứa dữ liệu tệp nào");
            };
            if !is_sqlite_header_file(&first.path) {
                let _ = std::fs::remove_file(&first.path);
                anyhow::bail!("tệp giải nén từ gói ZDB4.0 trực tiếp (Layout B) không phải SQLite hợp lệ");
            }
            let mut file_fids = Vec::new();
            let mut gids = Vec::new();
            if let Some((toc_name, fid, gid, is_group)) =
                infer_layout_b_identity(&first.path, name_hint)
            {
                first.toc_name = toc_name;
                first.file_fid = fid;
                first.file_gid = gid;
                first.is_group = is_group;
                if let Some(f) = fid {
                    file_fids.push(f);
                }
                if let Some(g) = gid {
                    gids.push(g);
                }
            }
            return collect_unpacked_manifest(vec![first], file_fids, gids);
        }
    }

    let n_files = u32::from_be_bytes(hdr[14..18].try_into()?) as usize;
    if n_files > MAX_TOC_FILES {
        anyhow::bail!("số lượng tệp trong gói đồng bộ bất thường ({n_files})");
    }

    let mut toc: Vec<(String, usize)> = Vec::with_capacity(n_files.min(1024));
    let mut file_fids: Vec<i64> = Vec::new();
    let mut gids: Vec<i64> = Vec::new();
    let mut declared_total: u64 = 0;
    let mut declared_db_files = false;
    let mut u32_buf = [0u8; 4];

    for _ in 0..n_files {
        dec_file
            .read_exact(&mut u32_buf)
            .context("mục lục ZDB4.0 bị cắt cụt khi đọc độ dài tên tệp")?;
        let name_len = u32::from_be_bytes(u32_buf) as usize;
        if name_len > MAX_TOC_NAME_LEN {
            anyhow::bail!("tên tệp trong mục lục ZDB4.0 quá dài ({name_len} bytes)");
        }
        let mut name_bytes = vec![0u8; name_len];
        dec_file
            .read_exact(&mut name_bytes)
            .context("mục lục ZDB4.0 bị cắt cụt khi đọc tên tệp")?;
        dec_file
            .read_exact(&mut u32_buf)
            .context("mục lục ZDB4.0 bị cắt cụt khi đọc kích thước tệp")?;
        let size = u32::from_be_bytes(u32_buf) as usize;
        declared_total = declared_total.saturating_add(size as u64);
        if declared_total > MAX_V1_DECOMPRESSED_BYTES {
            anyhow::bail!(
                "tổng dung lượng khai báo trong mục lục ZDB4.0 vượt giới hạn an toàn ({declared_total} bytes)"
            );
        }

        let raw_name = String::from_utf8_lossy(&name_bytes);
        let trimmed_raw = raw_name.trim_end_matches('\0');
        let safe_name = trimmed_raw
            .rsplit(['/', '\\'])
            .next()
            .map(str::trim)
            .filter(|n| !n.is_empty() && *n != "." && *n != "..")
            .unwrap_or("")
            .to_string();

        if !safe_name.is_empty() {
            if safe_name.to_ascii_lowercase().ends_with(".db") {
                declared_db_files = true;
            }
            let (fid_opt, gid_opt, _) = parse_v1_thread_filename(&safe_name);
            if let Some(fid) = fid_opt {
                if !file_fids.contains(&fid) {
                    file_fids.push(fid);
                }
            }
            if let Some(gid) = gid_opt {
                if !gids.contains(&gid) {
                    gids.push(gid);
                }
            }
        }
        toc.push((safe_name, size));
    }

    let toc_end = dec_file.stream_position()?;
    if toc_end >= dec_len {
        anyhow::bail!("mục lục ZDB4.0 vượt quá kích thước gói");
    }

    let mut splitter = TocSplittingWriter::new(temp_dir, &toc, MAX_V1_DECOMPRESSED_BYTES);
    if let Some(xz_start) = locate_xz_start_near(&mut dec_file, toc_end, dec_len)? {
        let xz_len = find_xz_stream_len(&mut dec_file, xz_start, dec_len)?;
        dec_file.seek(SeekFrom::Start(xz_start))?;
        let mut xz_reader = BufReader::with_capacity(64 * 1024, dec_file.take(xz_len));
        if let Err(err) = lzma_rs::xz_decompress(&mut xz_reader, &mut splitter) {
            if !splitter.all_entries_complete() {
                return Err(err).context("giải nén luồng XZ gói đồng bộ thất bại");
            }
            crate::logger::log_sync(
                "V1 XZ trailing bytes ignored after all TOC entries completed",
            );
        }
    } else {
        dec_file.seek(SeekFrom::Start(toc_end))?;
        let mut lzma_reader = BufReader::with_capacity(64 * 1024, dec_file);
        let opts = lzma_rs::decompress::Options {
            unpacked_size: lzma_rs::decompress::UnpackedSize::ReadHeaderButUseProvided(Some(
                declared_total,
            )),
            memlimit: Some(256 * 1024 * 1024),
            allow_incomplete: false,
        };
        if let Err(err) =
            lzma_rs::lzma_decompress_with_options(&mut lzma_reader, &mut splitter, &opts)
        {
            if !splitter.all_entries_complete() {
                return Err(err).context("giải nén luồng LZMA gói đồng bộ thất bại");
            }
            crate::logger::log_sync(
                "V1 LZMA trailing bytes ignored after all TOC entries completed",
            );
        }
    }

    let extracted_raw = splitter
        .into_extracted()
        .context("lỗi ghi các tệp hội thoại SQLite từ gói đồng bộ")?;

    let mut valid_files = Vec::with_capacity(extracted_raw.len());
    for entry in extracted_raw {
        if is_sqlite_header_file(&entry.path) {
            valid_files.push(entry);
        } else {
            let _ = std::fs::remove_file(&entry.path);
        }
    }

    if declared_db_files && valid_files.is_empty() {
        anyhow::bail!("các tệp .db giải nén từ gói ZDB4.0 không hợp lệ (không phải SQLite)");
    }

    collect_unpacked_manifest(valid_files, file_fids, gids)
}

/// Scan extracted SQLite files (opened WAL-safely in RW mode on our private temp copy) to collect
/// all distinct positive `SenderId` values requiring `/api/znoise` resolution.
fn collect_unpacked_manifest(
    files: Vec<ExtractedV1Db>,
    file_fids: Vec<i64>,
    gids: Vec<i64>,
) -> Result<UnpackedZdb4> {
    let mut seen_fids: HashSet<i64> = file_fids.iter().copied().collect();
    let mut all_fids: Vec<i64> = file_fids.clone();

    for entry in &files {
        let Ok(conn) = open_temp_v1_sqlite(&entry.path) else {
            continue;
        };
        let Some(sender_col) = detect_sender_column(&conn) else {
            continue;
        };
        let query = format!("SELECT DISTINCT {sender_col} FROM ChatContent");
        let Ok(mut stmt) = conn.prepare(&query) else {
            continue;
        };
        let Ok(rows) = stmt.query_map([], |row| Ok(extract_i64(row.get_ref(0)?))) else {
            continue;
        };
        for sid in rows.flatten().flatten() {
            if sid > 0 && seen_fids.insert(sid) {
                all_fids.push(sid);
            }
        }
    }

    Ok(UnpackedZdb4 {
        files,
        all_fids,
        file_fids,
        gids,
    })
}

/// Open an extracted disposable temp SQLite database in read-write mode so phone SQLite files
/// saved with WAL header bytes (`0x02, 0x02`) open cleanly without companion `-wal`/`-shm` files.
fn open_temp_v1_sqlite(path: &Path) -> rusqlite::Result<Connection> {
    Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .or_else(|_| {
        Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
    })
}

/// Inspect `PRAGMA table_info(ChatContent)` and return the exact sender column name if present.
fn detect_sender_column(conn: &Connection) -> Option<&'static str> {
    let cols = chat_content_columns(conn);
    ["SenderId", "FromId", "FromUid"]
        .into_iter()
        .find(|cand| cols.iter().any(|c| c.eq_ignore_ascii_case(cand)))
}

/// Return the column names of `ChatContent` (empty when the table does not exist).
fn chat_content_columns(conn: &Connection) -> Vec<String> {
    let Ok(mut stmt) = conn.prepare("PRAGMA table_info(ChatContent)") else {
        return Vec::new();
    };
    let Ok(rows) = stmt.query_map([], |row| row.get::<_, String>(1)) else {
        return Vec::new();
    };
    rows.flatten().collect()
}

/// Build a schema-tolerant `SELECT` query against `ChatContent` using whichever known column
/// aliases exist in this Android backup database.
fn build_chat_content_select(conn: &Connection) -> Option<String> {
    let cols = chat_content_columns(conn);
    if cols.is_empty() {
        return None;
    }
    let pick = |candidates: &[&str]| -> String {
        candidates
            .iter()
            .find_map(|cand| cols.iter().find(|c| c.eq_ignore_ascii_case(cand)))
            .cloned()
            .unwrap_or_else(|| "NULL".to_string())
    };
    let sender = pick(&["SenderId", "FromId", "FromUid"]);
    let cli_id = pick(&["CliMsgId", "cliMsgId"]);
    let glb_id = pick(&["GlbMsgId", "GlobalMsgId", "MsgId"]);
    let status = pick(&["MsgStatus"]);
    let msg_type = pick(&["MsgType"]);
    let ts = pick(&["TimeStamp", "Ts"]);
    let content = pick(&["MsgContent", "Message"]);
    let bin_net = pick(&["BinNet"]);

    let order_clause = if ts != "NULL" {
        format!(" ORDER BY {ts} ASC")
    } else {
        String::new()
    };
    Some(format!(
        "SELECT {sender}, {cli_id}, {glb_id}, {status}, {msg_type}, {ts}, {content}, {bin_net} FROM ChatContent{order_clause}"
    ))
}

/// Stream-decrypt `crypt_path` (probing `db_format` key derivations and `[0, 4]` byte framing for
/// the 6-byte `b"ZDB4.0"` magic, with 64 KiB reset-IV default and continuous CBC fallback), unpack
/// the XZ/LZMA container into per-conversation SQLite files under `temp_dir`, and collect IDs.
///
/// # Errors
/// Returns an error if the AES key is empty, no `(key, offset)` layout produces `ZDB4.0`,
/// decompression fails, or decompressed output exceeds the safety limit.
pub fn decrypt_and_unpack_zdb4_with_format(
    crypt_path: &Path,
    raw_key: &[u8],
    temp_dir: &Path,
    db_format: Option<i64>,
) -> Result<UnpackedZdb4> {
    decrypt_and_unpack_zdb4_inner(crypt_path, raw_key, temp_dir, db_format, None)
}

/// Internal implementation supporting an optional container filename hint for Layout B containers.
fn decrypt_and_unpack_zdb4_inner(
    crypt_path: &Path,
    raw_key: &[u8],
    temp_dir: &Path,
    db_format: Option<i64>,
    name_hint: Option<&str>,
) -> Result<UnpackedZdb4> {
    if raw_key.is_empty() {
        anyhow::bail!("khóa AES giải mã từ RSA trống");
    }
    let crypt_len = std::fs::metadata(crypt_path)
        .context("không đọc được kích thước tệp gói đồng bộ")?
        .len();
    if crypt_len < 32 {
        anyhow::bail!("tệp gói đồng bộ quá nhỏ ({crypt_len} bytes)");
    }

    let layout = match probe_zdb4_layout(crypt_path, crypt_len, raw_key, db_format)? {
        Some(matched) => matched,
        None => {
            let raw_kind = classify_raw_download_head(crypt_path, "");
            crate::logger::log_sync(&format!(
                "V1 ZDB4 magic mismatch: crypt_len={crypt_len} mod16={} db_format={db_format:?} raw_key_len={} raw_kind={raw_kind}",
                crypt_len % 16,
                raw_key.len()
            ));
            anyhow::bail!(
                "gói đồng bộ không đúng định dạng ZDB4.0 (sai khóa hoặc dữ liệu hỏng; size={crypt_len}, mod16={}, fmt={db_format:?}, key_len={}, kind={raw_kind})",
                crypt_len % 16,
                raw_key.len()
            );
        }
    };

    crate::logger::log_sync(&format!(
        "V1 ZDB4 layout matched: key_mode={} start_offset={} aligned_len={} crypt_len={}",
        layout.key_label, layout.start_offset, layout.aligned_len, crypt_len
    ));

    let decrypted_path = temp_dir.join("container.zdb4");
    let _decrypted_guard = TempFileCleanupGuard::new(decrypted_path.clone());
    let dec_len = stream_decrypt_zdb4_to_file(crypt_path, &decrypted_path, &layout, false)?;
    let first_attempt = unpack_decrypted_zdb4(&decrypted_path, dec_len, temp_dir, name_hint);

    let unpacked = match first_attempt {
        Ok(res) => res,
        Err(first_err) if layout.aligned_len > AES_CHUNK_SIZE as u64 => {
            crate::logger::log_sync(&format!(
                "V1 chunked-IV unpack failed ({first_err:#}); retrying with continuous AES-CBC"
            ));
            clear_partial_extracted_entries(temp_dir);
            let dec_len_cont =
                stream_decrypt_zdb4_to_file(crypt_path, &decrypted_path, &layout, true)?;
            match unpack_decrypted_zdb4(&decrypted_path, dec_len_cont, temp_dir, name_hint) {
                Ok(res) => res,
                Err(cont_err) => {
                    let _ = std::fs::remove_file(crypt_path);
                    anyhow::bail!("{first_err:#} (thử lại CBC liên tục: {cont_err:#})");
                }
            }
        }
        Err(first_err) => {
            let _ = std::fs::remove_file(crypt_path);
            return Err(first_err);
        }
    };

    let _ = std::fs::remove_file(crypt_path);
    Ok(unpacked)
}

/// Backward-compatible wrapper calling [`decrypt_and_unpack_zdb4_with_format`] with `db_format = None`.
///
/// # Errors
/// Returns an error if decryption, TOC parsing, or XZ/LZMA extraction fails.
pub fn decrypt_and_unpack_zdb4(
    crypt_path: &Path,
    raw_key: &[u8],
    temp_dir: &Path,
) -> Result<UnpackedZdb4> {
    decrypt_and_unpack_zdb4_with_format(crypt_path, raw_key, temp_dir, None)
}

/// Extract a signed 64-bit integer tolerantly from SQLite `Integer`, numeric `Text`, or `Real`.
fn extract_i64(val: ValueRef<'_>) -> Option<i64> {
    match val {
        ValueRef::Integer(n) => Some(n),
        ValueRef::Text(bytes) => std::str::from_utf8(bytes).ok()?.trim().parse::<i64>().ok(),
        ValueRef::Real(f) if f.is_finite() => Some(f as i64),
        _ => None,
    }
}

/// Extract an optional UTF-8 string tolerantly from SQLite `Text`, `Blob`, or `Integer`.
fn extract_opt_string(val: ValueRef<'_>) -> Option<String> {
    match val {
        ValueRef::Null => None,
        ValueRef::Text(bytes) => Some(String::from_utf8_lossy(bytes).into_owned()),
        ValueRef::Blob(bytes) => Some(String::from_utf8_lossy(bytes).into_owned()),
        ValueRef::Integer(n) => Some(n.to_string()),
        ValueRef::Real(f) if f.is_finite() => Some(f.to_string()),
        ValueRef::Real(_) => None,
    }
}

/// Extract optional raw bytes from SQLite `Blob` or `Text`.
fn extract_opt_bytes(val: ValueRef<'_>) -> Option<Vec<u8>> {
    match val {
        ValueRef::Blob(b) => Some(b.to_vec()),
        ValueRef::Text(t) => Some(t.to_vec()),
        _ => None,
    }
}

/// Extract a non-sentinel Zalo thread or user ID from a `/api/znoise` JSON element.
fn parse_znoise_id(val: &serde_json::Value) -> Option<String> {
    let raw = if let Some(s) = val.as_str() {
        s.trim().to_string()
    } else if let Some(n) = val.as_i64() {
        n.to_string()
    } else if let Some(n) = val.as_u64() {
        n.to_string()
    } else {
        return None;
    };
    if raw.is_empty() || raw == "0" || raw == "-1" {
        None
    } else {
        Some(raw)
    }
}

/// Score a flat `[tag: u32][len: u32][value]` `BinNet` TLV box for a given endianness.
fn score_tlv(buf: &[u8], little: bool) -> Option<i64> {
    let mut off = 0usize;
    let mut score = 0i64;
    let mut entries = 0usize;
    while off + 8 <= buf.len() {
        let tag = if little {
            u32::from_le_bytes(buf[off..off + 4].try_into().ok()?)
        } else {
            u32::from_be_bytes(buf[off..off + 4].try_into().ok()?)
        };
        let len = if little {
            u32::from_le_bytes(buf[off + 4..off + 8].try_into().ok()?) as usize
        } else {
            u32::from_be_bytes(buf[off + 4..off + 8].try_into().ok()?) as usize
        };
        off += 8;
        if len > buf.len().saturating_sub(off) {
            return None;
        }
        off += len;
        entries += 1;
        if (0x05..=0x0b).contains(&tag) {
            score += 6;
        } else if (0x28..=0x37).contains(&tag)
            || (0x40..=0x44).contains(&tag)
            || (0x50..=0x5a).contains(&tag)
            || (0x65..=0x68).contains(&tag)
        {
            score += 4;
        } else if tag <= 0x80 {
            score += 1;
        } else if tag > 0x10000 {
            score -= 3;
        }
    }
    if entries == 0 || buf.len().saturating_sub(off) > 8 {
        return None;
    }
    Some(score)
}

/// Collect `(tag, value_slice)` entries from a validated `BinNet` TLV buffer.
fn parse_tlv_entries(buf: &[u8]) -> Vec<(u32, &[u8])> {
    let little = match (score_tlv(buf, true), score_tlv(buf, false)) {
        (None, None) => return Vec::new(),
        (Some(_), None) => true,
        (None, Some(_)) => false,
        (Some(le), Some(be)) => le > be,
    };
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 8 <= buf.len() {
        let Ok(t_arr) = buf[off..off + 4].try_into() else {
            break;
        };
        let Ok(l_arr) = buf[off + 4..off + 8].try_into() else {
            break;
        };
        let tag = if little {
            u32::from_le_bytes(t_arr)
        } else {
            u32::from_be_bytes(t_arr)
        };
        let len = if little {
            u32::from_le_bytes(l_arr) as usize
        } else {
            u32::from_be_bytes(l_arr) as usize
        };
        off += 8;
        if len > buf.len().saturating_sub(off) {
            break;
        }
        out.push((tag, &buf[off..off + len]));
        off += len;
    }
    out
}

/// Decode a UTF-8 printable TLV string field (stripping trailing NUL bytes).
fn decode_tlv_utf8(bytes: &[u8]) -> Option<String> {
    let mut end = bytes.len();
    while end > 0 && bytes[end - 1] == 0 {
        end -= 1;
    }
    let slice = &bytes[..end];
    if slice.is_empty() || slice.contains(&0) {
        return None;
    }
    let s = std::str::from_utf8(slice).ok()?.trim();
    if s.is_empty() {
        None
    } else {
        Some(crate::text_normalize::to_nfc(s).into_owned())
    }
}

/// Extract fallback text or link metadata from a `ChatContent.BinNet` TLV blob when `MsgContent`
/// is empty (supporting top-level `0x0B` text and nested `0x06` attachment `title`/`href`/`desc`).
fn extract_binnet_fallback(bin_net: &[u8]) -> Option<(Option<&'static str>, String)> {
    let top = parse_tlv_entries(bin_net);
    if top.is_empty() {
        return None;
    }
    for &(tag, val) in &top {
        if tag == 0x0b {
            if let Some(txt) = decode_tlv_utf8(val) {
                return Some((None, txt));
            }
        }
    }
    for &(tag, val) in &top {
        if tag == 0x06 {
            let nested = parse_tlv_entries(val);
            let mut title = None;
            let mut href = None;
            let mut desc = None;
            for &(ntag, nval) in &nested {
                match ntag {
                    0x2f => title = title.or_else(|| decode_tlv_utf8(nval)),
                    0x30 => href = href.or_else(|| decode_tlv_utf8(nval)),
                    0x32 => desc = desc.or_else(|| decode_tlv_utf8(nval)),
                    _ => {}
                }
            }
            match (title, href, desc) {
                (Some(t), Some(u), _) if u.starts_with("http://") || u.starts_with("https://") => {
                    return Some((Some("chat.link"), format!("{t} ({u})")));
                }
                (None, Some(u), _) if u.starts_with("http://") || u.starts_with("https://") => {
                    return Some((Some("chat.link"), u));
                }
                (Some(t), _, _) => return Some((None, t)),
                (_, _, Some(d)) => return Some((None, d)),
                _ => {}
            }
        }
    }
    None
}

/// Return `true` when a mobile `MsgType` code is an internal non-chat control record to skip.
fn is_skipped_v1_msg_type(msg_type_num: i64) -> bool {
    matches!(msg_type_num, 21 | 29 | 32 | 33 | 34 | 35 | 45 | 51 | 52)
}

/// Map a V1 `ChatContent.MsgType` archive code and optional `BinNet` payload into `(msg_type, text)`.
fn classify_v1_message(
    msg_type_num: i64,
    raw_text: &str,
    bin_net: Option<&[u8]>,
) -> (String, String) {
    let mut text = crate::text_normalize::to_nfc(raw_text.trim()).into_owned();
    let mut msg_type = MessageKind::archive_wire_name(msg_type_num)
        .unwrap_or(match msg_type_num {
            26 => "group.poll",
            36 => "chat.undo",
            _ => "webchat",
        })
        .to_string();

    if text.is_empty() {
        if let Some(bn) = bin_net {
            let s_latin = String::from_utf8_lossy(bn);
            if let Some(pos) = s_latin.find("maps.app.goo.gl") {
                msg_type = "chat.link".to_string();
                let sub = &s_latin[pos..];
                let end_url = sub.find(['"', '}', '\\', ' ']).unwrap_or(sub.len());
                let url = format!("https://{}", &sub[..end_url]);
                text = format!(
                    "Tôi đang trên đường tới. Bạn có thể xem tiến độ đi đường và thời gian đến của tôi trên Maps: {url}"
                );
            } else if let Some((override_type, tlv_text)) = extract_binnet_fallback(bn) {
                if let Some(t) = override_type {
                    if msg_type == "webchat" || msg_type == "chat.recommended" {
                        msg_type = t.to_string();
                    }
                }
                text = tlv_text;
            }
        }
    }

    if text.is_empty() {
        let kind = MessageKind::from_archive_code(msg_type_num);
        text = match kind {
            MessageKind::Photo => "[Hình ảnh]".to_string(),
            MessageKind::Video => "[Video]".to_string(),
            MessageKind::Voice => "[Tin nhắn thoại]".to_string(),
            MessageKind::Sticker => "[Nhãn dán]".to_string(),
            MessageKind::File => "[Tệp đính kèm]".to_string(),
            MessageKind::Gif => "[GIF]".to_string(),
            MessageKind::Location => "[Vị trí]".to_string(),
            MessageKind::Link | MessageKind::Contact => {
                if msg_type_num == 12 {
                    msg_type = "chat.link".to_string();
                    "[Liên kết]".to_string()
                } else {
                    "[Danh thiếp]".to_string()
                }
            }
            MessageKind::Recall => "[Tin nhắn đã thu hồi]".to_string(),
            _ if msg_type_num == 36 => "[Tin nhắn đã thu hồi]".to_string(),
            _ if msg_type_num == 26 => "[Bình chọn]".to_string(),
            _ => String::new(),
        };
    }

    (msg_type, text)
}

/// Query `/api/znoise` via the session's `profile` domain first (Zalo PC primary path) and fall
/// back to `POST {ZWID}/api/znoise` on failure.
async fn fetch_znoise_batch(
    s: &Session,
    f_slice: &[i64],
    g_slice: &[i64],
) -> Result<serde_json::Value> {
    let noise_body = json!({ "fids": f_slice, "gids": g_slice });
    let enc_params = s
        .encoded_params(&noise_body)
        .context("mã hóa tham số /api/znoise thất bại")?;

    if !s.domains.profile.is_empty() {
        let profile_url = format!(
            "{}/api/znoise?{}&params={enc_params}",
            s.domains.profile.trim_end_matches('/'),
            s.common_params()
        );
        if let Ok(resp) = s.get(&profile_url).await {
            let dec = s.maybe_decrypt(resp, s.session_key_bytes()).await;
            let ec = dec
                .get("error_code")
                .and_then(serde_json::Value::as_i64)
                .unwrap_or(0);
            let data = dec.get("data").unwrap_or(&dec);
            let has_arrays = data.get("fids").and_then(serde_json::Value::as_array).is_some()
                || data.get("gids").and_then(serde_json::Value::as_array).is_some();
            if ec == 0 && has_arrays {
                return Ok(dec);
            }
        }
    }

    let znoise_url = format!("{}/api/znoise?{}", crate::endpoints::ZWID, s.common_params());
    let mut last_err = None;
    for attempt in 1..=2 {
        match s
            .post_form(&znoise_url, format!("params={enc_params}"))
            .await
        {
            Ok(resp) => {
                let dec = s.maybe_decrypt(resp, s.session_key_bytes()).await;
                let expect_entries = !f_slice.is_empty() || !g_slice.is_empty();
                match validate_znoise_response(&dec, expect_entries) {
                    Ok(()) => return Ok(dec),
                    Err(e) => {
                        last_err = Some(e);
                        if attempt == 1 {
                            tokio::time::sleep(Duration::from_millis(600)).await;
                        }
                    }
                }
            }
            Err(e) => {
                last_err = Some(e);
                if attempt == 1 {
                    tokio::time::sleep(Duration::from_millis(600)).await;
                }
            }
        }
    }
    let err = last_err.unwrap_or_else(|| anyhow::anyhow!("không có phản hồi /api/znoise"));
    Err(err).context("tra cứu mã hội thoại (/api/znoise) thất bại")
}

/// Validate a decoded `/api/znoise` response payload before resolving conversation IDs.
///
/// Rejects non-zero `error_code` values and responses missing both `fids` and `gids`
/// arrays when the request asked for one or more IDs, preventing silent 200-thread gaps.
pub fn validate_znoise_response(dec: &serde_json::Value, expect_entries: bool) -> Result<()> {
    let ec = dec
        .get("error_code")
        .and_then(serde_json::Value::as_i64)
        .unwrap_or(0);
    if ec != 0 {
        let msg = dec
            .get("error_message")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("unknown");
        anyhow::bail!("POST /api/znoise trả lỗi error_code={ec}: {msg}");
    }
    let data = dec.get("data").unwrap_or(dec);
    let has_arrays = data
        .get("fids")
        .and_then(serde_json::Value::as_array)
        .is_some()
        || data
            .get("gids")
            .and_then(serde_json::Value::as_array)
            .is_some();
    if expect_entries && !has_arrays {
        anyhow::bail!("POST /api/znoise thiếu danh sách fids/gids");
    }
    Ok(())
}

/// Resolve numeric friend and group IDs from unpacked V1 databases via `/api/znoise`,
/// mapping every TOC filename (`<fid>.db`, `group_<gid>.db`, `g<gid>.db`, `3_*`, `4_*`) cleanly.
async fn resolve_znoise_ids(
    s: &Session,
    unpacked: &UnpackedZdb4,
    own_plain_uid: Option<i64>,
) -> Result<(HashMap<i64, String>, HashMap<String, String>)> {
    let mut fid_to_uid: HashMap<i64, String> = HashMap::new();
    let mut gid_to_thread: HashMap<i64, String> = HashMap::new();
    let mut id_map: HashMap<String, String> = HashMap::new();

    let my_uid = s.login.as_ref().map(|l| l.uin.trim().to_string()).unwrap_or_default();
    let send2me_id = s
        .login
        .as_ref()
        .map(|l| l.send2me_id.trim().to_string())
        .unwrap_or_default();
    if let Some(me_plain) = own_plain_uid {
        if !my_uid.is_empty() {
            fid_to_uid.insert(me_plain, my_uid.clone());
        }
    }

    let fid_chunks: Vec<&[i64]> = if unpacked.all_fids.is_empty() {
        Vec::new()
    } else {
        unpacked.all_fids.chunks(200).collect()
    };
    let gid_chunks: Vec<&[i64]> = if unpacked.gids.is_empty() {
        Vec::new()
    } else {
        unpacked.gids.chunks(200).collect()
    };
    let n_calls = fid_chunks.len().max(gid_chunks.len());

    for i in 0..n_calls {
        let f_slice = fid_chunks.get(i).copied().unwrap_or(&[]);
        let g_slice = gid_chunks.get(i).copied().unwrap_or(&[]);
        let dec = fetch_znoise_batch(s, f_slice, g_slice).await?;
        let data = dec.get("data").unwrap_or(&dec);
        if let Some(arr) = data.get("fids").and_then(|v| v.as_array()) {
            for (fid, val) in f_slice.iter().zip(arr.iter()) {
                if let Some(tid_raw) = parse_znoise_id(val) {
                    if let Some((canonical, _)) = canonicalize_thread_id(&tid_raw, Some(false)) {
                        fid_to_uid.insert(*fid, canonical);
                    }
                }
            }
        }
        if let Some(arr) = data.get("gids").and_then(|v| v.as_array()) {
            for (gid, val) in g_slice.iter().zip(arr.iter()) {
                if let Some(tid_raw) = parse_znoise_id(val) {
                    let stripped = tid_raw
                        .strip_prefix("group_")
                        .or_else(|| tid_raw.strip_prefix('g'))
                        .unwrap_or(&tid_raw);
                    if let Some((canonical, _)) = canonicalize_thread_id(stripped, Some(true)) {
                        gid_to_thread.insert(*gid, canonical);
                    }
                }
            }
        }
    }

    for entry in &unpacked.files {
        if entry.is_group {
            if let Some(gid) = entry.file_gid {
                if let Some(tid) = gid_to_thread.get(&gid) {
                    id_map.insert(entry.toc_name.clone(), tid.clone());
                }
            }
        } else if let Some(fid) = entry.file_fid {
            if own_plain_uid == Some(fid) {
                let target = if !send2me_id.is_empty() {
                    send2me_id.clone()
                } else {
                    my_uid.clone()
                };
                if !target.is_empty() {
                    id_map.insert(entry.toc_name.clone(), target);
                }
            } else if let Some(uid) = fid_to_uid.get(&fid) {
                id_map.insert(entry.toc_name.clone(), uid.clone());
            }
        }
    }

    if !unpacked.files.is_empty() && id_map.is_empty() {
        anyhow::bail!(
            "tra cứu /api/znoise không ánh xạ được hội thoại nào ({} tệp trong gói đồng bộ)",
            unpacked.files.len()
        );
    }

    Ok((fid_to_uid, id_map))
}

/// Ingest all extracted V1 `ChatContent` SQLite files inside one atomic SQLite transaction using
/// strict `INSERT OR IGNORE` (`insert_imported_message`) and `upsert_thread` (preserving existing
/// reactions, edits, vanish settings, and read-points).
///
/// # Errors
/// Returns an error if the target account database cannot be opened or the transaction fails.
pub fn ingest_v1_chat_databases(
    store: &mut MessageStore,
    files: &[ExtractedV1Db],
    ctx: &V1IngestContext,
) -> Result<V1IngestSummary> {
    let my_name_nfc = crate::text_normalize::to_nfc(&ctx.my_name).into_owned();
    let mut summary = V1IngestSummary::default();
    let mut seen_threads: HashSet<String> = HashSet::new();

    store.in_transaction(|store| {
        for entry in files {
            let Some(thread_id) = ctx.id_map.get(&entry.toc_name).cloned() else {
                continue;
            };
            if thread_id.is_empty() {
                continue;
            }
            let Ok(conn) = open_temp_v1_sqlite(&entry.path) else {
                continue;
            };

            let Some(sql) = build_chat_content_select(&conn) else {
                let tables: Vec<String> = conn
                    .prepare("SELECT name FROM sqlite_master WHERE type='table'")
                    .ok()
                    .and_then(|mut s| {
                        s.query_map([], |r| r.get::<_, String>(0))
                            .ok()
                            .map(|it| it.flatten().collect())
                    })
                    .unwrap_or_default();
                crate::logger::log_sync(&format!(
                    "V1 db missing ChatContent (tables={})",
                    tables.join(",")
                ));
                continue;
            };

            let Ok(mut stmt) = conn.prepare(&sql) else {
                continue;
            };

            let Ok(rows) = stmt.query_map([], |row| {
                Ok((
                    extract_i64(row.get_ref(0)?).unwrap_or(0),
                    extract_i64(row.get_ref(1)?).unwrap_or(0),
                    extract_i64(row.get_ref(2)?).unwrap_or(0),
                    extract_i64(row.get_ref(3)?),
                    extract_i64(row.get_ref(4)?).unwrap_or(0),
                    extract_i64(row.get_ref(5)?).unwrap_or(0),
                    extract_opt_string(row.get_ref(6)?),
                    extract_opt_bytes(row.get_ref(7)?),
                ))
            }) else {
                continue;
            };

            let mut max_ts: i64 = 0;
            let mut row_idx: usize = 0;

            for r in rows.flatten() {
                let (
                    sender_id_num,
                    cli_msg_id,
                    glb_msg_id,
                    msg_status_opt,
                    msg_type_num,
                    raw_ts,
                    content_opt,
                    bin_net_opt,
                ) = r;
                if msg_status_opt.is_some_and(|st| st <= 0) {
                    continue;
                }
                if is_skipped_v1_msg_type(msg_type_num) {
                    continue;
                }
                let ts = if raw_ts > 0 && raw_ts < 100_000_000_000 {
                    raw_ts.saturating_mul(1000)
                } else {
                    raw_ts
                };
                if ts > max_ts {
                    max_ts = ts;
                }

                let mapped_sender = ctx.fid_to_uid.get(&sender_id_num);
                let is_outgoing = sender_id_num == 0
                    || ctx.own_plain_uid.is_some_and(|me| sender_id_num == me)
                    || mapped_sender
                        .is_some_and(|u| !ctx.my_uid.is_empty() && u == &ctx.my_uid)
                    || (!entry.is_group
                        && entry
                            .file_fid
                            .is_some_and(|f| sender_id_num > 0 && sender_id_num != f));
                let sender_id = if is_outgoing {
                    ctx.my_uid.clone()
                } else if let Some(u) = mapped_sender {
                    u.clone()
                } else if !entry.is_group {
                    thread_id.clone()
                } else {
                    sender_id_num.to_string()
                };
                let sender_name = if is_outgoing {
                    my_name_nfc.clone()
                } else {
                    String::new()
                };

                let msg_id = if glb_msg_id > 0 {
                    glb_msg_id.to_string()
                } else if cli_msg_id > 0 {
                    cli_msg_id.to_string()
                } else {
                    format!("{thread_id}_{ts}_{sender_id}_{row_idx}")
                };
                row_idx += 1;

                let (msg_type, text) = classify_v1_message(
                    msg_type_num,
                    content_opt.as_deref().unwrap_or(""),
                    bin_net_opt.as_deref(),
                );

                let sm = StoredMessage {
                    msg_id,
                    thread_id: thread_id.clone(),
                    sender_id,
                    sender_name,
                    text,
                    msg_type,
                    ts,
                    is_outgoing,
                    raw_json: String::new(),
                };

                if store.insert_imported_message(&sm)? {
                    summary.messages_imported += 1;
                }
            }

            let short: String = thread_id.chars().take(8).collect();
            let st_thread = StoredThread {
                thread_id: thread_id.clone(),
                name: format!("Hội thoại {short}"),
                is_group: entry.is_group,
                last_ts: max_ts,
                vanish_duration_sec: 0,
                vanish_started_at_sec: 0,
                last_read_msg_id: String::new(),
            };
            store.upsert_thread(&st_thread)?;
            if seen_threads.insert(thread_id.clone()) {
                summary.discovered_threads.push((thread_id, entry.is_group));
            }
        }
        Ok(())
    })?;

    Ok(summary)
}

/// Download, decrypt, unpack, and non-destructively import a Mobile Sync V1 `.db.crypt` container
/// using full `syncmsg_info` metadata (`db_format`, `checksum`, `uid`, `file_size`, `public_key`).
///
/// # Errors
/// Returns a stage-annotated error chain if downloading, RSA/AES decryption, XZ/LZMA extraction,
/// `/api/znoise` mapping, or SQLite persistence fails.
pub async fn import_mobile_backup_container_v1_with_meta(
    s: &Session,
    url: &str,
    encrypted_key: &str,
    meta: &V1BackupMetadata,
) -> Result<usize> {
    if url.trim().is_empty() {
        anyhow::bail!("đường dẫn gói đồng bộ trống");
    }
    if meta.msg_total == Some(0) && meta.file_size == Some(0) {
        crate::logger::log_sync("V1 syncmsg_info reports empty backup (msg_total=0, file_size=0)");
        return Ok(0);
    }
    if encrypted_key.trim().is_empty() {
        anyhow::bail!("khóa mã hóa gói đồng bộ trống");
    }

    let admission_wipe = crate::account_manager::history_wipe_epoch();
    let uin = s.login.as_ref().map(|l| l.uin.clone()).unwrap_or_default();
    let my_name = s
        .login
        .as_ref()
        .map(|l| l.display_name.clone())
        .unwrap_or_else(|| "Tôi".into());

    let (priv_key, pub_key_b64) = match crate::history_sync::get_sync_keys() {
        Some(keys) => keys,
        None => {
            let uin_key = uin.clone();
            tokio::task::spawn_blocking(move || {
                crate::history_sync::generate_sync_public_key_for(&uin_key);
            })
            .await
            .context("lỗi nạp khóa RSA đồng bộ dự phòng")?;
            crate::history_sync::get_sync_keys()
                .ok_or_else(|| anyhow::anyhow!("không tìm thấy khoá RSA phiên đồng bộ hiện tại"))?
        }
    };

    let pub_key_match = if meta.public_key.trim().is_empty() {
        None
    } else {
        Some(ct_eq(
            meta.public_key.trim().as_bytes(),
            pub_key_b64.trim().as_bytes(),
        ))
    };
    if pub_key_match == Some(false) {
        crate::logger::log_sync(
            "V1 syncmsg_info public_key differs from active sync_rsa_identity key",
        );
    }

    let enc_bytes = base64::engine::general_purpose::STANDARD
        .decode(encrypted_key.trim())
        .context("giải mã base64 khóa gói đồng bộ thất bại")?;
    let raw_key = tokio::task::spawn_blocking(move || {
        priv_key
            .decrypt(Pkcs1v15Encrypt, &enc_bytes)
            .map_err(|e| anyhow::anyhow!("giải mã RSA khóa AES thất bại: {e}"))
    })
    .await
    .context("tác vụ giải mã RSA bị gián đoạn")??;
    if raw_key.is_empty() {
        anyhow::bail!("khóa AES giải mã từ RSA trống");
    }

    let temp_guard = SyncTempDirGuard::create("ctdozlite_sync_v1")?;
    let crypt_path = temp_guard.path().join("payload.db.crypt");

    let dl_client = s
        .build_download_client(DOWNLOAD_CONNECT_TIMEOUT, DOWNLOAD_READ_TIMEOUT)
        .context("không khởi tạo được kết nối tải gói đồng bộ")?;
    let cookie_hdr = trusted_cookie_header(s, url);

    let dl_info = download_sync_payload_to_file_detailed(
        &dl_client,
        url,
        cookie_hdr.as_deref(),
        &crypt_path,
        MAX_V1_ENCRYPTED_BYTES,
        |done, total| {
            let mb_done = done as f64 / (1024.0 * 1024.0);
            let status = match total {
                Some(t) if t > 0 => {
                    let mb_total = t as f64 / (1024.0 * 1024.0);
                    format!("📥 Đang tải gói đồng bộ từ điện thoại ({mb_done:.1} / {mb_total:.1} MB)…")
                }
                _ => format!("📥 Đang tải gói đồng bộ từ điện thoại ({mb_done:.1} MB)…"),
            };
            crate::history_sync::set_last_mobile_sync_status(Some(status));
        },
    )
    .await?;

    let raw_kind = classify_raw_download_head(&crypt_path, &dl_info.content_type);
    if matches!(raw_kind, "html" | "xml" | "json_error") {
        anyhow::bail!(
            "máy chủ trả về trang lỗi ({raw_kind}, content-type={}) thay vì tệp gói đồng bộ",
            if dl_info.content_type.is_empty() {
                "unknown"
            } else {
                &dl_info.content_type
            }
        );
    }

    let crypt_path_for_ck = crypt_path.clone();
    let expected_checksum = meta.checksum.clone();
    let checksum_ok = tokio::task::spawn_blocking(move || {
        verify_file_checksum(&crypt_path_for_ck, &expected_checksum)
    })
    .await
    .context("tác vụ kiểm tra checksum bị gián đoạn")??;

    crate::logger::log_sync(&format!(
        "V1 download OK bytes={} declared_size={:?} ct={} ce={} checksum_ok={checksum_ok:?} pub_key_match={pub_key_match:?} db_format={:?} raw_key_len={} raw_kind={raw_kind}",
        dl_info.bytes,
        meta.file_size,
        dl_info.content_type,
        dl_info.content_encoding,
        meta.db_format,
        raw_key.len()
    ));

    if checksum_ok == Some(false) {
        crate::logger::log_sync(
            "V1 downloaded file checksum mismatch against syncmsg_info; attempting decrypt anyway",
        );
    }

    crate::history_sync::set_last_mobile_sync_status(Some(
        "🔓 Đang giải mã và giải nén gói đồng bộ từ điện thoại…".to_string(),
    ));
    crate::history_sync::touch_mobile_sync_activity();

    let unpack_dir = temp_guard.path().to_path_buf();
    let db_format = meta.db_format;
    let file_name_hint = if meta.file_name.trim().is_empty() {
        None
    } else {
        Some(meta.file_name.clone())
    };
    let unpacked = tokio::task::spawn_blocking(move || {
        decrypt_and_unpack_zdb4_inner(
            &crypt_path,
            &raw_key,
            &unpack_dir,
            db_format,
            file_name_hint.as_deref(),
        )
    })
    .await
    .context("tác vụ giải mã và giải nén gói đồng bộ bị gián đoạn")??;

    crate::logger::log_sync(&format!(
        "V1 unpack OK files={} fids={} gids={}",
        unpacked.files.len(),
        unpacked.all_fids.len(),
        unpacked.gids.len()
    ));
    crate::history_sync::touch_mobile_sync_activity();

    let (fid_to_uid, id_map) = resolve_znoise_ids(s, &unpacked, meta.uid).await?;

    let db_path = crate::store::db_path_for_account(&uin);
    let uin_for_db = uin.clone();
    let files_for_db = unpacked.files;
    let ctx = V1IngestContext {
        my_uid: uin.clone(),
        my_name,
        own_plain_uid: meta.uid,
        fid_to_uid,
        id_map,
    };

    let summary = tokio::task::spawn_blocking(move || -> Result<V1IngestSummary> {
        let _wipe_lock = crate::account_manager::lock_history_wipe();
        if crate::account_manager::history_wipe_epoch() != admission_wipe
            || (!uin_for_db.is_empty() && uin_for_db != crate::account_manager::active_uin())
        {
            return Ok(V1IngestSummary::default());
        }
        let mut store = MessageStore::open(&db_path)
            .with_context(|| format!("không mở được cơ sở dữ liệu tài khoản {db_path}"))?;
        let summary = ingest_v1_chat_databases(&mut store, &files_for_db, &ctx)?;
        let mut cached_threads = crate::chat::load_threads_cache_for(&uin_for_db);
        for (tid, is_group) in &summary.discovered_threads {
            if !tid.is_empty() && !cached_threads.iter().any(|t| t.id == *tid) {
                let short: String = tid.chars().take(8).collect();
                cached_threads.push(Thread {
                    id: tid.clone(),
                    name: format!("Hội thoại {short}"),
                    is_group: *is_group,
                    ..Default::default()
                });
            }
        }
        let _ = store.hydrate_threads(&mut cached_threads, 50);
        crate::chat::save_threads_cache_for(&uin_for_db, &cached_threads);
        Ok(summary)
    })
    .await
    .context("tác vụ lưu dữ liệu đồng bộ V1 vào SQLite bị gián đoạn")??;

    drop(temp_guard);
    crate::history_sync::touch_mobile_sync_activity();

    if !crate::history_sync::PHONE_SYNC_V1_REQUESTED.load(Ordering::Acquire) {
        let _ = crate::chat::clean_sync(s, &pub_key_b64).await;
    }

    crate::logger::log_sync(&format!(
        "V1 ingest OK imported={} threads={}",
        summary.messages_imported,
        summary.discovered_threads.len()
    ));
    Ok(summary.messages_imported)
}

/// Backward-compatible entry point delegating to [`import_mobile_backup_container_v1_with_meta`]
/// with default empty [`V1BackupMetadata`].
///
/// # Errors
/// Returns a stage-annotated error chain if downloading, decrypting, unpacking, or ingest fails.
pub async fn import_mobile_backup_container_v1(
    s: &Session,
    url: &str,
    encrypted_key: &str,
) -> Result<usize> {
    import_mobile_backup_container_v1_with_meta(
        s,
        url,
        encrypted_key,
        &V1BackupMetadata::default(),
    )
    .await
}

//! Resilient streaming download, AES-256-CBC decryption, XZ/TOC extraction, and
//! transactional non-destructive SQLite ingestion for Mobile Sync V1 (`.db.crypt`) containers.

use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use aes::cipher::{BlockDecryptMut, KeyIvInit};
use anyhow::{Context, Result};
use base64::Engine;
use reqwest::StatusCode;
use rsa::Pkcs1v15Encrypt;
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OpenFlags};
use serde_json::json;

use crate::chat::Thread;
use crate::jsonl_import::canonicalize_thread_id;
use crate::message_model::MessageKind;
use crate::session::{is_trusted_zalo_download_host, Session};
use crate::store::{MessageStore, StoredMessage, StoredThread};

const DOWNLOAD_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const DOWNLOAD_READ_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_DOWNLOAD_ATTEMPTS: usize = 4;
const MAX_V2_DOWNLOAD_ATTEMPTS: usize = 3;
const MAX_V1_ENCRYPTED_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_V1_DECOMPRESSED_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const MAX_TOC_FILES: usize = 100_000;
const MAX_TOC_NAME_LEN: usize = 4096;
const AES_CHUNK_SIZE: usize = 65_536;
const DOWNLOAD_USER_AGENT: &str = "ZaloPC-win32-26.11.12";
const ZDB4_MAGIC: &[u8; 7] = b"ZDB4.0\0";
const XZ_HEADER_MAGIC: &[u8; 6] = b"\xFD7zXZ\0";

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

/// Extracted per-conversation SQLite database produced from a `ZDB4.0\0` mobile backup container.
#[derive(Debug, Clone)]
pub struct ExtractedV1Db {
    /// Original sanitized filename inside the `ZDB4.0\0` table of contents (e.g. `12345.db` or `group_99.db`).
    pub toc_name: String,
    /// Temporary file path on disk inside the active `SyncTempDirGuard`.
    pub path: PathBuf,
    /// Numeric friend ID parsed from `<fid>.db` when this file is a 1-1 conversation.
    pub file_fid: Option<i64>,
    /// True when the TOC filename starts with `group_`.
    pub is_group: bool,
}

/// Unpacked manifest returned from streaming AES-256-CBC decryption and XZ extraction.
#[derive(Debug)]
pub struct UnpackedZdb4 {
    /// Extracted SQLite files ready for `/api/znoise` lookup and database ingest.
    pub files: Vec<ExtractedV1Db>,
    /// All distinct positive `SenderId` and 1-1 `<fid>` values needing `/api/znoise` resolution.
    pub all_fids: Vec<i64>,
    /// Numeric friend IDs corresponding directly to `<fid>.db` conversation files.
    pub file_fids: Vec<i64>,
    /// Numeric group IDs corresponding to `group_<gid>.db` conversation files.
    pub gids: Vec<i64>,
}

/// Metadata required to map and persist messages from unpacked V1 SQLite databases.
#[derive(Debug, Clone)]
pub struct V1IngestContext {
    /// Authenticated user's Zalo UIN.
    pub my_uid: String,
    /// Authenticated user's display name for outgoing messages.
    pub my_name: String,
    /// Mapping from numeric `SenderId` / `<fid>` to Zalo user UID string.
    pub fid_to_uid: HashMap<i64, String>,
    /// Mapping from TOC filename (`<fid>.db` or `group_<gid>.db`) to canonical CTDOZLite `Thread.id`.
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

/// Build an optional `Cookie` header strictly for trusted Zalo/ZDN HTTPS download hosts.
pub(crate) fn trusted_cookie_header(s: &Session, url: &str) -> Option<String> {
    if !is_trusted_zalo_download_host(url) {
        return None;
    }
    let uin = s.login.as_ref().map(|l| l.uin.as_str()).unwrap_or_default();
    let sek = s.effective_zpw_sek().unwrap_or_default();
    if uin.is_empty() && sek.is_empty() {
        None
    } else {
        Some(format!("zpw_sek={sek}; zpw_uin={uin}"))
    }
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

/// Return `true` when an HTTP status code represents a transient failure worth retrying.
fn is_retryable_status(status: StatusCode) -> bool {
    status == StatusCode::REQUEST_TIMEOUT
        || status == StatusCode::TOO_MANY_REQUESTS
        || status.is_server_error()
}

/// Stream a potentially large sync payload to `dest_path` using chunked reads, per-chunk
/// `read_timeout` (no short 35-second total cap), HTTP `Range` resume, and `Content-Length` checks.
///
/// # Errors
/// Returns an error with the full underlying transport/HTTP cause chain if all attempts fail
/// or if the payload exceeds `max_bytes`.
pub async fn download_sync_payload_to_file<F>(
    client: &reqwest::Client,
    url: &str,
    cookie_header: Option<&str>,
    dest_path: &Path,
    max_bytes: u64,
    mut on_progress: F,
) -> Result<u64>
where
    F: FnMut(u64, Option<u64>),
{
    let mut downloaded: u64 = 0;
    let mut expected_total: Option<u64> = None;
    let mut last_err = String::new();

    for attempt in 1..=MAX_DOWNLOAD_ATTEMPTS {
        if crate::history_sync::PHONE_SYNC_CANCEL.load(Ordering::Relaxed) {
            anyhow::bail!("đã hủy tải gói đồng bộ theo yêu cầu người dùng");
        }
        if attempt > 1 {
            let backoff_secs = 1u64 << (attempt - 2).min(3);
            tokio::time::sleep(Duration::from_secs(backoff_secs)).await;
            if crate::history_sync::PHONE_SYNC_CANCEL.load(Ordering::Relaxed) {
                anyhow::bail!("đã hủy tải gói đồng bộ theo yêu cầu người dùng");
            }
        }

        let mut req = client.get(url).header("User-Agent", DOWNLOAD_USER_AGENT);
        if let Some(cookie) = cookie_header {
            req = req.header("Cookie", cookie);
        }
        let requested_resume = downloaded > 0;
        if requested_resume {
            req = req.header("Range", format!("bytes={downloaded}-"));
        }

        let mut resp = match req.send().await {
            Ok(r) => r,
            Err(e) => {
                let is_to = e.is_timeout();
                let detail = format_reqwest_err(e);
                crate::logger::log_sync(&format!(
                    "V1 download send error attempt={attempt}/{MAX_DOWNLOAD_ATTEMPTS} downloaded={downloaded} timeout={is_to} err={detail}"
                ));
                last_err = detail;
                continue;
            }
        };

        let status = resp.status();
        if status == StatusCode::RANGE_NOT_SATISFIABLE {
            if expected_total.is_some_and(|t| t > 0 && downloaded == t) {
                on_progress(downloaded, expected_total);
                return Ok(downloaded);
            }
            downloaded = 0;
            expected_total = None;
            last_err = format!("HTTP {status} khi tiếp tục tải (reset tải lại từ đầu)");
            continue;
        }

        if !status.is_success() {
            let msg = format!("HTTP {status}");
            if is_retryable_status(status) {
                crate::logger::log_sync(&format!(
                    "V1 download retryable status attempt={attempt}/{MAX_DOWNLOAD_ATTEMPTS} status={status}"
                ));
                last_err = msg;
                continue;
            }
            anyhow::bail!("máy chủ trả về {msg} khi tải gói đồng bộ");
        }

        let append_mode = if status == StatusCode::PARTIAL_CONTENT && requested_resume {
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

        let file = open_private_download_file(dest_path, append_mode)?;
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
                if downloaded > total {
                    downloaded = 0;
                    expected_total = None;
                }
                last_err = detail;
                continue;
            }
        }

        on_progress(downloaded, expected_total);
        return Ok(downloaded);
    }

    let expected_label = expected_total
        .map(|t| t.to_string())
        .unwrap_or_else(|| "?".to_string());
    anyhow::bail!(
        "tải gói đồng bộ thất bại sau {MAX_DOWNLOAD_ATTEMPTS} lần thử (đã nhận {downloaded}/{expected_label} bytes): {last_err}"
    )
}

/// Download a bounded Sync V2 payload (meta or message batch) with per-chunk `read_timeout`
/// and automatic retries, avoiding `Session::http`'s 35-second total request timeout.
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
    let mut last_err = String::new();

    for attempt in 1..=MAX_V2_DOWNLOAD_ATTEMPTS {
        if crate::history_sync::PHONE_SYNC_CANCEL.load(Ordering::Relaxed) {
            anyhow::bail!("đã hủy tải {stage_label} theo yêu cầu người dùng");
        }
        if attempt > 1 {
            tokio::time::sleep(Duration::from_secs(1u64 << (attempt - 2))).await;
            if crate::history_sync::PHONE_SYNC_CANCEL.load(Ordering::Relaxed) {
                anyhow::bail!("đã hủy tải {stage_label} theo yêu cầu người dùng");
            }
        }
        let mut req = client.get(url).header("User-Agent", DOWNLOAD_USER_AGENT);
        if let Some(ref c) = cookie {
            req = req.header("Cookie", c);
        }
        let mut resp = match req.send().await {
            Ok(r) => r,
            Err(e) => {
                last_err = format_reqwest_err(e);
                crate::logger::log_sync(&format!(
                    "V2 {stage_label} send error attempt={attempt}/{MAX_V2_DOWNLOAD_ATTEMPTS} err={last_err}"
                ));
                continue;
            }
        };
        let status = resp.status();
        if !status.is_success() {
            let msg = format!("HTTP {status}");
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

/// Streaming writer that splits XZ-decompressed `ZDB4.0\0` stream bytes directly into per-thread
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
        let stem = name.trim_end_matches(".db");
        let is_group = stem.starts_with("group_");
        let file_fid = if is_group {
            None
        } else {
            stem.parse::<i64>().ok()
        };
        self.extracted.push(ExtractedV1Db {
            toc_name: name.clone(),
            path: dest,
            file_fid,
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

/// Locate the exact end offset (relative to `xz_start`) of the XZ stream inside `decrypted_file`,
/// matching the 2-byte `StreamFlags`, trailing `b"YZ"` magic, and 4-byte IEEE CRC-32 of the
/// 12-byte XZ footer so decoy `b"YZ"` bytes in trailing AES block padding do not corrupt decoding.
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

    let tail_window = available.min(64 * 1024) as usize;
    let tail_start = file_len - tail_window as u64;
    file.seek(SeekFrom::Start(tail_start))?;
    let mut tail = vec![0u8; tail_window];
    file.read_exact(&mut tail)
        .context("không đọc được phần cuối luồng XZ")?;

    let mut fallback_yz: Option<u64> = None;
    for end in (2..=tail.len()).rev() {
        if &tail[end - 2..end] != b"YZ" {
            continue;
        }
        let abs_end = tail_start + end as u64;
        if abs_end < xz_start + 32 {
            break;
        }
        if fallback_yz.is_none() {
            fallback_yz = Some(abs_end - xz_start);
        }
        if end >= 12 && tail[end - 4..end - 2] == stream_flags {
            let stored_crc = u32::from_le_bytes([
                tail[end - 12],
                tail[end - 11],
                tail[end - 10],
                tail[end - 9],
            ]);
            if crc32_ieee(&tail[end - 8..end - 2]) == stored_crc {
                return Ok(abs_end - xz_start);
            }
        }
    }

    fallback_yz.ok_or_else(|| anyhow::anyhow!("không tìm thấy dấu kết thúc luồng XZ (YZ)"))
}

/// Derive the 32-byte ASCII uppercase-hex AES-256 key used by Zalo Mobile Sync V1 containers.
pub(crate) fn derive_v1_aes_key(raw_key: &[u8]) -> Result<[u8; 32]> {
    if raw_key.len() < 16 {
        anyhow::bail!(
            "khóa AES giải mã từ RSA quá ngắn ({} bytes, cần ít nhất 16 bytes)",
            raw_key.len()
        );
    }
    let mut key = [0u8; 32];
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for (i, &b) in raw_key.iter().take(16).enumerate() {
        key[i * 2] = HEX[(b >> 4) as usize];
        key[i * 2 + 1] = HEX[(b & 0x0F) as usize];
    }
    Ok(key)
}

/// Stream-decrypt `crypt_path` in 64 KiB AES-256-CBC chunks, parse `ZDB4.0\0` + TOC, stream-unpack
/// the XZ payload directly to per-conversation SQLite files under `temp_dir`, and collect all
/// numeric IDs needed for `/api/znoise` resolution.
///
/// # Errors
/// Returns an error if the AES key is malformed, the `ZDB4.0\0` magic/TOC/XZ stream is invalid,
/// or decompressed output exceeds the safety limit.
pub fn decrypt_and_unpack_zdb4(
    crypt_path: &Path,
    raw_key: &[u8],
    temp_dir: &Path,
) -> Result<UnpackedZdb4> {
    let key_32 = derive_v1_aes_key(raw_key)?;
    type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;
    let iv_zero = [0u8; 16];

    let crypt_len = std::fs::metadata(crypt_path)
        .context("không đọc được kích thước tệp gói đồng bộ")?
        .len();
    if crypt_len < 48 {
        anyhow::bail!("tệp gói đồng bộ quá nhỏ ({crypt_len} bytes)");
    }

    let decrypted_path = temp_dir.join("container.zdb4");
    {
        let mut reader = BufReader::with_capacity(
            AES_CHUNK_SIZE,
            File::open(crypt_path).context("không mở được tệp gói đồng bộ đã tải")?,
        );
        let mut writer = BufWriter::with_capacity(
            AES_CHUNK_SIZE,
            open_private_download_file(&decrypted_path, false)?,
        );
        let mut chunk = vec![0u8; AES_CHUNK_SIZE];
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
            let rem = filled % 16;
            let aligned_len = filled - rem;
            if aligned_len > 0 {
                let dec = Aes256CbcDec::new(&key_32.into(), &iv_zero.into());
                dec.decrypt_padded_mut::<cipher::block_padding::NoPadding>(&mut chunk[..aligned_len])
                    .map_err(|e| anyhow::anyhow!("giải mã AES-256-CBC thất bại: {e:?}"))?;
            }
            writer.write_all(&chunk[..filled])?;
        }
        writer.flush()?;
    }
    let _ = std::fs::remove_file(crypt_path);

    let dec_len = std::fs::metadata(&decrypted_path)?.len();
    let mut dec_file = File::open(&decrypted_path).context("không mở được tệp ZDB4.0 đã giải mã")?;

    let mut hdr = [0u8; 18];
    dec_file
        .read_exact(&mut hdr)
        .context("phần đầu gói ZDB4.0 bị cắt cụt")?;
    if &hdr[..7] != ZDB4_MAGIC {
        anyhow::bail!("gói đồng bộ không đúng định dạng ZDB4.0 (sai khóa hoặc dữ liệu hỏng)");
    }
    let n_files = u32::from_be_bytes(hdr[14..18].try_into()?) as usize;
    if n_files > MAX_TOC_FILES {
        anyhow::bail!("số lượng tệp trong gói đồng bộ bất thường ({n_files})");
    }

    let mut toc: Vec<(String, usize)> = Vec::with_capacity(n_files.min(1024));
    let mut file_fids: Vec<i64> = Vec::new();
    let mut gids: Vec<i64> = Vec::new();
    let mut u32_buf = [0u8; 4];

    for _ in 0..n_files {
        if dec_file.read_exact(&mut u32_buf).is_err() {
            break;
        }
        let name_len = u32::from_be_bytes(u32_buf) as usize;
        if name_len > MAX_TOC_NAME_LEN {
            anyhow::bail!("tên tệp trong mục lục ZDB4.0 quá dài ({name_len} bytes)");
        }
        let mut name_bytes = vec![0u8; name_len];
        if dec_file.read_exact(&mut name_bytes).is_err() {
            break;
        }
        if dec_file.read_exact(&mut u32_buf).is_err() {
            break;
        }
        let size = u32::from_be_bytes(u32_buf) as usize;
        let raw_name = String::from_utf8_lossy(&name_bytes);
        let safe_name = raw_name
            .rsplit(['/', '\\'])
            .next()
            .map(str::trim)
            .filter(|n| !n.is_empty() && *n != "." && *n != "..")
            .unwrap_or("")
            .to_string();

        if !safe_name.is_empty() {
            let stem = safe_name.trim_end_matches(".db");
            if let Some(gid_str) = stem.strip_prefix("group_") {
                if let Ok(gid) = gid_str.parse::<i64>() {
                    gids.push(gid);
                }
            } else if let Ok(fid) = stem.parse::<i64>() {
                file_fids.push(fid);
            }
        }
        toc.push((safe_name, size));
    }

    let toc_end = dec_file.stream_position()?;
    if toc_end >= dec_len {
        anyhow::bail!("mục lục ZDB4.0 vượt quá kích thước gói");
    }
    let xz_len = find_xz_stream_len(&mut dec_file, toc_end, dec_len)?;
    dec_file.seek(SeekFrom::Start(toc_end))?;

    let mut xz_reader = BufReader::with_capacity(64 * 1024, dec_file.take(xz_len));
    let mut splitter = TocSplittingWriter::new(temp_dir, &toc, MAX_V1_DECOMPRESSED_BYTES);
    lzma_rs::xz_decompress(&mut xz_reader, &mut splitter)
        .context("giải nén luồng XZ gói đồng bộ thất bại")?;
    let files = splitter
        .into_extracted()
        .context("lỗi ghi các tệp hội thoại SQLite từ gói đồng bộ")?;
    drop(xz_reader);
    let _ = std::fs::remove_file(&decrypted_path);

    let mut seen_fids: HashSet<i64> = file_fids.iter().copied().collect();
    let mut all_fids: Vec<i64> = file_fids.clone();
    for entry in &files {
        let Ok(conn) =
            Connection::open_with_flags(&entry.path, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX)
        else {
            continue;
        };
        let Ok(mut stmt) = conn.prepare("SELECT DISTINCT SenderId FROM ChatContent") else {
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

/// Map a V1 `ChatContent.MsgType` archive code and optional `BinNet` payload into `(msg_type, text)`.
fn classify_v1_message(
    msg_type_num: i64,
    raw_text: &str,
    bin_net: Option<&[u8]>,
) -> (String, String) {
    let mut text = crate::text_normalize::to_nfc(raw_text.trim()).into_owned();
    let mut msg_type = MessageKind::archive_wire_name(msg_type_num)
        .unwrap_or("webchat")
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
            _ => String::new(),
        };
    }

    (msg_type, text)
}

/// Resolve numeric friend and group IDs from unpacked V1 databases via `/api/znoise`.
async fn resolve_znoise_ids(
    s: &Session,
    unpacked: &UnpackedZdb4,
) -> Result<(HashMap<i64, String>, HashMap<String, String>)> {
    let mut fid_to_uid: HashMap<i64, String> = HashMap::new();
    let mut id_map: HashMap<String, String> = HashMap::new();
    let file_fid_set: HashSet<i64> = unpacked.file_fids.iter().copied().collect();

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
        let noise_body = json!({ "fids": f_slice, "gids": g_slice });
        let enc_params = s
            .encoded_params(&noise_body)
            .context("mã hóa tham số /api/znoise thất bại")?;
        let znoise_url = format!("{}/api/znoise?{}", crate::endpoints::ZWID, s.common_params());

        let mut resp_opt = None;
        let mut last_err = None;
        for attempt in 1..=2 {
            match s
                .post_form(&znoise_url, format!("params={enc_params}"))
                .await
            {
                Ok(resp) => {
                    resp_opt = Some(resp);
                    break;
                }
                Err(e) => {
                    last_err = Some(e);
                    if attempt == 1 {
                        tokio::time::sleep(Duration::from_millis(600)).await;
                    }
                }
            }
        }
        let resp = match resp_opt {
            Some(r) => r,
            None => {
                let err = last_err.unwrap_or_else(|| anyhow::anyhow!("không có phản hồi /api/znoise"));
                return Err(err).context("tra cứu mã hội thoại (/api/znoise) thất bại");
            }
        };

        let dec = s.maybe_decrypt(resp, s.session_key_bytes()).await;
        if let Some(data) = dec.get("data") {
            if let Some(arr) = data.get("fids").and_then(|v| v.as_array()) {
                for (fid, val) in f_slice.iter().zip(arr.iter()) {
                    if let Some(tid_raw) = parse_znoise_id(val) {
                        if let Some((canonical, _)) = canonicalize_thread_id(&tid_raw, Some(false)) {
                            fid_to_uid.insert(*fid, canonical.clone());
                            if file_fid_set.contains(fid) {
                                id_map.insert(format!("{fid}.db"), canonical);
                            }
                        }
                    }
                }
            }
            if let Some(arr) = data.get("gids").and_then(|v| v.as_array()) {
                for (gid, val) in g_slice.iter().zip(arr.iter()) {
                    if let Some(tid_raw) = parse_znoise_id(val) {
                        let stripped = tid_raw.strip_prefix("group_").unwrap_or(&tid_raw);
                        if let Some((canonical, _)) = canonicalize_thread_id(stripped, Some(true)) {
                            id_map.insert(format!("group_{gid}.db"), canonical);
                        }
                    }
                }
            }
        }
    }

    if (!unpacked.file_fids.is_empty() || !unpacked.gids.is_empty()) && id_map.is_empty() {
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
            let Ok(conn) = Connection::open_with_flags(
                &entry.path,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            ) else {
                continue;
            };

            let mut stmt = match conn.prepare(
                "SELECT SenderId, CliMsgId, GlbMsgId, MsgStatus, MsgType, TimeStamp, MsgContent, BinNet \
                 FROM ChatContent ORDER BY TimeStamp ASC",
            ) {
                Ok(st) => st,
                Err(_) => {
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
                }
            };

            let Ok(rows) = stmt.query_map([], |row| {
                Ok((
                    extract_i64(row.get_ref(0)?).unwrap_or(0),
                    extract_i64(row.get_ref(1)?).unwrap_or(0),
                    extract_i64(row.get_ref(2)?).unwrap_or(0),
                    extract_i64(row.get_ref(3)?).unwrap_or(0),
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
                    _status,
                    msg_type_num,
                    ts,
                    content_opt,
                    bin_net_opt,
                ) = r;
                if ts > max_ts {
                    max_ts = ts;
                }
                let mapped_sender = ctx.fid_to_uid.get(&sender_id_num);
                let is_outgoing = mapped_sender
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
/// into the active account's SQLite database (`accounts/<uin>_history.db`) and cache.
///
/// # Errors
/// Returns a stage-annotated error chain if downloading, RSA/AES decryption, XZ extraction,
/// `/api/znoise` mapping, or SQLite persistence fails.
pub async fn import_mobile_backup_container_v1(
    s: &Session,
    url: &str,
    encrypted_key: &str,
) -> Result<usize> {
    if url.trim().is_empty() {
        anyhow::bail!("đường dẫn gói đồng bộ trống");
    }
    if encrypted_key.trim().is_empty() {
        anyhow::bail!("khóa mã hóa gói đồng bộ trống");
    }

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
    let _ = derive_v1_aes_key(&raw_key)?;

    let temp_guard = SyncTempDirGuard::create("ctdozlite_sync_v1")?;
    let crypt_path = temp_guard.path().join("payload.db.crypt");

    let dl_client = s
        .build_download_client(DOWNLOAD_CONNECT_TIMEOUT, DOWNLOAD_READ_TIMEOUT)
        .context("không khởi tạo được kết nối tải gói đồng bộ")?;
    let cookie_hdr = trusted_cookie_header(s, url);

    let downloaded_bytes = download_sync_payload_to_file(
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

    crate::logger::log_sync(&format!("V1 download OK bytes={downloaded_bytes}"));
    crate::history_sync::set_last_mobile_sync_status(Some(
        "🔓 Đang giải mã và giải nén gói đồng bộ từ điện thoại…".to_string(),
    ));
    crate::history_sync::touch_mobile_sync_activity();

    let unpack_dir = temp_guard.path().to_path_buf();
    let unpacked = tokio::task::spawn_blocking(move || {
        decrypt_and_unpack_zdb4(&crypt_path, &raw_key, &unpack_dir)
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

    let (fid_to_uid, id_map) = resolve_znoise_ids(s, &unpacked).await?;

    let db_path = crate::store::db_path_for_account(&uin);
    let uin_for_db = uin.clone();
    let files_for_db = unpacked.files;
    let ctx = V1IngestContext {
        my_uid: uin.clone(),
        my_name,
        fid_to_uid,
        id_map,
    };

    let summary = tokio::task::spawn_blocking(move || -> Result<V1IngestSummary> {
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

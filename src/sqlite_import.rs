//! Read-only SQLite snapshot and plaintext database history importer.
//!
//! Safely reads CTDOZLite SQLite backups (`messages`/`threads` tables) and already-accessible
//! plaintext Zalo PC SQLite databases (`message` table + optional `Index.db`) via temporary
//! WAL/journal-preserving snapshots so original files are never modified. Encrypted or
//! nonstandard `.db` files are detected via 16-byte header inspection without loading gigabytes
//! into memory and reported with non-PII diagnostic counts.

use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::fs::File;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{bail, Context, Result};
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OpenFlags};
use serde_json::{Map, Value};

use crate::jsonl_import::{canonicalize_thread_id, internal_type_to_wire_name};
use crate::message_model::MessageKind;
use crate::store::{jxl_to_jpg_url, ImportReport, MessageStore, StoredMessage, StoredThread};
use crate::text_normalize::to_nfc;

const SQLITE_HEADER_MAGIC: &[u8; 16] = b"SQLite format 3\0";

static SNAPSHOT_SEQ: AtomicU64 = AtomicU64::new(0);

/// Classification of the first 16 bytes of a `.db` file without reading the full file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DbHeaderKind {
    StandardSqlite,
    Nonstandard,
    TooSmall,
    ReadError,
}

/// Non-PII aggregate diagnostic counters for scanned `.db` files.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NativeScanStats {
    pub total_db: usize,
    pub standard_sqlite: usize,
    pub nonstandard_encrypted: usize,
    pub too_small: usize,
    pub read_errors: usize,
    pub auxiliary_skipped: usize,
}

struct TempDirCleanup(PathBuf);

impl Drop for TempDirCleanup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Read-only isolated temporary copy of a SQLite database and its WAL/journal sidecars.
///
/// Rust drops struct fields in declaration order without a custom `Drop` on the parent struct,
/// guaranteeing `conn` closes all OS handles before `_temp_dir` removes the directory on Windows.
pub struct SqliteReadSnapshot {
    pub conn: Connection,
    _temp_dir: TempDirCleanup,
}

impl SqliteReadSnapshot {
    /// Copy a standard SQLite `src_db` and any sibling `-wal` or `-journal` files into an
    /// exclusively created temporary directory and open the snapshot in query-only mode without
    /// ever modifying `src_db`.
    ///
    /// # Errors
    /// Returns an error if `src_db` does not carry a standard SQLite header, if copying fails,
    /// or if SQLite cannot open the copied snapshot.
    pub fn open(src_db: &Path) -> Result<Self> {
        if inspect_db_header(src_db) != DbHeaderKind::StandardSqlite {
            bail!("Tệp không có header SQLite chuẩn (không thể mở bản sao đọc tạm).");
        }

        let temp_dir = create_exclusive_temp_dir()?;
        let cleanup = TempDirCleanup(temp_dir.clone());

        let dst_db = temp_dir.join("snapshot.db");
        std::fs::copy(src_db, &dst_db)
            .with_context(|| "Không thể sao chép tệp cơ sở dữ liệu sang thư mục tạm")?;
        clear_readonly_attr(&dst_db);

        let mut has_wal = false;
        let mut has_journal = false;
        for suffix in ["-wal", "-journal"] {
            let sidecar_src = append_os_suffix(src_db, suffix);
            if sidecar_src.is_file() {
                let sidecar_dst = append_os_suffix(&dst_db, suffix);
                std::fs::copy(&sidecar_src, &sidecar_dst).with_context(|| {
                    format!("Không thể sao chép tệp phụ {suffix} của cơ sở dữ liệu")
                })?;
                clear_readonly_attr(&sidecar_dst);
                if suffix == "-wal" {
                    has_wal = true;
                } else if suffix == "-journal" {
                    has_journal = true;
                }
            }
        }

        let open_flags = if has_wal || has_journal {
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX
        } else {
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX
        };

        let conn = Connection::open_with_flags(&dst_db, open_flags)
            .with_context(|| "Không thể mở bản sao tạm SQLite")?;
        let _ = conn.busy_timeout(std::time::Duration::from_millis(5000));
        conn.execute_batch("PRAGMA query_only = ON;")
            .with_context(|| "Không thể đặt chế độ chỉ đọc cho bản sao tạm SQLite")?;

        Ok(Self {
            conn,
            _temp_dir: cleanup,
        })
    }
}

/// Extract a numeric Zalo account UIN when `path` lies inside `Database/_production/<uin>[/...]`.
pub fn extract_native_production_account_uin(path: &Path) -> Option<String> {
    let parts: Vec<String> = path
        .components()
        .filter_map(|c| match c {
            Component::Normal(os) => os.to_str().map(str::to_string),
            _ => None,
        })
        .collect();
    for window in parts.windows(3) {
        if window[0].eq_ignore_ascii_case("Database")
            && window[1].eq_ignore_ascii_case("_production")
            && !window[2].is_empty()
            && window[2].bytes().all(|b| b.is_ascii_digit())
            && is_valid_id(&window[2])
        {
            return Some(window[2].clone());
        }
    }
    None
}

/// Inspect only the first 16 bytes of `path` to classify standard SQLite vs nonstandard/encrypted.
pub fn inspect_db_header(path: &Path) -> DbHeaderKind {
    let Ok(mut file) = File::open(path) else {
        return DbHeaderKind::ReadError;
    };
    let mut buf = [0u8; 16];
    let mut read_total = 0usize;
    while read_total < buf.len() {
        match file.read(&mut buf[read_total..]) {
            Ok(0) => break,
            Ok(n) => read_total += n,
            Err(_) => return DbHeaderKind::ReadError,
        }
    }
    if read_total < 16 {
        DbHeaderKind::TooSmall
    } else if &buf == SQLITE_HEADER_MAGIC {
        DbHeaderKind::StandardSqlite
    } else {
        DbHeaderKind::Nonstandard
    }
}

/// Return true if `stem` is a known non-chat auxiliary Zalo Desktop database (`Media`, `Meta`, `MsgInfo`, `Index`, `ftsm_*`).
pub fn is_auxiliary_zalo_db(stem: &str) -> bool {
    let lower = stem.to_ascii_lowercase();
    matches!(lower.as_str(), "index" | "media" | "msginfo" | "meta") || lower.starts_with("ftsm_")
}

/// Import a single standard SQLite file (either CTDOZLite `messages` schema or plaintext Zalo PC
/// `message` schema) using a read-only WAL/journal-preserving snapshot.
///
/// Returns `Ok(true)` if the file contained a supported message table and was read, or `Ok(false)`
/// if it was an index-only or unrecognized SQLite file.
///
/// # Errors
/// Returns an error if snapshot creation or destination SQLite writes fail.
pub fn import_standard_sqlite_file(
    file_path: &Path,
    dst: &mut MessageStore,
    expected_account_uin: Option<&str>,
    index_names: &HashMap<String, (String, bool)>,
    report: &mut ImportReport,
) -> Result<bool> {
    let snap = SqliteReadSnapshot::open(file_path)?;
    if table_exists(&snap.conn, "messages") {
        let cols = list_table_columns(&snap.conn, "messages");
        if cols.contains("msg_id") && cols.contains("thread_id") && cols.contains("text") {
            return import_ctdozlite_sqlite_conn(&snap.conn, file_path, dst, report);
        }
    }
    if table_exists(&snap.conn, "message") {
        let stem = file_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        return import_plaintext_zalo_pc_message_conn(
            &snap.conn,
            stem,
            index_names,
            expected_account_uin,
            dst,
            report,
        );
    }
    Ok(false)
}

/// Load contact and group display names from a standard SQLite `Index.db` into `out` keyed by canonical thread ID.
pub fn load_names_from_plaintext_index_db(
    index_path: &Path,
    out: &mut HashMap<String, (String, bool)>,
) {
    if inspect_db_header(index_path) != DbHeaderKind::StandardSqlite {
        return;
    }
    let Ok(snap) = SqliteReadSnapshot::open(index_path) else {
        return;
    };
    query_names_from_index_conn(&snap.conn, out);
}

/// Scan native ZaloData directory layouts (`ZaloData/Database/_production/<acct>/Core/Message`,
/// `Database/_production`, `<acct>/Core/Message`, or `Core/Message`) without loading encrypted DBs into RAM.
///
/// # Errors
/// Returns an error if an account directory mismatches `expected_account_uin` with no matching
/// account present, or if destination SQLite writes fail.
pub fn scan_native_zalo_directory(
    root: &Path,
    dst: &mut MessageStore,
    expected_account_uin: Option<&str>,
    report: &mut ImportReport,
    stats: &mut NativeScanStats,
) -> Result<()> {
    let mut message_dirs: Vec<PathBuf> = Vec::new();
    let mut index_files: Vec<PathBuf> = Vec::new();
    let mut mismatched_accounts = 0usize;

    let prod_dir = if root.join("Database").join("_production").is_dir() {
        Some(root.join("Database").join("_production"))
    } else if root
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("_production"))
    {
        Some(root.to_path_buf())
    } else {
        None
    };

    if let Some(prod) = prod_dir {
        let mut acct_dirs: Vec<PathBuf> = std::fs::read_dir(&prod)
            .ok()
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        acct_dirs.sort();
        for acct_dir in acct_dirs {
            let folder_name = acct_dir
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default();
            if let Some(expected) = expected_account_uin
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if !folder_name.is_empty()
                    && folder_name.bytes().all(|b| b.is_ascii_digit())
                    && folder_name != expected
                {
                    mismatched_accounts += 1;
                    continue;
                }
            }
            collect_core_paths(&acct_dir, &mut message_dirs, &mut index_files);
        }
        if message_dirs.is_empty() && mismatched_accounts > 0 {
            bail!(
                "Thư mục Database/_production không khớp với tài khoản đang đăng nhập (từ chối nhập để tránh trộn dữ liệu giữa các tài khoản)."
            );
        }
    } else {
        collect_core_paths(root, &mut message_dirs, &mut index_files);
    }

    if message_dirs.is_empty() {
        return Ok(());
    }

    let mut id_to_name: HashMap<String, (String, bool)> = HashMap::new();
    for idx_path in &index_files {
        load_names_from_plaintext_index_db(idx_path, &mut id_to_name);
    }

    for msg_dir in message_dirs {
        let mut entries: Vec<PathBuf> = std::fs::read_dir(&msg_dir)
            .ok()
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.is_file()
                    && p.extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|e| e.eq_ignore_ascii_case("db"))
            })
            .collect();
        entries.sort();

        for db_path in entries {
            let stem = db_path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or_default();
            if is_auxiliary_zalo_db(stem) {
                stats.auxiliary_skipped += 1;
                continue;
            }
            stats.total_db += 1;
            match inspect_db_header(&db_path) {
                DbHeaderKind::StandardSqlite => {
                    stats.standard_sqlite += 1;
                    let _ = import_standard_sqlite_file(
                        &db_path,
                        dst,
                        expected_account_uin,
                        &id_to_name,
                        report,
                    )?;
                }
                DbHeaderKind::Nonstandard => {
                    stats.nonstandard_encrypted += 1;
                }
                DbHeaderKind::TooSmall => {
                    stats.too_small += 1;
                }
                DbHeaderKind::ReadError => {
                    stats.read_errors += 1;
                }
            }
        }
    }

    Ok(())
}

fn create_exclusive_temp_dir() -> Result<PathBuf> {
    let base = std::env::temp_dir();
    for _ in 0..16 {
        let seq = SNAPSHOT_SEQ.fetch_add(1, Ordering::Relaxed);
        let mut rand_bytes = [0u8; 8];
        let _ = getrandom::fill(&mut rand_bytes);
        let suffix = u64::from_le_bytes(rand_bytes);
        let candidate = base.join(format!(
            "ctdozlite_sqlsnap_{}_{}_{:016x}",
            std::process::id(),
            seq,
            suffix
        ));
        match std::fs::create_dir(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(e)
                    .with_context(|| "Không thể tạo thư mục tạm riêng biệt để đọc SQLite");
            }
        }
    }
    bail!("Không thể tạo thư mục tạm riêng biệt để đọc SQLite sau nhiều lần thử.");
}

fn clear_readonly_attr(path: &Path) {
    if let Ok(meta) = std::fs::metadata(path) {
        let mut perms = meta.permissions();
        if perms.readonly() {
            perms.set_readonly(false);
            let _ = std::fs::set_permissions(path, perms);
        }
    }
}

fn collect_core_paths(
    root: &Path,
    message_dirs: &mut Vec<PathBuf>,
    index_files: &mut Vec<PathBuf>,
) {
    let core_msg = root.join("Core").join("Message");
    if core_msg.is_dir() {
        message_dirs.push(core_msg);
        let core_idx = root.join("Core").join("Index.db");
        if core_idx.is_file() {
            index_files.push(core_idx);
        }
        return;
    }

    let direct_msg = root.join("Message");
    if direct_msg.is_dir() {
        message_dirs.push(direct_msg);
        let direct_idx = root.join("Index.db");
        if direct_idx.is_file() {
            index_files.push(direct_idx);
        }
    }
}

fn table_exists(conn: &Connection, name: &str) -> bool {
    conn.query_row(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1",
        rusqlite::params![name],
        |_| Ok(()),
    )
    .is_ok()
}

fn import_ctdozlite_sqlite_conn(
    src_conn: &Connection,
    file_path: &Path,
    dst: &mut MessageStore,
    report: &mut ImportReport,
) -> Result<bool> {
    let src_threads: Vec<StoredThread> = src_conn
        .prepare("SELECT thread_id, name, is_group, last_ts FROM threads")
        .ok()
        .and_then(|mut s| {
            s.query_map([], |row| {
                let is_grp: i64 = row.get(2).unwrap_or(0);
                Ok(StoredThread {
                    thread_id: row.get(0)?,
                    name: row.get(1).unwrap_or_default(),
                    is_group: is_grp != 0,
                    last_ts: row.get(3).unwrap_or(0),
                    vanish_duration_sec: 0,
                    vanish_started_at_sec: 0,
                    last_read_msg_id: String::new(),
                })
            })
            .ok()
            .map(|rows| rows.flatten().collect())
        })
        .unwrap_or_default();

    dst.conn.execute_batch("BEGIN")?;
    let step = (|| -> Result<(usize, usize, usize)> {
        let mut t_cnt = 0usize;
        let mut m_cnt = 0usize;
        let mut dup_cnt = 0usize;
        for st in &src_threads {
            dst.upsert_thread(st)?;
            t_cnt += 1;
        }
        let mut stmt = src_conn.prepare(
            "SELECT msg_id, thread_id, sender_id, sender_name, text, msg_type, ts, is_outgoing, raw_json
             FROM messages ORDER BY ts ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            let is_out: i64 = row.get(7).unwrap_or(0);
            Ok(StoredMessage {
                msg_id: row.get(0)?,
                thread_id: row.get(1)?,
                sender_id: row.get(2).unwrap_or_default(),
                sender_name: row.get(3).unwrap_or_default(),
                text: row.get(4).unwrap_or_default(),
                msg_type: row.get(5).unwrap_or_default(),
                ts: row.get(6).unwrap_or(0),
                is_outgoing: is_out != 0,
                raw_json: row.get(8).unwrap_or_default(),
            })
        })?;
        for r in rows {
            let sm = r?;
            if dst.insert_imported_message(&sm)? {
                m_cnt += 1;
            } else {
                dup_cnt += 1;
            }
        }
        Ok((t_cnt, m_cnt, dup_cnt))
    })();

    match step {
        Ok((tc, mc, dc)) => {
            if let Err(e) = dst.conn.execute_batch("COMMIT") {
                let _ = dst.conn.execute_batch("ROLLBACK");
                return Err(e.into());
            }
            if tc > 0 || mc > 0 || dc > 0 {
                report.threads_imported += tc;
                report.messages_imported += mc;
                report.skipped_duplicates += dc;
                report.sources_read.push(
                    file_path
                        .file_name()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .into(),
                );
                Ok(true)
            } else {
                Ok(false)
            }
        }
        Err(e) => {
            let _ = dst.conn.execute_batch("ROLLBACK");
            Err(e)
        }
    }
}

fn import_plaintext_zalo_pc_message_conn(
    src_conn: &Connection,
    stem: &str,
    index_names: &HashMap<String, (String, bool)>,
    expected_account_uin: Option<&str>,
    dst: &mut MessageStore,
    report: &mut ImportReport,
) -> Result<bool> {
    let Some((thread_id, stem_is_group)) = canonicalize_thread_id(stem, None) else {
        return Ok(false);
    };

    let cols = list_table_columns(src_conn, "message");
    if !cols.contains("message")
        || !cols.contains("msgid")
        || !cols.contains("fromuid")
        || (!cols.contains("senddttm") && !cols.contains("servertime"))
    {
        return Ok(false);
    }

    let select_expr = |col_lower: &str, canonical: &'static str| -> &'static str {
        if cols.contains(col_lower) {
            canonical
        } else {
            "NULL"
        }
    };
    let ts_col = if cols.contains("senddttm") {
        "sendDttm"
    } else {
        "serverTime"
    };
    let sql = format!(
        "SELECT {}, {}, {}, {}, {}, {}, {}, {}, {} FROM message ORDER BY CAST({} AS INTEGER) ASC",
        "msgId",
        select_expr("climsgid", "cliMsgId"),
        "fromUid",
        select_expr("touid", "toUid"),
        select_expr("dname", "dName"),
        select_expr("msgtype", "msgType"),
        ts_col,
        "message",
        select_expr("quote", "quote"),
        ts_col
    );

    let (thread_name, is_group) = index_names
        .get(&thread_id)
        .cloned()
        .map(|(n, g)| (n, g || stem_is_group))
        .unwrap_or_else(|| (String::new(), stem_is_group));

    let own_id = expected_account_uin
        .map(str::trim)
        .filter(|s| is_valid_id(s));

    let mut stmt = src_conn.prepare(&sql)?;
    let mut rows = stmt.query([])?;
    let mut msgs: Vec<StoredMessage> = Vec::new();
    let mut seen_ids: HashSet<String> = HashSet::new();

    while let Some(row) = rows.next()? {
        let msg_id_raw = cell_to_string(row.get_ref(0));
        let cli_id_raw = cell_to_string(row.get_ref(1));
        let from_uid = cell_to_string(row.get_ref(2));
        let dname = to_nfc(cell_to_string(row.get_ref(4)).trim()).into_owned();
        let mtype = cell_to_i64(row.get_ref(5)).unwrap_or(1);
        let ts = cell_to_i64(row.get_ref(6)).unwrap_or(0);
        let raw_msg = cell_to_string(row.get_ref(7));
        let quote_raw = cell_to_string(row.get_ref(8));

        let msg_id = if is_valid_id(&msg_id_raw) {
            msg_id_raw
        } else {
            report.rejected_records += 1;
            continue;
        };

        if ts <= 0 || !is_valid_sender_id(&from_uid) {
            report.rejected_records += 1;
            continue;
        }

        let is_outgoing = if from_uid == "0" {
            true
        } else if let Some(own) = own_id {
            from_uid == own
        } else if !is_group && from_uid == thread_id {
            false
        } else {
            report.rejected_records += 1;
            continue;
        };

        let wire_type = internal_type_to_wire_name(mtype).unwrap_or("chat.text");
        let kind = MessageKind::from_wire_name(wire_type);
        let (mut text, mut meta) = extract_plaintext_zalo_payload(&raw_msg, mtype, kind);

        if is_valid_id(&cli_id_raw) {
            meta.insert("cli_msg_id".into(), Value::String(cli_id_raw));
        }

        apply_plaintext_quote(&quote_raw, &mut meta);

        if text.trim().is_empty() {
            text = fallback_text_for_kind(kind, meta.get("link_title").and_then(Value::as_str));
        }

        let raw_json = if meta.is_empty() {
            String::new()
        } else {
            Value::Object(meta).to_string()
        };

        if !seen_ids.insert(msg_id.clone()) {
            report.skipped_duplicates += 1;
            continue;
        }

        msgs.push(StoredMessage {
            msg_id,
            thread_id: thread_id.clone(),
            sender_id: from_uid,
            sender_name: dname,
            text,
            msg_type: wire_type.to_string(),
            ts,
            is_outgoing,
            raw_json,
        });
    }

    if msgs.is_empty() {
        return Ok(false);
    }

    let last_ts = msgs.iter().map(|m| m.ts).max().unwrap_or(0);
    dst.conn.execute_batch("BEGIN")?;
    let step = (|| -> Result<(usize, usize)> {
        dst.upsert_thread(&StoredThread {
            thread_id: thread_id.clone(),
            name: thread_name.clone(),
            is_group,
            last_ts,
            vanish_duration_sec: 0,
            vanish_started_at_sec: 0,
            last_read_msg_id: String::new(),
        })?;
        let mut added = 0usize;
        let mut dups = 0usize;
        for m in &msgs {
            if dst.insert_imported_message(m)? {
                added += 1;
            } else {
                dups += 1;
            }
        }
        Ok((added, dups))
    })();

    match step {
        Ok((added, dups)) => {
            if let Err(e) = dst.conn.execute_batch("COMMIT") {
                let _ = dst.conn.execute_batch("ROLLBACK");
                return Err(e.into());
            }
            report.threads_imported += 1;
            report.messages_imported += added;
            report.skipped_duplicates += dups;
            report.sources_read.push(format!("ZaloSQLite:{stem}.db"));
            Ok(true)
        }
        Err(e) => {
            let _ = dst.conn.execute_batch("ROLLBACK");
            Err(e)
        }
    }
}

fn query_names_from_index_conn(conn: &Connection, out: &mut HashMap<String, (String, bool)>) {
    for sql in [
        "SELECT userId, displayName, zaloName FROM friends_info",
        "SELECT userId, displayName, zaloName FROM friend",
    ] {
        if let Ok(mut stmt) = conn.prepare(sql) {
            if let Ok(mut rows) = stmt.query([]) {
                while let Ok(Some(row)) = rows.next() {
                    let uid = cell_to_string(row.get_ref(0));
                    let dname = cell_to_string(row.get_ref(1));
                    let zname = cell_to_string(row.get_ref(2));
                    let raw_name = if !dname.trim().is_empty() {
                        dname
                    } else {
                        zname
                    };
                    let clean_name = to_nfc(raw_name.trim()).into_owned();
                    if let Some((canon_id, _)) = canonicalize_thread_id(&uid, Some(false)) {
                        if !clean_name.is_empty() {
                            out.insert(canon_id, (clean_name, false));
                        }
                    }
                }
            }
        }
    }

    if let Ok(mut stmt) = conn.prepare("SELECT userId, displayName FROM [group]") {
        if let Ok(mut rows) = stmt.query([]) {
            while let Ok(Some(row)) = rows.next() {
                let uid = cell_to_string(row.get_ref(0));
                let clean_name = to_nfc(cell_to_string(row.get_ref(1)).trim()).into_owned();
                if let Some((canon_id, _)) = canonicalize_thread_id(&uid, Some(true)) {
                    if !clean_name.is_empty() {
                        out.insert(canon_id, (clean_name, true));
                    }
                }
            }
        }
    }
}

fn extract_plaintext_zalo_payload(
    raw: &str,
    mtype: i64,
    kind: MessageKind,
) -> (String, Map<String, Value>) {
    let mut meta = Map::new();
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return (String::new(), meta);
    }

    let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
        return (to_nfc(raw).into_owned(), meta);
    };

    if let Some(s) = val.as_str() {
        return (to_nfc(s).into_owned(), meta);
    }

    if let Some(obj) = val.as_object() {
        if mtype == 4 || obj.get("catId").is_some() || obj.get("cateId").is_some() {
            if let Some(sid) = obj
                .get("id")
                .or_else(|| obj.get("stickerId"))
                .and_then(parse_positive_u64)
            {
                meta.insert("stickerId".into(), Value::from(sid));
                if let Some(cid) = obj
                    .get("catId")
                    .or_else(|| obj.get("cateId"))
                    .and_then(parse_positive_u64)
                {
                    meta.insert("cateId".into(), Value::from(cid));
                }
                if let Some(st) = obj.get("type").and_then(parse_positive_u64) {
                    meta.insert("type".into(), Value::from(st));
                }
                return ("[Sticker]".into(), meta);
            }
        }

        if let Some(action) = obj.get("action").and_then(Value::as_str) {
            if action == "recommened.calltime" {
                return ("📞 Cuộc gọi thoại/video".into(), meta);
            }
            if action == "recommened.misscall" {
                return ("📞 Cuộc gọi nhỡ".into(), meta);
            }
        }

        let url = pick_safe_url(
            obj,
            &["oriUrl", "hdUrl", "normalUrl", "href", "url", "fileUrl"],
        )
        .map(|u| jxl_to_jpg_url(&u));
        let thumb = pick_safe_url(obj, &["thumbUrl", "thumb"]).map(|u| jxl_to_jpg_url(&u));
        let title = pick_nfc_str(obj, &["title", "fileName", "name"]);
        let desc = pick_nfc_str(obj, &["description", "desc", "text", "msg"]);

        if let Some(ref u) = url {
            meta.insert("link_url".into(), Value::String(u.clone()));
            if kind == MessageKind::Photo {
                meta.insert("photo_original_url".into(), Value::String(u.clone()));
            }
        }
        if let Some(ref th) = thumb {
            meta.insert("link_thumb".into(), Value::String(th.clone()));
        } else if kind == MessageKind::Photo {
            if let Some(ref u) = url {
                meta.insert("link_thumb".into(), Value::String(u.clone()));
            }
        }
        if let Some(ref t) = title {
            meta.insert("link_title".into(), Value::String(t.clone()));
        }
        if let Some(ref d) = desc {
            meta.insert("link_desc".into(), Value::String(d.clone()));
        }
        if kind == MessageKind::Video {
            meta.insert("link_src".into(), Value::String("Video Zalo".into()));
            meta.entry("link_title".to_string())
                .or_insert_with(|| Value::String("Video".into()));
        }
        if let (Some(w), Some(h)) = (
            obj.get("width").and_then(parse_positive_u32),
            obj.get("height").and_then(parse_positive_u32),
        ) {
            meta.insert("media_size".into(), serde_json::json!([w, h]));
        }

        if let Some(t) = title {
            let display = if kind == MessageKind::File {
                format!("[Tập tin] {t}")
            } else {
                t
            };
            return (display, meta);
        }
        if let Some(d) = desc {
            return (d, meta);
        }
        if let Some(u) = url {
            if kind == MessageKind::Text || kind == MessageKind::Link {
                return (u, meta);
            }
        }
        if kind == MessageKind::Text && meta.is_empty() {
            return (to_nfc(raw).into_owned(), meta);
        }
        return (String::new(), meta);
    }

    (to_nfc(raw).into_owned(), meta)
}

fn apply_plaintext_quote(quote_raw: &str, meta: &mut Map<String, Value>) {
    let trimmed = quote_raw.trim();
    if trimmed.is_empty() {
        return;
    }
    if let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(trimmed) {
        if let Some(q_text) = pick_nfc_str(&obj, &["msg", "text"]) {
            meta.insert("reply_to_text".into(), Value::String(q_text));
        }
        if let Some(q_sender) = pick_nfc_str(&obj, &["fromD", "sender", "dName"]) {
            meta.insert("reply_to_sender".into(), Value::String(q_sender));
        }
    }
}

fn list_table_columns(conn: &Connection, table: &str) -> HashSet<String> {
    let mut cols = HashSet::new();
    let sql = format!("PRAGMA table_info({table})");
    if let Ok(mut stmt) = conn.prepare(&sql) {
        if let Ok(mut rows) = stmt.query([]) {
            while let Ok(Some(row)) = rows.next() {
                if let Ok(name) = row.get::<_, String>(1) {
                    cols.insert(name.to_ascii_lowercase());
                }
            }
        }
    }
    cols
}

fn cell_to_string(cell: rusqlite::Result<ValueRef<'_>>) -> String {
    match cell {
        Ok(ValueRef::Text(bytes)) => String::from_utf8_lossy(bytes).trim().to_string(),
        Ok(ValueRef::Integer(i)) => i.to_string(),
        Ok(ValueRef::Real(f)) if f.is_finite() => {
            if f.fract() == 0.0 && f >= (i64::MIN as f64) && f <= (i64::MAX as f64) {
                (f as i64).to_string()
            } else {
                f.to_string()
            }
        }
        _ => String::new(),
    }
}

fn cell_to_i64(cell: rusqlite::Result<ValueRef<'_>>) -> Option<i64> {
    match cell {
        Ok(ValueRef::Integer(i)) => Some(i),
        Ok(ValueRef::Real(f))
            if f.is_finite() && f >= (i64::MIN as f64) && f <= (i64::MAX as f64) =>
        {
            Some(f as i64)
        }
        Ok(ValueRef::Text(bytes)) => std::str::from_utf8(bytes).ok()?.trim().parse::<i64>().ok(),
        _ => None,
    }
}

fn append_os_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut s = OsString::from(path.as_os_str());
    s.push(suffix);
    PathBuf::from(s)
}

fn is_valid_id(s: &str) -> bool {
    !s.is_empty()
        && s != "0"
        && !s.eq_ignore_ascii_case("null")
        && !s.eq_ignore_ascii_case("undefined")
}

fn is_valid_sender_id(s: &str) -> bool {
    !s.is_empty() && !s.eq_ignore_ascii_case("null") && !s.eq_ignore_ascii_case("undefined")
}

fn is_safe_http_url(url: &str) -> bool {
    if url
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return false;
    }
    let rest = if let Some(r) = url.get(..8).filter(|p| p.eq_ignore_ascii_case("https://")) {
        &url[r.len()..]
    } else if let Some(r) = url.get(..7).filter(|p| p.eq_ignore_ascii_case("http://")) {
        &url[r.len()..]
    } else {
        return false;
    };
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    !host.is_empty() && !host.starts_with('.')
}

fn pick_safe_url(obj: &Map<String, Value>, keys: &[&str]) -> Option<String> {
    for key in keys {
        if let Some(u) = obj
            .get(*key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| is_safe_http_url(s))
        {
            return Some(u.to_string());
        }
    }
    None
}

fn pick_nfc_str(obj: &Map<String, Value>, keys: &[&str]) -> Option<String> {
    for key in keys {
        if let Some(s) = obj
            .get(*key)
            .and_then(Value::as_str)
            .map(|s| to_nfc(s.trim()).into_owned())
            .filter(|s| !s.is_empty())
        {
            return Some(s);
        }
    }
    None
}

fn parse_positive_u64(v: &Value) -> Option<u64> {
    match v {
        Value::Number(n) => n.as_u64().filter(|&x| x > 0),
        Value::String(s) => s.trim().parse::<u64>().ok().filter(|&x| x > 0),
        _ => None,
    }
}

fn parse_positive_u32(v: &Value) -> Option<u32> {
    parse_positive_u64(v).and_then(|n| u32::try_from(n).ok())
}

fn fallback_text_for_kind(kind: MessageKind, filename: Option<&str>) -> String {
    match kind {
        MessageKind::Photo => "[Hình ảnh]".into(),
        MessageKind::Video => "[Video]".into(),
        MessageKind::Voice => "[Tin nhắn thoại]".into(),
        MessageKind::Sticker => "[Sticker]".into(),
        MessageKind::File => filename
            .map(|f| format!("[Tập tin] {f}"))
            .unwrap_or_else(|| "[Tập tin]".into()),
        MessageKind::Gif => "[GIF]".into(),
        MessageKind::Location => "[Vị trí]".into(),
        MessageKind::Contact => "[Danh thiếp]".into(),
        MessageKind::Recall => "[Tin nhắn đã thu hồi]".into(),
        _ => String::new(),
    }
}

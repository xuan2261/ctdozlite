//! Plaintext JSON/JSONL intermediate history import adapter.
//!
//! Imports already-accessible, legitimately exported plaintext JSONL transcripts
//! (`Zalo-Desktop-Export` `index.json` + `*/transcript.jsonl`, standalone `.jsonl`/`.ndjson`,
//! or plaintext Desktop Backup `*_zconversation.zdb` + `*_zmessage.zdb`) into
//! [`crate::store::MessageStore`] without overwriting existing messages or tombstones.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use serde::Deserialize;
use serde_json::{Map, Value};

use crate::message_model::MessageKind;
use crate::store::{ImportReport, MessageStore, StoredMessage, StoredThread};
use crate::text_normalize::to_nfc;

/// Upper bound on a single JSONL line (4 MiB) to prevent memory exhaustion on malformed files.
pub const MAX_JSONL_LINE_BYTES: usize = 4 * 1024 * 1024;

/// Maximum number of distinct warning samples recorded in [`ImportReport::warnings`].
const MAX_WARNING_SAMPLES: usize = 20;

/// Detected plaintext JSONL export layout on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonlSourceKind {
    /// Directory containing `index.json` and/or `*/transcript.jsonl` (plus top-level `.jsonl`/`.ndjson`).
    DesktopExportDir {
        index_json: Option<PathBuf>,
        jsonl_files: Vec<PathBuf>,
    },
    /// Single `.jsonl` or `.ndjson` transcript file.
    SingleJsonlFile(PathBuf),
    /// Directory containing plaintext `*_zconversation.zdb` and `*_zmessage.zdb` JSONL files.
    PlaintextBackupDir {
        conversation_files: Vec<PathBuf>,
        message_file: PathBuf,
    },
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct ExportIndexFile {
    account: String,
    threads: Vec<ExportIndexThread>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct ExportIndexThread {
    id: Value,
    name: String,
}

#[derive(Debug, Clone)]
struct ThreadAggregate {
    thread_id: String,
    name: String,
    is_group: bool,
    last_ts: i64,
}

/// Detect whether `path` is a supported plaintext JSONL export file or directory.
///
/// Returns `Ok(None)` when `path` does not match any JSONL layout so callers can fall through
/// to legacy SQLite/JSON import paths. Returns `Err` if a plaintext backup directory layout is
/// present but malformed (for example, multiple `*_zmessage.zdb` files).
pub fn detect_jsonl_source(path: &Path) -> Result<Option<JsonlSourceKind>> {
    if path.is_file() {
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase);
        if matches!(ext.as_deref(), Some("jsonl" | "ndjson")) {
            return Ok(Some(JsonlSourceKind::SingleJsonlFile(path.to_path_buf())));
        }
        return Ok(None);
    }

    if !path.is_dir() {
        return Ok(None);
    }

    let mut conv_zdb = Vec::new();
    let mut msg_zdb = Vec::new();
    let mut top_jsonl = Vec::new();
    let mut subdir_transcripts = Vec::new();

    let mut entries: Vec<PathBuf> = std::fs::read_dir(path)
        .with_context(|| format!("Không thể đọc thư mục: {}", path.display()))?
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .collect();
    entries.sort();

    for entry in entries {
        if entry.is_file() {
            let file_name = entry
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default()
                .to_ascii_lowercase();
            if file_name == "zmessage.zdb" || file_name.ends_with("_zmessage.zdb") {
                msg_zdb.push(entry);
            } else if file_name == "zconversation.zdb" || file_name.ends_with("_zconversation.zdb")
            {
                conv_zdb.push(entry);
            } else if file_name.ends_with(".jsonl") || file_name.ends_with(".ndjson") {
                top_jsonl.push(entry);
            }
        } else if entry.is_dir() {
            let transcript = entry.join("transcript.jsonl");
            if transcript.is_file() {
                subdir_transcripts.push(transcript);
            }
        }
    }

    if !msg_zdb.is_empty() || !conv_zdb.is_empty() {
        if msg_zdb.is_empty() {
            bail!("Thư mục sao lưu JSONL thiếu tệp tin nhắn (*_zmessage.zdb).");
        }
        if msg_zdb.len() > 1 {
            bail!("Thư mục sao lưu JSONL chứa nhiều hơn một tệp *_zmessage.zdb (không rõ nguồn hợp lệ).");
        }
        if conv_zdb.is_empty() {
            bail!("Thư mục sao lưu JSONL thiếu tệp hội thoại (*_zconversation.zdb).");
        }
        let message_file = msg_zdb.remove(0);
        return Ok(Some(JsonlSourceKind::PlaintextBackupDir {
            conversation_files: conv_zdb,
            message_file,
        }));
    }

    let index_candidate = path.join("index.json");
    let has_export_index = index_candidate.is_file() && looks_like_export_index(&index_candidate);
    let mut jsonl_files = subdir_transcripts;
    jsonl_files.extend(top_jsonl);

    if has_export_index || !jsonl_files.is_empty() {
        return Ok(Some(JsonlSourceKind::DesktopExportDir {
            index_json: has_export_index.then_some(index_candidate),
            jsonl_files,
        }));
    }

    Ok(None)
}

/// Import a detected plaintext JSONL source into `dst` inside a single SQLite transaction.
///
/// # Errors
/// Returns an error if the account ID in `index.json` or backup filename mismatches
/// `expected_account_uin`, if files are unreadable or non-UTF-8 binary, if a backup
/// conversation manifest has duplicate thread IDs, or if SQLite persistence fails.
pub fn import_jsonl_source(
    source: &JsonlSourceKind,
    dst: &mut MessageStore,
    expected_account_uin: Option<&str>,
    report: &mut ImportReport,
) -> Result<()> {
    match source {
        JsonlSourceKind::DesktopExportDir {
            index_json,
            jsonl_files,
        } => import_desktop_export(
            index_json.as_deref(),
            jsonl_files,
            dst,
            expected_account_uin,
            report,
        ),
        JsonlSourceKind::SingleJsonlFile(path) => {
            let sibling_index = path.parent().and_then(|p| {
                let direct = p.join("index.json");
                if direct.is_file() && looks_like_export_index(&direct) {
                    return Some(direct);
                }
                let grand = p.parent().map(|gp| gp.join("index.json"))?;
                (grand.is_file() && looks_like_export_index(&grand)).then_some(grand)
            });
            import_desktop_export(
                sibling_index.as_deref(),
                std::slice::from_ref(path),
                dst,
                expected_account_uin,
                report,
            )
        }
        JsonlSourceKind::PlaintextBackupDir {
            conversation_files,
            message_file,
        } => import_plaintext_backup_dir(
            conversation_files,
            message_file,
            dst,
            expected_account_uin,
            report,
        ),
    }
}

/// Canonicalize a raw thread ID into `(canonical_id, is_group)` matching CTDOZLite's store keys.
///
/// Live group threads in CTDOZLite are keyed by bare numeric `grid` with `is_group = true`,
/// whereas Desktop exports prefix group IDs with `'g'`. Strips a leading `'g'`/`'G'` only when
/// the remainder is non-empty ASCII digits.
pub fn canonicalize_thread_id(
    raw_id: &str,
    explicit_is_group: Option<bool>,
) -> Option<(String, bool)> {
    let trimmed = raw_id.trim();
    if !is_valid_identifier(trimmed) {
        return None;
    }

    let stripped_group = trimmed
        .strip_prefix('g')
        .or_else(|| trimmed.strip_prefix('G'))
        .filter(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()));

    match explicit_is_group {
        Some(true) => {
            let canonical = stripped_group.unwrap_or(trimmed);
            is_valid_identifier(canonical).then(|| (canonical.to_string(), true))
        }
        Some(false) => Some((trimmed.to_string(), false)),
        None => {
            if let Some(group_digits) = stripped_group {
                is_valid_identifier(group_digits).then(|| (group_digits.to_string(), true))
            } else {
                Some((trimmed.to_string(), false))
            }
        }
    }
}

/// Map a Zalo Desktop internal UI `msgType` code to CTDOZLite's wire `msg_type` string.
///
/// Uses [`MessageKind::from_original_internal_code`] rather than archive numeric codes,
/// preventing type namespace corruption (for example, internal `18`=Video, `19`=File, `20`=Recall).
pub fn internal_type_to_wire_name(code: i64) -> Option<&'static str> {
    match MessageKind::from_original_internal_code(code) {
        MessageKind::Text => Some("webchat"),
        MessageKind::Photo => Some("chat.photo"),
        MessageKind::Voice => Some("chat.voice"),
        MessageKind::Sticker => Some("chat.sticker"),
        MessageKind::Contact => Some("chat.contact"),
        MessageKind::Gif => Some("chat.gif"),
        MessageKind::Location => Some("chat.location.new"),
        MessageKind::Video => Some("chat.video.msg"),
        MessageKind::File => Some("share.file"),
        MessageKind::Recall => Some("chat.undo"),
        _ => None,
    }
}

fn looks_like_export_index(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if meta.len() > 64 * 1024 * 1024 {
        return false;
    }
    let Ok(text) = std::fs::read_to_string(path) else {
        return false;
    };
    let clean = text.trim_start_matches('\u{feff}');
    let Ok(val) = serde_json::from_str::<Value>(clean) else {
        return false;
    };
    let Some(obj) = val.as_object() else {
        return false;
    };
    obj.get("account").and_then(Value::as_str).is_some()
        && obj.get("threads").and_then(Value::as_array).is_some()
}

fn import_desktop_export(
    index_json: Option<&Path>,
    jsonl_files: &[PathBuf],
    dst: &mut MessageStore,
    expected_account_uin: Option<&str>,
    report: &mut ImportReport,
) -> Result<()> {
    let mut index_account: Option<String> = None;
    let mut index_thread_names: HashMap<String, String> = HashMap::new();

    if let Some(idx_path) = index_json {
        let raw = std::fs::read_to_string(idx_path)
            .with_context(|| format!("Không thể đọc tệp chỉ mục {}", idx_path.display()))?;
        let clean = raw.trim_start_matches('\u{feff}');
        let parsed: ExportIndexFile = serde_json::from_str(clean)
            .with_context(|| format!("Tệp chỉ mục JSON không hợp lệ: {}", idx_path.display()))?;
        let acc = parsed.account.trim().to_string();
        if is_valid_identifier(&acc) {
            if let Some(expected) = expected_account_uin
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if acc != expected {
                    bail!(
                        "Tài khoản trong tệp xuất không khớp với tài khoản đang đăng nhập (từ chối nhập để tránh trộn dữ liệu giữa các tài khoản)."
                    );
                }
            }
            index_account = Some(acc);
        }
        for th in parsed.threads {
            if let Some(raw_id) = json_scalar_to_string(&th.id) {
                if let Some((canon_id, _)) = canonicalize_thread_id(&raw_id, None) {
                    let clean_name = to_nfc(th.name.trim()).into_owned();
                    if !clean_name.is_empty() && clean_name != raw_id && clean_name != canon_id {
                        index_thread_names.insert(canon_id, clean_name);
                    }
                }
            }
        }
    }

    if jsonl_files.is_empty() {
        bail!("Không tìm thấy tệp transcript JSONL nào trong thư mục xuất.");
    }

    let own_id = index_account.as_deref().or_else(|| {
        expected_account_uin
            .map(str::trim)
            .filter(|s| is_valid_identifier(s))
    });

    let mut threads: BTreeMap<String, ThreadAggregate> = BTreeMap::new();
    let mut messages: Vec<StoredMessage> = Vec::new();
    let mut seen_msg_ids: HashSet<String> = HashSet::new();
    let mut files_read: Vec<String> = Vec::new();

    for file_path in jsonl_files {
        let source_label = source_display_label(file_path);
        let file = File::open(file_path)
            .with_context(|| format!("Không thể mở tệp JSONL: {}", file_path.display()))?;
        let mut reader = BufReader::new(file);
        let mut line_no: usize = 0;
        let mut line_buf = Vec::new();
        let mut any_valid_in_file = false;

        loop {
            line_buf.clear();
            let status = read_bounded_line(&mut reader, &mut line_buf, MAX_JSONL_LINE_BYTES)
                .with_context(|| format!("Lỗi đọc tệp JSONL {}", source_label))?;
            match status {
                BoundedLine::Eof => break,
                BoundedLine::TooLong => {
                    line_no += 1;
                    report.rejected_records += 1;
                    push_warning(
                        &mut report.warnings,
                        format!("{source_label}: dòng {line_no} vượt giới hạn 4 MiB, đã bỏ qua."),
                    );
                    continue;
                }
                BoundedLine::Ok => {
                    line_no += 1;
                }
            }

            let line_str = match std::str::from_utf8(&line_buf) {
                Ok(s) => s.trim_start_matches('\u{feff}').trim(),
                Err(_) => {
                    bail!(
                        "Tệp {} không phải văn bản UTF-8 hợp lệ (dòng {}). Không thể nhập dữ liệu nhị phân/mã hóa trực tiếp.",
                        source_label,
                        line_no
                    );
                }
            };
            if line_str.is_empty() {
                continue;
            }

            let val: Value = match serde_json::from_str(line_str) {
                Ok(v) => v,
                Err(_) => {
                    report.rejected_records += 1;
                    push_warning(
                        &mut report.warnings,
                        format!("{source_label}: dòng {line_no} JSON không hợp lệ, đã bỏ qua."),
                    );
                    continue;
                }
            };
            let Some(obj) = val.as_object() else {
                report.rejected_records += 1;
                push_warning(
                    &mut report.warnings,
                    format!("{source_label}: dòng {line_no} không phải đối tượng JSON."),
                );
                continue;
            };

            match parse_desktop_export_record(obj, own_id, &index_thread_names) {
                Ok((thread_meta, msg)) => {
                    any_valid_in_file = true;
                    threads
                        .entry(thread_meta.thread_id.clone())
                        .and_modify(|agg| {
                            if agg.name.is_empty() && !thread_meta.name.is_empty() {
                                agg.name = thread_meta.name.clone();
                            }
                            agg.is_group = agg.is_group || thread_meta.is_group;
                            if thread_meta.last_ts > agg.last_ts {
                                agg.last_ts = thread_meta.last_ts;
                            }
                        })
                        .or_insert(thread_meta);

                    if seen_msg_ids.insert(msg.msg_id.clone()) {
                        messages.push(msg);
                    } else {
                        report.skipped_duplicates += 1;
                    }
                }
                Err(reason) => {
                    report.rejected_records += 1;
                    push_warning(
                        &mut report.warnings,
                        format!("{source_label}: dòng {line_no} bị từ chối ({reason})."),
                    );
                }
            }
        }

        if any_valid_in_file {
            files_read.push(source_label);
        }
    }

    if messages.is_empty() && threads.is_empty() {
        bail!(
            "Không đọc được bản ghi tin nhắn JSONL hợp lệ nào ({} bản ghi bị từ chối).",
            report.rejected_records
        );
    }

    persist_import_batch(dst, &threads, &messages, &files_read, report)
}

fn parse_desktop_export_record(
    obj: &Map<String, Value>,
    own_id: Option<&str>,
    index_thread_names: &HashMap<String, String>,
) -> std::result::Result<(ThreadAggregate, StoredMessage), &'static str> {
    let raw_msg_id = get_non_null(obj, &["msgId", "msg_id"])
        .and_then(json_scalar_to_string)
        .filter(|s| is_valid_identifier(s))
        .ok_or("thiếu hoặc sai msgId")?;

    let raw_thread_id = get_non_null(obj, &["threadId", "thread_id"])
        .and_then(json_scalar_to_string)
        .ok_or("thiếu threadId")?;

    let explicit_is_group = get_non_null(obj, &["isGroup", "is_group"]).and_then(parse_bool_flex);

    let (thread_id, is_group) =
        canonicalize_thread_id(&raw_thread_id, explicit_is_group).ok_or("threadId không hợp lệ")?;

    let ts = extract_timestamp_ms(obj).ok_or("thiếu hoặc sai timestamp")?;

    let sender_id = get_non_null(obj, &["senderId", "sender_id"])
        .and_then(json_scalar_to_string)
        .filter(|s| is_valid_sender_id(s))
        .ok_or("thiếu senderId")?;

    let is_outgoing = if sender_id == "0" {
        true
    } else if let Some(own) = own_id {
        sender_id == own
    } else if let Some(flag) =
        get_non_null(obj, &["isOutgoing", "is_outgoing"]).and_then(parse_bool_flex)
    {
        flag
    } else {
        return Err("không xác định được hướng gửi/nhận vì thiếu account owner");
    };

    let sender_name = get_non_null(obj, &["senderName", "sender_name"])
        .and_then(Value::as_str)
        .map(|s| to_nfc(s.trim()).into_owned())
        .unwrap_or_default();

    let raw_thread_name = get_non_null(obj, &["threadName", "thread_name"])
        .and_then(Value::as_str)
        .map(|s| to_nfc(s.trim()).into_owned())
        .unwrap_or_default();
    let thread_name = if !raw_thread_name.is_empty()
        && raw_thread_name != raw_thread_id
        && raw_thread_name != thread_id
    {
        raw_thread_name
    } else {
        index_thread_names
            .get(&thread_id)
            .cloned()
            .unwrap_or_default()
    };

    let (msg_type, kind) = resolve_export_msg_type(get_non_null(obj, &["type", "msgType"]))?;
    let mut text = obj
        .get("text")
        .and_then(Value::as_str)
        .map(|s| to_nfc(s).into_owned())
        .unwrap_or_default();

    let mut meta = Map::new();

    if let Some(cli_id) = get_non_null(obj, &["cliMsgId", "cli_msg_id"])
        .and_then(json_scalar_to_string)
        .filter(|s| is_valid_identifier(s))
    {
        meta.insert("cli_msg_id".into(), Value::String(cli_id));
    }

    if let Some(quote) = obj.get("quote").and_then(Value::as_object) {
        if let Some(q_text) = quote
            .get("text")
            .and_then(Value::as_str)
            .map(|s| to_nfc(s.trim()).into_owned())
            .filter(|s| !s.is_empty())
        {
            meta.insert("reply_to_text".into(), Value::String(q_text));
        }
        if let Some(q_sender) = quote
            .get("sender")
            .and_then(Value::as_str)
            .map(|s| to_nfc(s.trim()).into_owned())
            .filter(|s| !s.is_empty())
        {
            meta.insert("reply_to_sender".into(), Value::String(q_sender));
        }
    }

    let mut attachment_filename: Option<String> = None;
    if let Some(att) = obj.get("attachment").and_then(Value::as_object) {
        let url = att
            .get("url")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|u| is_safe_http_url(u))
            .map(str::to_string);
        let thumb = att
            .get("thumb")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|u| is_safe_http_url(u))
            .map(str::to_string);
        let filename = att
            .get("filename")
            .and_then(Value::as_str)
            .map(|s| to_nfc(s.trim()).into_owned())
            .filter(|s| !s.is_empty());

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
        if let Some(ref fname) = filename {
            meta.insert("link_title".into(), Value::String(fname.clone()));
            attachment_filename = Some(fname.clone());
        }
        if kind == MessageKind::Video {
            meta.insert("link_src".into(), Value::String("Video Zalo".into()));
            meta.entry("link_title".to_string())
                .or_insert_with(|| Value::String("Video".into()));
        }
        if let (Some(w), Some(h)) = (
            att.get("width").and_then(parse_positive_u32),
            att.get("height").and_then(parse_positive_u32),
        ) {
            meta.insert("media_size".into(), serde_json::json!([w, h]));
        }
    }

    if text.trim().is_empty() {
        text = fallback_text_for_kind(kind, attachment_filename.as_deref());
    }

    let raw_json = if meta.is_empty() {
        String::new()
    } else {
        Value::Object(meta).to_string()
    };

    let agg = ThreadAggregate {
        thread_id: thread_id.clone(),
        name: thread_name,
        is_group,
        last_ts: ts,
    };

    let stored = StoredMessage {
        msg_id: raw_msg_id,
        thread_id,
        sender_id,
        sender_name,
        text,
        msg_type: msg_type.to_string(),
        ts,
        is_outgoing,
        raw_json,
    };

    Ok((agg, stored))
}

fn import_plaintext_backup_dir(
    conversation_files: &[PathBuf],
    message_file: &Path,
    dst: &mut MessageStore,
    expected_account_uin: Option<&str>,
    report: &mut ImportReport,
) -> Result<()> {
    let prefix_uin = extract_backup_filename_uin(message_file);
    if let (Some(prefix), Some(expected)) = (
        prefix_uin.as_deref(),
        expected_account_uin
            .map(str::trim)
            .filter(|s| is_valid_identifier(s)),
    ) {
        if prefix != expected {
            bail!(
                "Tệp sao lưu *_zmessage.zdb thuộc tài khoản khác với tài khoản đang đăng nhập (từ chối nhập để tránh trộn dữ liệu)."
            );
        }
    }

    let mut threads: BTreeMap<String, ThreadAggregate> = BTreeMap::new();
    let mut raw_to_canonical: HashMap<String, String> = HashMap::new();
    let mut files_read: Vec<String> = Vec::new();

    for conv_path in conversation_files {
        let label = source_display_label(conv_path);
        let file = File::open(conv_path)
            .with_context(|| format!("Không thể mở tệp hội thoại {}", conv_path.display()))?;
        let mut reader = BufReader::new(file);
        let mut line_buf = Vec::new();
        let mut line_no: usize = 0;

        loop {
            line_buf.clear();
            match read_bounded_line(&mut reader, &mut line_buf, MAX_JSONL_LINE_BYTES)? {
                BoundedLine::Eof => break,
                BoundedLine::TooLong => {
                    bail!("Tệp hội thoại {} có dòng vượt 4 MiB.", label);
                }
                BoundedLine::Ok => line_no += 1,
            }
            let line_str = std::str::from_utf8(&line_buf).map_err(|_| {
                anyhow!(
                    "Tệp {} không phải JSONL văn bản thuần UTF-8 (có thể đã bị mã hóa).",
                    label
                )
            })?;
            let trimmed = line_str.trim_start_matches('\u{feff}').trim();
            if trimmed.is_empty() {
                continue;
            }
            let val: Value = serde_json::from_str(trimmed).map_err(|_| {
                anyhow!(
                    "Tệp hội thoại {} dòng {} không phải JSON hợp lệ.",
                    label,
                    line_no
                )
            })?;
            let Some(obj) = val.as_object() else {
                continue;
            };
            let Some(raw_uid) = obj.get("userId").and_then(json_scalar_to_string) else {
                continue;
            };
            let explicit_group = obj.get("isGroup").and_then(parse_bool_flex);
            let Some((canon_id, is_group)) = canonicalize_thread_id(&raw_uid, explicit_group)
            else {
                continue;
            };
            if threads.contains_key(&canon_id) {
                bail!(
                    "Tệp hội thoại {} chứa thread trùng lặp hoặc xung đột mã hội thoại (dòng {}).",
                    label,
                    line_no
                );
            }
            let display_name = get_non_null(obj, &["displayName", "name"])
                .and_then(Value::as_str)
                .map(|s| to_nfc(s.trim()).into_owned())
                .unwrap_or_default();
            threads.insert(
                canon_id.clone(),
                ThreadAggregate {
                    thread_id: canon_id.clone(),
                    name: display_name,
                    is_group,
                    last_ts: 0,
                },
            );
            raw_to_canonical.insert(raw_uid, canon_id.clone());
            raw_to_canonical.insert(canon_id.clone(), canon_id);
        }
        files_read.push(label);
    }

    if threads.is_empty() {
        bail!("Không tìm thấy hội thoại hợp lệ nào trong các tệp *_zconversation.zdb.");
    }

    let own_id = expected_account_uin
        .map(str::trim)
        .filter(|s| is_valid_identifier(s))
        .or(prefix_uin.as_deref());

    let msg_label = source_display_label(message_file);
    let file = File::open(message_file)
        .with_context(|| format!("Không thể mở tệp tin nhắn {}", message_file.display()))?;
    let mut reader = BufReader::new(file);
    let mut line_buf = Vec::new();
    let mut line_no: usize = 0;
    let mut messages: Vec<StoredMessage> = Vec::new();
    let mut seen_msg_ids: HashSet<String> = HashSet::new();

    loop {
        line_buf.clear();
        match read_bounded_line(&mut reader, &mut line_buf, MAX_JSONL_LINE_BYTES)? {
            BoundedLine::Eof => break,
            BoundedLine::TooLong => {
                line_no += 1;
                report.rejected_records += 1;
                push_warning(
                    &mut report.warnings,
                    format!("{msg_label}: dòng {line_no} vượt giới hạn 4 MiB, đã bỏ qua."),
                );
                continue;
            }
            BoundedLine::Ok => line_no += 1,
        }
        let line_str = std::str::from_utf8(&line_buf).map_err(|_| {
            anyhow!(
                "Tệp {} không phải JSONL văn bản thuần UTF-8 (có thể đã bị mã hóa).",
                msg_label
            )
        })?;
        let trimmed = line_str.trim_start_matches('\u{feff}').trim();
        if trimmed.is_empty() {
            continue;
        }
        let val: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(_) => {
                report.rejected_records += 1;
                push_warning(
                    &mut report.warnings,
                    format!("{msg_label}: dòng {line_no} JSON không hợp lệ, đã bỏ qua."),
                );
                continue;
            }
        };
        let Some(obj) = val.as_object() else {
            report.rejected_records += 1;
            continue;
        };

        match parse_plaintext_backup_message(obj, own_id, &raw_to_canonical) {
            Ok((canon_tid, msg)) => {
                if let Some(agg) = threads.get_mut(&canon_tid) {
                    if msg.ts > agg.last_ts {
                        agg.last_ts = msg.ts;
                    }
                }
                if seen_msg_ids.insert(msg.msg_id.clone()) {
                    messages.push(msg);
                } else {
                    report.skipped_duplicates += 1;
                }
            }
            Err(reason) => {
                report.rejected_records += 1;
                push_warning(
                    &mut report.warnings,
                    format!("{msg_label}: dòng {line_no} bị từ chối ({reason})."),
                );
            }
        }
    }

    files_read.push(msg_label);
    if messages.is_empty() {
        bail!(
            "Không đọc được tin nhắn hợp lệ nào từ bản sao lưu JSONL ({} bản ghi bị từ chối).",
            report.rejected_records
        );
    }

    persist_import_batch(dst, &threads, &messages, &files_read, report)
}

fn parse_plaintext_backup_message(
    obj: &Map<String, Value>,
    own_id: Option<&str>,
    raw_to_canonical: &HashMap<String, String>,
) -> std::result::Result<(String, StoredMessage), &'static str> {
    let msg_id = obj
        .get("msgId")
        .and_then(json_scalar_to_string)
        .filter(|s| is_valid_identifier(s))
        .ok_or("thiếu hoặc sai msgId")?;

    let raw_to = obj
        .get("toUid")
        .and_then(json_scalar_to_string)
        .ok_or("thiếu toUid")?;
    let canon_tid = raw_to_canonical
        .get(&raw_to)
        .or_else(|| {
            canonicalize_thread_id(&raw_to, None).and_then(|(cid, _)| raw_to_canonical.get(&cid))
        })
        .cloned()
        .ok_or("toUid không khớp hội thoại trong *_zconversation.zdb")?;

    let sender_id = obj
        .get("fromUid")
        .and_then(json_scalar_to_string)
        .filter(|s| is_valid_sender_id(s))
        .ok_or("thiếu fromUid")?;

    let ts = obj
        .get("serverTime")
        .and_then(parse_positive_i64)
        .ok_or("thiếu hoặc sai serverTime")?;

    let is_outgoing = if sender_id == "0" {
        true
    } else if let Some(own) = own_id {
        sender_id == own
    } else {
        return Err("không xác định được hướng gửi/nhận vì thiếu tài khoản đăng nhập");
    };

    let sender_name = obj
        .get("dName")
        .and_then(Value::as_str)
        .map(|s| to_nfc(s.trim()).into_owned())
        .unwrap_or_default();

    let msg_type_code = obj
        .get("msgType")
        .and_then(parse_i64_flex)
        .ok_or("thiếu msgType")?;
    let payload = obj.get("message").unwrap_or(&Value::Null);

    let mut meta = Map::new();
    if let Some(cli_id) = obj
        .get("cliMsgId")
        .and_then(json_scalar_to_string)
        .filter(|s| is_valid_identifier(s))
    {
        meta.insert("cli_msg_id".into(), Value::String(cli_id));
    }

    let (msg_type, text) = match (msg_type_code, payload) {
        (1, Value::String(s)) => ("webchat", to_nfc(s).into_owned()),
        (2 | 11, Value::Object(m)) => {
            let url = pick_safe_url(m, &["oriUrl", "hdUrl", "normalUrl", "href", "url"]);
            let thumb = pick_safe_url(m, &["thumbUrl", "thumb"]);
            if let Some(ref u) = url {
                meta.insert("link_url".into(), Value::String(u.clone()));
                meta.insert("photo_original_url".into(), Value::String(u.clone()));
            }
            if let Some(ref th) = thumb.or(url) {
                meta.insert("link_thumb".into(), Value::String(th.clone()));
            }
            let caption = pick_nfc_str(m, &["title", "description", "text"])
                .unwrap_or_else(|| "[Hình ảnh]".into());
            ("chat.photo", caption)
        }
        (7, Value::Object(m)) => {
            let url = pick_safe_url(m, &["oriUrl", "hdUrl", "normalUrl", "href", "url"]);
            let thumb = pick_safe_url(m, &["thumbUrl", "thumb"]);
            if let Some(ref u) = url {
                meta.insert("link_url".into(), Value::String(u.clone()));
            }
            if let Some(ref th) = thumb.or(url) {
                meta.insert("link_thumb".into(), Value::String(th.clone()));
            }
            ("chat.gif", "[GIF]".into())
        }
        (4, Value::Object(m)) => {
            if let Some(sid) = get_non_null(m, &["id", "stickerId"]).and_then(parse_positive_u64) {
                meta.insert("stickerId".into(), Value::from(sid));
            }
            if let Some(cid) = get_non_null(m, &["catId", "cateId"]).and_then(parse_positive_u64) {
                meta.insert("cateId".into(), Value::from(cid));
            }
            if let Some(st) = m.get("type").and_then(parse_positive_u32) {
                meta.insert("type".into(), Value::from(st));
            }
            ("chat.sticker", "[Sticker]".into())
        }
        (18, Value::Object(m)) => {
            if let Some(u) = pick_safe_url(m, &["href", "url", "oriUrl", "normalUrl"]) {
                meta.insert("link_url".into(), Value::String(u));
            }
            if let Some(th) = pick_safe_url(m, &["thumbUrl", "thumb"]) {
                meta.insert("link_thumb".into(), Value::String(th));
            }
            meta.insert("link_src".into(), Value::String("Video Zalo".into()));
            meta.insert("link_title".into(), Value::String("Video".into()));
            ("chat.video.msg", "[Video]".into())
        }
        (19, Value::Object(m)) => {
            if let Some(u) = pick_safe_url(m, &["href", "url", "fileUrl"]) {
                meta.insert("link_url".into(), Value::String(u));
            }
            let title = pick_nfc_str(m, &["title", "fileName", "name"]);
            if let Some(ref t) = title {
                meta.insert("link_title".into(), Value::String(t.clone()));
            }
            let display = title
                .map(|t| format!("[Tập tin] {t}"))
                .unwrap_or_else(|| "[Tập tin]".into());
            ("share.file", display)
        }
        (20, _) => ("chat.undo", "[Tin nhắn đã thu hồi]".into()),
        _ => return Err("loại msgType/payload chưa được hỗ trợ"),
    };

    let raw_json = if meta.is_empty() {
        String::new()
    } else {
        Value::Object(meta).to_string()
    };

    let stored = StoredMessage {
        msg_id,
        thread_id: canon_tid.clone(),
        sender_id,
        sender_name,
        text,
        msg_type: msg_type.to_string(),
        ts,
        is_outgoing,
        raw_json,
    };

    Ok((canon_tid, stored))
}

fn persist_import_batch(
    dst: &mut MessageStore,
    threads: &BTreeMap<String, ThreadAggregate>,
    messages: &[StoredMessage],
    files_read: &[String],
    report: &mut ImportReport,
) -> Result<()> {
    dst.conn.execute_batch("BEGIN IMMEDIATE")?;
    let step = (|| -> Result<(usize, usize, usize)> {
        let mut thread_count = 0usize;
        let mut inserted_count = 0usize;
        let mut duplicate_count = 0usize;

        for agg in threads.values() {
            let st = StoredThread {
                thread_id: agg.thread_id.clone(),
                name: agg.name.clone(),
                is_group: agg.is_group,
                last_ts: agg.last_ts,
                vanish_duration_sec: 0,
                vanish_started_at_sec: 0,
                last_read_msg_id: String::new(),
            };
            dst.upsert_thread(&st)?;
            thread_count += 1;
        }

        for msg in messages {
            if dst.insert_imported_message(msg)? {
                inserted_count += 1;
            } else {
                duplicate_count += 1;
            }
        }
        Ok((thread_count, inserted_count, duplicate_count))
    })();

    match step.and_then(|counts| Ok(dst.conn.execute_batch("COMMIT").map(|()| counts)?)) {
        Ok((t_cnt, m_cnt, dup_cnt)) => {
            report.threads_imported += t_cnt;
            report.messages_imported += m_cnt;
            report.skipped_duplicates += dup_cnt;
            for src in files_read {
                report.sources_read.push(src.clone());
            }
            Ok(())
        }
        Err(e) => {
            let _ = dst.conn.execute_batch("ROLLBACK");
            Err(e)
        }
    }
}

enum BoundedLine {
    Ok,
    Eof,
    TooLong,
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max_bytes: usize,
) -> std::io::Result<BoundedLine> {
    out.clear();
    let mut exceeded = false;
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            if out.is_empty() && !exceeded {
                return Ok(BoundedLine::Eof);
            }
            return Ok(if exceeded {
                BoundedLine::TooLong
            } else {
                BoundedLine::Ok
            });
        }
        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            let take = nl_pos + 1;
            if !exceeded && out.len() + take <= max_bytes {
                out.extend_from_slice(&available[..take]);
            } else {
                exceeded = true;
            }
            reader.consume(take);
            return Ok(if exceeded {
                BoundedLine::TooLong
            } else {
                BoundedLine::Ok
            });
        }
        let chunk_len = available.len();
        if !exceeded && out.len() + chunk_len <= max_bytes {
            out.extend_from_slice(available);
        } else {
            exceeded = true;
        }
        reader.consume(chunk_len);
    }
}

fn get_non_null<'a>(obj: &'a Map<String, Value>, keys: &[&str]) -> Option<&'a Value> {
    keys.iter()
        .find_map(|k| obj.get(*k).filter(|v| !v.is_null()))
}

fn resolve_export_msg_type(
    raw: Option<&Value>,
) -> std::result::Result<(&'static str, MessageKind), &'static str> {
    let Some(val) = raw.filter(|v| !v.is_null()) else {
        return Ok(("webchat", MessageKind::Text));
    };
    if let Some(code) = parse_i64_flex(val) {
        if let Some(wire) = internal_type_to_wire_name(code) {
            return Ok((wire, MessageKind::from_wire_name(wire)));
        }
        return Ok(("chat.text", MessageKind::Unknown));
    }
    if let Some(s) = val.as_str() {
        let trimmed = s.trim();
        let kind = MessageKind::from_wire_name(trimmed);
        if kind != MessageKind::Unknown {
            return Ok((canonical_wire_for_kind(kind), kind));
        }
    }
    Err("trường type không hợp lệ")
}

fn canonical_wire_for_kind(kind: MessageKind) -> &'static str {
    match kind {
        MessageKind::Text => "webchat",
        MessageKind::Photo => "chat.photo",
        MessageKind::Video => "chat.video.msg",
        MessageKind::Voice => "chat.voice",
        MessageKind::Sticker => "chat.sticker",
        MessageKind::File => "share.file",
        MessageKind::Link => "chat.recommended",
        MessageKind::Location => "chat.location.new",
        MessageKind::Contact => "chat.contact",
        MessageKind::Gif => "chat.gif",
        MessageKind::Recall => "chat.undo",
        MessageKind::System => "chat.system",
        MessageKind::Action => "chat.list.action",
        MessageKind::WebContent => "chat.webcontent",
        MessageKind::Delete => "chat.delete",
        MessageKind::Unknown => "chat.text",
    }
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

fn extract_timestamp_ms(obj: &Map<String, Value>) -> Option<i64> {
    if let Some(ts) = ["timestamp", "ts", "serverTime"]
        .iter()
        .find_map(|k| obj.get(*k).and_then(parse_positive_i64))
    {
        return Some(ts);
    }
    if let Some(iso) = obj.get("isoTime").and_then(Value::as_str) {
        if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(iso.trim()) {
            let ms = dt.timestamp_millis();
            if ms > 0 {
                return Some(ms);
            }
        }
    }
    None
}

fn extract_backup_filename_uin(path: &Path) -> Option<String> {
    let name = path.file_name()?.to_str()?;
    let lower = name.to_ascii_lowercase();
    let prefix_len = lower.strip_suffix("_zmessage.zdb")?.len();
    let prefix = name.get(..prefix_len)?.trim();
    if !prefix.is_empty()
        && prefix.bytes().all(|b| b.is_ascii_digit())
        && is_valid_identifier(prefix)
    {
        Some(prefix.to_string())
    } else {
        None
    }
}

fn json_scalar_to_string(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => {
            let t = s.trim();
            (!t.is_empty()).then(|| t.to_string())
        }
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                Some(u.to_string())
            } else {
                n.as_i64().filter(|&i| i >= 0).map(|i| i.to_string())
            }
        }
        _ => None,
    }
}

fn is_valid_identifier(s: &str) -> bool {
    !s.is_empty()
        && s != "0"
        && !s.eq_ignore_ascii_case("null")
        && !s.eq_ignore_ascii_case("undefined")
}

fn is_valid_sender_id(s: &str) -> bool {
    !s.is_empty() && !s.eq_ignore_ascii_case("null") && !s.eq_ignore_ascii_case("undefined")
}

fn parse_bool_flex(v: &Value) -> Option<bool> {
    match v {
        Value::Bool(b) => Some(*b),
        Value::Number(n) => match n.as_i64() {
            Some(0) => Some(false),
            Some(1) => Some(true),
            _ => None,
        },
        _ => None,
    }
}

fn parse_i64_flex(v: &Value) -> Option<i64> {
    match v {
        Value::Number(n) => n.as_i64(),
        Value::String(s) => s.trim().parse::<i64>().ok(),
        _ => None,
    }
}

fn parse_positive_i64(v: &Value) -> Option<i64> {
    parse_i64_flex(v).filter(|&n| n > 0)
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

fn source_display_label(path: &Path) -> String {
    match (
        path.parent()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str()),
        path.file_name().and_then(|n| n.to_str()),
    ) {
        (Some(parent), Some(file)) if file.eq_ignore_ascii_case("transcript.jsonl") => {
            format!("{parent}/{file}")
        }
        (_, Some(file)) => file.to_string(),
        _ => path.display().to_string(),
    }
}

fn push_warning(warnings: &mut Vec<String>, msg: String) {
    if warnings.len() < MAX_WARNING_SAMPLES {
        warnings.push(msg);
    }
}

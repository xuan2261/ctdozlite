use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use zalo_rust::chat::{Thread, VANISH_EXPIRED_TEXT};
use zalo_rust::jsonl_import::{
    canonicalize_thread_id, internal_type_to_wire_name, MAX_JSONL_LINE_BYTES,
};
use zalo_rust::message_model::MessageKind;
use zalo_rust::store::{
    import_history_from_path, import_history_from_path_for_account, MessageStore, StoredMessage,
    VANISH_TOMBSTONE_JSON,
};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let id = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("ctdozlite_{prefix}_{}_{}", std::process::id(), id));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn sample_stored_msg(
    thread_id: &str,
    msg_id: &str,
    text: &str,
    ts: i64,
    is_outgoing: bool,
) -> StoredMessage {
    StoredMessage {
        msg_id: msg_id.into(),
        thread_id: thread_id.into(),
        sender_id: if is_outgoing { "0".into() } else { "u1".into() },
        sender_name: if is_outgoing {
            "Me".into()
        } else {
            "Alice".into()
        },
        text: text.into(),
        msg_type: "webchat".into(),
        ts,
        is_outgoing,
        raw_json: String::new(),
    }
}

#[test]
fn canonicalize_thread_id_normalizes_groups_and_rejects_invalid() {
    assert_eq!(
        canonicalize_thread_id("g900123456", None),
        Some(("900123456".into(), true))
    );
    assert_eq!(
        canonicalize_thread_id("G900123456", Some(true)),
        Some(("900123456".into(), true))
    );
    assert_eq!(
        canonicalize_thread_id("200123456", None),
        Some(("200123456".into(), false))
    );
    assert_eq!(
        canonicalize_thread_id("200123456", Some(true)),
        Some(("200123456".into(), true))
    );
    assert_eq!(canonicalize_thread_id("", None), None);
    assert_eq!(canonicalize_thread_id("0", None), None);
    assert_eq!(canonicalize_thread_id("null", None), None);
    assert_eq!(canonicalize_thread_id("undefined", None), None);
    assert_eq!(canonicalize_thread_id("g0", None), None);
}

#[test]
fn internal_type_mapping_matches_desktop_ui_codes_not_archive_codes() {
    assert_eq!(internal_type_to_wire_name(1), Some("webchat"));
    assert_eq!(internal_type_to_wire_name(2), Some("chat.photo"));
    assert_eq!(internal_type_to_wire_name(11), Some("chat.photo"));
    assert_eq!(internal_type_to_wire_name(3), Some("chat.voice"));
    assert_eq!(internal_type_to_wire_name(4), Some("chat.sticker"));
    assert_eq!(internal_type_to_wire_name(6), Some("chat.contact"));
    assert_eq!(internal_type_to_wire_name(7), Some("chat.gif"));
    assert_eq!(internal_type_to_wire_name(17), Some("chat.location.new"));
    assert_eq!(internal_type_to_wire_name(18), Some("chat.video.msg"));
    assert_eq!(internal_type_to_wire_name(19), Some("share.file"));
    assert_eq!(internal_type_to_wire_name(20), Some("chat.undo"));
    assert_eq!(internal_type_to_wire_name(999), None);
}

#[test]
fn desktop_export_dir_imports_dm_group_nfc_media_and_is_idempotent() {
    let dir = TempDirGuard::new("desktop_export");
    let export_dir = dir.path.join("zalo_export");
    let dm_dir = export_dir.join("Nguyen_Van_A");
    let grp_dir = export_dir.join("Nhom_Du_An");
    fs::create_dir_all(&dm_dir).unwrap();
    fs::create_dir_all(&grp_dir).unwrap();

    fs::write(
        export_dir.join("index.json"),
        r#"{
            "account": "100001",
            "window": {"since": null, "until": null},
            "totalMessages": 5,
            "windowMessages": 5,
            "attachments": null,
            "threads": [
                {"id": "200002", "name": "Nguye\u0302\u0303n Va\u0306n A", "count": 3, "total": 3, "minTs": 1700000001000, "maxTs": 1700000003000},
                {"id": "g900009", "name": "Nho\u0301m Du\u031b\u0323 A\u0301n", "count": 2, "total": 2, "minTs": 1700000004000, "maxTs": 1700000005000}
            ]
        }"#,
    )
    .unwrap();

    // Includes decomposed NFD Vietnamese text, distinct IDs with same text/ts, isoTime fallback,
    // safe https attachment with string dimensions, unsafe javascript: URL rejection, and quote.
    let dm_jsonl = concat!(
        r#"{"threadId":"200002","threadName":"Nguye\u0302\u0303n Va\u0306n A","msgId":"m1","cliMsgId":"c1","senderId":"200002","senderName":"Tie\u0302\u0301ng Vie\u0323\u0302t","timestamp":1700000001000,"isoTime":"2023-11-15T05:13:21+07:00","type":1,"text":"Xin cha\u0300o the\u0302\u0301 gio\u031b\u0301i","attachment":null,"quote":{"text":"Tin go\u0302\u0301c","sender":"Bo\u0301p"}}"#,
        "\n",
        r#"{"threadId":"200002","threadName":"200002","msgId":"m2","cliMsgId":null,"senderId":"100001","senderName":null,"timestamp":1700000001000,"isoTime":null,"type":1,"text":"Xin cha\u0300o the\u0302\u0301 gio\u031b\u0301i","attachment":null,"quote":null}"#,
        "\n",
        r#"{"threadId":"200002","threadName":"200002","msgId":"m3","cliMsgId":"c3","senderId":"200002","senderName":"An","timestamp":null,"isoTime":"2023-11-15T05:13:23+07:00","type":2,"text":"","attachment":{"url":"https://cdn.example.invalid/pic.jpg","filename":"pic.jpg","thumb":"https://cdn.example.invalid/thumb.jpg","width":"1280","height":720},"quote":null}"#,
        "\n",
        r#"{"threadId":"200002","threadName":"200002","msgId":"m_unsafe","cliMsgId":null,"senderId":"200002","senderName":"An","timestamp":1700000003500,"isoTime":null,"type":19,"text":"","attachment":{"url":"javascript:alert(1)","filename":"bao_cao.pdf"},"quote":null}"#,
        "\n"
    );
    fs::write(dm_dir.join("transcript.jsonl"), dm_jsonl).unwrap();

    let grp_jsonl = concat!(
        r#"{"threadId":"g900009","threadName":"Nho\u0301m Du\u031b\u0323 A\u0301n","msgId":"gm1","cliMsgId":"gc1","senderId":"300003","senderName":"Bi\u0300nh","timestamp":1700000004000,"isoTime":null,"type":18,"text":"","attachment":{"url":"https://cdn.example.invalid/demo.mp4","filename":"demo.mp4"},"quote":null}"#,
        "\n",
        r#"{"threadId":"g900009","threadName":"g900009","msgId":"gm2","cliMsgId":null,"senderId":"100001","senderName":null,"timestamp":1700000005000,"isoTime":null,"type":20,"text":"","attachment":null,"quote":null}"#,
        "\n"
    );
    fs::write(grp_dir.join("transcript.jsonl"), grp_jsonl).unwrap();

    let db_path = dir.path.join("target.db");
    let db_str = db_path.to_str().unwrap();

    let report = import_history_from_path_for_account(&export_dir, db_str, Some("100001")).unwrap();
    assert_eq!(report.threads_imported, 2);
    assert_eq!(report.messages_imported, 6);
    assert_eq!(report.skipped_duplicates, 0);
    assert_eq!(report.rejected_records, 0);
    assert_eq!(report.sources_read.len(), 2);

    let store = MessageStore::open(db_str).unwrap();
    let mut threads = Vec::new();
    store.hydrate_threads(&mut threads, 50).unwrap();
    assert_eq!(threads.len(), 2);

    let dm = threads.iter().find(|t| t.id == "200002").unwrap();
    assert!(!dm.is_group);
    assert_eq!(dm.name, "Nguyễn Văn A");
    assert_eq!(dm.messages.len(), 4);

    let m1 = dm.messages.iter().find(|m| m.id == "m1").unwrap();
    assert!(!m1.is_outgoing);
    assert_eq!(m1.text, "Xin chào thế giới");
    assert_eq!(m1.sender, "Tiếng Việt");
    assert_eq!(m1.reply_to_text.as_deref(), Some("Tin gốc"));
    assert_eq!(m1.reply_to_sender.as_deref(), Some("Bóp"));
    assert_eq!(m1.kind, MessageKind::Text);

    let m2 = dm.messages.iter().find(|m| m.id == "m2").unwrap();
    assert!(m2.is_outgoing);
    assert_eq!(m2.text, "Xin chào thế giới");

    let m3 = dm.messages.iter().find(|m| m.id == "m3").unwrap();
    assert_eq!(m3.kind, MessageKind::Photo);
    assert_eq!(m3.ts, 1_700_000_003_000);
    assert_eq!(
        m3.photo_original_url.as_deref(),
        Some("https://cdn.example.invalid/pic.jpg")
    );
    assert_eq!(m3.media_size, Some([1280, 720]));

    let m_unsafe = dm.messages.iter().find(|m| m.id == "m_unsafe").unwrap();
    assert_eq!(m_unsafe.kind, MessageKind::File);
    assert_eq!(m_unsafe.link_url, None);
    assert_eq!(m_unsafe.link_title.as_deref(), Some("bao_cao.pdf"));

    let grp = threads.iter().find(|t| t.id == "900009").unwrap();
    assert!(grp.is_group);
    assert_eq!(grp.name, "Nhóm Dự Án");
    assert_eq!(grp.messages.len(), 2);
    let gm1 = grp.messages.iter().find(|m| m.id == "gm1").unwrap();
    assert_eq!(gm1.kind, MessageKind::Video);
    let gm2 = grp.messages.iter().find(|m| m.id == "gm2").unwrap();
    assert_eq!(gm2.kind, MessageKind::Recall);
    assert!(gm2.is_outgoing);
    assert_eq!(gm2.text, "[Tin nhắn đã thu hồi]");

    // Idempotent re-import must not duplicate messages or fail (INV-4).
    let report2 =
        import_history_from_path_for_account(&export_dir, db_str, Some("100001")).unwrap();
    assert_eq!(report2.messages_imported, 0);
    assert_eq!(report2.skipped_duplicates, 6);
    assert_eq!(store.count_messages("200002").unwrap(), 4);
    assert_eq!(store.count_messages("900009").unwrap(), 2);
}

#[test]
fn jsonl_import_preserves_existing_live_metadata_and_vanish_tombstones() {
    let dir = TempDirGuard::new("non_destructive");
    let db_path = dir.path.join("existing.db");
    let db_str = db_path.to_str().unwrap();

    {
        let mut store = MessageStore::open(db_str).unwrap();
        let mut rich_live = sample_stored_msg(
            "200002",
            "m_live",
            "Nội dung gốc có reaction",
            10_000,
            false,
        );
        rich_live.raw_json = r#"{"reactions":["❤️"],"is_pinned":true}"#.into();
        assert!(store.upsert_message(&rich_live).unwrap());

        let mut tombstone =
            sample_stored_msg("200002", "m_vanish", VANISH_EXPIRED_TEXT, 11_000, false);
        tombstone.raw_json = String::new();
        assert!(store.upsert_message(&tombstone).unwrap());
    }

    let jsonl_path = dir.path.join("transcript.jsonl");
    let payload = concat!(
        r#"{"threadId":"200002","threadName":"Alice","msgId":"m_live","cliMsgId":"c1","senderId":"200002","senderName":"Alice","timestamp":10000,"isoTime":null,"type":1,"text":"Old text","attachment":null,"quote":null}"#,
        "\n",
        r#"{"threadId":"200002","threadName":"Alice","msgId":"m_vanish","cliMsgId":"c2","senderId":"200002","senderName":"Alice","timestamp":11000,"isoTime":null,"type":1,"text":"Resurrected secret","attachment":null,"quote":null}"#,
        "\n",
        r#"{"threadId":"200002","threadName":"Alice","msgId":"m_old","cliMsgId":"c3","senderId":"200002","senderName":"Alice","timestamp":9000,"isoTime":null,"type":1,"text":"Tin cũ phục hồi","attachment":null,"quote":null}"#,
        "\n"
    );
    fs::write(&jsonl_path, payload).unwrap();

    let report = import_history_from_path_for_account(&jsonl_path, db_str, Some("100001")).unwrap();
    assert_eq!(report.messages_imported, 1);
    assert_eq!(report.skipped_duplicates, 2);

    let store = MessageStore::open(db_str).unwrap();
    let rows = store.messages_for("200002", 20).unwrap();
    assert_eq!(rows.len(), 3);

    let live = rows.iter().find(|r| r.msg_id == "m_live").unwrap();
    assert_eq!(live.text, "Nội dung gốc có reaction");
    assert!(live.raw_json.contains("is_pinned"));

    let vanish = rows.iter().find(|r| r.msg_id == "m_vanish").unwrap();
    assert_eq!(vanish.text, VANISH_EXPIRED_TEXT);
    assert_eq!(vanish.raw_json, VANISH_TOMBSTONE_JSON);

    let restored = rows.iter().find(|r| r.msg_id == "m_old").unwrap();
    assert_eq!(restored.text, "Tin cũ phục hồi");
}

#[test]
fn desktop_export_rejects_account_mismatch_and_ambiguous_or_malformed_records() {
    let dir = TempDirGuard::new("validation");
    let export_dir = dir.path.join("mismatch_export");
    let sub = export_dir.join("Chat");
    fs::create_dir_all(&sub).unwrap();
    fs::write(
        export_dir.join("index.json"),
        r#"{"account":"999999","threads":[{"id":"200002","name":"Alice"}]}"#,
    )
    .unwrap();
    fs::write(
        sub.join("transcript.jsonl"),
        r#"{"threadId":"200002","threadName":"Alice","msgId":"m1","senderId":"200002","timestamp":1000,"type":1,"text":"hi"}"#,
    )
    .unwrap();

    let db_path = dir.path.join("acc.db");
    let db_str = db_path.to_str().unwrap();

    let err = import_history_from_path_for_account(&export_dir, db_str, Some("100001"))
        .unwrap_err()
        .to_string();
    assert!(err.contains("không khớp"), "unexpected error: {err}");
    let store = MessageStore::open(db_str).unwrap();
    assert_eq!(store.count_messages("200002").unwrap(), 0);

    // Standalone JSONL without account owner or explicit isOutgoing must reject ambiguous sender.
    let ambig_path = dir.path.join("ambiguous.jsonl");
    fs::write(
        &ambig_path,
        concat!(
            r#"{"threadId":"200002","msgId":"m_ambig","senderId":"200002","timestamp":1000,"type":1,"text":"who sent?"}"#,
            "\n",
            r#"{"threadId":"200002","msgId":"null","senderId":"0","timestamp":2000,"type":1,"text":"bad id"}"#,
            "\n",
            r#"{"threadId":"200002","msgId":"m_nots","senderId":"0","timestamp":0,"type":1,"text":"no ts"}"#,
            "\n",
            "{not valid json\n"
        ),
    )
    .unwrap();
    let err2 = import_history_from_path(&ambig_path, db_str).unwrap_err();
    assert!(err2.to_string().contains("Không đọc được"));

    // Oversized line (> 4 MiB) is bounded and rejected without OOM while valid lines still import.
    let oversized_path = dir.path.join("oversized.jsonl");
    let mut big_content = String::with_capacity(MAX_JSONL_LINE_BYTES + 256);
    big_content.push_str(
        r#"{"threadId":"200002","msgId":"m_big","senderId":"0","timestamp":1000,"type":1,"text":""#,
    );
    big_content.extend(std::iter::repeat_n('a', MAX_JSONL_LINE_BYTES + 64));
    big_content.push_str("\"}\n");
    big_content.push_str(r#"{"threadId":"200002","msgId":"m_ok","senderId":"0","timestamp":2000,"type":1,"text":"ok"}"#);
    big_content.push('\n');
    fs::write(&oversized_path, big_content).unwrap();

    let rep =
        import_history_from_path_for_account(&oversized_path, db_str, Some("100001")).unwrap();
    assert_eq!(rep.messages_imported, 1);
    assert_eq!(rep.rejected_records, 1);
}

#[test]
fn plaintext_backup_jsonl_dir_imports_and_validates_strictly() {
    let dir = TempDirGuard::new("backup_jsonl");
    let backup_dir = dir.path.join("backup_v2");
    fs::create_dir_all(&backup_dir).unwrap();

    fs::write(
        backup_dir.join("100001_zconversation.zdb"),
        concat!(
            r#"{"userId":"200002","isGroup":false,"displayName":"Ba\u0323n Cu\u0303"}"#,
            "\n",
            r#"{"userId":"g800008","isGroup":1,"displayName":"Nho\u0301m Cu\u0303"}"#,
            "\n"
        ),
    )
    .unwrap();
    fs::write(
        backup_dir.join("100001_zmessage.zdb"),
        concat!(
            r#"{"msgId":"bm1","toUid":"200002","fromUid":"200002","cliMsgId":"bc1","serverTime":1700000100000,"dName":"Bạn Cũ","msgType":1,"message":"Xin chào backup"}"#,
            "\n",
            r#"{"msgId":"bm2","toUid":"g800008","fromUid":"100001","cliMsgId":"bc2","serverTime":1700000101000,"msgType":4,"message":{"id":42,"catId":7,"type":3}}"#,
            "\n",
            r#"{"msgId":"bm_orphan","toUid":"999999","fromUid":"100001","serverTime":1700000102000,"msgType":1,"message":"orphan"}"#,
            "\n",
            r#"{"msgId":"bm_unsup","toUid":"200002","fromUid":"100001","serverTime":1700000103000,"msgType":99,"message":{"x":1}}"#,
            "\n"
        ),
    )
    .unwrap();

    let db_path = dir.path.join("backup_target.db");
    let db_str = db_path.to_str().unwrap();

    let report = import_history_from_path_for_account(&backup_dir, db_str, Some("100001")).unwrap();
    assert_eq!(report.threads_imported, 2);
    assert_eq!(report.messages_imported, 2);
    assert_eq!(report.rejected_records, 2);

    let store = MessageStore::open(db_str).unwrap();
    let mut threads = Vec::new();
    store.hydrate_threads(&mut threads, 20).unwrap();
    let dm = threads.iter().find(|t| t.id == "200002").unwrap();
    assert_eq!(dm.name, "Bạn Cũ");
    assert_eq!(dm.messages.len(), 1);
    assert_eq!(dm.messages[0].text, "Xin chào backup");

    let grp = threads.iter().find(|t| t.id == "800008").unwrap();
    assert!(grp.is_group);
    assert_eq!(grp.messages.len(), 1);
    assert_eq!(grp.messages[0].kind, MessageKind::Sticker);
    assert_eq!(grp.messages[0].sticker_id, Some(42));
    assert_eq!(grp.messages[0].sticker_cate_id, Some(7));

    // Encrypted/binary .zdb must be rejected cleanly, never parsed as UTF-8.
    let bin_dir = dir.path.join("encrypted_zdb");
    fs::create_dir_all(&bin_dir).unwrap();
    fs::write(
        bin_dir.join("a_zconversation.zdb"),
        [0xff, 0xfe, 0x00, 0x80],
    )
    .unwrap();
    fs::write(bin_dir.join("a_zmessage.zdb"), [0xff, 0xfe, 0x00, 0x80]).unwrap();
    let err = import_history_from_path_for_account(&bin_dir, db_str, Some("100001")).unwrap_err();
    assert!(err.to_string().contains("UTF-8"));
}

#[test]
fn unreadable_native_zalo_data_dir_returns_error_not_silent_zero_success() {
    let dir = TempDirGuard::new("native_encrypted");
    let msg_dir = dir
        .path
        .join("Database")
        .join("_production")
        .join("100001")
        .join("Core")
        .join("Message");
    fs::create_dir_all(&msg_dir).unwrap();
    fs::write(msg_dir.join("200002.db"), vec![0x9a; 4096]).unwrap();

    let db_path = dir.path.join("dest.db");
    let err = import_history_from_path(&dir.path, db_path.to_str().unwrap())
        .unwrap_err()
        .to_string();
    assert!(err.contains("JSON/JSONL"), "unexpected error: {err}");
}

#[test]
fn delete_message_and_mark_outgoing_recalled_enforce_thread_and_direction_isolation() {
    let mut store = MessageStore::open(":memory:").unwrap();

    // Two distinct messages sharing the exact same millisecond timestamp in thread-a.
    store
        .upsert_message(&sample_stored_msg("thread-a", "msg-1", "first", 5000, true))
        .unwrap();
    store
        .upsert_message(&sample_stored_msg(
            "thread-a", "msg-2", "second", 5000, true,
        ))
        .unwrap();
    // An incoming message in thread-a and a message in thread-b.
    store
        .upsert_message(&sample_stored_msg(
            "thread-a", "msg-in", "incoming", 6000, false,
        ))
        .unwrap();
    store
        .upsert_message(&sample_stored_msg(
            "thread-b",
            "msg-b",
            "other thread",
            7000,
            true,
        ))
        .unwrap();

    // Deleting msg-1 by ID must NOT delete same-timestamp sibling msg-2.
    store.delete_message("thread-a", "msg-1", 5000).unwrap();
    let rows_a = store.messages_for("thread-a", 10).unwrap();
    assert_eq!(rows_a.len(), 2);
    assert!(rows_a.iter().any(|r| r.msg_id == "msg-2"));

    // Deleting with wrong thread_id must NOT delete msg-b in thread-b.
    store.delete_message("thread-a", "msg-b", 7000).unwrap();
    assert_eq!(store.count_messages("thread-b").unwrap(), 1);

    // Recalling an incoming message must NOT overwrite it (anti-recall / direction isolation).
    store
        .mark_outgoing_recalled("thread-a", "msg-in", 6000)
        .unwrap();
    let incoming = store
        .messages_for("thread-a", 10)
        .unwrap()
        .into_iter()
        .find(|r| r.msg_id == "msg-in")
        .unwrap();
    assert_eq!(incoming.text, "incoming");

    // Recalling msg-b using wrong thread_id must NOT mutate thread-b.
    store
        .mark_outgoing_recalled("thread-a", "msg-b", 7000)
        .unwrap();
    let untouched = store.messages_for("thread-b", 10).unwrap();
    assert_eq!(untouched[0].text, "other thread");

    // Recalling msg-b with correct thread_id and is_outgoing = 1 succeeds.
    store
        .mark_outgoing_recalled("thread-b", "msg-b", 7000)
        .unwrap();
    let recalled = store.messages_for("thread-b", 10).unwrap();
    assert_eq!(recalled[0].text, "[Tin nhắn đã thu hồi]");
    assert_eq!(recalled[0].msg_type, "chat.undo");
}

#[test]
fn unsupported_future_schema_version_is_rejected_and_nested_tx_hydration_succeeds() {
    let dir = TempDirGuard::new("schema_guard");
    let db_path = dir.path.join("future.db");
    let db_str = db_path.to_str().unwrap();

    {
        let store = MessageStore::open(db_str).unwrap();
        store
            .conn
            .execute_batch("PRAGMA user_version = 99;")
            .unwrap();
    }

    let open_err = MessageStore::open(db_str).err().unwrap().to_string();
    assert!(open_err.contains("99"), "unexpected error: {open_err}");
    let nomig_err = MessageStore::open_no_migrate(db_str)
        .err()
        .unwrap()
        .to_string();
    assert!(nomig_err.contains("99"), "unexpected error: {nomig_err}");

    // Autocommit-aware hydration works inside an active SQLite transaction.
    let mut mem = MessageStore::open(":memory:").unwrap();
    mem.upsert_thread(&zalo_rust::store::StoredThread {
        thread_id: "t1".into(),
        name: "Thread 1".into(),
        is_group: false,
        last_ts: 1000,
        ..Default::default()
    })
    .unwrap();
    mem.upsert_message(&sample_stored_msg("t1", "m1", "inside tx", 1000, false))
        .unwrap();
    mem.conn.execute_batch("BEGIN").unwrap();
    let mut threads = Vec::new();
    let loaded = mem.hydrate_threads(&mut threads, 10).unwrap();
    assert_eq!(loaded, 1);
    let mut single = Thread {
        id: "t1".into(),
        ..Default::default()
    };
    let raw_rows = mem.hydrate_single_thread(&mut single, 10).unwrap();
    assert_eq!(raw_rows, 1);
    mem.conn.execute_batch("COMMIT").unwrap();
}

#[test]
fn review_hardening_dirname_collision_bom_null_fallbacks_and_live_preservation() {
    let dir = TempDirGuard::new("review_hardening");
    let db_path = dir.path.join("live.db");
    let db_str = db_path.to_str().unwrap();

    // Pre-populate a live group thread with vanish timer, read-point, and vanish tombstone.
    {
        let mut store = MessageStore::open(db_str).unwrap();
        store
            .upsert_thread_with_vanish_intent(
                &zalo_rust::store::StoredThread {
                    thread_id: "555555".into(),
                    name: "Nhóm Live".into(),
                    is_group: true,
                    last_ts: 9000,
                    vanish_duration_sec: 3600,
                    vanish_started_at_sec: 100,
                    last_read_msg_id: "9999".into(),
                },
                true,
            )
            .unwrap();
        let mut tomb = sample_stored_msg("555555", "m_tomb", VANISH_EXPIRED_TEXT, 8000, true);
        tomb.raw_json = String::new();
        store.upsert_message(&tomb).unwrap();

        // mark_outgoing_recalled must never overwrite a vanish tombstone.
        store
            .mark_outgoing_recalled("555555", "m_tomb", 8000)
            .unwrap();
        let rows = store.messages_for("555555", 10).unwrap();
        assert_eq!(rows[0].raw_json, VANISH_TOMBSTONE_JSON);
        assert_eq!(rows[0].text, VANISH_EXPIRED_TEXT);
    }

    // Two distinct threads sharing one collided dirName/transcript.jsonl, with UTF-8 BOM,
    // explicit JSON null shadowing timestamp/type fallbacks, and bare group ID "555555".
    let export_dir = dir.path.join("collided_export");
    let shared_dir = export_dir.join("Same_Name");
    fs::create_dir_all(&shared_dir).unwrap();
    fs::write(
        export_dir.join("index.json"),
        "\u{feff}{\"account\":\"100001\",\"threads\":[{\"id\":\"200001\",\"name\":\"Same Name\"},{\"id\":\"555555\",\"name\":\"Same Name\"}]}",
    )
    .unwrap();
    let collided = concat!(
        "\u{feff}",
        r#"{"threadId":"200001","threadName":"Same Name","msgId":"cm1","senderId":"200001","timestamp":null,"ts":1700001000000,"type":null,"text":"From A"}"#,
        "\n",
        r#"{"threadId":"555555","threadName":"555555","msgId":"cm2","senderId":"100001","timestamp":0,"serverTime":1700002000000,"type":11,"text":"","attachment":{"url":"https://cdn.example.invalid/a.jpg"}}"#,
        "\n"
    );
    fs::write(shared_dir.join("transcript.jsonl"), collided).unwrap();

    let rep = import_history_from_path_for_account(&export_dir, db_str, Some("100001")).unwrap();
    assert_eq!(rep.threads_imported, 2);
    assert_eq!(rep.messages_imported, 2);

    let store = MessageStore::open(db_str).unwrap();
    let mut threads = Vec::new();
    store.hydrate_threads(&mut threads, 20).unwrap();

    // Live group 555555 must remain is_group=true, keep its vanish timer and read-point,
    // AND preserve Photo kind through StoredMessage::from round-trip.
    let grp = threads.iter().find(|t| t.id == "555555").unwrap();
    assert!(grp.is_group);
    assert_eq!(grp.vanish.as_ref().map(|v| v.duration_sec), Some(3600));
    assert_eq!(grp.unread.last_seen_id.as_deref(), Some("9999"));
    let cm2 = grp.messages.iter().find(|m| m.id == "cm2").unwrap();
    assert_eq!(cm2.kind, MessageKind::Photo);
    let roundtrip = StoredMessage::from(cm2);
    assert_eq!(roundtrip.msg_type, "chat.photo");

    // Thread 200001 separated cleanly despite sharing dirName with 555555.
    let dm = threads.iter().find(|t| t.id == "200001").unwrap();
    assert_eq!(dm.messages.len(), 1);
    assert_eq!(dm.messages[0].text, "From A");

    // Empty JSON array must not silently succeed with 0 messages.
    let empty_json = dir.path.join("empty.json");
    fs::write(&empty_json, "[]").unwrap();
    assert!(import_history_from_path(&empty_json, db_str).is_err());

    // Sibling *_zfriend.zdb in a backup directory must be ignored, not misclassified as conversation manifest.
    let backup_dir = dir.path.join("backup_with_extra_zdb");
    fs::create_dir_all(&backup_dir).unwrap();
    fs::write(
        backup_dir.join("100001_zconversation.zdb"),
        "{\"userId\":\"g777777\"}\n",
    )
    .unwrap();
    fs::write(
        backup_dir.join("100001_zfriend.zdb"),
        [0xde, 0xad, 0xbe, 0xef],
    )
    .unwrap();
    fs::write(
        backup_dir.join("100001_zmessage.zdb"),
        "{\"msgId\":\"gif1\",\"toUid\":\"g777777\",\"fromUid\":\"100001\",\"serverTime\":1700003000000,\"msgType\":7,\"message\":{\"oriUrl\":\"https://cdn.example.invalid/a.gif\"}}\n",
    )
    .unwrap();
    let rep2 = import_history_from_path_for_account(&backup_dir, db_str, Some("100001")).unwrap();
    assert_eq!(rep2.messages_imported, 1);
    let mut threads2 = Vec::new();
    store.hydrate_threads(&mut threads2, 20).unwrap();
    let g7 = threads2.iter().find(|t| t.id == "777777").unwrap();
    assert!(g7.is_group);
    assert_eq!(g7.messages[0].kind, MessageKind::Gif);
}

#[test]
fn plaintext_zalo_pc_sqlite_with_index_db_and_wal_without_shm_imports_losslessly() {
    let dir = TempDirGuard::new("zalo_pc_sqlite_wal");
    let writer_dir = dir.path.join("live_writer");
    let core_dir = dir
        .path
        .join("Database")
        .join("_production")
        .join("100001")
        .join("Core");
    let msg_dir = core_dir.join("Message");
    fs::create_dir_all(&writer_dir).unwrap();
    fs::create_dir_all(&msg_dir).unwrap();

    // Create Index.db with decomposed Vietnamese contact & group names.
    let idx_path = core_dir.join("Index.db");
    {
        let conn = rusqlite::Connection::open(&idx_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE friends_info (userId TEXT, displayName TEXT, zaloName TEXT);
             INSERT INTO friends_info VALUES ('200002', 'Nguye\u{0302}\u{0303}n An', '');
             CREATE TABLE [group] (userId TEXT, displayName TEXT);
             INSERT INTO [group] VALUES ('900009', 'Nho\u{0301}m Ky\u{0303} Thua\u{0323}\u{0302}t');",
        )
        .unwrap();
    }

    // Create a group DB in WAL mode, insert rows while keeping the writer open (uncheckpointed),
    // and copy ONLY .db + .db-wal (omitting -shm) to truly test WAL-without-SHM replay.
    let writer_db = writer_dir.join("g900009.db");
    let grp_db = msg_dir.join("g900009.db");
    let grp_wal = msg_dir.join("g900009.db-wal");
    let grp_shm = msg_dir.join("g900009.db-shm");
    {
        let conn = rusqlite::Connection::open(&writer_db).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA wal_autocheckpoint = 0;
             CREATE TABLE message (
                 msgId TEXT,
                 cliMsgId TEXT,
                 fromUid TEXT,
                 toUid TEXT,
                 dName TEXT,
                 msgType INTEGER,
                 sendDttm TEXT,
                 message TEXT,
                 quote TEXT
             );
             INSERT INTO message VALUES (
                 'sq1', 'csq1', '300003', 'g900009', 'Bi\u{0300}nh', 1, '1700010000000',
                 'Xin cha\u{0300}o SQLite thua\u{0302}\u{0300}n',
                 '{\"msg\":\"Tin tra\u{0309} lo\u{031b}\u{0300}i\",\"fromD\":\"An\"}'
             );
             INSERT INTO message VALUES (
                 'sq2', 'csq2', '100001', 'g900009', '', 2, '1700010001000',
                 '{\"oriUrl\":\"https://cdn.example.invalid/jxl/a.jxl?jxlstatus=1\",\"title\":\"A\u{0309}nh\",\"width\":800,\"height\":600}',
                 NULL
             );
             INSERT INTO message VALUES (
                 'sq_bad_sender', 'csq3', NULL, 'g900009', '', 1, '1700010002000',
                 'should reject null sender',
                 NULL
             );",
        )
        .unwrap();
        let writer_wal = writer_dir.join("g900009.db-wal");
        assert!(writer_wal.is_file());
        assert!(fs::metadata(&writer_wal).unwrap().len() > 0);
        fs::copy(&writer_db, &grp_db).unwrap();
        fs::copy(&writer_wal, &grp_wal).unwrap();
    }
    assert!(grp_wal.is_file());
    assert!(fs::metadata(&grp_wal).unwrap().len() > 0);
    assert!(!grp_shm.exists());

    // Snapshot original bytes of g900009.db and -wal to prove zero source mutation.
    let orig_db_bytes = fs::read(&grp_db).unwrap();
    let orig_wal_bytes = fs::read(&grp_wal).unwrap();

    // Add auxiliary non-chat DBs (Media.db, ftsm_100001.db) and one encrypted .db.
    fs::write(msg_dir.join("Media.db"), vec![0xaa; 64]).unwrap();
    fs::write(msg_dir.join("ftsm_100001.db"), vec![0xbb; 64]).unwrap();
    fs::write(msg_dir.join("200002.db"), vec![0xcc; 64]).unwrap();

    let dst_db = dir.path.join("dest.db");
    let dst_str = dst_db.to_str().unwrap();

    // Mismatched account UIN must be rejected at BOTH root AND nested Core/Message sub-path!
    let mismatch_root =
        import_history_from_path_for_account(&dir.path, dst_str, Some("999999")).unwrap_err();
    assert!(mismatch_root.to_string().contains("không khớp"));
    let mismatch_sub =
        import_history_from_path_for_account(&msg_dir, dst_str, Some("999999")).unwrap_err();
    assert!(mismatch_sub.to_string().contains("không khớp"));

    // Matching account UIN imports the readable WAL-without-SHM group DB without mutating sources.
    let rep = import_history_from_path_for_account(&dir.path, dst_str, Some("100001")).unwrap();
    assert_eq!(rep.threads_imported, 1);
    assert_eq!(rep.messages_imported, 2);
    assert_eq!(rep.rejected_records, 1);
    assert_eq!(fs::read(&grp_db).unwrap(), orig_db_bytes);
    assert_eq!(fs::read(&grp_wal).unwrap(), orig_wal_bytes);
    assert!(!grp_shm.exists());

    let store = MessageStore::open(dst_str).unwrap();
    let mut threads = Vec::new();
    store.hydrate_threads(&mut threads, 20).unwrap();
    let grp = threads.iter().find(|t| t.id == "900009").unwrap();
    assert!(grp.is_group);
    assert_eq!(grp.name, "Nhóm Kỹ Thuật");
    assert_eq!(grp.messages.len(), 2);

    let sq1 = grp.messages.iter().find(|m| m.id == "sq1").unwrap();
    assert!(!sq1.is_outgoing);
    assert_eq!(sq1.text, "Xin chào SQLite thuần");
    assert_eq!(sq1.sender, "Bình");
    assert_eq!(sq1.reply_to_text.as_deref(), Some("Tin trả lời"));
    assert_eq!(sq1.reply_to_sender.as_deref(), Some("An"));

    let sq2 = grp.messages.iter().find(|m| m.id == "sq2").unwrap();
    assert!(sq2.is_outgoing);
    assert_eq!(sq2.kind, MessageKind::Photo);
    assert_eq!(
        sq2.photo_original_url.as_deref(),
        Some("https://cdn.example.invalid/jpg/a.jpg")
    );
    assert_eq!(sq2.media_size, Some([800, 600]));

    // Re-importing the same directory is idempotent.
    let rep2 = import_history_from_path_for_account(&dir.path, dst_str, Some("100001")).unwrap();
    assert_eq!(rep2.messages_imported, 0);
    assert_eq!(rep2.skipped_duplicates, 2);

    // Purely encrypted directory reports exact non-PII diagnostic counts (skipping auxiliary Media/ftsm).
    let enc_dir = dir.path.join("enc_only");
    let enc_msg = enc_dir
        .join("Database")
        .join("_production")
        .join("100001")
        .join("Core")
        .join("Message");
    fs::create_dir_all(&enc_msg).unwrap();
    fs::write(enc_msg.join("200002.db"), vec![0x9a; 128]).unwrap();
    fs::write(enc_msg.join("g900009.db"), vec![0x9b; 128]).unwrap();
    fs::write(enc_msg.join("tiny.db"), [0x01, 0x02]).unwrap();
    fs::write(enc_msg.join("Media.db"), vec![0x9c; 128]).unwrap();
    let enc_err = import_history_from_path_for_account(&enc_dir, dst_str, Some("100001"))
        .unwrap_err()
        .to_string();
    assert!(
        enc_err.contains("2/3 tệp .db"),
        "expected exact non-PII count in error, got: {enc_err}"
    );
    assert!(enc_err.contains("quá nhỏ: 1"), "got: {enc_err}");
}

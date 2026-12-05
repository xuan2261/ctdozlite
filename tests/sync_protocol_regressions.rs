//! Regression tests for native PC WebSocket queue cursors and Sync V2 payload/dedup rules.
//!
//! Uses only synthetic identifiers and offline payloads (no network, no real user data).

use serde_json::json;
use zalo_rust::chat::{extract_mobile_sync_controls, MobileSyncControlEvent, MobileSyncV1Status};
use zalo_rust::history_sync::{
    clear_pending_sync_v2_batches, drain_pending_sync_v2_batches, enqueue_pending_sync_v2_batch,
    mark_stale_sync_v2_disposed, pending_sync_v2_batch_count, pending_sync_v2_last_elapsed_secs,
    remove_sync_v2_session,
};
use zalo_rust::socket::{extract_queue_cursor, pull_frame_with_cursor, CMD_CTRL_PULL_CTRL};
use zalo_rust::store::{persist_threads, MessageStore, StoredMessage};
use zalo_rust::zproto_host::ZprotoHost;

#[test]
fn zproto_host_rejects_different_invalid_bytes_after_loading_a_module() {
    let wasm = [
        b"\0asm\x01\0\0\0\x01\x04\x01\x60\0\0".as_slice(),
        b"\x03\x03\x02\0\0\x05\x03\x01\0\x01",
        b"\x07\x36\x03\x06memory\x02\0",
        b"\x13__wbindgen_export_2\0\0\x13__wbindgen_export_1\0\x01",
        b"\x0a\x07\x02\x02\0\x0b\x02\0\x0b",
    ]
    .concat();
    assert!(ZprotoHost::load_from_bytes(&wasm).is_ok());
    assert!(ZprotoHost::load_from_bytes(b"invalid wasm").is_err());
    assert!(ZprotoHost::load_from_bytes(&wasm).is_ok());
}

#[test]
fn photo_original_survives_history_hydration_and_persistence() {
    let mut store = MessageStore::open(":memory:").unwrap();
    let thread_id = "1000000000000000001";
    let original = "https://example.invalid/original.jpg";
    store.upsert_message(&StoredMessage {
        msg_id: "1000000000000000002".into(),
        thread_id: thread_id.into(),
        sender_id: thread_id.into(),
        sender_name: "User A".into(),
        text: "[Hình ảnh]".into(),
        msg_type: "chat.photo".into(),
        ts: 1700000000000,
        is_outgoing: false,
        raw_json: json!({
            "link_thumb": "https://example.invalid/thumb.jpg",
            "link_url": "https://example.invalid/full.jpg",
            "photo_original_url": original
        }).to_string(),
    }).unwrap();
    let mut threads = vec![zalo_rust::chat::Thread {
        id: thread_id.into(),
        ..Default::default()
    }];
    store.hydrate_threads(&mut threads, 10).unwrap();
    assert_eq!(threads[0].messages[0].photo_original_url.as_deref(), Some(original));

    let mut copy = MessageStore::open(":memory:").unwrap();
    persist_threads(&mut copy, &threads).unwrap();
    let messages = copy.messages_for(thread_id, 10).unwrap();
    let raw: serde_json::Value = serde_json::from_str(&messages[0].raw_json).unwrap();
    assert_eq!(raw["photo_original_url"], original);
}

#[test]
fn v1_transfer_error_distinguishes_phone_status_from_failure() {
    let payload = json!({
        "controls": [
            { "act_type": "syncmsgmb", "act": "transfer_error",
              "data": { "pc_name": "Test PC", "public_key": "test-key", "status": 1 } },
            { "act_type": "transfer_msg", "act": "transfer_error",
              "data": { "pc_name": "Test PC", "public_key": "test-key", "status": "2", "error_code": 0 } },
            { "act_type": "syncmsgmb", "act": "transfer_error",
              "data": { "pc_name": "Test PC", "public_key": "test-key", "error_code": "400" } },
            { "act_type": "syncmsgmb", "act": "transfer_error",
              "data": { "pc_name": "Test PC", "error_code": 400 } },
            { "act_type": "syncmsgmb", "act": "transfer_error",
              "data": { "pc_name": "Test PC", "public_key": "test-key", "error_code": 0 } }
        ]
    });

    let event = |status| MobileSyncControlEvent::SyncV1Status {
        pc_name: "Test PC".to_owned(),
        public_key: "test-key".to_owned(),
        status,
    };
    assert_eq!(
        extract_mobile_sync_controls(&payload),
        [
            event(MobileSyncV1Status::Active),
            event(MobileSyncV1Status::Idle),
            event(MobileSyncV1Status::Failed(400)),
        ]
    );
}

#[test]
fn extract_queue_cursor_reads_highest_control_action_id_when_last_action_id_absent() {
    let payload = json!({
        "data": {
            "controls": [
                { "actionId": "1000000000101", "content": { "act": "transfer_status" } },
                { "actionId": "1000000000250", "content": { "act": "upload_batch" } },
                { "actionId": "1000000000199", "content": { "act": "upload_batch" } }
            ]
        }
    });
    let cursor = extract_queue_cursor(CMD_CTRL_PULL_CTRL, 1, &payload);
    assert_eq!(cursor, Some(json!("1000000000250")));
}

#[test]
fn extract_queue_cursor_prefers_explicit_last_action_id_over_controls() {
    let payload = json!({
        "data": {
            "lastActionId": "1000000000999",
            "controls": [
                { "actionId": "1000000000250" }
            ]
        }
    });
    let cursor = extract_queue_cursor(CMD_CTRL_PULL_CTRL, 1, &payload);
    assert_eq!(cursor, Some(json!("1000000000999")));
}

#[test]
fn pull_frame_with_cursor_sets_first_false_when_resuming_after_reconnect() {
    let initial = pull_frame_with_cursor(CMD_CTRL_PULL_CTRL, 1, "req_0", None);
    let initial_body: serde_json::Value = serde_json::from_slice(&initial[4..]).unwrap();
    assert_eq!(initial_body["first"], json!(true));
    assert_eq!(initial_body["lastId"], json!(1));

    let cursor = json!("1000000000250");
    let resumed = pull_frame_with_cursor(CMD_CTRL_PULL_CTRL, 1, "req_1", Some(&cursor));
    let resumed_body: serde_json::Value = serde_json::from_slice(&resumed[4..]).unwrap();
    assert_eq!(resumed_body["first"], json!(false));
    assert_eq!(resumed_body["lastId"], json!("1000000000250"));
}

#[test]
fn mark_stale_sync_v2_disposed_fires_once_per_outdated_session() {
    let sid = "synthetic_stale_session_0001";
    assert!(mark_stale_sync_v2_disposed(sid));
    assert!(!mark_stale_sync_v2_disposed(sid));
    assert!(!mark_stale_sync_v2_disposed(sid));
}

#[test]
fn pending_sync_v2_batches_queue_dedup_and_drain_in_order() {
    let sid = "synthetic_pending_order_0001";
    clear_pending_sync_v2_batches(Some(sid));
    assert_eq!(
        enqueue_pending_sync_v2_batch(sid, "https://example.invalid/batch/1", false),
        1
    );
    assert_eq!(
        enqueue_pending_sync_v2_batch(sid, "https://example.invalid/batch/2", false),
        2
    );
    assert_eq!(
        enqueue_pending_sync_v2_batch(sid, "https://example.invalid/batch/2", true),
        2
    );
    assert_eq!(pending_sync_v2_batch_count(sid), 2);
    assert!(pending_sync_v2_last_elapsed_secs().is_some());

    let drained = drain_pending_sync_v2_batches(sid);
    assert_eq!(
        drained,
        vec![
            ("https://example.invalid/batch/1".to_string(), false),
            ("https://example.invalid/batch/2".to_string(), true),
        ]
    );
    assert_eq!(pending_sync_v2_batch_count(sid), 0);
    assert!(pending_sync_v2_last_elapsed_secs().is_none());
}

#[test]
fn remove_sync_v2_session_clears_pending_batches_only_for_that_session() {
    let sid_a = "synthetic_pending_clear_a";
    let sid_b = "synthetic_pending_clear_b";
    clear_pending_sync_v2_batches(Some(sid_a));
    clear_pending_sync_v2_batches(Some(sid_b));

    assert_eq!(
        enqueue_pending_sync_v2_batch(sid_a, "https://example.invalid/a/1", false),
        1
    );
    assert_eq!(
        enqueue_pending_sync_v2_batch(sid_b, "https://example.invalid/b/1", false),
        1
    );

    remove_sync_v2_session(sid_a);
    assert_eq!(pending_sync_v2_batch_count(sid_a), 0);
    assert_eq!(pending_sync_v2_batch_count(sid_b), 1);

    let drained_b = drain_pending_sync_v2_batches(sid_b);
    assert_eq!(
        drained_b,
        vec![("https://example.invalid/b/1".to_string(), false)]
    );
    assert_eq!(pending_sync_v2_batch_count(sid_b), 0);
}

#[test]
fn v1_trusted_download_host_and_backup_url_retry_lifecycle() {
    use zalo_rust::history_sync::{
        mark_backup_url_seen, sync_v1_inflight_count, unmark_backup_url_seen, v1_responded,
        SyncV1InflightGuard,
    };
    use zalo_rust::session::is_trusted_zalo_download_host;

    assert!(is_trusted_zalo_download_host(
        "https://dl.zdn.vn/synthetic/sample_sync.db.crypt"
    ));
    assert!(is_trusted_zalo_download_host(
        "https://f1.zaloapp.com/synthetic/sample_sync.db.crypt"
    ));
    assert!(is_trusted_zalo_download_host(
        "https://chat.zalo.me/synthetic/sample_sync.db.crypt"
    ));
    assert!(is_trusted_zalo_download_host(
        "https://f1.zadn.vn/synthetic/sample_sync.db.crypt"
    ));
    assert!(!is_trusted_zalo_download_host(
        "http://dl.zdn.vn/synthetic/sample_sync.db.crypt"
    ));
    assert!(!is_trusted_zalo_download_host(
        "https://zalo.me.evil.example/sample_sync.db.crypt"
    ));
    assert!(!is_trusted_zalo_download_host(
        "http://127.0.0.1:8080/sample_sync.db.crypt"
    ));

    let url = "https://dl.zdn.vn/synthetic/retry_test_sample.db.crypt";
    unmark_backup_url_seen(url);
    assert!(mark_backup_url_seen(url));
    assert!(!mark_backup_url_seen(url));
    unmark_backup_url_seen(url);
    assert!(mark_backup_url_seen(url));
    unmark_backup_url_seen(url);

    let before = sync_v1_inflight_count();
    {
        let _guard = SyncV1InflightGuard::enter();
        assert_eq!(sync_v1_inflight_count(), before + 1);
        assert!(v1_responded());
    }
    assert_eq!(sync_v1_inflight_count(), before);
}

#[test]
fn v1_streaming_download_resumes_after_mid_stream_truncation_with_range() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use zalo_rust::mobile_sync_v1::{download_sync_payload_to_file, SyncTempDirGuard};

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let payload: Vec<u8> = (0..200_000usize).map(|i| ((i * 31 + 7) & 0xFF) as u8).collect();
        let payload_srv = Arc::new(payload.clone());
        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_srv = Arc::clone(&attempts);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut req_buf = [0u8; 2048];
                let n = sock.read(&mut req_buf).await.unwrap();
                let req_str = String::from_utf8_lossy(&req_buf[..n]);
                let step = attempts_srv.fetch_add(1, Ordering::SeqCst);
                if step == 0 {
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        payload_srv.len()
                    );
                    sock.write_all(hdr.as_bytes()).await.unwrap();
                    sock.write_all(&payload_srv[..65_536]).await.unwrap();
                    sock.flush().await.unwrap();
                } else {
                    assert!(
                        req_str.contains("range: bytes=65536-")
                            || req_str.contains("Range: bytes=65536-"),
                        "expected Range resume header, got: {req_str}"
                    );
                    let remaining = &payload_srv[65_536..];
                    let hdr = format!(
                        "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 65536-{}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        payload_srv.len() - 1,
                        payload_srv.len(),
                        remaining.len()
                    );
                    sock.write_all(hdr.as_bytes()).await.unwrap();
                    for chunk in remaining.chunks(16_384) {
                        sock.write_all(chunk).await.unwrap();
                    }
                    sock.flush().await.unwrap();
                }
            }
        });

        let guard = SyncTempDirGuard::create("ctdozlite_test_dl_resume").unwrap();
        let dir_path = guard.path().to_path_buf();
        let dest = guard.path().join("sample_sync.db.crypt");
        let client = reqwest::Client::builder()
            .connect_timeout(std::time::Duration::from_secs(5))
            .read_timeout(std::time::Duration::from_secs(5))
            .build()
            .unwrap();
        let url = format!("http://{addr}/sample_sync.db.crypt");

        let mut progress_ticks = 0usize;
        let written = download_sync_payload_to_file(
            &client,
            &url,
            None,
            &dest,
            10 * 1024 * 1024,
            |_, _| {
                progress_ticks += 1;
            },
        )
        .await
        .unwrap();

        server.await.unwrap();
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        assert_eq!(written as usize, payload.len());
        assert!(progress_ticks >= 1);
        assert_eq!(std::fs::read(&dest).unwrap(), payload);
        drop(guard);
        assert!(!dir_path.exists());
    });
}

#[test]
fn v1_streaming_download_restarts_cleanly_when_server_ignores_range() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use zalo_rust::mobile_sync_v1::{download_sync_payload_to_file, SyncTempDirGuard};

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let payload: Vec<u8> = (0..90_000usize).map(|i| ((i * 17 + 3) & 0xFF) as u8).collect();
        let payload_srv = Arc::new(payload.clone());
        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_srv = Arc::clone(&attempts);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut req_buf = [0u8; 2048];
                let _ = sock.read(&mut req_buf).await.unwrap();
                let step = attempts_srv.fetch_add(1, Ordering::SeqCst);
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    payload_srv.len()
                );
                sock.write_all(hdr.as_bytes()).await.unwrap();
                if step == 0 {
                    sock.write_all(&payload_srv[..30_000]).await.unwrap();
                } else {
                    sock.write_all(&payload_srv).await.unwrap();
                }
                sock.flush().await.unwrap();
            }
        });

        let guard = SyncTempDirGuard::create("ctdozlite_test_dl_200").unwrap();
        let dest = guard.path().join("sample_sync.db.crypt");
        let client = reqwest::Client::builder()
            .connect_timeout(std::time::Duration::from_secs(5))
            .read_timeout(std::time::Duration::from_secs(5))
            .build()
            .unwrap();
        let url = format!("http://{addr}/sample_sync.db.crypt");

        let written =
            download_sync_payload_to_file(&client, &url, None, &dest, 10 * 1024 * 1024, |_, _| {})
                .await
                .unwrap();

        server.await.unwrap();
        assert_eq!(written as usize, payload.len());
        assert_eq!(std::fs::read(&dest).unwrap(), payload);
    });
}

#[test]
fn v1_zdb4_roundtrip_preserves_existing_history_upserts_threads_and_handles_edge_cases() {
    use aes::cipher::{BlockEncryptMut, KeyIvInit};
    use std::collections::HashMap;
    use std::io::Cursor;
    use zalo_rust::mobile_sync_v1::{
        decrypt_and_unpack_zdb4, ingest_v1_chat_databases, SyncTempDirGuard, V1IngestContext,
    };
    use zalo_rust::store::{persist_received_messages, StoredThread};

    let guard = SyncTempDirGuard::create("ctdozlite_test_zdb4").unwrap();
    let dm_db_path = guard.path().join("src_101.db");
    let grp_db_path = guard.path().join("src_group_202.db");

    {
        let conn = rusqlite::Connection::open(&dm_db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE ChatContent (
                SenderId INTEGER,
                CliMsgId INTEGER,
                GlbMsgId INTEGER,
                MsgStatus INTEGER,
                MsgType INTEGER,
                TimeStamp TEXT,
                MsgContent TEXT,
                BinNet BLOB
            );",
        )
        .unwrap();
        let nfd_viet = "Tie\u{0302}\u{0301}ng Vie\u{0323}\u{0302}t cu\u{0303}";
        conn.execute(
            "INSERT INTO ChatContent VALUES (?1, ?2, ?3, NULL, 0, '1700000001000', ?4, NULL)",
            rusqlite::params![101i64, 5001i64, 9001i64, nfd_viet],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO ChatContent VALUES (?1, 0, 0, NULL, 3, '1700000002000', '', NULL)",
            rusqlite::params![101i64],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO ChatContent VALUES (?1, 5003, 9003, 1, 0, '1700000003000', 'Overwrite attempt', NULL)",
            rusqlite::params![101i64],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO ChatContent VALUES (?1, 5004, 9004, 1, 0, '1700000004000', 'Resurrect vanish attempt', NULL)",
            rusqlite::params![101i64],
        )
        .unwrap();
    }

    {
        let conn = rusqlite::Connection::open(&grp_db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE ChatContent (
                SenderId INTEGER,
                CliMsgId INTEGER,
                GlbMsgId INTEGER,
                MsgStatus INTEGER,
                MsgType INTEGER,
                TimeStamp INTEGER,
                MsgContent TEXT,
                BinNet BLOB
            );",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO ChatContent VALUES (303, 6001, 9101, 1, 10, 1700000005000, '', NULL)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO ChatContent VALUES (999, 6002, 9102, 1, 0, 1700000006000, '', ?1)",
            rusqlite::params![b"{\"url\":\"maps.app.goo.gl/abc123\"}" as &[u8]],
        )
        .unwrap();
    }

    let dm_bytes = std::fs::read(&dm_db_path).unwrap();
    let grp_bytes = std::fs::read(&grp_db_path).unwrap();
    let mut raw_payload = Vec::with_capacity(dm_bytes.len() + grp_bytes.len());
    raw_payload.extend_from_slice(&dm_bytes);
    raw_payload.extend_from_slice(&grp_bytes);

    let mut xz_bytes = Vec::new();
    lzma_rs::xz_compress(&mut Cursor::new(&raw_payload), &mut xz_bytes).unwrap();

    let mut container = Vec::new();
    container.extend_from_slice(b"ZDB4.0\0");
    container.extend_from_slice(&[0u8; 7]);
    container.extend_from_slice(&2u32.to_be_bytes());
    for (name, len) in [("101.db", dm_bytes.len()), ("group_202.db", grp_bytes.len())] {
        container.extend_from_slice(&(name.len() as u32).to_be_bytes());
        container.extend_from_slice(name.as_bytes());
        container.extend_from_slice(&(len as u32).to_be_bytes());
    }
    container.extend_from_slice(&xz_bytes);
    container.extend_from_slice(b"\x00\x00YZ\x00\x01\x02");

    let raw_key: [u8; 16] = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
        0x01,
    ];
    let hex_key: String = raw_key.iter().map(|b| format!("{b:02X}")).collect();
    let key_32: [u8; 32] = hex_key.as_bytes()[..32].try_into().unwrap();

    type Aes256CbcEnc = cbc::Encryptor<aes::Aes256>;
    let iv_zero = [0u8; 16];
    let mut encrypted = Vec::with_capacity(container.len());
    for chunk in container.chunks(65_536) {
        let rem = chunk.len() % 16;
        let aligned = chunk.len() - rem;
        let mut buf = chunk[..aligned].to_vec();
        if aligned > 0 {
            let enc = Aes256CbcEnc::new(&key_32.into(), &iv_zero.into());
            enc.encrypt_padded_mut::<cipher::block_padding::NoPadding>(&mut buf, aligned)
                .unwrap();
        }
        encrypted.extend_from_slice(&buf);
        if rem > 0 {
            encrypted.extend_from_slice(&chunk[aligned..]);
        }
    }

    let crypt_path = guard.path().join("synthetic.db.crypt");
    std::fs::write(&crypt_path, &encrypted).unwrap();

    let short_key_err = decrypt_and_unpack_zdb4(&crypt_path, &[1u8; 8], guard.path());
    assert!(short_key_err.is_err());

    let unpack_guard = SyncTempDirGuard::create("ctdozlite_test_unpack").unwrap();
    let unpack_dir = unpack_guard.path().to_path_buf();
    let unpacked = decrypt_and_unpack_zdb4(&crypt_path, &raw_key, &unpack_dir).unwrap();
    assert_eq!(unpacked.files.len(), 2);
    assert!(unpacked.all_fids.contains(&101));
    assert!(unpacked.all_fids.contains(&303));
    assert!(unpacked.all_fids.contains(&999));
    assert_eq!(unpacked.gids, vec![202]);

    let mut store = MessageStore::open(":memory:").unwrap();
    store
        .upsert_thread_with_vanish_intent(
            &StoredThread {
                thread_id: "dm_uid_101".into(),
                name: "Người thân".into(),
                is_group: false,
                last_ts: 1_700_000_003_000,
                vanish_duration_sec: 86_400,
                vanish_started_at_sec: 1_700_000_000,
                last_read_msg_id: "9003".into(),
            },
            true,
        )
        .unwrap();
    let rich_raw = json!({
        "reactions": [{"icon": "❤️", "count": 2}],
        "photo_original_url": "https://example.invalid/orig.jpg"
    })
    .to_string();
    store
        .upsert_message(&StoredMessage {
            msg_id: "9003".into(),
            thread_id: "dm_uid_101".into(),
            sender_id: "dm_uid_101".into(),
            sender_name: "Người thân".into(),
            text: "Original rich message".into(),
            msg_type: "webchat".into(),
            ts: 1_700_000_003_000,
            is_outgoing: false,
            raw_json: rich_raw.clone(),
        })
        .unwrap();
    store
        .upsert_message(&StoredMessage {
            msg_id: "9004".into(),
            thread_id: "dm_uid_101".into(),
            sender_id: "dm_uid_101".into(),
            sender_name: "Người thân".into(),
            text: "Tin nhắn đã tự xóa".into(),
            msg_type: "chat.delete".into(),
            ts: 1_700_000_004_000,
            is_outgoing: false,
            raw_json: r#"{"vanished":true}"#.into(),
        })
        .unwrap();

    let mut fid_to_uid = HashMap::new();
    fid_to_uid.insert(101, "dm_uid_101".to_string());
    fid_to_uid.insert(303, "member_303".to_string());
    fid_to_uid.insert(999, "my_uid_999".to_string());
    let mut id_map = HashMap::new();
    id_map.insert("101.db".to_string(), "dm_uid_101".to_string());
    id_map.insert("group_202.db".to_string(), "202".to_string());

    let ctx = V1IngestContext {
        my_uid: "my_uid_999".into(),
        my_name: "To\u{0302}i".into(),
        own_plain_uid: None,
        fid_to_uid,
        id_map,
    };

    let summary = ingest_v1_chat_databases(&mut store, &unpacked.files, &ctx).unwrap();
    assert_eq!(summary.messages_imported, 4);
    assert_eq!(summary.discovered_threads.len(), 2);

    let reimport = ingest_v1_chat_databases(&mut store, &unpacked.files, &ctx).unwrap();
    assert_eq!(reimport.messages_imported, 0);

    let dm_msgs = store.messages_for("dm_uid_101", 20).unwrap();
    assert_eq!(dm_msgs.len(), 4);
    let nfc_msg = dm_msgs.iter().find(|m| m.msg_id == "9001").unwrap();
    assert_eq!(nfc_msg.text, "Tiếng Việt cũ");
    let synth_photo = dm_msgs
        .iter()
        .find(|m| m.msg_type == "chat.photo" && m.text == "[Hình ảnh]")
        .unwrap();
    assert_ne!(synth_photo.msg_id, "0");

    let preserved_rich = dm_msgs.iter().find(|m| m.msg_id == "9003").unwrap();
    assert_eq!(preserved_rich.text, "Original rich message");
    assert_eq!(preserved_rich.raw_json, rich_raw);
    let preserved_vanish = dm_msgs.iter().find(|m| m.msg_id == "9004").unwrap();
    assert_eq!(preserved_vanish.raw_json, r#"{"vanished":true}"#);

    let grp_msgs = store.messages_for("202", 20).unwrap();
    assert_eq!(grp_msgs.len(), 2);
    let sticker = grp_msgs.iter().find(|m| m.msg_id == "9101").unwrap();
    assert_eq!(sticker.msg_type, "chat.sticker");
    assert_eq!(sticker.text, "[Nhãn dán]");
    let maps = grp_msgs.iter().find(|m| m.msg_id == "9102").unwrap();
    assert_eq!(maps.msg_type, "chat.link");
    assert!(maps.text.contains("https://maps.app.goo.gl/abc123"));
    assert!(maps.is_outgoing);
    assert_eq!(maps.sender_name, "Tôi");

    let mut hydrated = Vec::new();
    store.hydrate_threads(&mut hydrated, 50).unwrap();
    assert!(hydrated.iter().any(|t| t.id == "dm_uid_101" && t.name == "Người thân"));
    assert!(hydrated.iter().any(|t| t.id == "202" && t.is_group));

    let stale_snapshot = vec![zalo_rust::chat::Thread {
        id: "dm_uid_101".into(),
        name: "Người thân".into(),
        ..Default::default()
    }];
    persist_received_messages(&mut store, &stale_snapshot).unwrap();
    let stored_threads = store.all_threads().unwrap();
    let dm_meta = stored_threads
        .iter()
        .find(|t| t.thread_id == "dm_uid_101")
        .unwrap();
    assert_eq!(dm_meta.vanish_duration_sec, 86_400);
    assert_eq!(dm_meta.last_read_msg_id, "9003");

    drop(unpack_guard);
    assert!(!unpack_dir.exists());
}

#[test]
fn v1_zdb4_handles_4byte_prefix_nonzero_magic_byte6_db_format0_lzma_wal_and_binnet() {
    use aes::cipher::{BlockEncryptMut, KeyIvInit};
    use base64::Engine;
    use std::collections::HashMap;
    use std::io::Cursor;
    use zalo_rust::mobile_sync_v1::{
        decrypt_and_unpack_zdb4_with_format, ingest_v1_chat_databases, SyncTempDirGuard,
        V1IngestContext,
    };

    let guard = SyncTempDirGuard::create("ctdozlite_test_zdb4_variants").unwrap();
    let wal_db_path = guard.path().join("wal_source.db");

    let mut binnet_attach = Vec::new();
    let title = b"Bao cao quy";
    binnet_attach.extend_from_slice(&0x2Fu32.to_be_bytes());
    binnet_attach.extend_from_slice(&(title.len() as u32).to_be_bytes());
    binnet_attach.extend_from_slice(title);
    let href = b"https://example.invalid/report";
    binnet_attach.extend_from_slice(&0x30u32.to_be_bytes());
    binnet_attach.extend_from_slice(&(href.len() as u32).to_be_bytes());
    binnet_attach.extend_from_slice(href);
    let mut binnet_blob = Vec::new();
    binnet_blob.extend_from_slice(&0x06u32.to_be_bytes());
    binnet_blob.extend_from_slice(&(binnet_attach.len() as u32).to_be_bytes());
    binnet_blob.extend_from_slice(&binnet_attach);

    {
        let conn = rusqlite::Connection::open(&wal_db_path).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE ChatContent (
                 FromUid INTEGER,
                 CliMsgId INTEGER,
                 GlobalMsgId INTEGER,
                 MsgStatus INTEGER,
                 MsgType INTEGER,
                 Ts INTEGER,
                 Message TEXT,
                 BinNet BLOB
             );",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO ChatContent VALUES (0, 7001, 9701, 1, 0, 1700000100, 'Tin gui tu dien thoai', NULL)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO ChatContent VALUES (505, 7002, 9702, 1, 12, 1700000200, '', ?1)",
            rusqlite::params![binnet_blob.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO ChatContent VALUES (505, 7003, 9703, 0, 0, 1700000300, 'Deleted draft should skip', NULL)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO ChatContent VALUES (505, 7004, 9704, 1, 33, 1700000400, 'Admin delete control', NULL)",
            [],
        )
        .unwrap();
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);").unwrap();
    }
    let _ = std::fs::remove_file(format!("{}-wal", wal_db_path.display()));
    let _ = std::fs::remove_file(format!("{}-shm", wal_db_path.display()));
    let db_bytes = std::fs::read(&wal_db_path).unwrap();
    assert_eq!(db_bytes[18], 2, "test DB must have WAL format header byte 18 = 2");
    assert_eq!(db_bytes[19], 2, "test DB must have WAL format header byte 19 = 2");

    let mut xz_bytes = Vec::new();
    lzma_rs::xz_compress(&mut Cursor::new(&db_bytes), &mut xz_bytes).unwrap();
    let mut lzma_bytes = Vec::new();
    lzma_rs::lzma_compress(&mut Cursor::new(&db_bytes), &mut lzma_bytes).unwrap();

    let build_container = |toc_name: &[u8], byte6: u8, gap: &[u8], compressed: &[u8]| -> Vec<u8> {
        let mut c = Vec::new();
        c.extend_from_slice(b"ZDB4.0");
        c.push(byte6);
        c.extend_from_slice(&[0xAAu8; 7]);
        c.extend_from_slice(&1u32.to_be_bytes());
        c.extend_from_slice(&(toc_name.len() as u32).to_be_bytes());
        c.extend_from_slice(toc_name);
        c.extend_from_slice(&(db_bytes.len() as u32).to_be_bytes());
        c.extend_from_slice(gap);
        c.extend_from_slice(compressed);
        let pad = (16 - (c.len() % 16)) % 16;
        c.extend(std::iter::repeat_n(0u8, pad));
        c
    };

    type Aes256CbcEnc = cbc::Encryptor<aes::Aes256>;
    let encrypt_zdb = |plain: &[u8], key_32: &[u8; 32], prefix: &[u8], suffix: &[u8], continuous: bool| -> Vec<u8> {
        let mut out = Vec::with_capacity(prefix.len() + plain.len() + suffix.len());
        out.extend_from_slice(prefix);
        let mut iv = [0u8; 16];
        for chunk in plain.chunks(65_536) {
            let mut buf = chunk.to_vec();
            let blen = buf.len();
            let enc = Aes256CbcEnc::new(key_32.into(), &iv.into());
            enc.encrypt_padded_mut::<cipher::block_padding::NoPadding>(&mut buf, blen)
                .unwrap();
            if continuous {
                iv.copy_from_slice(&buf[buf.len() - 16..]);
            } else {
                iv = [0u8; 16];
            }
            out.extend_from_slice(&buf);
        }
        out.extend_from_slice(suffix);
        out
    };

    let raw_key: [u8; 16] = [
        0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x18, 0x29, 0x3A, 0x4B, 0x5C, 0x6D, 0x7E, 0x8F,
        0x90,
    ];
    let hex_text: String = raw_key.iter().map(|b| format!("{b:02X}")).collect();
    let hex_key_32: [u8; 32] = hex_text.as_bytes()[..32].try_into().unwrap();
    let b64_text = base64::engine::general_purpose::STANDARD
        .encode(raw_key)
        .to_ascii_uppercase();
    let mut b64_key_32 = [0u8; 32];
    for (dst, &b) in b64_key_32.iter_mut().zip(b64_text.as_bytes()) {
        *dst = b;
    }

    let c1 = build_container(b"g888.db\0", 0x01, &[0u8; 8], &xz_bytes);
    let enc1 = encrypt_zdb(&c1, &hex_key_32, b"\x01\x00\x00\x00", b"\xDE\xAD\xBE\xEF", false);
    let p1 = guard.path().join("prefixed_v1.db.crypt");
    std::fs::write(&p1, &enc1).unwrap();
    let unpack1_dir = SyncTempDirGuard::create("ctdozlite_test_u1").unwrap();
    let unpacked1 =
        decrypt_and_unpack_zdb4_with_format(&p1, &raw_key, unpack1_dir.path(), Some(1)).unwrap();
    assert_eq!(unpacked1.files.len(), 1);
    assert_eq!(unpacked1.files[0].toc_name, "g888.db");
    assert!(unpacked1.files[0].is_group);
    assert_eq!(unpacked1.files[0].file_gid, Some(888));
    assert_eq!(unpacked1.gids, vec![888]);
    assert!(unpacked1.all_fids.contains(&505));

    let mut store = MessageStore::open(":memory:").unwrap();
    let mut fid_to_uid = HashMap::new();
    fid_to_uid.insert(505, "peer_uid_505".to_string());
    let mut id_map = HashMap::new();
    id_map.insert("g888.db".to_string(), "888".to_string());
    let ctx = V1IngestContext {
        my_uid: "my_uid_self".into(),
        my_name: "Tôi".into(),
        own_plain_uid: Some(777),
        fid_to_uid,
        id_map,
    };
    let summary = ingest_v1_chat_databases(&mut store, &unpacked1.files, &ctx).unwrap();
    assert_eq!(summary.messages_imported, 2);
    let msgs = store.messages_for("888", 20).unwrap();
    assert_eq!(msgs.len(), 2);
    let m1 = msgs.iter().find(|m| m.msg_id == "9701").unwrap();
    assert!(m1.is_outgoing);
    assert_eq!(m1.ts, 1_700_000_100_000);
    let m2 = msgs.iter().find(|m| m.msg_id == "9702").unwrap();
    assert_eq!(m2.msg_type, "chat.link");
    assert!(m2.text.contains("Bao cao quy"));
    assert!(m2.text.contains("https://example.invalid/report"));

    let c2 = build_container(b"3_777_505.db", 0x00, &[], &lzma_bytes);
    let enc2 = encrypt_zdb(&c2, &b64_key_32, &[], &[], false);
    let p2 = guard.path().join("format0_lzma.db.crypt");
    std::fs::write(&p2, &enc2).unwrap();
    let unpack2_dir = SyncTempDirGuard::create("ctdozlite_test_u2").unwrap();
    let unpacked2 =
        decrypt_and_unpack_zdb4_with_format(&p2, &raw_key, unpack2_dir.path(), Some(0)).unwrap();
    assert_eq!(unpacked2.files.len(), 1);
    assert_eq!(unpacked2.files[0].file_fid, Some(505));
    assert!(!unpacked2.files[0].is_group);

    let mut unpadded_c = Vec::new();
    unpadded_c.extend_from_slice(b"ZDB4.0\0");
    unpadded_c.extend_from_slice(&[0u8; 7]);
    unpadded_c.extend_from_slice(&1u32.to_be_bytes());
    let unpadded_name = b"505.db";
    unpadded_c.extend_from_slice(&(unpadded_name.len() as u32).to_be_bytes());
    unpadded_c.extend_from_slice(unpadded_name);
    unpadded_c.extend_from_slice(&(db_bytes.len() as u32).to_be_bytes());
    unpadded_c.extend_from_slice(&xz_bytes);
    if unpadded_c.len() % 16 == 0 {
        let mut alt_xz = xz_bytes.clone();
        alt_xz.push(0xAA);
        unpadded_c.truncate(unpadded_c.len() - xz_bytes.len());
        unpadded_c.extend_from_slice(&alt_xz);
    }
    let unpadded_rem = unpadded_c.len() % 16;
    assert_ne!(unpadded_rem, 0, "unpadded container must have non-zero mod-16 remainder");
    let unpadded_aligned = unpadded_c.len() - unpadded_rem;
    let mut enc_unpadded = encrypt_zdb(&unpadded_c[..unpadded_aligned], &hex_key_32, &[], &[], false);
    enc_unpadded.extend_from_slice(&unpadded_c[unpadded_aligned..]);
    let p_unpadded = guard.path().join("unpadded_rem.db.crypt");
    std::fs::write(&p_unpadded, &enc_unpadded).unwrap();
    let unpack_unpadded_dir = SyncTempDirGuard::create("ctdozlite_test_unpadded").unwrap();
    let unpacked_unpadded = decrypt_and_unpack_zdb4_with_format(
        &p_unpadded,
        &raw_key,
        unpack_unpadded_dir.path(),
        Some(1),
    )
    .unwrap();
    assert_eq!(unpacked_unpadded.files.len(), 1);
    assert_eq!(unpacked_unpadded.files[0].file_fid, Some(505));

    let mut layout_b = Vec::new();
    layout_b.extend_from_slice(b"ZDB4.0\0");
    layout_b.extend_from_slice(&xz_bytes);
    let lb_pad = (16 - (layout_b.len() % 16)) % 16;
    layout_b.extend(std::iter::repeat_n(0u8, lb_pad));
    let enc_lb = encrypt_zdb(&layout_b, &hex_key_32, &[], &[], false);
    let p_lb = guard.path().join("layout_b.db.crypt");
    std::fs::write(&p_lb, &enc_lb).unwrap();
    let unpack_lb_dir = SyncTempDirGuard::create("ctdozlite_test_layout_b").unwrap();
    let unpacked_lb =
        decrypt_and_unpack_zdb4_with_format(&p_lb, &raw_key, unpack_lb_dir.path(), Some(1))
            .unwrap();
    assert_eq!(unpacked_lb.files.len(), 1);
    assert_eq!(unpacked_lb.files[0].file_fid, Some(505));
    assert_eq!(unpacked_lb.files[0].toc_name, "505.db");

    let big_db_path = guard.path().join("big_high_entropy.db");
    {
        let conn = rusqlite::Connection::open(&big_db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE ChatContent (
                 SenderId INTEGER, CliMsgId INTEGER, GlbMsgId INTEGER,
                 MsgStatus INTEGER, MsgType INTEGER, TimeStamp INTEGER,
                 MsgContent TEXT, BinNet BLOB
             );",
        )
        .unwrap();
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut noise = vec![0u8; 80_000];
        for b in &mut noise {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *b = (x & 0xFF) as u8;
        }
        conn.execute(
            "INSERT INTO ChatContent VALUES (505, 8001, 9801, 1, 0, 1700000500000, 'Big payload', ?1)",
            rusqlite::params![noise.as_slice()],
        )
        .unwrap();
    }
    let big_db_bytes = std::fs::read(&big_db_path).unwrap();
    let mut big_xz = Vec::new();
    lzma_rs::xz_compress(&mut Cursor::new(&big_db_bytes), &mut big_xz).unwrap();
    assert!(
        big_xz.len() > 65_536,
        "compressed XZ stream must cross 64 KiB chunk boundary to genuinely test continuous CBC fallback (got {})",
        big_xz.len()
    );
    let mut big_plain = Vec::new();
    big_plain.extend_from_slice(b"ZDB4.0\0");
    big_plain.extend_from_slice(&[0u8; 7]);
    big_plain.extend_from_slice(&1u32.to_be_bytes());
    let bn = b"505.db";
    big_plain.extend_from_slice(&(bn.len() as u32).to_be_bytes());
    big_plain.extend_from_slice(bn);
    big_plain.extend_from_slice(&(big_db_bytes.len() as u32).to_be_bytes());
    big_plain.extend_from_slice(&big_xz);
    let bp_pad = (16 - (big_plain.len() % 16)) % 16;
    big_plain.extend(std::iter::repeat_n(0u8, bp_pad));

    let enc3 = encrypt_zdb(&big_plain, &hex_key_32, &[], &[], true);
    let p3 = guard.path().join("continuous_cbc.db.crypt");
    std::fs::write(&p3, &enc3).unwrap();
    let unpack3_dir = SyncTempDirGuard::create("ctdozlite_test_u3").unwrap();
    let unpacked3 =
        decrypt_and_unpack_zdb4_with_format(&p3, &raw_key, unpack3_dir.path(), Some(1)).unwrap();
    assert_eq!(unpacked3.files.len(), 1);
    assert_eq!(unpacked3.files[0].file_fid, Some(505));
    assert!(!unpack3_dir.path().join("container.zdb4").exists());
}

#[test]
fn v1_download_handles_redirect_gzip_retry_and_checksum_verification() {
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use md5::{Digest, Md5};
    use std::io::Write;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use zalo_rust::mobile_sync_v1::{
        download_sync_payload_to_file_detailed, verify_file_checksum, SyncTempDirGuard,
    };

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let payload: Vec<u8> = (0..40_000usize).map(|i| ((i * 29 + 11) & 0xFF) as u8).collect();
        let expected_md5 = format!("{:x}", Md5::digest(&payload));
        let mut gz1 = GzEncoder::new(Vec::new(), Compression::default());
        gz1.write_all(&payload[..20_000]).unwrap();
        let mut gz_bytes = gz1.finish().unwrap();
        let mut gz2 = GzEncoder::new(Vec::new(), Compression::default());
        gz2.write_all(&payload[20_000..]).unwrap();
        gz_bytes.extend_from_slice(&gz2.finish().unwrap());
        let gz_bytes = Arc::new(gz_bytes);
        let step = Arc::new(AtomicUsize::new(0));
        let step_srv = Arc::clone(&step);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            for _ in 0..4 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut req_buf = [0u8; 2048];
                let _ = sock.read(&mut req_buf).await.unwrap();
                match step_srv.fetch_add(1, Ordering::SeqCst) {
                    0 => {
                        let hdr = "HTTP/1.1 302 Found\r\nLocation: /final.db.crypt\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        sock.write_all(hdr.as_bytes()).await.unwrap();
                    }
                    1 => {
                        let hdr = "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        sock.write_all(hdr.as_bytes()).await.unwrap();
                    }
                    2 => {
                        let hdr = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        sock.write_all(hdr.as_bytes()).await.unwrap();
                    }
                    _ => {
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            gz_bytes.len()
                        );
                        sock.write_all(hdr.as_bytes()).await.unwrap();
                        sock.write_all(&gz_bytes).await.unwrap();
                    }
                }
                sock.flush().await.unwrap();
            }
        });

        let guard = SyncTempDirGuard::create("ctdozlite_test_dl_gz").unwrap();
        let dest = guard.path().join("payload.db.crypt");
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(std::time::Duration::from_secs(5))
            .read_timeout(std::time::Duration::from_secs(5))
            .build()
            .unwrap();

        let bad_start = std::time::Instant::now();
        let bad_err = download_sync_payload_to_file_detailed(
            &client,
            "ftp://example.invalid/not-allowed.db.crypt",
            None,
            &dest,
            10 * 1024 * 1024,
            |_, _| {},
        )
        .await;
        assert!(bad_err.is_err());
        assert!(
            bad_start.elapsed() < std::time::Duration::from_millis(500),
            "fatal URL/scheme policy errors must fail immediately without retry backoff"
        );

        let url = format!("http://{addr}/start.db.crypt");
        let info = download_sync_payload_to_file_detailed(
            &client,
            &url,
            None,
            &dest,
            10 * 1024 * 1024,
            |_, _| {},
        )
        .await
        .unwrap();

        server.await.unwrap();
        assert_eq!(info.bytes as usize, payload.len());
        assert_eq!(info.content_encoding, "gzip");
        assert_eq!(std::fs::read(&dest).unwrap(), payload);
        assert_eq!(verify_file_checksum(&dest, &expected_md5).unwrap(), Some(true));
        assert_eq!(
            verify_file_checksum(&dest, "00000000000000000000000000000000").unwrap(),
            Some(false)
        );
    });
}

#[test]
fn extract_mobile_sync_controls_parses_syncmsg_info_metadata_and_transfer_after_login_imei() {
    let payload = json!({
        "controls": [
            {
                "content": {
                    "act_type": "transfer_msg",
                    "act": "transfer_after_login",
                    "data": "{\"temp_key\":\"tk_synthetic_123\",\"imei\":\"imei_synthetic_1\"}"
                }
            },
            {
                "content": {
                    "act_type": "syncmsgmb",
                    "act": "syncmsg_info",
                    "data": {
                        "url": "https://dl.zdn.vn/synthetic/backup.db.crypt",
                        "file_name": "synthetic.db.crypt",
                        "encrypted_key": "synthetic_key_b64",
                        "checksum_code": "d41d8cd98f00b204e9800998ecf8427e",
                        "public_key": "synthetic_pub_key",
                        "uid": "12345678",
                        "file_size": 4096,
                        "db_info": "{\"db_format\":0,\"origin_db\":{\"msg_total\":42,\"msg_thread\":3}}"
                    }
                }
            }
        ]
    });

    let events = extract_mobile_sync_controls(&payload);
    assert_eq!(
        events,
        vec![
            MobileSyncControlEvent::TransferAfterLogin {
                temp_key: "tk_synthetic_123".into(),
                imei: "imei_synthetic_1".into(),
            },
            MobileSyncControlEvent::BackupReady {
                url: "https://dl.zdn.vn/synthetic/backup.db.crypt".into(),
                file_name: "synthetic.db.crypt".into(),
                encrypted_key: "synthetic_key_b64".into(),
                checksum: "d41d8cd98f00b204e9800998ecf8427e".into(),
                public_key: "synthetic_pub_key".into(),
                uid: Some(12345678),
                file_size: Some(4096),
                db_format: Some(0),
                msg_total: Some(42),
            }
        ]
    );
}



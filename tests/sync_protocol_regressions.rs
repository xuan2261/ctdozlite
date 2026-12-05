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


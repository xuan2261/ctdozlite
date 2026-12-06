//! Consolidated security, protocol, SQLite transaction, and attachment regression suite.

use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use flate2::write::{DeflateEncoder, GzEncoder, ZlibEncoder};
use flate2::Compression;
use serde_json::json;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "ctdozlite-stable-{prefix}-{}-{}",
            std::process::id(),
            TEMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn f1_sanitize_external_web_url_rejects_local_schemes_and_paths() {
    assert_eq!(
        zalo_rust::chat::sanitize_external_web_url("https://chat.zalo.me/path?x=1").as_deref(),
        Some("https://chat.zalo.me/path?x=1")
    );
    assert_eq!(
        zalo_rust::chat::sanitize_external_web_url("http://example.com/").as_deref(),
        Some("http://example.com/")
    );
    assert_eq!(
        zalo_rust::chat::sanitize_external_web_url("zalo.me").as_deref(),
        Some("https://zalo.me/")
    );

    for dangerous in [
        "",
        "   ",
        "file:///etc/passwd",
        "FILE://localhost/C:/Windows/win.ini",
        "ms-msdt:/id",
        "javascript:alert(1)",
        r"\\server\share\payload.exe",
        r"C:\Windows\System32\calc.exe",
        "/etc/passwd",
        "https://example.com/\nX-Evil: 1",
        "https://example.com/with space",
    ] {
        assert_eq!(
            zalo_rust::chat::sanitize_external_web_url(dangerous),
            None,
            "must reject {dangerous:?}"
        );
    }
}

#[test]
fn f2_voice_url_allowlist_and_cache_filename_sanitization() {
    assert!(zalo_rust::chat::is_safe_voice_download_url(
        "https://talk-v2.zdn.vn/voice/msg.m4a"
    ));
    assert!(zalo_rust::chat::is_safe_voice_download_url(
        "https://f1-zvc.chat.zalo.me/voice/msg.aac"
    ));

    for bad_url in [
        "",
        "http://talk-v2.zdn.vn/voice/msg.m4a",
        "https://evil.example.com/voice/msg.m4a",
        "https://zdn.vn@evil.example.com/msg.m4a",
        "file:///tmp/msg.m4a",
    ] {
        assert!(
            !zalo_rust::chat::is_safe_voice_download_url(bad_url),
            "must reject voice URL {bad_url:?}"
        );
    }

    let safe_exec = zalo_rust::chat::sanitize_voice_cache_filename(
        "../../../bad/id",
        "payload.exe",
        "https://talk-v2.zdn.vn/voice/payload.exe",
    );
    assert!(safe_exec.starts_with("voice_"));
    assert!(!safe_exec.contains('/'));
    assert!(!safe_exec.contains('\\'));
    assert!(!safe_exec.contains(".."));
    assert!(safe_exec.ends_with(".m4a"), "got {safe_exec}");

    let safe_mp3 = zalo_rust::chat::sanitize_voice_cache_filename(
        "msg_42",
        "clip.mp3",
        "https://talk-v2.zdn.vn/voice/clip.mp3",
    );
    assert_eq!(safe_mp3, "voice_msg_42.mp3");
}

#[test]
fn f4_trusted_zalo_api_url_gates_sensitive_origins() {
    for trusted in [
        "https://wpa.chat.zalo.me/api/login/getServerInfo",
        "https://tt-chat3-wpa.chat.zalo.me/api/message/sms",
        "https://wpa.zaloapp.com/api/login/getLoginInfo",
        "https://zwid.api.zalo.me/api/znoise",
    ] {
        assert!(
            zalo_rust::session::is_trusted_zalo_api_url(trusted),
            "expected trusted API URL: {trusted}"
        );
    }

    for untrusted in [
        "http://wpa.chat.zalo.me/api/login/getServerInfo",
        "https://evilzalo.me/api",
        "https://zalo.me.attacker.example/api",
        "https://example.com/hook",
        "not-a-url",
    ] {
        assert!(
            !zalo_rust::session::is_trusted_zalo_api_url(untrusted),
            "must reject untrusted API URL: {untrusted}"
        );
    }
}

#[test]
fn f5_inflate_bounded_decodes_and_enforces_byte_limit() {
    let payload = b"ctdozlite-websocket-payload-".repeat(80);
    assert!(payload.len() > 512);

    let mut raw_enc = DeflateEncoder::new(Vec::new(), Compression::default());
    raw_enc.write_all(&payload).expect("write raw deflate");
    let raw_compressed = raw_enc.finish().expect("finish raw deflate");

    let mut zlib_enc = ZlibEncoder::new(Vec::new(), Compression::default());
    zlib_enc.write_all(&payload).expect("write zlib");
    let zlib_compressed = zlib_enc.finish().expect("finish zlib");

    let mut gz_enc = GzEncoder::new(Vec::new(), Compression::default());
    gz_enc.write_all(&payload).expect("write gzip");
    let gz_compressed = gz_enc.finish().expect("finish gzip");

    for (kind, bytes) in [
        ("raw-deflate", &raw_compressed),
        ("zlib", &zlib_compressed),
        ("gzip", &gz_compressed),
    ] {
        let decoded = zalo_rust::socket::inflate_bounded(
            bytes,
            zalo_rust::socket::MAX_WS_INFLATE_BYTES,
        )
        .unwrap_or_else(|e| panic!("{kind} decode failed: {e}"));
        assert_eq!(decoded, payload);

        let err = zalo_rust::socket::inflate_bounded(bytes, 512)
            .expect_err("must reject inflated payload exceeding byte cap");
        assert!(
            err.to_string().contains("512"),
            "unexpected error for {kind}: {err}"
        );
    }
}

#[test]
fn f7_csprng_helpers_and_constant_time_token_comparison() {
    let b1 = zalo_rust::param_cipher::random_base62(24);
    let b2 = zalo_rust::param_cipher::random_base62(24);
    assert_eq!(b1.len(), 24);
    assert_eq!(b2.len(), 24);
    assert!(b1.chars().all(|c| c.is_ascii_alphanumeric()));
    assert_ne!(b1, b2);

    let h1 = zalo_rust::param_cipher::random_hex(16);
    let h2 = zalo_rust::param_cipher::random_hex(16);
    assert_eq!(h1.len(), 16);
    assert!(h1.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
    assert_ne!(h1, h2);

    let s1 = zalo_rust::login::random_salt();
    let s2 = zalo_rust::login::random_salt();
    assert!(!s1.is_empty());
    assert_ne!(s1, s2);

    assert!(zalo_rust::api_mcp::constant_time_eq(b"tok_1234", b"tok_1234"));
    assert!(zalo_rust::api_mcp::constant_time_eq(b"", b""));
    assert!(!zalo_rust::api_mcp::constant_time_eq(b"tok_1234", b"tok_1235"));
    assert!(!zalo_rust::api_mcp::constant_time_eq(b"tok_1234", b"tok_12345"));
    assert!(!zalo_rust::api_mcp::constant_time_eq(b"tok_1234", b""));
}

#[test]
fn core_crypto_param_cipher_and_service_map_v3() {
    let msg = "Xin chào CTDOZLite — Tiếng Việt UTF-8!";
    let key16 = b"0123456789abcdef";
    let key32 = b"0123456789abcdef0123456789abcdef";

    let ct16 = zalo_rust::crypto::encode_aes(key16, msg).expect("aes128 encode");
    assert_eq!(
        zalo_rust::crypto::decode_aes(key16, &ct16).expect("aes128 decode"),
        msg
    );
    let ct32 = zalo_rust::crypto::encode_aes(key32, msg).expect("aes256 encode");
    assert_eq!(
        zalo_rust::crypto::decode_aes(key32, &ct32).expect("aes256 decode"),
        msg
    );

    let mut params = serde_json::Map::new();
    params.insert("b".into(), json!("2"));
    params.insert("a".into(), json!("1"));
    let sig_a = zalo_rust::crypto::sign_key("getlogininfo", &params);
    assert_eq!(sig_a.len(), 32);
    params.insert("a".into(), json!("9"));
    let sig_b = zalo_rust::crypto::sign_key("getlogininfo", &params);
    assert_ne!(sig_a, sig_b);

    let cipher = zalo_rust::param_cipher::ParamCipher::new("24", "imei-test-1", 1_700_000_000_000)
        .expect("init ParamCipher");
    let payload = json!({ "imei": "imei-test-1", "language": "vi" });
    let encrypted = cipher.encrypt_payload(&payload).expect("encrypt payload");
    let decrypted = zalo_rust::crypto::decode_aes(cipher.key().as_bytes(), &encrypted)
        .expect("decrypt payload");
    let roundtrip: serde_json::Value = serde_json::from_str(&decrypted).expect("parse payload");
    assert_eq!(roundtrip, payload);

    let body = cipher
        .build_body("24", "668", &payload, "getlogininfo")
        .expect("build signed body");
    assert!(!body["params"].as_str().unwrap_or_default().is_empty());
    assert_eq!(body["signkey"].as_str().unwrap_or_default().len(), 32);

    for (svc, url) in zalo_rust::endpoints::SERVICE_MAP_V3 {
        assert!(
            url.starts_with("https://"),
            "service {svc} must use https: {url}"
        );
    }
    for host in [
        zalo_rust::endpoints::CONVERS_CTL,
        zalo_rust::endpoints::MSG_CHAT,
        zalo_rust::endpoints::AUTH,
        zalo_rust::endpoints::WPA_CHAT,
        zalo_rust::endpoints::GROUP_BOARD,
        zalo_rust::endpoints::FRIEND_BOARD,
        zalo_rust::endpoints::BOARD,
        zalo_rust::endpoints::ZWID,
        zalo_rust::endpoints::CHAT_WEB,
    ] {
        assert!(host.starts_with("https://"), "host must use https: {host}");
    }
}

#[test]
fn sync_v1_validate_znoise_response_gates_errors_and_missing_maps() {
    let ok_payload = json!({
        "error_code": 0,
        "data": { "fids": [], "gids": [] }
    });
    zalo_rust::mobile_sync_v1::validate_znoise_response(&ok_payload, true)
        .expect("valid response");

    let err_payload = json!({
        "error_code": -1,
        "error_message": "session expired"
    });
    assert!(zalo_rust::mobile_sync_v1::validate_znoise_response(&err_payload, true).is_err());

    let missing_arrays = json!({
        "error_code": 0,
        "data": {}
    });
    assert!(zalo_rust::mobile_sync_v1::validate_znoise_response(&missing_arrays, true).is_err());
    zalo_rust::mobile_sync_v1::validate_znoise_response(&missing_arrays, false)
        .expect("empty data allowed when no entries expected");
}

#[test]
fn store_migrates_v0_to_v2_and_rolls_back_failed_transactions() {
    let dir = TempDirGuard::new("store-tx");
    let db_path = dir.0.join("legacy.db");
    let db_str = db_path.to_str().expect("utf8 temp path");

    {
        let conn = rusqlite::Connection::open(&db_path).expect("create legacy v0 db");
        conn.execute_batch(
            "CREATE TABLE messages (
                msg_id TEXT PRIMARY KEY,
                thread_id TEXT NOT NULL,
                sender_id TEXT,
                sender_name TEXT,
                text TEXT,
                msg_type TEXT,
                ts INTEGER,
                is_outgoing INTEGER,
                raw_json TEXT
            );
            INSERT INTO messages (msg_id, thread_id, sender_id, sender_name, text, msg_type, ts, is_outgoing, raw_json)
            VALUES ('m_junk', 't1', 'u1', 'User', 'sendBubbleMessage', 'text', 1000, 0, '{}');
            INSERT INTO messages (msg_id, thread_id, sender_id, sender_name, text, msg_type, ts, is_outgoing, raw_json)
            VALUES ('m_keep', 't1', 'u1', 'User', 'Xin chào', 'text', 2000, 0, '{}');
            PRAGMA user_version = 0;",
        )
        .expect("seed v0 schema");
    }

    let mut store = zalo_rust::store::MessageStore::open(db_str).expect("open & migrate store");

    {
        let verify_conn = rusqlite::Connection::open(&db_path).expect("reopen to verify migration");
        let ver: i64 = verify_conn
            .query_row("PRAGMA user_version;", [], |r| r.get(0))
            .expect("read user_version");
        assert_eq!(ver, 2);

        let junk_count: i64 = verify_conn
            .query_row(
                "SELECT COUNT(*) FROM messages WHERE msg_id = 'm_junk';",
                [],
                |r| r.get(0),
            )
            .expect("count junk");
        assert_eq!(junk_count, 0);

        let keep_count: i64 = verify_conn
            .query_row(
                "SELECT COUNT(*) FROM messages WHERE msg_id = 'm_keep';",
                [],
                |r| r.get(0),
            )
            .expect("count kept");
        assert_eq!(keep_count, 1);
    }

    let tx_err: anyhow::Result<()> = store.in_transaction(|st| {
        st.thread_kv_set("t-rollback", zalo_rust::thread_script::PRIVACY_KEY, "true")?;
        anyhow::bail!("forced rollback");
    });
    assert!(tx_err.is_err());
    assert!(!zalo_rust::thread_script::privacy_allowed(
        &store,
        "t-rollback"
    ));

    store
        .in_transaction(|st| {
            st.thread_kv_set("t-commit", zalo_rust::thread_script::PRIVACY_KEY, "true")?;
            Ok(())
        })
        .expect("commit transaction");
    assert!(zalo_rust::thread_script::privacy_allowed(
        &store,
        "t-commit"
    ));
}

#[test]
fn pr259_attachment_extension_and_name_strip_size_suffixes() {
    assert_eq!(
        zalo_rust::chat::resolve_attachment_file_name(
            Some("Flight Booking CTA Preference Test Report.pdf (183.1 KB)"),
            "[Tập tin] Flight Booking CTA Preference Test Report.pdf",
            "https://cdn.example.com/flight.pdf",
        ),
        "Flight Booking CTA Preference Test Report.pdf"
    );
    assert_eq!(
        zalo_rust::chat::attachment_file_extension("4B-Trees2.ppt (1.4 MB)"),
        "ppt"
    );
    assert_eq!(
        zalo_rust::chat::attachment_file_extension("report (final).pdf (2.0 MB)"),
        "pdf"
    );
    assert_eq!(
        zalo_rust::chat::attachment_file_extension("report (final).pdf"),
        "pdf"
    );
    assert_eq!(zalo_rust::chat::attachment_file_extension("README"), "");
}

#[test]
fn f4_seed_zpw_sek_cookies_is_https_only_and_apply_server_info_rejects_cleartext() {
    use reqwest::cookie::CookieStore;

    let mut session =
        zalo_rust::session::Session::new(false, false, false).expect("init session");
    session.set_zpw_sek("secret_tok_test".to_string());

    let http_chat = reqwest::Url::parse("http://chat.zalo.me/api/test").expect("parse http");
    let https_chat = reqwest::Url::parse("https://chat.zalo.me/api/test").expect("parse https");
    let http_wpa = reqwest::Url::parse("http://wpa.zaloapp.com/api/test").expect("parse http wpa");
    let https_wpa = reqwest::Url::parse("https://wpa.zaloapp.com/api/test").expect("parse https wpa");

    assert!(
        session.jar.cookies(&http_chat).is_none(),
        "zpw_sek cookie must never be sent over cleartext http://chat.zalo.me"
    );
    assert!(
        session.jar.cookies(&http_wpa).is_none(),
        "zpw_sek cookie must never be sent over cleartext http://wpa.zaloapp.com"
    );
    assert!(session.jar.cookies(&https_chat).is_some());
    assert!(session.jar.cookies(&https_wpa).is_some());

    let prev_lp_chat = session.domains.lp_chat.clone();
    session.apply_server_info(&json!({
        "zpw_chts_new": ["http://evil.chat.zalo.me"],
        "zpw_ws": ["ws://evil-ws.chat.zalo.me/ws"]
    }));
    assert_eq!(session.domains.lp_chat, prev_lp_chat);
    assert!(session.domains.ws.iter().all(|w| w.starts_with("wss://")));
}

#[test]
fn wipe_history_epoch_bumps_monotonically_under_lock() {
    let _guard = zalo_rust::account_manager::lock_history_wipe();
    let before = zalo_rust::account_manager::history_wipe_epoch();
    let after = zalo_rust::account_manager::bump_history_wipe_epoch();
    assert!(after > before);
    assert_eq!(zalo_rust::account_manager::history_wipe_epoch(), after);
}


pub mod account_manager;
/// Application passcode lock config, PBKDF2-HMAC-SHA256 verification, and sleep/idle policy.
pub mod app_lock;
pub mod audio;
pub mod background_accounts;
pub mod call;
pub mod chat;
pub mod clock;
pub mod crypto;
pub mod doc_preview;
pub mod endpoints;
pub mod feed;
/// Refresh policy for the cached friendship status of a conversation.
pub mod friend_status;
pub mod gui;
pub mod history_sync;
/// Resilient streaming download, decryption, unpacking, and non-destructive import for Mobile Sync V1 containers.
pub mod mobile_sync_v1;
/// Plaintext JSON/JSONL intermediate history import adapter.
pub mod jsonl_import;
pub mod logger;
pub mod login;
pub mod media;
pub mod message_model;
/// Keyboard handling for the `@mention` suggestion popup.
pub mod mention_keys;
/// Exact quoted-message references in loaded conversations.
pub mod message_navigation;
pub mod param_cipher;
/// Group poll detail, vote state and request params.
pub mod poll;
pub mod qr;
pub mod reactions;
pub mod session;
/// One GUI process per data folder: instance lock and "show window" requests.
pub mod single_instance;
pub mod socket;
/// NFC normalisation of display and composer text (egui does not shape combining marks).
pub mod text_normalize;
pub mod storage_manager;
/// Read-only WAL-safe SQLite snapshot and plaintext database history importer.
pub mod sqlite_import;
pub mod store;
pub mod group_llm;
pub mod group_stats;
pub mod group_watch;
pub mod tui;
pub mod ui;
pub mod unread;
pub mod voip_log;
pub mod zproto_host;

/// Writable storage selection and private atomic session writes.
pub mod data_dir;
/// Bounded media downloads, cache isolation, and resource admission.
pub mod media_resources;
/// Bounded release downloads and transactional installation.
pub mod updater;
/// Scheduled message queue backed by SQLite (#38, #24).
pub mod scheduler;
/// Local HTTP REST API, MCP JSON-RPC 2.0 server, and auto-reply rules (#35).
pub mod agent;
pub mod api_mcp;
pub mod auth;
pub mod llm;
/// Fire-and-forget OS desktop banners + notification sound for chat events.
/// Shared backend for chat/message/reaction banners
/// (DailyNotifier is intentionally NOT used: its payload is hardcoded generic).
pub mod os_notify;
pub mod thread_script;
pub mod tg_bridge;

/// Native notification authorization without delivery.
pub mod native_notifications;

#[cfg(any(windows, test))]
mod clipboard_dib;

/// Shared camera and encoder for active video call legs.
mod native_video_session;

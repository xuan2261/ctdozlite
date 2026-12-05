# Unified backup-integrity candidate
Base: f4cc8dbf2b5697cf81b599971e736e9453df888a (Unified Final Candidate).
Reviewed upstream #255 heads `4a9085ae940297423994d9af738b01fead61b0af` and `3457b00ae2f5a84fbce428a8f34c9818445f842d`.

## Selective store & GUI integrity upgrades (schema stays `user_version = 2`)
- Scoped all five `upsert_message` collision updates to `thread_id` and preserved distinct nonempty message IDs during hydration (`6e298e3`).
- Scoped `delete_message` to `(msg_id, thread_id)` without falling through to broad `(thread_id, ts)` deletion; scoped `mark_outgoing_recalled` to `(thread_id, is_outgoing = 1)` while preserving vanish tombstones.
- Enforced `CURRENT_SCHEMA_VERSION = 2` refusal before WAL configuration, enabled `PRAGMA foreign_keys = ON`, made hydration autocommit-aware, preserved `is_group = 1` on thread upsert, and mapped all `MessageKind` variants in `StoredMessage::from`.
- Moved both `mark_outgoing_recalled` and history import (`WorkerCmd::ImportHistory`) off the egui UI thread (INV-3) with account-UIN isolation and an RAII atomic concurrency guard.

## Plaintext JSON/JSONL & SQLite WAL-Safe Import Adapters (`src/jsonl_import.rs`, `src/sqlite_import.rs`)
- Imports legitimately exported plaintext transcripts (`index.json` + `*/transcript.jsonl`, standalone `.jsonl`/`.ndjson`, or plaintext `*_zconversation.zdb` + `*_zmessage.zdb`) into SQLite via `INSERT OR IGNORE` (never overwriting live rows, reactions, edits, vanish timers, read-points, or tombstones).
- Imports standard SQLite backups (both CTDOZLite `messages`/`threads` and already-accessible plaintext Zalo PC `message` tables + optional `Index.db`) through isolated WAL/SHM/journal-preserving read-only temporary snapshots (`SqliteReadSnapshot`) so source files are never mutated and WAL-without-SHM rows are preserved.
- Inspects only 16-byte headers before opening `.db` files (avoiding multi-GB RAM spikes on large `ZaloData` archives), skips auxiliary non-chat DBs (`Media.db`, `Meta.db`, `MsgInfo.db`, `Index.db`, `ftsm_*`), enforces account-folder UIN matching, normalizes group `g<digits>` IDs and Vietnamese text (NFC), and surfaces exact non-PII diagnostic counts when encrypted/nonstandard `.db` files are encountered.

## Resilient Mobile Sync V1/V2 & Per-Source Reporting (`src/mobile_sync_v1.rs`, `src/history_sync.rs`, `src/session.rs`)
- Replaced `Session::http`'s fixed 35-second total request cap during mobile sync payload transfers with a dedicated streaming download client (`read_timeout = 60s`, no short total timeout), chunked disk streaming, HTTP `Range` (`206`/`200`/`416`) resume + retries, `Content-Length` verification, trusted Zalo/ZDN/ZADN HTTPS cookie gating, and URL-redacted underlying transport error reporting (`e.without_url()`).
- Hardened Mobile Sync V1 `.db.crypt` processing inside `spawn_blocking`: 64 KiB streaming AES-256-CBC decryption, 12-byte XZ footer CRC-32 validation, bounded streaming `TocSplittingWriter` (deterministic `entry_<idx>.db` temp paths inside an RAII `SyncTempDirGuard`), `/api/znoise` via `endpoints::ZWID`, `ValueRef`-tolerant `ChatContent` decoding, NFC normalization, and single-transaction non-destructive `insert_imported_message` + `upsert_thread` (matching Sync V2 and preserving existing reactions/edits/vanish tombstones).
- Added `SyncV1InflightGuard` + dynamic transfer deadline extension (up to 600s), retryable `PROCESSED_BACKUP_URLS` unmarking on failure, `persist_received_messages` in Phase 5/`sync_thread`, suppression of spurious Sync V2 probe warnings once Android V1 engages, and exact per-source (`phone_added` vs `cloud_added`) completion reporting.
- Fixed Mobile Sync V1 `ZDB4.0` container compatibility against real Android snapshots: parses full `syncmsg_info` metadata (`db_format`, `uid`, `file_size`, `checksum_code`, `public_key`) and `imei`-scoped `transfer_after_login`, matches 6-byte `ZDB4.0` magic across `[0, 4]` framing offsets and `db_format` key encodings (`hex`/`base64`/ASCII/raw32) with unpadded remainder passthrough + continuous-CBC fallback, handles NUL-padded TOC names (`<fid>.db`, `group_<gid>.db`, `g<gid>.db`, `3_*`, `4_*`), TOC-to-XZ gaps, Layout B direct XZ, legacy `.lzma` (`ReadHeaderButUseProvided` + 256 MiB memlimit), WAL-mode SQLite reading, `ChatContent` column aliases + `BinNet` TLV fallback, `/api/znoise` primary `profile` + `ZWID` fallback, and explicit safe-redirect / multi-member `gzip` / `429 Retry-After` / cookie-less 4xx / MD5-SHA256 checksum download handling.

## Not integrated / still unresolved
- Full PR #255 `.zl.zip` archive decryption, automated key recovery, schema v3-v7 migration, and JXL media recovery remain on HOLD.
- Direct native decryption of encrypted `ZaloData` `Core/Message/*.db` (issue #251) remains unverified and requires a legitimate export to plaintext JSON/JSONL or readable SQLite first.
- No real user data or secrets are included. No Stable designation until live GUI/Windows acceptance gates pass.

Use a separate test data directory, never the original archive or a production profile. See `UNIFIED_FINAL_CANDIDATE.md` for inherited gates.

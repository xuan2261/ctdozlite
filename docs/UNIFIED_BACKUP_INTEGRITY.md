# Unified backup-integrity candidate
Base: f4cc8dbf2b5697cf81b599971e736e9453df888a (Unified Final Candidate).
Reviewed upstream #255 heads `4a9085ae940297423994d9af738b01fead61b0af` and `3457b00ae2f5a84fbce428a8f34c9818445f842d`.

## Selective store & GUI integrity upgrades (schema stays `user_version = 2`)
- Scoped all five `upsert_message` collision updates to `thread_id` and preserved distinct nonempty message IDs during hydration (`6e298e3`).
- Scoped `delete_message` to `(msg_id, thread_id)` without falling through to broad `(thread_id, ts)` deletion; scoped `mark_outgoing_recalled` to `(thread_id, is_outgoing = 1)` while preserving vanish tombstones.
- Enforced `CURRENT_SCHEMA_VERSION = 2` refusal before WAL configuration, enabled `PRAGMA foreign_keys = ON`, made hydration autocommit-aware, preserved `is_group = 1` on thread upsert, and mapped all `MessageKind` variants in `StoredMessage::from`.
- Moved both `mark_outgoing_recalled` and history import (`WorkerCmd::ImportHistory`) off the egui UI thread (INV-3) with account-UIN isolation and atomic concurrency guard.

## Plaintext JSON/JSONL intermediate import adapter (`src/jsonl_import.rs`)
- Imports legitimately exported plaintext transcripts (`index.json` + `*/transcript.jsonl`, standalone `.jsonl`/`.ndjson`, or plaintext `*_zconversation.zdb` + `*_zmessage.zdb`) into SQLite via `INSERT OR IGNORE` (never overwriting live rows, reactions, edits, vanish timers, read-points, or tombstones).
- Maps Zalo Desktop internal UI `msgType` codes via `MessageKind::from_original_internal_code`, canonicalizes `g<digits>` group IDs to live CTDOZLite thread keys, normalizes human-readable Vietnamese text to NFC, bounds line length to 4 MiB, rejects cross-account/ambiguous/malformed records, opens legacy SQLite backups read-only, and refuses silent 0-message fake success on unreadable encrypted `ZaloData`.

## Not integrated / still unresolved
- Full PR #255 `.zl.zip` archive decryption, automated key recovery, schema v3-v7 migration, and JXL media recovery remain on HOLD.
- Direct native reading of encrypted `ZaloData` `Core/Message/*.db` (issue #251) remains unverified and requires a legitimate export to plaintext JSON/JSONL first.
- No real user data or secrets are included. No Stable designation until live GUI/Windows acceptance gates pass.

Use a separate test data directory, never the original archive or a production profile. See `UNIFIED_FINAL_CANDIDATE.md` for inherited gates.

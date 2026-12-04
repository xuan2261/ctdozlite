# Unified backup-integrity candidate
Base: f4cc8dbf2b5697cf81b599971e736e9453df888a (Unified Final Candidate).
Reviewed upstream #255 head 4a9085ae940297423994d9af738b01fead61b0af.

Selective integration: scope all five upsert-message collision updates to
the same thread; preserve distinct nonempty message IDs during both normal
and tombstone hydration. Extend history pagination regression checks for
raw row counts, repeated hydration and cross-thread update protection.
The earlier expectation that different IDs collapse by text/time is
intentionally replaced by the message-identity preservation contract.
Existing source and destination database layouts are unchanged.

Local SQLite comparison of the five extracted UPDATE statements reproduced
the old cross-thread modification, verified rejection of cross-thread
updates and preservation of same-thread updates in all five cases.
Rust offline tests blocked by missing OpenH264 dependency. CI must pass.

Not integrated: archive reader, automated access recovery, schema V5 and
archive-specific media changes. PR #255 supports .zl.zip backups, not raw
native ZaloData; import_history_from_path, scan_and_import_zalo_data_dir
and import_message_table are unchanged in the PR. Native format/access
and actual recovery of issue #251 remain unverified. No real user data
or secrets are included. No Stable designation.

Use a separate test data directory, never the original archive or a
production profile. See UNIFIED_FINAL_CANDIDATE.md for inherited gates.

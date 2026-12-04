# CTDOZLite Windows Integrated RC1 (experimental)
Base: upstream main 0a971b5f6eaf102369bea4b294c9edf7ad6c3c5a (after v0.1.5).

Included source changes:
- Upstream main includes #249 and #254: bounded decompression and attachment streaming/clipboard deduplication.
- #256 (3323c3f939): Windows writable data directory fallback, explicit user-controlled migration.
- #247 (f19332aed3 and 93ee3b4aae): tray settings and follow-up review fixes.
- #257 selected commits: 8ca551ef36 (Vietnamese NFC), 3031b8923d (friend status), c8eb9461d2 (keyboard mentions).
- Fork S2/S3 diagnostics only (ca47aa2 and 8d16f7b): completion reporting, aggregate counters, log privacy improvements. No changes to sync authentication or transport.

Not included:
- #248: review changes requested; no old pagination branch merged.
- #255: archive importer, not a verified fix for native ZaloData.
- #257 download reuse and autostart commits: separate review needed.
- #253/#210 conflicts, #243 Linux-only fix, #241 native video stack and dependencies: deferred.
- Experimental P0/P0.1/P0.2 native import changes: separate, compatibility not established.

This is a test candidate, not an upstream release. Source history recovery and live phone sync are unverified.
Back up the current CTDOZLite profile and use a separate test profile before running; do not overwrite the existing data directory or import the full original ZaloData archive.

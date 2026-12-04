# Unified Windows final candidate (experimental, NOT Stable)

Base RC2: 9ea4e51415eb0c2c604711a6c5d2c3e81a634d11.
Video PR stack: #225, #237, #238, #239, #240, #241, tip
8ca142d0ce51433ed95e37b43f5110e2e29ee292.
The combined source initially violated R6 (1448 ordinary comments, limit 1430).
Removed exactly 20 redundant UI section-label comments in workspace.rs and
modals.rs; no executable lines or invariant thresholds changed by this cleanup.
All 8 invariants and locked Cargo metadata passed locally.
The upstream video test results are not evidence for this integrated revision.

Excluded:
- #257 download reuse/progress trial: same-name/size reuse cannot establish
  file identity; per-message GUI state lacks explicit account scope. Reverted.
- #257 autostart: review registry operation ordering and per-profile scope.
- #255 archive import: no matching archive in the tested data, native recovery unverified.
- #253/#210 conflicts; #243 Linux-specific.
- Native ZaloData access and #251 remain unresolved. No authentication or database access changes.

CI must pass all native video tests, full application tests, release build and
isolated storage smoke before artifact upload. Downloaded binary checksum must
be checked separately. Test in a separate data directory, not the original
ZaloData or current production profile. Test login, messaging, history,
account switch, tray, camera permissions, call lifecycle, video resource
cleanup, and rollback. Real account sync and authorized native database
migration still require user-side evidence. Do not tag or publish as Stable
until all mandatory gates in UNIFIED_RC2.md are satisfied.

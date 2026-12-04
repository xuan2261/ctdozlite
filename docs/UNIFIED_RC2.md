# CTDOZLite Windows Unified RC2 (experimental; not Stable)

Base: Integrated RC1 commit 891531c78c7eaea2ccdf0061e2ee995c42584cac.
See docs/INTEGRATED_RC1.md for inherited features and source provenance.

Included: latest PR #248 head 521f77f3f87272b60dd0b991e39e34c32bcb6751,
all seven commits, with conflict resolution in src/gui.rs:
normalize all incoming/history thread text and do not refresh friendship
status from historical delivery. PR still has CHANGES_REQUESTED; the
author's fixes and regression tests require verification on this combination.
Includes S2/S3 log/accounting fixes. No changes to authentication or transport.

Not included:
- #241 and #225/#237/#238/#239/#240: trial merge failed invariant R6
  (1448 regular comments, limit 1430); merge aborted, no policy relaxation.
- #257 download reuse: file name and size do not establish identity.
- #257 autostart: review interaction with saved data-dir behavior.
- #255: archive import, not proof of native ZaloData compatibility.
- #253/#210: conflicts; #243 Linux-specific.
- #251 and P0.3: native database recovery remains blocked, not fixed.

Acceptance gates for Stable (do not promote without evidence):
1. Full Windows cargo test --locked, invariants and release build succeed.
2. Verify downloaded SHA-256 and source commit, isolated release smoke passes.
3. Test separate CTDOZLite profile; preserve original files and rollback copy.
4. Verify Vietnamese text, tray, keyboard mentions, login, send/receive,
   history pagination, account switch and repeated history loads.
5. Test phone sync and compare actual distinct history against the known sample.
6. Verify native migration on authorized copied data: schema and message
   contents, counts, idempotency, source unchanged. Full import still blocked.
7. If video is included in a later candidate, test camera permission,
   shutdown, real calls with consenting peer, and resource use.
No user data or credentials should be included in CI, logs or public reports.

Run only against a separate test profile. Do not point the executable's
application data directory at the original ZaloData source.

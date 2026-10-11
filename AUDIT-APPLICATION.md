# AUDIT-APPLICATION — ipc (sec-004)

**Date:** 2026-10-10. **Pass:** brutal-audit rollout, slice 5/8 (security cluster).
Applies RIGOR-AUDIT.md findings R-1..R-12 to this repo.

## Code changes in this pass
- **F-RT2 FIXED (R-1/R-4): per-call replay protection.** `Call` gains a
  `nonce` field (base64 of 16 client-random bytes, fresh per call).
  `IpcServer` keeps a dedup set + FIFO eviction at `NONCE_WINDOW` (8192),
  shared across connections for the server's lifetime. `handle_one` rejects
  duplicate/malformed nonces with a "replay detected" error reply BEFORE
  policy dispatch. New `IpcError::ReplayDetected` variant surfaced to API
  callers. `IpcClient::call` generates the nonce; new public
  `IpcClient::send_call(&Call)` sends a fully-formed frame (used by tests
  to resend captured bytes).
- New property test `replayed_call_frame_rejected` (`// PROPERTY:` labeled):
  captured-frame resend → `ReplayDetected`; fresh-nonce call still succeeds
  (gate is replay-only, not a lockout).

## R-1 (instance-only fix claims; one book)
**Applied.** The F-RT2 fix is claimed **instance-only**: the verified
instance is exact-captured-frame resend on the same connection. Class
closure requires a dedicated re-attack wave (cross-connection replay,
window-eviction flooding, truncated/malformed nonces, nonce reuse across
principals) — listed in REDTEAM-REPORT.md, not hand-waved. The claim and
its residual live in ONE book (REDTEAM-REPORT.md findings section), not a
separate ledger.

## R-2 (honest bounds)
**Applied.** `BOUNDS.md` written: catches (auth, policy gating, in-window
replay, frame limits) vs residuals (replays older than the 8192 window,
credential theft, local root, no confidentiality).

## R-3 (out-of-band head)
N/A — no hash-chained log. Marker in `oob-heads/ipc.json`.

## R-4 (backlog triage)
**Applied.** Standing HIGH F-RT2 → **FIXED (instance-only)** this pass.
No other standing findings. Backlog empty.

## R-5 (signature games best-effort)
N/A — no signature/denylist/strip logic.

## R-6 (detector + consumer + gate)
**Applied.** The replay check is wired as a gate, not a tripwire: duplicate
nonce → error reply, handler never invoked, in the same `handle_one` change
(no separate "detect then later enforce" step). Challenge-response auth
likewise gates at connection setup.

## R-7 (property vs change-detection tests)
**Applied to the new test** (`// PROPERTY:` label, invariant stated without
implementation terms). Pre-existing 7 tests: property tests over the public
API (auth, policy, framing). Individual annotation of old tests is a LOW
backlog item; no expectation rewritten.

## R-8 (honest signing / unsigned provenance)
N/A — no provenance/signature claims. (Challenge-response uses BLAKE3, not
signatures; not claimed otherwise.)

## R-9 (frozen schemas)
N/A — `IpcError` is a closed enum (gained `ReplayDetected`); `Call` is a
protocol struct, not a claim log.

## R-10 (record in the same motion)
**Applied.** REDTEAM-REPORT.md updated in the same motion as the fix
(F-RT2 disposition, A12 row, methodology notes). No lag between event and
record.

## R-11 (explicit UNKNOWN list)
In BOUNDS.md: class-level replay resistance pending dedicated re-attack wave.

## R-12 (no unsourced footnotes)
**Applied.** No oral claims; the fix's evidence is the named tests
(`replayed_call_frame_rejected`, rewritten A12).

## Commits
N/A — not a git repository.

## Test counts (measured 2026-10-10)
`cargo test -p ipc`: 11 passed, 0 failed (8 lib incl. 1 new replay test + 3 organelle).

## Wont-fix list (R-4)
None — the one standing HIGH (F-RT2) was fixed. Residuals are documented
bounds, not backlog.

## Re-attack wave, lane 2 (2026-10-10, brutal-audit rollout round 2)
F-RT2 fix re-attacked with 4 dedicated probes
(`redteam/tests/reattack_wave2.rs::w2_a12_*`), all mutated from the original
same-connection instance:
- cross-connection replay (new connection, fresh auth, different principal):
  HELD — ReplayDetected; dedup is server-global.
- malformed nonces (bad base64, empty, 15/17/75-byte, unicode): HELD 8/8 —
  rejected as BadFrame/replay-detected; all-zero 16-byte nonce accepted
  exactly once (exact-16 gate, not randomness); server thread joined clean.
- nonce reuse across principals (bob replays alice's frame, bob is
  policy-allowed so policy cannot be the rejector): HELD — gate fires before
  policy dispatch, principal-independent.
- window eviction (8224 fresh calls, then replay evicted frame):
  RESIDUAL-CONFIRMED — replay ACCEPTED, exactly as BOUNDS.md documents;
  re-recorded nonce replay then rejected (window membership exact).
R-1 verdict: F-RT2 fix claim stays **instance-only**; A12 class closure is
DENIED by the confirmed residual. BOUNDS.md UNKNOWN items for class-level
replay resistance are now measured (cross-connection: held; malformed
nonces: held; window-eviction: residual confirmed).

## Test counts (measured 2026-10-10, post-wave)
`cargo test -p ipc`: 11 passed, 0 failed (unchanged).
Re-attack probes live in the redteam crate (17-probe wave, 16/17 green).

## BRUTAL-AUDIT ROLLOUT ROUND 3 — LANE 6 (2026-10-10)

**Scope:** CallOk migration verification for the 6 security crates round 2
deliberately left for their owners (in-flight WIP).

**This repo:**
- Commit(s): none needed — owner (round-2 lane 2) had already applied the
  CallOk migration (out.output["ok"] etc. present in src/organelle.rs).
- Tests: 11/11 verified green with the new CallOk shape.
- Method: verify-only. The other lane's WIP (src/lib.rs, src/organelle.rs
  re-attack changes) left unstaged and untouched.

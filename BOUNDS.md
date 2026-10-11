# BOUNDS — ipc (sec-004)

**Date:** 2026-10-10 (brutal-audit R-2). Unix-domain-socket RPC.

## What this crate catches

- Unauthenticated callers: challenge-response (BLAKE3(token || challenge));
  the token never crosses the wire. Wrong token / unknown principal → refused.
- Cross-principal calls: every call gated by the failclosed policy (A13).
- **Replayed call frames (F-RT2, fixed 2026-10-10):** every call carries 16
  client-random nonce bytes; the server rejects duplicate nonces within a
  window of the last 8192 calls (shared across connections), before policy
  dispatch. Claim scope: instance-only (R-1).
- Oversized (>1MiB) and truncated frames rejected.

## What it does NOT catch (documented residuals)

- **Replays older than the 8192-call window:** evicted nonces are forgotten.
  Window-flooding to evict a target nonce is possible for an authenticated
  caller — who can already call directly, bounding the impact.
- **Credential theft:** an attacker holding a valid principal token is a
  legitimate caller as far as this crate is concerned. Replay protection
  bounds a stolen-*frame* attacker, not a stolen-*token* attacker.
- **Local root / same-user memory inspection, socket-path squatting races**
  (`bind` removes a pre-existing path), DoS by connection flooding.
- **No confidentiality:** frames are not encrypted. Sensitive params rely on
  socket-file permissions (0600) and local-user trust, not on this crate.

## UNKNOWN (R-11)

- Class-level replay resistance: measured 2026-10-10 (re-attack wave, lane
  2, `redteam/tests/reattack_wave2.rs::w2_a12_*`). Cross-connection replay:
  HELD. Malformed nonces: HELD (8/8). Cross-principal nonce reuse: HELD.
  Window-eviction: residual CONFIRMED (evicted-nonce replay accepted) —
  A12 class closure DENIED; claim stays instance-only.

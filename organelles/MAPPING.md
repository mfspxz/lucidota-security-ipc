# ipc — organelle mapping decisions

Migration reviewed 2026-10-10 under the corrected doctrine (decompose ACTUAL
capabilities; map-or-design per unit, justified here).

## Capability units found (from src/lib.rs)

| Unit | Source | Organelle op | Decision |
|---|---|---|---|
| Full client session over an authenticated unix socket (connect → challenge-response auth → policy-gated method call) | `IpcClient::{connect,call}` (lib.rs:342-397) + `IpcServer::{bind,serve_on,authenticate,handle_one}` (lib.rs:180-340) | `roundtrip` | **Bespoke** (`ip`). Justification: the computation is a live local-socket protocol — length-prefixed JSON frames (1 MiB cap), BLAKE3(token\|\|challenge) auth where the token never crosses the wire, per-connection principal, every call gated by a failclosed `Policy`. No reference organelle does sockets, challenge-response, or policy-gated dispatch. The organelle wraps this in an *ephemeral* server per call (unique temp socket, one connection, teardown) so the op is self-contained; tokens are call inputs, never stored. |
| Authentication probing | same machinery as `roundtrip`, server configured to expect a different token | `auth_probe` | **Bespoke** (`ip`). Justification: the negative path of the same protocol — proves a wrong token yields `auth_ok:false` without leaking why. It is a separate op (not a `roundtrip` flag) because its contract differs: success = auth failure. Same ExternalEffect/capability as `roundtrip`. |
| Frame codec | `write_frame`/`read_frame` (lib.rs:113-131) | — (internal) | **Not a capability unit.** Internal wire format shared by client and server; not independently callable by consumers. Recorded here so the non-exposure is visible. |
| Method handlers / policy rules | `Handler` type, `add_handler`, `policy_mut` (lib.rs:160-178) | — (internal) | **Not a capability unit.** Registration surface for embedding apps, not a host-callable computation. The organelle's ephemeral server wires fixed probe handlers. |

## Why one organelle, not two

`roundtrip` and `auth_probe` share one indivisible core: the full
client↔server protocol stack (frames, auth, policy gate). Splitting would
duplicate the protocol or force an artificial shared-socket organelle. One
organelle (`ip`), two ops, both ExternalEffect (live socket I/O) requiring
`ip.roundtrip`. The decomposition follows the protocol's positive/negative
paths, not an arbitrary file split.

## Reference-organelle check (all 12 considered, none adopted)

- `ref-http-fetch` / `ref-scrape-extract`: HTTP client + HTML extraction over
  TCP. We speak a bespoke framed-JSON protocol over *unix-domain sockets* with
  challenge-response auth and policy gating. Different transport, different
  protocol, different threat model (local users untrusted; loopback is NOT a
  security boundary). Rejected: wrong protocol entirely.
- `ref-kv-store` / `ref-file-cas` / `ref-ledger-append` / `ref-notify` /
  `ref-model-call`: no overlap with socket RPC.
- `ref-hash-seal` / `ref-text-transform` / `ref-json-validate` /
  `ref-time-oracle` / `ref-geo-point`: primitives only; the unit is the
  authenticated dispatch protocol, not its primitives.
- Verdict: genuinely bespoke. Nothing reinvented that already existed.

## Execution facts

- Both ops ExternalEffect (live unix-socket I/O), require `ip.roundtrip`;
  valence **Candidate** (timing-sensitive socket I/O; not pure).
- Transports restricted to native + unix_socket (no mcp/rest — the op needs a
  local socket pair).
- fs: socket files under `${TMPDIR}` only (per-call unique name, removed after);
  no other fs. network: none (unix sockets, not TCP). secrets: tokens are
  per-call inputs, never persisted or manifested.
- Stateless per call (ephemeral server torn down each call): suspend = no-op,
  kill = drop in-flight + remove socket file; host emits final receipt.
- Envelope: 1 cpu / 128 MB / 15 s wall-time.

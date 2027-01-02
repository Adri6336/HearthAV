# 0017. Limit desktop Mesh observations to evidence about opaque tokens

- **Status** — Accepted
- **Date** — 2027-01-01
- **Scope** — Desktop monitor, hearthd, hearth-fusion and contract tooling
- **Trigger** — CIRS Tier 3, cross-language IPC and privileged receiver

## Context

[ADR 0002](0002-polyglot-three-regime-parity-and-tcb-freeze.md) recorded
`A3-DIV-001`. The desktop published string labels with `kind=mesh.obs`.
[hearthd](../../core/bins/hearthd/src/mesh_orch.rs) expects a different
tag, numeric discriminants and full field names. A test peer that accepted
arbitrary bytes concealed this incompatibility. Also, the local process
clock uses ticks and the remote clock uses nanoseconds. The desktop's
keyed tokens are private to the sending process.

## Decision

1. Freeze the [desktop subset](../../contracts/ipc_protocols.json) at three
   plane and tactic pairs on the existing authenticated `wall-cues` socket.
   Encode the existing `mesh-obs` type tag and carry bounded scores with
   a keyed file token for DeepProbe or a keyed peer token for HearthShell.
   Skip reports without a usable token. Do not send names, text, a PID,
   start time, lineage, role, session, trap status or response authority.
2. Preserve daemon peer verification, both ownership checks, the 512-byte
   ceiling, receipt semantics and the local desktop response path. The
   daemon can accumulate anonymous evidence in spare cold slots. Give
   anonymous keys a separate map, bypass the inode and peer correlation tables,
   strip `telemetry_loss` and `hard_invariant`, and suppress targeted cues
   for all untrusted PID-less observations. Also strip `hard_invariant` on
   untrusted `Integrity` observations and ignore unverified `session_key`
   fields on `wall-cues`. Keep the combined cold population at
   176 or fewer. Admit process evidence first, retiring the oldest anonymous
   entry under pressure. If every slot holds process evidence, leave new
   anonymous observations uncached.
   This avoids spurious desktop notices and Wall lookups, and saves cue
   credits. Zero lineage cannot authorize Cut-the-Fuse. Trusted internal
   observations retain the existing scoring and cue rules.
3. Keep the shared Rust ingestion path. Separate the early checks from
   entity updates, remove its legacy function-size exception and retain
   the existing privileged code budget. Move the wire divergence into the
   resolved history. Enforce the encoder keys, tag, numeric pair lookup
   and assignment order, token sources, Rust
   field types and byte limits in [the contract checker](../../tools/hearth_contracts.py).
   The structural check cannot verify the runtime behavior of either side.
   Exercise real Python packets against the private Rust decoder with
   the daemon's `live` feature in an [isolated test](../../../benchmarks/monitoring-evidence/README.md).

## Consequences

The acknowledgment means the service accepted a packet for processing.
It cannot demonstrate a verdict, receipt from an ordinary unprivileged
shell, or a match against a Wall network indicator. The managed peer
policy still applies. The normal clipboard watcher uses a separate path.
The checks cover the two explicit producers only. Under pressure the
daemon may forget an anonymous observation before the next one arrives.
Trusted processes can still compete with each other for bounded storage.
The change adds no IPC endpoint, telemetry export, permission or model feature.

Upgrade the daemon and desktop together. An older daemon implementing the
same decoder can accept a packet without the new cue restriction. Rolling
back the desktop alone restores the original rejected packet format.
Neither version needs a persistent state migration for this protocol.

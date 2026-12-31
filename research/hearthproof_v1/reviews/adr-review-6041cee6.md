# Independent architecture review of ADRs 0009 and 0010

31 December 2026 UTC · Read-only review against frozen Git trees

| Role | Revision |
| --- | --- |
| Integrated base | `b68164fa9272130dcae3da68a985ad665012b973` |
| Reviewed tip | `6041cee670ec769768b95f9844b3054f9e5d0e89` |
| Parser measurement | `d0c7636c46030d3334698098db47e3fb68020bca` |
| Rust extractor measurement | `4932b1f8e9ffad7cda45b9d2334113c9a024d61e` |

**Recommendation.** Both decisions match the reviewed implementation. I found no architectural blocker for either scoped change. Both route to Tier 3. Law 4/5 review and maintainer acceptance remain separate. This review leaves all ADR statuses unchanged.

## Findings and independent checks

- **0009 — HearthShell.** The word stop set covers the existing lexer branches. Brace lists and ranges still use the original scanner. Quote parts, repeated source hits and ordered joins are preserved. The three changed modules belong to `bash_inspector`. The tip has the same `HearthAV/src` tree as the measured parser. Both revisions reproduced the 5,000 registered fingerprints. All 11 span tests, 14 gate tests and four parser comparison tests passed, including 6,859 ordered line triples.
- **Timing.** All six registered archives and the 12-pair stage profile regraded. The immediate comparison recorded AM-23 median maxima of 243.76 and 81.69 ms, with one and zero vetoes respectively. The protocol and reference precede the implementation. The five public inputs on one host support a workload-specific finding. The short-command slowdown and busy-host misses in `history/FINDINGS.md` and `history/VALIDATION.md` limit broader claims. I checked the recordings without repeating the full timing campaign.
- **0010 — Documentation tooling.** The strict less-than comparison skips only inputs whose indexed line count cannot reach the inclusive limit. Other metrics remain independent. All three RC2-01 tests passed. Applying both extractors to all 222 tracked Rust files reproduced 42 long functions and the identical complete map digest `0dc646bec0a1c2466ef280d8c201c34aeb5c2c0f691b2585d49ac04fb969446d`. The tool belongs to `build_release_qa`. The reviewed product tree matches the extractor revision. Warm-cache and GTK failures in the integration record remain separate.
- **Governance.** Cache-disabled documentation checks, C-verified contracts, architecture audit and invariant compilation passed. No shipping manifest, native interface, trust ledger, audit instrument or privilege budget changed. The DAG has zero upward edges. Privileged code remains at 147,461 of 147,463 lines. Active contracts are 32/32, overall 32/38 with `A3-DIV-001` still open.

## Earlier decisions checked as preconditions

- **0006.** The opt-in gate stays in build and QA. The challenge and comparator match their pinned revision. Package, policy and installed toolchain hashes, 31 verifier tests and archived proof and guest checks passed. I did not rerun Lean or boot guests. The abstract results grant no endpoint or audit credit.
- **0007.** The original RV-A-05 guard, 17 Python refinement tests, five registered integration tests and two Rust manual tests passed. An offline debug build reproduced the 52 paired cases with both Rust hint modes. Limit parity claims to the tested scope. Python filters defensive examples on each eligible document view. Rust checks secondary raw slices directly in `other_view_has_http_call`. Add paired multi-view Markdown controls before asserting equivalent treatment of quoted examples.
- **0008.** The checker copies the registry and two allowed research fixtures after package construction and self-test. The independent bundle test confirmed exact contents and installer exclusion.

## AM-38 follow-up constraint

**Block a directive-only change.** Fresh S0 retained the target miss. The 1.0 value counts 12/12 capability-bearing services with `NoNewPrivileges=yes`. Only 10/12 declare `ProtectSystem=strict`. The two exceptions use `FAN_MARK_MOUNT` on the desktop-visible mounts in `HearthAV/confinement/exec-gate/gate.c:284` and `HearthAV/native/shield/shield.c:701`. Both unit files explicitly require shared mount identity. A private mount copy can pass local readiness without demonstrating desktop coverage.

Keep the recorded miss. A future privilege-boundary ADR should require disposable-guest evidence for host-side permitted and denied file operations, mount replacement, loss of readiness, capability drops and recovery. Preserve the restricted mount scope and the original audit denominator.

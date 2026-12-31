# Independent review addendum for ADR 0011 and Activity

31 December 2026 UTC · Read-only architecture and functional review

| Role | Frozen revision |
| --- | --- |
| Base | `6041cee670ec769768b95f9844b3054f9e5d0e89` |
| Service and desktop review | `e7826f1957a9e83a8854b22ba38b0ef6ca56a606` |
| Guest harness correction | `28cd3782734f23e70e15eb3b89225361bce961e1` |

**Disposition.** The earlier objection to a directive-only change is resolved by the manager descriptor design. I found one guest harness regression and verified its correction. No architectural blocker remains for the stated scope. ADR 0011 remains proposed. Tier 3 requires separate Law 4/5 review and maintainer disposition.

## Mount protection

- Both opt-in units require matching helper arguments. The shared validator checks read-only service root flags, matching root device and inode, distinct mount IDs and the descriptor's root entry in PID 1's mount table. Failure prevents readiness. It depends on the trusted manager supplying the intended descriptor before isolation.
- Each helper resolves fixed components, marks one mount, closes setup handles, drops active capabilities and installs the existing syscall filter before answering events. Only a path-only ancestor of the protected mount survives for periodic identity checks. Setup retains authority outside the private root. The capability bounding sets are unchanged. Listener loss releases pending requests and leaves a coverage gap. Bind aliases, new submounts and independently namespaced clients remain outside the guarantee.
- **Resolved finding.** At `e7826f19`, `check-managed.py` restored the interpreter volume from `/dev/vdb` even in bind mode, which has no second disk. The correction shares `mount_inbox` between setup and recovery and prevents a variable collision. Both generated guest scripts passed shell syntax checks. The correction changed no shipping code.
- I checked the supplied Linux 6.8 / systemd 255 guest logs for both input profiles. Each recorded 20 Bash and 20 Dash denials before and again after recovery, allowed controls, isolated roots, zero active capability sets, refusal of two invalid descriptors, loss of readiness and clean guest completion. The separate development execution log recorded two accounts, 128 allowed and 128 denied burst operations, stop, nested-mount refusal and recovery. I reviewed those logs without booting guests. They establish no portability guarantee.

## Independent checks and limits

- All 20 input and shield tests and 15 synthetic manager-root cases passed. The offline execution fixture passed as an ordinary user with its temporary path redirected to private scratch. Both source revisions failed its child confinement check under an additional sandbox.
- The rebuilt shield matched the tracked helper byte for byte. Fresh standard and optional amd64 packages contained matching helpers, units and desktop code with correct ownership and modes. Only the optional build added the execution gate. Neither activated the gates. No installation or release signing occurred.
- Cold documentation, architecture and C contract checks passed. Fresh S0 counted 12/12 privileged services with both directives. It measured 7/72 metrics and remained inconclusive. The governed count fell from 147,461 to 147,460 under the unchanged 147,463 ceiling. The header added 25 lines and the shield lost 26. The existing counter in `tools/arch/extract_trust.py` omits the three added lines in `confinement/exec-gate/gate.c`. The three changed privileged sources together grew by two lines.
- The Tier 1 Activity change preserves all seven actions. Compact, 1.25× and normal GTK tests passed on an isolated Xvfb display, including live resizing and filter focus. Independent forward and backward tab checks reached all seven enabled buttons at widths 800, 980 and 1,440 without activating them.

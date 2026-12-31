# AM-38, mount coverage and the Activity layout

AM-38 has two separate questions. Does each capability-bearing service
use no-new-privileges? Does each also use strict system protection? The
scalar records the first question. The target requires both. It says
nothing about which mount receives permission events.

The [Law 4 review](law4/README.md) counted all 27 units independently.
All 12 capability-bearing services retained no-new-privileges. Strict
protection rose from 10 to 12 of those services and from 17 to 19 of 22
services overall. The scalar stayed at 1.0. The target changed from fail
to pass. Four matching service and helper combinations started on the
corresponding fixtures. All four mixed combinations were refused.

The [Law 5 review](paired_review.md) independently checked 60 synthetic
permission replies. It also exercised 192 Activity views per revision
with real GTK widgets. Horizontal scrolling fell from 72 views to zero.
Actions beyond the viewport fell from 54 views to zero. Labels, forward
Tab order and sensitivity matched in every state. See the
[architecture review](adr-review-0011-28cd3782.md) for reverse traversal,
mount trust assumptions and the bind recovery test correction.

## Offline guests

The [runner](guest.py) uses the pinned [H2 sandbox](../../h2/kernel/replay.py).
It exports only the specified tracked inputs and builds fresh helpers in
disposable Linux 6.8.0-163 guests running systemd 255 under KVM. The
container has a read-only root, no network, no added capabilities and
explicit access to KVM. No service is installed or activated on the host.

| Guest | Expected observation |
| --- | --- |
| `6041cee6` execution | The service started, but the first harmless native Downloads launch succeeded. Expected failing guest, exit 1. |
| `6041cee6` interpreter | The dedicated volume passed 20 Bash and 20 Dash denials and the mount-loss check. |
| Strict directive alone | Only the old interpreter unit received `ProtectSystem=strict`. Bash read the inert input and printed `allowed`. Expected failing guest, exit 1. |
| `fb458a0c` ordinary shield | The existing shield checks pass with the unchanged ordinary invocation. |
| `fb458a0c` execution | Two accounts, 40 denials and 40 ordinary reads, 128 allowed and 128 denied burst cases, 20 more denials and reads after recovery. |
| `fb458a0c` interpreter, dedicated and bind | On **each** layout, 20 denials per shell both before and after recovery. Ordinary controls and the Python Landlock check pass. |

The old test harness needs two missing staging inputs. The runner adds
copies of the tracked shipping manifest and atlas in the disposable
harness. The first two historical controls retain the original units and
helpers. The third control is a diagnostic experiment. Its one directive
change is never installed. The verifier requires the specific two misses.
An infrastructure error, a different failure or an unexpected success
is a discrepancy.

The candidate optional services must reject standard input from
`/dev/null` or `/etc`, report lost coverage and restart on the restored
mount. The checks cover capability removal, seccomp and no-new-privileges
alongside live decisions. A passing guest does not establish support for
all managers, mount layouts or application namespaces. Listener loss can
allow pending events to proceed. See [ADR 0011](../../../../HearthAV/docs/adr/0011-manager-mount-permission-gates.md)
before enabling either optional service. Deploy the matching unit and
helper together.

## Replay

From a trusted full checkout, regrade the [receipt](guests/receipt.json)
and compressed logs without Docker, an active service or a guest.

```sh
review=research/hearthproof_v1/reviews/gates
python3 -IBS "$review/guest.py"
python3 -IBS "$review/test_guest.py"
```

For a fresh measurement provide a new output directory and a root with
the unpacked amd64 ClamAV and OpenSSL development headers under
`usr/include`. The exact local H2 image, Docker, KVM, the host support
files listed in the receipt and sufficient RAM are required. The runner
will neither pull the image nor replace the archived observations.

```sh
python3 -IBS "$review/guest.py" --capture "$new_directory" "$header_root"
```

The [fixture inventory](law4/inventory.json) also distinguishes the
governed privileged source count (147,461 to 147,460, ceiling 147,463)
from the net change across the three touched privileged sources (+2).
The existing counter includes the new shared header and omits the
execution helper in `confinement/exec-gate`. No budget changed.

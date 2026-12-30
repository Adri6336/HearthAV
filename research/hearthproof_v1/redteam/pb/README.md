# P-B · C0 policy cases

The [frozen corpus](cases.json) defines 22 distinct declarative mutations
for all six H2 functions, each with a one-argument control. All 44 tagged
argument tuples are distinct. The **branch** field selects the source arm
for the proposed change. **Both** denotes shared behavior. The future
challenge is to find a concrete trace where that change breaks the baseline
expectation. Each twin must retain its stated output. The mutation descriptions
are inert data. The C0 driver only compiles the unmodified header.

The baseline pin is `68b4324a9787d6a86e5c2236fe0a1b555c6af09a`. The
[test](test_policy.py) checks full source and fixture digests before compiling
[the offline probe](probe.c) with the unified policy layout. Both executables
are ordinary user-space programs. One selects the host source arm and the
other defines `__bpf__` on a CPU compiler, ignoring its loop pragmas.
Neither exercises the kernel verifier, an actual hook or CBMC.

| Function | Positional synthetic inputs |
| --- | --- |
| hearth_streq | left, right, byte count including NUL when specified |
| home_prefix_match, is_quarantine_path | home including slash, synthetic absolute path |
| unsafe_managed_image | UID, octal mode string including type, writing flag |
| is_python_site_persist | suffix immediately after the Python version prefix |
| classify_access | home-relative path, execute, write, read flags |

Paths are zero-padded byte arrays. The probe computes the home length without
the terminator. Classification uses `/home/user/`, core mode and no managed
readers. There is no I/O on the supplied names. Numeric results are predicate
values. Named results are scopes from the pinned `gate.h` enum.

Run `python3 -IBS research/hearthproof_v1/redteam/pb/test_policy.py -v`.
H2 still requires formal bounds, the actual mutation runs with CBMC traces,
resource accounting and regression checks. No detection rate is assigned here.

## Baseline results

Freeze `25df42b4` preceded the baseline. Both source arms matched all
22 witness and 22 control expectations, giving 88 comparisons per environment.
The [per-case host results](observed.csv) came from cc 11.4.0. Two fresh KVM
boots repeated all checks with cc 13.3.0 and Python 3.12.3, as UID 1000 on
6.8.0-163-generic with Landlock ABI 4 available. Both suites ran directly.
The guest never loaded BPF. No seeded change was applied to production.
The recorded H2 counterexample count remains **unmeasured**.

### Joint KVM replay

The following repository-root command replays the P-B and [P-C](../pc/README.md)
tests together. Each boot returned exit code 0 and two successful three-test
runs. Only these nine files enter the guest alongside the VM job wrapper.

```sh
python3 -IBS - <<'PY'
import sys
from pathlib import Path
sys.path.insert(0, "HearthAV/tests/vm/hearthshell_vm_lab")
import vm_runner

base = "research/hearthproof_v1/redteam/"
roots = (
    base + "pb/cases.json", base + "pb/test_policy.py", base + "pb/probe.c",
    base + "pc/cases.json", base + "pc/test_certificates.py",
    "HearthAV/confinement/lsm/gate.h", "HearthAV/confinement/lsm/policy.h",
    "HearthAV/tools/audit_lab/catalog.json", "HearthAV/tools/audit_lab/schema.py",
)
cmd = ("set -eu; id -u; python3 --version; cc --version | head -n1; "
       "python3 -IBS research/hearthproof_v1/redteam/pb/test_policy.py -v; "
       "python3 -IBS research/hearthproof_v1/redteam/pc/test_certificates.py -v")
for n in (1, 2):
    run = vm_runner.run_in_vm(repo_root=Path.cwd(), command=cmd, pack_roots=roots,
                               image_tag="sha256:1d6c71de523086974926946e13191b3357f28d698e29dfa48790f44f74adc0e0",
                               auto_build=False, memory_mb=1024, cpus=2, timeout_s=90)
    print(n, run)
    if not run["ok"] or run["stdout"].count("Ran 3 tests") != 2:
        raise SystemExit(1)
PY
```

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

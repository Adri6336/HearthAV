# Optional Debian package verification

31 December 2026 UTC · [Comparison plan](PLAN.md) · [Host repeat](HOST_PLAN.md) · [ADR 0015](../../../../HearthAV/docs/adr/0015-optional-edition-bytecode.md)

**All five editions fit the existing 12 MiB limit.** Three were over
budget at `71fc4e45`. At `98822095`, each retains the same authenticated
sources, launchers, native helpers and assets. The optional editions
keep 14 scanner and eight immune import caches. Loading the shell
sources adds time at worker startup.

## Archive sizes

The [host results](host/builds.json) use CPython 3.10.12, amd64,
GCC 11.4, distribution Clang 14, static libbpf 1.8 and dpkg-deb 1.21.1.
All numbers are compressed bytes. The limit is 12,582,912.

| Edition | Before | After | Room after | Payload files after |
| --- | ---: | ---: | ---: | ---: |
| Ordinary | 12,088,444 | 12,088,400 | 494,512 | 189 |
| Execution only | 12,093,200 | 12,093,008 | 489,904 | 191 |
| Execution with Python site policy | 12,703,412 | 12,273,220 | 309,692 | 215 |
| AppArmor session | 12,702,924 | 12,272,164 | 310,748 | 214 |
| BPF LSM | 12,947,028 | 12,516,184 | 66,728 | 215 |

The [builder](build_matrix.py) exports just the required inputs at each
revision. Both sides use the same helpers and production staging checks.
It measures the old trees with the production XZ settings and never
authorises an oversized archive. The new archives all passed the production
validator. A second build via `package.build` reproduced every digest.
The staged source harness separately produced the same ordinary,
execution-only and site package hashes. The LSM margin is small.
Recheck it when changing assets, dependencies, toolchains or architecture.

The [initial matrix](builds.json) used an LSM loader compiled in a
newer distribution image. It required GLIBC_2.38 and the builder had
glibc 2.35. We measured its size only. A full unprivileged LSM build
using the host's matching toolchain required at most GLIBC_2.34. The four
other packages matched across both matrices at both revisions.
The isolated build environment hid root ownership of system Python.
The desktop launcher correctly refused that setup. Its host build ran
unprivileged in a private directory with the original ownership checks.
No distribution package, service or policy was installed on the host.

## Staged worker

The [startup probe](startup.py) starts a fresh isolated interpreter for
each observation. It verifies the staged site tree and times from the
broker import through the first successful ping. It inspects three
fixed strings with the same worker, checks that no restart occurred and
checks the tree again. An untimed in-process preload verifies the origins
of all 37 modules. The optional sibling Rust scanner is disabled in
this probe. The broker enforces its usual six-second startup timeout.

| Series | Before median | After median | Median paired change | Slowest after |
| --- | ---: | ---: | ---: | ---: |
| [Reduced priority](startup.json) | 691.66 ms | 1,247.63 ms | +587.00 ms | 1,412.20 ms |
| [Normal priority](host/worker.json) | 762.47 ms | 1,131.66 ms | +441.88 ms | 1,308.92 ms |

Each series contains six alternating pairs. All twelve pairs were slower
with the smaller inventory. All 24 workers agreed on the three replies
after excluding the process ID. Their confinement records matched, including
Landlock, seccomp, no-new-privileges, interpreter isolation and disabled
bytecode writes. These are new-worker times on a shared host. They do
not measure steady-state parsing, the other editions or a cold disk.

## Runtime controls in offline guests

All four guests used the candidate's unmodified managed harness, Linux
6.8.0-163 and systemd 255. Each built and unpacked a fresh package inside
the [isolated environment](../gates/README.md). The guest recipes and
host builds use different toolchains. Only the LSM bundle itself was
taken from the host matrix. The guest observations apply to those
rebuilds. They do not certify the exact host archive bytes for release.

* [Site](guest/receipt.json) · 66 Python denials and 60 allowed reads
  across two users and a recovery. The ordinary execution controls,
  dropped capabilities, burst, mount loss and recovery also passed.
  Disabling site processing with `-S` remains outside this optional
  Python policy. The extension refused 3.12. The guest used 3.10.12.
* [Session](policies/session.log.gz) · 20 native and 49 Python denials,
  64 allowed reads, 20 refused executable mappings and 20 allowed read
  mappings. The launcher refused a missing, unloaded, non-enforcing or
  altered profile.
* [LSM](policies/lsm.log.gz) · 160 denied operations and 160 ordinary
  reads across new and moved inputs. The alias, replacement, interpreter
  update and detach controls passed. The [unavailable guest](policies/unavailable.log.gz)
  confirmed that startup fails when the BPF LSM is absent.

The [independent Law 4 review](law4/README.md) checked every selector,
cache header and installer transition. The [Law 5 review](law5/README.md)
used independently frozen loader inputs. The [architecture review](adr-review-0015-98822095.md)
and [independent audit recount](optional-pair.md) describe the limits
of static and historical evidence. The [14-bundle comparison](../../history/archive/71fc4e45e758-98822095612d/comparison.json)
has no new review flags. The global audit is still inconclusive.

## Replay

Run from a trusted full checkout. The first two commands regrade archived
records and test the rejection of altered records. The third reruns both
reviewers' local fixtures on an unprivileged amd64 CPython 3.10.12 build host.

```sh
review=research/hearthproof_v1/reviews/packaging
python3 -IBS "$review/verify.py"
python3 -IBS "$review/test_receipts.py"
python3 -IBS "$review/verify.py" --followups
```

Fresh measurements require a clean private build environment, the
[development prerequisites](../../../../DEVELOPMENT.md), the unpacked
ClamAV and OpenSSL headers and the complete unprivileged LSM output.
Use the same revisions and build toolchain to reproduce pinned helper
hashes. Keep every new output separate.

```sh
python3 -IBS "$review/build_matrix.py" --capture "$new_builds" "$header_root" "$lsm_build"
python3 -IBS "$review/site_guest.py" --capture "$new_site" "$header_root"
python3 -IBS "$review/policy_guests.py" --capture "$new_policies" "$header_root" "$lsm_build"
```

The build command writes `builds.json` and `startup.json`. The normal
priority recording here is stored as `host/worker.json`. The last two
commands require the pinned [H2 image](../../h2/kernel/replay.py),
Docker, KVM, CPython 3.10 development files and the support files
listed in the [policy receipt](policies/receipt.json). They bind clean
copies of the interpreter, standard library and development files over
the image's interpreter paths only in disposable read-only containers.
They never enable the optional extension on the host.

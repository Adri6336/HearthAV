# Replaying the resource experiments

These zero-context diffs preserve experimental builds, including failed trials.
Use a private copy of the stated Git tree in a disposable guest. Do not patch
an installation. The inputs and decision rules are recorded in the
[integration journal](../../reports/hearth-audit.md) under I73, I81 and I87.

| Experiment | Reference source under `HearthAV/` | Diffs in order |
| --- | --- | --- |
| Monitor n1 | `880e8e6` | `idle-n1.patch` |
| Monitor n2 | `880e8e6` | n1, then `idle-n2.patch` |
| Monitor n3 | `880e8e6` | n2, then `idle-n3.patch` |
| Release memory after a slow response | `1d8fa24` engine | `trim-slow.patch` |
| Release memory after a quiet period | `5f1c734` engine | `trim-idle.patch` |

For example, to reconstruct the third monitor trial, start at the repository
root with a clean scratch directory and the current benchmark scripts.

```sh
set -eu
work=$(mktemp -d)
git archive 880e8e6 HearthAV LICENSE > "$work/sources.tar"
mkdir "$work/base" "$work/trial"
tar -xf "$work/sources.tar" -C "$work/base"
tar -xf "$work/sources.tar" -C "$work/trial"
for step in n1 n2 n3
do
    patch --batch --fuzz=0 -d "$work/trial" -p1 < "research/benchmarks/variants/idle-$step.patch"
done
python3 -IB research/benchmarks/audit_idle.py "$work/base/HearthAV" "$work/trial/HearthAV"
```

Match the candidate source hashes in the corresponding result JSON before
timing a build. The local replay uses fabricated process information and
private status files. It checks the writer in n2 and n3. The original n1
trial only compared mapping features.

For whole-monitor measurements, use the same portable build steps in each
arm and a dedicated unprivileged account in each of the two KVM guests.
Keep definition files fixed and use an isolated network namespace. Run
[`guest_idle.py`](../guest_idle.py) once per cell under
`systemd-run --quiet --user --wait --pipe --collect -p PrivateNetwork=yes`.
Pass `--disposable-guest --energy adaptive --seconds 120 --helpers 36` or
`--helpers 0` and the absolute path to the guest's `local` build directory.
The script checks the guest identity and build. In the result files, A is
the reference on Arch and the trial on openSUSE. Reverse the role for B.
The median uses the per-run percentage of one logical CPU.

For the native memory experiment, reconstruct only the chosen C change and
verify the worker hashes against the result file. Use the pinned read-only
distribution corpus and the dedicated guest described in
[`guest_reclaim.py`](../guest_reclaim.py). Do not combine the two diffs.
The immediate-release worker delayed subsequent scans. Keep its result as
a negative control.

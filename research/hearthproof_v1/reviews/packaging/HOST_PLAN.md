# Second build and worker comparison

31 December 2026 UTC · Follow-up to the [registered checks](PLAN.md)

The [first matrix](builds.json) used an Ubuntu 24.04 container to
compile the CO-RE loader and the host for the other helpers. All five
candidate packages verified and repeated byte for byte. The loader
has a GLIBC_2.38 symbol dependency while the builder uses glibc 2.35.
This is a valid inventory and size observation. It cannot establish
that this particular LSM binary runs on the builder.

The [first startup run](startup.json) inherited the build's lowered
priority (`nice -n 15`). Time to a verified first ping increased from
691.66 to 1,247.63 ms at the median. The six matched pairs preserved
confinement, the 37 preloads and all three inert replies.

Repeat [the same procedure](build_matrix.py) at normal priority with
the host's complete LSM build. Use the same two commits, five editions,
header set, archive settings, input order, clean processes, six-second
timeout and unchanged production validator. Compare the loader
requirements with `readelf -V`. Check that only the LSM build differs in
the helpers and packages. Keep the first results and compare the two
startup series separately. Concurrent host work and scheduling can both
affect wall times. There is no attempt to isolate their causal effects.

The host build uses Clang 14 from the distribution packages and
the Linux 7.2.15 header package's static libbpf 1.8. The unprivileged
[LSM build](../../../../HearthAV/confinement/lsm/build.sh) used a new
private output directory. The source and helper SHA-256 values are
fixed before measurements.

| Input | SHA-256 |
| --- | --- |
| Static libbpf | `3857828c29720ed514bbd8ae15db21dc05d35959c363d4dfe25c7a3912ac20dc` |
| Host loader | `b0649184f553ae08e8d8ac45b8038093cc703173301e9ca68a44baf7a8119f73` |
| Desktop launcher | `f5687e547eb3871d9b8018e8dcf6d73ab86df4e179a5691f00809e2d5a62606c` |

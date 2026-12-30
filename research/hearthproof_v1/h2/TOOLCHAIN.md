# H2 toolchain and pins

Use the [CBMC 6.11.0 release](https://github.com/diffblue/cbmc/releases/tag/cbmc-6.11.0)
for x86-64 Ubuntu 22.04. The [release manifest](https://api.github.com/repos/diffblue/cbmc/releases/tags/cbmc-6.11.0)
publishes a SHA-256 digest for the Debian archive. The package and unpacked
binary are pinned separately. These pins protect replay consistency. They
do not constitute an independent audit of the compiler or checker.

The following setup uses an empty temporary directory. It requires curl,
dpkg-deb and sha256sum. Nothing installs on the host. Tool acquisition
precedes the measured, offline run.

```sh
set -eu
tool=$(mktemp -d)
asset=ubuntu-22.04-cbmc-6.11.0-Linux.deb
curl -fLsS --proto '=https' --tlsv1.2 \
    "https://github.com/diffblue/cbmc/releases/download/cbmc-6.11.0/$asset" \
    -o "$tool/package.deb"
printf '%s  %s\n' de9fa1cc4cf51c493e708a1c7608b192ad4956717b684d9c4501e22fd22d88a0 \
    "$tool/package.deb" | sha256sum --check
dpkg-deb -x "$tool/package.deb" "$tool/root"
CBMC="$tool/root/usr/bin/cbmc"
python3 -IBS research/hearthproof_v1/h2/pins.py "$CBMC"
```

The independent specification was committed on the review branch at
`93917e527942fcbe4e8922a9aab26625bb489f32`. The loader uses that Git object if
the review tree is absent. A present but different file is a hard error.
The production headers and P-B inputs must match the [pins](pins.py)
at `46fcaa8e293a316e6cc27fdb9e04b4a8e4c2beb2`. The research harness reads
these three local inputs and never writes the production tree.

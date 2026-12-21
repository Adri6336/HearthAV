#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Build the complete x86-64 release in a new directory. Signing is a separate step.
set -euo pipefail
if [[ $EUID == 0 || $(uname -m) != x86_64 || $# -lt 1 || $# -gt 2 ]]; then
    echo 'Run as an ordinary x86-64 user: bash build-release.sh NEW_DIRECTORY [UNIFIED_CORE_STAGE]' >&2
    exit 2
fi
umask 022
out=$(realpath -m -- "$1")
core=${2:+$(realpath -e -- "$2")}
cd "$(dirname -- "$0")"
mkdir -m 700 -- "$out"

# Allow only the specific external modules needed by the shipped tests.
test_modules=(research_offline_boot/blue/hearthboot_crossview.py)
if git ls-files --error-unmatch -- HearthAV/core/tests/worker_controls.py >/dev/null 2>&1; then
    test_modules+=(research/benchmarks/audit_controls.py)
fi
# Copy tracked working files only. No old packages, private state or Cargo targets.
git ls-files -z -- README.md HearthAV "${test_modules[@]}" \
    ':!HearthAV/*.deb' ':!HearthAV/LICENSE' | tar -cf - --null -T - | tar -xf - -C "$out"
for module in "${test_modules[@]}"; do
    if [[ ! -f "$out/$module" || -L "$out/$module" ]]; then
        echo "Missing tracked test module: $module" >&2
        exit 1
    fi
done
# Keep the extracted desktop directory self-contained when shipped on its own.
install -m 0644 LICENSE "$out/HearthAV/LICENSE"
cd "$out"
if [[ -z $core ]]; then
    core="$out/core-stage"
    /usr/bin/python3 -IB HearthAV/build-core.py --unified "$core"
fi

unset HEARTH_OFFLINE_BUILD
sh HearthAV/build.sh
sh HearthAV/build-shield.sh
sh HearthAV/build-offline-reader.sh
/usr/bin/python3 -IB HearthAV/package.py
/usr/bin/python3 -IB HearthAV/build-setup.py --core "$core" HearthAV-Setup.run
/usr/bin/python3 -IB HearthAV/build-offline.py --core "$core" \
    --tools-iso HearthAV-offline-tools-x86_64.iso HearthAV-Offline-amd64.deb

# Keep the installer beside the source directory so install.sh finds the full bundle.
version=$(dpkg-deb --field HearthAV/hearthav_*_amd64.deb Version)
if [[ $(sh HearthAV/install.sh --version) != "HearthAV $version" ||
      $(HearthAV/hearthav --version) != "HearthAV $version" ]]; then
    echo 'Installer, desktop and Debian package versions must match.' >&2
    exit 1
fi
tar --sort=name --owner=0 --group=0 --numeric-owner --mtime=@1700000000 --mode=go-w \
    -czf HearthAV-linux-x86_64.tar.gz README.md HearthAV HearthAV-Setup.run \
    HearthAV-Offline-amd64.deb "${test_modules[@]}"
echo "Built HearthAV $version in $out. Review the files before signing as described in HearthAV/VERIFY.md."

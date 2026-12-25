#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Build the complete x86-64 release in a new directory. Signing is a separate step.
set -euo pipefail
if [[ $EUID == 0 || $(uname -m) != x86_64 || $# -lt 1 || $# -gt 3 ]]; then
    echo 'Run as an ordinary x86-64 user: bash build-release.sh NEW_DIRECTORY [UNIFIED_CORE_STAGE] [RESCUE_DEB|--with-rescue]' >&2
    exit 2
fi
umask 022
out=$(realpath -m -- "$1")
core=${2:+$(realpath -e -- "$2")}
rescue_arg=${3:-}
repo_root=$(cd "$(dirname -- "$0")" && pwd)
rescue_deb=""
if [[ -n $rescue_arg && $rescue_arg != --with-rescue ]]; then
    rescue_deb=$(realpath -e -- "$rescue_arg")
    if [[ ! $(dpkg-deb -f "$rescue_deb" HearthAV-ISO-SHA256) =~ ^[0-9a-f]{64}$ ]]; then
        echo "Rescue package lacks the ISO layout. Use --with-rescue to build it." >&2
        exit 1
    fi
elif [[ -z $rescue_arg ]]; then
    for candidate in "$repo_root/dist-all-in-one/auto-iso/HearthAV-Rescue-amd64.deb" \
                     "$repo_root/dist-all-in-one/HearthAV-Rescue-amd64.deb" \
                     "$repo_root/HearthAV-Rescue-amd64.deb"; do
        if [[ -f $candidate && ! -L $candidate ]] &&
            [[ $(dpkg-deb -f "$candidate" HearthAV-ISO-SHA256 2>/dev/null) =~ ^[0-9a-f]{64}$ ]]; then
            rescue_deb="$candidate"
            break
        fi
    done
fi
cd "$repo_root"
mkdir -m 700 -- "$out"

# Allow only the specific external modules needed by the shipped tests.
test_modules=(research_offline_boot/blue/hearthboot_crossview.py)
if git ls-files --error-unmatch -- HearthAV/core/tests/worker_controls.py >/dev/null 2>&1; then
    test_modules+=(research/benchmarks/audit_controls.py)
fi
# Copy tracked working files only. No old packages, private state or Cargo targets.
git ls-files -z -- README.md HearthAV "${test_modules[@]}" \
    ':!HearthAV/*.deb' ':!HearthAV/prebuilt/*.deb' ':!HearthAV/LICENSE' | tar -cf - --null -T - | tar -xf - -C "$out"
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
    /usr/bin/python3 -IB HearthAV/packaging/build-core.py --unified "$core"
fi

unset HEARTH_OFFLINE_BUILD
sh HearthAV/packaging/build.sh
sh HearthAV/packaging/build-shield.sh
sh HearthAV/packaging/build-offline-reader.sh
/usr/bin/python3 -IB HearthAV/packaging/package.py
/usr/bin/python3 -IB HearthAV/packaging/build-offline.py --core "$core" \
    --tools-iso HearthAV-offline-tools-x86_64.iso HearthAV-Offline-amd64.deb
if [[ -z $rescue_deb ]]; then
    /usr/bin/python3 -IB HearthAV/packaging/build-rescue.py --core "$core" "$out/rescue-out"
    cp "$out/rescue-out/HearthAV-Rescue-amd64.deb" "$out/HearthAV-Rescue-amd64.deb"
    rescue_deb="$out/HearthAV-Rescue-amd64.deb"
else
    cp -- "$rescue_deb" "$out/HearthAV-Rescue-amd64.deb"
    rescue_deb="$out/HearthAV-Rescue-amd64.deb"
fi
setup_args=(--core "$core" --offline HearthAV-Offline-amd64.deb --rescue "$rescue_deb")
/usr/bin/python3 -IB HearthAV/packaging/build-setup.py "${setup_args[@]}" HearthAV-Setup.run

# Keep the installer beside the source directory so install.sh finds the full bundle.
deb_path=$(find HearthAV -maxdepth 2 -name 'hearthav_*_amd64.deb' | head -n 1)
version=$(dpkg-deb --field "$deb_path" Version)
if [[ $(sh HearthAV/install.sh --version) != "HearthAV $version" ||
      $(HearthAV/hearthav --version) != "HearthAV $version" ]]; then
    echo 'Installer, desktop and Debian package versions must match.' >&2
    exit 1
fi
tar --sort=name --owner=0 --group=0 --numeric-owner --mtime=@1700000000 --mode=go-w \
    -czf HearthAV-linux-x86_64.tar.gz README.md HearthAV HearthAV-Setup.run \
    HearthAV-Offline-amd64.deb HearthAV-Rescue-amd64.deb "${test_modules[@]}"
echo "Built HearthAV $version in $out. Review the files before signing as described in HearthAV/docs/guides/VERIFY.md."

# Verify HearthAV 4.1 preview

**Use the `4.1.0~rc2~dev6.4` preview on a disposable test computer.** Setup refreshes the scanner engine and GNOME extension and offers stronger defaults. The [older dev6.2 installer](https://github.com/Adri6336/HearthAV/tree/57d5bea6c7130b5c8a944a2b08d6b76fe7188d7b) with SHA-256 `fb896721e3063be0a009a3ee0e74d15f83075a9bf62e903b57a1a9967c1b36b3` fails its [GTK self-test](../research/reports/hearth-audit.md). Keep the files for each build in a separate directory.

The detached Ed25519 signature covers [SHA256SUMS](../SHA256SUMS), including the guided installer, Linux archive, desktop package, optional offline companion and non-bootable tools ISO. The separate Debian Live Rescue image is outside this release.

**Get the SHA-256 fingerprint of the public key through an independent trusted channel.** This build uses a new one-time key. Keys from earlier previews cannot authenticate dev6.4. Anyone who replaces all the downloads could also replace the public key and signature. Without an independently trusted fingerprint you can check consistency only.

## Verify the installer

Use a trusted computer with OpenSSL 3. Put [HearthAV-Setup.run](../HearthAV-Setup.run), [SHA256SUMS](../SHA256SUMS), [SHA256SUMS.sig](../SHA256SUMS.sig) and [HearthAV-release.pem](../HearthAV-release.pem) in the same directory. Replace `INDEPENDENT_PEM_SHA256` with the fingerprint you obtained separately. Stop on any error.

~~~sh
printf '%s  HearthAV-release.pem\n' INDEPENDENT_PEM_SHA256 | sha256sum --check - &&
openssl pkeyutl -verify -rawin -pubin -inkey HearthAV-release.pem \
  -in SHA256SUMS -sigfile SHA256SUMS.sig &&
grep -F '  HearthAV-Setup.run' SHA256SUMS | sha256sum --check -
~~~

After verification, `sh HearthAV-Setup.run --version` should print `HearthAV 4.1.0~rc2~dev6.4`. Run `sh HearthAV-Setup.run --check` to preview the installation plan without changing the system. Setup tests the scanner during installation.

## Other downloads

Verify the key and signature as above, then check the exact file you downloaded. Run each applicable command from the directory containing the signed checksum list.

~~~sh
grep -F '  HearthAV-linux-x86_64.tar.gz' SHA256SUMS | sha256sum --check -
grep -F '  HearthAV-Offline-amd64.deb' SHA256SUMS | sha256sum --check -
grep -F '  HearthAV-offline-tools-x86_64.iso' SHA256SUMS | sha256sum --check -
~~~

Extract the verified archive into a fresh, private directory. It includes the guided installer, matching source tree, system package and companion. For the [system installation](README.md#installation-and-rebuild), verify the desktop package below and pass its signed digest to `./install.sh --sha256` from inside `HearthAV/`. Keep the installer and native helpers from this archive together.

~~~sh
grep -F '  HearthAV/hearthav_4.1.0~rc2~dev6.4_amd64.deb' SHA256SUMS | sha256sum --check -
~~~

For the complete check, put the verified archive, tools ISO, key, signature and checksum list beside the extracted files. Run `sha256sum --check SHA256SUMS`. The [verification utility](release-sign.py) also checks the pinned key, signature and expected inventory. Use a trusted copy of the script from the verified archive.

~~~sh
/usr/bin/python3 -IB HearthAV/release-sign.py --verify INDEPENDENT_PEM_SHA256
~~~

The [original 4.0.0 release](https://github.com/Adri6336/HearthAV/tree/399deee849f44ef786690f7dece060fd33aab982) has its own key, checksums and verification guide. Keep that release in a separate directory for upgrade testing.

## Build the release files

Start at the root of a trusted Git checkout as an ordinary x86-64 Linux user. Prepare the [desktop](README.md#rebuild-from-source) and [Unified core](UNIFIED.md#build-and-check-without-installing) build dependencies, including the locked Cargo cache. Install `xorriso` for the tools ISO. The builder fixes the volume and file timestamps. Use the same tool versions when comparing rebuilds. The builder copies tracked source files into a new directory, builds the native helpers and desktop package, and uses one Unified core stage for setup and the offline companion. It leaves the checkout and host services alone.

~~~sh
set -e
work=$(mktemp -d)
git rev-parse HEAD > "$work/revision"
git status --short > "$work/working-tree"
bash build-release.sh "$work/release"
cd "$work/release" || exit 1
sha256sum HearthAV-Setup.run HearthAV-linux-x86_64.tar.gz HearthAV/*.deb \
  HearthAV-Offline-amd64.deb HearthAV-offline-tools-x86_64.iso > "$work/local-digests"
sh HearthAV/install.sh --version
sh HearthAV/install.sh --check
~~~

Review the recorded working tree for local changes. The builder uses tracked files as they are on disk. The source launcher checks the adjacent setup archive for matching desktop build inputs. This detects accidental reuse of an older bundle. It cannot authenticate a publisher or prove the origin of a supplied core stage. The separate `install.sh --sha256` system workflow requires the exact package digest and trusted native helpers from the same build.

In a source checkout, run the [offline media regression](core/tests/offline_release.py) on your trusted local build. It compares the extracted ISO to the companion and reader, checks permissions and rebuilds the two files under a different umask and timezone. With the default build command above, use `/usr/bin/python3 -IB HearthAV/core/tests/offline_release.py "$work/release" "$work/release/core-stage"`. If you reused a stage, supply that path instead of `"$work/release/core-stage"`.

To reuse a freshly built and verified `build-core.py --unified` stage from the same sources, pass its directory as the second argument to `build-release.sh`. Review and test the staged artifacts before signing. A maintainer can use `/usr/bin/python3 -IB HearthAV/release-sign.py --sign /protected/location/ed25519.pem` in the new release directory. Keep private keys outside both the checkout and the release directory. For a one-time key generated in memory and discarded, use `--sign ephemeral`. Record the printed public PEM fingerprint with the build version and distribute it independently.

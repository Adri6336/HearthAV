# Verify HearthAV 4.0.0

This release has a detached Ed25519 signature over the ten SHA-256 checksums. The public key belongs to this specific release. The private key was generated for this release in memory and was discarded after signing. Future releases require a new independent trust decision unless a maintainer uses a separately protected long-term key.

**Trust comes from checking the public key fingerprint through a separate trusted channel.** Replacing the artifacts, signature and public key together is possible for anyone who controls the download location. A key found only beside those files cannot establish publisher identity.

## Before opening or running the release

Use a trusted system with OpenSSL 3. Obtain the original public key PEM SHA-256 independently, for example from the delivery message. Start in the directory that contains the tarball, ISO, SHA256SUMS, SHA256SUMS.sig and HearthAV-release.pem. Replace the placeholder. Stop at any failure.

~~~sh
printf '%s  HearthAV-release.pem\n' INDEPENDENT_PEM_SHA256 | sha256sum --check - &&
openssl pkeyutl -verify -rawin -pubin -inkey HearthAV-release.pem \
  -in SHA256SUMS -sigfile SHA256SUMS.sig &&
grep -E '  HearthAV-linux-x86_64\.tar\.gz$' SHA256SUMS | sha256sum --check -
~~~

After the tarball has passed, extract it into a new private directory. To check all ten entries, run the following from a clean copy of the release with the extracted HearthAV folder, tarball and ISO side by side.

~~~sh
sha256sum --check SHA256SUMS
~~~

The [verification utility](release-sign.py) implements the same pinned-key check and enforces a fixed ten-entry inventory. Use it only after establishing trust in the script itself. To check an independently trusted checkout, use `./HearthAV/release-sign.py --verify INDEPENDENT_PEM_SHA256` from its root.

## Maintaining a release

An authorized maintainer can run `./HearthAV/release-sign.py --sign /protected/location/ed25519.pem` after reviewing and building all artifacts in a trusted checkout. Keep the private key outside the repository. Use `--sign ephemeral` for a one-time in-memory key. Distribute the SHA-256 of the public PEM through a trusted, separate channel and record the version with it. Never trust a public key solely because it verifies an accompanying signature. See the [OpenSSL Ed25519 verification reference](https://docs.openssl.org/3.0/man1/openssl-pkeyutl/).

# SPDX-License-Identifier: GPL-2.0-only
"""Cryptography, PKI/TLS, CA trust stores, secret managers, hashing, RE, and forensics tools."""

from __future__ import annotations

from atlas_catalog.constants import (
    CatalogBuilder,
    DSL_NONE,
    DSL_OPENSSL,
    F_DECOMP,
    F_DEST,
    F_EXEC,
    F_PREAD,
    F_PRIV,
    F_PWRITE,
    F_SUB,
    F_VAL,
    F_WEAK,
    R_ADMIN,
    R_ARCH,
    R_CONT,
    R_CRED,
    R_CRYPTO,
    R_DEST,
    R_DSL,
    R_EXEC,
    R_KERN,
    R_NFETCH,
    R_NSEND,
    R_PRIV,
    R_RO,
    R_WR,
)


def _register_pki_crypto_and_secrets(b: CatalogBuilder) -> None:
    """Register OpenSSL, GPG, PKI/CA trust stores, hardware tokens, and secret managers."""
    b.add("openssl", "runs cryptographic, TLS, certificate, and encoding operations", "crypto", "run OpenSSL", R_CRYPTO | R_DSL, 1, DSL_OPENSSL, [
        ("s_client", "opens an interactive TLS/SSL network connection", F_SUB, 2, 0, ""),
        ("s_server", "starts a test TLS/SSL network listener", F_SUB, 2, 0, ""),
        ("enc", "encrypts or decrypts data using a symmetric cipher", F_SUB, 1, 0, ""),
        ("req", "creates or inspects X.509 certificate signing requests", F_SUB, 1, 0, ""),
        ("x509", "displays, converts, or signs X.509 certificates", F_SUB, 0, 0, ""),
        ("verify", "verifies X.509 certificate trust chains (read-only)", F_SUB, 0, 0, ""),
        ("dgst", "computes cryptographic hashes or verifies signatures", F_SUB, 0, 0, ""),
        ("rand", "generates cryptographically strong random bytes", F_SUB, 0, 0, ""),
        ("genrsa", "generates an RSA private key", F_SUB, 1, 0, ""),
        ("genpkey", "generates a private cryptographic key", F_SUB, 1, 0, ""),
        ("pkcs12", "creates or parses PKCS#12 (.p12/.pfx) key bundles", F_SUB, 1, 0, ""),
        ("-d", "decrypts input data", F_DECOMP, 1, 0, ""),
        ("-base64", "uses Base64 encoding/decoding", 0, 0, 0, ""),
        ("-in", "reads input from a file", F_VAL | F_PREAD, 0, 1, "input_file"),
        ("-out", "writes output to a file", F_VAL | F_PWRITE, 1, 1, "output_file"),
        ("-connect", "connects to a remote host:port", F_VAL, 2, 1, "host_port"),
        ("-CAfile", "specifies a custom trusted CA certificate file", F_VAL | F_PREAD, 1, 1, "ca_file"),
    ])
    b.add("gpg", "encrypts, decrypts, signs, and verifies files with OpenPGP", "crypto", "run GPG", R_CRYPTO | R_CRED, 1, DSL_NONE, [
        ("--verify", "verifies a cryptographic OpenPGP signature", 0, 0, 0, ""),
        ("--decrypt", "decrypts OpenPGP-encrypted data", F_DECOMP, 1, 0, ""),
        ("-d", "decrypts OpenPGP-encrypted data", F_DECOMP, 1, 0, ""),
        ("--encrypt", "encrypts data using OpenPGP keys", 0, 1, 0, ""),
        ("--dearmor", "converts ASCII-armored OpenPGP key/signature to binary format", 0, 1, 0, ""),
        ("--import", "imports a public or private key into your keyring", 0, 2, 0, ""),
        ("--export-secret-keys", "exports private GPG signing/decryption keys", F_PRIV, 3, 0, ""),
        ("--list-keys", "lists public keys in your keyring (read-only)", 0, 0, 0, ""),
        ("-o", "writes output to a file", F_VAL | F_PWRITE, 1, 1, "output_file"),
        ("--output", "writes output to a file", F_VAL | F_PWRITE, 1, 1, "output_file"),
    ])
    b.add("gpg2", "encrypts, decrypts, signs, and verifies files with OpenPGP", "crypto", "run GPG", R_CRYPTO | R_CRED, 1, DSL_NONE, [
        ("--verify", "verifies an OpenPGP signature", 0, 0, 0, ""),
        ("--decrypt", "decrypts OpenPGP-encrypted data", F_DECOMP, 1, 0, ""),
        ("--dearmor", "converts ASCII-armored key to binary", 0, 1, 0, ""),
        ("-o", "writes output to a file", F_VAL | F_PWRITE, 1, 1, "output_file"),
    ])
    b.add("secret-tool", "reads or stores secrets in the desktop keyring", "security", "access keyring", R_CRED, 2, DSL_NONE, [
        ("lookup", "retrieves a stored secret from the desktop keyring", F_SUB, 3, 0, ""),
        ("search", "searches stored secrets in the desktop keyring", F_SUB, 3, 0, ""),
        ("store", "stores a new secret in the desktop keyring", F_SUB, 1, 0, ""),
        ("clear", "removes matching secrets from the desktop keyring", F_SUB | F_DEST, 2, 0, ""),
    ])
    b.add("pass", "reads or updates GPG-encrypted passwords in ~/.password-store", "security", "access password store", R_CRED, 2, DSL_NONE, [
        ("show", "decrypts and prints a stored password", F_SUB, 3, 0, ""),
        ("ls", "lists entries in ~/.password-store", F_SUB, 2, 0, ""),
        ("grep", "searches decrypted passwords in ~/.password-store", F_SUB, 3, 0, ""),
        ("insert", "stores a new encrypted password", F_SUB, 1, 0, ""),
        ("generate", "generates and stores a random password", F_SUB, 1, 0, ""),
    ])
    b.add("vault", "manages secrets, PKI, and encryption in HashiCorp Vault", "security", "access Vault", R_CRED | R_CRYPTO | R_NFETCH, 2, DSL_NONE, [
        ("status", "checks HashiCorp Vault seal and HA status (read-only)", F_SUB, 0, 0, ""),
        ("kv", "reads or writes key-value secrets in Vault", F_SUB, 2, 0, ""),
        ("read", "reads a secret or token from Vault", F_SUB, 2, 0, ""),
        ("write", "writes secrets or policies into Vault", F_SUB, 2, 0, ""),
        ("login", "authenticates with HashiCorp Vault", F_SUB, 1, 0, ""),
    ])
    b.add("trust", "queries or modifies the system p11-kit CA certificate trust store", "crypto", "manage CA trust", R_CRYPTO | R_PRIV | R_ADMIN, 2, DSL_NONE, [
        ("list", "lists trusted and distrusted system CA certificates (read-only)", F_SUB, 0, 0, ""),
        ("anchor", "adds or removes root CA certificates in the system trust store", F_SUB | F_PRIV, 3, 0, ""),
        ("extract", "exports CA trust bundles", F_SUB, 0, 0, ""),
    ])
    b.add("update-ca-certificates", "rebuilds /etc/ssl/certs trusted root CA bundle (Debian/Ubuntu)", "crypto", "update CA trust", R_CRYPTO | R_PRIV | R_ADMIN, 2, DSL_NONE, [
        ("--fresh", "rebuilds CA symlinks cleanly from /usr/local/share/ca-certificates", F_PRIV, 2, 0, ""),
    ])
    b.add("update-ca-trust", "rebuilds system trusted root CA bundle (Fedora/RHEL/Arch)", "crypto", "update CA trust", R_CRYPTO | R_PRIV | R_ADMIN, 2, DSL_NONE, [
        ("extract", "regenerates consolidated system CA trust stores", F_SUB | F_PRIV, 2, 0, ""),
        ("check", "checks CA trust configuration state (read-only)", F_SUB, 0, 0, ""),
    ])
    b.add_simple([
        ("gpgv", "verifies OpenPGP signatures strictly against a curated keyring", "crypto", "verify OpenPGP", R_RO | R_CRYPTO, 0),
        ("gpgconf", "queries or modifies GnuPG component settings", "crypto", "configure GPG", R_CRYPTO, 1),
        ("gpg-agent", "runs the GnuPG private-key caching daemon", "crypto", "run GPG agent", R_CRYPTO | R_CRED, 1),
        ("gpg-connect-agent", "sends Assuan commands to a running gpg-agent", "crypto", "control GPG agent", R_CRYPTO | R_CRED, 2),
        ("gpgsm", "performs S/MIME X.509 cryptographic signing and encryption", "crypto", "run S/MIME", R_CRYPTO, 1),
        ("sq", "performs modern Sequoia OpenPGP encryption and verification", "crypto", "run Sequoia PGP", R_CRYPTO, 1),
        ("sqv", "verifies OpenPGP signatures using Sequoia", "crypto", "verify OpenPGP", R_RO | R_CRYPTO, 0),
        ("age", "encrypts or decrypts files using modern age encryption", "crypto", "encrypt or decrypt", R_CRYPTO, 1),
        ("age-keygen", "generates an X25519 age key pair", "crypto", "generate age key", R_CRYPTO | R_CRED, 1),
        ("rage", "encrypts or decrypts files using Rust age implementation", "crypto", "encrypt or decrypt", R_CRYPTO, 1),
        ("sops", "encrypts and decrypts structured YAML/JSON secrets with KMS/age/PGP", "crypto", "manage SOPS secrets", R_CRYPTO | R_CRED, 2),
        ("certbot", "obtains and renews Let's Encrypt TLS certificates", "crypto", "manage TLS certs", R_CRYPTO | R_NFETCH | R_ADMIN, 1),
        ("acme.sh", "issues and renews ACME TLS certificates", "crypto", "manage TLS certs", R_CRYPTO | R_NFETCH, 1),
        ("lego", "runs Let's Encrypt ACME client in Go", "crypto", "manage TLS certs", R_CRYPTO | R_NFETCH, 1),
        ("mkcert", "creates locally trusted development TLS certificates and root CA", "crypto", "create dev CA/cert", R_CRYPTO | R_PRIV, 2),
        ("step", "manages X.509 certificates, JWTs, OAuth, and SSH CA (Smallstep)", "crypto", "run Smallstep", R_CRYPTO, 1),
        ("cfssl", "generates and signs PKI certificates (Cloudflare CFSSL)", "crypto", "run CFSSL", R_CRYPTO, 1),
        ("easyrsa", "manages a lightweight X.509 Certificate Authority", "crypto", "manage EasyRSA", R_CRYPTO, 1),
        ("keytool", "manages Java KeyStore (JKS/PKCS12) keys and certificates", "crypto", "manage Java keystore", R_CRYPTO | R_CRED, 1),
        ("certutil", "manages Mozilla/NSS certificate and trust databases", "crypto", "manage NSS certs", R_CRYPTO | R_PRIV, 2),
        ("pk12util", "imports or exports PKCS#12 keys in NSS databases", "crypto", "manage NSS keys", R_CRYPTO | R_CRED, 2),
        ("modutil", "manages PKCS#11 cryptographic modules in NSS databases", "crypto", "manage NSS modules", R_CRYPTO, 2),
        ("certtool", "generates and inspects X.509 certificates with GnuTLS", "crypto", "run certtool", R_CRYPTO, 1),
        ("gnutls-cli", "connects to and inspects TLS servers with GnuTLS", "network", "inspect TLS", R_RO | R_CRYPTO, 0),
        ("p11tool", "queries or manages PKCS#11 hardware security tokens", "crypto", "manage PKCS#11", R_CRYPTO, 1),
        ("pkcs11-tool", "manages smartcards and HSM objects via PKCS#11", "crypto", "manage smartcard", R_CRYPTO, 1),
        ("ykman", "configures YubiKey FIDO2, PIV, OATH, and OpenPGP applets", "crypto", "manage YubiKey", R_CRYPTO | R_CRED, 1),
        ("fido2-token", "queries or configures FIDO2/WebAuthn security keys", "crypto", "manage FIDO2 key", R_CRYPTO, 1),
        ("minisign", "signs or verifies files using Ed25519 minisign keys", "crypto", "verify signature", R_CRYPTO, 0),
        ("signify", "signs and verifies files using OpenBSD signify Ed25519 keys", "crypto", "verify signature", R_CRYPTO, 0),
        ("cosign", "signs or verifies container images and Sigstore blobs", "crypto", "verify Sigstore", R_CRYPTO, 0),
        ("rekor-cli", "queries or verifies Sigstore Rekor transparency log entries", "crypto", "verify Rekor", R_RO | R_CRYPTO, 0),
        ("slsa-verifier", "verifies SLSA provenance attestations for release artifacts", "crypto", "verify SLSA", R_RO | R_CRYPTO, 0),
        ("crane", "inspects, pulls, and mutates OCI container images remotely", "container", "manage OCI image", R_NFETCH | R_NSEND, 1),
        ("oras", "pushes and pulls OCI artifacts from registries", "container", "manage OCI artifact", R_NFETCH | R_NSEND, 1),
        ("ssh-audit", "audits SSH server/client cryptographic algorithms and hardening", "security", "audit SSH crypto", R_RO | R_NFETCH, 0),
        ("gopass", "manages team GPG/age-encrypted password stores", "security", "access gopass", R_CRED | R_CRYPTO, 2),
        ("bw", "accesses and unlocks Bitwarden password vault entries", "security", "access Bitwarden", R_CRED | R_NFETCH, 2),
        ("op", "accesses 1Password secrets and vaults via CLI", "security", "access 1Password", R_CRED | R_NFETCH, 2),
        ("lpass", "accesses LastPass password vault from CLI", "security", "access LastPass", R_CRED | R_NFETCH, 2),
        ("bao", "manages secrets in OpenBao (open-source Vault fork)", "security", "access OpenBao", R_CRED | R_CRYPTO, 2),
        ("keepassxc-cli", "queries or updates KeePassXC .kdbx encrypted password databases", "security", "access KeePassXC", R_CRED | R_CRYPTO, 2),
        ("kwallet-query", "reads or writes secrets stored in KDE KWallet", "security", "access KWallet", R_CRED, 2),
        ("keyctl", "inspects or manipulates the Linux kernel session/user keyring", "kernel", "manage kernel keyring", R_CRED | R_KERN, 2),
        ("doppler", "injects secrets from Doppler secret manager into commands", "security", "inject secrets", R_CRED | R_EXEC, 2),
        ("shasum", "computes or verifies SHA-1/256/512 checksums via Perl", "crypto", "verify SHA checksum", R_RO | R_CRYPTO, 0),
        ("rhash", "computes and verifies multi-algorithm cryptographic file digests", "crypto", "hash files", R_RO | R_CRYPTO, 0),
        ("hashdeep", "computes and audits recursive cryptographic hash sets", "crypto", "audit hashes", R_RO | R_CRYPTO, 0),
        ("ssdeep", "computes context-triggered piecewise fuzzy hashes", "security", "fuzzy hash", R_RO, 0),
        ("b3sum", "computes BLAKE3 cryptographic file hashes", "crypto", "verify BLAKE3", R_RO | R_CRYPTO, 0),
        ("xxhsum", "computes fast non-cryptographic xxHash checksums", "crypto", "checksum", R_RO, 0),
        ("mkpasswd", "hashes a password using crypt(3) / SHA-512 / yescrypt", "crypto", "hash password", R_RO | R_CRYPTO, 0),
        ("pwgen", "generates random passwords", "crypto", "generate password", R_RO, 0),
        ("oathtool", "generates or validates TOTP/HOTP one-time 2FA codes", "crypto", "generate OTP", R_CRED | R_CRYPTO, 1),
        ("htpasswd", "creates or updates HTTP Basic authentication password files", "security", "manage htpasswd", R_WR | R_CRED, 1),
        ("argon2", "computes Argon2 memory-hard password hashes", "crypto", "hash Argon2", R_RO | R_CRYPTO, 0),
    ])


def _register_re_and_forensics(b: CatalogBuilder) -> None:
    """Register reverse-engineering, binary analysis, malware scanning, and disk/memory forensics tools."""
    b.add("strings", "extracts printable ASCII/Unicode strings from binary files", "filesystem", "extract strings", R_RO, 0, DSL_NONE, [
        ("-n", "sets minimum string length to extract", F_VAL, 0, 1, "min_len"),
        ("-t", "prints byte offset radix (x=hex, d=dec, o=oct)", F_VAL, 0, 1, "radix"),
        ("-e", "selects character encoding (s, l, b, L, B)", F_VAL, 0, 1, "encoding"),
    ])
    b.add("binwalk", "analyzes and extracts embedded firmware images and filesystems", "security", "analyze firmware", R_RO, 0, DSL_NONE, [
        ("-e", "automatically extracts known embedded file signatures", F_PWRITE, 1, 0, ""),
        ("-M", "recursively scans extracted files (matryoshka mode)", 0, 1, 0, ""),
        ("-E", "computes Shannon entropy plot to spot encryption/compression", 0, 0, 0, ""),
    ])
    b.add("yara", "scans files or running processes against YARA malware detection rules", "security", "scan with YARA", R_RO, 0, DSL_NONE, [
        ("-r", "recursively scans directories", 0, 0, 0, ""),
        ("-s", "prints matched byte strings and offsets", 0, 0, 0, ""),
        ("-p", "sets parallel scan thread count", F_VAL, 0, 1, "threads"),
    ])
    b.add_simple([
        ("yarac", "compiles YARA rules into precompiled binary rule files", "security", "compile YARA", R_WR, 1),
        ("radare2", "opens the radare2 binary reverse-engineering framework", "build", "reverse-engineer", R_RO, 1),
        ("r2", "opens the radare2 binary reverse-engineering framework", "build", "reverse-engineer", R_RO, 1),
        ("rabin2", "extracts headers, imports, exports, and strings from binaries", "build", "inspect binary", R_RO, 0),
        ("rafind2", "searches binary files for byte patterns or strings", "build", "search binary", R_RO, 0),
        ("rasm2", "assembles and disassembles machine code instructions", "build", "disassemble", R_RO, 0),
        ("rax2", "converts numbers across hex, binary, decimal, and IEEE floats", "build", "convert radix", R_RO, 0),
        ("rahash2", "computes hashes and entropy across binary blocks", "crypto", "hash binary", R_RO, 0),
        ("radiff2", "diffs two binary executables structurally", "build", "diff binaries", R_RO, 0),
        ("rizin", "opens the Rizin reverse-engineering framework", "build", "reverse-engineer", R_RO, 1),
        ("rz-bin", "inspects binary headers, sections, and symbols (Rizin)", "build", "inspect binary", R_RO, 0),
        ("ghidra", "launches the NSA Ghidra software reverse-engineering suite", "build", "reverse-engineer", R_RO, 1),
        ("analyzeHeadless", "runs headless Ghidra binary decompilation and analysis", "build", "analyze binary", R_RO, 1),
        ("cutter", "launches the Cutter GUI reverse-engineering platform", "build", "reverse-engineer", R_RO, 1),
        ("checksec", "checks ELF binary exploit mitigations (PIE, RELRO, NX, Canary)", "security", "check hardening", R_RO, 0),
        ("ROPgadget", "searches binary executables for ROP exploitation gadgets", "security", "find ROP gadgets", R_RO, 1),
        ("ropper", "analyzes binaries for ROP/JOP gadgets", "security", "find ROP gadgets", R_RO, 1),
        ("upx", "packs or unpacks UPX-compressed executable binaries", "archive", "pack/unpack binary", R_ARCH | R_WR, 1),
        ("floss", "extracts obfuscated and stack-constructed strings from malware", "security", "extract strings", R_RO, 0),
        ("capa", "identifies behavioral capabilities in ELF/PE executables", "security", "analyze capabilities", R_RO, 0),
        ("diec", "identifies packers, compilers, and linkers in binaries (Detect It Easy)", "security", "identify packer", R_RO, 0),
        ("volatility", "performs RAM memory dump forensics (Volatility 2)", "security", "analyze RAM dump", R_RO, 0),
        ("volatility3", "performs RAM memory dump forensics (Volatility 3)", "security", "analyze RAM dump", R_RO, 0),
        ("vol", "runs Volatility 3 memory forensics plugins", "security", "analyze RAM dump", R_RO, 0),
        ("avml", "acquires a volatile Linux physical memory image (Microsoft AVML)", "security", "capture RAM", R_PRIV | R_CRED | R_WR, 3),
        ("fls", "lists allocated and deleted filenames in a forensic disk image (Sleuth Kit)", "security", "list image files", R_RO, 0),
        ("icat", "extracts a file by inode number from a forensic disk image", "security", "extract inode", R_RO, 0),
        ("ils", "lists inode metadata from a forensic filesystem image", "security", "inspect inodes", R_RO, 0),
        ("istat", "displays detailed metadata of a single inode in a disk image", "security", "inspect inode", R_RO, 0),
        ("mmls", "displays partition table layout of a forensic disk image", "security", "inspect partitions", R_RO, 0),
        ("fsstat", "displays filesystem superblock metadata of a disk image", "security", "inspect filesystem", R_RO, 0),
        ("ffind", "maps an inode number back to its filename in a disk image", "security", "resolve inode", R_RO, 0),
        ("blkcat", "displays raw disk block contents from a forensic image", "security", "read disk block", R_RO, 0),
        ("mactime", "builds a forensic file activity timeline from Sleuth Kit bodyfiles", "security", "build timeline", R_RO, 0),
        ("tsk_recover", "recovers deleted files from a filesystem image", "security", "recover files", R_WR, 1),
        ("ewfinfo", "displays metadata from EnCase E01 forensic disk images", "security", "inspect E01 image", R_RO, 0),
        ("ewfmount", "mounts an E01 forensic image read-only via FUSE", "security", "mount E01 image", R_RO, 1),
        ("foremost", "carves deleted files from raw disk images using headers/footers", "security", "carve files", R_WR, 1),
        ("scalpel", "performs fast pattern-based forensic file carving", "security", "carve files", R_WR, 1),
        ("photorec", "recovers lost files from disks and memory cards", "disk", "recover files", R_WR, 1),
        ("testdisk", "recovers lost partitions and repairs non-booting disks", "disk", "recover partitions", R_ADMIN | R_PRIV, 2),
        ("extundelete", "recovers deleted files from ext3/ext4 partitions", "disk", "recover ext4 files", R_WR | R_PRIV, 1),
        ("bulk_extractor", "scans disk images for emails, keys, URLs, and artifacts", "security", "extract artifacts", R_RO, 0),
        ("log2timeline.py", "extracts super-timeline forensic events using Plaso", "security", "build timeline", R_WR, 1),
        ("psort.py", "filters and sorts Plaso forensic super-timelines", "security", "filter timeline", R_RO, 0),
        ("chainsaw", "hunts threats across Windows/Sigma event logs", "security", "hunt logs", R_RO, 0),
        ("olevba", "analyzes Office documents for malicious VBA macros", "security", "inspect macros", R_RO, 0),
        ("pdfid", "scans PDF files for risky JavaScript/Launch/OpenAction keywords", "security", "inspect PDF risk", R_RO, 0),
        ("pdf-parser", "parses and extracts suspicious raw objects inside PDF files", "security", "parse PDF objects", R_RO, 0),
        ("apktool", "decompiles and rebuilds Android APK packages", "build", "decompile APK", R_WR, 1),
        ("jadx", "decompiles Android DEX/APK bytecode to Java source", "build", "decompile APK", R_RO, 0),
        ("frida", "injects dynamic JavaScript instrumentation hooks into live processes", "security", "instrument process", R_PRIV | R_EXEC, 3),
        ("frida-trace", "dynamically traces function calls inside a target process", "security", "trace process", R_PRIV | R_EXEC, 3),
        ("adb", "connects to and controls Android devices via Android Debug Bridge", "system", "control Android", R_EXEC, 1),
        ("fastboot", "flashes Android bootloaders and partitions over USB", "boot", "flash Android", R_PRIV | R_DEST, 3),
        ("steghide", "embeds or extracts steganographic hidden data inside media files", "crypto", "run steganography", R_CRYPTO, 1),
        ("mat2", "strips identifying metadata from documents and images", "media", "strip metadata", R_WR, 1),
    ])


def _enrich_crypto_forensics_flags(b: CatalogBuilder) -> None:
    """Attach genuine flags/subcommands across PKI, secret managers, RE, and forensics tools."""
    b.add_flags(("age", "rage"), [
        ("-e", "encrypts input data", 0, 1, 0, ""),
        ("-d", "decrypts an age-encrypted file", F_DECOMP, 1, 0, ""),
        ("-r", "encrypts to a public recipient key", F_VAL, 0, 1, "recipient"),
        ("-i", "decrypts using a private identity key file", F_VAL | F_PREAD, 1, 1, "identity_file"),
        ("-o", "writes output to specified path", F_VAL | F_PWRITE, 1, 1, "output_file"),
    ])
    b.add_flags("sops", [
        ("-d", "decrypts a SOPS-encrypted YAML/JSON secrets file", F_DECOMP, 2, 0, ""),
        ("-e", "encrypts a plaintext secrets file with SOPS", 0, 1, 0, ""),
        ("-i", "modifies the target file in place", F_PWRITE, 1, 0, ""),
    ])
    b.add_flags("certbot", [
        ("certonly", "obtains a TLS certificate without modifying web server config", F_SUB, 1, 0, ""),
        ("renew", "renews expiring Let's Encrypt TLS certificates", F_SUB, 1, 0, ""),
        ("certificates", "lists managed TLS certificates and expiry dates (read-only)", F_SUB, 0, 0, ""),
        ("revoke", "revokes an existing TLS certificate", F_SUB | F_DEST, 2, 0, ""),
        ("--dry-run", "tests renewal against Let's Encrypt staging server", 0, 0, 0, ""),
    ])
    b.add_flags("cosign", [
        ("verify", "verifies container image cryptographic signatures (read-only)", F_SUB, 0, 0, ""),
        ("verify-blob", "verifies Sigstore signature on a local artifact (read-only)", F_SUB, 0, 0, ""),
        ("sign", "signs an OCI image in a registry", F_SUB, 1, 0, ""),
        ("sign-blob", "signs a local file blob with Sigstore/key", F_SUB, 1, 0, ""),
    ])
    b.add_flags("keytool", [
        ("-list", "lists certificates stored in a Java KeyStore (read-only)", 0, 0, 0, ""),
        ("-importcert", "imports a trusted certificate into a keystore", F_PRIV, 2, 0, ""),
        ("-genkeypair", "generates a new key pair inside a keystore", 0, 1, 0, ""),
        ("-delete", "deletes an entry from a keystore", F_DEST, 2, 0, ""),
        ("-keystore", "specifies the target keystore file path", F_VAL, 0, 1, "keystore"),
    ])
    b.add_flags("certutil", [
        ("-L", "lists certificates in an NSS database (read-only)", 0, 0, 0, ""),
        ("-A", "adds a new trusted root/CA certificate to an NSS database", F_PRIV, 3, 0, ""),
        ("-D", "deletes a certificate from an NSS database", F_DEST, 2, 0, ""),
        ("-d", "specifies the NSS certificate database directory", F_VAL, 0, 1, "db_dir"),
    ])
    b.add_flags("keyctl", [
        ("show", "displays active Linux kernel keyrings (read-only)", F_SUB, 0, 0, ""),
        ("list", "lists keys stored in a kernel keyring (read-only)", F_SUB, 0, 0, ""),
        ("read", "reads raw secret bytes from a kernel keyring entry", F_SUB | F_PRIV, 3, 0, ""),
        ("print", "prints a secret key payload from the kernel keyring", F_SUB | F_PRIV, 3, 0, ""),
        ("add", "adds a new key into the Linux kernel keyring", F_SUB, 2, 0, ""),
        ("clear", "clears all keys from a kernel keyring", F_SUB | F_DEST, 2, 0, ""),
    ])
    b.add_flags(("bw", "op"), [
        ("status", "displays password vault lock/sync status (read-only)", F_SUB, 0, 0, ""),
        ("list", "lists items in the password vault", F_SUB, 2, 0, ""),
        ("get", "retrieves a secret item or password from the vault", F_SUB, 3, 0, ""),
        ("export", "exports the entire decrypted password vault!", F_SUB | F_PRIV, 4, 0, ""),
        ("unlock", "unlocks the encrypted vault session", F_SUB, 2, 0, ""),
    ])
    b.add_flags("keepassxc-cli", [
        ("ls", "lists entries inside a KeePassXC database (read-only)", F_SUB, 1, 0, ""),
        ("show", "decrypts and prints an entry's password", F_SUB, 3, 0, ""),
        ("export", "exports the entire KeePassXC vault to plaintext XML/CSV!", F_SUB | F_PRIV, 4, 0, ""),
    ])
    b.add_flags(("radare2", "r2"), [
        ("-A", "runs automatic binary function and xref analysis", 0, 0, 0, ""),
        ("-w", "opens binary in writable patching mode", F_PWRITE, 2, 0, ""),
        ("-q", "runs quietly without interactive prompt", 0, 0, 0, ""),
        ("-c", "executes an r2 command string", F_VAL, 1, 1, "r2_cmd"),
    ])
    b.add_flags("upx", [
        ("-d", "decompresses/unpacks a UPX-packed executable", F_DECOMP, 1, 0, ""),
        ("-t", "tests integrity of a UPX-packed file (read-only)", 0, 0, 0, ""),
        ("-9", "applies maximum UPX binary packing compression", 0, 1, 0, ""),
    ])
    b.add_flags("adb", [
        ("devices", "lists connected Android ADB devices (read-only)", F_SUB, 0, 0, ""),
        ("shell", "opens a shell or runs a command on an Android device", F_SUB | F_EXEC, 2, 0, ""),
        ("pull", "downloads files from an Android device", F_SUB, 1, 0, ""),
        ("push", "uploads files onto an Android device", F_SUB, 2, 0, ""),
        ("install", "installs an APK package on an Android device", F_SUB, 2, 0, ""),
        ("forward", "forwards local TCP ports to an Android device", F_SUB, 2, 0, ""),
    ])
    b.add_flags("fastboot", [
        ("devices", "lists devices in bootloader mode (read-only)", F_SUB, 0, 0, ""),
        ("flash", "flashes a raw partition image to an Android device", F_SUB | F_DEST | F_PRIV, 3, 0, ""),
        ("oem", "sends OEM bootloader unlock/lock commands", F_SUB | F_PRIV, 3, 0, ""),
        ("reboot", "reboots the connected device", F_SUB, 1, 0, ""),
    ])
    b.add_flags("frida", [
        ("-p", "attaches instrumentation to a running PID", F_VAL | F_PRIV, 3, 1, "pid"),
        ("-f", "spawns a target binary under Frida instrumentation", F_VAL | F_EXEC, 3, 1, "program"),
        ("-l", "injects a JavaScript hook script into the target process", F_VAL | F_PREAD | F_EXEC, 3, 1, "js_script"),
    ])


def register(builder: CatalogBuilder) -> None:
    """Register all cryptography, PKI, secret manager, reverse-engineering, and forensics tools."""
    _register_pki_crypto_and_secrets(builder)
    _register_re_and_forensics(builder)
    _enrich_crypto_forensics_flags(builder)

//! `hearth-provenance` — Offline `dpkg` provenance oracle and bounds-checked ELF provenance note inspector.
//!
//! Designed for zero-network, read-only rootfs triage and Phase 3 zero-mount raw-ext4 inspection.
//! Enforces `#![forbid(unsafe_code)]` and zero unchecked indexing/unwrapping.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]

pub mod apt_anchor;
pub mod dpkg;
pub mod elf;
pub mod md5;

pub use apt_anchor::{
    bounded_gzip_decompress, extract_deb_md5sums, parse_openpgp_keyring, parse_packages_stanzas,
    parse_release_sha256_entries, verify_apt_anchor_dir, verify_cleartext_signed_message,
    verify_detached_signature, verify_signed_v_pkg_manifest, AnchorFileRecord, AptAnchorError,
    AptPackageRecord, OpenPgpKeyring, OpenPgpPublicKey, ReleaseFileHash, VerifiedAptAnchor,
};

pub use dpkg::{
    DpkgLookup, DpkgOracle, ProvenanceError, ProvenanceReport, ProvenanceVerdict, RiskLevel,
    ANOMALY_CRITICAL_CONFFILE_MODIFIED, ANOMALY_DPKG_MD5SUMS_MISSING_OR_TRUNCATED,
    ANOMALY_DPKG_MD5_MISMATCH, ANOMALY_DPKG_PKG_MD5SUMS_EMPTY_OR_ABSENT,
    ANOMALY_ELF_FDO_NOTE_VERSION_MISMATCH, ANOMALY_UNOWNED_SYSTEM_BINARY,
};
pub use elf::{
    inspect_elf_provenance, ElfProvenance, FdoPackageNote, ANOMALY_ELF_DT_AUDIT_HIJACK,
    ANOMALY_ELF_FAKE_BUILD_ID, ANOMALY_ELF_MALFORMED_FDO_NOTE, ANOMALY_ELF_MALFORMED_HEADER,
    ANOMALY_ELF_MISSING_BUILD_ID, ANOMALY_ELF_SUSPICIOUS_DT_NEEDED, ANOMALY_ELF_SUSPICIOUS_RUNPATH,
    ANOMALY_ELF_UNEXPECTED_INTERP,
};
pub use md5::{format_bytes_hex, format_md5_hex, md5_digest, md5_hex, parse_md5_hex, Md5};

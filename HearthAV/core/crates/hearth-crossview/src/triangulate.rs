//! 3-Way Cross-View Truth Triangulation Engine (`H9`).
//!
//! Compares:
//! - `V_live`: Signed Live-OS Inventory Snapshot (`hearthboot-live-snap-v1` at `T_snap`, `quiesced`)
//! - `V_off`:  Offline zero-mount raw ext4 truth (from `hearth-rawfs` or JSON/directory)
//! - `V_prev`: Optional previous TPM-anchored offline baseline (Epoch `E - 1`)
//! - `V_pkg`:  Optional Tier 0 package provenance (`hearth-provenance::DpkgOracle` or `PkgView`)
//!
//! Enforces the Causal Cloaking Invariant (`quiesced || ctime_off <= T_snap || tsnap_untrusted`)
//! with `0.0%` FPR on quiesced clean reboots (`NEG-H9-QUIESCED`) and mid-`apt` power-loss
//! (`NEG-H9-APT`), while defeating `D4-08`, `D4-09`, `CV-XATTR`, `CV-OFFLINE-MOD`, and `BYP5-02`.

use crate::sanitize::{
    canonical_json_bytes, canonicalize_path, is_esp_random_seed_path, is_tier_a_path,
    sanitize_json_map, sanitize_str, sanitize_str_rfc8259,
};
use crate::types::{
    BenignChurnRecord, CrossViewError, CrossViewReport, Finding, OfflineView, PkgEntry, PkgView,
    SeverityTier, TierAEntry, Verdict, CROSSVIEW_REPORT_SCHEMA, ELEVATED_XATTR_PREFIXES,
    MAX_FILE_HASH_BYTES,
};
use hearth_provenance::{md5_hex, DpkgOracle, VerifiedAptAnchor};
use hearth_rawfs::ext4::Ext4Volume;
use hearth_rawfs::gpt::discover_partition_slices;
use hearth_rawfs::reader::{read_u32_le, PartitionSlice, RawImageReader};
use hearth_rawfs::types::{Ext4Snapshot, ScanContext};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

/// Trust classification of a [`PkgSource`] used during cross-view triangulation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PkgTrustLevel {
    /// Cryptographically anchored via an external pinned OpenPGP keyring
    /// (`InRelease`/`Release.gpg` -> `Packages` -> `.deb` or signed `v_pkg.json`).
    ExternalVerified,
    /// Extracted from on-disk `/var/lib/dpkg/` without external cryptographic verification.
    OnDiskUnanchored,
}

/// Package provenance provider accepted by [`triangulate_crossview`].
#[derive(Clone, Copy)]
pub enum PkgSource<'a> {
    /// Pre-parsed `{canonical_path -> PkgEntry}` map (unanchored unless wrapped in `Anchored`).
    Map(&'a PkgView),
    /// Production `hearth-provenance` offline `dpkg` oracle (on-disk `/var/lib/dpkg/`).
    Oracle(&'a DpkgOracle),
    /// Explicitly trust-classified package provenance map.
    Anchored {
        view: &'a PkgView,
        trust: PkgTrustLevel,
    },
}

impl PkgSource<'_> {
    /// Return the cryptographic trust level of this package provenance source.
    #[must_use]
    pub const fn trust_level(self) -> PkgTrustLevel {
        match self {
            Self::Anchored { trust, .. } => trust,
            Self::Map(_) | Self::Oracle(_) => PkgTrustLevel::OnDiskUnanchored,
        }
    }
}

/// Convert a cryptographically verified external [`VerifiedAptAnchor`] into a canonical [`PkgView`].
#[must_use]
pub fn pkg_view_from_verified_anchor(anchor: &VerifiedAptAnchor, usrmerge: bool) -> PkgView {
    let mut out = PkgView::new();
    for (raw_path, rec) in &anchor.files {
        let cp = canonicalize_path(raw_path, usrmerge);
        out.insert(
            cp,
            PkgEntry {
                pkg: rec.pkg.clone(),
                md5: rec.md5.clone(),
                sha256: rec.sha256.clone(),
                size: rec.size,
            },
        );
    }
    out
}

/// Extract elevated xattrs (`security.capability`, `security.ima`, `security.evm`,
/// `security.selinux`, `trusted.*`) normalized to lowercase hex values.
#[must_use]
pub fn extract_elevated_xattrs(xattrs: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (k, v) in xattrs {
        let elevated = k == "security.capability"
            || ELEVATED_XATTR_PREFIXES
                .iter()
                .any(|pref| k.starts_with(pref));
        if elevated {
            out.insert(k.clone(), v.to_ascii_lowercase());
        }
    }
    out
}

/// Deterministic SHA-256 over canonical JSON `{name: lowercase_hex}` xattr map.
#[must_use]
pub fn compute_xattr_sha256_json(xattrs: &BTreeMap<String, String>) -> Option<String> {
    if xattrs.is_empty() {
        return None;
    }
    let mut map = Map::with_capacity(xattrs.len());
    for (k, v) in xattrs {
        map.insert(
            sanitize_str_rfc8259(k),
            Value::String(v.to_ascii_lowercase()),
        );
    }
    let payload = canonical_json_bytes(&Value::Object(map));
    Some(hex::encode(Sha256::digest(payload)))
}

/// Deterministic SHA-256 over binary length-prefixed sorted `(name, NUL, u32_le len, raw_bytes)`.
#[must_use]
pub fn compute_xattr_sha256_binary(xattrs: &BTreeMap<String, String>) -> Option<String> {
    if xattrs.is_empty() {
        return None;
    }
    let mut hasher = Sha256::new();
    for (name, hex_val) in xattrs {
        let Ok(raw_val) = hex::decode(hex_val) else {
            return None;
        };
        let Ok(len_u32) = u32::try_from(raw_val.len()) else {
            return None;
        };
        hasher.update(name.as_bytes());
        hasher.update([0u8]);
        hasher.update(len_u32.to_le_bytes());
        hasher.update(&raw_val);
    }
    Some(hex::encode(hasher.finalize()))
}

/// Compare an offline inode's xattrs against another view's `xattr_sha256`,
/// accepting either canonical JSON framing or binary length-prefixed framing.
#[must_use]
pub fn xattr_digest_matches(
    off_xattrs: &BTreeMap<String, String>,
    off_sha: Option<&str>,
    other_sha: Option<&str>,
) -> bool {
    if off_xattrs.is_empty() {
        return other_sha.is_none();
    }
    let Some(other) = other_sha else {
        return false;
    };
    if let Some(off_s) = off_sha {
        if off_s.eq_ignore_ascii_case(other) {
            return true;
        }
    }
    if let Some(bin_sha) = compute_xattr_sha256_binary(off_xattrs) {
        if bin_sha.eq_ignore_ascii_case(other) {
            return true;
        }
    }
    if let Some(json_sha) = compute_xattr_sha256_json(off_xattrs) {
        if json_sha.eq_ignore_ascii_case(other) {
            return true;
        }
    }
    false
}

fn mode_to_type_str(mode: u32) -> &'static str {
    match mode & 0xF000 {
        0x8000 => "reg",
        0x4000 => "dir",
        0xA000 => "lnk",
        0x2000 => "chr",
        0x6000 => "blk",
        0x1000 => "fifo",
        0xC000 => "sock",
        _ => "unk",
    }
}

fn combine_ts_ns(secs: i64, nsecs: u32) -> u64 {
    if secs <= 0 {
        return 0;
    }
    u64::try_from(secs)
        .unwrap_or(0)
        .saturating_mul(1_000_000_000)
        .saturating_add(u64::from(nsecs))
}

/// Parse raw `/var/lib/dpkg/info/*.md5sums` and `*.list` blobs into a [`PkgView`].
#[must_use]
pub fn parse_raw_dpkg_maps(
    md5_blobs: &BTreeMap<String, Vec<u8>>,
    list_blobs: &BTreeMap<String, Vec<u8>>,
    usrmerge: bool,
) -> PkgView {
    let mut pkg_view = PkgView::new();

    for (pkg, raw) in list_blobs {
        let text = String::from_utf8_lossy(raw);
        for line in text.lines() {
            let p = line.trim();
            if p.starts_with('/') {
                let cp = canonicalize_path(p, usrmerge);
                pkg_view.entry(cp).or_insert_with(|| PkgEntry {
                    pkg: pkg.clone(),
                    md5: None,
                    sha256: None,
                    size: None,
                });
            }
        }
    }

    for (pkg, raw) in md5_blobs {
        let text = String::from_utf8_lossy(raw);
        for line in text.lines() {
            let trimmed = line.trim();
            let mut split = trimmed.splitn(2, char::is_whitespace);
            let Some(md5_tok) = split.next() else {
                continue;
            };
            let Some(rel_raw) = split.next() else {
                continue;
            };
            if md5_tok.len() == 32 && md5_tok.bytes().all(|b| b.is_ascii_hexdigit()) {
                let rel = rel_raw.trim().trim_start_matches('/');
                if !rel.is_empty() {
                    let cp = canonicalize_path(&format!("/{rel}"), usrmerge);
                    pkg_view.insert(
                        cp,
                        PkgEntry {
                            pkg: pkg.clone(),
                            md5: Some(md5_tok.to_ascii_lowercase()),
                            sha256: None,
                            size: None,
                        },
                    );
                }
            }
        }
    }

    pkg_view
}

/// Parse a structured `v_pkg.json` document into a [`PkgView`].
///
/// Accepts either `{"schema": ..., "files": {path: {...}}}` or a flat `{path: {...}}` map.
pub fn parse_pkg_view_json(raw: &[u8], usrmerge: bool) -> Result<PkgView, CrossViewError> {
    let val: Value = serde_json::from_slice(raw)?;
    let Some(root_obj) = val.as_object() else {
        return Err(CrossViewError::InvalidFormat(
            "v_pkg JSON must be an object".to_string(),
        ));
    };
    let entries_obj = root_obj
        .get("files")
        .and_then(Value::as_object)
        .unwrap_or(root_obj);

    let mut out = PkgView::new();
    for (k, v) in entries_obj {
        let Some(rec) = v.as_object() else {
            continue;
        };
        if !k.starts_with('/') {
            continue;
        }
        let cp = canonicalize_path(k, usrmerge);
        let pkg = rec
            .get("pkg")
            .or_else(|| rec.get("package"))
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string();
        let md5 = rec
            .get("md5")
            .and_then(Value::as_str)
            .map(str::to_ascii_lowercase);
        let sha256 = rec
            .get("sha256")
            .and_then(Value::as_str)
            .map(str::to_ascii_lowercase);
        let size = rec.get("size").and_then(Value::as_u64);
        out.insert(
            cp,
            PkgEntry {
                pkg,
                md5,
                sha256,
                size,
            },
        );
    }
    Ok(out)
}

/// Convert an in-memory `hearth_rawfs::types::Ext4Snapshot` directly into an [`OfflineView`].
#[must_use]
pub fn offline_view_from_ext4_snapshot(snap: &Ext4Snapshot) -> OfflineView {
    let usrmerge = snap.files.iter().any(|f| {
        matches!(f.path.as_str(), "/bin" | "/sbin" | "/lib")
            && (u32::from(f.mode) & 0xF000) == 0xA000
    });

    let dirty_journal = snap.gaps.iter().any(|g| {
        g.code == "EXT4_DIRTY_JOURNAL"
            || g.code == "DIRTY_JOURNAL_WARNING"
            || g.aliases.iter().any(|a| a == "DIRTY_JOURNAL_WARNING")
    });

    let mut files = BTreeMap::new();
    for entry in &snap.files {
        let mode_u32 = u32::from(entry.mode);
        let ftype = mode_to_type_str(mode_u32);
        if ftype == "dir" {
            continue;
        }
        let path = canonicalize_path(&entry.path, false);
        let mut xattrs = BTreeMap::new();
        for xa in &entry.xattrs {
            xattrs.insert(xa.name.clone(), hex::encode(&xa.value));
        }
        let xattr_sha256 = compute_xattr_sha256_json(&xattrs);
        files.insert(
            path.clone(),
            TierAEntry {
                vol: "root".to_string(),
                path,
                ino: u64::from(entry.inode),
                file_type: ftype.to_string(),
                size: entry.size,
                mode: format!("0{mode_u32:o}"),
                uid: entry.uid,
                gid: entry.gid,
                mtime_ns: combine_ts_ns(entry.mtime_s, entry.mtime_ns),
                ctime_ns: combine_ts_ns(entry.ctime_s, entry.ctime_ns),
                crtime_ns: combine_ts_ns(entry.crtime_s, entry.crtime_ns),
                sha256: entry.sha256.as_ref().map(|s| s.to_ascii_lowercase()),
                md5: None,
                xattr_sha256,
                xattrs,
                link_target: entry.symlink_target.clone(),
            },
        );
    }

    let gaps: Vec<Finding> = snap
        .gaps
        .iter()
        .map(|g| Finding {
            code: g.code.clone(),
            aliases: g.aliases.clone(),
            severity: SeverityTier::GapIncomplete,
            category: "rawfs_gap".to_string(),
            path: "/".to_string(),
            summary: g.summary.clone(),
            evidence: g.evidence.clone(),
        })
        .collect();

    OfflineView {
        source: "raw_ext4".to_string(),
        usrmerge,
        dirty_journal,
        files,
        dpkg_pkg_view: PkgView::new(),
        embedded_live_snapshot_bytes: None,
        gaps,
    }
}

/// Extract a full zero-mount offline truth view (`V_off`) directly from a raw ext4 or GPT/MBR
/// disk image using `hearth-rawfs` (strictly read-only, zero kernel mounts).
///
/// Extracts SHA-256, MD5 (for native `dpkg` Tier 0 provenance verification), inline+external
/// xattrs, MACB nanosecond timestamps, JBD2 dirty-journal state, embedded `/var/lib/dpkg/info/*`
/// provenance, and optional embedded `/var/lib/hearthav/snapshots/latest.json`.
pub fn extract_offline_view_from_ext4(image_path: &Path) -> Result<OfflineView, CrossViewError> {
    let reader = RawImageReader::open(image_path)?;
    let slices = discover_partition_slices(&reader);

    for (label, fs_kind, base_off, size_bytes) in slices {
        if fs_kind != "ext4" {
            continue;
        }
        let pslice = PartitionSlice::new(&reader, base_off, size_bytes, label.clone());

        // Check ext4 superblock s_feature_incompat (offset 1024 + 0x60) for NEEDS_RECOVERY (0x0004)
        let sb_probe = pslice.pread(1024, 128);
        let sb_needs_recovery =
            read_u32_le(&sb_probe, 0x60).is_some_and(|flags| (flags & 0x0004) != 0);

        let mut vol = Ext4Volume::new(pslice, &label);
        let Some(snap) = vol.build_snapshot(MAX_FILE_HASH_BYTES) else {
            continue;
        };

        let mut view = offline_view_from_ext4_snapshot(&snap);
        if sb_needs_recovery {
            view.dirty_journal = true;
        }

        // Single-volume O(1) inode reads for Tier A MD5 hashes, /var/lib/dpkg/info/*, and embedded snapshot
        let mut ctx = ScanContext::new(&label, size_bytes);
        let mut md5_blobs: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        let mut list_blobs: BTreeMap<String, Vec<u8>> = BTreeMap::new();

        for entry in &snap.files {
            if (u32::from(entry.mode) & 0xF000) != 0x8000 {
                continue;
            }
            if entry.size > (MAX_FILE_HASH_BYTES as u64) {
                continue;
            }
            let canon = canonicalize_path(&entry.path, false);
            let want_dpkg = canon.starts_with("/var/lib/dpkg/info/")
                && (canon.ends_with(".md5sums") || canon.ends_with(".list"));
            let want_snap = canon == "/var/lib/hearthav/snapshots/latest.json";
            let want_md5 = is_tier_a_path(&canon);

            if !(want_dpkg || want_snap || want_md5) {
                continue;
            }

            let Some(inode) = vol.read_inode(None, entry.inode) else {
                continue;
            };
            let (exts, _) = vol.get_extents_or_blocks(&mut ctx, &inode, &canon);
            let bytes = vol.read_inode_data(&inode, &exts, MAX_FILE_HASH_BYTES);

            if want_md5 {
                if let Some(rec) = view.files.get_mut(&canon) {
                    rec.md5 = Some(md5_hex(&bytes));
                }
            }
            if want_dpkg {
                let base_name = canon.rsplit('/').next().unwrap_or_default();
                if let Some(stem) = base_name.strip_suffix(".md5sums") {
                    let pkg = stem.split(':').next().unwrap_or(stem).to_string();
                    md5_blobs.insert(pkg, bytes.clone());
                } else if let Some(stem) = base_name.strip_suffix(".list") {
                    let pkg = stem.split(':').next().unwrap_or(stem).to_string();
                    list_blobs.insert(pkg, bytes.clone());
                }
            }
            if want_snap {
                view.embedded_live_snapshot_bytes = Some(bytes);
            }
        }

        view.dpkg_pkg_view = parse_raw_dpkg_maps(&md5_blobs, &list_blobs, view.usrmerge);
        return Ok(view);
    }

    Err(CrossViewError::RawFs(
        hearth_rawfs::types::RawFsError::FilesystemNotFound("ext4"),
    ))
}

/// Extract an offline view (`V_off`) from an offline rootfs directory using safe `O_NOFOLLOW`
/// reads (never following symlinks out of `rootfs_dir`).
pub fn extract_offline_view_from_dir(rootfs_dir: &Path) -> Result<OfflineView, CrossViewError> {
    let root_abs = if rootfs_dir.is_absolute() {
        rootfs_dir.to_path_buf()
    } else {
        std::env::current_dir()?.join(rootfs_dir)
    };
    let root_meta = fs::symlink_metadata(&root_abs)?;
    if !root_meta.is_dir() {
        return Err(CrossViewError::PathError {
            path: root_abs,
            reason: "offline rootfs is not a directory".to_string(),
        });
    }

    let usrmerge = ["bin", "sbin", "lib"].iter().any(|d| {
        fs::symlink_metadata(root_abs.join(d))
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
    });

    let mut files = BTreeMap::new();
    let mut md5_blobs: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut list_blobs: BTreeMap<String, Vec<u8>> = BTreeMap::new();

    let mut stack: Vec<(PathBuf, String, usize)> = vec![(root_abs, String::new(), 0)];
    while let Some((cur_dir, rel_dir, depth)) = stack.pop() {
        if depth > 128 {
            continue;
        }
        let Ok(rd) = fs::read_dir(&cur_dir) else {
            continue;
        };
        let mut entries: Vec<(String, PathBuf)> = rd
            .filter_map(Result::ok)
            .map(|e| (e.file_name().to_string_lossy().into_owned(), e.path()))
            .collect();
        entries.sort_by(|a, b| a.0.cmp(&b.0));

        for (name, path) in entries {
            let Ok(st) = fs::symlink_metadata(&path) else {
                continue;
            };
            let full_path = if rel_dir.is_empty() {
                format!("/{name}")
            } else {
                format!("{rel_dir}/{name}")
            };

            if st.file_type().is_dir() {
                stack.push((path, full_path, depth.saturating_add(1)));
                continue;
            }

            let mode = st.mode();
            let ftype = mode_to_type_str(mode);
            let mut sha256_opt = None;
            let mut md5_opt = None;
            let mut link_target = None;

            if st.file_type().is_symlink() {
                if let Ok(tgt) = fs::read_link(&path) {
                    link_target = Some(sanitize_str(&tgt.to_string_lossy()));
                }
            } else if st.file_type().is_file() && st.len() <= (MAX_FILE_HASH_BYTES as u64) {
                if let Ok(file) = OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                    .open(&path)
                {
                    if file.metadata().map(|m| m.is_file()).unwrap_or(false) {
                        let mut buf = Vec::new();
                        if file
                            .take((MAX_FILE_HASH_BYTES as u64).saturating_add(1))
                            .read_to_end(&mut buf)
                            .is_ok()
                            && buf.len() <= MAX_FILE_HASH_BYTES
                        {
                            sha256_opt = Some(hex::encode(Sha256::digest(&buf)));
                            md5_opt = Some(md5_hex(&buf));

                            if full_path.starts_with("/var/lib/dpkg/info/") {
                                if let Some(stem) = name.strip_suffix(".md5sums") {
                                    let pkg = stem.split(':').next().unwrap_or(stem).to_string();
                                    md5_blobs.insert(pkg, buf);
                                } else if let Some(stem) = name.strip_suffix(".list") {
                                    let pkg = stem.split(':').next().unwrap_or(stem).to_string();
                                    list_blobs.insert(pkg, buf);
                                }
                            }
                        }
                    }
                }
            }

            let canon = canonicalize_path(&full_path, false);
            files.insert(
                canon.clone(),
                TierAEntry {
                    vol: "root".to_string(),
                    path: canon,
                    ino: st.ino(),
                    file_type: ftype.to_string(),
                    size: st.len(),
                    mode: format!("0{mode:o}"),
                    uid: st.uid(),
                    gid: st.gid(),
                    mtime_ns: combine_ts_ns(st.mtime(), u32::try_from(st.mtime_nsec()).unwrap_or(0)),
                    ctime_ns: combine_ts_ns(st.ctime(), u32::try_from(st.ctime_nsec()).unwrap_or(0)),
                    crtime_ns: 0,
                    sha256: sha256_opt,
                    md5: md5_opt,
                    xattr_sha256: None,
                    xattrs: BTreeMap::new(),
                    link_target,
                },
            );
        }
    }

    let dpkg_pkg_view = parse_raw_dpkg_maps(&md5_blobs, &list_blobs, usrmerge);

    Ok(OfflineView {
        source: "offline_dir".to_string(),
        usrmerge,
        dirty_journal: false,
        files,
        dpkg_pkg_view,
        embedded_live_snapshot_bytes: None,
        gaps: Vec::new(),
    })
}

struct NormalizedMeta {
    quiesced: bool,
    utc_epoch_ns: u64,
    live_claims: Map<String, Value>,
}

fn parse_entry_from_json(
    e: &Map<String, Value>,
    fallback_path: Option<&str>,
    usrmerge: bool,
) -> Option<TierAEntry> {
    let raw_path = e
        .get("path")
        .and_then(Value::as_str)
        .or(fallback_path)?;
    let path = canonicalize_path(raw_path, usrmerge);

    let mut xattrs = BTreeMap::new();
    let raw_xa = e
        .get("xattrs")
        .and_then(Value::as_object)
        .filter(|m| !m.is_empty())
        .or_else(|| e.get("xattrs_hex").and_then(Value::as_object));
    if let Some(xa_map) = raw_xa {
        for (k, v) in xa_map {
            if let Some(vs) = v.as_str() {
                xattrs.insert(k.clone(), vs.to_ascii_lowercase());
            }
        }
    }
    if let Some(cap) = e.get("security_capability").and_then(Value::as_str) {
        xattrs
            .entry("security.capability".to_string())
            .or_insert_with(|| cap.to_ascii_lowercase());
    }

    let xattr_sha256 = e
        .get("xattr_sha256")
        .and_then(Value::as_str)
        .map(str::to_ascii_lowercase)
        .or_else(|| compute_xattr_sha256_json(&xattrs));

    Some(TierAEntry {
        vol: e
            .get("vol")
            .and_then(Value::as_str)
            .unwrap_or("root")
            .to_string(),
        path,
        ino: e.get("ino").and_then(Value::as_u64).unwrap_or(0),
        file_type: e
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("reg")
            .to_string(),
        size: e.get("size").and_then(Value::as_u64).unwrap_or(0),
        mode: e
            .get("mode")
            .and_then(Value::as_str)
            .unwrap_or("0100644")
            .to_string(),
        uid: e
            .get("uid")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(0),
        gid: e
            .get("gid")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(0),
        mtime_ns: e.get("mtime_ns").and_then(Value::as_u64).unwrap_or(0),
        ctime_ns: e.get("ctime_ns").and_then(Value::as_u64).unwrap_or(0),
        crtime_ns: e.get("crtime_ns").and_then(Value::as_u64).unwrap_or(0),
        sha256: e
            .get("sha256")
            .and_then(Value::as_str)
            .map(str::to_ascii_lowercase),
        md5: e
            .get("md5")
            .and_then(Value::as_str)
            .map(str::to_ascii_lowercase),
        xattr_sha256,
        xattrs,
        link_target: e
            .get("link_target")
            .and_then(Value::as_str)
            .map(str::to_string),
    })
}

fn normalize_view_json(
    view_opt: Option<&Value>,
    usrmerge: bool,
) -> (BTreeMap<String, TierAEntry>, NormalizedMeta) {
    let mut meta = NormalizedMeta {
        quiesced: true,
        utc_epoch_ns: 0,
        live_claims: Map::new(),
    };
    let mut out = BTreeMap::new();
    let Some(obj) = view_opt.and_then(Value::as_object) else {
        return (out, meta);
    };

    if let Some(q) = obj.get("quiesced").and_then(Value::as_bool) {
        meta.quiesced = q;
    }
    if let Some(ts) = obj.get("utc_epoch_ns").and_then(Value::as_u64) {
        meta.utc_epoch_ns = ts;
    } else if let Some(ts) = obj.get("timestamp_ns").and_then(Value::as_u64) {
        meta.utc_epoch_ns = ts;
    } else if let Some(ts_f) = obj.get("timestamp_utc").and_then(Value::as_f64) {
        if ts_f.is_finite() && ts_f > 0.0 {
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let ns = (ts_f * 1_000_000_000.0) as u64;
            meta.utc_epoch_ns = ns;
        }
    }
    if let Some(claims) = obj.get("live_claims").and_then(Value::as_object) {
        meta.live_claims = claims.clone();
    }

    if let Some(inv) = obj.get("tier_a_inventory").and_then(Value::as_array) {
        for item in inv {
            if let Some(m) = item.as_object() {
                if let Some(rec) = parse_entry_from_json(m, None, usrmerge) {
                    out.insert(rec.path.clone(), rec);
                }
            }
        }
    } else if let Some(files_map) = obj.get("files").and_then(Value::as_object) {
        for (k, v) in files_map {
            if let Some(m) = v.as_object() {
                if let Some(rec) = parse_entry_from_json(m, Some(k), usrmerge) {
                    out.insert(rec.path.clone(), rec);
                }
            }
        }
    } else if let Some(files_arr) = obj.get("files").and_then(Value::as_array) {
        for item in files_arr {
            if let Some(m) = item.as_object() {
                if let Some(rec) = parse_entry_from_json(m, None, usrmerge) {
                    out.insert(rec.path.clone(), rec);
                }
            }
        }
    } else {
        for (k, v) in obj {
            if k.starts_with('/') {
                if let Some(m) = v.as_object() {
                    if let Some(rec) = parse_entry_from_json(m, Some(k), usrmerge) {
                        out.insert(rec.path.clone(), rec);
                    }
                }
            }
        }
    }

    (out, meta)
}

fn matches_v_pkg(
    path: &str,
    off_entry: &TierAEntry,
    v_pkg: Option<PkgSource<'_>>,
) -> (bool, Option<String>) {
    let Some(src) = v_pkg else {
        return (false, None);
    };

    match src {
        PkgSource::Oracle(oracle) => {
            let rel = path.trim_start_matches('/');
            let Some(lookup) = oracle.lookup(rel) else {
                return (false, None);
            };
            if let (Some(exp_md5), Some(obs_md5)) = (&lookup.expected_md5, &off_entry.md5) {
                return (exp_md5.eq_ignore_ascii_case(obs_md5), Some(lookup.package));
            }
            (false, Some(lookup.package))
        }
        PkgSource::Map(map) | PkgSource::Anchored { view: map, .. } => {
            let c1 = canonicalize_path(path, true);
            let c2 = canonicalize_path(path, false);
            let rec = map
                .get(path)
                .or_else(|| map.get(&c1))
                .or_else(|| map.get(&c2));
            let Some(rec) = rec else {
                return (false, None);
            };
            if let (Some(exp_sha), Some(obs_sha)) = (&rec.sha256, &off_entry.sha256) {
                return (
                    exp_sha.eq_ignore_ascii_case(obs_sha),
                    Some(rec.pkg.clone()),
                );
            }
            if let (Some(exp_md5), Some(obs_md5)) = (&rec.md5, &off_entry.md5) {
                return (
                    exp_md5.eq_ignore_ascii_case(obs_md5),
                    Some(rec.pkg.clone()),
                );
            }
            (false, Some(rec.pkg.clone()))
        }
    }
}

fn btree_str_to_json(m: &BTreeMap<String, String>) -> Value {
    let mut obj = Map::with_capacity(m.len());
    for (k, v) in m {
        obj.insert(k.clone(), Value::String(v.clone()));
    }
    Value::Object(obj)
}

/// 3-Way Cross-View Truth Triangulation Engine (`H9`).
///
/// Compares `V_live` vs `V_off` vs optional `V_prev` vs optional `V_pkg` across Tier A roots,
/// enforcing the Causal Cloaking Invariant (`quiesced || ctime_off <= T_snap || tsnap_untrusted`)
/// and prohibiting `V_pkg` byte-match from suppressing elevated xattr additions (`BYP5-02`).
#[must_use]
pub fn triangulate_crossview(
    v_live: Option<&Value>,
    v_off: &OfflineView,
    v_prev: Option<&Value>,
    v_pkg: Option<PkgSource<'_>>,
    offline_firmware_state: Option<&Map<String, Value>>,
    enforce_tier_a_scope: bool,
) -> CrossViewReport {
    let usrmerge = v_off.usrmerge;

    // Normalize V_off keys under usrmerge consistency
    let mut off_map: BTreeMap<String, TierAEntry> = BTreeMap::new();
    for (raw_p, entry) in &v_off.files {
        let p = canonicalize_path(raw_p, usrmerge);
        let mut rec = entry.clone();
        rec.path = p.clone();
        off_map.insert(p, rec);
    }

    let (live_map, live_meta) = normalize_view_json(v_live, usrmerge);
    let (prev_map, prev_meta) = normalize_view_json(v_prev, usrmerge);

    // Auto-inherit dpkg provenance extracted from raw ext4 if caller omitted v_pkg
    let effective_pkg = v_pkg.or(if v_off.dpkg_pkg_view.is_empty() {
        None
    } else {
        Some(PkgSource::Map(&v_off.dpkg_pkg_view))
    });
    let pkg_trust = effective_pkg.map_or(PkgTrustLevel::OnDiskUnanchored, PkgSource::trust_level);

    let quiesced = live_meta.quiesced;
    let t_snap_ns = live_meta.utc_epoch_ns;
    let prev_ts_ns = prev_meta.utc_epoch_ns;
    let dirty_journal = v_off.dirty_journal;
    let mut tsnap_untrusted = false;

    let mut findings: Vec<Finding> = Vec::new();
    let mut gaps: Vec<Finding> = Vec::new();
    let mut benign_churn: Vec<BenignChurnRecord> = Vec::new();

    let push_finding = |list: &mut Vec<Finding>,
                        code: &str,
                        severity: SeverityTier,
                        path: &str,
                        summary: String,
                        evidence: Map<String, Value>,
                        aliases: &[&str]| {
        list.push(Finding {
            code: code.to_string(),
            aliases: aliases.iter().map(|s| (*s).to_string()).collect(),
            severity,
            category: "cross_view".to_string(),
            path: sanitize_str(path),
            summary: sanitize_str(&summary),
            evidence: sanitize_json_map(evidence),
        });
    };

    // Detect on-disk /var/lib/dpkg/info/*.md5sums drift & external-anchor disagreements
    let extract_dpkg_md5sums_pkg = |p: &str| -> Option<String> {
        let base = p.strip_prefix("/var/lib/dpkg/info/")?;
        let stem = base.strip_suffix(".md5sums")?;
        Some(stem.split(':').next().unwrap_or(stem).to_string())
    };
    let entry_drifted = |off_e: &TierAEntry, other: Option<&TierAEntry>| -> bool {
        match other {
            None => true,
            Some(oe) => {
                let sha_diff = match (&off_e.sha256, &oe.sha256) {
                    (Some(a), Some(b)) => !a.eq_ignore_ascii_case(b),
                    _ => false,
                };
                sha_diff || off_e.size != oe.size
            }
        }
    };

    let mut drifted_dpkg_md5sums: BTreeSet<String> = BTreeSet::new();
    let mut drifted_dpkg_pkgs: BTreeSet<String> = BTreeSet::new();
    for (p, off_e) in &off_map {
        if let Some(pkg) = extract_dpkg_md5sums_pkg(p) {
            let live_drifted = v_live.is_some() && entry_drifted(off_e, live_map.get(p));
            let prev_drifted = v_prev.is_some() && entry_drifted(off_e, prev_map.get(p));
            if live_drifted || prev_drifted {
                drifted_dpkg_md5sums.insert(p.clone());
                drifted_dpkg_pkgs.insert(pkg);
            }
        }
    }

    let mut forged_external_pkgs: BTreeSet<String> = BTreeSet::new();
    let mut ext_verified_pkgs: BTreeSet<String> = BTreeSet::new();
    if let Some(PkgSource::Anchored {
        view: ext_view,
        trust: PkgTrustLevel::ExternalVerified,
    }) = effective_pkg
    {
        for rec in ext_view.values() {
            ext_verified_pkgs.insert(rec.pkg.clone());
        }
        for (raw_p, disk_rec) in &v_off.dpkg_pkg_view {
            let cp = canonicalize_path(raw_p, usrmerge);
            let ext_rec = ext_view.get(&cp).or_else(|| ext_view.get(raw_p));
            if let Some(er) = ext_rec {
                let md5_conflict = match (&disk_rec.md5, &er.md5) {
                    (Some(d), Some(e)) => !d.eq_ignore_ascii_case(e),
                    _ => false,
                };
                let sha_conflict = match (&disk_rec.sha256, &er.sha256) {
                    (Some(d), Some(e)) => !d.eq_ignore_ascii_case(e),
                    _ => false,
                };
                if md5_conflict || sha_conflict {
                    forged_external_pkgs.insert(disk_rec.pkg.clone());
                    forged_external_pkgs.insert(er.pkg.clone());
                    let mut ev = Map::new();
                    ev.insert("path".to_string(), Value::String(cp.clone()));
                    ev.insert("pkg".to_string(), Value::String(er.pkg.clone()));
                    ev.insert(
                        "on_disk_md5".to_string(),
                        disk_rec.md5.as_ref().map_or(Value::Null, |s| Value::String(s.clone())),
                    );
                    ev.insert(
                        "external_anchor_md5".to_string(),
                        er.md5.as_ref().map_or(Value::Null, |s| Value::String(s.clone())),
                    );
                    push_finding(
                        &mut findings,
                        "CV_DPKG_FORGERY_DETECTED",
                        SeverityTier::CriticalCompromise,
                        &cp,
                        format!(
                            "On-disk /var/lib/dpkg md5sums for '{cp}' disagrees with OpenPGP-anchored external V_pkg"
                        ),
                        ev,
                        &[],
                    );
                }
            }
        }
        for fp in &forged_external_pkgs {
            ext_verified_pkgs.remove(fp);
        }
    }

    let evaluate_pkg_trust = |path: &str, pkg_ok: bool, pkg_name: Option<&str>| -> (bool, bool, Option<String>) {
        if let Some(md5_pkg) = extract_dpkg_md5sums_pkg(path) {
            if pkg_trust == PkgTrustLevel::ExternalVerified
                && ext_verified_pkgs.contains(&md5_pkg)
                && !forged_external_pkgs.contains(&md5_pkg)
            {
                return (true, false, Some(md5_pkg));
            }
            return (false, true, Some(md5_pkg));
        }
        if !pkg_ok {
            let is_forged = pkg_name.is_some_and(|p| forged_external_pkgs.contains(p));
            return (false, is_forged, pkg_name.map(str::to_string));
        }
        match pkg_trust {
            PkgTrustLevel::ExternalVerified => {
                if pkg_name.is_some_and(|p| forged_external_pkgs.contains(p)) {
                    (false, true, pkg_name.map(str::to_string))
                } else {
                    (true, false, pkg_name.map(str::to_string))
                }
            }
            PkgTrustLevel::OnDiskUnanchored => {
                if !drifted_dpkg_md5sums.is_empty()
                    && pkg_name.is_some_and(|p| drifted_dpkg_pkgs.contains(p))
                {
                    (false, true, pkg_name.map(str::to_string))
                } else {
                    (true, false, pkg_name.map(str::to_string))
                }
            }
        }
    };

    if dirty_journal {
        let mut ev = Map::new();
        ev.insert("dirty_journal".to_string(), Value::Bool(true));
        gaps.push(Finding {
            code: "DIRTY_JOURNAL_WARNING".to_string(),
            aliases: Vec::new(),
            severity: SeverityTier::GapIncomplete,
            category: "coverage_gap".to_string(),
            path: "/".to_string(),
            summary: "Offline ext4 volume has uncommitted JBD2 journal transactions; hard ctime<=T_snap cloaking checks remain enforced.".to_string(),
            evidence: ev,
        });
    }

    if v_live.is_none() {
        let mut ev = Map::new();
        ev.insert(
            "reason".to_string(),
            Value::String("missing_v_live".to_string()),
        );
        push_finding(
            &mut findings,
            "CV_SNAPSHOT_CHAIN_BROKEN",
            SeverityTier::HighRisk,
            "/var/lib/hearthav/snapshots/latest.json",
            "Live-OS snapshot V_live is missing; cross-view continuity broken".to_string(),
            ev,
            &[],
        );
    } else if t_snap_ns > 0 {
        // Guard against rootkit backdating T_snap to game the unquiesced causal invariant (BYP5-02)
        if prev_ts_ns > 0 && t_snap_ns < prev_ts_ns {
            tsnap_untrusted = true;
            let mut ev = Map::new();
            ev.insert("t_snap_ns".to_string(), Value::from(t_snap_ns));
            ev.insert("prev_utc_epoch_ns".to_string(), Value::from(prev_ts_ns));
            push_finding(
                &mut findings,
                "CV_SNAPSHOT_TIMESTAMP_ROLLBACK",
                SeverityTier::CriticalCompromise,
                "/var/lib/hearthav/snapshots/latest.json",
                format!(
                    "V_live T_snap ({t_snap_ns}) precedes prior TPM-anchored baseline V_prev ({prev_ts_ns})"
                ),
                ev,
                &[],
            );
        }

        let future_live: Vec<String> = live_map
            .iter()
            .filter(|(_, rec)| rec.ctime_ns > t_snap_ns)
            .map(|(p, _)| p.clone())
            .collect();
        if !future_live.is_empty() {
            tsnap_untrusted = true;
            let count = future_live.len();
            let sample: Vec<Value> = future_live.into_iter().take(8).map(Value::String).collect();
            let mut ev = Map::new();
            ev.insert("t_snap_ns".to_string(), Value::from(t_snap_ns));
            ev.insert("future_entry_count".to_string(), Value::from(count));
            ev.insert("sample_paths".to_string(), Value::Array(sample));
            push_finding(
                &mut findings,
                "CV_SNAPSHOT_TIMESTAMP_STALE",
                SeverityTier::CriticalCompromise,
                "/var/lib/hearthav/snapshots/latest.json",
                format!(
                    "V_live T_snap ({t_snap_ns}) is causally stale: predates {count} entry ctime(s) recorded inside V_live"
                ),
                ev,
                &[],
            );
        }
    }

    let in_scope = |p: &str| -> bool {
        if is_esp_random_seed_path(p) {
            return false;
        }
        (!enforce_tier_a_scope) || is_tier_a_path(p)
    };

    // 1. Inspect every Tier A path in V_off against V_live, V_pkg, V_prev
    for (path, off_e) in &off_map {
        if !in_scope(path) {
            continue;
        }
        let live_e = live_map.get(path);
        let prev_e = prev_map.get(path);

        let ctime_off = off_e.ctime_ns;
        let crtime_off = off_e.crtime_ns;
        let off_elev = extract_elevated_xattrs(&off_e.xattrs);

        // Causal Cloaking Invariant:
        let causal_pre_snap = quiesced
            || tsnap_untrusted
            || t_snap_ns == 0
            || ctime_off <= t_snap_ns
            || (crtime_off > 0 && crtime_off <= t_snap_ns);

        // --- Branch A: Present in V_off, ABSENT from V_live ---
        if v_live.is_some() && live_e.is_none() {
            if causal_pre_snap {
                let mut ev = Map::new();
                ev.insert("path".to_string(), Value::String(path.clone()));
                ev.insert("quiesced".to_string(), Value::Bool(quiesced));
                ev.insert("t_snap_ns".to_string(), Value::from(t_snap_ns));
                ev.insert("offline_ino".to_string(), Value::from(off_e.ino));
                ev.insert("offline_size".to_string(), Value::from(off_e.size));
                ev.insert("offline_ctime_ns".to_string(), Value::from(ctime_off));
                ev.insert("offline_crtime_ns".to_string(), Value::from(crtime_off));
                ev.insert(
                    "offline_sha256".to_string(),
                    off_e
                        .sha256
                        .as_ref()
                        .map_or(Value::Null, |s| Value::String(s.clone())),
                );
                ev.insert(
                    "forward_timestomp_suspected".to_string(),
                    Value::Bool(
                        !quiesced && ctime_off > t_snap_ns && crtime_off > 0 && crtime_off <= t_snap_ns,
                    ),
                );
                push_finding(
                    &mut findings,
                    "CV_CLOAKED_FILE",
                    SeverityTier::CriticalCompromise,
                    path,
                    format!(
                        "Tier A file present in offline raw truth V_off but hidden/omitted from V_live: {path}"
                    ),
                    ev,
                    &["CROSSVIEW_FILE_HIDDEN_IN_LIVE"],
                );
            } else {
                // Created after T_snap on unquiesced reboot: verify against V_pkg (never suppress elevated xattrs or forged dpkg!)
                let (pkg_ok, pkg_name) = matches_v_pkg(path, off_e, effective_pkg);
                let (trusted_ok, dpkg_forgery, resolved_pkg) =
                    evaluate_pkg_trust(path, pkg_ok, pkg_name.as_deref());
                if trusted_ok && off_elev.is_empty() {
                    benign_churn.push(BenignChurnRecord {
                        code: "BENIGN_UPDATE_DRIFT".to_string(),
                        path: path.clone(),
                        pkg: resolved_pkg.unwrap_or_else(|| "unknown".to_string()),
                        reason: "unquiesced_post_snap_verified_package_install".to_string(),
                    });
                } else if dpkg_forgery {
                    let mut ev = Map::new();
                    ev.insert("path".to_string(), Value::String(path.clone()));
                    ev.insert("t_snap_ns".to_string(), Value::from(t_snap_ns));
                    ev.insert("offline_ctime_ns".to_string(), Value::from(ctime_off));
                    ev.insert(
                        "pkg_owner".to_string(),
                        resolved_pkg.map_or(Value::Null, Value::String),
                    );
                    push_finding(
                        &mut findings,
                        "CV_DPKG_FORGERY_DETECTED",
                        SeverityTier::CriticalCompromise,
                        path,
                        format!(
                            "Refused unanchored BENIGN_UPDATE_DRIFT suppression: /var/lib/dpkg md5sums mutated or forged for {path}"
                        ),
                        ev,
                        &[],
                    );
                } else {
                    let mut ev = Map::new();
                    ev.insert("path".to_string(), Value::String(path.clone()));
                    ev.insert("t_snap_ns".to_string(), Value::from(t_snap_ns));
                    ev.insert("offline_ctime_ns".to_string(), Value::from(ctime_off));
                    ev.insert(
                        "offline_sha256".to_string(),
                        off_e
                            .sha256
                            .as_ref()
                            .map_or(Value::Null, |s| Value::String(s.clone())),
                    );
                    ev.insert(
                        "pkg_owner".to_string(),
                        resolved_pkg.map_or(Value::Null, Value::String),
                    );
                    push_finding(
                        &mut findings,
                        "CV_SUSPECT_POST_SNAP_OR_TIMESTOMP",
                        SeverityTier::HighRisk,
                        path,
                        format!(
                            "Unowned Tier A file created after T_snap on unquiesced reboot (not in V_pkg): {path}"
                        ),
                        ev,
                        &[],
                    );
                }
            }
            continue;
        }

        // --- Branch B: Present in BOTH V_off and V_live ---
        if let Some(live_rec) = live_e {
            let size_diff = off_e.size != live_rec.size;
            let hash_diff = match (&off_e.sha256, &live_rec.sha256) {
                (Some(a), Some(b)) => !a.eq_ignore_ascii_case(b),
                _ => false,
            };
            let same_meta_spoof =
                off_e.ino != 0 && off_e.ino == live_rec.ino && off_e.mtime_ns == live_rec.mtime_ns;

            // Check elevated xattrs (security.capability, security.*, trusted.*)
            let live_elev = extract_elevated_xattrs(&live_rec.xattrs);
            let xattr_hash_mismatch = if !live_rec.xattrs.is_empty() {
                !off_elev.is_empty() && (off_elev != live_elev)
            } else {
                !off_elev.is_empty()
                    && !xattr_digest_matches(
                        &off_e.xattrs,
                        off_e.xattr_sha256.as_deref(),
                        live_rec.xattr_sha256.as_deref(),
                    )
            };

            if size_diff || hash_diff {
                if causal_pre_snap || same_meta_spoof {
                    let mut diff_ev = Map::new();
                    diff_ev.insert("path".to_string(), Value::String(path.clone()));
                    diff_ev.insert("quiesced".to_string(), Value::Bool(quiesced));
                    diff_ev.insert("t_snap_ns".to_string(), Value::from(t_snap_ns));
                    diff_ev.insert("offline_ino".to_string(), Value::from(off_e.ino));
                    diff_ev.insert("live_ino".to_string(), Value::from(live_rec.ino));
                    diff_ev.insert("offline_size".to_string(), Value::from(off_e.size));
                    diff_ev.insert("live_size".to_string(), Value::from(live_rec.size));
                    diff_ev.insert(
                        "offline_sha256".to_string(),
                        off_e
                            .sha256
                            .as_ref()
                            .map_or(Value::Null, |s| Value::String(s.clone())),
                    );
                    diff_ev.insert(
                        "live_sha256".to_string(),
                        live_rec
                            .sha256
                            .as_ref()
                            .map_or(Value::Null, |s| Value::String(s.clone())),
                    );
                    diff_ev.insert("offline_ctime_ns".to_string(), Value::from(ctime_off));

                    if hash_diff {
                        push_finding(
                            &mut findings,
                            "CV_CLOAKED_CONTENT",
                            SeverityTier::CriticalCompromise,
                            path,
                            format!("Live OS spoofed file content SHA-256 on Tier A path: {path}"),
                            diff_ev.clone(),
                            &["CROSSVIEW_CONTENT_HASH_MISMATCH"],
                        );
                    }
                    if size_diff {
                        push_finding(
                            &mut findings,
                            "CV_CLOAKED_SIZE",
                            SeverityTier::CriticalCompromise,
                            path,
                            format!(
                                "Live OS spoofed byte size ({} vs raw {}) on Tier A path: {path}",
                                live_rec.size, off_e.size
                            ),
                            diff_ev,
                            &["CROSSVIEW_SIZE_MISMATCH"],
                        );
                    }
                } else {
                    let (pkg_ok, pkg_name) = matches_v_pkg(path, off_e, effective_pkg);
                    let (trusted_ok, dpkg_forgery, resolved_pkg) =
                        evaluate_pkg_trust(path, pkg_ok, pkg_name.as_deref());
                    if trusted_ok && !xattr_hash_mismatch {
                        benign_churn.push(BenignChurnRecord {
                            code: "BENIGN_UPDATE_DRIFT".to_string(),
                            path: path.clone(),
                            pkg: resolved_pkg.unwrap_or_else(|| "unknown".to_string()),
                            reason: "unquiesced_post_snap_verified_package_update".to_string(),
                        });
                    } else if dpkg_forgery {
                        let mut ev = Map::new();
                        ev.insert("path".to_string(), Value::String(path.clone()));
                        ev.insert("t_snap_ns".to_string(), Value::from(t_snap_ns));
                        ev.insert("offline_ctime_ns".to_string(), Value::from(ctime_off));
                        ev.insert(
                            "pkg_owner".to_string(),
                            resolved_pkg.map_or(Value::Null, Value::String),
                        );
                        push_finding(
                            &mut findings,
                            "CV_DPKG_FORGERY_DETECTED",
                            SeverityTier::CriticalCompromise,
                            path,
                            format!(
                                "Refused unanchored BENIGN_UPDATE_DRIFT suppression: /var/lib/dpkg md5sums mutated or forged for {path}"
                            ),
                            ev,
                            &[],
                        );
                    } else {
                        let mut ev = Map::new();
                        ev.insert("path".to_string(), Value::String(path.clone()));
                        ev.insert("t_snap_ns".to_string(), Value::from(t_snap_ns));
                        ev.insert("offline_ctime_ns".to_string(), Value::from(ctime_off));
                        ev.insert(
                            "offline_sha256".to_string(),
                            off_e
                                .sha256
                                .as_ref()
                                .map_or(Value::Null, |s| Value::String(s.clone())),
                        );
                        ev.insert(
                            "live_sha256".to_string(),
                            live_rec
                                .sha256
                                .as_ref()
                                .map_or(Value::Null, |s| Value::String(s.clone())),
                        );
                        ev.insert(
                            "pkg_owner".to_string(),
                            resolved_pkg.map_or(Value::Null, Value::String),
                        );
                        push_finding(
                            &mut findings,
                            "CV_SUSPECT_POST_SNAP_OR_TIMESTOMP",
                            SeverityTier::HighRisk,
                            path,
                            format!("Post-snapshot Tier A modification not matching V_pkg: {path}"),
                            ev,
                            &[],
                        );
                    }
                }
            }

            if xattr_hash_mismatch && (causal_pre_snap || !off_elev.is_empty()) {
                let mut ev = Map::new();
                ev.insert("path".to_string(), Value::String(path.clone()));
                ev.insert(
                    "offline_elevated_xattrs".to_string(),
                    btree_str_to_json(&off_elev),
                );
                ev.insert(
                    "live_elevated_xattrs".to_string(),
                    btree_str_to_json(&live_elev),
                );
                ev.insert(
                    "offline_xattr_sha256".to_string(),
                    off_e
                        .xattr_sha256
                        .as_ref()
                        .map_or(Value::Null, |s| Value::String(s.clone())),
                );
                ev.insert(
                    "live_xattr_sha256".to_string(),
                    live_rec
                        .xattr_sha256
                        .as_ref()
                        .map_or(Value::Null, |s| Value::String(s.clone())),
                );
                ev.insert("offline_ctime_ns".to_string(), Value::from(ctime_off));
                ev.insert("t_snap_ns".to_string(), Value::from(t_snap_ns));
                ev.insert("tsnap_untrusted".to_string(), Value::Bool(tsnap_untrusted));
                push_finding(
                    &mut findings,
                    "CV_CLOAKED_XATTR",
                    SeverityTier::CriticalCompromise,
                    path,
                    format!(
                        "Offline inode holds elevated xattr (e.g. security.capability) hidden/altered in V_live: {path}"
                    ),
                    ev,
                    &[],
                );
            }
        }

        // --- Branch C: Three-Way Catch-22 (V_prev vs V_off non-hiding branch) ---
        if v_prev.is_some() {
            let xattr_changed_prev = match prev_e {
                None => false,
                Some(pe) if !pe.xattrs.is_empty() => {
                    off_elev != extract_elevated_xattrs(&pe.xattrs)
                }
                Some(pe) => {
                    !off_elev.is_empty()
                        && !xattr_digest_matches(
                            &off_e.xattrs,
                            off_e.xattr_sha256.as_deref(),
                            pe.xattr_sha256.as_deref(),
                        )
                }
            };

            let changed_vs_prev = match prev_e {
                None => true,
                Some(pe) => {
                    let sha_diff = match (&off_e.sha256, &pe.sha256) {
                        (Some(a), Some(b)) => !a.eq_ignore_ascii_case(b),
                        _ => false,
                    };
                    sha_diff || (off_e.size != pe.size) || xattr_changed_prev
                }
            };

            if changed_vs_prev {
                let (pkg_ok, pkg_name) = matches_v_pkg(path, off_e, effective_pkg);
                let (trusted_ok, dpkg_forgery, resolved_pkg) =
                    evaluate_pkg_trust(path, pkg_ok, pkg_name.as_deref());
                // V_pkg only hashes file bytes — NEVER allow byte-match to suppress elevated xattr additions or forged dpkg!
                if trusted_ok && !xattr_changed_prev {
                    benign_churn.push(BenignChurnRecord {
                        code: "BENIGN_UPDATE_DRIFT".to_string(),
                        path: path.clone(),
                        pkg: resolved_pkg.unwrap_or_else(|| "unknown".to_string()),
                        reason: "verified_package_upgrade_since_v_prev".to_string(),
                    });
                } else if dpkg_forgery {
                    let mut ev = Map::new();
                    ev.insert("path".to_string(), Value::String(path.clone()));
                    ev.insert("present_in_v_prev".to_string(), Value::Bool(prev_e.is_some()));
                    ev.insert(
                        "pkg_owner".to_string(),
                        resolved_pkg.map_or(Value::Null, Value::String),
                    );
                    push_finding(
                        &mut findings,
                        "CV_DPKG_FORGERY_DETECTED",
                        SeverityTier::CriticalCompromise,
                        path,
                        format!(
                            "Tier A path or /var/lib/dpkg md5sums changed since V_prev without external cryptographic anchor: {path}"
                        ),
                        ev,
                        &[],
                    );
                } else {
                    let live_honest = live_e.is_some_and(|le| le.sha256 == off_e.sha256);
                    let mut ev = Map::new();
                    ev.insert("path".to_string(), Value::String(path.clone()));
                    ev.insert("present_in_v_prev".to_string(), Value::Bool(prev_e.is_some()));
                    ev.insert(
                        "prev_sha256".to_string(),
                        prev_e
                            .and_then(|pe| pe.sha256.as_ref())
                            .map_or(Value::Null, |s| Value::String(s.clone())),
                    );
                    ev.insert(
                        "offline_sha256".to_string(),
                        off_e
                            .sha256
                            .as_ref()
                            .map_or(Value::Null, |s| Value::String(s.clone())),
                    );
                    ev.insert(
                        "live_reported_honestly".to_string(),
                        Value::Bool(live_honest),
                    );
                    ev.insert(
                        "pkg_owner".to_string(),
                        resolved_pkg.map_or(Value::Null, Value::String),
                    );
                    push_finding(
                        &mut findings,
                        "CV_UNVERIFIED_OFFLINE_CHANGE",
                        SeverityTier::HighRisk,
                        path,
                        format!(
                            "Tier A file changed since previous offline baseline V_prev without authorized V_pkg match: {path}"
                        ),
                        ev,
                        &[],
                    );
                }
            }
        }
    }

    // 2. Phantom live entries (present in quiesced V_live Tier A, absent in V_off)
    if v_live.is_some() && quiesced {
        for (path, live_rec) in &live_map {
            if !in_scope(path) {
                continue;
            }
            if !off_map.contains_key(path) {
                let mut ev = Map::new();
                ev.insert("path".to_string(), Value::String(path.clone()));
                ev.insert(
                    "live_sha256".to_string(),
                    live_rec
                        .sha256
                        .as_ref()
                        .map_or(Value::Null, |s| Value::String(s.clone())),
                );
                ev.insert("live_size".to_string(), Value::from(live_rec.size));
                push_finding(
                    &mut findings,
                    "CV_PHANTOM_LIVE_ENTRY",
                    SeverityTier::HighRisk,
                    path,
                    format!(
                        "Tier A file claimed in quiesced V_live is absent from offline raw storage V_off: {path}"
                    ),
                    ev,
                    &[],
                );
            }
        }
    }

    // 3. Live firmware / boot / LUKS claims vs offline hardware observations.
    // Fail-closed: whenever offline Guardian observed a firmware/boot/LUKS measurement and
    // V_live is present, an empty live_claims map or omitted claim key MUST emit
    // CV_FIRMWARE_BOOT_DRIFT rather than silently suppressing drift detection.
    if let Some(fw_obs) = offline_firmware_state {
        // 3a. Malformed offline SecureBoot efivar (truncated, trailing garbage, or non-boolean byte)
        //     MUST ALWAYS fail closed so Guardian never attests CLEAN over corrupted efivarfs.
        if fw_obs
            .get("efi_secure_boot_malformed")
            .and_then(Value::as_bool)
            == Some(true)
        {
            let mut ev = Map::new();
            ev.insert(
                "field".to_string(),
                Value::String("efi_secure_boot".to_string()),
            );
            if let Some(detail) = fw_obs.get("efi_secure_boot_malformed_detail") {
                ev.insert("detail".to_string(), detail.clone());
            }
            push_finding(
                &mut findings,
                "CV_EFIVAR_MALFORMED",
                SeverityTier::HighRisk,
                "firmware://efi_secure_boot",
                "Offline SecureBoot efivar is malformed or unreadable; refusing CLEAN firmware attestation"
                    .to_string(),
                ev,
                &["CV_FIRMWARE_BOOT_DRIFT"],
            );
        }

        if v_live.is_some() {
            // 3b. Legacy BIOS offline confirmation: reject fabricated live UEFI `efi_*` claims!
            if fw_obs.get("firmware_mode").and_then(Value::as_str) == Some("legacy_bios") {
                const EFI_KEYS: [&str; 4] = [
                    "efi_secure_boot",
                    "efi_pk_sha256",
                    "efi_db_sha256",
                    "efi_boot_order",
                ];
                for efi_key in EFI_KEYS {
                    if let Some(live_val) = live_meta.live_claims.get(efi_key) {
                        let mut ev = Map::new();
                        ev.insert("field".to_string(), Value::String(efi_key.to_string()));
                        ev.insert("live_claim".to_string(), live_val.clone());
                        ev.insert(
                            "offline_observed".to_string(),
                            Value::String("legacy_bios_no_uefi".to_string()),
                        );
                        push_finding(
                            &mut findings,
                            "CV_FIRMWARE_BOOT_DRIFT",
                            SeverityTier::CriticalCompromise,
                            &format!("firmware://{efi_key}"),
                            format!(
                                "Live OS fabricated UEFI claim '{efi_key}' on a Legacy BIOS host with no offline UEFI efivars"
                            ),
                            ev,
                            &[],
                        );
                    }
                }
            }

            const KEYS: [&str; 5] = [
                "efi_secure_boot",
                "efi_pk_sha256",
                "efi_db_sha256",
                "efi_boot_order",
                "luks_active_keyslots",
            ];
            for key in KEYS {
                let Some(obs_val) = fw_obs.get(key) else {
                    continue;
                };
                match live_meta.live_claims.get(key) {
                    Some(live_val) if live_val == obs_val => {}
                    Some(live_val) => {
                        let mut ev = Map::new();
                        ev.insert("field".to_string(), Value::String(key.to_string()));
                        ev.insert("live_claim".to_string(), live_val.clone());
                        ev.insert("offline_observed".to_string(), obs_val.clone());
                        push_finding(
                            &mut findings,
                            "CV_FIRMWARE_BOOT_DRIFT",
                            SeverityTier::CriticalCompromise,
                            &format!("firmware://{key}"),
                            format!(
                                "Live OS claim for '{key}' contradicts Guardian direct offline observation"
                            ),
                            ev,
                            &[],
                        );
                    }
                    None => {
                        let mut ev = Map::new();
                        ev.insert("field".to_string(), Value::String(key.to_string()));
                        ev.insert("live_claim".to_string(), Value::Null);
                        ev.insert("offline_observed".to_string(), obs_val.clone());
                        ev.insert(
                            "reason".to_string(),
                            Value::String(if live_meta.live_claims.is_empty() {
                                "empty_live_claims".to_string()
                            } else {
                                "missing_live_claim".to_string()
                            }),
                        );
                        push_finding(
                            &mut findings,
                            "CV_FIRMWARE_BOOT_DRIFT",
                            SeverityTier::CriticalCompromise,
                            &format!("firmware://{key}"),
                            format!(
                                "Live OS snapshot omitted required '{key}' claim observed offline by Guardian"
                            ),
                            ev,
                            &["CV_FIRMWARE_CLAIM_MISSING"],
                        );
                    }
                }
            }
        }
    }

    // Deterministic sorting
    findings.sort_by(|a, b| {
        a.severity
            .rank()
            .cmp(&b.severity.rank())
            .then_with(|| a.code.cmp(&b.code))
            .then_with(|| a.path.cmp(&b.path))
    });
    benign_churn.sort_by(|a, b| a.path.cmp(&b.path));

    let mut indicators: BTreeSet<String> = BTreeSet::new();
    for f in &findings {
        indicators.insert(f.code.clone());
        for a in &f.aliases {
            indicators.insert(a.clone());
        }
    }
    for g in &gaps {
        indicators.insert(g.code.clone());
        indicators.insert("INCOMPLETE_GAP".to_string());
    }

    let verdict = if findings
        .iter()
        .any(|f| f.severity == SeverityTier::CriticalCompromise)
    {
        Verdict::CriticalCompromise
    } else if findings
        .iter()
        .any(|f| f.severity == SeverityTier::HighRisk)
    {
        Verdict::HighRisk
    } else if !findings.is_empty() {
        Verdict::Suspicious
    } else if !gaps.is_empty() {
        Verdict::IncompleteGap
    } else {
        Verdict::Clean
    };

    CrossViewReport {
        schema: CROSSVIEW_REPORT_SCHEMA.to_string(),
        verdict,
        exit_code: verdict.exit_code(),
        quiesced,
        t_snap_ns,
        dirty_journal,
        indicators: indicators.into_iter().collect(),
        finding_count: findings.len(),
        gap_count: gaps.len(),
        benign_churn_suppressed: benign_churn.len(),
        findings,
        gaps,
        benign_churn,
    }
}

#[cfg(test)]
mod rc13_tests {
    use super::*;
    use crate::types::SNAPSHOT_SCHEMA;
    use serde_json::json;

    #[test]
    fn test_empty_or_omitted_live_claims_cannot_suppress_firmware_luks_drift() {
        let v_off = OfflineView::default();
        let mut fw_obs = Map::new();
        fw_obs.insert("efi_secure_boot".to_string(), Value::from(0));
        fw_obs.insert("luks_active_keyslots".to_string(), json!([0, 7]));

        // 1. Empty live_claims={} MUST emit CV_FIRMWARE_BOOT_DRIFT for every offline-observed key
        let v_live_empty = json!({
            "schema": SNAPSHOT_SCHEMA,
            "quiesced": true,
            "utc_epoch_ns": 1_700_007_200_000_000_000u64,
            "live_claims": {},
            "tier_a_inventory": []
        });
        let rep_empty = triangulate_crossview(
            Some(&v_live_empty),
            &v_off,
            None,
            None,
            Some(&fw_obs),
            true,
        );
        assert_eq!(rep_empty.verdict, Verdict::CriticalCompromise);
        assert!(rep_empty
            .indicators
            .contains(&"CV_FIRMWARE_BOOT_DRIFT".to_string()));
        assert!(rep_empty
            .indicators
            .contains(&"CV_FIRMWARE_CLAIM_MISSING".to_string()));
        assert_eq!(rep_empty.finding_count, 2);

        // 2. Partial live_claims omitting luks_active_keyslots still catches missing LUKS claim
        let v_live_partial = json!({
            "schema": SNAPSHOT_SCHEMA,
            "quiesced": true,
            "utc_epoch_ns": 1_700_007_200_000_000_000u64,
            "live_claims": { "efi_secure_boot": 0 },
            "tier_a_inventory": []
        });
        let rep_partial = triangulate_crossview(
            Some(&v_live_partial),
            &v_off,
            None,
            None,
            Some(&fw_obs),
            true,
        );
        assert_eq!(rep_partial.verdict, Verdict::CriticalCompromise);
        assert_eq!(rep_partial.finding_count, 1);
        assert!(rep_partial
            .findings
            .iter()
            .any(|f| f.code == "CV_FIRMWARE_BOOT_DRIFT" && f.path == "firmware://luks_active_keyslots"));

        // 3. Matching live_claims produces Clean (0 FP)
        let v_live_clean = json!({
            "schema": SNAPSHOT_SCHEMA,
            "quiesced": true,
            "utc_epoch_ns": 1_700_007_200_000_000_000u64,
            "live_claims": {
                "efi_secure_boot": 0,
                "luks_active_keyslots": [0, 7]
            },
            "tier_a_inventory": []
        });
        let rep_clean = triangulate_crossview(
            Some(&v_live_clean),
            &v_off,
            None,
            None,
            Some(&fw_obs),
            true,
        );
        assert_eq!(rep_clean.verdict, Verdict::Clean);
        assert_eq!(rep_clean.finding_count, 0);
    }
}

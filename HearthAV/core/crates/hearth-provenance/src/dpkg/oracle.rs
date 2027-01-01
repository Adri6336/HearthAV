// SPDX-License-Identifier: GPL-2.0-only
//! `DpkgOracle` rootfs/in-memory loaders, hash verification, and ELF provenance checks.

use super::*;
use std::os::unix::fs::OpenOptionsExt;

#[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
const O_NOFOLLOW_NONBLOCK: i32 = 0x100000 | 0x800;
#[cfg(not(any(target_arch = "aarch64", target_arch = "arm")))]
const O_NOFOLLOW_NONBLOCK: i32 = 0x20000 | 0x800;

fn open_reg_nofollow(path: &Path, max_bytes: u64) -> Option<std::io::Take<File>> {
    let file = fs::OpenOptions::new().read(true).custom_flags(O_NOFOLLOW_NONBLOCK).open(path).ok()?;
    if !file.metadata().is_ok_and(|m| m.file_type().is_file() && m.len() <= max_bytes) { return None; }
    Some(file.take(max_bytes + 1))
}

fn read_reg_nofollow(path: &Path, max_bytes: usize) -> std::io::Result<Vec<u8>> {
    let f = fs::OpenOptions::new().read(true).custom_flags(O_NOFOLLOW_NONBLOCK).open(path)?;
    let meta = f.metadata()?;
    if !meta.file_type().is_file() || meta.len() > max_bytes as u64 {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "non-regular or oversized file"));
    }
    let mut out = Vec::new();
    f.take(max_bytes as u64 + 1).read_to_end(&mut out)?;
    if out.len() > max_bytes { return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "file exceeds bound")); }
    Ok(out)
}

impl DpkgOracle {
    /// Loads the offline `dpkg` database from a rootfs directory (e.g. `"/"` or a mounted image).
    pub fn from_rootfs<P: AsRef<Path>>(rootfs: P) -> Result<Self, ProvenanceError> {
        let root = rootfs.as_ref();
        let dpkg_dir = root.join("var").join("lib").join("dpkg");
        let status_path = dpkg_dir.join("status");
        if !status_path.is_file() {
            return Err(ProvenanceError::MissingStatus(status_path));
        }

        let usrmerge = detect_usrmerge(root);
        let div_path = dpkg_dir.join("diversions");
        let info_dir = dpkg_dir.join("info");

        // 1. Overlap reading diversions + status + scanning info_dir filenames.
        let (diversions, status_res, raw_info_entries) = thread::scope(|s| {
            let dir_handle = s.spawn(|| -> Vec<(String, PathBuf)> {
                let mut out = Vec::with_capacity(8192);
                if let Ok(entries) = fs::read_dir(&info_dir) {
                    for entry_res in entries {
                        let Ok(entry) = entry_res else {
                            continue;
                        };
                        let fname_os = entry.file_name();
                        let Some(fname) = fname_os.to_str() else {
                            continue;
                        };
                        if fname.ends_with(".md5sums") || fname.ends_with(".list") {
                            out.push((fname.to_string(), entry.path()));
                        }
                    }
                }
                out
            });

            let diversions = read_reg_nofollow(&div_path, 16 * 1024 * 1024)
                .map(|b| parse_diversions(&b, usrmerge))
                .unwrap_or_default();

            let status_res = read_reg_nofollow(&status_path, 128 * 1024 * 1024)
                .map_err(|source| ProvenanceError::Io {
                    path: status_path.clone(),
                    source,
                })
                .map(|bytes| parse_status(&bytes, usrmerge, true));

            let raw_entries = dir_handle.join().unwrap_or_default();
            (diversions, status_res, raw_entries)
        });

        let StatusParsed {
            mut packages,
            pkg_lookup,
            conffiles,
        } = status_res?;
        if packages.is_empty() {
            return Err(ProvenanceError::EmptyStatus);
        }

        let mut md5_jobs: Vec<Md5Job> = Vec::with_capacity(packages.len());
        let mut list_jobs: Vec<ListJob> = Vec::with_capacity(packages.len());

        for (fname, path) in raw_info_entries {
            if let Some(pkg_key) = fname.strip_suffix(".md5sums") {
                if let Some(pkg_id) = resolve_pkg_id(&pkg_lookup, pkg_key) {
                    md5_jobs.push(Md5Job { path, pkg_id });
                }
            } else if let Some(pkg_key) = fname.strip_suffix(".list") {
                if let Some(pkg_id) = resolve_pkg_id(&pkg_lookup, pkg_key) {
                    list_jobs.push(ListJob { path, pkg_id });
                }
            }
        }

        let pkg_count = packages.len();
        let cpu_workers = thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(4)
            .clamp(1, 12);

        // Small rootfs (e.g., mock test rootfs): load everything eagerly inline.
        if md5_jobs.len() < 64 || cpu_workers <= 1 {
            let mut md5_buckets: Vec<Vec<DpkgMd5Rec>> =
                (0..BUCKET_COUNT).map(|_| Vec::new()).collect();
            let mut owner_buckets: Vec<Vec<DpkgOwnerRec>> =
                (0..BUCKET_COUNT).map(|_| Vec::new()).collect();
            let mut deltas = vec![PackageDelta::default(); pkg_count];
            let mut file_buf = Vec::with_capacity(65_536);
            let mut scratch = [0u8; 32_768];

            for job in &md5_jobs {
                if read_file_fast(&job.path, &mut file_buf, &mut scratch) {
                    if let Some(delta) = deltas.get_mut(job.pkg_id as usize) {
                        parse_md5sums_into(
                            &file_buf,
                            job.pkg_id,
                            usrmerge,
                            &diversions,
                            &mut md5_buckets,
                            delta,
                        );
                    }
                }
            }
            for job in &list_jobs {
                if read_file_fast(&job.path, &mut file_buf, &mut scratch) {
                    if let Some(delta) = deltas.get_mut(job.pkg_id as usize) {
                        parse_list_into(
                            &file_buf,
                            job.pkg_id,
                            usrmerge,
                            &diversions,
                            &mut owner_buckets,
                            delta,
                        );
                    }
                }
            }

            for (meta, delta) in packages.iter_mut().zip(deltas.iter()) {
                meta.has_md5sums_file |= delta.has_md5sums_file;
                meta.md5_entry_count = meta.md5_entry_count.saturating_add(delta.md5_entry_count);
                meta.malformed_md5_lines = meta
                    .malformed_md5_lines
                    .saturating_add(delta.malformed_md5_lines);
                meta.list_sys_exec_count = meta
                    .list_sys_exec_count
                    .saturating_add(delta.list_sys_exec_count);
            }

            let mut md5_count = 0usize;
            let mut owned_count = 0usize;
            for b in &mut md5_buckets {
                md5_count += sort_and_dedup_md5_bucket(b);
            }
            for b in &mut owner_buckets {
                owned_count += sort_and_dedup_owner_bucket(b);
            }
            owned_count = owned_count.max(md5_count);
            let db_anomalies = build_db_anomalies(&packages);

            return Ok(Self {
                usrmerge,
                packages,
                pkg_lookup,
                md5_buckets,
                owner_buckets,
                deferred_lists: None,
                conffiles,
                md5_count,
                owned_count,
                db_anomalies,
            });
        }

        // 2. Large host rootfs: read `.md5sums` into 2 contiguous arenas (avoids VFS lock
        //    contention), then fan out CPU parsing across all available cores!
        struct FileArena {
            buf: Vec<u8>,
            spans: Vec<(u32, usize, usize)>,
        }

        let io_workers = cpu_workers.min(2);
        let io_chunk = md5_jobs.len().div_ceil(io_workers);
        let arenas: Vec<FileArena> = thread::scope(|s| {
            let mut handles = Vec::with_capacity(io_workers);
            for chunk in md5_jobs.chunks(io_chunk) {
                handles.push(s.spawn(move || {
                    let mut buf = Vec::with_capacity(16 * 1024 * 1024);
                    let mut spans = Vec::with_capacity(chunk.len());
                    let mut scratch = [0u8; 32_768];
                    for job in chunk {
                        let start = buf.len();
                        let Some(mut file) = open_reg_nofollow(&job.path, 16 * 1024 * 1024) else { continue; };
                        let mut ok = true;
                        loop {
                            match file.read(&mut scratch) {
                                Ok(0) => break,
                                Ok(n) => {
                                    if let Some(slice) = scratch.get(..n) {
                                        buf.extend_from_slice(slice);
                                    }
                                }
                                Err(_) => {
                                    ok = false;
                                    break;
                                }
                            }
                        }
                        if ok {
                            spans.push((job.pkg_id, start, buf.len()));
                        } else {
                            buf.truncate(start);
                        }
                    }
                    FileArena { buf, spans }
                }));
            }
            let mut out = Vec::with_capacity(handles.len());
            for h in handles {
                if let Ok(res) = h.join() {
                    out.push(res);
                }
            }
            out
        });

        let mut flat_refs: Vec<(u32, &[u8])> = Vec::with_capacity(md5_jobs.len());
        for arena in &arenas {
            for &(pkg_id, start, end) in &arena.spans {
                if let Some(slice) = arena.buf.get(start..end) {
                    flat_refs.push((pkg_id, slice));
                }
            }
        }

        let next_parse = AtomicUsize::new(0);
        let refs_slice = flat_refs.as_slice();
        let div_ref = diversions.as_slice();

        let md5_shards: Vec<(Vec<Vec<DpkgMd5Rec>>, Vec<PackageDelta>)> = thread::scope(|s| {
            let mut handles = Vec::with_capacity(cpu_workers);
            for _ in 0..cpu_workers {
                let next_ref = &next_parse;
                handles.push(s.spawn(move || {
                    let mut local_md5: Vec<Vec<DpkgMd5Rec>> =
                        (0..BUCKET_COUNT).map(|_| Vec::new()).collect();
                    let mut local_deltas = vec![PackageDelta::default(); pkg_count];

                    loop {
                        let start = next_ref.fetch_add(16, Ordering::Relaxed);
                        if start >= refs_slice.len() {
                            break;
                        }
                        let end = (start + 16).min(refs_slice.len());
                        let Some(batch) = refs_slice.get(start..end) else {
                            break;
                        };
                        for &(pkg_id, bytes) in batch {
                            if let Some(delta) = local_deltas.get_mut(pkg_id as usize) {
                                parse_md5sums_into(
                                    bytes,
                                    pkg_id,
                                    usrmerge,
                                    div_ref,
                                    &mut local_md5,
                                    delta,
                                );
                            }
                        }
                    }

                    (local_md5, local_deltas)
                }));
            }

            let mut out = Vec::with_capacity(handles.len());
            for h in handles {
                if let Ok(res) = h.join() {
                    out.push(res);
                }
            }
            out
        });

        drop(flat_refs);
        drop(arenas);

        let mut shard_md5_buckets: Vec<Vec<Vec<DpkgMd5Rec>>> =
            Vec::with_capacity(md5_shards.len());
        for (sb, deltas) in md5_shards {
            for (meta, delta) in packages.iter_mut().zip(deltas.iter()) {
                meta.has_md5sums_file |= delta.has_md5sums_file;
                meta.md5_entry_count = meta.md5_entry_count.saturating_add(delta.md5_entry_count);
                meta.malformed_md5_lines = meta
                    .malformed_md5_lines
                    .saturating_add(delta.malformed_md5_lines);
            }
            shard_md5_buckets.push(sb);
        }

        // 3. Eagerly load `.list` ONLY for packages with missing/empty/malformed `.md5sums`
        //    (so BYP3-05 / db_anomalies are detected immediately at load time!), and defer
        //    healthy `.list` files to OnceLock on first hash-miss.
        let mut eager_list_jobs: Vec<ListJob> = Vec::new();
        let mut deferred_list_jobs: Vec<ListJob> = Vec::with_capacity(list_jobs.len());
        for job in list_jobs {
            let needs_eager = packages.get(job.pkg_id as usize).is_some_and(|m| {
                !m.has_md5sums_file || m.md5_entry_count == 0 || m.malformed_md5_lines > 0
            });
            if needs_eager {
                eager_list_jobs.push(job);
            } else {
                deferred_list_jobs.push(job);
            }
        }

        let mut owner_buckets: Vec<Vec<DpkgOwnerRec>> =
            (0..BUCKET_COUNT).map(|_| Vec::new()).collect();
        if !eager_list_jobs.is_empty() {
            let mut file_buf = Vec::with_capacity(65_536);
            let mut scratch = [0u8; 32_768];
            let mut deltas = vec![PackageDelta::default(); pkg_count];
            for job in &eager_list_jobs {
                if read_file_fast(&job.path, &mut file_buf, &mut scratch) {
                    if let Some(delta) = deltas.get_mut(job.pkg_id as usize) {
                        parse_list_into(
                            &file_buf,
                            job.pkg_id,
                            usrmerge,
                            &diversions,
                            &mut owner_buckets,
                            delta,
                        );
                    }
                }
            }
            for (meta, delta) in packages.iter_mut().zip(deltas.iter()) {
                meta.list_sys_exec_count = meta
                    .list_sys_exec_count
                    .saturating_add(delta.list_sys_exec_count);
            }
            for b in &mut owner_buckets {
                sort_and_dedup_owner_bucket(b);
            }
        }

        // 4. Parallel merge + sort + dedup of `md5_buckets`.
        let mut final_md5: Vec<Vec<DpkgMd5Rec>> = (0..BUCKET_COUNT).map(|_| Vec::new()).collect();
        let shards_ref = shard_md5_buckets.as_slice();
        let bchunk = BUCKET_COUNT.div_ceil(cpu_workers);

        let md5_count = thread::scope(|s| {
            let mut handles = Vec::with_capacity(cpu_workers);
            for (w_idx, md5_chunk) in final_md5.chunks_mut(bchunk).enumerate() {
                let base_b = w_idx * bchunk;
                handles.push(s.spawn(move || {
                    let mut m_tot = 0usize;
                    for (offset, dst_m) in md5_chunk.iter_mut().enumerate() {
                        let bidx = base_b + offset;
                        let m_len: usize = shards_ref
                            .iter()
                            .filter_map(|sh| sh.get(bidx))
                            .map(Vec::len)
                            .sum();
                        dst_m.reserve(m_len);
                        for sh in shards_ref {
                            if let Some(src) = sh.get(bidx) {
                                dst_m.extend_from_slice(src);
                            }
                        }
                        m_tot += sort_and_dedup_md5_bucket(dst_m);
                    }
                    m_tot
                }));
            }
            let mut m_tot = 0usize;
            for h in handles {
                if let Ok(mc) = h.join() {
                    m_tot += mc;
                }
            }
            m_tot
        });

        let eager_owner_cnt: usize = owner_buckets.iter().map(Vec::len).sum();
        let owned_count = md5_count.saturating_add(eager_owner_cnt);
        let db_anomalies = build_db_anomalies(&packages);
        let deferred_lists = (!deferred_list_jobs.is_empty()).then(|| DeferredListIndex {
            usrmerge,
            diversions,
            jobs: deferred_list_jobs,
            loaded: OnceLock::new(),
        });

        Ok(Self {
            usrmerge,
            packages,
            pkg_lookup,
            md5_buckets: final_md5,
            owner_buckets,
            deferred_lists,
            conffiles,
            md5_count,
            owned_count,
            db_anomalies,
        })
    }

    /// Loads the offline `dpkg` database directly from in-memory slices (zero filesystem mounts).
    ///
    /// `list_files` and `md5sums_files` accept `(name_or_pkg_key, bytes)` pairs such as
    /// `("coreutils.list", bytes)` or `("coreutils", bytes)`. Enables `usrmerge` normalization
    /// by default so `/bin` <-> `/usr/bin`, `/sbin` <-> `/usr/sbin`, `/lib` <-> `/usr/lib`, and
    /// `/lib64` <-> `/usr/lib64` resolve seamlessly.
    pub fn from_memory<'a, L, M>(
        status_bytes: &[u8],
        list_files: L,
        md5sums_files: M,
    ) -> Result<Self, ProvenanceError>
    where
        L: IntoIterator<Item = (&'a str, &'a [u8])>,
        M: IntoIterator<Item = (&'a str, &'a [u8])>,
    {
        Self::from_memory_with_options(status_bytes, list_files, md5sums_files, None, true)
    }

    /// Loads the offline `dpkg` database from in-memory slices with explicit `diversions`
    /// and `usrmerge` configuration.
    pub fn from_memory_with_options<'a, L, M>(
        status_bytes: &[u8],
        list_files: L,
        md5sums_files: M,
        diversions_bytes: Option<&[u8]>,
        usrmerge: bool,
    ) -> Result<Self, ProvenanceError>
    where
        L: IntoIterator<Item = (&'a str, &'a [u8])>,
        M: IntoIterator<Item = (&'a str, &'a [u8])>,
    {
        let diversions = diversions_bytes
            .map(|b| parse_diversions(b, usrmerge))
            .unwrap_or_default();

        let StatusParsed {
            mut packages,
            pkg_lookup,
            conffiles,
        } = parse_status(status_bytes, usrmerge, false);
        if packages.is_empty() {
            return Err(ProvenanceError::EmptyStatus);
        }

        let mut md5_buckets: Vec<Vec<DpkgMd5Rec>> =
            (0..BUCKET_COUNT).map(|_| Vec::new()).collect();
        let mut owner_buckets: Vec<Vec<DpkgOwnerRec>> =
            (0..BUCKET_COUNT).map(|_| Vec::new()).collect();
        let mut deltas = vec![PackageDelta::default(); packages.len()];

        for (name, content) in md5sums_files {
            let pkg_key = extract_pkg_key(name, ".md5sums");
            if let Some(pkg_id) = resolve_pkg_id(&pkg_lookup, pkg_key) {
                if let Some(delta) = deltas.get_mut(pkg_id as usize) {
                    parse_md5sums_into(
                        content,
                        pkg_id,
                        usrmerge,
                        &diversions,
                        &mut md5_buckets,
                        delta,
                    );
                }
            }
        }

        for (name, content) in list_files {
            let pkg_key = extract_pkg_key(name, ".list");
            if let Some(pkg_id) = resolve_pkg_id(&pkg_lookup, pkg_key) {
                if let Some(delta) = deltas.get_mut(pkg_id as usize) {
                    parse_list_into(
                        content,
                        pkg_id,
                        usrmerge,
                        &diversions,
                        &mut owner_buckets,
                        delta,
                    );
                }
            }
        }

        for (meta, delta) in packages.iter_mut().zip(deltas.iter()) {
            meta.has_md5sums_file |= delta.has_md5sums_file;
            meta.md5_entry_count = meta.md5_entry_count.saturating_add(delta.md5_entry_count);
            meta.malformed_md5_lines = meta
                .malformed_md5_lines
                .saturating_add(delta.malformed_md5_lines);
            meta.list_sys_exec_count = meta
                .list_sys_exec_count
                .saturating_add(delta.list_sys_exec_count);
        }

        let mut md5_count = 0usize;
        let mut owned_count = 0usize;
        for b in &mut md5_buckets {
            md5_count += sort_and_dedup_md5_bucket(b);
        }
        for b in &mut owner_buckets {
            owned_count += sort_and_dedup_owner_bucket(b);
        }
        owned_count = owned_count.max(md5_count);
        let db_anomalies = build_db_anomalies(&packages);

        Ok(Self {
            usrmerge,
            packages,
            pkg_lookup,
            md5_buckets,
            owner_buckets,
            deferred_lists: None,
            conffiles,
            md5_count,
            owned_count,
            db_anomalies,
        })
    }

    /// Returns whether `usrmerge` path normalization is active.
    #[must_use]
    pub const fn is_usrmerge(&self) -> bool {
        self.usrmerge
    }

    /// Returns the number of `install ok installed` packages indexed.
    #[must_use]
    pub fn installed_package_count(&self) -> usize {
        self.packages.len()
    }

    /// Returns `true` if the named package (or `pkg:arch`) is installed in the dpkg status DB.
    #[must_use]
    pub fn is_package_installed(&self, package: &str) -> bool {
        self.pkg_lookup.contains_key(package)
    }

    /// Returns the installed version string for `package`, if installed.
    #[must_use]
    pub fn package_version(&self, package: &str) -> Option<&str> {
        let &pid = self.pkg_lookup.get(package)?;
        self.packages.get(pid as usize).map(|m| m.version.as_str())
    }

    /// Returns the number of canonical paths indexed with MD5 checksums.
    #[must_use]
    pub const fn md5_entry_count(&self) -> usize {
        self.md5_count
    }

    /// Returns the number of eagerly indexed owned paths.
    #[must_use]
    pub const fn owned_path_count(&self) -> usize {
        self.owned_count
    }

    /// Returns database-level integrity anomalies (such as missing/truncated `.md5sums`).
    #[must_use]
    pub fn db_anomalies(&self) -> &[String] {
        &self.db_anomalies
    }

    /// Returns installed package names that own system executables in `.list` yet have
    /// missing, empty, or malformed/truncated `.md5sums`.
    #[must_use]
    pub fn packages_with_missing_or_truncated_md5sums(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .packages
            .iter()
            .filter(|m| {
                m.list_sys_exec_count > 0
                    && (!m.has_md5sums_file || m.md5_entry_count == 0 || m.malformed_md5_lines > 0)
            })
            .map(|m| m.name.clone())
            .collect();
        out.sort();
        out
    }

    /// Canonicalizes an arbitrary relative or absolute path according to this oracle's `usrmerge` setting.
    #[must_use]
    pub fn canonicalize_rel(&self, rel_path: &str) -> String {
        let mut buf = Vec::with_capacity(rel_path.len() + 4);
        canonicalize_rel_bytes(rel_path.as_bytes(), self.usrmerge, &mut buf);
        String::from_utf8_lossy(&buf).into_owned()
    }

    fn lookup_md5_hash(&self, h1: u64, h2: u64) -> Option<&DpkgMd5Rec> {
        let bidx = (h1 >> BUCKET_SHIFT) as usize;
        let bucket = self.md5_buckets.get(bidx)?;
        let idx = bucket
            .binary_search_by(|r| {
                if r.h1 != h1 {
                    r.h1.cmp(&h1)
                } else {
                    r.h2.cmp(&h2)
                }
            })
            .ok()?;
        bucket.get(idx)
    }

    fn lookup_owner_hash(&self, h1: u64, h2: u64) -> Option<&DpkgOwnerRec> {
        if let Some(rec) = binary_search_owner(&self.owner_buckets, h1, h2) {
            return Some(rec);
        }
        let deferred = self.deferred_lists.as_ref()?;
        let loaded = deferred.get_or_load();
        binary_search_owner(loaded, h1, h2)
    }

    fn pkg_name(&self, pkg_id: u32) -> &str {
        self.packages
            .get(pkg_id as usize)
            .map_or("", |m| m.name.as_str())
    }

    /// Looks up a relative or absolute path in the compact `dpkg` index.
    #[must_use]
    pub fn lookup(&self, rel_path: &str) -> Option<DpkgLookup> {
        let (h1, h2, _) = hash128_canon(rel_path.as_bytes(), self.usrmerge)?;
        if let Some(rec) = self.lookup_md5_hash(h1, h2) {
            return Some(DpkgLookup {
                package: self.pkg_name(rec.pkg_id).to_string(),
                expected_md5: Some(format_md5_hex(&rec.md5)),
            });
        }
        let rec = self.lookup_owner_hash(h1, h2)?;
        Some(DpkgLookup {
            package: self.pkg_name(rec.pkg_id).to_string(),
            expected_md5: None,
        })
    }

    /// Classifies `(rel_path, content_bytes)` into a `ProvenanceVerdict`.
    #[must_use]
    pub fn classify(&self, rel_path: &str, content_bytes: &[u8]) -> ProvenanceVerdict {
        self.classify_detailed(rel_path, content_bytes).verdict
    }

    /// Classifies `(rel_path, content_bytes)` and returns full diagnostic details including
    /// ELF provenance notes and all detected anomaly tags.
    #[must_use]
    pub fn classify_detailed(&self, rel_path: &str, content_bytes: &[u8]) -> ProvenanceReport {
        let mut cleaned_buf = Vec::with_capacity(rel_path.len());
        clean_rel_bytes(rel_path.as_bytes(), &mut cleaned_buf);
        let cleaned_rel = String::from_utf8_lossy(&cleaned_buf).into_owned();

        let mut canon_buf = Vec::with_capacity(rel_path.len() + 4);
        canonicalize_rel_bytes(rel_path.as_bytes(), self.usrmerge, &mut canon_buf);
        let canon_rel = String::from_utf8_lossy(&canon_buf).into_owned();

        let actual_digest = md5_digest(content_bytes);
        let actual_md5 = format_md5_hex(&actual_digest);

        let elf_opt = if content_bytes.starts_with(b"\x7fELF") {
            Some(inspect_elf_provenance(content_bytes))
        } else {
            None
        };

        let mut anomalies: Vec<String> = Vec::new();
        if let Some(elf) = &elf_opt {
            anomalies.extend(elf.anomalies.iter().cloned());
        }

        let Some((h1, h2, _)) = hash128_canon(rel_path.as_bytes(), self.usrmerge) else {
            return build_report(
                ProvenanceVerdict::Unpackaged,
                canon_rel,
                actual_md5,
                elf_opt,
                anomalies,
            );
        };

        // 1. Check .md5sums compact index.
        if let Some(rec) = self.lookup_md5_hash(h1, h2) {
            let pkg_meta = self.packages.get(rec.pkg_id as usize);
            let pkg_name = pkg_meta.map_or_else(String::new, |m| m.name.clone());
            let expected_md5 = format_md5_hex(&rec.md5);

            // Cross-check FDO .note.package version if package name matches.
            if let (Some(elf), Some(meta)) = (&elf_opt, pkg_meta) {
                if let Some(fdo) = &elf.fdo_package_note {
                    if fdo.name == meta.name
                        && !fdo.version.is_empty()
                        && !meta.version.is_empty()
                        && fdo.version != meta.version
                    {
                        anomalies.push(ANOMALY_ELF_FDO_NOTE_VERSION_MISMATCH.to_string());
                        let build_id_anomaly = derive_build_id_anomaly(elf_opt.as_ref());
                        let verdict = ProvenanceVerdict::TamperedPkg {
                            package: pkg_name,
                            expected_md5,
                            actual_md5: actual_md5.clone(),
                            build_id_anomaly,
                        };
                        return build_report(verdict, canon_rel, actual_md5, elf_opt, anomalies);
                    }
                }
            }

            if actual_digest == rec.md5 {
                let verdict = ProvenanceVerdict::VerifiedPkg {
                    package: pkg_name,
                    md5_hex: actual_md5.clone(),
                };
                return build_report(verdict, canon_rel, actual_md5, elf_opt, anomalies);
            }

            anomalies.push(ANOMALY_DPKG_MD5_MISMATCH.to_string());
            let build_id_anomaly = derive_build_id_anomaly(elf_opt.as_ref());
            let verdict = ProvenanceVerdict::TamperedPkg {
                package: pkg_name,
                expected_md5,
                actual_md5: actual_md5.clone(),
                build_id_anomaly,
            };
            return build_report(verdict, canon_rel, actual_md5, elf_opt, anomalies);
        }

        // 2. Check conffiles table from var/lib/dpkg/status.
        if let Some(cf) = self.conffiles.get(&(h1, h2)) {
            let pkg_name = self.pkg_name(cf.pkg_id).to_string();
            let expected_md5 = format_md5_hex(&cf.md5);
            if actual_digest == cf.md5 {
                let verdict = ProvenanceVerdict::VerifiedPkg {
                    package: pkg_name,
                    md5_hex: actual_md5.clone(),
                };
                return build_report(verdict, canon_rel, actual_md5, elf_opt, anomalies);
            }
            if cf.is_critical {
                anomalies.push(ANOMALY_CRITICAL_CONFFILE_MODIFIED.to_string());
                let verdict = ProvenanceVerdict::TamperedPkg {
                    package: pkg_name,
                    expected_md5,
                    actual_md5: actual_md5.clone(),
                    build_id_anomaly: None,
                };
                return build_report(verdict, canon_rel, actual_md5, elf_opt, anomalies);
            }
            return build_report(
                ProvenanceVerdict::Unpackaged,
                canon_rel,
                actual_md5,
                elf_opt,
                anomalies,
            );
        }

        // 3. Owned in .list WITHOUT a corresponding .md5sums hash!
        if let Some(rec) = self.lookup_owner_hash(h1, h2) {
            let pkg_meta = self.packages.get(rec.pkg_id as usize);
            let pkg_name = pkg_meta.map_or_else(String::new, |m| m.name.clone());
            let sys_dir = match_system_dir(&cleaned_rel).or_else(|| match_system_dir(&canon_rel));
            let allowed_gen = is_generated_allowed(&canon_rel, &cleaned_rel);
            let pkg_md5_empty_or_trunc = pkg_meta.is_some_and(|m| {
                !m.has_md5sums_file || m.md5_entry_count == 0 || m.malformed_md5_lines > 0
            });

            if (sys_dir.is_some()
                && !allowed_gen
                && is_executable_or_shlib(&cleaned_rel, content_bytes))
                || (pkg_md5_empty_or_trunc && is_executable_or_shlib(&cleaned_rel, content_bytes))
            {
                anomalies.push(ANOMALY_DPKG_MD5SUMS_MISSING_OR_TRUNCATED.to_string());
                if pkg_meta.is_some_and(|m| !m.has_md5sums_file || m.md5_entry_count == 0) {
                    anomalies.push(ANOMALY_DPKG_PKG_MD5SUMS_EMPTY_OR_ABSENT.to_string());
                }
                let verdict = ProvenanceVerdict::MissingChecksums { package: pkg_name };
                return build_report(verdict, canon_rel, actual_md5, elf_opt, anomalies);
            }
        }

        // 4. Check Ghost System Binary (unowned executable/shared-lib in system directory).
        let sys_dir = match_system_dir(&cleaned_rel).or_else(|| match_system_dir(&canon_rel));
        if let Some(system_dir) = sys_dir {
            if !is_generated_allowed(&canon_rel, &cleaned_rel)
                && is_executable_or_shlib(&cleaned_rel, content_bytes)
            {
                anomalies.push(ANOMALY_UNOWNED_SYSTEM_BINARY.to_string());
                let verdict = ProvenanceVerdict::GhostSysBin {
                    system_dir: system_dir.to_string(),
                };
                return build_report(verdict, canon_rel, actual_md5, elf_opt, anomalies);
            }
        }

        build_report(
            ProvenanceVerdict::Unpackaged,
            canon_rel,
            actual_md5,
            elf_opt,
            anomalies,
        )
    }
}

fn derive_build_id_anomaly(elf_opt: Option<&ElfProvenance>) -> Option<String> {
    let elf = elf_opt?;
    if !elf.is_elf {
        return None;
    }
    if let Some(reason) = &elf.build_id_anomaly {
        return Some(format!("{ANOMALY_ELF_FAKE_BUILD_ID}:{reason}"));
    }
    if elf.build_id.is_none() {
        return Some(ANOMALY_ELF_MISSING_BUILD_ID.to_string());
    }
    None
}

fn build_report(
    verdict: ProvenanceVerdict,
    canonical_rel_path: String,
    actual_md5: String,
    elf: Option<ElfProvenance>,
    mut anomalies: Vec<String>,
) -> ProvenanceReport {
    anomalies.sort();
    anomalies.dedup();
    let risk_level = verdict.risk_level();
    ProvenanceReport {
        verdict,
        risk_level,
        canonical_rel_path,
        actual_md5,
        elf,
        anomalies,
    }
}

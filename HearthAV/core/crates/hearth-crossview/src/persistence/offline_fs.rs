// SPDX-License-Identifier: GPL-2.0-only
//! Offline filesystem adapters (`SafeDirFs` pinned directory walker & `MemoryFs` virtual FS).

use super::*;

// -----------------------------------------------------------------------------
// SafeDirFs: #![forbid(unsafe_code)] Pinned Offline Directory Walker
// -----------------------------------------------------------------------------

pub(super) struct SafeDirFs {
    pub(super) root_abs: PathBuf,
    pub(super) usrmerge: bool,
    pub(super) security_dirs: Vec<String>,
}

impl SafeDirFs {
    pub(super) fn open(root_dir: &Path) -> Result<Self, CrossViewError> {
        let root_abs = if root_dir.is_absolute() {
            root_dir.to_path_buf()
        } else {
            std::env::current_dir()?.join(root_dir)
        };
        let meta = fs::symlink_metadata(&root_abs)?;
        if !meta.is_dir() {
            return Err(CrossViewError::PathError {
                path: root_abs,
                reason: "offline rootfs path is not a directory".to_string(),
            });
        }

        let usrmerge = ["bin", "sbin", "lib"].iter().any(|d| {
            let p = root_abs.join(d);
            if let Ok(st) = fs::symlink_metadata(&p) {
                if st.file_type().is_symlink() {
                    if let Ok(tgt) = fs::read_link(&p) {
                        let ts = tgt.to_string_lossy();
                        let trimmed = ts.trim_start_matches('/');
                        return trimmed == format!("usr/{d}")
                            || trimmed.ends_with(&format!("/usr/{d}"));
                    }
                }
            }
            false
        });

        let mut fs_obj = Self {
            root_abs,
            usrmerge,
            security_dirs: Vec::new(),
        };
        fs_obj.security_dirs = fs_obj.discover_security_dirs();
        Ok(fs_obj)
    }

    /// Resolve a target path under `self.root_abs` strictly verifying that NO intermediate
    /// directory component is a symlink (zero escapes out of rootfs).
    fn resolve_pinned_no_intermediate_symlink(
        &self,
        canon_path: &str,
        queue: Option<&mut PrioritizedFindingQueue>,
    ) -> Option<PathBuf> {
        let parts: Vec<&str> = canon_path
            .trim_matches('/')
            .split('/')
            .filter(|s| !s.is_empty() && *s != ".")
            .collect();
        if parts.contains(&"..") {
            return None;
        }
        let mut cur = self.root_abs.clone();
        let mut cur_canon = String::new();
        let mut q = queue;
        let last_idx = parts.len().saturating_sub(1);
        for (idx, part) in parts.iter().enumerate() {
            cur_canon.push('/');
            cur_canon.push_str(part);
            cur.push(part);
            let st = fs::symlink_metadata(&cur).ok()?;
            if idx < last_idx {
                if st.file_type().is_symlink() {
                    if let Some(q_ref) = q.as_deref_mut() {
                        let tgt = fs::read_link(&cur)
                            .map(|t| t.to_string_lossy().into_owned())
                            .unwrap_or_default();
                        check_symlink_escape(&cur_canon, &tgt, q_ref);
                    }
                    return None;
                }
                if !st.file_type().is_dir() {
                    return None;
                }
            }
        }
        Some(cur)
    }

    fn discover_security_dirs(&self) -> Vec<String> {
        let mut candidates = vec![
            "/usr/lib/security".to_string(),
            "/usr/lib64/security".to_string(),
            "/lib/security".to_string(),
            "/lib64/security".to_string(),
        ];
        for lib_root in ["/usr/lib", "/lib"] {
            for name in self.list_dir_names(lib_root) {
                if name.contains("-linux-") {
                    candidates.push(format!("{lib_root}/{name}/security"));
                }
            }
        }
        let mut verified = Vec::new();
        let mut seen = BTreeSet::new();
        for c in candidates {
            if seen.contains(&c) {
                continue;
            }
            if let Some(meta) = self.stat_meta(&c) {
                if meta.kind == FsEntryKind::Dir {
                    seen.insert(c.clone());
                    verified.push(c);
                }
            }
        }
        verified
    }
}

impl OfflineFs for SafeDirFs {
    fn usrmerge(&self) -> bool {
        self.usrmerge
    }

    fn security_dirs(&self) -> &[String] {
        &self.security_dirs
    }

    fn stat_meta(&self, canon_path: &str) -> Option<FsEntryMeta> {
        let host_p = self.resolve_pinned_no_intermediate_symlink(canon_path, None)?;
        let st = fs::symlink_metadata(host_p).ok()?;
        let kind = if st.file_type().is_symlink() {
            FsEntryKind::Lnk
        } else if st.file_type().is_dir() {
            FsEntryKind::Dir
        } else if st.file_type().is_file() {
            FsEntryKind::Reg
        } else {
            FsEntryKind::Other
        };
        Some(FsEntryMeta {
            kind,
            mode: st.mode(),
        })
    }

    fn read_symlink_raw(&self, canon_path: &str) -> Option<String> {
        let host_p = self.resolve_pinned_no_intermediate_symlink(canon_path, None)?;
        let st = fs::symlink_metadata(&host_p).ok()?;
        if !st.file_type().is_symlink() {
            return None;
        }
        fs::read_link(host_p)
            .ok()
            .map(|p| p.to_string_lossy().into_owned())
    }

    fn read_file(
        &self,
        canon_path: &str,
        max_bytes: usize,
        queue: &mut PrioritizedFindingQueue,
    ) -> Option<Vec<u8>> {
        let canon = canonicalize_path(canon_path, false);
        let host_p = self.resolve_pinned_no_intermediate_symlink(&canon, Some(queue))?;
        let st = fs::symlink_metadata(&host_p).ok()?;
        if st.file_type().is_symlink() {
            let tgt = fs::read_link(&host_p)
                .map(|t| t.to_string_lossy().into_owned())
                .unwrap_or_default();
            check_symlink_escape(&canon, &tgt, queue);
            return None;
        }
        if !st.file_type().is_file() {
            return None;
        }

        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&host_p)
        {
            Ok(f) => f,
            Err(exc) => {
                let mut ev = Map::new();
                ev.insert("error".to_string(), Value::String(exc.to_string()));
                queue.add_gap(
                    "PERSIST_FILE_UNREADABLE",
                    &canon,
                    format!("Unable to read persistence file {canon}: {exc}"),
                    ev,
                    None,
                );
                return None;
            }
        };

        let Ok(fst) = file.metadata() else {
            return None;
        };
        if !fst.is_file() {
            return None;
        }

        let mut buf = Vec::new();
        let limit = u64::try_from(max_bytes).unwrap_or(u64::MAX);
        if file.take(limit).read_to_end(&mut buf).is_err() {
            return None;
        }
        Some(buf)
    }

    fn iter_dir(
        &self,
        rel_dir: &str,
        recursive: bool,
        max_depth: usize,
        max_entries: usize,
        queue: &mut PrioritizedFindingQueue,
    ) -> Vec<DirItem> {
        let base_canon = canonicalize_path(rel_dir, false);
        let Some(base_host) = self.resolve_pinned_no_intermediate_symlink(&base_canon, Some(queue))
        else {
            return Vec::new();
        };
        let Ok(base_st) = fs::symlink_metadata(&base_host) else {
            return Vec::new();
        };
        if !base_st.is_dir() {
            return Vec::new();
        }

        let mut results: Vec<DirItem> = Vec::new();
        let mut stack: Vec<(PathBuf, String, usize)> = vec![(base_host, base_canon, 0)];
        let mut seen = 0usize;

        while let Some((cur_host, cur_canon, depth)) = stack.pop() {
            if depth > max_depth {
                queue.add_gap(
                    "PERSIST_DIR_DEPTH_EXCEEDED",
                    &cur_canon,
                    format!("Directory depth exceeded {max_depth}"),
                    Map::new(),
                    None,
                );
                continue;
            }

            let Ok(rd) = fs::read_dir(&cur_host) else {
                continue;
            };
            let mut entries: Vec<(Vec<u8>, PathBuf)> = rd
                .filter_map(Result::ok)
                .map(|e| (e.file_name().as_bytes().to_vec(), e.path()))
                .collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));

            for (raw_name, child_host) in entries {
                if seen >= max_entries {
                    queue.add_gap(
                        "PERSIST_DIR_ENTRY_CAP",
                        &cur_canon,
                        format!("Directory entry cap {max_entries} reached"),
                        Map::new(),
                        None,
                    );
                    break;
                }
                seen = seen.saturating_add(1);

                let hygiene = sanitize_bytes_path(&raw_name);
                let child_canon = if cur_canon == "/" {
                    format!("/{}", hygiene.text)
                } else {
                    format!("{cur_canon}/{}", hygiene.text)
                };

                if is_esp_random_seed_path(&child_canon) {
                    continue;
                }

                if hygiene.control_escaped || std::str::from_utf8(&raw_name).is_err() {
                    let mut ev = Map::new();
                    ev.insert("raw_hex".to_string(), Value::String(hygiene.raw_hex.clone()));
                    ev.insert("sanitized".to_string(), Value::String(child_canon.clone()));
                    queue.add("FILENAME_CONTROL_OR_NONUTF8_DETECTED", SeverityTier::HighRisk, "filename_hygiene", &child_canon,
                        format!("Control character or non-UTF-8 byte in filename under {cur_canon}"), ev, &[], None);
                }
                if hygiene.bidi_detected {
                    let mut ev = Map::new();
                    ev.insert("raw_hex".to_string(), Value::String(hygiene.raw_hex));
                    ev.insert("sanitized".to_string(), Value::String(child_canon.clone()));
                    ev.insert(
                        "bidi_codepoints".to_string(),
                        Value::Array(
                            hygiene
                                .bidi_codepoints
                                .into_iter()
                                .map(Value::String)
                                .collect(),
                        ),
                    );
                    queue.add(
                        "FILENAME_BIDI_OVERRIDE_DETECTED",
                        SeverityTier::HighRisk,
                        "filename_hygiene",
                        &child_canon,
                        format!("Unicode Bidi override character detected in filename under {cur_canon}"),
                        ev,
                        &[],
                        None,
                    );
                }

                let Ok(st) = fs::symlink_metadata(&child_host) else {
                    continue;
                };

                if st.file_type().is_symlink() {
                    let tgt = fs::read_link(&child_host)
                        .map(|t| t.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    if !check_symlink_escape(&child_canon, &tgt, queue) {
                        self.resolve_symlink_pinned(&child_canon, 8, queue);
                    }
                    results.push(DirItem {
                        path: child_canon,
                        kind: FsEntryKind::Lnk,
                        symlink_target: Some(tgt),
                    });
                } else if st.file_type().is_dir() {
                    results.push(DirItem {
                        path: child_canon.clone(),
                        kind: FsEntryKind::Dir,
                        symlink_target: None,
                    });
                    if recursive && depth < max_depth {
                        stack.push((child_host, child_canon, depth.saturating_add(1)));
                    }
                } else if st.file_type().is_file() {
                    results.push(DirItem {
                        path: child_canon,
                        kind: FsEntryKind::Reg,
                        symlink_target: None,
                    });
                } else {
                    results.push(DirItem {
                        path: child_canon,
                        kind: FsEntryKind::Other,
                        symlink_target: None,
                    });
                }
            }
        }

        results.sort_by(|a, b| a.path.cmp(&b.path));
        results
    }

    fn list_dir_names(&self, dir: &str) -> Vec<String> {
        let canon = canonicalize_path(dir, false);
        let Some(host_p) = self.resolve_pinned_no_intermediate_symlink(&canon, None) else {
            return Vec::new();
        };
        let Ok(rd) = fs::read_dir(host_p) else {
            return Vec::new();
        };
        let mut names: Vec<String> = rd
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }
}

// -----------------------------------------------------------------------------
// MemoryFs: Zero-Mount In-Memory Virtual Filesystem (for hearthboot-guardian)
// -----------------------------------------------------------------------------

pub(super) struct MemoryFs<'a> {
    pub(super) files: BTreeMap<String, &'a [u8]>,
    pub(super) symlinks: BTreeMap<String, String>,
    pub(super) raw_names_by_canon: BTreeMap<String, String>,
    pub(super) dirs: BTreeSet<String>,
    pub(super) modes: BTreeMap<String, u32>,
    pub(super) usrmerge: bool,
    pub(super) security_dirs: Vec<String>,
}

impl<'a> MemoryFs<'a> {
    pub(super) fn new(
        files_in: &'a BTreeMap<String, Vec<u8>>,
        symlinks_in: &BTreeMap<String, String>,
        modes_in: Option<&BTreeMap<String, u32>>,
    ) -> Self {
        let mut files = BTreeMap::new();
        let mut symlinks = BTreeMap::new();
        let mut raw_names_by_canon = BTreeMap::new();
        let mut dirs = BTreeSet::new();
        dirs.insert("/".to_string());

        let add_parents = |p: &str, dir_set: &mut BTreeSet<String>| {
            let mut cur = posix_dirname(p);
            loop {
                dir_set.insert(cur.clone());
                if cur == "/" {
                    break;
                }
                cur = posix_dirname(&cur);
            }
        };

        for (raw_p, data) in files_in {
            let clean = canonicalize_path(raw_p, false);
            raw_names_by_canon.insert(clean.clone(), raw_p.clone());
            add_parents(&clean, &mut dirs);
            files.insert(clean, data.as_slice());
        }

        for (raw_p, tgt) in symlinks_in {
            let clean = canonicalize_path(raw_p, false);
            raw_names_by_canon.insert(clean.clone(), raw_p.clone());
            add_parents(&clean, &mut dirs);
            symlinks.insert(clean, tgt.clone());
        }

        let mut modes = BTreeMap::new();
        if let Some(m_in) = modes_in {
            for (k, &v) in m_in {
                modes.insert(canonicalize_path(k, false), v);
            }
        }

        let usrmerge = ["/bin", "/sbin", "/lib"].iter().any(|d| {
            symlinks.get(*d).is_some_and(|tgt| {
                let t = tgt.trim_start_matches('/');
                let name = d.trim_start_matches('/');
                t == format!("usr/{name}") || t.ends_with(&format!("/usr/{name}"))
            })
        });

        let mut mem = Self {
            files,
            symlinks,
            raw_names_by_canon,
            dirs,
            modes,
            usrmerge,
            security_dirs: Vec::new(),
        };
        mem.security_dirs = mem.discover_security_dirs();
        mem
    }

    fn discover_security_dirs(&self) -> Vec<String> {
        let mut candidates = vec![
            "/usr/lib/security".to_string(),
            "/usr/lib64/security".to_string(),
            "/lib/security".to_string(),
            "/lib64/security".to_string(),
        ];
        for lib_root in ["/usr/lib", "/lib"] {
            for name in self.list_dir_names(lib_root) {
                if name.contains("-linux-") {
                    candidates.push(format!("{lib_root}/{name}/security"));
                }
            }
        }
        let mut verified = Vec::new();
        let mut seen = BTreeSet::new();
        for c in candidates {
            if !seen.contains(&c) && self.dirs.contains(&c) {
                seen.insert(c.clone());
                verified.push(c);
            }
        }
        verified
    }
}

impl OfflineFs for MemoryFs<'_> {
    fn usrmerge(&self) -> bool {
        self.usrmerge
    }

    fn security_dirs(&self) -> &[String] {
        &self.security_dirs
    }

    fn stat_meta(&self, canon_path: &str) -> Option<FsEntryMeta> {
        let p = canonicalize_path(canon_path, false);
        if self.symlinks.contains_key(&p) {
            let mode = self.modes.get(&p).copied().unwrap_or(0o120_777);
            return Some(FsEntryMeta {
                kind: FsEntryKind::Lnk,
                mode,
            });
        }
        if self.files.contains_key(&p) {
            let mode = self.modes.get(&p).copied().unwrap_or(0o100_644);
            return Some(FsEntryMeta {
                kind: FsEntryKind::Reg,
                mode,
            });
        }
        if self.dirs.contains(&p) {
            let mode = self.modes.get(&p).copied().unwrap_or(0o040_755);
            return Some(FsEntryMeta {
                kind: FsEntryKind::Dir,
                mode,
            });
        }
        None
    }

    fn read_symlink_raw(&self, canon_path: &str) -> Option<String> {
        let p = canonicalize_path(canon_path, false);
        self.symlinks.get(&p).cloned()
    }

    fn read_file(
        &self,
        canon_path: &str,
        max_bytes: usize,
        queue: &mut PrioritizedFindingQueue,
    ) -> Option<Vec<u8>> {
        let p = canonicalize_path(canon_path, false);
        if let Some(tgt) = self.symlinks.get(&p) {
            check_symlink_escape(&p, tgt, queue);
            return None;
        }
        let data = self.files.get(&p)?;
        let take = data.len().min(max_bytes);
        Some(data.get(..take).unwrap_or_default().to_vec())
    }

    fn iter_dir(
        &self,
        rel_dir: &str,
        recursive: bool,
        max_depth: usize,
        max_entries: usize,
        queue: &mut PrioritizedFindingQueue,
    ) -> Vec<DirItem> {
        let base = canonicalize_path(rel_dir, false);
        if !self.dirs.contains(&base) {
            return Vec::new();
        }
        let prefix = if base == "/" {
            "/".to_string()
        } else {
            format!("{base}/")
        };

        let mut results: Vec<DirItem> = Vec::new();
        let mut seen = 0usize;

        let depth_of = |p: &str| -> Option<usize> {
            let rest = p.strip_prefix(&prefix)?;
            if rest.is_empty() {
                return None;
            }
            let slash_cnt = rest.bytes().filter(|&b| b == b'/').count();
            if !recursive && slash_cnt > 0 {
                return None;
            }
            if slash_cnt > max_depth {
                return None;
            }
            Some(slash_cnt)
        };

        let check_hygiene = |p: &str, q: &mut PrioritizedFindingQueue| -> String {
            let raw_orig = self
                .raw_names_by_canon
                .get(p)
                .map_or(p, String::as_str);
            let h = sanitize_bytes_path(raw_orig.as_bytes());
            if h.bidi_detected {
                let mut ev = Map::new();
                ev.insert("raw_hex".to_string(), Value::String(h.raw_hex));
                ev.insert("sanitized".to_string(), Value::String(h.text.clone()));
                q.add(
                    "FILENAME_BIDI_OVERRIDE_DETECTED",
                    SeverityTier::HighRisk,
                    "filename_hygiene",
                    &h.text,
                    format!("Unicode Bidi override character detected in filename under {base}"),
                    ev,
                    &[],
                    None,
                );
            }
            h.text
        };

        for d in &self.dirs {
            if seen >= max_entries {
                break;
            }
            if depth_of(d).is_some() && !is_esp_random_seed_path(d) {
                seen = seen.saturating_add(1);
                results.push(DirItem {
                    path: d.clone(),
                    kind: FsEntryKind::Dir,
                    symlink_target: None,
                });
            }
        }

        for p in self.files.keys() {
            if seen >= max_entries {
                break;
            }
            if depth_of(p).is_some() && !is_esp_random_seed_path(p) {
                seen = seen.saturating_add(1);
                let safe_p = check_hygiene(p, queue);
                results.push(DirItem {
                    path: safe_p,
                    kind: FsEntryKind::Reg,
                    symlink_target: None,
                });
            }
        }

        for (p, tgt) in &self.symlinks {
            if seen >= max_entries {
                break;
            }
            if depth_of(p).is_some() && !is_esp_random_seed_path(p) {
                seen = seen.saturating_add(1);
                let safe_p = check_hygiene(p, queue);
                if !check_symlink_escape(&safe_p, tgt, queue) {
                    self.resolve_symlink_pinned(p, 8, queue);
                }
                results.push(DirItem {
                    path: safe_p,
                    kind: FsEntryKind::Lnk,
                    symlink_target: Some(tgt.clone()),
                });
            }
        }

        results.sort_by(|a, b| a.path.cmp(&b.path));
        results
    }

    fn list_dir_names(&self, dir: &str) -> Vec<String> {
        let base = canonicalize_path(dir, false);
        let prefix = if base == "/" {
            "/".to_string()
        } else {
            format!("{base}/")
        };
        let mut names = BTreeSet::new();
        for p in self
            .dirs
            .iter()
            .chain(self.files.keys())
            .chain(self.symlinks.keys())
        {
            if let Some(rest) = p.strip_prefix(&prefix) {
                if let Some(first) = rest.split('/').next() {
                    if !first.is_empty() {
                        names.insert(first.to_string());
                    }
                }
            }
        }
        names.into_iter().collect()
    }
}


// SPDX-License-Identifier: GPL-2.0-only
//! Individual Linux persistence vector auditors (generic over `OfflineFs`).

use super::*;

// =============================================================================
// Individual Persistence Vector Auditors (Generic over OfflineFs!)
// =============================================================================

pub(super) fn audit_decoy_boot_shadowing(
    fs: &dyn OfflineFs,
    queue: &mut PrioritizedFindingQueue,
    separate_boot_dir: Option<&Path>,
    boot_overlay_present: bool,
) -> BootShadowAudit {
    let mut fstab_has_separate_boot = false;
    let mut fstab_boot_spec: Option<String> = None;
    let mut fstab_has_efi = false;

    if let Some(raw) = fs.read_file("/etc/fstab", DEFAULT_READ_LIMIT, queue) {
        let text = String::from_utf8_lossy(&raw);
        for line in text.lines() {
            let s = line.trim();
            if s.is_empty() || s.starts_with('#') {
                continue;
            }
            let cols: Vec<&str> = s.split_whitespace().collect();
            if let (Some(&spec), Some(&mp)) = (cols.first(), cols.get(1)) {
                if mp == "/boot" {
                    fstab_has_separate_boot = true;
                    fstab_boot_spec = Some(spec.to_string());
                } else if mp == "/boot/efi" {
                    fstab_has_efi = true;
                }
            }
        }
    }

    let underlying_boot_files: Vec<String> = fs
        .iter_dir("/boot", true, 4, 10_000, queue)
        .into_iter()
        .filter(|it| {
            matches!(it.kind, FsEntryKind::Reg | FsEntryKind::Lnk)
                && !is_esp_random_seed_path(&it.path)
                && !it.path.starts_with("/boot/efi/")
        })
        .map(|it| it.path)
        .collect();

    let mut separate_boot_files: Vec<String> = Vec::new();
    if let Some(sep_dir) = separate_boot_dir {
        if let Ok(boot_fs) = SafeDirFs::open(sep_dir) {
            separate_boot_files = boot_fs
                .iter_dir("/", true, 4, 10_000, queue)
                .into_iter()
                .filter(|it| {
                    matches!(it.kind, FsEntryKind::Reg | FsEntryKind::Lnk)
                        && !is_esp_random_seed_path(&it.path)
                })
                .map(|it| format!("/boot{}", it.path))
                .collect();
        }
    }

    let shadowed = (fstab_has_separate_boot
        || separate_boot_dir.is_some()
        || boot_overlay_present)
        && !underlying_boot_files.is_empty();

    if shadowed {
        let mut ev = Map::new();
        ev.insert(
            "fstab_has_separate_boot".to_string(),
            Value::Bool(fstab_has_separate_boot),
        );
        ev.insert(
            "fstab_boot_spec".to_string(),
            fstab_boot_spec.map_or(Value::Null, Value::String),
        );
        ev.insert(
            "underlying_rootfs_boot_files".to_string(),
            Value::Array(
                underlying_boot_files
                    .iter()
                    .take(32)
                    .cloned()
                    .map(Value::String)
                    .collect(),
            ),
        );
        ev.insert(
            "separate_boot_files_count".to_string(),
            Value::from(separate_boot_files.len()),
        );
        queue.add(
            "OFFLINE_DECOY_BOOT_SHADOWING",
            SeverityTier::CriticalCompromise,
            "boot_chain",
            "/boot",
            format!(
                "Decoy /boot mountpoint shadowing detected: rootfs /boot contains {} hidden file(s) underneath separate /boot mount",
                underlying_boot_files.len()
            ),
            ev,
            &["D1-09A", "O-03"],
            None,
        );
    }

    let underlying_efi_files: Vec<String> = fs
        .iter_dir("/boot/efi", true, 4, 10_000, queue)
        .into_iter()
        .filter(|it| {
            matches!(it.kind, FsEntryKind::Reg | FsEntryKind::Lnk)
                && !is_esp_random_seed_path(&it.path)
        })
        .map(|it| it.path)
        .collect();

    if fstab_has_efi && !underlying_efi_files.is_empty() {
        let mut ev = Map::new();
        ev.insert(
            "underlying_efi_files".to_string(),
            Value::Array(
                underlying_efi_files
                    .iter()
                    .take(32)
                    .cloned()
                    .map(Value::String)
                    .collect(),
            ),
        );
        queue.add(
            "OFFLINE_DECOY_ESP_SHADOWING",
            SeverityTier::HighRisk,
            "boot_chain",
            "/boot/efi",
            format!(
                "Hidden files ({}) found on rootfs under /boot/efi mountpoint",
                underlying_efi_files.len()
            ),
            ev,
            &["O-03"],
            None,
        );
    }

    BootShadowAudit {
        fstab_has_separate_boot,
        underlying_boot_files_count: underlying_boot_files.len(),
        separate_boot_files_count: separate_boot_files.len(),
        decoy_boot_shadowing_detected: shadowed,
    }
}

pub(super) fn audit_ld_so_preload(
    fs: &dyn OfflineFs,
    queue: &mut PrioritizedFindingQueue,
    v_pkg: Option<PkgSource<'_>>,
    nodes: &mut Vec<PersistenceNode>,
    total_seen: &mut usize,
    refs: &mut BTreeSet<String>,
) {
    let Some(raw) = fs.read_file("/etc/ld.so.preload", DEFAULT_READ_LIMIT, queue) else {
        return;
    };
    let text = String::from_utf8_lossy(&raw);
    for line in text.lines() {
        let lib_path = line.trim();
        if lib_path.is_empty() || lib_path.starts_with('#') {
            continue;
        }
        let owned = is_pkg_owned(lib_path, v_pkg, fs.usrmerge());
        record_ref_binary(refs, lib_path);
        let mut details = Map::new();
        details.insert("target".to_string(), Value::String(lib_path.to_string()));
        details.insert("pkg_owned".to_string(), owned.map_or(Value::Null, Value::Bool));
        push_node(nodes, total_seen, "ld_so_preload", "/etc/ld.so.preload", details);

        let mut ev = Map::new();
        ev.insert("library".to_string(), Value::String(lib_path.to_string()));
        ev.insert("pkg_owned".to_string(), owned.map_or(Value::Null, Value::Bool));
        queue.add(
            "PERSIST_LD_SO_PRELOAD",
            SeverityTier::CriticalCompromise,
            "persistence",
            "/etc/ld.so.preload",
            format!("Active /etc/ld.so.preload entry injects shared library '{lib_path}' into every dynamic binary"),
            ev,
            &["PERSISTENCE_LD_SO_PRELOAD"],
            None,
        );
    }
}

pub(super) fn audit_environment(
    fs: &dyn OfflineFs,
    queue: &mut PrioritizedFindingQueue,
    nodes: &mut Vec<PersistenceNode>,
    total_seen: &mut usize,
) {
    const DANGEROUS_VARS: [&str; 7] = [
        "LD_PRELOAD",
        "LD_AUDIT",
        "LD_LIBRARY_PATH",
        "PYTHONPATH",
        "BASH_ENV",
        "PROMPT_COMMAND",
        "ENV",
    ];
    let mut targets = vec!["/etc/environment".to_string()];
    for it in fs.iter_dir("/etc/environment.d", false, 8, 10_000, queue) {
        if it.kind == FsEntryKind::Reg {
            targets.push(it.path);
        }
    }
    let exp_re = rules().env_export_prefix.as_ref();
    for tpath in targets {
        let Some(raw) = fs.read_file(&tpath, DEFAULT_READ_LIMIT, queue) else {
            continue;
        };
        let text = String::from_utf8_lossy(&raw);
        for line in text.lines() {
            let s = line.trim();
            if s.is_empty() || s.starts_with('#') {
                continue;
            }
            let s_clean = exp_re.map_or(s, |re| {
                if let Some(m) = re.find(s) {
                    s.get(m.end()..).unwrap_or(s)
                } else {
                    s
                }
            });
            if let Some((k_raw, v_raw)) = s_clean.split_once('=') {
                let k = k_raw.trim();
                if DANGEROUS_VARS.contains(&k) {
                    let sev = if k == "LD_PRELOAD" || k == "LD_AUDIT" {
                        SeverityTier::CriticalCompromise
                    } else {
                        SeverityTier::HighRisk
                    };
                    let mut details = Map::new();
                    details.insert("var".to_string(), Value::String(k.to_string()));
                    details.insert("value".to_string(), Value::String(v_raw.trim().to_string()));
                    push_node(nodes, total_seen, "environment", &tpath, details);

                    let mut ev = Map::new();
                    ev.insert("variable".to_string(), Value::String(k.to_string()));
                    let snippet: String = s.chars().take(240).collect();
                    ev.insert("line".to_string(), Value::String(snippet));
                    queue.add(
                        "PERSIST_ENVIRONMENT_INJECTION",
                        sev,
                        "persistence",
                        &tpath,
                        format!("Dangerous environment variable injection '{k}' in {tpath}"),
                        ev,
                        &[],
                        None,
                    );
                }
            }
        }
    }
}

pub(super) fn audit_sudoers(
    fs: &dyn OfflineFs,
    queue: &mut PrioritizedFindingQueue,
    nodes: &mut Vec<PersistenceNode>,
    total_seen: &mut usize,
) {
    let mut targets = vec!["/etc/sudoers".to_string()];
    for it in fs.iter_dir("/etc/sudoers.d", false, 8, 10_000, queue) {
        if it.kind == FsEntryKind::Reg && posix_basename(&it.path) != "README" {
            targets.push(it.path);
        }
    }
    let r = rules();
    for spath in targets {
        let Some(raw) = fs.read_file(&spath, DEFAULT_READ_LIMIT, queue) else {
            continue;
        };
        let text = String::from_utf8_lossy(&raw);
        for line in text.lines() {
            let s = line.trim();
            if s.is_empty() {
                continue;
            }
            if s.starts_with("#includedir ")
                || s.starts_with("@includedir ")
                || s.starts_with("#include ")
                || s.starts_with("@include ")
            {
                let inc_target = s
                    .split_once(char::is_whitespace)
                    .map(|(_, rest)| rest.trim())
                    .unwrap_or("");
                if !inc_target.starts_with("/etc/sudoers.d") || inc_target.split('/').any(|c| c == "..") {
                    let mut details = Map::new();
                    details.insert("directive".to_string(), Value::String(s.to_string()));
                    push_node(nodes, total_seen, "sudoers", &spath, details);
                    let mut ev = Map::new();
                    let snippet: String = s.chars().take(240).collect();
                    ev.insert("line".to_string(), Value::String(snippet));
                    queue.add(
                        "PERSIST_SUDOERS_UNTRUSTED_INCLUDE",
                        SeverityTier::CriticalCompromise,
                        "persistence",
                        &spath,
                        format!("Sudoers includes untrusted external path '{inc_target}'"),
                        ev,
                        &[],
                        None,
                    );
                }
                continue;
            }
            if s.starts_with('#') {
                continue;
            }
            if r.sudoers_env_keep.as_ref().is_some_and(|re| re.is_match(s)) {
                let mut details = Map::new();
                details.insert("directive".to_string(), Value::String(s.to_string()));
                push_node(nodes, total_seen, "sudoers", &spath, details);
                let mut ev = Map::new();
                let snippet: String = s.chars().take(240).collect();
                ev.insert("line".to_string(), Value::String(snippet));
                queue.add(
                    "PERSIST_SUDOERS_ENV_KEEP_HIJACK",
                    SeverityTier::CriticalCompromise,
                    "persistence",
                    &spath,
                    format!("Sudoers preserves dangerous loader env var in {spath}"),
                    ev,
                    &[],
                    None,
                );
            } else if r
                .sudoers_nopasswd_all
                .as_ref()
                .is_some_and(|re| re.is_match(s))
            {
                let principal = s.split_whitespace().next().unwrap_or("unknown");
                let mut details = Map::new();
                details.insert("principal".to_string(), Value::String(principal.to_string()));
                details.insert("rule".to_string(), Value::String(s.to_string()));
                push_node(nodes, total_seen, "sudoers", &spath, details);

                let mut ev = Map::new();
                ev.insert("principal".to_string(), Value::String(principal.to_string()));
                let snippet: String = s.chars().take(240).collect();
                ev.insert("line".to_string(), Value::String(snippet));
                queue.add(
                    "PERSIST_SUDOERS_NOPASSWD_ALL",
                    SeverityTier::HighRisk,
                    "persistence",
                    &spath,
                    format!("Passwordless full root sudo rule (NOPASSWD: ALL) for '{principal}' in {spath}"),
                    ev,
                    &["PERSISTENCE_SUDOERS_NOPASSWD"],
                    None,
                );
            } else {
                for (label, snippet) in match_suspicious_commands(s) {
                    let mut details = Map::new();
                    details.insert("rule".to_string(), Value::String(snippet.clone()));
                    push_node(nodes, total_seen, "sudoers", &spath, details);
                    let mut ev = Map::new();
                    ev.insert("pattern".to_string(), Value::String(label.to_string()));
                    ev.insert("line".to_string(), Value::String(snippet));
                    queue.add(
                        "PERSIST_SUDOERS_SUSPICIOUS_RULE",
                        SeverityTier::HighRisk,
                        "persistence",
                        &spath,
                        format!("Suspicious sudoers command rule ({label}) in {spath}"),
                        ev,
                        &[],
                        None,
                    );
                }
            }
        }
    }
}

pub(super) fn audit_pam(
    fs: &dyn OfflineFs,
    queue: &mut PrioritizedFindingQueue,
    v_pkg: Option<PkgSource<'_>>,
    nodes: &mut Vec<PersistenceNode>,
    total_seen: &mut usize,
    refs: &mut BTreeSet<String>,
) {
    let r = rules();
    let Some(pam_re) = r.pam_line.as_ref() else {
        return;
    };
    for it in fs.iter_dir("/etc/pam.d", false, 8, 10_000, queue) {
        if it.kind != FsEntryKind::Reg {
            continue;
        }
        let Some(raw) = fs.read_file(&it.path, DEFAULT_READ_LIMIT, queue) else {
            continue;
        };
        let text = String::from_utf8_lossy(&raw);
        for line in text.lines() {
            let s = line.trim();
            if s.is_empty() || s.starts_with('#') || s.starts_with("@include") {
                continue;
            }
            let s_norm = s.trim_start_matches('-');
            let Some(caps) = pam_re.captures(s_norm) else {
                continue;
            };
            let mod_token = caps.get(2).map_or("", |m| m.as_str());
            let args_str = caps.get(3).map_or("", |m| m.as_str()).trim();
            if !mod_token.ends_with(".so") {
                continue;
            }

            let resolved = fs.pam_module_exists_in_trusted_dirs(mod_token);
            if let Some(ref res_path) = resolved {
                record_ref_binary(refs, res_path);
            } else if mod_token.starts_with('/') {
                record_ref_binary(refs, mod_token);
            }

            let mut details = Map::new();
            details.insert("module".to_string(), Value::String(mod_token.to_string()));
            details.insert(
                "resolved".to_string(),
                resolved.clone().map_or(Value::Null, Value::String),
            );
            push_node(nodes, total_seen, "pam", &it.path, details);

            let trusted_dirs_json = Value::Array(
                fs.security_dirs()
                    .iter()
                    .cloned()
                    .map(Value::String)
                    .collect(),
            );

            if mod_token.starts_with('/') && resolved.is_none() {
                let mut ev = Map::new();
                ev.insert("module".to_string(), Value::String(mod_token.to_string()));
                ev.insert("trusted_dirs".to_string(), trusted_dirs_json);
                let snippet: String = s.chars().take(240).collect();
                ev.insert("line".to_string(), Value::String(snippet));
                queue.add(
                    "PERSIST_PAM_UNTRUSTED_MODULE",
                    SeverityTier::CriticalCompromise,
                    "persistence",
                    &it.path,
                    format!(
                        "PAM config {} loads module outside trusted multi-arch security dirs: {mod_token}",
                        it.path
                    ),
                    ev,
                    &[],
                    None,
                );
            } else if resolved.is_none() && !fs.security_dirs().is_empty() {
                if !s.starts_with('-') {
                    let mut ev = Map::new();
                    ev.insert("module".to_string(), Value::String(mod_token.to_string()));
                    ev.insert("trusted_dirs".to_string(), trusted_dirs_json);
                    queue.add(
                        "PERSIST_PAM_MISSING_MODULE",
                        SeverityTier::MediumSuspicious,
                        "persistence",
                        &it.path,
                        format!(
                            "PAM module '{mod_token}' referenced in {} not found in security dirs",
                            it.path
                        ),
                        ev,
                        &[],
                        None,
                    );
                }
            } else if let Some(res_path) = resolved {
                let owned = is_pkg_owned(&res_path, v_pkg, fs.usrmerge());
                if owned == Some(false) {
                    let mut ev = Map::new();
                    ev.insert("pam_config".to_string(), Value::String(it.path.clone()));
                    ev.insert("module_path".to_string(), Value::String(res_path.clone()));
                    queue.add(
                        "PERSIST_PAM_UNOWNED_MODULE",
                        SeverityTier::CriticalCompromise,
                        "persistence",
                        &res_path,
                        format!(
                            "PAM module {res_path} referenced by {} is NOT owned by any OS package",
                            it.path
                        ),
                        ev,
                        &["PERSISTENCE_PAM_UNOWNED_MODULE"],
                        None,
                    );
                }
            }

            if posix_basename(mod_token) == "pam_exec.so" {
                let hits = match_suspicious_commands(args_str);
                let exec_target = r
                    .pam_exec_target
                    .as_ref()
                    .and_then(|re| re.captures(args_str))
                    .and_then(|c| c.get(1))
                    .map_or("", |m| m.as_str());
                if !exec_target.is_empty() {
                    record_ref_binary(refs, exec_target);
                }
                let untrusted_target = !exec_target.is_empty()
                    && !exec_target.starts_with("/usr/sbin/")
                    && !exec_target.starts_with("/usr/lib/")
                    && !exec_target.starts_with("/usr/libexec/");
                if !hits.is_empty() || untrusted_target {
                    let mut ev = Map::new();
                    ev.insert("module".to_string(), Value::String(mod_token.to_string()));
                    let a_snip: String = args_str.chars().take(240).collect();
                    ev.insert("args".to_string(), Value::String(a_snip));
                    ev.insert("target".to_string(), Value::String(exec_target.to_string()));
                    let s_snip: String = args_str.chars().take(160).collect();
                    queue.add(
                        "PERSIST_PAM_EXEC_HOOK",
                        SeverityTier::CriticalCompromise,
                        "persistence",
                        &it.path,
                        format!("Suspicious pam_exec.so command hook in {}: {s_snip}", it.path),
                        ev,
                        &[],
                        None,
                    );
                }
            }
        }
    }
}

pub(super) fn audit_nsswitch(
    fs: &dyn OfflineFs,
    queue: &mut PrioritizedFindingQueue,
    nodes: &mut Vec<PersistenceNode>,
    total_seen: &mut usize,
) {
    let Some(raw) = fs.read_file("/etc/nsswitch.conf", DEFAULT_READ_LIMIT, queue) else {
        return;
    };
    let br_re = rules().nss_brackets.as_ref();
    let text = String::from_utf8_lossy(&raw);
    for line in text.lines() {
        let s = line.trim();
        if s.is_empty() || s.starts_with('#') {
            continue;
        }
        let Some((db_raw, rest)) = s.split_once(':') else {
            continue;
        };
        let db = db_raw.trim();
        let cleaned = br_re.map_or_else(
            || rest.to_string(),
            |re| re.replace_all(rest, " ").into_owned(),
        );
        for module in cleaned.split_whitespace() {
            if !STANDARD_NSS_MODULES.contains(&module) {
                let mut details = Map::new();
                details.insert("db".to_string(), Value::String(db.to_string()));
                details.insert("module".to_string(), Value::String(module.to_string()));
                push_node(nodes, total_seen, "nsswitch", "/etc/nsswitch.conf", details);

                let mut ev = Map::new();
                ev.insert("database".to_string(), Value::String(db.to_string()));
                ev.insert("module".to_string(), Value::String(module.to_string()));
                let snippet: String = s.chars().take(240).collect();
                ev.insert("line".to_string(), Value::String(snippet));
                queue.add(
                    "PERSIST_NSSWITCH_ROGUE_MODULE",
                    SeverityTier::HighRisk,
                    "persistence",
                    "/etc/nsswitch.conf",
                    format!("Non-standard NSS module '{module}' configured for database '{db}'"),
                    ev,
                    &["PERSISTENCE_NSSWITCH_ROGUE_MODULE"],
                    None,
                );
            }
        }
    }
}

pub(super) fn audit_sshd_config(
    fs: &dyn OfflineFs,
    queue: &mut PrioritizedFindingQueue,
    nodes: &mut Vec<PersistenceNode>,
    total_seen: &mut usize,
    refs: &mut BTreeSet<String>,
) {
    let mut queue_paths: VecDeque<(String, usize)> = VecDeque::new();
    queue_paths.push_back(("/etc/ssh/sshd_config".to_string(), 0));
    for it in fs.iter_dir("/etc/ssh/sshd_config.d", false, 8, 10_000, queue) {
        if it.kind == FsEntryKind::Reg {
            queue_paths.push_back((it.path, 0));
        }
    }

    let mut visited: BTreeSet<String> = BTreeSet::new();
    while let Some((spath, depth)) = queue_paths.pop_front() {
        if visited.contains(&spath) || depth > 4 {
            continue;
        }
        visited.insert(spath.clone());

        let Some(raw) = fs.read_file(&spath, DEFAULT_READ_LIMIT, queue) else {
            continue;
        };
        let text = String::from_utf8_lossy(&raw);
        for line in text.lines() {
            let s = line.trim();
            if s.is_empty() || s.starts_with('#') {
                continue;
            }
            let Some((k_raw, v_raw)) = s.split_once(char::is_whitespace) else {
                continue;
            };
            let key = k_raw.to_ascii_lowercase();
            let val = v_raw.trim();

            if key == "include" {
                for pattern in val.split_whitespace() {
                    let pat_joined = if pattern.starts_with('/') {
                        pattern.to_string()
                    } else {
                        format!("/etc/ssh/{pattern}")
                    };
                    let pat_norm = canonicalize_path(&pat_joined, false);
                    let base_pat = posix_basename(&pat_norm);
                    let is_standard_dropin = pat_norm.starts_with("/etc/ssh/sshd_config.d/")
                        && !base_pat.starts_with('.');
                    let is_hidden_or_untrusted =
                        pat_norm.contains("/.") || base_pat.starts_with('.') || !is_standard_dropin;

                    let parent_dir = posix_dirname(&pat_norm);
                    let mut matched_files: Vec<String> = Vec::new();
                    if base_pat.contains('*') || base_pat.contains('?') {
                        for cand in fs.iter_dir(&parent_dir, false, 8, 10_000, queue) {
                            if cand.kind == FsEntryKind::Reg
                                && fnmatch_glob(posix_basename(&cand.path), base_pat)
                            {
                                matched_files.push(cand.path);
                            }
                        }
                    } else if fs.stat_meta(&pat_norm).is_some() {
                        matched_files.push(pat_norm.clone());
                    }

                    if is_hidden_or_untrusted && !matched_files.is_empty() {
                        for mf in &matched_files {
                            let mut details = Map::new();
                            details.insert("included".to_string(), Value::String(mf.clone()));
                            push_node(nodes, total_seen, "sshd_include", &spath, details);

                            let mut ev = Map::new();
                            ev.insert("source".to_string(), Value::String(spath.clone()));
                            ev.insert("pattern".to_string(), Value::String(pattern.to_string()));
                            ev.insert("included_path".to_string(), Value::String(mf.clone()));
                            queue.add(
                                "PERSIST_SSHD_HIDDEN_INCLUDE",
                                SeverityTier::HighRisk,
                                "persistence",
                                mf,
                                format!("SSHD config {spath} uses non-standard/hidden Include directive targeting {mf}"),
                                ev,
                                &["PERSISTENCE_SSH_HIDDEN_INCLUDE"],
                                None,
                            );
                        }
                    }
                    for mf in matched_files {
                        if !visited.contains(&mf) {
                            queue_paths.push_back((mf, depth.saturating_add(1)));
                        }
                    }
                }
            } else if key == "authorizedkeyscommand" && !val.eq_ignore_ascii_case("none") {
                if let Some(bin) = val.split_whitespace().next() {
                    record_ref_binary(refs, bin);
                }
                let mut details = Map::new();
                details.insert("directive".to_string(), Value::String(key.clone()));
                details.insert("value".to_string(), Value::String(val.to_string()));
                push_node(nodes, total_seen, "sshd", &spath, details);

                let mut ev = Map::new();
                ev.insert("directive".to_string(), Value::String(key));
                let snip: String = val.chars().take(240).collect();
                ev.insert("value".to_string(), Value::String(snip));
                queue.add(
                    "PERSIST_SSHD_AUTHORIZED_KEYS_CMD",
                    SeverityTier::CriticalCompromise,
                    "persistence",
                    &spath,
                    format!("SSHD AuthorizedKeysCommand backdoor/hook configured in {spath}: {val}"),
                    ev,
                    &["PERSISTENCE_SSH_BACKDOOR_DIRECTIVE"],
                    None,
                );
            } else if key == "forcecommand" && !val.eq_ignore_ascii_case("none") {
                if let Some(bin) = val.split_whitespace().next() {
                    record_ref_binary(refs, bin);
                }
                let mut details = Map::new();
                details.insert("directive".to_string(), Value::String(key.clone()));
                details.insert("value".to_string(), Value::String(val.to_string()));
                push_node(nodes, total_seen, "sshd", &spath, details);

                let mut ev = Map::new();
                ev.insert("directive".to_string(), Value::String(key));
                let snip: String = val.chars().take(240).collect();
                ev.insert("value".to_string(), Value::String(snip));
                queue.add(
                    "PERSIST_SSHD_FORCE_COMMAND",
                    SeverityTier::HighRisk,
                    "persistence",
                    &spath,
                    format!("SSHD ForceCommand configured in {spath}: {val}"),
                    ev,
                    &["PERSISTENCE_SSH_BACKDOOR_DIRECTIVE"],
                    None,
                );
            } else if key == "permitrootlogin" && val.eq_ignore_ascii_case("yes") {
                let mut details = Map::new();
                details.insert("directive".to_string(), Value::String(key.clone()));
                details.insert("value".to_string(), Value::String(val.to_string()));
                push_node(nodes, total_seen, "sshd", &spath, details);

                let mut ev = Map::new();
                ev.insert("directive".to_string(), Value::String(key));
                ev.insert("value".to_string(), Value::String(val.to_string()));
                queue.add(
                    "PERSIST_SSHD_PERMIT_ROOT_LOGIN",
                    SeverityTier::HighRisk,
                    "persistence",
                    &spath,
                    format!("SSHD PermitRootLogin yes enabled in {spath}"),
                    ev,
                    &["PERSISTENCE_SSH_BACKDOOR_DIRECTIVE"],
                    None,
                );
            } else if key == "permitemptypasswords" && val.eq_ignore_ascii_case("yes") {
                let mut details = Map::new();
                details.insert("directive".to_string(), Value::String(key.clone()));
                details.insert("value".to_string(), Value::String(val.to_string()));
                push_node(nodes, total_seen, "sshd", &spath, details);

                let mut ev = Map::new();
                ev.insert("directive".to_string(), Value::String(key));
                ev.insert("value".to_string(), Value::String(val.to_string()));
                queue.add(
                    "PERSIST_SSHD_EMPTY_PASSWORDS",
                    SeverityTier::CriticalCompromise,
                    "persistence",
                    &spath,
                    format!("SSHD PermitEmptyPasswords yes enabled in {spath}"),
                    ev,
                    &[],
                    None,
                );
            }
        }
    }
}

pub(super) fn audit_systemd(
    fs: &dyn OfflineFs,
    queue: &mut PrioritizedFindingQueue,
    v_pkg: Option<PkgSource<'_>>,
    nodes: &mut Vec<PersistenceNode>,
    total_seen: &mut usize,
    refs: &mut BTreeSet<String>,
) {
    let sysd_re = rules().systemd_directive.as_ref();

    // 1. Units & drop-ins in /etc/systemd/system
    for it in fs.iter_dir("/etc/systemd/system", true, 4, 10_000, queue) {
        let upath = it.path;
        let read_target = match it.kind {
            FsEntryKind::Lnk => {
                if let Some(ref tgt) = it.symlink_target {
                    let untrusted = UNTRUSTED_EXEC_PREFIXES.iter().any(|p| tgt.starts_with(p)) || tgt.contains("/.");
                    if untrusted {
                        let mut details = Map::new();
                        details.insert("symlink_target".to_string(), Value::String(tgt.clone()));
                        let is_d = upath.contains(".d/");
                        push_node(nodes, total_seen, if is_d { "systemd_dropin" } else { "systemd_unit" }, &upath, details);
                        let mut ev = Map::new();
                        ev.insert("symlink_target".to_string(), Value::String(tgt.clone()));
                        queue.add(if is_d { "PERSIST_SYSTEMD_DROPIN" } else { "PERSIST_SYSTEMD_UNIT" }, SeverityTier::CriticalCompromise, "persistence", &upath,
                            format!("Systemd {} {upath} is a symlink redirecting to untrusted path '{tgt}'", if is_d { "drop-in" } else { "unit" }),
                            ev, &[if is_d { "PERSISTENCE_SYSTEMD_DROPIN" } else { "PERSISTENCE_SYSTEMD_UNIT" }], None);
                    }
                }
                if !upath.contains(".d/") {
                    continue;
                }
                let (resolved, _) = fs.resolve_symlink_pinned(&upath, 8, queue);
                let Some(rt) = resolved else {
                    continue;
                };
                rt
            }
            FsEntryKind::Reg => upath.clone(),
            _ => continue,
        };

        let Some(raw) = fs.read_file(&read_target, DEFAULT_READ_LIMIT, queue) else {
            continue;
        };
        let text = String::from_utf8_lossy(&raw);
        let is_dropin = upath.contains(".d/") && upath.ends_with(".conf");
        let dropin_owned = if is_dropin {
            is_pkg_owned(&upath, v_pkg, fs.usrmerge())
        } else {
            None
        };

        let Some(re) = sysd_re else {
            continue;
        };
        for line in text.lines() {
            let s = line.trim();
            if s.is_empty() || s.starts_with('#') || s.starts_with(';') {
                continue;
            }
            let Some(caps) = re.captures(s) else {
                continue;
            };
            let dkey = caps.get(1).map_or("", |m| m.as_str());
            let dval = caps.get(2).map_or("", |m| m.as_str()).trim();

            let is_exec_key = matches!(
                dkey,
                "ExecStart"
                    | "ExecStartPre"
                    | "ExecStartPost"
                    | "ExecStop"
                    | "ExecStopPost"
                    | "ExecReload"
                    | "ExecCondition"
            );

            // SEAM-03: always record referenced executable paths from Exec* directives
            if is_exec_key {
                if let Some(first_tok) = dval.split_whitespace().next() {
                    record_ref_binary(refs, first_tok);
                }
            }

            let hits = match_suspicious_commands(dval);
            for (label, snippet) in &hits {
                let mut details = Map::new();
                details.insert("directive".to_string(), Value::String(dkey.to_string()));
                details.insert("pattern".to_string(), Value::String((*label).to_string()));
                details.insert("value".to_string(), Value::String(snippet.clone()));
                push_node(nodes, total_seen, "systemd", &upath, details);

                if *label == "bpftool_prog_load" {
                    let mut ev = Map::new();
                    ev.insert("directive".to_string(), Value::String(dkey.to_string()));
                    ev.insert("value".to_string(), Value::String(snippet.clone()));
                    queue.add(
                        "PERSISTENCE_BPF_LOADER_UNIT",
                        SeverityTier::CriticalCompromise,
                        "persistence",
                        &upath,
                        format!("Systemd unit loads persistent eBPF program via bpftool in {upath}"),
                        ev,
                        &["PERSIST_SYSTEMD_BPF_LOADER"],
                        None,
                    );
                } else {
                    let sev = if matches!(
                        *label,
                        "ld_preload_inject"
                            | "download_pipe_exec"
                            | "dev_tcp_revshell"
                            | "nc_revshell"
                            | "raw_insmod_exec"
                    ) {
                        SeverityTier::CriticalCompromise
                    } else {
                        SeverityTier::HighRisk
                    };
                    let mut ev = Map::new();
                    ev.insert("directive".to_string(), Value::String(dkey.to_string()));
                    ev.insert("pattern".to_string(), Value::String((*label).to_string()));
                    ev.insert("value".to_string(), Value::String(snippet.clone()));
                    let aliases: &[&str] = if is_dropin {
                        &["PERSISTENCE_SYSTEMD_DROPIN"]
                    } else {
                        &[]
                    };
                    queue.add(
                        "PERSIST_SYSTEMD_SUSPICIOUS_EXEC",
                        sev,
                        "persistence",
                        &upath,
                        format!("Suspicious systemd {dkey} ({label}) in {upath}"),
                        ev,
                        aliases,
                        None,
                    );
                }
            }

            if hits.is_empty() && is_dropin && is_exec_key {
                let raw_tok = dval.split_whitespace().next().unwrap_or("");
                let exec_tok = raw_tok.trim_start_matches(['-', '+', '!', '@', ':']);
                let untrusted = UNTRUSTED_EXEC_PREFIXES
                    .iter()
                    .any(|p| exec_tok.starts_with(p))
                    || exec_tok.contains("/.")
                    || (dropin_owned == Some(false) && exec_tok.starts_with('/'));
                if untrusted {
                    let snip: String = dval.chars().take(240).collect();
                    let mut details = Map::new();
                    details.insert("directive".to_string(), Value::String(dkey.to_string()));
                    details.insert("value".to_string(), Value::String(snip.clone()));
                    push_node(nodes, total_seen, "systemd_dropin", &upath, details);

                    let mut ev = Map::new();
                    ev.insert("directive".to_string(), Value::String(dkey.to_string()));
                    ev.insert("exec".to_string(), Value::String(exec_tok.to_string()));
                    ev.insert(
                        "pkg_owned".to_string(),
                        dropin_owned.map_or(Value::Null, Value::Bool),
                    );
                    ev.insert("value".to_string(), Value::String(snip));
                    queue.add(
                        "PERSIST_SYSTEMD_DROPIN",
                        SeverityTier::HighRisk,
                        "persistence",
                        &upath,
                        format!("Systemd drop-in override {upath} injects unowned/non-distro {dkey}={exec_tok}"),
                        ev,
                        &["PERSISTENCE_SYSTEMD_DROPIN"],
                        None,
                    );
                }
            }
        }
    }

    // 2. Systemd generators: /etc/systemd/system-generators/* (normally empty)
    for it in fs.iter_dir("/etc/systemd/system-generators", false, 8, 10_000, queue) {
        if matches!(it.kind, FsEntryKind::Reg | FsEntryKind::Lnk) {
            record_ref_binary(refs, &it.path);
            push_node(nodes, total_seen, "systemd_generator", &it.path, Map::new());
            let mut ev = Map::new();
            ev.insert("generator".to_string(), Value::String(it.path.clone()));
            ev.insert(
                "type".to_string(),
                Value::String(if it.kind == FsEntryKind::Lnk {
                    "lnk".to_string()
                } else {
                    "reg".to_string()
                }),
            );
            queue.add(
                "PERSIST_SYSTEMD_GENERATOR",
                SeverityTier::HighRisk,
                "persistence",
                &it.path,
                format!(
                    "Custom early-boot systemd generator installed in /etc/systemd/system-generators: {}",
                    it.path
                ),
                ev,
                &["PERSISTENCE_SYSTEMD_GENERATOR"],
                None,
            );
        }
    }

    for it in fs.iter_dir("/usr/lib/systemd/system-generators", false, 8, 10_000, queue) {
        if it.kind != FsEntryKind::Reg {
            continue;
        }
        let base = posix_basename(&it.path);
        let owned = is_pkg_owned(&it.path, v_pkg, fs.usrmerge());
        if !STANDARD_SYSTEMD_GENERATORS.contains(&base) && owned != Some(true) {
            let hits = fs
                .read_file(&it.path, 128 * 1024, queue)
                .map(|raw| match_suspicious_commands(&String::from_utf8_lossy(&raw)))
                .unwrap_or_default();
            if !hits.is_empty() || owned == Some(false) {
                record_ref_binary(refs, &it.path);
                let mut details = Map::new();
                details.insert("pkg_owned".to_string(), owned.map_or(Value::Null, Value::Bool));
                push_node(nodes, total_seen, "systemd_generator", &it.path, details);
                let mut ev = Map::new();
                ev.insert("generator".to_string(), Value::String(base.to_string()));
                ev.insert("pkg_owned".to_string(), owned.map_or(Value::Null, Value::Bool));
                queue.add(
                    "PERSIST_SYSTEMD_GENERATOR",
                    SeverityTier::HighRisk,
                    "persistence",
                    &it.path,
                    format!("Unexpected/unowned systemd generator in {}", it.path),
                    ev,
                    &["PERSISTENCE_SYSTEMD_GENERATOR"],
                    None,
                );
            }
        }
    }
}

pub(super) fn audit_udev_rules(
    fs: &dyn OfflineFs,
    queue: &mut PrioritizedFindingQueue,
    nodes: &mut Vec<PersistenceNode>,
    total_seen: &mut usize,
) {
    let r = rules();
    let Some(udev_re) = r.udev_run.as_ref() else {
        return;
    };
    for it in fs.iter_dir("/etc/udev/rules.d", false, 8, 10_000, queue) {
        if it.kind != FsEntryKind::Reg {
            continue;
        }
        let Some(raw) = fs.read_file(&it.path, DEFAULT_READ_LIMIT, queue) else {
            continue;
        };
        let text = String::from_utf8_lossy(&raw);
        for line in text.lines() {
            let s = line.trim();
            if s.is_empty() || s.starts_with('#') {
                continue;
            }
            for caps in udev_re.captures_iter(s) {
                let key = caps.get(1).map_or("", |m| m.as_str());
                let cmd = caps.get(3).map_or("", |m| m.as_str());
                let hits = match_suspicious_commands(cmd);
                let is_inline_shell = r
                    .udev_inline_sh
                    .as_ref()
                    .is_some_and(|re| re.is_match(cmd));
                if !hits.is_empty() || is_inline_shell {
                    let mut details = Map::new();
                    details.insert("directive".to_string(), Value::String(key.to_string()));
                    details.insert("command".to_string(), Value::String(cmd.to_string()));
                    push_node(nodes, total_seen, "udev", &it.path, details);

                    let mut ev = Map::new();
                    ev.insert("directive".to_string(), Value::String(key.to_string()));
                    let c_snip: String = cmd.chars().take(240).collect();
                    ev.insert("command".to_string(), Value::String(c_snip));
                    ev.insert(
                        "patterns".to_string(),
                        Value::Array(hits.iter().map(|h| Value::String(h.0.to_string())).collect()),
                    );
                    let sum_snip: String = cmd.chars().take(180).collect();
                    queue.add(
                        "PERSIST_UDEV_RUN_RULE",
                        if !hits.is_empty() {
                            SeverityTier::CriticalCompromise
                        } else {
                            SeverityTier::HighRisk
                        },
                        "persistence",
                        &it.path,
                        format!("Suspicious udev {key} rule in {}: {sum_snip}", it.path),
                        ev,
                        &[],
                        None,
                    );
                }
            }
        }
    }
}

pub(super) fn audit_modules_load(
    fs: &dyn OfflineFs,
    queue: &mut PrioritizedFindingQueue,
    nodes: &mut Vec<PersistenceNode>,
    total_seen: &mut usize,
) {
    let mut targets = vec!["/etc/modules".to_string()];
    for it in fs.iter_dir("/etc/modules-load.d", false, 8, 10_000, queue) {
        if it.kind == FsEntryKind::Reg {
            targets.push(it.path);
        }
    }
    for mpath in targets {
        let Some(raw) = fs.read_file(&mpath, DEFAULT_READ_LIMIT, queue) else {
            continue;
        };
        let text = String::from_utf8_lossy(&raw);
        for line in text.lines() {
            let s = line.trim();
            if s.is_empty() || s.starts_with('#') || s.starts_with(';') {
                continue;
            }
            let Some(mod_name) = s.split_whitespace().next() else {
                continue;
            };
            let mut details = Map::new();
            details.insert("module".to_string(), Value::String(mod_name.to_string()));
            push_node(nodes, total_seen, "modules_load", &mpath, details);
            if !BENIGN_KERNEL_MODS.contains(&mod_name) {
                let is_path_or_hidden = mod_name.contains('/') || mod_name.starts_with('.');
                let mut ev = Map::new();
                ev.insert("module".to_string(), Value::String(mod_name.to_string()));
                ev.insert("config".to_string(), Value::String(mpath.clone()));
                queue.add(
                    "PERSIST_MODULES_LOAD",
                    if is_path_or_hidden {
                        SeverityTier::HighRisk
                    } else {
                        SeverityTier::MediumSuspicious
                    },
                    "persistence",
                    &mpath,
                    format!("Non-standard kernel module '{mod_name}' scheduled for boot loading in {mpath}"),
                    ev,
                    &[],
                    None,
                );
            }
        }
    }
}

pub(super) fn audit_cron(
    fs: &dyn OfflineFs,
    queue: &mut PrioritizedFindingQueue,
    v_pkg: Option<PkgSource<'_>>,
    nodes: &mut Vec<PersistenceNode>,
    total_seen: &mut usize,
) {
    let mut targets: Vec<(String, String)> = vec![("/etc/crontab".to_string(), "/etc/crontab".to_string())];
    const CRON_DIRS: [&str; 6] = [
        "/etc/cron.d",
        "/etc/cron.hourly",
        "/etc/cron.daily",
        "/etc/cron.weekly",
        "/etc/cron.monthly",
        "/var/spool/cron/crontabs",
    ];

    for d in CRON_DIRS {
        for it in fs.iter_dir(d, false, 8, 10_000, queue) {
            if it.kind == FsEntryKind::Reg {
                let base = posix_basename(&it.path);
                if base.starts_with('.') && base != ".placeholder" {
                    let mut details = Map::new();
                    details.insert("hidden_dotfile".to_string(), Value::Bool(true));
                    push_node(nodes, total_seen, "cron", &it.path, details);
                    let mut ev = Map::new();
                    ev.insert("filename".to_string(), Value::String(base.to_string()));
                    queue.add(
                        "PERSIST_CRON_HIDDEN_FILE",
                        SeverityTier::HighRisk,
                        "persistence",
                        &it.path,
                        format!("Hidden dotfile persistence artifact in cron directory: {}", it.path),
                        ev,
                        &["PERSISTENCE_CRON_DROPIN"],
                        None,
                    );
                }
                targets.push((it.path.clone(), it.path));
            } else if it.kind == FsEntryKind::Lnk {
                if let Some(tgt) = it.symlink_target {
                    let is_susp_target = UNTRUSTED_LINK_PREFIXES
                        .iter()
                        .any(|p| tgt.starts_with(p))
                        || tgt.contains("/.");
                    let (resolved_p, anomaly) = fs.resolve_symlink_pinned(&it.path, 8, queue);
                    if is_susp_target && anomaly.is_none() {
                        let mut details = Map::new();
                        details.insert("symlink_target".to_string(), Value::String(tgt.clone()));
                        push_node(nodes, total_seen, "cron_symlink", &it.path, details);
                        let mut ev = Map::new();
                        ev.insert("symlink_target".to_string(), Value::String(tgt.clone()));
                        ev.insert(
                            "resolved".to_string(),
                            resolved_p.clone().map_or(Value::Null, Value::String),
                        );
                        queue.add(
                            "PERSIST_CRON_SYMLINK_REDIRECT",
                            SeverityTier::CriticalCompromise,
                            "persistence",
                            &it.path,
                            format!(
                                "Cron persistence symlink {} redirects to untrusted/hidden target '{tgt}'",
                                it.path
                            ),
                            ev,
                            &["PERSISTENCE_CRON_SYMLINK_REDIRECT", "PERSISTENCE_CRON_DROPIN"],
                            None,
                        );
                    }
                    if let (Some(rp), None) = (resolved_p, anomaly) {
                        targets.push((it.path, rp));
                    }
                }
            }
        }
    }

    let env_re = rules().cron_env_var.as_ref();
    for (report_path, read_path) in targets {
        let Some(raw) = fs.read_file(&read_path, DEFAULT_READ_LIMIT, queue) else {
            continue;
        };
        let text = String::from_utf8_lossy(&raw);
        let hits = match_suspicious_commands(&text);
        for (label, snippet) in &hits {
            let mut details = Map::new();
            details.insert("pattern".to_string(), Value::String((*label).to_string()));
            details.insert("command".to_string(), Value::String(snippet.clone()));
            push_node(nodes, total_seen, "cron", &report_path, details);

            let sev = if matches!(
                *label,
                "download_pipe_exec" | "dev_tcp_revshell" | "nc_revshell" | "base64_pipe_exec"
            ) {
                SeverityTier::CriticalCompromise
            } else {
                SeverityTier::HighRisk
            };
            let mut ev = Map::new();
            ev.insert("pattern".to_string(), Value::String((*label).to_string()));
            ev.insert("line".to_string(), Value::String(snippet.clone()));
            queue.add(
                "PERSIST_CRON_SUSPICIOUS_JOB",
                sev,
                "persistence",
                &report_path,
                format!("Suspicious cron command ({label}) in {report_path}"),
                ev,
                &["PERSISTENCE_CRON_DROPIN"],
                None,
            );
        }

        if hits.is_empty() && report_path != "/etc/crontab" {
            let owned = is_pkg_owned(&report_path, v_pkg, fs.usrmerge());
            let active_lines: Vec<&str> = text
                .lines()
                .map(str::trim)
                .filter(|ln| {
                    !ln.is_empty()
                        && !ln.starts_with('#')
                        && !env_re.is_some_and(|re| re.is_match(ln))
                })
                .collect();
            if let Some(&first_active) = active_lines.first() {
                let non_distro_ref = active_lines
                    .iter()
                    .any(|ln| ln.contains("/usr/local/") || ln.contains("/opt/"));
                if owned == Some(false) || non_distro_ref {
                    let snip_200: String = first_active.chars().take(200).collect();
                    let mut details = Map::new();
                    details.insert("pkg_owned".to_string(), owned.map_or(Value::Null, Value::Bool));
                    details.insert("command".to_string(), Value::String(snip_200));
                    push_node(nodes, total_seen, "cron", &report_path, details);

                    let snip_240: String = first_active.chars().take(240).collect();
                    let mut ev = Map::new();
                    ev.insert("pkg_owned".to_string(), owned.map_or(Value::Null, Value::Bool));
                    ev.insert("line".to_string(), Value::String(snip_240));
                    queue.add(
                        "PERSIST_CRON_UNTRUSTED_EXEC",
                        SeverityTier::HighRisk,
                        "persistence",
                        &report_path,
                        format!("Unowned/non-distro cron drop-in job in {report_path}"),
                        ev,
                        &["PERSISTENCE_CRON_DROPIN"],
                        None,
                    );
                }
            }
        }
    }
}

pub(super) fn audit_apt_hooks(
    fs: &dyn OfflineFs,
    queue: &mut PrioritizedFindingQueue,
    nodes: &mut Vec<PersistenceNode>,
    total_seen: &mut usize,
) {
    let Some(hook_re) = rules().apt_hook.as_ref() else {
        return;
    };
    for it in fs.iter_dir("/etc/apt/apt.conf.d", false, 8, 10_000, queue) {
        if it.kind != FsEntryKind::Reg {
            continue;
        }
        let Some(raw) = fs.read_file(&it.path, DEFAULT_READ_LIMIT, queue) else {
            continue;
        };
        let text = String::from_utf8_lossy(&raw);
        for caps in hook_re.captures_iter(&text) {
            let hook_type = caps.get(1).map_or("", |m| m.as_str());
            let cmd = caps.get(2).map_or("", |m| m.as_str()).trim();
            let hits = match_suspicious_commands(cmd);
            let has_shell_meta = cmd.contains(';') || cmd.contains('|') || cmd.contains("&&") || cmd.contains("||") || cmd.contains('`') || cmd.contains("$(");
            let first_tok = cmd.split_whitespace().next().unwrap_or("");
            let first_base = posix_basename(first_tok.trim_matches(|c| c == '"' || c == '\''));
            let is_standard = !has_shell_meta && STANDARD_APT_HOOK_ALLOWLIST.iter().any(|&tok| {
                if tok.contains(' ') { cmd.starts_with(tok) } else { first_base == tok }
            });
            if !hits.is_empty() || !is_standard {
                let mut details = Map::new();
                details.insert("hook".to_string(), Value::String(hook_type.to_string()));
                details.insert("command".to_string(), Value::String(cmd.to_string()));
                push_node(nodes, total_seen, "apt_hook", &it.path, details);

                let mut ev = Map::new();
                ev.insert("hook".to_string(), Value::String(hook_type.to_string()));
                let c_snip: String = cmd.chars().take(240).collect();
                ev.insert("command".to_string(), Value::String(c_snip));
                ev.insert(
                    "patterns".to_string(),
                    Value::Array(hits.iter().map(|h| Value::String(h.0.to_string())).collect()),
                );
                let sum_snip: String = cmd.chars().take(180).collect();
                queue.add(
                    "PERSIST_APT_HOOK",
                    if !hits.is_empty() {
                        SeverityTier::CriticalCompromise
                    } else {
                        SeverityTier::HighRisk
                    },
                    "persistence",
                    &it.path,
                    format!("Suspicious APT/DPkg hook ({hook_type}) in {}: {sum_snip}", it.path),
                    ev,
                    &["PERSISTENCE_APT_HOOK"],
                    None,
                );
            }
        }
    }
}

pub(super) fn audit_motd_nm_binfmt_dropins(
    fs: &dyn OfflineFs,
    queue: &mut PrioritizedFindingQueue,
    v_pkg: Option<PkgSource<'_>>,
    nodes: &mut Vec<PersistenceNode>,
    total_seen: &mut usize,
    refs: &mut BTreeSet<String>,
) {
    const DIR_SPECS: [(&str, &str, &str, Option<&str>, bool); 4] = [
        (
            "/etc/update-motd.d",
            "update_motd",
            "PERSIST_UPDATE_MOTD",
            Some("PERSISTENCE_MOTD_SCRIPT"),
            true,
        ),
        (
            "/etc/NetworkManager/dispatcher.d",
            "nm_dispatcher",
            "PERSIST_NM_DISPATCHER",
            Some("PERSISTENCE_NM_DISPATCHER"),
            true,
        ),
        (
            "/etc/profile.d",
            "profile_dropin",
            "PERSIST_PROFILE_DROPIN",
            Some("PERSISTENCE_PROFILE_NON_SHEBANG"),
            false,
        ),
        (
            "/etc/xdg/autostart",
            "xdg_autostart",
            "PERSIST_XDG_AUTOSTART",
            None,
            false,
        ),
    ];

    for (dpath, vec_name, code, alias_opt, flag_unowned) in DIR_SPECS {
        for it in fs.iter_dir(dpath, false, 8, 10_000, queue) {
            if it.kind != FsEntryKind::Reg {
                continue;
            }
            let Some(raw) = fs.read_file(&it.path, DEFAULT_READ_LIMIT, queue) else {
                continue;
            };
            let has_shebang = raw.starts_with(b"#!");
            let text = String::from_utf8_lossy(&raw);
            let hits = match_suspicious_commands(&text);
            let aliases: Vec<&str> = alias_opt.into_iter().collect();

            for (label, snippet) in &hits {
                let mut details = Map::new();
                details.insert("has_shebang".to_string(), Value::Bool(has_shebang));
                details.insert("pattern".to_string(), Value::String((*label).to_string()));
                push_node(nodes, total_seen, vec_name, &it.path, details);

                let sev = if matches!(
                    *label,
                    "download_pipe_exec" | "dev_tcp_revshell" | "nc_revshell" | "ld_preload_inject"
                ) {
                    SeverityTier::CriticalCompromise
                } else {
                    SeverityTier::HighRisk
                };
                let mut ev = Map::new();
                ev.insert("pattern".to_string(), Value::String((*label).to_string()));
                ev.insert("has_shebang".to_string(), Value::Bool(has_shebang));
                ev.insert("line".to_string(), Value::String(snippet.clone()));
                queue.add(
                    code,
                    sev,
                    "persistence",
                    &it.path,
                    format!(
                        "Suspicious persistence payload ({label}, shebang={has_shebang}) in {}",
                        it.path
                    ),
                    ev,
                    &aliases,
                    None,
                );
            }

            if hits.is_empty() && flag_unowned {
                let owned = is_pkg_owned(&it.path, v_pkg, fs.usrmerge());
                if owned == Some(false) || text.contains("/usr/local/") {
                    let mut details = Map::new();
                    details.insert("has_shebang".to_string(), Value::Bool(has_shebang));
                    details.insert("pkg_owned".to_string(), owned.map_or(Value::Null, Value::Bool));
                    push_node(nodes, total_seen, vec_name, &it.path, details);

                    let mut ev = Map::new();
                    ev.insert("pkg_owned".to_string(), owned.map_or(Value::Null, Value::Bool));
                    ev.insert("has_shebang".to_string(), Value::Bool(has_shebang));
                    let snip: String = text.chars().take(200).collect();
                    ev.insert("snippet".to_string(), Value::String(snip));
                    queue.add(
                        code,
                        SeverityTier::HighRisk,
                        "persistence",
                        &it.path,
                        format!("Unowned/non-distro {vec_name} persistence script in {}", it.path),
                        ev,
                        &aliases,
                        None,
                    );
                }
            }
        }
    }

    // /etc/binfmt.d/*
    for it in fs.iter_dir("/etc/binfmt.d", false, 8, 10_000, queue) {
        if it.kind != FsEntryKind::Reg {
            continue;
        }
        let Some(raw) = fs.read_file(&it.path, DEFAULT_READ_LIMIT, queue) else {
            continue;
        };
        let text = String::from_utf8_lossy(&raw);
        for line in text.lines() {
            let s = line.trim();
            if s.is_empty() || s.starts_with('#') || s.starts_with(';') {
                continue;
            }
            let Some(sep) = s.chars().next() else {
                continue;
            };
            let parts: Vec<&str> = s.split(sep).collect();
            if let (Some(&magic), Some(&interp)) = (parts.get(4), parts.get(6)) {
                record_ref_binary(refs, interp);
                let suspicious_interp = interp.starts_with("/tmp/")
                    || interp.starts_with("/dev/shm/")
                    || interp.starts_with("/var/tmp/")
                    || interp.starts_with("/home/")
                    || interp.starts_with("/root/")
                    || interp.contains("/.");
                let hijacks_elf =
                    magic.to_ascii_lowercase().contains("7f454c46") || magic.contains("\\x7fELF");
                if suspicious_interp || hijacks_elf {
                    let mut details = Map::new();
                    details.insert("interpreter".to_string(), Value::String(interp.to_string()));
                    push_node(nodes, total_seen, "binfmt", &it.path, details);

                    let mut ev = Map::new();
                    ev.insert("interpreter".to_string(), Value::String(interp.to_string()));
                    let m_snip: String = magic.chars().take(64).collect();
                    ev.insert("magic".to_string(), Value::String(m_snip));
                    let l_snip: String = s.chars().take(240).collect();
                    ev.insert("line".to_string(), Value::String(l_snip));
                    queue.add(
                        "PERSIST_BINFMT_MISC",
                        SeverityTier::CriticalCompromise,
                        "persistence",
                        &it.path,
                        format!(
                            "Suspicious binfmt_misc registration in {} (interpreter={interp})",
                            it.path
                        ),
                        ev,
                        &["PERSISTENCE_BINFMT_HIJACK"],
                        None,
                    );
                }
            }
        }
    }
}

pub(super) fn audit_python_persistence(
    fs: &dyn OfflineFs,
    queue: &mut PrioritizedFindingQueue,
    nodes: &mut Vec<PersistenceNode>,
    total_seen: &mut usize,
) {
    let Some(py_re) = rules().py_suspicious.as_ref() else {
        return;
    };
    let mut py_roots: Vec<String> = Vec::new();
    for base in ["/usr/lib", "/usr/local/lib"] {
        for name in fs.list_dir_names(base) {
            if name.starts_with("python3") || name == "python" {
                py_roots.push(format!("{base}/{name}"));
            }
        }
    }

    let mut scan_dirs: Vec<String> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for pr in py_roots {
        for sub in ["", "/dist-packages", "/site-packages"] {
            let cand = format!("{pr}{sub}");
            if seen.insert(cand.clone()) {
                scan_dirs.push(cand);
            }
        }
    }

    for sdir in scan_dirs {
        for it in fs.iter_dir(&sdir, false, 8, 10_000, queue) {
            if it.kind != FsEntryKind::Reg {
                continue;
            }
            let base = posix_basename(&it.path);
            if base == "sitecustomize.py" || base == "usercustomize.py" {
                let Some(raw) = fs.read_file(&it.path, DEFAULT_READ_LIMIT, queue) else {
                    continue;
                };
                let text = String::from_utf8_lossy(&raw);
                if py_re.is_match(&text) {
                    push_node(nodes, total_seen, "python_sitecustomize", &it.path, Map::new());
                    let mut ev = Map::new();
                    ev.insert("file".to_string(), Value::String(base.to_string()));
                    let snip: String = text.chars().take(240).collect();
                    ev.insert("snippet".to_string(), Value::String(snip));
                    queue.add(
                        "PERSIST_PYTHON_SITECUSTOMIZE",
                        SeverityTier::CriticalCompromise,
                        "persistence",
                        &it.path,
                        format!("Malicious/suspicious code execution inside Python {base}: {}", it.path),
                        ev,
                        &["PERSISTENCE_PYTHON_SITE_HIJACK"],
                        None,
                    );
                }
            } else if base.ends_with(".pth") {
                let is_benign_name = BENIGN_PTH_NAMES.contains(&base);
                let Some(raw) = fs.read_file(&it.path, DEFAULT_READ_LIMIT, queue) else {
                    continue;
                };
                let text = String::from_utf8_lossy(&raw);
                for line in text.lines() {
                    let s = line.trim();
                    if s.is_empty() || s.starts_with('#') {
                        continue;
                    }
                    if s.starts_with("import ") || s.starts_with("import\t") {
                        let is_susp = py_re.is_match(s);
                        let is_benign_ns = is_benign_name || s.contains("sys.modules")
                            || s.contains("types.ModuleType")
                            || s.contains("_editable");
                        if is_susp || !is_benign_ns {
                            let snip_200: String = s.chars().take(200).collect();
                            let mut details = Map::new();
                            details.insert("line".to_string(), Value::String(snip_200));
                            push_node(nodes, total_seen, "python_pth", &it.path, details);

                            let snip_240: String = s.chars().take(240).collect();
                            let mut ev = Map::new();
                            ev.insert("line".to_string(), Value::String(snip_240));
                            queue.add(
                                "PERSIST_PYTHON_ROGUE_PTH",
                                if is_susp {
                                    SeverityTier::CriticalCompromise
                                } else {
                                    SeverityTier::HighRisk
                                },
                                "persistence",
                                &it.path,
                                format!("Rogue Python .pth file executes inline import statement: {}", it.path),
                                ev,
                                &["PERSISTENCE_PYTHON_SITE_HIJACK"],
                                None,
                            );
                        }
                    }
                }
            }
        }
    }
}

pub(super) fn audit_pkg_integrity(
    fs: &dyn OfflineFs,
    queue: &mut PrioritizedFindingQueue,
    v_pkg: Option<PkgSource<'_>>,
    nodes: &mut Vec<PersistenceNode>,
    total_seen: &mut usize,
) {
    const BIN_PREFIXES: [&str; 8] = [
        "/usr/bin/",
        "/usr/sbin/",
        "/bin/",
        "/sbin/",
        "/usr/lib/",
        "/lib/",
        "/usr/lib64/",
        "/lib64/",
    ];

    let Some(src) = v_pkg else {
        return;
    };

    match src {
        PkgSource::Map(map) | PkgSource::Anchored { view: map, .. } => {
            for (ppath, rec) in map {
                if !BIN_PREFIXES.iter().any(|pref| ppath.starts_with(pref)) {
                    continue;
                }
                if rec.sha256.is_none() && rec.md5.is_none() {
                    continue;
                }
                let Some(raw) = fs.read_file(ppath, MAX_PKG_HASH_BYTES, queue) else {
                    continue;
                };
                let (mismatch, obs_hash, exp_hash) = if let Some(ref exp_sha) = rec.sha256 {
                    let obs = hex::encode(Sha256::digest(&raw));
                    (!obs.eq_ignore_ascii_case(exp_sha), obs, exp_sha.to_ascii_lowercase())
                } else if let Some(ref exp_md5) = rec.md5 {
                    let obs = md5_hex(&raw);
                    (!obs.eq_ignore_ascii_case(exp_md5), obs, exp_md5.to_ascii_lowercase())
                } else {
                    (false, String::new(), String::new())
                };
                if mismatch {
                    let mut details = Map::new();
                    details.insert("pkg".to_string(), Value::String(rec.pkg.clone()));
                    push_node(nodes, total_seen, "pkg_integrity", ppath, details);

                    let mut ev = Map::new();
                    ev.insert("package".to_string(), Value::String(rec.pkg.clone()));
                    ev.insert("expected_hash".to_string(), Value::String(exp_hash));
                    ev.insert("observed_hash".to_string(), Value::String(obs_hash));
                    queue.add(
                        "PKG_BINARY_HASH_MISMATCH",
                        SeverityTier::CriticalCompromise,
                        "pkg_integrity",
                        ppath,
                        format!("Packaged binary {ppath} (pkg={}) failed Tier 0 hash verification", rec.pkg),
                        ev,
                        &["PERSIST_PKG_BINARY_TAMPERED"],
                        None,
                    );
                }
            }
        }
        PkgSource::Oracle(oracle) => {
            for pref in BIN_PREFIXES {
                let dir = pref.trim_end_matches('/');
                for it in fs.iter_dir(dir, true, 4, 10_000, queue) {
                    if it.kind != FsEntryKind::Reg {
                        continue;
                    }
                    let rel = it.path.trim_start_matches('/');
                    let Some(lookup) = oracle.lookup(rel) else {
                        continue;
                    };
                    let Some(exp_md5) = lookup.expected_md5 else {
                        continue;
                    };
                    let Some(raw) = fs.read_file(&it.path, MAX_PKG_HASH_BYTES, queue) else {
                        continue;
                    };
                    let obs = md5_hex(&raw);
                    if !obs.eq_ignore_ascii_case(&exp_md5) {
                        let mut details = Map::new();
                        details.insert("pkg".to_string(), Value::String(lookup.package.clone()));
                        push_node(nodes, total_seen, "pkg_integrity", &it.path, details);

                        let mut ev = Map::new();
                        ev.insert("package".to_string(), Value::String(lookup.package.clone()));
                        ev.insert("expected_hash".to_string(), Value::String(exp_md5.to_ascii_lowercase()));
                        ev.insert("observed_hash".to_string(), Value::String(obs));
                        queue.add(
                            "PKG_BINARY_HASH_MISMATCH",
                            SeverityTier::CriticalCompromise,
                            "pkg_integrity",
                            &it.path,
                            format!(
                                "Packaged binary {} (pkg={}) failed Tier 0 hash verification",
                                it.path, lookup.package
                            ),
                            ev,
                            &["PERSIST_PKG_BINARY_TAMPERED"],
                            None,
                        );
                    }
                }
            }
        }
    }
}


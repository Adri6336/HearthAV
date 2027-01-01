//! GRUB2 (`grub.cfg`, `grubenv`) and `systemd-boot` (`loader/loader.conf`,
//! `loader/entries/*.conf`) semantic security-downgrade auditor and initrd reference extractor.

use crate::pe32::analyze_pe32_efi;
use crate::types::{
    is_random_seed_path, sanitize_text_preview, ScanContext, Severity, MAX_CONFIG_READ_BYTES,
};
use serde_json::{Map, Value};
use std::collections::HashMap;

/// Standard GRUB2 modules allowlist (0% FPR on clean Linux `grub.cfg`).
const STANDARD_GRUB_MODULES: &[&str] = &[
    "all_video", "bitmap", "bitmap_scale", "boot", "btrfs", "cat", "chain",
    "configfile", "cpio", "cryptodisk", "echo", "efi_gop", "efi_uga", "efifwsetup",
    "ext2", "fat", "font", "gcry_rijndael", "gcry_sha1", "gcry_sha256", "gcry_sha512",
    "gettext", "gfxmenu", "gfxterm", "gfxterm_background", "gzio", "halt",
    "help", "iso9660", "jfs", "jpeg", "keystatus", "linux", "linux16", "linuxefi",
    "loadenv", "loopback", "ls", "luks", "luks2", "lvm", "lzopio", "mdraid09",
    "mdraid1x", "minicmd", "normal", "ntfs", "part_apple", "part_gpt", "part_msdos",
    "pbkdf2", "png", "probe", "raid5rec", "raid6rec", "reboot", "regexp",
    "search", "search_fs_file", "search_fs_uuid", "search_label", "sleep",
    "squash4", "test", "tga", "trig", "true", "udf", "ufs2", "vbe", "vga",
    "video", "video_bochs", "video_cirrus", "video_fb", "xfs", "xzio", "zfs",
    "zstd",
];

const MICROCODE_NAME_PATTERNS: &[&str] = &[
    "intel-ucode",
    "amd-ucode",
    "ucode.img",
    "microcode",
    "early_ucode",
];

fn is_standard_grub_module(mod_base: &str) -> bool {
    STANDARD_GRUB_MODULES.binary_search(&mod_base).is_ok()
}

fn is_microcode_path(arg: &str) -> bool {
    let low = arg.to_ascii_lowercase();
    MICROCODE_NAME_PATTERNS.iter().any(|p| low.contains(p))
}

fn contains_any_ci(haystack: &str, needles: &[&str]) -> bool {
    let low = haystack.to_ascii_lowercase();
    needles.iter().any(|n| low.contains(n))
}

/// Deterministic, zero-backtracking kernel cmdline security-downgrade checker.
#[must_use]
pub fn check_cmdline_downgrades(cmdline: &str) -> Vec<&'static str> {
    let tokens: Vec<&str> = cmdline.split_whitespace().collect();
    let mut hits: Vec<&'static str> = Vec::new();
    let mut push_unique = |label: &'static str| {
        if !hits.contains(&label) {
            hits.push(label);
        }
    };

    for &tok in &tokens {
        match tok {
            "apparmor=0" => push_unique("apparmor=0"),
            "selinux=0" => push_unique("selinux=0"),
            "enforcing=0" => push_unique("enforcing=0"),
            "nokaslr" => push_unique("nokaslr"),
            "module.sig_enforce=0" => push_unique("module.sig_enforce=0"),
            "lockdown=none" => push_unique("lockdown=none"),
            "lsm=" | "lsm=none" => push_unique("lsm_stripped"),
            "single" => push_unique("single_user_mode"),
            "systemd.debug-shell=1" => push_unique("systemd.debug-shell"),
            "systemd.unit=emergency.target" | "systemd.unit=rescue.target" => {
                push_unique("emergency_or_rescue");
            }
            "audit=0" => push_unique("audit=0"),
            _ => {
                if let Some(val) = tok.strip_prefix("init=") {
                    if !val.is_empty() {
                        push_unique("init_override");
                    }
                } else if let Some(val) = tok.strip_prefix("rdinit=") {
                    if val.starts_with("/tmp/")
                        || val.starts_with("/dev/shm/")
                        || val.starts_with("/bin/sh")
                        || val.starts_with("/bin/bash")
                    {
                        push_unique("rdinit_override");
                    }
                }
            }
        }
    }

    hits
}

fn is_var_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_var_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

const MAX_GRUB_EXPANDED_BYTES: usize = 65_536;
const MAX_GRUB_VAR_BYTES: usize = 4_096;

fn expand_grub_vars_once(input: &str, vars: &HashMap<String, String>) -> String {
    let bytes = input.as_bytes();
    let n = bytes.len();
    let mut out = String::with_capacity(n.min(MAX_GRUB_EXPANDED_BYTES));
    let mut i = 0usize;

    while i < n && out.len() < MAX_GRUB_EXPANDED_BYTES {
        let Some(&b) = bytes.get(i) else {
            break;
        };
        if b == b'$' {
            if bytes.get(i.saturating_add(1)) == Some(&b'{') {
                let name_start = i.saturating_add(2);
                if bytes.get(name_start).copied().is_some_and(is_var_start) {
                    let mut j = name_start.saturating_add(1);
                    while bytes.get(j).copied().is_some_and(is_var_char) {
                        j = j.saturating_add(1);
                    }
                    if bytes.get(j) == Some(&b'}') {
                        if let Some(vname) = input.get(name_start..j) {
                            let s = vars.get(vname).map(String::as_str).or_else(|| input.get(i..j.saturating_add(1))).unwrap_or("");
                            let rem = MAX_GRUB_EXPANDED_BYTES.saturating_sub(out.len());
                            let end = s.floor_char_boundary(rem.min(s.len()));
                            out.push_str(s.get(..end).unwrap_or(""));
                            i = j.saturating_add(1);
                            continue;
                        }
                    }
                }
            } else if bytes.get(i.saturating_add(1)).copied().is_some_and(is_var_start) {
                let name_start = i.saturating_add(1);
                let mut j = name_start.saturating_add(1);
                while bytes.get(j).copied().is_some_and(is_var_char) {
                    j = j.saturating_add(1);
                }
                if let Some(vname) = input.get(name_start..j) {
                    let s = vars.get(vname).map(String::as_str).or_else(|| input.get(i..j)).unwrap_or("");
                    let rem = MAX_GRUB_EXPANDED_BYTES.saturating_sub(out.len());
                    let end = s.floor_char_boundary(rem.min(s.len()));
                    out.push_str(s.get(..end).unwrap_or(""));
                    i = j;
                    continue;
                }
            }
        }
        if let Some(ch) = input.get(i..).and_then(|s| s.chars().next()) {
            out.push(ch);
            i = i.saturating_add(ch.len_utf8());
        } else {
            break;
        }
    }
    out
}

/// Expand `$var` / `${var}` references from tracked GRUB `set` statements (bounded 2 passes),
/// strip quoting around tokens, and unescape single-char backslash escapes.
fn normalize_grub_cmdline(cmdline: &str, grub_vars: &HashMap<String, String>) -> String {
    let mut expanded = cmdline.to_string();
    for _ in 0..2 {
        let nxt = expand_grub_vars_once(&expanded, grub_vars);
        if nxt == expanded {
            break;
        }
        expanded = nxt;
    }

    let chars: Vec<char> = expanded.chars().collect();
    let mut out = String::with_capacity(expanded.len());
    let mut in_squote = false;
    let mut in_dquote = false;
    let mut i = 0usize;
    while i < chars.len() {
        let Some(&ch) = chars.get(i) else {
            break;
        };
        if ch == '\\' && !in_squote {
            if let Some(&next_ch) = chars.get(i.saturating_add(1)) {
                out.push(next_ch);
                i = i.saturating_add(2);
                continue;
            }
        }
        if ch == '\'' && !in_dquote {
            in_squote = !in_squote;
            i = i.saturating_add(1);
            continue;
        }
        if ch == '"' && !in_squote {
            in_dquote = !in_dquote;
            i = i.saturating_add(1);
            continue;
        }
        out.push(ch);
        i = i.saturating_add(1);
    }
    out
}

/// Join trailing backslash-continued GRUB lines while preserving starting line numbers.
fn join_grub_logical_lines(text: &str) -> Vec<(usize, String)> {
    let mut logical: Vec<(usize, String)> = Vec::new();
    let mut buf_parts: Vec<String> = Vec::new();
    let mut start_lineno = 1usize;

    for (idx, raw_line) in text.lines().enumerate() {
        let lineno = idx.saturating_add(1);
        let stripped_r = raw_line.trim_end();
        if buf_parts.is_empty() {
            start_lineno = lineno;
        }
        if let Some(without_bs) = stripped_r.strip_suffix('\\') {
            if !stripped_r.trim_start().starts_with('#') {
                buf_parts.push(without_bs.to_string());
                continue;
            }
        }
        buf_parts.push(raw_line.to_string());
        let joined = buf_parts
            .iter()
            .map(|p| p.trim())
            .filter(|p| !p.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        logical.push((start_lineno, joined));
        buf_parts.clear();
    }
    if !buf_parts.is_empty() {
        let joined = buf_parts
            .iter()
            .map(|p| p.trim())
            .filter(|p| !p.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        logical.push((start_lineno, joined));
    }
    logical
}

/// Strip unquoted `# ...` comment from a GRUB line.
fn strip_grub_inline_comment(line: &str) -> String {
    let mut in_sq = false;
    let mut in_dq = false;
    let mut prev_ws = true;
    let mut iter = line.char_indices().peekable();
    while let Some((idx, ch)) = iter.next() {
        if ch == '\\' && !in_sq {
            let _ = iter.next();
            prev_ws = false;
            continue;
        }
        if ch == '\'' && !in_dq {
            in_sq = !in_sq;
            prev_ws = false;
            continue;
        }
        if ch == '"' && !in_sq {
            in_dq = !in_dq;
            prev_ws = false;
            continue;
        }
        if ch == '#' && !in_sq && !in_dq && (idx == 0 || prev_ws) {
            return line.get(..idx).unwrap_or_default().trim().to_string();
        }
        prev_ws = ch.is_whitespace();
    }
    line.trim().to_string()
}

/// Parse `set var=val` or `var=val` assignment in GRUB config.
fn parse_grub_assignment(line: &str) -> Option<(&str, &str)> {
    let rest = if let Some(after_set) = line.strip_prefix("set") {
        if after_set.starts_with(char::is_whitespace) {
            after_set.trim_start()
        } else {
            line
        }
    } else {
        line
    };

    let first_tok = rest.split_whitespace().next()?;
    let eq_pos = first_tok.find('=')?;
    let vname = first_tok.get(..eq_pos)?;
    let vbytes = vname.as_bytes();
    if vbytes.first().copied().is_none_or(|b| !is_var_start(b)) {
        return None;
    }
    if !vbytes.iter().all(|&b| is_var_char(b)) {
        return None;
    }
    let val = rest.get(eq_pos.saturating_add(1)..).unwrap_or_default().trim();
    Some((vname, val))
}

/// Audit a GRUB2 `grub.cfg` file for kernel cmdline downgrades, extra initrds,
/// unexpected modules, or rogue chainloaders.
pub fn audit_grub_cfg(ctx: &mut ScanContext, data: &[u8], file_path: &str) {
    ctx.stats.configs_inspected = ctx.stats.configs_inspected.saturating_add(1);
    let cap = data.len().min(MAX_CONFIG_READ_BYTES);
    let text = String::from_utf8_lossy(data.get(..cap).unwrap_or_default());
    let mut grub_vars: HashMap<String, String> = HashMap::new();

    for (lineno, joined_line) in join_grub_logical_lines(&text) {
        let line = strip_grub_inline_comment(&joined_line);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        if let Some((vname, raw_val)) = parse_grub_assignment(&line) {
            if grub_vars.len() < 256 {
                let mut norm_val = normalize_grub_cmdline(raw_val, &grub_vars);
                if norm_val.len() > MAX_GRUB_VAR_BYTES {
                    norm_val.truncate(norm_val.floor_char_boundary(MAX_GRUB_VAR_BYTES));
                }
                grub_vars.insert(vname.to_string(), norm_val);
            }
            continue;
        }

        let tokens: Vec<&str> = line.split_whitespace().collect();
        let Some(&first) = tokens.first() else {
            continue;
        };
        let cmd = first.to_ascii_lowercase();

        if matches!(cmd.as_str(), "linux" | "linuxefi" | "linux16" | "multiboot" | "multiboot2") {
            let raw_cmdline = if tokens.len() > 2 {
                tokens.get(2..).unwrap_or_default().join(" ")
            } else {
                String::new()
            };
            let cmdline = normalize_grub_cmdline(&raw_cmdline, &grub_vars);
            let hits = check_cmdline_downgrades(&cmdline);
            if !hits.is_empty() {
                let mut ev = Map::new();
                ev.insert("path".to_string(), Value::from(file_path));
                ev.insert("line_number".to_string(), Value::from(lineno as u64));
                ev.insert(
                    "downgrades".to_string(),
                    Value::Array(hits.iter().map(|s| Value::from(*s)).collect()),
                );
                ev.insert(
                    "kernel".to_string(),
                    Value::from(tokens.get(1).copied().unwrap_or_default()),
                );
                ev.insert(
                    "cmdline".to_string(),
                    Value::from(sanitize_text_preview(cmdline.as_bytes(), 256)),
                );
                ctx.add_finding(
                    "BOOT_CMDLINE_SECURITY_DOWNGRADE",
                    Severity::Critical,
                    "bootloader_config",
                    format!(
                        "Kernel cmdline security downgrade ({}) in {file_path}:{lineno}",
                        hits.join(", ")
                    ),
                    ev,
                    &["BOOT_GRUB_SECURITY_DOWNGRADE"],
                    None,
                );
            }
        } else if matches!(cmd.as_str(), "initrd" | "initrdefi" | "initrd16") {
            let args = tokens.get(1..).unwrap_or_default();
            let non_ucode: Vec<&str> = args
                .iter()
                .copied()
                .filter(|a| !is_microcode_path(a))
                .collect();
            if non_ucode.len() > 1 {
                let mut ev = Map::new();
                ev.insert("path".to_string(), Value::from(file_path));
                ev.insert("line_number".to_string(), Value::from(lineno as u64));
                ev.insert(
                    "initrd_args".to_string(),
                    Value::Array(args.iter().map(|s| Value::from(*s)).collect()),
                );
                ctx.add_finding(
                    "BOOT_GRUB_EXTRA_INITRD",
                    Severity::High,
                    "bootloader_config",
                    format!("Unexpected extra initrd arguments in {file_path}:{lineno}"),
                    ev,
                    &[],
                    None,
                );
            }
        } else if cmd == "insmod" {
            if let Some(&tok1) = tokens.get(1) {
                let mod_name = tok1.trim_matches(|c| c == '"' || c == '\'').to_ascii_lowercase();
                let mod_base = mod_name.strip_suffix(".mod").unwrap_or(&mod_name);
                if mod_name.contains('/') || !is_standard_grub_module(mod_base) {
                    let mut ev = Map::new();
                    ev.insert("path".to_string(), Value::from(file_path));
                    ev.insert("line_number".to_string(), Value::from(lineno as u64));
                    ev.insert("directive".to_string(), Value::from("insmod"));
                    ev.insert("target".to_string(), Value::from(tok1));
                    ctx.add_finding(
                        "BOOT_GRUB_UNEXPECTED_MODULE_OR_CHAINLOAD",
                        Severity::High,
                        "bootloader_config",
                        format!("Unexpected GRUB insmod '{tok1}' in {file_path}:{lineno}"),
                        ev,
                        &[],
                        None,
                    );
                }
            }
        } else if cmd == "chainloader" {
            if let Some(&tok1) = tokens.get(1) {
                let target = tok1.trim_matches(|c| c == '"' || c == '\'');
                let low = target.to_ascii_lowercase();
                let benign_chain = low.ends_with("/bootmgfw.efi")
                    || low.ends_with("/shimx64.efi")
                    || low.ends_with("/grubx64.efi")
                    || low.ends_with("/systemd-bootx64.efi")
                    || low == "+1";
                if !benign_chain {
                    let mut ev = Map::new();
                    ev.insert("path".to_string(), Value::from(file_path));
                    ev.insert("line_number".to_string(), Value::from(lineno as u64));
                    ev.insert("directive".to_string(), Value::from("chainloader"));
                    ev.insert("target".to_string(), Value::from(target));
                    ctx.add_finding(
                        "BOOT_GRUB_UNEXPECTED_MODULE_OR_CHAINLOAD",
                        Severity::High,
                        "bootloader_config",
                        format!("Unexpected GRUB chainloader target '{target}' in {file_path}:{lineno}"),
                        ev,
                        &[],
                        None,
                    );
                }
            }
        }
    }
}

/// Audit a GRUB2 `grubenv` environment block.
pub fn audit_grubenv(ctx: &mut ScanContext, data: &[u8], file_path: &str) {
    ctx.stats.configs_inspected = ctx.stats.configs_inspected.saturating_add(1);
    let cap = data.len().min(4096);
    let text = String::from_utf8_lossy(data.get(..cap).unwrap_or_default());
    let mut lines = text.lines();
    let first_line = lines.next().unwrap_or_default();

    if !first_line.starts_with("# GRUB Environment Block") {
        let mut ev = Map::new();
        ev.insert("path".to_string(), Value::from(file_path));
        ev.insert("size".to_string(), Value::from(data.len() as u64));
        ctx.add_finding(
            "BOOT_GRUBENV_REDIRECT",
            Severity::Medium,
            "bootloader_config",
            format!("Malformed or non-standard GRUB environment block header in {file_path}"),
            ev,
            &[],
            None,
        );
        return;
    }

    const STANDARD_KEYS: &[&str] = &[
        "saved_entry",
        "next_entry",
        "recordfail",
        "kernelopts",
        "boot_success",
        "boot_indeterminate",
        "menu_auto_hide",
        "boot_once",
    ];
    const SUSPICIOUS_ENTRY_TOKENS: &[&str] = &[
        "rogue",
        "hidden",
        "debug",
        "shell",
        "single",
        "custom_boot",
        "recovery",
    ];

    for line in lines {
        let stripped = line.trim();
        if stripped.is_empty() || stripped.starts_with('#') {
            continue;
        }
        let Some((raw_k, raw_v)) = stripped.split_once('=') else {
            continue;
        };
        let key = raw_k.trim();
        let val = raw_v.trim();

        if matches!(key, "kernelopts" | "extra_args" | "linux_args") {
            let hits = check_cmdline_downgrades(val);
            if !hits.is_empty() {
                let mut ev = Map::new();
                ev.insert("path".to_string(), Value::from(file_path));
                ev.insert("key".to_string(), Value::from(key));
                ev.insert("value".to_string(), Value::from(val));
                ev.insert(
                    "downgrades".to_string(),
                    Value::Array(hits.iter().map(|s| Value::from(*s)).collect()),
                );
                ctx.add_finding(
                    "BOOT_CMDLINE_SECURITY_DOWNGRADE",
                    Severity::Critical,
                    "bootloader_config",
                    format!(
                        "GRUB environment '{key}' injects security downgrade ({}) in {file_path}",
                        hits.join(", ")
                    ),
                    ev,
                    &["BOOT_GRUBENV_REDIRECT", "BOOT_GRUB_SECURITY_DOWNGRADE"],
                    None,
                );
            }
        }
        if matches!(key, "saved_entry" | "next_entry" | "boot_once") {
            if contains_any_ci(val, SUSPICIOUS_ENTRY_TOKENS) || !check_cmdline_downgrades(val).is_empty() {
                let mut ev = Map::new();
                ev.insert("path".to_string(), Value::from(file_path));
                ev.insert("key".to_string(), Value::from(key));
                ev.insert("value".to_string(), Value::from(val));
                ctx.add_finding(
                    "BOOT_GRUBENV_REDIRECT",
                    Severity::High,
                    "bootloader_config",
                    format!("Suspicious grubenv override {key}={val} in {file_path}"),
                    ev,
                    &[],
                    None,
                );
            }
        } else if !STANDARD_KEYS.contains(&key) {
            let mut ev = Map::new();
            ev.insert("path".to_string(), Value::from(file_path));
            ev.insert("key".to_string(), Value::from(key));
            ev.insert("value".to_string(), Value::from(val));
            ctx.add_finding(
                "BOOT_GRUBENV_REDIRECT",
                Severity::Medium,
                "bootloader_config",
                format!("Non-standard grubenv variable '{key}' in {file_path}"),
                ev,
                &[],
                None,
            );
        }
    }
}

/// Audit a `systemd-boot` `loader/loader.conf` configuration file.
pub fn audit_sdboot_loader_conf(ctx: &mut ScanContext, data: &[u8], file_path: &str) {
    ctx.stats.configs_inspected = ctx.stats.configs_inspected.saturating_add(1);
    let cap = data.len().min(MAX_CONFIG_READ_BYTES);
    let text = String::from_utf8_lossy(data.get(..cap).unwrap_or_default());
    const SUSPICIOUS_DEFAULTS: &[&str] = &["rogue", "hidden", "debug", "shell", "single", "recovery"];

    for (idx, raw_line) in text.lines().enumerate() {
        let lineno = idx.saturating_add(1);
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.splitn(2, char::is_whitespace);
        let (Some(k), Some(v)) = (parts.next(), parts.next()) else {
            continue;
        };
        let key = k.to_ascii_lowercase();
        let val = v.trim();

        if key == "editor" && matches!(val.to_ascii_lowercase().as_str(), "yes" | "1" | "true" | "on") {
            let mut ev = Map::new();
            ev.insert("path".to_string(), Value::from(file_path));
            ev.insert("line_number".to_string(), Value::from(lineno as u64));
            ev.insert("key".to_string(), Value::from(key));
            ev.insert("value".to_string(), Value::from(val));
            ctx.add_finding(
                "BOOT_SDBOOT_CONFIG_TAMPERED",
                Severity::High,
                "bootloader_config",
                format!("systemd-boot editor enabled ('editor {val}') in {file_path}:{lineno}"),
                ev,
                &[],
                None,
            );
        } else if key == "default" && contains_any_ci(val, SUSPICIOUS_DEFAULTS) {
            let mut ev = Map::new();
            ev.insert("path".to_string(), Value::from(file_path));
            ev.insert("line_number".to_string(), Value::from(lineno as u64));
            ev.insert("key".to_string(), Value::from(key));
            ev.insert("value".to_string(), Value::from(val));
            ctx.add_finding(
                "BOOT_SDBOOT_CONFIG_TAMPERED",
                Severity::High,
                "bootloader_config",
                format!("Suspicious systemd-boot default entry '{val}' in {file_path}:{lineno}"),
                ev,
                &[],
                None,
            );
        }
    }
}

/// Audit a `systemd-boot` `loader/entries/*.conf` boot entry file.
pub fn audit_sdboot_entry_conf(ctx: &mut ScanContext, data: &[u8], file_path: &str) {
    ctx.stats.configs_inspected = ctx.stats.configs_inspected.saturating_add(1);
    let cap = data.len().min(MAX_CONFIG_READ_BYTES);
    let text = String::from_utf8_lossy(data.get(..cap).unwrap_or_default());
    let mut initrds: Vec<String> = Vec::new();
    const SUSPICIOUS_PATHS: &[&str] = &["..", "/tmp/", "/dev/shm/", "/var/tmp/"];

    for (idx, raw_line) in text.lines().enumerate() {
        let lineno = idx.saturating_add(1);
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.splitn(2, char::is_whitespace);
        let (Some(k), Some(v)) = (parts.next(), parts.next()) else {
            continue;
        };
        let key = k.to_ascii_lowercase();
        let val = v.trim();

        if key == "options" {
            let hits = check_cmdline_downgrades(val);
            if !hits.is_empty() {
                let mut ev = Map::new();
                ev.insert("path".to_string(), Value::from(file_path));
                ev.insert("line_number".to_string(), Value::from(lineno as u64));
                ev.insert(
                    "downgrades".to_string(),
                    Value::Array(hits.iter().map(|s| Value::from(*s)).collect()),
                );
                ev.insert("options".to_string(), Value::from(val));
                ctx.add_finding(
                    "BOOT_CMDLINE_SECURITY_DOWNGRADE",
                    Severity::Critical,
                    "bootloader_config",
                    format!(
                        "systemd-boot entry options downgrade ({}) in {file_path}:{lineno}",
                        hits.join(", ")
                    ),
                    ev,
                    &[
                        "BOOT_SDBOOT_ROGUE_ENTRY",
                        "BOOT_SYSTEMD_BOOT_ROGUE_ENTRY",
                        "BOOT_GRUB_SECURITY_DOWNGRADE",
                    ],
                    None,
                );
            }
        } else if key == "initrd" {
            initrds.push(val.to_string());
            if contains_any_ci(val, SUSPICIOUS_PATHS) {
                let mut ev = Map::new();
                ev.insert("path".to_string(), Value::from(file_path));
                ev.insert("line_number".to_string(), Value::from(lineno as u64));
                ev.insert("key".to_string(), Value::from(key));
                ev.insert("value".to_string(), Value::from(val));
                ctx.add_finding(
                    "BOOT_SDBOOT_ROGUE_ENTRY",
                    Severity::High,
                    "bootloader_config",
                    format!("Suspicious initrd path '{val}' in systemd-boot entry {file_path}:{lineno}"),
                    ev,
                    &["BOOT_SYSTEMD_BOOT_ROGUE_ENTRY"],
                    None,
                );
            }
        } else if matches!(key.as_str(), "linux" | "efi") && contains_any_ci(val, SUSPICIOUS_PATHS) {
            let mut ev = Map::new();
            ev.insert("path".to_string(), Value::from(file_path));
            ev.insert("line_number".to_string(), Value::from(lineno as u64));
            ev.insert("key".to_string(), Value::from(key.clone()));
            ev.insert("value".to_string(), Value::from(val));
            ctx.add_finding(
                "BOOT_SDBOOT_ROGUE_ENTRY",
                Severity::High,
                "bootloader_config",
                format!("Suspicious {key} path '{val}' in systemd-boot entry {file_path}:{lineno}"),
                ev,
                &["BOOT_SYSTEMD_BOOT_ROGUE_ENTRY"],
                None,
            );
        }
    }

    let non_ucode_count = initrds.iter().filter(|x| !is_microcode_path(x)).count();
    if non_ucode_count > 1 {
        let mut ev = Map::new();
        ev.insert("path".to_string(), Value::from(file_path));
        ev.insert(
            "initrds".to_string(),
            Value::Array(initrds.into_iter().map(Value::String).collect()),
        );
        ctx.add_finding(
            "BOOT_SDBOOT_ROGUE_ENTRY",
            Severity::High,
            "bootloader_config",
            format!("Multiple non-microcode initrd directives in {file_path}"),
            ev,
            &["BOOT_SYSTEMD_BOOT_ROGUE_ENTRY"],
            None,
        );
    }
}

/// Route extracted ESP or `/boot` artifacts to PE32+ or bootloader config auditors.
pub fn dispatch_boot_artifact(ctx: &mut ScanContext, file_path: &str, data: &[u8]) {
    if is_random_seed_path(file_path) {
        return;
    }
    let norm = file_path.replace('\\', "/").to_ascii_lowercase();
    let base = norm.rsplit('/').next().unwrap_or(norm.as_str());

    if base.ends_with(".efi") {
        analyze_pe32_efi(ctx, data, file_path);
    } else if base == "grub.cfg" {
        audit_grub_cfg(ctx, data, file_path);
    } else if base == "grubenv" {
        audit_grubenv(ctx, data, file_path);
    } else if norm.ends_with("/loader/loader.conf") || norm == "loader/loader.conf" {
        audit_sdboot_loader_conf(ctx, data, file_path);
    } else if (norm.contains("/loader/entries/") || norm.starts_with("loader/entries/"))
        && base.ends_with(".conf")
    {
        audit_sdboot_entry_conf(ctx, data, file_path);
    }
}

/// Extract referenced `initrd` / `initrd16` / `initrdefi` paths from GRUB2 or systemd-boot
/// config bytes (used by `SEAM-02` ESP-hosted initrd discovery).
#[must_use]
pub fn extract_initrd_references(data: &[u8]) -> Vec<String> {
    let cap = data.len().min(MAX_CONFIG_READ_BYTES);
    let text = String::from_utf8_lossy(data.get(..cap).unwrap_or_default());
    let mut out = Vec::new();
    for (_, joined) in join_grub_logical_lines(&text) {
        let line = strip_grub_inline_comment(&joined);
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let Some(&cmd) = tokens.first() else {
            continue;
        };
        if matches!(
            cmd.to_ascii_lowercase().as_str(),
            "initrd" | "initrd16" | "initrdefi"
        ) {
            for &arg in tokens.get(1..).unwrap_or_default() {
                let clean = arg.trim_matches(|c| c == '"' || c == '\'');
                if !clean.is_empty() && !is_microcode_path(clean) {
                    let norm = if clean.starts_with('/') {
                        clean.to_string()
                    } else {
                        format!("/{clean}")
                    };
                    if !out.contains(&norm) {
                        out.push(norm);
                    }
                }
            }
        }
    }
    out
}

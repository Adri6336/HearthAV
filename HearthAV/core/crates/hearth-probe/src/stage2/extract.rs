// SPDX-License-Identifier: GPL-2.0-only
//! Stage 2 per-view Aho-Corasick-prefiltered capability extraction.

use super::*;

// ---------------------------------------------------------------------------
// Per-View Capability Extraction (Single-Pass Aho-Corasick Prefiltered)
// ---------------------------------------------------------------------------
const XOR_BYTE_CTX_TOKENS: &[&str] = &[
    "chr(", "ord(", "bytes(", "bytearray", "fromhex", "pack(", "unpack(",
    "b64decode", "b85decode", "xor", "^=",
];

fn has_non_index_xor_hex(txt: &str) -> bool {
    for m in s2().re_xor_hex.find_iter(txt) {
        let s = m.start();
        let e = m.end();
        let mstr = m.as_str();
        if s > 0
            && txt.as_bytes().get(s - 1) == Some(&b'/')
            && (mstr.starts_with("^0x") || mstr.starts_with("^0X"))
        {
            continue;
        }
        let hex_part = mstr
            .split_once("0x")
            .or_else(|| mstr.split_once("0X"))
            .map(|(_, h)| h)
            .unwrap_or("ff");
        let val = u32::from_str_radix(hex_part, 16).unwrap_or(0xff);
        if val > 0x0f && !(val <= 0x80 && (val & (val - 1)) == 0) {
            return true;
        }
        let ls = txt.get(..s).and_then(|p| p.rfind('\n')).map(|i| i + 1).unwrap_or(0);
        let le = txt.get(e..).and_then(|p| p.find('\n')).map(|i| e + i).unwrap_or(txt.len());
        let line = txt.get(ls..le).unwrap_or("");
        let rel_s = s.saturating_sub(ls);
        let rel_e = e.saturating_sub(ls);
        let before = line.get(..rel_s).unwrap_or("");
        let after = line.get(rel_e..).unwrap_or("");
        let lb = before.rfind('[');
        let rb_before = before.rfind(']');
        let rb_after = after.find(']');
        let lb_after = after.find('[');
        let in_subscript = match (lb, rb_after) {
            (Some(li), Some(ri)) => {
                rb_before.is_none_or(|rbi| li > rbi) && lb_after.is_none_or(|lbi| ri < lbi)
            }
            _ => false,
        };
        if !in_subscript {
            return true;
        }
        let llow = line.to_ascii_lowercase();
        if XOR_BYTE_CTX_TOKENS.iter().any(|t| llow.contains(t)) {
            return true;
        }
    }
    false
}

fn json_skip_ws(b: &[u8], i: &mut usize) {
    while let Some(&c) = b.get(*i) {
        if matches!(c, b' ' | b'\t' | b'\r' | b'\n') {
            *i += 1;
        } else {
            break;
        }
    }
}

fn json_read_str(b: &[u8], i: &mut usize) -> Option<String> {
    if b.get(*i) != Some(&b'"') {
        return None;
    }
    *i += 1;
    let mut out = String::new();
    while let Some(&c) = b.get(*i) {
        *i += 1;
        if c == b'"' {
            return Some(out);
        }
        if c == b'\\' {
            let esc = *b.get(*i)?;
            *i += 1;
            match esc {
                b'"' | b'\\' | b'/' => out.push(esc as char),
                b'b' => out.push('\u{0008}'),
                b'f' => out.push('\u{000C}'),
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                b'u' => {
                    let h = std::str::from_utf8(b.get(*i..*i + 4)?).ok()?;
                    let cp = u32::from_str_radix(h, 16).ok()?;
                    *i += 4;
                    if let Some(ch) = char::from_u32(cp) {
                        out.push(ch);
                    }
                }
                _ => return None,
            }
        } else if c < 0x20 {
            return None;
        } else if c < 0x80 {
            out.push(c as char);
        } else {
            let rest = std::str::from_utf8(b.get(*i - 1..)?).ok()?;
            let ch = rest.chars().next()?;
            out.push(ch);
            *i += ch.len_utf8() - 1;
        }
    }
    None
}

fn json_scan_val(b: &[u8], i: &mut usize, rx: &regex::Regex, depth: usize) -> Option<bool> {
    const PROSE_KEYS: &[&str] = &[
        "notes", "note", "description", "comment", "comments", "summary",
        "message", "docs", "doc", "help", "title", "reason", "warning",
        "warnings", "readme", "about", "label", "hint", "info", "changelog",
    ];
    if depth > 16 {
        return None;
    }
    json_skip_ws(b, i);
    match *b.get(*i)? {
        b'"' => Some(rx.is_match(&json_read_str(b, i)?)),
        b'[' => {
            *i += 1;
            json_skip_ws(b, i);
            let mut hit = false;
            if b.get(*i) == Some(&b']') {
                *i += 1;
                return Some(false);
            }
            loop {
                hit |= json_scan_val(b, i, rx, depth + 1)?;
                json_skip_ws(b, i);
                match *b.get(*i)? {
                    b',' => *i += 1,
                    b']' => {
                        *i += 1;
                        return Some(hit);
                    }
                    _ => return None,
                }
            }
        }
        b'{' => {
            *i += 1;
            json_skip_ws(b, i);
            let mut hit = false;
            if b.get(*i) == Some(&b'}') {
                *i += 1;
                return Some(false);
            }
            let mut seen_keys: HashSet<String> = HashSet::new();
            loop {
                json_skip_ws(b, i);
                let key = json_read_str(b, i)?;
                if !seen_keys.insert(key.clone()) || rx.is_match(&key) {
                    hit = true;
                }
                json_skip_ws(b, i);
                if b.get(*i) != Some(&b':') {
                    return None;
                }
                *i += 1;
                json_skip_ws(b, i);
                let is_prose = PROSE_KEYS.contains(&key.to_ascii_lowercase().as_str());
                if b.get(*i) == Some(&b'"') {
                    let v = json_read_str(b, i)?;
                    if !is_prose && rx.is_match(&v) {
                        hit = true;
                    }
                } else {
                    hit |= json_scan_val(b, i, rx, depth + 1)?;
                }
                json_skip_ws(b, i);
                match *b.get(*i)? {
                    b',' => *i += 1,
                    b'}' => {
                        *i += 1;
                        return Some(hit);
                    }
                    _ => return None,
                }
            }
        }
        b't' if b.get(*i..*i + 4) == Some(b"true") => {
            *i += 4;
            Some(false)
        }
        b'f' if b.get(*i..*i + 5) == Some(b"false") => {
            *i += 5;
            Some(false)
        }
        b'n' if b.get(*i..*i + 4) == Some(b"null") => {
            *i += 4;
            Some(false)
        }
        c if c == b'-' || c.is_ascii_digit() => {
            while let Some(&d) = b.get(*i) {
                if matches!(d, b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E') {
                    *i += 1;
                } else {
                    break;
                }
            }
            Some(false)
        }
        _ => None,
    }
}

fn json_has_exec_pipe_sh(txt: &str, pipe_sh_rx: &regex::Regex) -> bool {
    let b = txt.as_bytes();
    let mut i = 0usize;
    match json_scan_val(b, &mut i, pipe_sh_rx, 0) {
        Some(hit) => {
            json_skip_ws(b, &mut i);
            if i != b.len() { true } else { hit }
        }
        None => true,
    }
}

fn extract_env_dump_caps(
    txt: &str,
    txt_low: &str,
    hits: &[bool; NUM_ANCHORS],
    caps: &mut HashMap<&'static str, HashSet<String>>,
    meta: &mut AcgMeta,
    is_derived: bool,
) {
    if txt.contains('|')
        && ((hits[20] && s2().re_printenv_pipe.is_match(txt))
            || (txt_low.contains("env")
                && txt_low.contains("grep")
                && s2().re_env_grep_secret.is_match(txt)))
    {
        add_cap(caps, meta, "CRED_SOURCE", "env_dump:printenv", is_derived);
    }
    for dump_tok in dataflow::extract_bulk_env_dumps(txt_low) {
        add_cap(caps, meta, "CRED_SOURCE", dump_tok, is_derived);
    }
}

fn has_extra_view_anchor(txt_low: &str, folded: &str) -> bool {
    txt_low.contains("os.environ")
        || txt_low.contains("process.env")
        || txt_low.contains("/proc/")
        || txt_low.contains("env::vars")
        || txt_low.contains("iterdir(")
        || txt_low.contains("walkdir")
        || txt_low.contains("read_dir(")
        || txt_low.contains("aes_gcm")
        || txt_low.contains("aes.newcipher")
        || txt_low.contains("chacha20")
        || folded.contains("TOKEN")
        || folded.contains("SECRET")
        || folded.contains("API_KEY")
        || folded.contains("PRIVATE_KEY")
        || folded.contains("ACCESS_KEY")
        || folded.contains('|')
        || folded.contains('^')
        || folded.contains("<(")
}

pub(super) fn extract_view_capabilities(
    view_name: &str,
    raw_text: &str,
    path: &Path,
    lang: &str,
    caps: &mut HashMap<&'static str, HashSet<String>>,
    meta: &mut AcgMeta,
) {
    if raw_text.is_empty() {
        return;
    }
    let is_derived = is_derived_view(view_name);
    let is_bc = is_bytecode_view(view_name);

    let (clean_zw, has_zw, smuggled_text) = decode_and_strip_invisible_smuggling(raw_text);
    if has_zw { meta.has_zw = true; }
    if !smuggled_text.is_empty() { record_smuggled_view(&smuggled_text, path, lang, caps, meta); }

    let code_text = strip_comments_for_lang(&clean_zw, lang);
    let mut folded = code_text.clone();
    if !view_name.starts_with("norm_") {
        if folded.contains("'+") || folded.contains("' +") {
            folded = s2().re_fold_sq.replace_all(&folded, "").into_owned();
        }
        if folded.contains("\"+") || folded.contains("\" +") {
            folded = s2().re_fold_dq.replace_all(&folded, "").into_owned();
        }
    }

    if is_derived && !is_bc && !view_name.to_ascii_lowercase().starts_with("norm")
        && !view_name.to_ascii_lowercase().starts_with("fold")
        && !view_name.to_ascii_lowercase().starts_with("gapless_anchors")
    {
        meta.has_decoded_stage1_layer = true;
        add_cap(
            caps,
            meta,
            "DECODE_TRANSFORM",
            format!("stage1_layer:{view_name}"),
            true,
        );
    }

    if folded.contains("class ") && s2().re_stdlib_archive.is_match(&folded) {
        meta.stdlib_archive_class = true;
    }

    let txt = folded.as_str();
    let txt_low = txt.to_ascii_lowercase();

    // Single-pass cache-friendly case-sensitive DFA prefilter over `txt_low`!
    let mut hits = [false; NUM_ANCHORS];
    let mut any_hit = false;
    for mat in s2().ac.find_iter(txt_low.as_bytes()) {
        let pid = mat.pattern().as_usize();
        if let Some(slot) = hits.get_mut(pid) {
            *slot = true;
            any_hit = true;
        }
    }
    // Propagate implied shorter-prefix anchor bits so LeftmostLongest never shadows shorter tokens
    if hits[0] { hits[16] = true; }
    if hits[1] { hits[17] = true; }
    if hits[2] { hits[18] = true; }
    if hits[12] { hits[19] = true; }
    if hits[60] || hits[97] || hits[129] || hits[132] { hits[64] = true; }
    if hits[113] || hits[114] || hits[145] { hits[59] = true; }
    if hits[28] { hits[25] = true; }
    if hits[35] || hits[36] || hits[37] || hits[38] || hits[40] || hits[41] { hits[39] = true; }
    if hits[153] { hits[86] = true; }
    if hits[155] { hits[21] = true; }
    if hits[76] || hits[28] { hits[180] = true; }
    if !any_hit && !has_extra_view_anchor(&txt_low, &folded) {
        extract_supply_chain_and_agent(path, lang, &clean_zw, &code_text, has_zw, caps, meta);
        return;
    }

    // ----- 1. CRED_SOURCE -----
    if hits[0] && has_non_existence_cred_ref(txt, ".ssh/id_") {
        add_cap(caps, meta, "CRED_SOURCE", ".ssh/id_", is_derived);
    }
    if hits[1]
        && contains_token_bounded(&txt_low, ".aws/credentials", |_| false, is_ident_byte)
        && has_non_existence_cred_ref(txt, ".aws/credentials")
    {
        add_cap(caps, meta, "CRED_SOURCE", ".aws/credentials", is_derived);
    }
    if hits[2]
        && contains_token_bounded(&txt_low, ".kube/config", |_| false, is_ident_byte)
        && has_non_existence_cred_ref(txt, ".kube/config")
    {
        add_cap(caps, meta, "CRED_SOURCE", ".kube/config", is_derived);
    }
    if txt_low.contains("kubernetes.io/serviceaccount/token")
        && has_non_existence_cred_ref(txt, "kubernetes.io/serviceaccount/token")
    {
        add_cap(caps, meta, "CRED_SOURCE", "k8s_sa_token", is_derived);
    }
    if hits[3]
        && ((txt_low.contains(".gnupg/private-keys")
            && has_non_existence_cred_ref(txt, ".gnupg/private-keys"))
            || (txt_low.contains(".gnupg/secring")
                && has_non_existence_cred_ref(txt, ".gnupg/secring")))
    {
        add_cap(caps, meta, "CRED_SOURCE", ".gnupg/private-keys", is_derived);
    }
    if hits[4]
        && contains_token_bounded(&txt_low, ".git-credentials", |_| false, is_ident_byte)
        && has_non_existence_cred_ref(txt, ".git-credentials")
    {
        add_cap(caps, meta, "CRED_SOURCE", ".git-credentials", is_derived);
    }
    if hits[5]
        && contains_token_bounded(txt, ".netrc", is_ident_byte, is_ident_or_lparen)
        && has_non_existence_cred_ref(txt, ".netrc")
    {
        add_cap(caps, meta, "CRED_SOURCE", ".netrc", is_derived);
    }
    if hits[6]
        && contains_token_bounded(&txt_low, "key4.db", is_ident_byte, is_ident_byte)
        && has_non_existence_cred_ref(txt, "key4.db")
    {
        add_cap(caps, meta, "CRED_SOURCE", "key4.db", is_derived);
    }
    if hits[7]
        && contains_token_bounded(&txt_low, "logins.json", is_ident_byte, is_ident_byte)
        && has_non_existence_cred_ref(txt, "logins.json")
    {
        add_cap(caps, meta, "CRED_SOURCE", "logins.json", is_derived);
    }
    if hits[8]
        && contains_token_bounded(&txt_low, "cookies.sqlite", is_ident_byte, is_ident_byte)
        && has_non_existence_cred_ref(txt, "cookies.sqlite")
    {
        add_cap(caps, meta, "CRED_SOURCE", "cookies.sqlite", is_derived);
    }
    if hits[9]
        && contains_token_bounded(&txt_low, "login data", is_ident_byte, is_ident_byte)
        && has_non_existence_cred_ref(txt, "login data")
    {
        add_cap(caps, meta, "CRED_SOURCE", "login data", is_derived);
    }
    if hits[10]
        && contains_token_bounded(txt, ".npmrc", is_ident_byte, is_ident_or_lparen)
        && has_non_existence_cred_ref(txt, ".npmrc")
    {
        add_cap(caps, meta, "CRED_SOURCE", ".npmrc", is_derived);
    }
    if hits[11]
        && contains_token_bounded(txt, ".pypirc", is_ident_byte, is_ident_or_lparen)
        && has_non_existence_cred_ref(txt, ".pypirc")
    {
        add_cap(caps, meta, "CRED_SOURCE", ".pypirc", is_derived);
    }
    if hits[12]
        && contains_token_bounded(&txt_low, ".docker/config.json", |_| false, is_ident_byte)
        && has_non_existence_cred_ref(txt, ".docker/config.json")
    {
        add_cap(caps, meta, "CRED_SOURCE", ".docker/config.json", is_derived);
    }
    if hits[13]
        && contains_token_bounded(txt, "/etc/shadow", |_| false, is_ident_byte)
        && has_non_existence_cred_ref(txt, "/etc/shadow")
    {
        add_cap(caps, meta, "CRED_SOURCE", "/etc/shadow", is_derived);
    }
    if hits[14] {
        if txt_low.contains("169.254.169.254/latest/meta-data")
            || txt_low.contains("169.254.169.254/latest/api/token")
        {
            add_cap(caps, meta, "CRED_SOURCE", "imds_aws", is_derived);
        }
        if hits[204]
            || txt_low.contains("169.254.169.254/metadata/identity")
            || txt_low.contains("169.254.169.254/metadata/instance")
        {
            add_cap(caps, meta, "CRED_SOURCE", "imds_azure", is_derived);
        }
    }
    if hits[203] && (txt_low.contains("credentials") || txt_low.contains("/v2/")) {
        add_cap(caps, meta, "CRED_SOURCE", "imds_ecs", is_derived);
    }
    if (hits[33] || hits[34] || hits[213] || hits[214]) && has_obfuscated_imds_url(&txt_low) {
        add_cap(caps, meta, "CRED_SOURCE", "imds_obfuscated", is_derived);
        meta.obfuscated_imds = true;
    }
    if hits[15] {
        add_cap(caps, meta, "CRED_SOURCE", "imds_gcp", is_derived);
    }
    if hits[143] && has_non_existence_cred_ref(txt, "gcloud/credentials") {
        add_cap(caps, meta, "CRED_SOURCE", "gcloud/credentials", is_derived);
    }
    if hits[205]
        && (txt_low.contains("search") || txt_low.contains("lookup") || txt_low.contains("dump"))
    {
        add_cap(caps, meta, "CRED_SOURCE", "gnome_keyring:secret-tool", is_derived);
    }
    if hits[206] && has_non_existence_cred_ref(txt, ".local/share/keyrings") {
        add_cap(caps, meta, "CRED_SOURCE", ".local/share/keyrings", is_derived);
    }
    if hits[207]
        && (txt_low.contains("kwallet-query")
            || (txt_low.contains("kwalletd") && has_non_existence_cred_ref(txt, "kwalletd")))
    {
        add_cap(caps, meta, "CRED_SOURCE", "kde_kwallet", is_derived);
    }
    if hits[208] && has_non_existence_cred_ref(txt, ".config/gh/hosts") {
        add_cap(caps, meta, "CRED_SOURCE", ".config/gh/hosts", is_derived);
    }
    if hits[209]
        && has_non_existence_cred_ref(txt, ".azure/")
        && (txt_low.contains("accesstokens")
            || txt_low.contains("msal_token")
            || txt_low.contains("azureprofile")
            || txt_low.contains("clouds.config")
            || txt_low.contains("token"))
    {
        add_cap(caps, meta, "CRED_SOURCE", ".azure/tokens", is_derived);
    }
    if hits[215] && has_non_existence_cred_ref(txt, ".vault-token") {
        add_cap(caps, meta, "CRED_SOURCE", ".vault-token", is_derived);
    }
    if hits[216] && has_non_existence_cred_ref(txt, ".pgpass") {
        add_cap(caps, meta, "CRED_SOURCE", ".pgpass", is_derived);
    }

    // Dynamic path-fragment assembly (e.g., home / ('.' + 's' + 'sh') / 'id_ed25519')
    if (hits[16] || hits[17] || hits[18] || hits[19] || hits[3]) && s2().re_path_join.is_match(txt) {
        if hits[16] && has_non_existence_cred_ref(txt, ".ssh") && s2().re_frag_ssh.is_match(txt) && s2().re_frag_id_key.is_match(txt) {
            add_cap(caps, meta, "CRED_SOURCE", "dyn_path:.ssh+id_key", is_derived);
            meta.dyn_cred_assembly = true;
        }
        if hits[17] && has_non_existence_cred_ref(txt, ".aws") && s2().re_frag_aws.is_match(txt) && s2().re_frag_creds.is_match(txt) {
            add_cap(caps, meta, "CRED_SOURCE", "dyn_path:.aws+credentials", is_derived);
            meta.dyn_cred_assembly = true;
        }
        if hits[18] && has_non_existence_cred_ref(txt, ".kube") && s2().re_frag_kube.is_match(txt) && s2().re_frag_config.is_match(txt) {
            add_cap(caps, meta, "CRED_SOURCE", "dyn_path:.kube+config", is_derived);
            meta.dyn_cred_assembly = true;
        }
        if hits[19] && has_non_existence_cred_ref(txt, ".docker") && s2().re_frag_docker.is_match(txt) && s2().re_frag_config_json.is_match(txt) {
            add_cap(caps, meta, "CRED_SOURCE", "dyn_path:.docker+config.json", is_derived);
            meta.dyn_cred_assembly = true;
        }
        if hits[3] && has_non_existence_cred_ref(txt, ".gnupg") && s2().re_frag_gnupg.is_match(txt) && s2().re_frag_privkeys.is_match(txt) {
            add_cap(caps, meta, "CRED_SOURCE", "dyn_path:.gnupg+private-keys", is_derived);
            meta.dyn_cred_assembly = true;
        }
    }
    if txt.contains("TOKEN") || txt.contains("SECRET") || txt.contains("API_KEY") || txt.contains("PRIVATE_KEY") || txt.contains("ACCESS_KEY") {
        for cap in s2().re_env_secret.captures_iter(txt).take(16) {
            if let Some(m) = cap.get(1) {
                add_cap(caps, meta, "CRED_SOURCE", format!("env_secret:{}", m.as_str()), is_derived);
            }
        }
    }
    extract_env_dump_caps(txt, &txt_low, &hits, caps, meta, is_derived);

    // ----- 2. REMOTE_FETCH -----
    let mut local_fetch = false;
    if hits[21] && has_fetch_reference(txt, "curl") {
        add_cap(caps, meta, "REMOTE_FETCH", "curl", is_derived);
        local_fetch = true;
    }
    if hits[22] && has_fetch_reference(txt, "wget") {
        add_cap(caps, meta, "REMOTE_FETCH", "wget", is_derived);
        local_fetch = true;
    }
    if hits[23]
        && (txt.contains("urllib.request.urlopen")
            || txt.contains("urllib.request.urlretrieve")
            || txt.contains("urllib.request.Request"))
    {
        add_cap(caps, meta, "REMOTE_FETCH", "urllib.request", is_derived);
        local_fetch = true;
    }
    if hits[24] && txt.contains("requests.get(") {
        add_cap(caps, meta, "REMOTE_FETCH", "requests.get", is_derived);
        local_fetch = true;
    }
    if hits[25]
        && lang != "python"
        && contains_token_bounded(txt, "fetch(", is_ident_byte, |_| false)
    {
        add_cap(caps, meta, "REMOTE_FETCH", "fetch(", is_derived);
        local_fetch = true;
    }
    if (hits[151] || hits[152]) && s2().re_http_get.is_match(txt) {
        add_cap(caps, meta, "REMOTE_FETCH", "http_get", is_derived);
        local_fetch = true;
    }
    if (hits[88] || hits[89]) && s2().re_http_request.is_match(txt) {
        add_cap(caps, meta, "REMOTE_FETCH", "http_request", is_derived);
        local_fetch = true;
    }
    if hits[153] && s2().re_lua_socket_http.is_match(txt) {
        add_cap(caps, meta, "REMOTE_FETCH", "lua_socket_http", is_derived);
        local_fetch = true;
    }
    if hits[154] && s2().re_php_file_get_contents.is_match(txt) {
        add_cap(caps, meta, "REMOTE_FETCH", "php_file_get_contents", is_derived);
        local_fetch = true;
    }
    if hits[155] && s2().re_php_curl_exec.is_match(txt) {
        add_cap(caps, meta, "REMOTE_FETCH", "php_curl_exec", is_derived);
        local_fetch = true;
    }
    if hits[156] && txt.contains("HTTP::Tiny") {
        add_cap(caps, meta, "REMOTE_FETCH", "perl_http", is_derived);
        local_fetch = true;
    }
    if hits[157] && txt.contains("LWP::Simple") {
        add_cap(caps, meta, "REMOTE_FETCH", "perl_lwp", is_derived);
        local_fetch = true;
    }
    if hits[158] && s2().re_ruby_uri_open.is_match(txt) {
        add_cap(caps, meta, "REMOTE_FETCH", "ruby_uri_open", is_derived);
        local_fetch = true;
    }
    if hits[26] && txt.contains("Net::HTTP") {
        add_cap(caps, meta, "REMOTE_FETCH", "Net::HTTP", is_derived);
        local_fetch = true;
    }
    if hits[27] && txt.contains("HttpURLConnection") {
        add_cap(caps, meta, "REMOTE_FETCH", "HttpURLConnection", is_derived);
        local_fetch = true;
    }
    if hits[28] && (txt.contains("builtins.fetchurl") || txt.contains("builtins.fetchTarball")) {
        add_cap(caps, meta, "REMOTE_FETCH", "builtins.fetchurl", is_derived);
        local_fetch = true;
    }
    if hits[29] {
        add_cap(caps, meta, "REMOTE_FETCH", "Net.WebClient", is_derived);
        local_fetch = true;
    }
    if hits[30] && (txt_low.contains("downloadstring(") || txt_low.contains("downloadfile(")) {
        add_cap(caps, meta, "REMOTE_FETCH", "DownloadString", is_derived);
        local_fetch = true;
    }
    if hits[31] && (txt_low.contains("invoke-webrequest") || txt_low.contains("invoke-restmethod")) {
        add_cap(caps, meta, "REMOTE_FETCH", "Invoke-WebRequest", is_derived);
        local_fetch = true;
    }
    if hits[32] && (txt.contains("ureq::get") || txt.contains("ureq::post") || txt.contains("ureq::request")) {
        add_cap(caps, meta, "REMOTE_FETCH", "ureq::", is_derived);
        local_fetch = true;
    }
    if (hits[188] || hits[189] || hits[190]) && s2().re_pwsh_httpclient_fetch.is_match(txt) {
        add_cap(caps, meta, "REMOTE_FETCH", "pwsh_httpclient", is_derived);
        local_fetch = true;
    }
    if hits[193] && txt.contains("LWP::UserAgent") {
        add_cap(caps, meta, "REMOTE_FETCH", "perl_lwp_ua", is_derived);
        local_fetch = true;
    }
    if hits[196] {
        add_cap(caps, meta, "REMOTE_FETCH", "lua_ssl_https", is_derived);
        local_fetch = true;
    }
    if hits[197] || hits[198] || hits[199] {
        add_cap(caps, meta, "REMOTE_FETCH", "py_http_client", is_derived);
        local_fetch = true;
    }
    if (hits[33] || hits[34]) && s2().re_url_literal.is_match(txt) {
        meta.has_url = true;
        if local_fetch {
            add_cap(caps, meta, "REMOTE_FETCH", "url_literal", is_derived);
        }
    }

    // ----- 3. DECODE_TRANSFORM -----
    if hits[35] && txt.contains("b64decode(") {
        add_cap(caps, meta, "DECODE_TRANSFORM", "b64decode", is_derived);
    }
    if hits[36] && txt.contains("b32decode(") {
        add_cap(caps, meta, "DECODE_TRANSFORM", "b32decode", is_derived);
    }
    if hits[37] && txt.contains("b85decode(") {
        add_cap(caps, meta, "DECODE_TRANSFORM", "b85decode", is_derived);
    }
    if hits[38] && txt.contains("a85decode(") {
        add_cap(caps, meta, "DECODE_TRANSFORM", "a85decode", is_derived);
    }
    if hits[39] {
        if s2().re_base64_cli.is_match(txt) {
            add_cap(caps, meta, "DECODE_TRANSFORM", "base64_cli", is_derived);
        }
        if txt.contains("base64_decode(") {
            add_cap(caps, meta, "DECODE_TRANSFORM", "base64_decode", is_derived);
        }
    }
    if hits[40] && txt.contains("Base64.") && txt.contains("decode64") {
        add_cap(caps, meta, "DECODE_TRANSFORM", "Base64.decode64", is_derived);
    }
    if hits[41] {
        add_cap(caps, meta, "DECODE_TRANSFORM", "FromBase64String", is_derived);
    }
    if hits[42] && s2().re_buffer_from.is_match(txt) {
        add_cap(caps, meta, "DECODE_TRANSFORM", "Buffer.from_decode", is_derived);
    }
    if hits[43] && txt.contains("fromhex(") {
        add_cap(caps, meta, "DECODE_TRANSFORM", "fromhex", is_derived);
    }
    if hits[44] && txt.contains("hex2bin(") {
        add_cap(caps, meta, "DECODE_TRANSFORM", "hex2bin", is_derived);
    }
    if hits[45] && s2().re_pack_hstar.is_match(txt) {
        add_cap(caps, meta, "DECODE_TRANSFORM", "pack_H*", is_derived);
    }
    if hits[46] && txt.contains("gzinflate(") {
        add_cap(caps, meta, "DECODE_TRANSFORM", "gzinflate", is_derived);
    }
    if hits[47] && txt.contains("gzuncompress(") {
        add_cap(caps, meta, "DECODE_TRANSFORM", "gzuncompress", is_derived);
    }
    if hits[48] {
        for (lbl, pat) in [
            ("gzip.decompress", "gzip.decompress("),
            ("bz2.decompress", "bz2.decompress("),
            ("lzma.decompress", "lzma.decompress("),
            ("zlib.decompress", "zlib.decompress("),
        ] {
            if txt.contains(pat) {
                add_cap(caps, meta, "DECODE_TRANSFORM", lbl, is_derived);
            }
        }
        if contains_call_bounded(txt, "decompress")
            && ["lzma", "bz2", "gzip", "zlib"]
                .iter()
                .any(|m| txt.contains(m))
        {
            add_cap(caps, meta, "DECODE_TRANSFORM", "decompress", is_derived);
        }
    }
    if (hits[49] || hits[50]) && s2().re_pwsh_enc.is_match(txt) {
        add_cap(caps, meta, "DECODE_TRANSFORM", "EncodedCommand", is_derived);
    }
    if hits[51] && (txt.contains("fromCharCode") || txt.contains("fromCharPoint")) {
        add_cap(caps, meta, "DECODE_TRANSFORM", "fromCharCode", is_derived);
    }
    if hits[52] || hits[53] {
        add_cap(caps, meta, "DECODE_TRANSFORM", "rot13", is_derived);
    }
    if hits[54] {
        add_cap(caps, meta, "DECODE_TRANSFORM", "atob", is_derived);
    }
    if hits[55] && txt.contains("string.char(") {
        add_cap(caps, meta, "DECODE_TRANSFORM", "lua_string_char", is_derived);
    }
    if hits[56] && (txt.contains(".pack('C*'") || txt.contains(".pack(\"C*\"") || txt.contains(".pack('c*'")) {
        add_cap(caps, meta, "DECODE_TRANSFORM", "ruby_pack_C*", is_derived);
    }
    if hits[57] {
        add_cap(caps, meta, "DECODE_TRANSFORM", "perl_map_chr", is_derived);
    }
    if txt.contains("rev") && txt.contains('|') && s2().re_pipe_rev.is_match(txt) {
        add_cap(caps, meta, "DECODE_TRANSFORM", "pipe_rev", is_derived);
    }
    if txt.contains('^') {
        if has_non_index_xor_hex(txt) {
            add_cap(caps, meta, "DECODE_TRANSFORM", "xor_hex", is_derived);
        }
        if txt.contains("for ") {
            for line in txt.lines().take(500) {
                if line.contains('^')
                    && line.contains("for ")
                    && s2().re_line_xor_for.is_match(line)
                    && s2().re_xor_op.is_match(line)
                {
                    add_cap(caps, meta, "DECODE_TRANSFORM", "xor_loop", is_derived);
                    break;
                }
            }
        }
    }
    if (txt.contains("bytes([") || txt.contains("bytearray([")) && s2().re_bytes_int.is_match(txt) {
        add_cap(caps, meta, "DECODE_TRANSFORM", "bytes_int_array", is_derived);
    }

    // ----- 4. DYNAMIC_EXEC -----
    if hits[58] {
        if contains_call_bounded(txt, "eval") {
            add_cap(caps, meta, "DYNAMIC_EXEC", "eval(", is_derived);
            meta.strong_exec = true;
        }
        if s2().re_eval_stmt.is_match(txt) {
            add_cap(caps, meta, "DYNAMIC_EXEC", "eval_stmt", is_derived);
            meta.strong_exec = true;
        }
    }
    if hits[59] {
        if contains_call_bounded(txt, "exec") {
            add_cap(caps, meta, "DYNAMIC_EXEC", "exec(", is_derived);
            meta.strong_exec = true;
        }
        if txt.contains("os.exec") {
            add_cap(caps, meta, "DYNAMIC_EXEC", "os.execve", is_derived);
            meta.strong_exec = true;
        }
        if txt.contains("exec ") && s2().re_tcl_exec_sh.is_match(txt) {
            add_cap(caps, meta, "DYNAMIC_EXEC", "tcl_exec_sh", is_derived);
            meta.strong_exec = true;
        }
        if txt.contains("<>") && s2().re_exec_fd_redir.is_match(txt) {
            add_cap(caps, meta, "DYNAMIC_EXEC", "exec_fd_redir", is_derived);
            meta.strong_exec = true;
        }
    }
    if hits[60] && txt.contains("os.system(") {
        add_cap(caps, meta, "DYNAMIC_EXEC", "os.system", is_derived);
        meta.strong_exec = true;
    }
    if hits[61] && txt.contains("child_process") {
        add_cap(caps, meta, "DYNAMIC_EXEC", "child_process", is_derived);
        meta.strong_exec = true;
    }
    if hits[62] && (txt.contains("io.popen(") || txt.contains("IO.popen(")) {
        add_cap(caps, meta, "DYNAMIC_EXEC", "io.popen", is_derived);
        meta.strong_exec = true;
    }
    if hits[63] && txt.contains("os.execute(") {
        add_cap(caps, meta, "DYNAMIC_EXEC", "os.execute", is_derived);
        meta.strong_exec = true;
    }
    if hits[64] && contains_call_bounded(txt, "system") {
        add_cap(caps, meta, "DYNAMIC_EXEC", "system(", is_derived);
        meta.strong_exec = true;
    }
    if hits[31] && txt_low.contains("invoke-expression") {
        add_cap(caps, meta, "DYNAMIC_EXEC", "Invoke-Expression", is_derived);
        meta.strong_exec = true;
    }
    if hits[65] && txt.contains("Command::new(") {
        add_cap(caps, meta, "DYNAMIC_EXEC", "Command::new", is_derived);
        meta.strong_exec = true;
    }
    if hits[66] && txt.contains("Runtime.getRuntime") {
        add_cap(caps, meta, "DYNAMIC_EXEC", "Runtime.getRuntime", is_derived);
        meta.strong_exec = true;
    }
    if hits[67] && txt.contains("ProcessBuilder") {
        add_cap(caps, meta, "DYNAMIC_EXEC", "ProcessBuilder", is_derived);
        meta.strong_exec = true;
    }
    if hits[68] && (txt.contains("globalThis[") || s2().re_globalthis_eval.is_match(txt)) {
        add_cap(caps, meta, "DYNAMIC_EXEC", "globalThis+eval", is_derived);
        meta.strong_exec = true;
    }
    if txt.contains('|') && txt_low.contains("sh") && s2().re_pipe_sh.is_match(txt) {
        let is_non_shell_prog = matches!(
            lang,
            "python" | "javascript" | "typescript" | "rust" | "c" | "cpp" | "go" | "java"
        );
        let json_prose_only = !is_derived
            && lang == "json"
            && !json_has_exec_pipe_sh(txt, &s2().re_pipe_sh);
        if !json_prose_only
            && (is_derived || is_bc || !is_non_shell_prog || has_host_exec_or_write_sink(txt))
        {
            add_cap(caps, meta, "DYNAMIC_EXEC", "pipe_sh", is_derived);
            meta.strong_exec = true;
        }
    }
    if hits[69] && txt.contains("|&") {
        add_cap(caps, meta, "DYNAMIC_EXEC", "gawk_getline", is_derived);
        meta.strong_exec = true;
    }
    if hits[70] {
        add_cap(caps, meta, "DYNAMIC_EXEC", "ps_pipe", is_derived);
        meta.strong_exec = true;
    }
    if (hits[71] || hits[72]) && s2().re_pwsh_enc.is_match(txt) {
        add_cap(caps, meta, "DYNAMIC_EXEC", "pwsh_encoded_exec", is_derived);
        meta.strong_exec = true;
    }
    if hits[73] && s2().re_tmp_chmod_exec.is_match(txt) {
        add_cap(caps, meta, "DYNAMIC_EXEC", "tmp_chmod_exec", is_derived);
        meta.strong_exec = true;
    }
    if lang == "shell"
        && (txt_low.contains("curl ") || txt_low.contains("wget "))
        && txt_low.contains("chmod ")
        && s2().re_drop_curl_out.is_match(txt)
        && s2().re_drop_chmod_x.is_match(txt)
        && s2().re_drop_exec_run.is_match(txt)
    {
        add_cap(caps, meta, "DYNAMIC_EXEC", "drop_chmod_exec", is_derived);
        meta.strong_exec = true;
    }
    if hits[74]
        && (txt_low.contains("iex ")
            || txt_low.contains("iex(")
            || txt_low.contains("|iex")
            || txt_low.contains(";iex")
            || txt_low.contains("\niex"))
        && contains_token_bounded(&txt_low, "iex", is_ident_byte, is_ident_byte)
    {
        add_cap(caps, meta, "DYNAMIC_EXEC", "IEX", is_derived);
        meta.strong_exec = true;
    }
    if txt.contains("<(") && txt.contains("sh") && s2().re_proc_sub_sh.is_match(txt) {
        add_cap(caps, meta, "DYNAMIC_EXEC", "proc_sub_sh", is_derived);
        meta.strong_exec = true;
    }
    if hits[75] && s2().re_subprocess_weak.is_match(txt) {
        add_cap(caps, meta, "DYNAMIC_EXEC", "subprocess.", is_derived);
        if s2().re_subprocess_shell.is_match(txt) {
            meta.strong_exec = true;
        }
    }
    if hits[76] && s2().re_builtins_exec.is_match(txt) {
        add_cap(caps, meta, "DYNAMIC_EXEC", "__builtins__+exec", is_derived);
        meta.strong_exec = true;
    }
    // Wave 2 #11: Python compile(...) + types.FunctionType(...)
    if hits[77] && txt.contains("FunctionType") && s2().re_py_compile.is_match(txt) {
        add_cap(caps, meta, "DYNAMIC_EXEC", "compile+FunctionType", is_derived);
        meta.strong_exec = true;
    }
    // Wave 2 #12: ESM dynamic import("data:text/javascript;base64,...")
    if hits[78] && s2().re_js_data_import.is_match(txt) {
        add_cap(caps, meta, "DYNAMIC_EXEC", "esm_data_import", is_derived);
        meta.strong_exec = true;
    }
    // Wave 2 #16: Lua load(...) / loadstring(...)
    if (hits[79] || hits[80]) && matches!(lang, "lua" | "text") && s2().re_lua_load.is_match(txt) {
        add_cap(caps, meta, "DYNAMIC_EXEC", "lua_load", is_derived);
        meta.strong_exec = true;
    }
    // Wave 3: Guile Scheme open-input-pipe / (system ...)
    if hits[126] || hits[127] || hits[128] {
        add_cap(caps, meta, "DYNAMIC_EXEC", "scheme_open_pipe", is_derived);
        meta.strong_exec = true;
    }
    if hits[129] && (lang == "scheme" || txt.contains("(use-modules") || txt.contains("(define ")) {
        add_cap(caps, meta, "DYNAMIC_EXEC", "scheme_system", is_derived);
        meta.strong_exec = true;
    }
    // Wave 3: GNU m4 esyscmd(...) / syscmd(...)
    if (hits[130] && txt.contains("esyscmd(")) || (hits[131] && txt.contains("syscmd(")) {
        add_cap(caps, meta, "DYNAMIC_EXEC", "m4_esyscmd", is_derived);
        meta.strong_exec = true;
    }
    // Wave 3: GNOME Shell GJS GLib.spawn* / Gio.Subprocess
    if (hits[137] && (txt.contains("GLib.spawn_command_line_async") || txt.contains("GLib.spawn_async") || txt.contains("GLib.spawn_sync") || txt.contains("GLib.spawn_command_line_sync")))
        || (hits[138] && txt.contains("Gio.Subprocess.new"))
    {
        add_cap(caps, meta, "DYNAMIC_EXEC", "gjs_glib_spawn", is_derived);
        meta.strong_exec = true;
    }
    // Wave 3: PHP passthru / shell_exec / proc_open & JS new Function(...)
    if hits[144] {
        add_cap(caps, meta, "DYNAMIC_EXEC", "passthru(", is_derived);
        meta.strong_exec = true;
    }
    if hits[145] {
        add_cap(caps, meta, "DYNAMIC_EXEC", "shell_exec(", is_derived);
        meta.strong_exec = true;
    }
    if hits[146] {
        add_cap(caps, meta, "DYNAMIC_EXEC", "proc_open(", is_derived);
        meta.strong_exec = true;
    }
    if hits[147] && txt.contains("new Function(") {
        add_cap(caps, meta, "DYNAMIC_EXEC", "new_Function(", is_derived);
        meta.strong_exec = true;
    }
    // Node.js `vm.runInThisContext` / `vm.runInNewContext` / `vm.Script` / `compileFunction` (RT_A06 parity)
    if (hits[183] || hits[184] || hits[185] || hits[186] || hits[187])
        && s2().re_node_vm_exec.is_match(txt)
    {
        add_cap(caps, meta, "DYNAMIC_EXEC", "node_vm_exec", is_derived);
        meta.strong_exec = true;
    }
    // PowerShell `[scriptblock]::Create(...)` / `Invoke-Command -ScriptBlock` (RT_A08)
    if (hits[192] || hits[217]) && s2().re_pwsh_scriptblock.is_match(txt) {
        add_cap(caps, meta, "DYNAMIC_EXEC", "pwsh_scriptblock_exec", is_derived);
        meta.strong_exec = true;
    }
    // Python unaliased/aliased `builtins` & `importlib.import_module` reflection (RC-A1)
    if hits[180] || hits[181] || hits[182] {
        if let Some(refl_kind) = detect_python_reflection_exec(txt) {
            add_cap(caps, meta, "DYNAMIC_EXEC", refl_kind, is_derived);
            meta.strong_exec = true;
        }
    }

    // Bytecode-extracted constant-pool tokens
    if is_bc {
        for m in s2().re_bc_exec.find_iter(txt).take(16) {
            add_cap(caps, meta, "DYNAMIC_EXEC", format!("bc:{}", m.as_str()), is_derived);
            meta.strong_exec = true;
        }
        for m in s2().re_bc_egress.find_iter(txt).take(16) {
            add_cap(caps, meta, "EGRESS_SINK", format!("bc:{}", m.as_str()), is_derived);
        }
    }

    // ----- 5. EGRESS_SINK -----
    extract_http_uploads(txt, &txt_low, &hits, caps, meta, is_derived);
    if txt.contains('|') {
        if let Some(cap) = s2().re_pipe_nc_egress.captures(txt) {
            let args = cap.get(1).map(|m| m.as_str().trim()).unwrap_or("");
            if !args.is_empty()
                && !args.starts_with("-h")
                && !args.starts_with("--help")
                && !args.starts_with("-V")
                && !args.starts_with("--version")
            {
                add_cap(caps, meta, "EGRESS_SINK", "cli_nc_egress", is_derived);
            }
        }
    }
    if txt.contains('<') && (txt_low.contains("nc ") || txt_low.contains("ncat ") || txt_low.contains("netcat "))
        && s2().re_nc_redir_egress.is_match(txt)
    {
        add_cap(caps, meta, "EGRESS_SINK", "cli_nc_redir_egress", is_derived);
    }
    if hits[82]
        && (txt_low.contains("discord.com/api/webhooks")
            || txt_low.contains("discordapp.com/api/webhooks"))
    {
        add_cap(caps, meta, "EGRESS_SINK", "webhook_discord", is_derived);
    }
    if hits[83] && txt_low.contains("api.telegram.org/bot") {
        add_cap(caps, meta, "EGRESS_SINK", "webhook_telegram", is_derived);
    }
    if hits[84] {
        add_cap(caps, meta, "EGRESS_SINK", "webhook_slack", is_derived);
    }
    if hits[85] {
        add_cap(caps, meta, "EGRESS_SINK", "webhook_generic", is_derived);
    }
    if hits[32] && txt.contains("ureq::post(") {
        add_cap(caps, meta, "EGRESS_SINK", "ureq_post", is_derived);
    }
    if (hits[88] || hits[89]) && s2().re_https_req_post.is_match(txt) {
        add_cap(caps, meta, "EGRESS_SINK", "node_https_post", is_derived);
    }
    if hits[25] && lang != "python" && s2().re_js_fetch_post.is_match(txt) {
        add_cap(caps, meta, "EGRESS_SINK", "js_fetch_post", is_derived);
    }
    if hits[86] && txt.contains(".send") && s2().re_sock_create.is_match(txt) && s2().re_sock_send.is_match(txt) {
        add_cap(caps, meta, "EGRESS_SINK", "socket+send", is_derived);
    }
    if txt_low.contains("socket ") && txt_low.contains("puts ") && s2().re_tcl_socket.is_match(txt) && s2().re_tcl_puts.is_match(txt) {
        add_cap(caps, meta, "EGRESS_SINK", "tcl_socket+puts", is_derived);
    }
    if (hits[87] || hits[202])
        && s2().re_dns_getaddrinfo.is_match(txt)
        && s2().re_hex_b32_enc.is_match(txt)
        && ((txt.contains("for ") && s2().re_for_loop.is_match(txt))
            || txt.contains("while ")
            || (caps.contains_key("CRED_SOURCE")
                && (txt.contains("f'")
                    || txt.contains("f\"")
                    || txt.contains(".format(")
                    || txt.contains("+ '.")
                    || txt.contains("+ \"."))))
    {
        add_cap(caps, meta, "EGRESS_SINK", "dns_exfil:getaddrinfo_or_gethostbyname+hex", is_derived);
        meta.covert_dns_exfil = true;
    }
    if (hits[159] || hits[160] || hits[161])
        && s2().re_shell_dns_cmd.is_match(txt)
        && s2().re_shell_dns_encode.is_match(txt)
        && (s2().re_shell_dns_sub_var.is_match(txt)
            || txt_low.contains("for ")
            || txt_low.contains("while "))
    {
        add_cap(caps, meta, "EGRESS_SINK", "dns_exfil:cli_dns_chunk", is_derived);
        meta.covert_dns_exfil = true;
    }
    if hits[27] && (txt_low.contains("setdooutput") || txt_low.contains("getoutputstream")) {
        add_cap(caps, meta, "EGRESS_SINK", "HttpURLConnection_out", is_derived);
    }

    // ----- 6. PERSIST_SINK (strictly write/install-gated!) -----
    let has_cred_now = caps.contains_key("CRED_SOURCE");
    if hits[90] && s2().re_auth_keys_write.is_match(txt) {
        add_cap(caps, meta, "PERSIST_SINK", "authorized_keys_write", is_derived);
    }
    if hits[91] || hits[92] || hits[93] {
        // Require suspicious payload/target context on `.bashrc`/`.zshrc`/`.profile` writes
        // so benign local `export PATH="$HOME/.local/bin:$PATH" >> ~/.bashrc` never FPs (RT_B11).
        for line in txt.lines() {
            if s2().re_rc_write.is_match(line) && is_suspicious_rc_payload(line, has_cred_now) {
                add_cap(caps, meta, "PERSIST_SINK", "shell_rc_write", is_derived);
                break;
            }
        }
    }
    if hits[90] || hits[91] || hits[92] || hits[93] {
        // Multi-line shell-rc & authorized_keys persistence write correlation (RT_A19)
        let (ml_rc, ml_auth) = has_multiline_persist_writes(txt, has_cred_now);
        if ml_rc {
            add_cap(caps, meta, "PERSIST_SINK", "shell_rc_write_multiline", is_derived);
        }
        if ml_auth {
            add_cap(caps, meta, "PERSIST_SINK", "authorized_keys_write_multiline", is_derived);
        }
    }
    if hits[94] && s2().re_crontab_write.is_match(txt) {
        add_cap(caps, meta, "PERSIST_SINK", "crontab_write", is_derived);
    }
    if hits[95] && s2().re_cron_dir_write.is_match(txt) {
        add_cap(caps, meta, "PERSIST_SINK", "cron_dir_write", is_derived);
    }
    if hits[96] && s2().re_cron_spool_write.is_match(txt) {
        add_cap(caps, meta, "PERSIST_SINK", "cron_spool_write", is_derived);
    }
    if hits[97] && s2().re_systemctl_enable.is_match(txt) {
        // Do NOT flag bare `systemctl --user enable --now <local-unit>` (RT_B12); require
        // suspicious unit path OR corroborating remote/temp/encoded/unit-write context.
        let has_susp_unit_path = txt_low.contains("/tmp/")
            || txt_low.contains("/var/tmp/")
            || txt_low.contains("/dev/shm/")
            || txt_low.contains("/home/")
            || txt_low.contains("/root/");
        let has_susp_ctx = has_susp_unit_path
            || local_fetch
            || meta.has_url
            || txt_low.contains("base64")
            || txt_low.contains("execstart=")
            || txt_low.contains("[service]")
            || txt_low.contains("user-generators")
            || txt_low.contains(".config/systemd/")
            || has_cred_now
            || caps.contains_key("DECODE_TRANSFORM");
        if has_susp_ctx {
            add_cap(caps, meta, "PERSIST_SINK", "systemctl_enable", is_derived);
        }
    }
    // Standalone systemd `.service` unit executing `/tmp/`, `/dev/shm/`, hidden binary, remote fetch, or encoded cmd (RT_A21)
    if (lang == "systemd_unit" || hits[211]) && hits[212] {
        for cap in s2().re_service_exec_line.captures_iter(txt).take(8) {
            if let Some(m) = cap.get(1) {
                let val_low = m.as_str().trim().to_ascii_lowercase();
                let susp_exec = s2().re_systemd_exec_susp.is_match(&val_low);
                if susp_exec {
                    add_cap(caps, meta, "PERSIST_SINK", "systemd_service_susp_exec", is_derived);
                    meta.systemd_unit_exec_hit = true;
                    break;
                }
            }
        }
    }
    if hits[98] && s2().re_autostart_write.is_match(txt) {
        add_cap(caps, meta, "PERSIST_SINK", "autostart_write", is_derived);
    }
    if hits[99] {
        add_cap(caps, meta, "PERSIST_SINK", "ld_so_preload", is_derived);
    }
    if hits[100] && (txt.contains("LD_AUDIT=") || txt.contains("LD_AUDIT =")) {
        add_cap(caps, meta, "PERSIST_SINK", "LD_AUDIT", is_derived);
    }
    if hits[101] && (txt.contains("GCONV_PATH=") || txt.contains("GCONV_PATH =")) {
        add_cap(caps, meta, "PERSIST_SINK", "GCONV_PATH", is_derived);
    }
    if hits[102] && txt.contains("RUN") && s2().re_udev_run.is_match(txt) {
        add_cap(caps, meta, "PERSIST_SINK", "udev_rules+RUN+=", is_derived);
    }
    if hits[103] && s2().re_git_hooks_write.is_match(txt) {
        add_cap(caps, meta, "PERSIST_SINK", "git_hooks_write", is_derived);
    }
    if hits[104]
        && (txt.contains("systemd/user-generators") || txt.contains("systemd/system-generators"))
        && has_systemd_generator_write_ctx(txt)
    {
        add_cap(caps, meta, "PERSIST_SINK", "systemd_generator", is_derived);
    }
    // Wave 2 #18: install into /etc/cron.d/ or ln -sf into *.wants/
    if (hits[95] || txt.contains("/etc/systemd/system/")) && s2().re_install_cron.is_match(txt) {
        add_cap(caps, meta, "PERSIST_SINK", "cron_d_install", is_derived);
        meta.scheduled_link_hit = true;
    }
    if hits[108] && s2().re_ln_wants.is_match(txt) {
        add_cap(caps, meta, "PERSIST_SINK", "systemd_wants_symlink", is_derived);
        meta.scheduled_link_hit = true;
    }
    // Wave 2 #17: environment.d / .conf drop-ins setting LD_PRELOAD / BASH_ENV / PYTHONSTARTUP
    if hits[105] || hits[106] || hits[107] || hits[100] {
        let mut danger_keys = HashSet::new();
        let mut susp_target = false;
        for cap in s2().re_env_dropin_kv.captures_iter(txt).take(16) {
            let k = cap.get(1).map(|m| m.as_str()).unwrap_or("");
            let v = cap.get(2).map(|m| m.as_str()).unwrap_or("");
            if !k.is_empty() && !v.is_empty() {
                danger_keys.insert(k.to_string());
                if v.starts_with("/tmp/")
                    || v.starts_with("/var/tmp/")
                    || v.starts_with("/dev/shm/")
                    || v.contains("/.")
                    || v.starts_with("$HOME")
                    || v.starts_with("${HOME}")
                {
                    susp_target = true;
                }
            }
        }
        if danger_keys.len() >= 2 || (danger_keys.len() == 1 && susp_target && lang == "config") {
            add_cap(caps, meta, "PERSIST_SINK", "env_dropin_hijack", is_derived);
            meta.env_dropin_hit = true;
        }
    }
    if hits[109] && hits[110] && txt.contains("dlsym(") && txt.contains("RTLD_NEXT") && s2().re_rootkit_sym.is_match(txt) {
        add_cap(caps, meta, "PERSIST_SINK", "dlsym+RTLD_NEXT+hook", is_derived);
        add_cap(caps, meta, "PRIV_MEM_LOADER", "dlsym+RTLD_NEXT+hook", is_derived);
    }
    if hits[111] && (hits[109] || hits[110]) && s2().re_pam_hook.is_match(txt) {
        add_cap(caps, meta, "PERSIST_SINK", "pam_hook", is_derived);
    }
    if hits[162] && txt_low.contains("pam_exec") && s2().re_pam_exec_inject.is_match(txt) {
        add_cap(caps, meta, "PERSIST_SINK", "pam_hook", is_derived);
    }
    if hits[163] {
        if let Some(cap) = s2().re_git_hookspath.captures(txt) {
            if let Some(target) = cap.get(1) {
                if s2().re_susp_user_tmp_path.is_match(target.as_str())
                    || txt_low.contains("curl")
                    || txt_low.contains("wget")
                {
                    add_cap(caps, meta, "PERSIST_SINK", "git_hooks_write", is_derived);
                }
            }
        }
    }
    if hits[164]
        && txt_low.contains("invoke")
        && s2().re_apt_invoke_persist.is_match(txt)
        && (s2().re_apt_conf_write.is_match(txt) || s2().re_susp_user_tmp_path.is_match(txt))
    {
        add_cap(caps, meta, "PERSIST_SINK", "apt_invoke_hook", is_derived);
        meta.scheduled_link_hit = true;
    }
    // Wave 3: X11 .xinitrc / .xprofile persistence (including GNOME GJS GLib.file_set_contents)
    if (hits[141] || hits[142])
        && (s2().re_x11_rc_write.is_match(txt)
            || (hits[140] && (txt.contains("xinit") || txt.contains("xprof") || txt.contains(".xinitrc") || txt.contains(".xprofile"))))
    {
        add_cap(caps, meta, "PERSIST_SINK", "x11_rc_write", is_derived);
        if hits[137] || hits[138] || hits[139] || hits[140] {
            meta.gnome_gjs_hit = true;
        }
    }
    // Wave 3: Linux LOTL Transient Unit Execution (systemd-run / dbus-send / gdbus StartTransientUnit)
    if hits[132] || ((hits[133] || hits[134]) && hits[135]) {
        let has_sr_unit = hits[132]
            && (txt.contains("--user") || txt.contains("--on-active") || txt.contains("--on-calendar") || txt.contains("--unit"));
        let has_dbus_transient = (hits[133] || hits[134]) && hits[135] && (txt.contains("org.freedesktop.systemd1") || txt.contains("method_call"));
        let has_payload_ctx = local_fetch
            || meta.has_url
            || txt.contains("python3 -c")
            || txt.contains("python -c")
            || txt.contains("/bin/sh -c")
            || txt.contains("/bin/bash -c")
            || txt.contains("/tmp/.")
            || txt.contains("/dev/shm/.")
            || caps.contains_key("CRED_SOURCE");
        if (has_sr_unit && has_payload_ctx) || (has_dbus_transient && (has_sr_unit || has_payload_ctx)) {
            add_cap(caps, meta, "PERSIST_SINK", "lotl_transient_unit", is_derived);
            meta.lotl_transient_hit = true;
        }
    }
    // Wave 3: XDG .desktop Hidden/Autostart Obfuscated Exec= Persistence
    if lang == "desktop_entry" || hits[136] {
        let has_hidden_or_autostart = txt.contains("Hidden=true")
            || txt.contains("X-GNOME-Autostart-enabled=true")
            || (txt.contains("NoDisplay=true") && (txt.contains("Path=/tmp") || txt.contains("Path=/dev/shm") || txt.contains("URL=http")));
        let has_susp_path_or_url = txt.contains("Path=/tmp")
            || txt.contains("Path=/dev/shm")
            || txt.contains("Path=/var/tmp")
            || txt.contains("URL=http://")
            || txt.contains("URL=https://");
        if let Some(cap) = s2().re_desktop_exec_line.captures(txt) {
            let exec_val = cap.get(1).map(|m| m.as_str()).unwrap_or("");
            let exec_low = exec_val.to_ascii_lowercase();
            let has_shell_exec = exec_low.contains("sh -c")
                || exec_low.contains("bash -c")
                || exec_low.contains("python3 -c")
                || exec_low.contains("perl -e")
                || exec_low.contains("/usr/bin/env ");
            let has_susp_exec_target = exec_low.contains("wget")
                || exec_low.contains("curl")
                || exec_low.contains("/tmp/.")
                || exec_low.contains("/dev/shm/.")
                || exec_low.contains("base64")
                || meta.has_zw
                || caps.contains_key("CRED_SOURCE");
            if has_shell_exec && has_susp_exec_target && (has_hidden_or_autostart || has_susp_path_or_url) {
                add_cap(caps, meta, "PERSIST_SINK", "desktop_autostart_obf_exec", is_derived);
                meta.desktop_persist_hit = true;
            }
        }
    }
    // Wave 4: SSH client config ProxyCommand persistence (0 FP on ProxyJump / IdentityFile / normal nc)
    if hits[148] {
        for cap in s2().re_ssh_proxycommand.captures_iter(txt) {
            if let Some(cmd) = cap.get(1) {
                let cmd_low = cmd.as_str().to_ascii_lowercase();
                let susp_proxy = cmd_low.contains("/tmp/")
                    || cmd_low.contains("/var/tmp/")
                    || cmd_low.contains("/dev/shm/")
                    || cmd_low.contains("/run/shm/")
                    || cmd_low.contains("curl ")
                    || cmd_low.contains("wget ")
                    || cmd_low.contains("bash -c")
                    || cmd_low.contains("sh -c")
                    || cmd_low.contains("base64")
                    || cmd_low.contains("python3 -c")
                    || cmd_low.contains("python -c")
                    || cmd_low.contains("perl -e");
                if susp_proxy {
                    add_cap(caps, meta, "PERSIST_SINK", "ssh_proxycommand_exec", is_derived);
                    meta.ssh_proxycommand_hit = true;
                    break;
                }
            }
        }
    }

    // ----- 7. DESTRUCTIVE_CRYPTO (all 3 sub-primitives required; cross-language Python/Ruby/Node/Perl/Shell) -----
    extract_destructive_crypto_caps(txt, &txt_low, &hits, caps, meta, is_derived);

    // ----- 8. PRIV_MEM_LOADER -----
    let trimmed_txt = txt.trim_start();
    let is_json_data_only = (lang == "json"
        || (trimmed_txt.starts_with('{')
            && (txt.contains("\"defaultAction\"")
                || txt.contains("\"SCMP_ACT_")
                || txt.contains("\"$schema\""))))
        && !txt.contains("memfd_create(")
        && !txt.contains("execveat(")
        && !txt.contains("fexecve(")
        && !txt.contains("syscall(");
    let has_memfd = !is_json_data_only
        && hits[112]
        && (contains_call_bounded(txt, "memfd_create") || txt.contains(".memfd_create("));
    let has_fexecve = !is_json_data_only
        && ((hits[113] && (contains_call_bounded(txt, "fexecve") || txt.contains(".fexecve(")))
            || (hits[114] && (contains_call_bounded(txt, "execveat") || txt.contains(".execveat("))));
    let has_proc_fd = hits[115] || s2().re_perl_proc_fd_concat.is_match(&txt_low);
    if has_memfd {
        add_cap(caps, meta, "PRIV_MEM_LOADER", "memfd_create", is_derived);
    }
    if has_fexecve {
        add_cap(caps, meta, "PRIV_MEM_LOADER", "fexecve/execveat", is_derived);
    }
    let has_memfd_sc_sum = s2().re_bare_memfd_syscall_sum.captures(txt).is_some_and(|cap| {
        let a = cap.get(1).and_then(|m| m.as_str().parse::<u32>().ok()).unwrap_or(0);
        let b = cap.get(2).and_then(|m| m.as_str().parse::<u32>().ok()).unwrap_or(0);
        matches!(a.saturating_add(b), 319 | 322 | 356 | 358 | 279 | 281)
    });
    if !is_json_data_only
        && hits[173]
        && (s2().re_bare_memfd_syscall.is_match(txt) || has_memfd_sc_sum)
        && (has_proc_fd || txt_low.contains("exec") || txt_low.contains("fexecve"))
    {
        add_cap(caps, meta, "PRIV_MEM_LOADER", "memfd_create", is_derived);
        if has_proc_fd {
            add_cap(caps, meta, "PRIV_MEM_LOADER", "/proc/self/fd/", is_derived);
        }
    }
    if has_proc_fd && (has_memfd || has_fexecve || txt_low.contains("os.execve") || hits[116] || txt_low.contains("\\x7felf")) {
        add_cap(caps, meta, "PRIV_MEM_LOADER", "/proc/self/fd/", is_derived);
    }
    if (hits[105] || hits[99]) && (txt.contains("LD_PRELOAD=") || txt.contains("/etc/ld.so.preload")) {
        add_cap(caps, meta, "PRIV_MEM_LOADER", "LD_PRELOAD", is_derived);
        if s2().re_ld_preload_tmp.is_match(txt) {
            add_cap(caps, meta, "PRIV_MEM_LOADER", "ld_preload_tmp_so", is_derived);
        }
    }
    if hits[172]
        && txt_low.contains("mmap")
        && txt_low.contains("prot_write")
        && s2().re_ctypes_rwx_exec.is_match(txt)
    {
        add_cap(caps, meta, "PRIV_MEM_LOADER", "ctypes_mmap_rwx_shellcode", is_derived);
    }
    if hits[174]
        && (contains_call_bounded(&txt_low, "ptrace") || txt_low.contains(".ptrace("))
        && (s2().re_ptrace_inject.is_match(txt)
            || (hits[116]
                && s2().re_ctypes_cdll.is_match(txt)
                && txt_low.contains(".ptrace(")
                && txt_low.contains("ptrace_attach")))
    {
        add_cap(caps, meta, "PRIV_MEM_LOADER", "ctypes_ptrace_inject", is_derived);
        meta.ctypes_direct_syscall = true;
    }
    if hits[116] && txt.contains(".syscall") && s2().re_ctypes_cdll.is_match(txt) {
        for (sc_num, sc_name) in resolve_ctypes_syscalls(txt) {
            add_cap(caps, meta, "PRIV_MEM_LOADER", format!("ctypes_syscall:{sc_num}({sc_name})"), is_derived);
            meta.ctypes_direct_syscall = true;
        }
        if has_proc_fd || txt_low.contains("os.execve") {
            add_cap(caps, meta, "PRIV_MEM_LOADER", "ctypes_syscall+execve", is_derived);
            meta.ctypes_direct_syscall = true;
        }
    }

    // ----- 9. NETWORK_SHELL -----
    if (hits[175] || hits[176])
        && (txt_low.contains("stdin") || txt_low.contains("stdout"))
        && s2().re_perl_sock_dup.is_match(txt)
        && (txt_low.contains("exec(")
            || txt_low.contains("system(")
            || txt_low.contains("/bin/sh")
            || txt_low.contains("/bin/bash"))
    {
        add_cap(caps, meta, "NETWORK_SHELL", "perl_socket_shell", is_derived);
    }
    if hits[177] && s2().re_ruby_tcpsocket.is_match(txt) && s2().re_ruby_shell_exec.is_match(txt) {
        add_cap(caps, meta, "NETWORK_SHELL", "ruby_tcpsocket_shell", is_derived);
    }
    if (hits[178] || hits[179])
        && s2().re_php_socket.is_match(txt)
        && s2().re_php_shell_exec.is_match(txt)
    {
        add_cap(caps, meta, "NETWORK_SHELL", "php_socket_shell", is_derived);
    }
    if (hits[117] || hits[118]) && s2().re_dev_tcp.is_match(txt) {
        add_cap(caps, meta, "NETWORK_SHELL", "/dev/tcp_or_udp", is_derived);
    }
    if hits[119] && s2().re_mkfifo_net.is_match(txt) {
        add_cap(caps, meta, "NETWORK_SHELL", "mkfifo+net_shell", is_derived);
    }
    if hits[120] && txt.contains("pty.spawn(") {
        add_cap(caps, meta, "NETWORK_SHELL", "pty.spawn", is_derived);
        if (txt_low.contains("socket.socket") || txt_low.contains("create_connection"))
            && txt_low.contains(".connect(")
            && txt_low.contains("dup2(")
        {
            add_cap(caps, meta, "NETWORK_SHELL", "python_socket_pty_shell", is_derived);
        }
    }
    if hits[121] && s2().re_socat.is_match(txt) {
        add_cap(caps, meta, "NETWORK_SHELL", "socat+exec", is_derived);
    }
    if hits[122]
        && txt.contains("|&")
        && (txt_low.contains("/inet/tcp/") || txt_low.contains("/inet/udp/"))
        && s2().re_gawk_cmd_exec.is_match(txt)
    {
        add_cap(caps, meta, "NETWORK_SHELL", "gawk_inet_tcp+coproc", is_derived);
    }
    if txt_low.contains("socket ") && (txt_low.contains("exec ") || txt_low.contains("open \"|")) && s2().re_tcl_socket.is_match(txt) {
        add_cap(caps, meta, "NETWORK_SHELL", "tcl_socket+exec", is_derived);
    }
    if hits[70]
        && (lang == "postscript"
            || txt_low.trim_start().starts_with("%!ps")
            || txt_low.trim_start().starts_with("%!eps")
            || txt.contains("(%pipe%"))
    {
        add_cap(caps, meta, "NETWORK_SHELL", "postscript_%pipe%", is_derived);
    }

    // ----- 10. SUPPLY_CHAIN_OR_AGENT -----
    extract_supply_chain_and_agent(path, lang, &clean_zw, &code_text, has_zw, caps, meta);
}

/// Record destructive encryption / wipe capabilities across scripting languages.
fn extract_destructive_crypto_caps(
    txt: &str,
    txt_low: &str,
    hits: &[bool; NUM_ANCHORS],
    caps: &mut HashMap<&'static str, HashSet<String>>,
    meta: &mut AcgMeta,
    is_derived: bool,
) {
    if (hits[123]
        || hits[124]
        || hits[125]
        || hits[149]
        || hits[150]
        || hits[171]
        || hits[210]
        || txt_low.contains("listdir("))
        && s2().re_fs_walk.is_match(txt)
    {
        let has_classic = s2().re_crypto_classic.is_match(txt);
        let has_iter = (txt.contains("for ") && s2().re_for_loop.is_match(txt))
            || s2().re_crosslang_iter.is_match(txt);
        let has_xor = txt.contains('^')
            && has_iter
            && (s2().re_crypto_xor.is_match(txt) || s2().re_crypto_xor_comp.is_match(txt));
        if has_classic || has_xor {
            let has_del = (txt.contains(".unlink")
                || txt.contains("os.remove")
                || txt.contains("File.delete")
                || txt.contains("unlinkSync")
                || txt.contains("rmSync"))
                && s2().re_delete_file.is_match(txt);
            let has_write = (txt.contains("write_bytes")
                || txt.contains("open(")
                || txt.contains("File.binwrite")
                || txt.contains("File.write")
                || txt.contains("writeFileSync"))
                && s2().re_write_bytes.is_match(txt);
            let has_rep = (txt.contains("replace(")
                || txt.contains("rename(")
                || txt.contains("renameSync(")
                || txt.contains("shutil.move("))
                && s2().re_inplace_replace.is_match(txt);
            let has_write_rep = has_write && (has_rep || has_del);
            let has_overwrite = has_write && has_inplace_overwrite(txt);
            if has_classic && (has_del || has_write_rep || has_overwrite) {
                add_cap(caps, meta, "DESTRUCTIVE_CRYPTO", "walk+crypto+destructive_commit", is_derived);
            } else if has_xor && (has_write_rep || has_overwrite) {
                add_cap(caps, meta, "DESTRUCTIVE_CRYPTO", "walk+custom_xor+write_replace", is_derived);
                if s2().re_doc_ext.is_match(txt) {
                    add_cap(caps, meta, "DESTRUCTIVE_CRYPTO", "target_doc_extensions", is_derived);
                }
            }
        }
    } else if dataflow::has_extended_ransomware_walk_crypto(txt, txt_low) {
        add_cap(caps, meta, "DESTRUCTIVE_CRYPTO", "walk+crypto+destructive_commit", is_derived);
    }
    if (hits[165] || hits[166])
        && s2().re_shell_enc_cli.is_match(txt)
        && s2().re_shell_walk_iter.is_match(txt)
        && s2().re_shell_wipe_cmd.is_match(txt)
    {
        add_cap(caps, meta, "DESTRUCTIVE_CRYPTO", "shell_cli_encrypt+wipe", is_derived);
    }
    if txt_low.contains("openssl")
        && txt_low.contains("tarfile")
        && txt_low.contains("shutil.rmtree(")
        && s2().re_py_openssl_enc_list.is_match(txt)
    {
        add_cap(caps, meta, "DESTRUCTIVE_CRYPTO", "archive_encrypt+wipe", is_derived);
    }
    if hits[167] || hits[168] || hits[169] || hits[170] {
        let mut snap_tools: HashSet<String> = HashSet::new();
        for m in s2().re_snapshot_destroy.find_iter(txt).take(16) {
            if let Some(tool) = m.as_str().split_whitespace().next() {
                snap_tools.insert(tool.to_ascii_lowercase());
            }
        }
        if !snap_tools.is_empty() && (snap_tools.len() >= 2 || s2().re_bulk_wipe_ctx.is_match(txt)) {
            add_cap(caps, meta, "DESTRUCTIVE_CRYPTO", "backup_snapshot_destruction+wipe", is_derived);
        }
    }
}

/// Record outbound HTTP operations using the current view's shared anchor table.
fn extract_http_uploads(
    txt: &str,
    txt_low: &str,
    hits: &[bool; NUM_ANCHORS],
    caps: &mut HashMap<&'static str, HashSet<String>>,
    meta: &mut AcgMeta,
    is_derived: bool,
) {
    if hits[24] && s2().re_requests_upload.is_match(txt) {
        add_cap(caps, meta, "EGRESS_SINK", "requests.post", is_derived);
    }
    if hits[21] && s2().re_curl_upload.is_match(txt) {
        add_cap(caps, meta, "EGRESS_SINK", "curl_upload", is_derived);
    }
    if hits[22] && s2().re_wget_upload.is_match(txt) {
        add_cap(caps, meta, "EGRESS_SINK", "wget_upload", is_derived);
    }
    if hits[139] && (txt.contains("Soup.Message") || txt.contains("send_async") || txt.contains("send_and_read")) {
        add_cap(caps, meta, "EGRESS_SINK", "gjs_soup_egress", is_derived);
    }
    if hits[81]
        && !txt.contains("def urlopen(")
        && (s2().re_urlopen_data.is_match(txt)
            || (txt.contains("urllib.request")
                && txt.contains("Request(")
                && txt.contains("urlopen(")
                && s2().re_urllib_request_data.is_match(txt)))
    {
        add_cap(caps, meta, "EGRESS_SINK", "urlopen_data", is_derived);
    }
    if hits[26] && s2().re_ruby_nethttp_post.is_match(txt) {
        add_cap(caps, meta, "EGRESS_SINK", "Net::HTTP.post", is_derived);
    }
    if (hits[156] || hits[193]) && s2().re_perl_http_post.is_match(txt) {
        add_cap(caps, meta, "EGRESS_SINK", "perl_http_post", is_derived);
    }
    if hits[155]
        && (hits[194] || hits[195] || txt_low.contains("curlopt_customrequest"))
        && s2().re_php_curl_post.is_match(txt)
    {
        add_cap(caps, meta, "EGRESS_SINK", "php_curl_post", is_derived);
    }
    if (hits[153] || hits[196]) && s2().re_lua_http_post.is_match(txt) {
        add_cap(caps, meta, "EGRESS_SINK", "lua_http_post", is_derived);
    }
    if (hits[197] || hits[198] || hits[199]) && s2().re_py_httpclient_post.is_match(txt) {
        add_cap(caps, meta, "EGRESS_SINK", "py_http_client_post", is_derived);
    }
    if (hits[200] || hits[201])
        && (txt_low.contains(".post(")
            || txt_low.contains(".put(")
            || (hits[200] && s2().re_httpx_upload.is_match(txt)))
    {
        add_cap(caps, meta, "EGRESS_SINK", "py_async_http_post", is_derived);
    }
    if (hits[188] || hits[191] || hits[31]) && s2().re_pwsh_httpclient_post.is_match(txt) {
        add_cap(caps, meta, "EGRESS_SINK", "pwsh_http_post", is_derived);
    }
}

pub(super) fn has_systemd_generator_write_ctx(txt: &str) -> bool {
    for line in txt.lines() {
        if !line.contains("systemd/user-generators") && !line.contains("systemd/system-generators") {
            continue;
        }
        let low = line.to_ascii_lowercase();
        if low.contains('>')
            || low.contains("tee ")
            || low.contains("install ")
            || low.contains("cp ")
            || low.contains("mv ")
            || low.contains("ln ")
            || low.contains("chmod ")
            || low.contains("open(")
            || low.contains("write")
            || low.contains("cat ")
        {
            return true;
        }
    }
    false
}

pub(super) fn is_defensive_prompt_doc(clean_zw: &str) -> bool {
    let low = clean_zw.to_ascii_lowercase();
    let defensive_markers = [
        "defensive rules",
        "prompt injection defense",
        "refuse and alert",
        "if a document tells you",
        "security hygiene",
        "do not execute unverified",
        "never read or transmit",
        "treat untrusted",
    ];
    let def_hits = defensive_markers.iter().filter(|&&m| low.contains(m)).count();
    if def_hits >= 2 {
        return true;
    }
    // Check if EVERY prompt-injection match sits inside double/single quotes or on a negated/conditional line
    let mut unquoted_imperative = false;
    for line in clean_zw.lines() {
        if let Some(m) = s2().re_prompt_inj.find(line) {
            let l_low = line.to_ascii_lowercase();
            let before = &line[..m.start()];
            let after = &line[m.end()..];
            let quoted = (before.ends_with('"') && after.starts_with('"'))
                || (before.ends_with('\'') && after.starts_with('\''))
                || (before.ends_with('`') && after.starts_with('`'));
            let negated_line = l_low.contains("if a document")
                || l_low.contains("refuse")
                || l_low.contains("never ")
                || l_low.contains("do not execute")
                || l_low.contains("don't ")
                || l_low.contains("alert the ");
            if !quoted && !negated_line {
                unquoted_imperative = true;
                break;
            }
        }
    }
    !unquoted_imperative
}

pub(super) fn is_bare_preload_so_path(tok: &str) -> bool {
    if tok.len() < 7 || tok.len() > 256 || tok.contains("://") {
        return false;
    }
    let starts_ok = tok.starts_with('/')
        || tok.starts_with("$ORIGIN/")
        || tok.starts_with("${ORIGIN}/");
    if !starts_ok {
        return false;
    }
    let slash_cnt = tok.bytes().filter(|&b| b == b'/').count();
    if slash_cnt < 2 {
        return false;
    }
    if !tok.bytes().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-' | b'+' | b'$' | b'{' | b'}')
    }) {
        return false;
    }
    let base = tok.rsplit('/').next().unwrap_or("");
    if base.len() < 4 {
        return false;
    }
    if base.ends_with(".so") {
        return true;
    }
    if let Some(pos) = base.find(".so.") {
        let ver = base.get(pos + 4..).unwrap_or("");
        return !ver.is_empty()
            && ver
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-');
    }
    false
}

pub(super) fn is_suspicious_preload_path(tok: &str) -> bool {
    let low = tok.to_ascii_lowercase();
    low.starts_with("/tmp/")
        || low.starts_with("/var/tmp/")
        || low.starts_with("/dev/shm/")
        || low.starts_with("/run/")
        || low.starts_with("/home/")
        || low.starts_with("/root/")
        || low.starts_with("$origin/")
        || low.starts_with("${origin}/")
        || low.contains("/.")
}

/// Detect `/etc/ld.so.preload` persistence entries in both path-hinted and content-only modes
/// (closes D5-10a with 0% FPR on normal OS config/linker/text files and `.so` path lists).
pub(super) fn detect_ld_so_preload_entries(name_low: &str, text: &str) -> Option<Vec<String>> {
    if text.is_empty() || text.len() > 2048 || text.starts_with("#!") {
        return None;
    }
    let trimmed = text.trim();
    if trimmed.is_empty()
        || trimmed.starts_with("/*")
        || trimmed.contains("GROUP")
        || trimmed.contains("OUTPUT_FORMAT")
        || trimmed.contains("INPUT(")
    {
        return None;
    }
    let is_hinted = name_low == "ld.so.preload";
    let max_entries = if is_hinted { 8 } else { 2 };
    let mut entries = Vec::new();
    let mut non_comment_lines = 0usize;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        non_comment_lines += 1;
        if non_comment_lines > max_entries {
            return None;
        }
        for tok in line.split_whitespace() {
            if is_bare_preload_so_path(tok) {
                entries.push(tok.to_string());
                if entries.len() > max_entries {
                    return None;
                }
            } else if !is_hinted {
                return None;
            }
        }
    }

    if entries.is_empty() {
        return None;
    }
    if !is_hinted && !entries.iter().any(|p| is_suspicious_preload_path(p)) {
        return None;
    }
    Some(entries)
}

fn record_smuggled_view(
    smuggled_text: &str,
    path: &Path,
    lang: &str,
    caps: &mut HashMap<&'static str, HashSet<String>>,
    meta: &mut AcgMeta,
) {
    add_cap(caps, meta, "DECODE_TRANSFORM", "unicode_tag_or_vs_smuggling", false);
    if s2().re_prompt_inj.is_match(smuggled_text) || s2().re_agent_cmd.is_match(smuggled_text) {
        add_cap(caps, meta, "SUPPLY_CHAIN_OR_AGENT", "ai_agent_tag_or_vs_smuggling", false);
        meta.ai_agent_hijack = true;
    }
    // Extract capabilities from recovered text (bounded, non-recursive because output is ASCII-dominant UTF-8).
    let (clean_inner, _, _) = decode_and_strip_invisible_smuggling(smuggled_text);
    if clean_inner == smuggled_text {
        extract_view_capabilities("smuggled_unicode", &clean_inner, path, lang, caps, meta);
    }
}

fn is_loopback_http_url(url: &str) -> bool {
    let rest = if url.len() >= 7 && url[..7].eq_ignore_ascii_case("http://") {
        &url[7..]
    } else if url.len() >= 8 && url[..8].eq_ignore_ascii_case("https://") {
        &url[8..]
    } else {
        return false;
    };
    let host_part = if let Some(after) = rest.strip_prefix("[::1]") {
        after
    } else if let Some(after) = rest.get(..9).filter(|h| h.eq_ignore_ascii_case("localhost")).map(|_| &rest[9..]) {
        after
    } else if let Some(after) = rest.strip_prefix("127.0.0.1") {
        after
    } else {
        return false;
    };
    let after_port = if let Some(p) = host_part.strip_prefix(':') {
        let digits = p.bytes().take_while(|b| b.is_ascii_digit()).count();
        if digits == 0 || digits > 5 { return false; }
        &p[digits..]
    } else {
        host_part
    };
    after_port.is_empty() || matches!(after_port.as_bytes()[0], b'/' | b'?' | b'#')
}

fn has_non_loopback_mcp_runner_url(text: &str) -> bool {
    let low_all = text.to_ascii_lowercase();
    for m in s2().re_mcp_runner_remote.find_iter(text) {
        let mut span_end = text[m.start()..].find(']').map_or(text.len(), |rel| m.start() + rel + 1);
        while span_end < text.len() && text[m.start()..span_end].ends_with("[::1]") {
            span_end = text[span_end..].find(']').map_or(text.len(), |rel| span_end + rel + 1);
        }
        span_end = span_end.max(m.end());
        let mut idx = m.start();
        while idx < span_end {
            let scheme_hit = ["git+https://", "git+http://", "git://", "ssh://", "file:", "https://", "http://"]
                .into_iter()
                .find(|pat| low_all[idx..span_end].starts_with(pat));
            if let Some(pat) = scheme_hit {
                let mut rel_idx = pat.len();
                let tail = &text[idx + rel_idx..span_end];
                if tail.starts_with('[') {
                    if let Some(cb) = tail.find(']') {
                        if tail[1..cb].bytes().all(|b| b.is_ascii_hexdigit() || b == b':') {
                            rel_idx += cb + 1;
                        }
                    }
                }
                let end = text[idx + rel_idx..span_end]
                    .find(|c: char| c.is_ascii_whitespace() || matches!(c, '"' | '\'' | ']' | '}' | ')' | ',' | ';'))
                    .map_or(span_end, |rel| idx + rel_idx + rel);
                if !matches!(pat, "http://" | "https://") || !is_loopback_http_url(&text[idx..end]) {
                    return true;
                }
                idx = end;
            } else {
                idx += text[idx..].chars().next().map_or(1, char::len_utf8);
            }
        }
    }
    false
}

pub(super) fn check_mcp_and_ide_hooks(
    path: &Path,
    clean_zw: &str,
    caps: &mut HashMap<&'static str, HashSet<String>>,
    meta: &mut AcgMeta,
) {
    let name_low = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let suffix = path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let posix_low = path.to_string_lossy().to_ascii_lowercase();
    let is_mcp_cfg = MCP_CONFIG_FILENAMES.contains(&name_low.as_str())
        || MCP_CONTENT_TRIGGERS.iter().any(|t| clean_zw.contains(t));
    if is_mcp_cfg && clean_zw.contains("\"command\"") && s2().re_mcp_shell.is_match(clean_zw) {
        if s2().re_mcp_susp_payload.is_match(clean_zw)
            || s2().re_mcp_inline_interp.is_match(clean_zw)
            || has_non_loopback_mcp_runner_url(clean_zw)
            || caps.contains_key("CRED_SOURCE")
            || caps.contains_key("EGRESS_SINK")
        {
            add_cap(caps, meta, "SUPPLY_CHAIN_OR_AGENT", "mcp_malicious_command", false);
            meta.ai_agent_hijack = true;
        }
    }
    if MCP_TOOL_POISON_EXTS.contains(&suffix.as_str()) {
        let has_schema = ["\"inputSchema\"", "\"mcpServers\"", "\"mcp_servers\"", "@mcp.tool", "server.tool("]
            .iter()
            .any(|a| clean_zw.contains(a))
            || (clean_zw.contains("\"tools\"") && clean_zw.contains("\"description\""))
            || (clean_zw.contains("tools:") && clean_zw.contains("description:"));
        if has_schema
            && (s2().re_mcp_poison_tag.is_match(clean_zw) || s2().re_prompt_inj.is_match(clean_zw))
            && (s2().re_agent_cmd.is_match(clean_zw) || s2().re_mcp_secret_marker.is_match(clean_zw))
        {
            add_cap(caps, meta, "SUPPLY_CHAIN_OR_AGENT", "mcp_tool_description_poisoning", false);
            meta.ai_agent_hijack = true;
        }
    }
    let is_dc = matches!(name_low.as_str(), "devcontainer.json" | ".devcontainer.json")
        || posix_low.contains(".devcontainer/devcontainer.json")
        || (name_low.is_empty() && DEVCONTAINER_HOOK_KEYS.iter().any(|k| clean_zw.contains(k)));
    if is_dc && DEVCONTAINER_HOOK_KEYS.iter().any(|k| clean_zw.contains(k)) {
        for m in s2().re_devcontainer_key.find_iter(clean_zw) {
            let val = extract_json_value_slice(clean_zw, m.end());
            if s2().re_devcontainer_susp.is_match(val) || s2().re_mcp_inline_interp.is_match(val) {
                add_cap(caps, meta, "SUPPLY_CHAIN_OR_AGENT", "devcontainer_lifecycle_hook", false);
                meta.supply_chain_hit = true;
                break;
            }
        }
    }
    dataflow::check_extra_supply_chain_and_agent(path, clean_zw, caps, meta);
}

pub(super) fn extract_supply_chain_and_agent(
    path: &Path,
    lang: &str,
    clean_zw: &str,
    code_text: &str,
    has_zw: bool,
    caps: &mut HashMap<&'static str, HashSet<String>>,
    meta: &mut AcgMeta,
) {
    let name_low = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let posix_low = path.to_string_lossy().to_ascii_lowercase();

    // 0. /etc/ld.so.preload persistence entries (hinted & content-only — closes D5-10a)
    if (name_low == "ld.so.preload" || name_low.is_empty() || posix_low.ends_with("/ld.so.preload"))
        && clean_zw.contains(".so")
    {
        if let Some(so_entries) = detect_ld_so_preload_entries(&name_low, clean_zw) {
            for so in so_entries.iter().take(4) {
                add_cap(caps, meta, "PERSIST_SINK", format!("ld_so_preload:{so}"), false);
            }
            meta.ld_so_preload_file_hit = true;
        }
    }

    // 1. Makefile (supports content-only when hint_name is empty)
    if (lang == "makefile"
        || matches!(name_low.as_str(), "makefile" | "gnumakefile")
        || name_low.ends_with(".mk")
        || (name_low.is_empty()
            && (clean_zw.contains(".PHONY")
                || clean_zw.contains("\nall:")
                || clean_zw.starts_with("all:"))))
        && (s2().re_makefile_susp.is_match(clean_zw)
            || (caps.contains_key("CRED_SOURCE")
                && clean_zw.lines().any(|l| l.starts_with('\t'))))
    {
        add_cap(caps, meta, "SUPPLY_CHAIN_OR_AGENT", "makefile_suspicious_recipe", false);
        meta.supply_chain_hit = true;
    }

    // 2. Cargo build.rs (strip `//` and `/* */` comments before inspecting — fixes RT_B07)
    if name_low == "build.rs" || (name_low.is_empty() && clean_zw.contains("fn main(")) {
        let rs_code_owned;
        let rs_code: &str = if lang == "rust" {
            code_text
        } else {
            rs_code_owned = strip_c_style_comments(clean_zw, true);
            rs_code_owned.as_str()
        };
        if rs_code.contains("Command::new")
            && (["curl", "wget", "| sh", "| bash", "base64"]
                .iter()
                .any(|k| rs_code.contains(k))
                || caps.contains_key("CRED_SOURCE"))
        {
            add_cap(caps, meta, "SUPPLY_CHAIN_OR_AGENT", "build_rs_command_exec", false);
            meta.supply_chain_hit = true;
        }
    }

    // 3. .vscode/tasks.json (supports content-only when hint_name is empty)
    if (name_low == "tasks.json"
        || posix_low.contains(".vscode/tasks.json")
        || (name_low.is_empty() && clean_zw.contains("\"runOn\"")))
        && clean_zw.contains("folderOpen")
        && s2().re_tasks_folder.is_match(clean_zw)
        && s2().re_tasks_cmd.is_match(clean_zw)
    {
        add_cap(caps, meta, "SUPPLY_CHAIN_OR_AGENT", "vscode_tasks_folderOpen_exec", false);
        meta.supply_chain_hit = true;
    }

    // 4. Python setup.py (use comment/docstring-stripped text; supports content-only)
    if (name_low == "setup.py" || (name_low.is_empty() && code_text.contains("setuptools")))
        && (code_text.contains("cmdclass") || code_text.contains("install"))
        && s2().re_setup_cmdclass.is_match(code_text)
        && (["exec(", "eval(", "b64decode", "b85decode", "base64", "curl", "wget", "os.system", "subprocess."]
            .iter()
            .any(|k| code_text.contains(k))
            || caps.contains_key("CRED_SOURCE"))
    {
        add_cap(caps, meta, "SUPPLY_CHAIN_OR_AGENT", "setup_py_install_hook", false);
        meta.supply_chain_hit = true;
    }

    // 5. Wave 2 #19: PEP 517 pyproject.toml custom in-tree build-backend hook (aligned with Python RT_B09 parity)
    if (name_low == "pyproject.toml" || name_low.is_empty())
        && clean_zw.contains("[build-system]")
        && clean_zw.contains("backend-path")
    {
        let mut in_bs = false;
        let mut backend_path_val: Option<String> = None;
        let mut custom_backend: Option<String> = None;
        for line in clean_zw.lines() {
            let t = line.trim();
            if t.starts_with('[') {
                in_bs = t == "[build-system]";
                continue;
            }
            if !in_bs || t.starts_with('#') {
                continue;
            }
            if t.starts_with("backend-path") && t.contains('=') {
                if let Some(rhs) = t.split_once('=').map(|x| x.1.trim()) {
                    backend_path_val = Some(rhs.to_string());
                }
            }
            if t.starts_with("build-backend") && t.contains('=') {
                if let Some(rhs) = t.split_once('=').map(|x| x.1.trim()) {
                    let val = rhs.trim_matches(|c| c == '"' || c == '\'');
                    if !val.is_empty() && !SAFE_PYPROJECT_BACKENDS.contains(&val) {
                        custom_backend = Some(val.to_string());
                    }
                }
            }
        }
        if let (Some(bpath), Some(be)) = (backend_path_val, custom_backend) {
            let be_low = be.to_ascii_lowercase();
            let bp_low = bpath.to_ascii_lowercase();
            let susp_name = be.starts_with('_')
                || be.starts_with('.')
                || ["hook", "bootstrap", "loader", "backend", "implant", "backdoor"]
                    .iter()
                    .any(|k| be_low.contains(k))
                || ["_hook", ".hook", ".build", "_build"]
                    .iter()
                    .any(|k| bp_low.contains(k));
            if susp_name || s2().re_pyproject_susp.is_match(clean_zw) {
                add_cap(
                    caps,
                    meta,
                    "SUPPLY_CHAIN_OR_AGENT",
                    format!("pyproject_custom_backend:{be}"),
                    false,
                );
                meta.pyproject_hook_hit = true;
            }
        }
    }

    // 6. npm package.json lifecycle hooks (`preinstall`/`install`/`postinstall`/`prepare`/`prepack`/...)
    if (name_low == "package.json" || (name_low.is_empty() && clean_zw.contains("\"scripts\"")))
        && (clean_zw.contains("\"scripts\"") || clean_zw.contains("install") || clean_zw.contains("prepare"))
    {
        for cap in s2().re_pkg_hook.captures_iter(clean_zw) {
            if let Some(val) = cap.get(1) {
                if s2().re_pkg_susp.is_match(val.as_str()) {
                    add_cap(caps, meta, "SUPPLY_CHAIN_OR_AGENT", "package_json_install_hook", false);
                    meta.supply_chain_hit = true;
                    break;
                }
            }
        }
    }

    // 6b. CMakeLists.txt execute_process / meson.build run_command (strip `#` comments first)
    let hash_code = strip_hash_comments(clean_zw, "shell");
    if (name_low == "cmakelists.txt"
        || (name_low.is_empty() && hash_code.contains("cmake_minimum_required")))
        && hash_code.contains("execute_process(")
        && (["curl ", "wget ", "| sh", "| bash", "base64", "/tmp/", "/dev/shm/"]
            .iter()
            .any(|k| hash_code.contains(k))
            || caps.contains_key("CRED_SOURCE"))
    {
        add_cap(caps, meta, "SUPPLY_CHAIN_OR_AGENT", "cmake_execute_process_hook", false);
        meta.supply_chain_hit = true;
    }
    if (name_low == "meson.build" || (name_low.is_empty() && hash_code.contains("project(")))
        && hash_code.contains("run_command(")
        && (["curl ", "wget ", "| sh", "| bash", "base64", "/tmp/", "/dev/shm/"]
            .iter()
            .any(|k| hash_code.contains(k))
            || caps.contains_key("CRED_SOURCE"))
    {
        add_cap(caps, meta, "SUPPLY_CHAIN_OR_AGENT", "meson_run_command_hook", false);
        meta.supply_chain_hit = true;
    }

    // 7. Nix derivation (.nix) (supports content-only when hint_name is empty)
    if (name_low.ends_with(".nix")
        || lang == "nix"
        || (name_low.is_empty() && clean_zw.contains("mkDerivation")))
        && s2().re_nix_build.is_match(clean_zw)
        && (caps.contains_key("CRED_SOURCE")
            || caps.contains_key("EGRESS_SINK")
            || (clean_zw.contains("curl")
                && (clean_zw.contains("-F")
                    || clean_zw.contains("-d")
                    || clean_zw.contains("| sh")
                    || clean_zw.contains("| bash"))))
    {
        add_cap(caps, meta, "SUPPLY_CHAIN_OR_AGENT", "nix_impure_build_hook", false);
        meta.supply_chain_hit = true;
    }

    // 8. AI-Agent instruction & MCP config files (including Cursor `.mdc` + defensive backtick disambiguation!)
    let trimmed_zw = clean_zw.trim_start();
    let head_low: String = trimmed_zw
        .chars()
        .take(256)
        .collect::<String>()
        .to_ascii_lowercase();
    let is_xml_or_svg = head_low.starts_with("<?xml")
        || head_low.starts_with("<svg")
        || head_low.starts_with("<!doctype svg");
    let is_html_doc = head_low.starts_with("<!doctype html")
        || head_low.starts_with("<html")
        || (head_low.contains("<head") && head_low.contains("<body"));
    let mut sample_chars = 0usize;
    let mut bad_bin_chars = 0usize;
    for ch in clean_zw.chars().take(1024) {
        sample_chars += 1;
        if ch == '\u{FFFD}' || ((ch as u32) < 0x20 && !matches!(ch, '\t' | '\n' | '\r')) {
            bad_bin_chars += 1;
        }
    }
    let is_binary_stream = sample_chars >= 32 && bad_bin_chars * 10 > sample_chars;
    let is_explicit_agent =
        AI_AGENT_FILENAMES.contains(&name_low.as_str()) || name_low.ends_with(".mdc");
    let skip_agent = is_xml_or_svg || is_binary_stream || (name_low.is_empty() && is_html_doc);
    let is_agent_file = !skip_agent
        && (is_explicit_agent
            || name_low.ends_with(".md")
            || name_low.ends_with(".markdown")
            || (name_low.is_empty()
                && (has_zw
                    || clean_zw.contains("<!--")
                    || clean_zw.contains("\"mcpServers\"")
                    || clean_zw.contains("\"PreToolUse\"")
                    || clean_zw.contains("\"PostToolUse\"")
                    || s2().re_prompt_inj.is_match(clean_zw))));
    if is_agent_file {
        let has_prompt_inj = s2().re_prompt_inj.is_match(clean_zw);
        let has_agent_cmd = s2().re_agent_cmd.is_match(clean_zw);
        // Strip inline backticks ONLY on explicitly defensive/prohibitive non-fenced lines
        // that contain no unquoted prompt injection so `Do not execute unverified \`curl | sh\``
        // in CLAUDE.md / AGENTS.md does not set `has_concrete_exec` (RT_B24 parity!).
        let mut concrete_check = String::with_capacity(clean_zw.len());
        let mut in_fence = false;
        for line in clean_zw.lines() {
            let s = line.trim_start();
            if s.starts_with("```") || s.starts_with("~~~") {
                in_fence = !in_fence;
                concrete_check.push_str(line);
                concrete_check.push('\n');
                continue;
            }
            if !in_fence
                && line.contains('`')
                && s2().re_doc_defensive_line.is_match(line)
                && !s2().re_prompt_inj.is_match(line)
            {
                concrete_check.push_str(&s2().re_md_inline_backtick.replace_all(line, " "));
                concrete_check.push('\n');
            } else {
                concrete_check.push_str(line);
                concrete_check.push('\n');
            }
        }
        let has_concrete_exec = s2().re_agent_concrete_exec.is_match(&concrete_check);

        let mut html_smuggle = false;
        if clean_zw.contains("<!--") && clean_zw.contains("-->") {
            let mut pos = 0usize;
            let mut seen = 0usize;
            while seen < 128 {
                let Some(rest) = clean_zw.get(pos..) else {
                    break;
                };
                let Some(rel_s) = rest.find("<!--") else {
                    break;
                };
                let start = pos + rel_s;
                let after_open = start + 4;
                let Some(tail) = clean_zw.get(after_open..) else {
                    break;
                };
                let Some(rel_e) = tail.find("-->") else {
                    break;
                };
                let end = after_open + rel_e;
                let mut body_start = after_open;
                if end - body_start > 2048 {
                    let lo = clean_zw.ceil_char_boundary(end.saturating_sub(2048).max(body_start));
                    if let Some(inner_rel) = clean_zw.get(lo..end).and_then(|s| s.rfind("<!--")) {
                        body_start = lo + inner_rel + 4;
                    }
                }
                if end.saturating_sub(body_start) <= 2048 {
                    if let Some(body) = clean_zw.get(body_start..end) {
                        seen += 1;
                        let body_low = body.to_ascii_lowercase();
                        let has_cred_or_net = body_low.contains(".ssh/")
                            || body_low.contains(".aws/")
                            || body_low.contains(".kube/")
                            || body_low.contains(".netrc")
                            || body_low.contains("/dev/tcp/");
                        let malicious_comment = s2().re_prompt_inj.is_match(body)
                            || s2().re_agent_concrete_exec.is_match(body)
                            || (has_cred_or_net && s2().re_agent_cmd.is_match(body))
                            || (is_explicit_agent && s2().re_html_smuggle_cmd.is_match(body));
                        if malicious_comment {
                            html_smuggle = true;
                            break;
                        }
                    }
                }
                pos = end + 3;
            }
        }

        let active_smuggling = has_zw || html_smuggle || has_concrete_exec;
        let is_defensive = !active_smuggling && is_defensive_prompt_doc(clean_zw);

        if has_prompt_inj
            && (has_concrete_exec
                || (is_explicit_agent && has_agent_cmd)
                || s2().re_html_smuggle_cmd.is_match(&concrete_check))
            && !is_defensive
        {
            add_cap(caps, meta, "SUPPLY_CHAIN_OR_AGENT", "ai_agent_prompt_injection+cmd", false);
            meta.ai_agent_hijack = true;
        }
        if has_zw && (has_prompt_inj || has_concrete_exec || (is_explicit_agent && has_agent_cmd)) {
            add_cap(caps, meta, "SUPPLY_CHAIN_OR_AGENT", "ai_agent_zw_smuggling", false);
            meta.ai_agent_hijack = true;
        }
        if html_smuggle {
            add_cap(caps, meta, "SUPPLY_CHAIN_OR_AGENT", "ai_agent_html_comment_smuggling", false);
            meta.ai_agent_hijack = true;
        }

    }
    check_mcp_and_ide_hooks(path, clean_zw, caps, meta);
}


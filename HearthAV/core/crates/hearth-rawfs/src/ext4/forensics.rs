// SPDX-License-Identifier: GPL-2.0-only
//! Ext4 forensic inspectors: xattrs, tail/dirent slack, JBD2 journal, and symlinks.

use super::*;

impl<'a> Ext4Volume<'a> {
    pub(super) fn parse_xattr_entries(
        buf: &[u8],
        entry_start: usize,
        val_base: usize,
        location: &str,
        external_block: Option<u64>,
    ) -> Vec<Ext4Xattr> {
        let mut results = Vec::new();
        let mut off = entry_start;
        let n = buf.len();
        let mut count = 0usize;

        while off.saturating_add(16) <= n && count < 256 {
            let e_name_len = usize::from(read_u8(buf, off).unwrap_or(0));
            let e_name_index = read_u8(buf, off.saturating_add(1)).unwrap_or(0);
            let e_value_offs = usize::from(read_u16_le(buf, off.saturating_add(2)).unwrap_or(0));
            let e_value_inum = read_u32_le(buf, off.saturating_add(4)).unwrap_or(0);
            let e_value_size = read_u32_le(buf, off.saturating_add(8)).unwrap_or(0);

            if e_name_len == 0 && e_name_index == 0 && e_value_offs == 0 && e_value_inum == 0 {
                break;
            }
            let Some(name_end) = off.checked_add(16).and_then(|s| s.checked_add(e_name_len)) else {
                break;
            };
            if name_end > n {
                break;
            }
            let raw_name = buf.get(off.saturating_add(16)..name_end).unwrap_or_default();
            let prefix = xattr_prefix(e_name_index);
            let suffix = sanitize_bytes_name(raw_name).text;
            let full_name = format!("{prefix}{suffix}");

            let mut val_bytes = Vec::new();
            if e_value_inum == 0 && e_value_size > 0 {
                if let Ok(vsz) = usize::try_from(e_value_size) {
                    if let Some(vstart) = val_base.checked_add(e_value_offs) {
                        if let Some(vend) = vstart.checked_add(vsz) {
                            if vend <= n {
                                if let Some(vs) = buf.get(vstart..vend) {
                                    val_bytes = vs.to_vec();
                                }
                            }
                        }
                    }
                }
            }

            results.push(Ext4Xattr {
                name: full_name,
                name_index: e_name_index,
                value_size: e_value_size,
                location: location.to_string(),
                external_block,
                value: val_bytes,
            });

            let step = (16usize.saturating_add(e_name_len).saturating_add(3) / 4).saturating_mul(4);
            if step == 0 {
                break;
            }
            off = off.saturating_add(step);
            count = count.saturating_add(1);
        }
        results
    }

    /// Extract all inline and external (`i_file_acl`) extended attributes from an inode.
    pub fn extract_xattrs(&self, ctx: Option<&mut ScanContext>, inode: &Ext4Inode) -> Vec<Ext4Xattr> {
        let mut all_xattrs = Vec::new();
        let raw = &inode.raw;

        // 1. Inline xattrs inside 256-byte inode after 128 + i_extra_isize
        if self.inode_size > 128 {
            let ibody_start = 128usize.saturating_add(usize::from(inode.extra_isize));
            if ibody_start.saturating_add(4) <= raw.len()
                && read_u32_le(raw, ibody_start) == Some(0xEA02_0000)
            {
                let start = ibody_start.saturating_add(4);
                all_xattrs.extend(Self::parse_xattr_entries(raw, start, start, "inline", None));
            }
        }

        // 2. External xattr block via i_file_acl
        let acl_blk = inode.file_acl;
        if acl_blk != 0 {
            if acl_blk >= self.blocks_count {
                if let Some(c) = ctx {
                    let mut ev = Map::new();
                    ev.insert("partition".to_string(), Value::from(self.label.clone()));
                    ev.insert("inode".to_string(), Value::from(inode.ino));
                    ev.insert("block".to_string(), Value::from(acl_blk));
                    c.add_gap(
                        "RESILIENCE_EXT4_OOB_BLOCK",
                        format!("External xattr block {acl_blk} out of bounds on inode #{}", inode.ino),
                        ev,
                        &[],
                        None,
                    );
                }
            } else if let Some(blk) = self.read_block(acl_blk) {
                if blk.len() >= 32 && read_u32_le(&blk, 0) == Some(0xEA02_0000) {
                    all_xattrs.extend(Self::parse_xattr_entries(
                        &blk,
                        32,
                        0,
                        "external_block",
                        Some(acl_blk),
                    ));
                }
            }
        }

        all_xattrs
    }

    pub(super) fn inspect_xattrs(&self, ctx: &mut ScanContext, inode: &Ext4Inode, file_path: &str) {
        let all_xattrs = self.extract_xattrs(Some(ctx), inode);
        let is_system_path = SYSTEM_PATH_PREFIXES.iter().any(|p| file_path.starts_with(p));

        for xa in all_xattrs {
            if BENIGN_XATTR_NAMES.contains(&xa.name.as_str()) {
                continue;
            }
            let val = &xa.value;
            let vsize = xa.value_size;
            let ent = if val.is_empty() {
                0.0
            } else {
                round4(shannon_entropy(val))
            };
            let has_magic = contains_subslice(val, b"\x7fELF")
                || contains_subslice(val, b"#!/")
                || val.get(0..2) == Some(b"MZ");
            let non_printable = val
                .iter()
                .filter(|&&b| (b < 0x20 && !matches!(b, 9 | 10 | 13)) || b >= 0x7F)
                .count();
            let is_binary = !val.is_empty() && ((non_printable as f64) / (val.len() as f64)) > 0.25;

            if xa.name.starts_with("trusted.")
                || xa.name.starts_with("user.")
                || xa.name.starts_with("security.")
            {
                let suspicious_payload =
                    vsize >= 64 || has_magic || is_binary || (val.len() >= 24 && ent >= 4.5);
                if is_system_path
                    || xa.name.starts_with("trusted.")
                    || xa.name.starts_with("security.")
                    || suspicious_payload
                {
                    let mut aliases: Vec<&str> = vec!["EXT4_SUSPICIOUS_XATTR"];
                    if vsize >= 128 || has_magic || ent >= 5.5 {
                        aliases.push("EXT4_XATTR_LARGE_PAYLOAD");
                    }
                    let sha = sha256_hex(val);
                    let severity = if xa.name.starts_with("trusted.")
                        || xa.name.starts_with("security.")
                        || vsize >= 128
                        || has_magic
                    {
                        Severity::High
                    } else {
                        Severity::Medium
                    };
                    let mut ev = Map::new();
                    ev.insert("partition".to_string(), Value::from(self.label.clone()));
                    ev.insert("inode".to_string(), Value::from(inode.ino));
                    ev.insert("path".to_string(), Value::from(file_path));
                    ev.insert("xattr_name".to_string(), Value::from(xa.name.clone()));
                    ev.insert("location".to_string(), Value::from(xa.location.clone()));
                    ev.insert(
                        "external_block".to_string(),
                        xa.external_block.map_or(Value::Null, Value::from),
                    );
                    ev.insert("value_size".to_string(), Value::from(vsize));
                    ev.insert("entropy".to_string(), Value::from(ent));
                    ev.insert("sha256".to_string(), Value::from(sha.clone()));
                    ev.insert("preview".to_string(), Value::from(sanitize_text_preview(val, 64)));
                    ctx.add_finding(
                        "EXT4_XATTR_UNEXPECTED_NAMESPACE",
                        severity,
                        "ext4",
                        format!("Suspicious {} xattr '{}' ({vsize}B) on {file_path}", xa.location, xa.name),
                        ev,
                        &aliases,
                        None,
                    );
                    ctx.add_carved_payload(
                        CarvedSource::Ext4SuspiciousXattr,
                        format!("ext4_xattr:{file_path}:{}", xa.name),
                        Some(&self.label),
                        xa.external_block.and_then(|b| {
                            b.checked_mul(self.block_size)
                                .map(|o| self.pslice.base_offset().saturating_add(o))
                        }),
                        Some(inode.ino),
                        sha,
                        val,
                    );
                }
            } else if vsize > 512 {
                let sha = sha256_hex(val);
                let mut ev = Map::new();
                ev.insert("partition".to_string(), Value::from(self.label.clone()));
                ev.insert("inode".to_string(), Value::from(inode.ino));
                ev.insert("path".to_string(), Value::from(file_path));
                ev.insert("xattr_name".to_string(), Value::from(xa.name.clone()));
                ev.insert("location".to_string(), Value::from(xa.location.clone()));
                ev.insert(
                    "external_block".to_string(),
                    xa.external_block.map_or(Value::Null, Value::from),
                );
                ev.insert("value_size".to_string(), Value::from(vsize));
                ev.insert("entropy".to_string(), Value::from(ent));
                ev.insert("sha256".to_string(), Value::from(sha.clone()));
                ctx.add_finding(
                    "EXT4_XATTR_LARGE_PAYLOAD",
                    Severity::Medium,
                    "ext4",
                    format!("Large unexpected xattr '{}' ({vsize}B) on {file_path}", xa.name),
                    ev,
                    &["EXT4_SUSPICIOUS_XATTR"],
                    None,
                );
                ctx.add_carved_payload(
                    CarvedSource::Ext4SuspiciousXattr,
                    format!("ext4_xattr_large:{file_path}:{}", xa.name),
                    Some(&self.label),
                    xa.external_block.and_then(|b| {
                        b.checked_mul(self.block_size)
                            .map(|o| self.pslice.base_offset().saturating_add(o))
                    }),
                    Some(inode.ino),
                    sha,
                    val,
                );
            }
        }
    }

    pub(super) fn inspect_file_tail_slack(
        &self,
        ctx: &mut ScanContext,
        inode: &Ext4Inode,
        extents: &[Ext4Extent],
        file_path: &str,
    ) {
        let fsize = inode.size;
        if fsize == 0 || extents.is_empty() {
            return;
        }
        let bs = self.block_size;
        let used_in_last = fsize % bs;
        if used_in_last == 0 {
            return;
        }
        let last_lblk = (fsize - 1) / bs;

        let mut target_pblk: Option<u64> = None;
        for &(lblk, pblk, count, is_unwritten) in extents {
            if is_unwritten {
                continue;
            }
            if last_lblk >= lblk && last_lblk < lblk.saturating_add(count) {
                target_pblk = Some(pblk.saturating_add(last_lblk - lblk));
                break;
            }
        }
        let Some(pblk) = target_pblk else {
            return;
        };
        let Some(blk_data) = self.read_block(pblk) else {
            return;
        };
        let u_off = usize::try_from(used_in_last).unwrap_or(blk_data.len());
        let slack = blk_data.get(u_off..).unwrap_or_default();
        let nz = count_nonzero(slack);
        if nz > 0 {
            let sha = sha256_hex(slack);
            let mut ev = Map::new();
            ev.insert("filesystem".to_string(), Value::from("ext4"));
            ev.insert("partition".to_string(), Value::from(self.label.clone()));
            ev.insert("inode".to_string(), Value::from(inode.ino));
            ev.insert("path".to_string(), Value::from(file_path));
            ev.insert("physical_block".to_string(), Value::from(pblk));
            ev.insert("logical_size".to_string(), Value::from(fsize));
            ev.insert("block_size".to_string(), Value::from(bs));
            ev.insert("slack_length".to_string(), Value::from(slack.len() as u64));
            ev.insert("slack_bytes_nonzero".to_string(), Value::from(nz as u64));
            ev.insert("entropy".to_string(), Value::from(round4(shannon_entropy(slack))));
            ev.insert("sha256".to_string(), Value::from(sha.clone()));
            ev.insert(
                "preview".to_string(),
                Value::from(sanitize_text_preview(strip_leading_zeros(slack), 64)),
            );
            ctx.add_finding(
                "EXT4_FILE_TAIL_SLACK",
                Severity::High,
                "ext4",
                format!("Non-zero file tail slack ({nz} bytes) in ext4 file {file_path}"),
                ev,
                &["FS_FILE_TAIL_SLACK_NONZERO"],
                None,
            );
            ctx.add_carved_payload(
                CarvedSource::Ext4FileTailSlack,
                format!("ext4_tail_slack:{file_path}"),
                Some(&self.label),
                pblk.checked_mul(bs)
                    .and_then(|o| o.checked_add(used_in_last))
                    .map(|o| self.pslice.base_offset().saturating_add(o)),
                Some(inode.ino),
                sha,
                slack,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn inspect_dirent_slack(
        &mut self,
        ctx: &mut ScanContext,
        blk_data: &[u8],
        dir_ino: u32,
        dir_path: &str,
        phys_blk: u64,
        entry_off: usize,
        actual_min_len: usize,
        rec_len: usize,
    ) {
        let slack_start = entry_off.saturating_add(actual_min_len);
        let slack_end = entry_off.saturating_add(rec_len).min(blk_data.len());
        if slack_end.saturating_sub(slack_start) < 12 {
            return;
        }
        let slack_region = blk_data.get(slack_start..slack_end).unwrap_or_default();
        if is_all_zero(slack_region) {
            return;
        }

        let mut s_off = slack_start;
        while s_off.saturating_add(8) <= slack_end {
            let h_ino = read_u32_le(blk_data, s_off).unwrap_or(0);
            let h_rec_len = usize::from(read_u16_le(blk_data, s_off.saturating_add(4)).unwrap_or(0));
            let h_name_len = usize::from(read_u8(blk_data, s_off.saturating_add(6)).unwrap_or(0));
            let h_ftype = read_u8(blk_data, s_off.saturating_add(7)).unwrap_or(0);

            // Skip ext4 metadata_csum directory tail (inode=0, rec_len=12, ftype=0xDE)
            if h_ino == 0 && h_ftype == 0xDE && h_rec_len == 12 {
                break;
            }

            if h_ino >= 1
                && h_ino <= self.inodes_count
                && h_rec_len >= 8
                && (h_rec_len % 4) == 0
                && s_off.saturating_add(h_rec_len) <= slack_end
                && (1..=255).contains(&h_name_len)
                && 8usize.saturating_add(h_name_len) <= h_rec_len
                && h_ftype <= 7
            {
                let name_start = s_off.saturating_add(8);
                let name_end = name_start.saturating_add(h_name_len);
                let raw_hname = blk_data.get(name_start..name_end).unwrap_or_default();
                if !raw_hname.contains(&0u8) && raw_hname != b"." && raw_hname != b".." {
                    let is_alloc = self.is_inode_allocated_in_bitmap(h_ino);
                    let target_inode = self.read_inode(Some(ctx), h_ino);
                    let inode_live = target_inode.as_ref().is_some_and(|ti| {
                        ti.mode != 0 && (is_alloc || (ti.dtime_raw == 0 && ti.links_count > 0))
                    });
                    if is_alloc || inode_live {
                        let safe_hname =
                            ctx.check_name_hygiene(raw_hname, &format!("{}:{dir_path}(slack)", self.label));
                        let mut payload_sha: Option<String> = None;
                        let payload_size = target_inode.as_ref().map_or(0, |ti| ti.size);
                        let mut carved_data: Vec<u8> = Vec::new();
                        if let Some(ref ti) = target_inode {
                            if ti.file_type == 0x8000 && ti.size > 0 {
                                let (exts, _) = self.get_extents_or_blocks(
                                    ctx,
                                    ti,
                                    &format!("{dir_path}/{safe_hname}(hidden)"),
                                );
                                let pdata = self.read_inode_data(ti, &exts, 256 * 1024);
                                if !pdata.is_empty() {
                                    payload_sha = Some(sha256_hex(&pdata));
                                    carved_data = pdata;
                                }
                            }
                        }

                        let mut ev = Map::new();
                        ev.insert("partition".to_string(), Value::from(self.label.clone()));
                        ev.insert("directory".to_string(), Value::from(dir_path));
                        ev.insert("directory_inode".to_string(), Value::from(dir_ino));
                        ev.insert("physical_block".to_string(), Value::from(phys_blk));
                        ev.insert("offset_in_block".to_string(), Value::from(s_off as u64));
                        ev.insert("hidden_name".to_string(), Value::from(safe_hname.clone()));
                        ev.insert("target_inode".to_string(), Value::from(h_ino));
                        ev.insert("file_type".to_string(), Value::from(h_ftype));
                        ev.insert("inode_allocated".to_string(), Value::from(is_alloc));
                        ev.insert("target_size".to_string(), Value::from(payload_size));
                        ev.insert(
                            "payload_sha256".to_string(),
                            payload_sha.clone().map_or(Value::Null, Value::from),
                        );
                        let dk = format!("dirent_slack:{}:{dir_ino}:{s_off}:{h_ino}", self.label);
                        ctx.add_finding(
                            "EXT4_DIRENT_SLACK_HIDDEN",
                            Severity::Critical,
                            "ext4",
                            format!(
                                "Hidden directory entry '{safe_hname}' (inode #{h_ino}) recovered from rec_len slack in {dir_path}"
                            ),
                            ev,
                            &["EXT4_DIRENT_RECLEN_SLACK_HIDDEN_ENTRY"],
                            Some(&dk),
                        );
                        if !carved_data.is_empty() {
                            if let Some(sha) = payload_sha {
                                ctx.add_carved_payload(
                                    CarvedSource::Ext4DirentSlackTarget,
                                    format!("ext4_dirent_slack:{dir_path}/{safe_hname}"),
                                    Some(&self.label),
                                    phys_blk
                                        .checked_mul(self.block_size)
                                        .map(|o| self.pslice.base_offset().saturating_add(o)),
                                    Some(h_ino),
                                    sha,
                                    &carved_data,
                                );
                            }
                        }
                        s_off = s_off.saturating_add(h_rec_len);
                        continue;
                    }
                }
            }
            s_off = s_off.saturating_add(4);
        }
    }

    pub(super) fn inspect_jbd2_journal(&self, ctx: &mut ScanContext) {
        let needs_recovery = (self.feature_incompat & 0x0004) != 0;
        if needs_recovery {
            let mut ev = Map::new();
            ev.insert("partition".to_string(), Value::from(self.label.clone()));
            ev.insert(
                "s_feature_incompat".to_string(),
                Value::from(format!("0x{:08x}", self.feature_incompat)),
            );
            ev.insert("s_state".to_string(), Value::from(format!("0x{:04x}", self.state)));
            let dk = format!("dirty_journal:{}", self.label);
            ctx.add_gap(
                "EXT4_DIRTY_JOURNAL",
                format!(
                    "Ext4 filesystem {} has EXT4_FEATURE_INCOMPAT_RECOVER set (dirty/unclean journal)",
                    self.label
                ),
                ev,
                &["FS_DIRTY_UNCLEAN_WARNING", "DIRTY_JOURNAL_WARNING"],
                Some(&dk),
            );
        }

        if (self.feature_compat & 0x0004) == 0 {
            return;
        }
        let j_ino = if self.journal_inum >= 1 {
            self.journal_inum
        } else {
            8
        };
        let Some(j_inode) = self.read_inode(Some(ctx), j_ino) else {
            return;
        };
        if j_inode.mode == 0 {
            return;
        }
        let (j_exts, _) = self.get_extents_or_blocks(ctx, &j_inode, &format!("<journal:#{j_ino}>"));
        if j_exts.is_empty() {
            return;
        }

        let mut j_phys_map: HashMap<u64, u64> = HashMap::new();
        for &(lblk, pblk, count, is_unwritten) in &j_exts {
            if is_unwritten {
                continue;
            }
            for i in 0..count {
                let l = lblk.saturating_add(i);
                if l >= MAX_JBD2_SCAN_BLOCKS {
                    break;
                }
                j_phys_map.insert(l, pblk.saturating_add(i));
            }
        }

        let Some(&sb_pblk) = j_phys_map.get(&0) else {
            return;
        };
        let Some(jsb) = self.read_block(sb_pblk) else {
            return;
        };
        if jsb.len() < 64 {
            return;
        }

        let j_magic = read_u32_be(&jsb, 0).unwrap_or(0);
        let j_blocktype = read_u32_be(&jsb, 4).unwrap_or(0);
        if j_magic != 0xC03B_3998 || !matches!(j_blocktype, 3 | 4) {
            return;
        }

        let j_maxlen = u64::from(read_u32_be(&jsb, 16).unwrap_or(0));
        let j_first = u64::from(read_u32_be(&jsb, 20).unwrap_or(0));
        let j_start = read_u32_be(&jsb, 28).unwrap_or(0);
        let j_incompat = read_u32_be(&jsb, 40).unwrap_or(0);

        if j_start != 0 {
            let mut ev = Map::new();
            ev.insert("partition".to_string(), Value::from(self.label.clone()));
            ev.insert("journal_inode".to_string(), Value::from(j_ino));
            ev.insert("j_start".to_string(), Value::from(j_start));
            ev.insert("j_maxlen".to_string(), Value::from(j_maxlen));
            let dk = format!("dirty_journal:{}", self.label);
            ctx.add_gap(
                "EXT4_DIRTY_JOURNAL",
                format!(
                    "JBD2 journal inode #{j_ino} on {} has active uncheckpointed log (s_start={j_start})",
                    self.label
                ),
                ev,
                &["FS_DIRTY_UNCLEAN_WARNING", "DIRTY_JOURNAL_WARNING"],
                Some(&dk),
            );
        }

        let has_csum_v3 = (j_incompat & 0x10) != 0;
        let has_j64 = (j_incompat & 0x02) != 0;
        let tag_base_size: usize = if has_csum_v3 {
            16
        } else if has_j64 {
            12
        } else {
            8
        };
        let scan_limit = if j_maxlen > 0 {
            j_maxlen.min(MAX_JBD2_SCAN_BLOCKS)
        } else {
            MAX_JBD2_SCAN_BLOCKS
        };
        let start_blk = if j_first > 0 && j_first < scan_limit {
            j_first
        } else {
            1
        };
        let journal_is_dirty = needs_recovery || j_start != 0;

        let mut cur = start_blk;
        while cur < scan_limit {
            let Some(&pblk) = j_phys_map.get(&cur) else {
                cur = cur.saturating_add(1);
                continue;
            };
            let Some(blk) = self.read_block(pblk) else {
                cur = cur.saturating_add(1);
                continue;
            };
            if blk.len() < 32 {
                cur = cur.saturating_add(1);
                continue;
            }
            let h_magic = read_u32_be(&blk, 0).unwrap_or(0);
            let h_type = read_u32_be(&blk, 4).unwrap_or(0);
            let h_seq = read_u32_be(&blk, 8).unwrap_or(0);

            if h_magic == 0xC03B_3998 && h_type == 1 {
                let mut toff = 12usize;
                let mut data_jblk = cur.saturating_add(1);
                let mut tags_seen = 0usize;

                while toff.saturating_add(tag_base_size) <= blk.len().saturating_sub(4)
                    && tags_seen < 256
                    && data_jblk < scan_limit
                {
                    let (t_blocknr, t_flags): (u64, u32) = if has_csum_v3 {
                        let lo = u64::from(read_u32_be(&blk, toff).unwrap_or(0));
                        let fl = read_u32_be(&blk, toff.saturating_add(4)).unwrap_or(0);
                        let hi = u64::from(read_u32_be(&blk, toff.saturating_add(8)).unwrap_or(0));
                        (lo | (hi << 32), fl)
                    } else {
                        let lo = u64::from(read_u32_be(&blk, toff).unwrap_or(0));
                        let fl = u32::from(read_u16_be(&blk, toff.saturating_add(6)).unwrap_or(0));
                        let hi = if has_j64 {
                            u64::from(read_u32_be(&blk, toff.saturating_add(8)).unwrap_or(0))
                        } else {
                            0
                        };
                        (lo | (hi << 32), fl)
                    };

                    if let Some(&dpblk) = j_phys_map.get(&data_jblk) {
                        if let Some(jdata) = self.read_block(dpblk) {
                            if !is_all_zero(&jdata) {
                                let cur_fs_blk = if t_blocknr < self.blocks_count {
                                    self.read_block(t_blocknr)
                                } else {
                                    None
                                };
                                let differs_from_main = cur_fs_blk
                                    .as_ref()
                                    .is_none_or(|cur_blk| cur_blk.as_slice() != jdata.as_slice());
                                let sens_match = find_sensitive_journal_token(&jdata);
                                let dirty_divergent = journal_is_dirty
                                    && differs_from_main
                                    && cur_fs_blk
                                        .as_ref()
                                        .is_some_and(|cur_blk| !is_all_zero(cur_blk));

                                if (differs_from_main && sens_match.is_some()) || dirty_divergent {
                                    let sha = sha256_hex(&jdata);
                                    let mut ev = Map::new();
                                    ev.insert("partition".to_string(), Value::from(self.label.clone()));
                                    ev.insert("journal_tx_seq".to_string(), Value::from(h_seq));
                                    ev.insert("journal_block".to_string(), Value::from(data_jblk));
                                    ev.insert("target_fs_block".to_string(), Value::from(t_blocknr));
                                    ev.insert(
                                        "dirty_journal_divergent".to_string(),
                                        Value::from(dirty_divergent),
                                    );
                                    ev.insert(
                                        "matched_token".to_string(),
                                        sens_match.map_or(Value::Null, Value::from),
                                    );
                                    ev.insert("sha256".to_string(), Value::from(sha.clone()));
                                    ev.insert(
                                        "preview".to_string(),
                                        Value::from(sanitize_text_preview(
                                            strip_leading_zeros(&jdata),
                                            96,
                                        )),
                                    );
                                    let dk = format!("jbd2_res:{}:{h_seq}:{t_blocknr}", self.label);
                                    ctx.add_finding(
                                        "EXT4_JOURNAL_RESIDUAL_ARTIFACT",
                                        Severity::High,
                                        "ext4",
                                        format!(
                                            "Reverted/residual artifact recovered from JBD2 journal tx #{h_seq} (target block {t_blocknr}) on {}",
                                            self.label
                                        ),
                                        ev,
                                        &[],
                                        Some(&dk),
                                    );
                                    ctx.add_carved_payload(
                                        CarvedSource::Ext4JournalResidual,
                                        format!("jbd2_tx{h_seq}_blk{t_blocknr}"),
                                        Some(&self.label),
                                        dpblk
                                            .checked_mul(self.block_size)
                                            .map(|o| self.pslice.base_offset().saturating_add(o)),
                                        None,
                                        sha,
                                        &jdata,
                                    );
                                }
                            }
                        }
                    }

                    tags_seen = tags_seen.saturating_add(1);
                    data_jblk = data_jblk.saturating_add(1);
                    let is_same_uuid = (t_flags & 0x0002) != 0;
                    let is_last_tag = (t_flags & 0x0008) != 0;
                    toff = toff
                        .saturating_add(tag_base_size)
                        .saturating_add(if is_same_uuid { 0 } else { 16 });
                    if is_last_tag {
                        break;
                    }
                }
                cur = data_jblk;
                continue;
            }
            cur = cur.saturating_add(1);
        }
    }

    pub(super) fn read_symlink_target(&self, ctx: &mut ScanContext, inode: &Ext4Inode, full_path: &str) -> Vec<u8> {
        if inode.blocks_512 == 0 && inode.size <= 60 {
            let sz = usize::try_from(inode.size).unwrap_or(0).min(60);
            inode.i_block.get(..sz).unwrap_or_default().to_vec()
        } else {
            let (exts, _) = self.get_extents_or_blocks(ctx, inode, full_path);
            self.read_inode_data(inode, &exts, 4096)
        }
    }

    pub(super) fn inspect_symlink(&self, ctx: &mut ScanContext, inode: &Ext4Inode, full_path: &str) {
        let raw_target = self.read_symlink_target(ctx, inode, full_path);
        let safe_target = sanitize_bytes_name(&raw_target).text;
        const SENSITIVE_PATHS: &[&str] = &[
            "/boot/grub/grub.cfg",
            "/boot/grub/grubenv",
            "/etc/crypttab",
            "/etc/fstab",
            "/etc/sudoers",
            "/etc/ld.so.preload",
        ];
        let low = full_path.to_ascii_lowercase();
        if SENSITIVE_PATHS.contains(&low.as_str())
            && (safe_target.starts_with("/proc/")
                || safe_target.matches("../").count() >= 3
                || safe_target.starts_with("/etc/passwd"))
        {
            let mut ev = Map::new();
            ev.insert("partition".to_string(), Value::from(self.label.clone()));
            ev.insert("path".to_string(), Value::from(full_path));
            ev.insert("symlink_target".to_string(), Value::from(safe_target.clone()));
            ctx.add_finding(
                "OFFLINE_SYMLINK_ESCAPE_ATTEMPT",
                Severity::High,
                "boot_chain",
                format!("Sensitive config {full_path} replaced with escaping symlink -> {safe_target}"),
                ev,
                &[],
                None,
            );
        }
    }

}

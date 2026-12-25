// SPDX-License-Identifier: GPL-2.0-only
//! Ext4 full volume cycle-proof scan, zero-mount snapshot builder, and path reader.

use super::*;

impl<'a> Ext4Volume<'a> {
    /// Execute the full cycle-proof Ext4 forensic audit.
    pub fn scan(&mut self, ctx: &mut ScanContext) {
        if !self.load_superblock(ctx) {
            return;
        }

        // 1. JBD2 Journal Dirty & Residual Artifact Check
        self.inspect_jbd2_journal(ctx);

        // 2. Iterative Directory Tree Walk starting at root inode #2
        let ino_universe = u64::from(self.inodes_count).saturating_add(1);
        let mut reachable_inodes = VisitedBitSet::with_capacity_bits(ino_universe);
        reachable_inodes.insert(2);
        let mut visited_dirs = VisitedBitSet::with_capacity_bits(ino_universe);
        let mut queued_or_visited_dirs = VisitedBitSet::with_capacity_bits(ino_universe);
        queued_or_visited_dirs.insert(2);
        let mut scanned_file_inodes = VisitedBitSet::with_capacity_bits(ino_universe);

        let mut queue: VecDeque<(u32, String, usize, u32)> = VecDeque::new();
        queue.push_back((2, String::new(), 0, 2));
        let mut total_entries = 0usize;
        let bs = usize::try_from(self.block_size).unwrap_or(4096);

        while let Some((dir_ino, dir_path, depth, parent_ino)) = queue.pop_front() {
            let dir_display = if dir_path.is_empty() { "/" } else { &dir_path };
            if visited_dirs.contains(u64::from(dir_ino)) {
                let mut ev = Map::new();
                ev.insert("partition".to_string(), Value::from(self.label.clone()));
                ev.insert("dir_inode".to_string(), Value::from(dir_ino));
                ev.insert("path".to_string(), Value::from(dir_display));
                let dk = format!("ext4_dir_cycle:{}:{dir_ino}", self.label);
                ctx.add_gap(
                    "RESILIENCE_EXT4_DIR_CYCLE",
                    format!("Circular ext4 directory reference to inode #{dir_ino} at {dir_display}"),
                    ev,
                    &[],
                    Some(&dk),
                );
                continue;
            }
            if depth > MAX_DIR_DEPTH {
                let mut ev = Map::new();
                ev.insert("partition".to_string(), Value::from(self.label.clone()));
                ev.insert(
                    "path".to_string(),
                    Value::from(dir_path.chars().take(256).collect::<String>()),
                );
                ev.insert("depth".to_string(), Value::from(depth as u64));
                ev.insert("inode".to_string(), Value::from(dir_ino));
                ctx.add_gap(
                    "RESILIENCE_DIR_DEPTH_EXCEEDED",
                    format!("Ext4 directory recursion depth > {MAX_DIR_DEPTH} at {dir_display}"),
                    ev,
                    &[],
                    None,
                );
                continue;
            }
            visited_dirs.insert(u64::from(dir_ino));

            let Some(dir_inode) = self.read_inode(Some(ctx), dir_ino) else {
                continue;
            };
            if dir_inode.file_type != 0x4000 {
                continue;
            }
            ctx.stats.dirs_inspected = ctx.stats.dirs_inspected.saturating_add(1);
            self.inspect_xattrs(ctx, &dir_inode, dir_display);

            let is_htree = (dir_inode.flags & 0x0000_1000) != 0;
            let (dir_exts, _) = self.get_extents_or_blocks(ctx, &dir_inode, dir_display);
            let mut dir_file_records: Vec<MacbRecord> = Vec::new();

            for &(lblk, pblk, count, is_unwritten) in &dir_exts {
                if is_unwritten {
                    continue;
                }
                for bi in 0..count {
                    let cur_lblk = lblk.saturating_add(bi);
                    let cur_pblk = pblk.saturating_add(bi);
                    let Some(blk_data) = self.read_block(cur_pblk) else {
                        continue;
                    };

                    // Skip HTree internal index blocks (fake dirent inode=0, rec_len=block_size)
                    if is_htree && cur_lblk > 0 {
                        let f_ino = read_u32_le(&blk_data, 0).unwrap_or(1);
                        let f_rlen = usize::from(read_u16_le(&blk_data, 4).unwrap_or(0));
                        let f_nlen = read_u8(&blk_data, 6).unwrap_or(1);
                        let f_ft = read_u8(&blk_data, 7).unwrap_or(1);
                        if f_ino == 0 && f_rlen == bs && f_nlen == 0 && f_ft == 0 {
                            continue;
                        }
                    }

                    let mut off = 0usize;
                    while off.saturating_add(8) <= bs {
                        let e_ino = read_u32_le(&blk_data, off).unwrap_or(0);
                        let raw_rlen = usize::from(read_u16_le(&blk_data, off.saturating_add(4)).unwrap_or(0));
                        let e_rlen = if raw_rlen == 0xFFFF && bs == 65_536 {
                            65_536
                        } else {
                            raw_rlen
                        };
                        let e_nlen = usize::from(read_u8(&blk_data, off.saturating_add(6)).unwrap_or(0));
                        let e_ft = read_u8(&blk_data, off.saturating_add(7)).unwrap_or(0);

                        if e_rlen < 8 || (e_rlen % 4) != 0 || off.saturating_add(e_rlen) > bs {
                            let mut ev = Map::new();
                            ev.insert("partition".to_string(), Value::from(self.label.clone()));
                            ev.insert("dir_inode".to_string(), Value::from(dir_ino));
                            ev.insert("block".to_string(), Value::from(cur_pblk));
                            ev.insert("offset".to_string(), Value::from(off as u64));
                            ctx.add_gap(
                                "MALFORMED_EXT4_DIRENT",
                                format!("Malformed ext4 directory entry rec_len={e_rlen} in {dir_display}"),
                                ev,
                                &[],
                                None,
                            );
                            break;
                        }

                        // Ext4 metadata checksum tail entry (ftype=0xDE)
                        if e_ino == 0 && e_ft == 0xDE && e_rlen == 12 {
                            break;
                        }

                        let is_htree_root_dotdot = is_htree && cur_lblk == 0 && off == 12;

                        if e_ino == 0 {
                            // Unused/placeholder directory entry (including 2nd-level dir blocks; BYP-03)
                            if !is_htree_root_dotdot && e_rlen >= 20 {
                                self.inspect_dirent_slack(
                                    ctx,
                                    &blk_data,
                                    dir_ino,
                                    dir_display,
                                    cur_pblk,
                                    off,
                                    8,
                                    e_rlen,
                                );
                            }
                        } else if e_nlen > 0 && 8usize.saturating_add(e_nlen) <= e_rlen {
                            let raw_name = blk_data
                                .get(off.saturating_add(8)..off.saturating_add(8).saturating_add(e_nlen))
                                .unwrap_or_default();
                            let actual_min_len =
                                (8usize.saturating_add(e_nlen).saturating_add(3) / 4).saturating_mul(4);

                            if !is_htree_root_dotdot && e_rlen > actual_min_len {
                                self.inspect_dirent_slack(
                                    ctx,
                                    &blk_data,
                                    dir_ino,
                                    dir_display,
                                    cur_pblk,
                                    off,
                                    actual_min_len,
                                    e_rlen,
                                );
                            }

                            if raw_name == b"." {
                                if e_ino != dir_ino {
                                    let mut ev = Map::new();
                                    ev.insert("partition".to_string(), Value::from(self.label.clone()));
                                    ev.insert("dir_inode".to_string(), Value::from(dir_ino));
                                    ev.insert("dot_inode".to_string(), Value::from(e_ino));
                                    ev.insert("path".to_string(), Value::from(dir_display));
                                    let dk = format!("ext4_dir_cycle_dot:{}:{dir_ino}", self.label);
                                    ctx.add_gap(
                                        "RESILIENCE_EXT4_DIR_CYCLE",
                                        format!(
                                            "Corrupt '.' entry in {dir_display} (inode #{e_ino} != #{dir_ino})"
                                        ),
                                        ev,
                                        &[],
                                        Some(&dk),
                                    );
                                }
                            } else if raw_name == b".." {
                                if dir_ino != 2 && (e_ino == dir_ino || e_ino != parent_ino) {
                                    let mut ev = Map::new();
                                    ev.insert("partition".to_string(), Value::from(self.label.clone()));
                                    ev.insert("dir_inode".to_string(), Value::from(dir_ino));
                                    ev.insert("dotdot_inode".to_string(), Value::from(e_ino));
                                    ev.insert("expected_parent".to_string(), Value::from(parent_ino));
                                    ev.insert("path".to_string(), Value::from(dir_display));
                                    let dk = format!("ext4_dir_cycle_dotdot:{}:{dir_ino}", self.label);
                                    ctx.add_gap(
                                        "RESILIENCE_EXT4_DIR_CYCLE",
                                        format!(
                                            "Circular/corrupt '..' entry in {dir_display} (points to #{e_ino}, expected #{parent_ino})"
                                        ),
                                        ev,
                                        &[],
                                        Some(&dk),
                                    );
                                }
                            } else {
                                total_entries = total_entries.saturating_add(1);
                                if total_entries > MAX_ENTRIES_PER_VOL {
                                    let mut ev = Map::new();
                                    ev.insert("partition".to_string(), Value::from(self.label.clone()));
                                    ctx.add_gap(
                                        "RESILIENCE_ENTRY_CAP_EXCEEDED",
                                        format!("Ext4 entry cap ({MAX_ENTRIES_PER_VOL}) reached on {}", self.label),
                                        ev,
                                        &[],
                                        None,
                                    );
                                    return;
                                }

                                let safe_name = ctx.check_name_hygiene(
                                    raw_name,
                                    &format!("{}:{dir_display}", self.label),
                                );
                                let full_path = if dir_path.is_empty() {
                                    format!("/{safe_name}")
                                } else {
                                    format!("{dir_path}/{safe_name}")
                                };
                                reachable_inodes.insert(u64::from(e_ino));

                                if full_path.len() > MAX_PATH_LENGTH {
                                    let mut ev = Map::new();
                                    ev.insert("partition".to_string(), Value::from(self.label.clone()));
                                    ev.insert(
                                        "path_prefix".to_string(),
                                        Value::from(full_path.chars().take(256).collect::<String>()),
                                    );
                                    ev.insert("length".to_string(), Value::from(full_path.len() as u64));
                                    let dk = format!("ext4_pathlen:{}:{e_ino}", self.label);
                                    ctx.add_gap(
                                        "RESILIENCE_PATH_LENGTH_EXCEEDED",
                                        format!("Ext4 path length ({}) > {MAX_PATH_LENGTH}", full_path.len()),
                                        ev,
                                        &[],
                                        Some(&dk),
                                    );
                                    off = off.saturating_add(e_rlen);
                                    continue;
                                }

                                if let Some(child_inode) = self.read_inode(Some(ctx), e_ino) {
                                    match child_inode.file_type {
                                        0x4000 => {
                                            if e_ino == dir_ino
                                                || visited_dirs.contains(u64::from(e_ino))
                                                || queued_or_visited_dirs.contains(u64::from(e_ino))
                                            {
                                                let mut ev = Map::new();
                                                ev.insert("partition".to_string(), Value::from(self.label.clone()));
                                                ev.insert("path".to_string(), Value::from(full_path.clone()));
                                                ev.insert("dir_inode".to_string(), Value::from(dir_ino));
                                                ev.insert("target_inode".to_string(), Value::from(e_ino));
                                                let dk = format!(
                                                    "ext4_dir_cycle:{}:{dir_ino}:{e_ino}",
                                                    self.label
                                                );
                                                ctx.add_gap(
                                                    "RESILIENCE_EXT4_DIR_CYCLE",
                                                    format!(
                                                        "Circular ext4 directory link {full_path} -> inode #{e_ino} (parent #{dir_ino})"
                                                    ),
                                                    ev,
                                                    &[],
                                                    Some(&dk),
                                                );
                                            } else {
                                                queued_or_visited_dirs.insert(u64::from(e_ino));
                                                queue.push_back((
                                                    e_ino,
                                                    full_path,
                                                    depth.saturating_add(1),
                                                    dir_ino,
                                                ));
                                            }
                                        }
                                        0xA000 => {
                                            self.inspect_symlink(ctx, &child_inode, &full_path);
                                        }
                                        0x8000 => {
                                            dir_file_records.push(MacbRecord {
                                                ino: e_ino,
                                                path: full_path.clone(),
                                                atime_s: child_inode.atime_s,
                                                atime_ns: child_inode.atime_ns,
                                                mtime_s: child_inode.mtime_s,
                                                mtime_ns: child_inode.mtime_ns,
                                                ctime_s: child_inode.ctime_s,
                                                ctime_ns: child_inode.ctime_ns,
                                                crtime_s: child_inode.crtime_s,
                                                crtime_ns: child_inode.crtime_ns,
                                                has_crtime: child_inode.has_crtime,
                                                has_extra_ts: child_inode.has_extra_ts,
                                            });
                                            if scanned_file_inodes.insert(u64::from(e_ino)) {
                                                ctx.stats.files_inspected =
                                                    ctx.stats.files_inspected.saturating_add(1);
                                                self.inspect_xattrs(ctx, &child_inode, &full_path);
                                                let (f_exts, _) = self.get_extents_or_blocks(
                                                    ctx,
                                                    &child_inode,
                                                    &full_path,
                                                );
                                                self.inspect_file_tail_slack(
                                                    ctx,
                                                    &child_inode,
                                                    &f_exts,
                                                    &full_path,
                                                );

                                                let low_p = full_path.to_ascii_lowercase();
                                                if low_p.ends_with(".efi")
                                                    || low_p.ends_with("/grub.cfg")
                                                    || low_p.ends_with("/grubenv")
                                                    || low_p.ends_with("/loader/loader.conf")
                                                    || (low_p.contains("/loader/entries/")
                                                        && low_p.ends_with(".conf"))
                                                {
                                                    let fdata = self.read_inode_data(
                                                        &child_inode,
                                                        &f_exts,
                                                        MAX_FILE_READ_BYTES,
                                                    );
                                                    if !fdata.is_empty() {
                                                        dispatch_boot_artifact(ctx, &full_path, &fdata);
                                                    }
                                                } else if low_p == "/etc/ld.so.preload"
                                                    && child_inode.size > 0
                                                {
                                                    let fdata =
                                                        self.read_inode_data(&child_inode, &f_exts, 65_536);
                                                    if fdata.iter().any(|b| !b.is_ascii_whitespace()) {
                                                        let mut ev = Map::new();
                                                        ev.insert("partition".to_string(), Value::from(self.label.clone()));
                                                        ev.insert("inode".to_string(), Value::from(e_ino));
                                                        ev.insert(
                                                            "content".to_string(),
                                                            Value::from(sanitize_text_preview(&fdata, 256)),
                                                        );
                                                        ctx.add_finding(
                                                            "PERSISTENCE_LD_SO_PRELOAD",
                                                            Severity::Critical,
                                                            "ext4",
                                                            format!("Non-empty /etc/ld.so.preload detected on {}", self.label),
                                                            ev,
                                                            &[],
                                                            None,
                                                        );
                                                    }
                                                }
                                            }
                                        }
                                        _ => {}
                                    }
                                }
                            }
                        }
                        off = off.saturating_add(e_rlen);
                    }
                }
            }

            analyze_directory_macb_and_inodes(
                ctx,
                &self.label,
                self.mkfs_time,
                dir_display,
                &dir_file_records,
            );
        }

        // 3. Inspect s_last_orphan Active Orphan Chain (D4-01A)
        let mut reported_orphans: HashSet<u32> = HashSet::new();
        if self.last_orphan != 0 {
            let mut cur_orphan = self.last_orphan;
            let mut orphan_steps = 0usize;
            while cur_orphan >= 1
                && cur_orphan <= self.inodes_count
                && reported_orphans.insert(cur_orphan)
                && orphan_steps < 4096
            {
                orphan_steps = orphan_steps.saturating_add(1);
                let Some(oinode) = self.read_inode(Some(ctx), cur_orphan) else {
                    break;
                };
                let (oexts, _) =
                    self.get_extents_or_blocks(ctx, &oinode, &format!("<orphan:#{cur_orphan}>"));
                let odata = self.read_inode_data(&oinode, &oexts, 1024 * 1024);
                let sha = if odata.is_empty() {
                    None
                } else {
                    Some(sha256_hex(&odata))
                };

                let mut ev = Map::new();
                ev.insert("partition".to_string(), Value::from(self.label.clone()));
                ev.insert("inode".to_string(), Value::from(cur_orphan));
                ev.insert("i_size".to_string(), Value::from(oinode.size));
                ev.insert("i_blocks".to_string(), Value::from(oinode.blocks_512));
                ev.insert("i_links_count".to_string(), Value::from(oinode.links_count));
                ev.insert(
                    "physical_blocks".to_string(),
                    Value::Array(oexts.iter().take(16).map(|e| Value::from(e.1)).collect()),
                );
                ev.insert(
                    "has_elf_magic".to_string(),
                    Value::from(odata.starts_with(b"\x7fELF")),
                );
                ev.insert("sha256".to_string(), sha.clone().map_or(Value::Null, Value::from));
                ev.insert(
                    "preview".to_string(),
                    Value::from(if odata.is_empty() {
                        String::new()
                    } else {
                        sanitize_text_preview(&odata, 96)
                    }),
                );
                ctx.add_finding(
                    "EXT4_ORPHAN_INODE_ACTIVE",
                    Severity::High,
                    "ext4",
                    format!(
                        "Active orphan inode #{cur_orphan} in s_last_orphan list (size={}B) on {}",
                        oinode.size, self.label
                    ),
                    ev,
                    &["EXT4_ORPHAN_OR_DETACHED_INODE"],
                    None,
                );
                if let Some(sha_str) = sha {
                    let first_off = oexts.first().and_then(|e| {
                        e.1.checked_mul(self.block_size)
                            .map(|o| self.pslice.base_offset().saturating_add(o))
                    });
                    ctx.add_carved_payload(
                        CarvedSource::Ext4OrphanInode,
                        format!("ext4_orphan_ino_{cur_orphan}"),
                        Some(&self.label),
                        first_off,
                        Some(cur_orphan),
                        sha_str,
                        &odata,
                    );
                }

                let nxt_orphan = oinode.dtime_raw;
                if nxt_orphan == 0 || nxt_orphan > self.inodes_count {
                    break;
                }
                cur_orphan = nxt_orphan;
            }
        }

        // 4. Inode Bitmap vs Reachable Tree Reconciliation (normal >= 11 AND reserved 1..10 e.g. #5)
        let has_journal_feat = (self.feature_compat & 0x0004) != 0;
        let has_resize_feat = (self.feature_compat & 0x0010) != 0;
        let j_ino_skip: Option<u32> = if has_journal_feat {
            Some(if self.journal_inum >= 1 {
                self.journal_inum
            } else {
                8
            })
        } else {
            None
        };

        let num_groups = self.groups.len();
        for g_idx in 0..num_groups {
            let bmap = if let Some(cached) = self.inode_bitmaps.get(&g_idx) {
                cached.clone()
            } else {
                let bmp_blk = self.groups.get(g_idx).map_or(0, |g| g.inode_bitmap);
                let loaded = self.read_block(bmp_blk).unwrap_or_default();
                self.inode_bitmaps.insert(g_idx, loaded.clone());
                loaded
            };
            if bmap.is_empty() {
                continue;
            }

            let max_bits = usize::try_from(self.inodes_per_group)
                .unwrap_or(0)
                .min(bmap.len().saturating_mul(8));
            let byte_limit = max_bits.saturating_add(7) / 8;

            for byte_i in 0..byte_limit {
                let val = read_u8(&bmap, byte_i).unwrap_or(0);
                if val == 0 {
                    continue;
                }
                for bit in 0..8usize {
                    if (val & (1u8 << bit)) == 0 {
                        continue;
                    }
                    let local_idx = byte_i.saturating_mul(8).saturating_add(bit);
                    if local_idx >= max_bits {
                        break;
                    }
                    let Some(ino_u64) = (g_idx as u64)
                        .checked_mul(u64::from(self.inodes_per_group))
                        .and_then(|v| v.checked_add(local_idx as u64))
                        .and_then(|v| v.checked_add(1))
                    else {
                        continue;
                    };
                    let Ok(ino) = u32::try_from(ino_u64) else {
                        continue;
                    };
                    if ino < 1 || ino > self.inodes_count {
                        continue;
                    }
                    if reachable_inodes.contains(u64::from(ino)) || reported_orphans.contains(&ino) {
                        continue;
                    }
                    if j_ino_skip == Some(ino) {
                        continue;
                    }

                    let Some(dinode) = self.read_inode(Some(ctx), ino) else {
                        continue;
                    };
                    if dinode.mode == 0 {
                        continue;
                    }
                    // Exempt legitimate ext4 online resize_inode (#7) using legacy indirect blocks
                    if ino == 7 && has_resize_feat && (dinode.flags & 0x0008_0000) == 0 {
                        continue;
                    }

                    let is_reserved = ino < self.first_ino.max(11);
                    if dinode.size > 0
                        || dinode.blocks_512 > 0
                        || (!is_reserved && dinode.links_count == 0)
                    {
                        let (dexts, _) = self.get_extents_or_blocks(
                            ctx,
                            &dinode,
                            &format!("<detached:#{ino}>"),
                        );
                        let ddata = self.read_inode_data(&dinode, &dexts, 1024 * 1024);
                        let sha = if ddata.is_empty() {
                            None
                        } else {
                            Some(sha256_hex(&ddata))
                        };
                        let is_exec_magic =
                            ddata.starts_with(b"\x7fELF") || ddata.starts_with(b"#!");
                        let severity = if is_exec_magic || is_reserved {
                            Severity::Critical
                        } else {
                            Severity::High
                        };
                        let mut aliases: Vec<&str> = vec!["EXT4_ORPHAN_OR_DETACHED_INODE"];
                        if is_exec_magic {
                            aliases.push("CV_ORPHAN_INODE_EXEC");
                        }

                        let mut ev = Map::new();
                        ev.insert("partition".to_string(), Value::from(self.label.clone()));
                        ev.insert("inode".to_string(), Value::from(ino));
                        ev.insert("reserved_inode".to_string(), Value::from(is_reserved));
                        ev.insert("i_size".to_string(), Value::from(dinode.size));
                        ev.insert("i_blocks".to_string(), Value::from(dinode.blocks_512));
                        ev.insert("i_links_count".to_string(), Value::from(dinode.links_count));
                        ev.insert("i_mode".to_string(), Value::from(format!("0o{:06o}", dinode.mode)));
                        ev.insert(
                            "physical_blocks".to_string(),
                            Value::Array(dexts.iter().take(16).map(|e| Value::from(e.1)).collect()),
                        );
                        ev.insert(
                            "has_elf_magic".to_string(),
                            Value::from(ddata.starts_with(b"\x7fELF")),
                        );
                        ev.insert("sha256".to_string(), sha.clone().map_or(Value::Null, Value::from));
                        ev.insert(
                            "preview".to_string(),
                            Value::from(if ddata.is_empty() {
                                String::new()
                            } else {
                                sanitize_text_preview(&ddata, 96)
                            }),
                        );
                        let res_tag = if is_reserved { "reserved " } else { "" };
                        ctx.add_finding(
                            "EXT4_UNREACHABLE_ALLOCATED_INODE",
                            severity,
                            "ext4",
                            format!(
                                "Detached/unreachable allocated {res_tag}inode #{ino} (size={}B, links={}) on {}",
                                dinode.size, dinode.links_count, self.label
                            ),
                            ev,
                            &aliases,
                            None,
                        );
                        if let Some(sha_str) = sha {
                            let first_off = dexts.first().and_then(|e| {
                                e.1.checked_mul(self.block_size)
                                    .map(|o| self.pslice.base_offset().saturating_add(o))
                            });
                            ctx.add_carved_payload(
                                CarvedSource::Ext4DetachedInode,
                                format!("ext4_detached_ino_{ino}"),
                                Some(&self.label),
                                first_off,
                                Some(ino),
                                sha_str,
                                &ddata,
                            );
                        }
                    }
                }
            }
        }
    }

    /// Build a complete zero-mount in-memory snapshot of all files, metadata, SHA-256 digests,
    /// and xattrs in this Ext4 partition (for Phase 3B `hearthboot-guardian`).
    pub fn build_snapshot(&mut self, hash_max_bytes: usize) -> Option<Ext4Snapshot> {
        let mut ctx = ScanContext::new(&self.label, self.pslice.size());
        if !self.load_superblock(&mut ctx) {
            return None;
        }

        let ino_universe = u64::from(self.inodes_count).saturating_add(1);
        let mut visited_dirs = VisitedBitSet::with_capacity_bits(ino_universe);
        let mut queued_dirs = VisitedBitSet::with_capacity_bits(ino_universe);
        queued_dirs.insert(2);
        let mut queue: VecDeque<(u32, String, usize)> = VecDeque::new();
        queue.push_back((2, String::new(), 0));
        let mut files: Vec<Ext4FileEntry> = Vec::new();
        let mut sha_cache: HashMap<u32, Option<String>> = HashMap::new();
        let mut total_entries = 0usize;
        let bs = usize::try_from(self.block_size).unwrap_or(4096);

        while let Some((dir_ino, dir_path, depth)) = queue.pop_front() {
            if depth > MAX_DIR_DEPTH || !visited_dirs.insert(u64::from(dir_ino)) {
                continue;
            }
            let Some(dir_inode) = self.read_inode(None, dir_ino) else {
                continue;
            };
            if dir_inode.file_type != 0x4000 {
                continue;
            }
            let is_htree = (dir_inode.flags & 0x0000_1000) != 0;
            let dir_display = if dir_path.is_empty() { "/" } else { &dir_path };
            let (dir_exts, _) = self.get_extents_or_blocks(&mut ctx, &dir_inode, dir_display);

            for &(lblk, pblk, count, is_unwritten) in &dir_exts {
                if is_unwritten {
                    continue;
                }
                for bi in 0..count {
                    let cur_lblk = lblk.saturating_add(bi);
                    let cur_pblk = pblk.saturating_add(bi);
                    let Some(blk_data) = self.read_block(cur_pblk) else {
                        continue;
                    };
                    if is_htree && cur_lblk > 0 {
                        let f_ino = read_u32_le(&blk_data, 0).unwrap_or(1);
                        let f_rlen = usize::from(read_u16_le(&blk_data, 4).unwrap_or(0));
                        let f_nlen = read_u8(&blk_data, 6).unwrap_or(1);
                        let f_ft = read_u8(&blk_data, 7).unwrap_or(1);
                        if f_ino == 0 && f_rlen == bs && f_nlen == 0 && f_ft == 0 {
                            continue;
                        }
                    }

                    let mut off = 0usize;
                    while off.saturating_add(8) <= bs {
                        let e_ino = read_u32_le(&blk_data, off).unwrap_or(0);
                        let raw_rlen = usize::from(read_u16_le(&blk_data, off.saturating_add(4)).unwrap_or(0));
                        let e_rlen = if raw_rlen == 0xFFFF && bs == 65_536 {
                            65_536
                        } else {
                            raw_rlen
                        };
                        let e_nlen = usize::from(read_u8(&blk_data, off.saturating_add(6)).unwrap_or(0));
                        let e_ft = read_u8(&blk_data, off.saturating_add(7)).unwrap_or(0);
                        if e_rlen < 8 || (e_rlen % 4) != 0 || off.saturating_add(e_rlen) > bs {
                            break;
                        }
                        if e_ino == 0 && e_ft == 0xDE && e_rlen == 12 {
                            break;
                        }
                        if e_ino != 0 && e_nlen > 0 && 8usize.saturating_add(e_nlen) <= e_rlen {
                            let raw_name = blk_data
                                .get(off.saturating_add(8)..off.saturating_add(8).saturating_add(e_nlen))
                                .unwrap_or_default();
                            if raw_name != b"." && raw_name != b".." {
                                total_entries = total_entries.saturating_add(1);
                                if total_entries > MAX_ENTRIES_PER_VOL {
                                    break;
                                }
                                let safe_name = sanitize_bytes_name(raw_name).text;
                                let full_path = if dir_path.is_empty() {
                                    format!("/{safe_name}")
                                } else {
                                    format!("{dir_path}/{safe_name}")
                                };
                                if full_path.len() <= MAX_PATH_LENGTH {
                                    if let Some(child_inode) = self.read_inode(None, e_ino) {
                                        let xattrs = self.extract_xattrs(None, &child_inode);
                                        let mut sha256_opt = None;
                                        let mut symlink_target = None;

                                        if child_inode.file_type == 0x4000 {
                                            if queued_dirs.insert(u64::from(e_ino)) {
                                                queue.push_back((
                                                    e_ino,
                                                    full_path.clone(),
                                                    depth.saturating_add(1),
                                                ));
                                            }
                                        } else if child_inode.file_type == 0x8000 {
                                            sha256_opt = if let Some(cached) = sha_cache.get(&e_ino) {
                                                cached.clone()
                                            } else {
                                                let digest = if child_inode.size <= (hash_max_bytes as u64)
                                                {
                                                    let (exts, _) = self.get_extents_or_blocks(
                                                        &mut ctx,
                                                        &child_inode,
                                                        &full_path,
                                                    );
                                                    let bytes = self.read_inode_data(
                                                        &child_inode,
                                                        &exts,
                                                        hash_max_bytes,
                                                    );
                                                    Some(sha256_hex(&bytes))
                                                } else {
                                                    None
                                                };
                                                sha_cache.insert(e_ino, digest.clone());
                                                digest
                                            };
                                        } else if child_inode.file_type == 0xA000 {
                                            let raw_t =
                                                self.read_symlink_target(&mut ctx, &child_inode, &full_path);
                                            symlink_target = Some(sanitize_bytes_name(&raw_t).text);
                                        }

                                        files.push(Ext4FileEntry {
                                            path: full_path,
                                            inode: e_ino,
                                            size: child_inode.size,
                                            mode: child_inode.mode,
                                            uid: child_inode.uid,
                                            gid: child_inode.gid,
                                            ctime_s: child_inode.ctime_s,
                                            ctime_ns: child_inode.ctime_ns,
                                            mtime_s: child_inode.mtime_s,
                                            mtime_ns: child_inode.mtime_ns,
                                            crtime_s: child_inode.crtime_s,
                                            crtime_ns: child_inode.crtime_ns,
                                            sha256: sha256_opt,
                                            xattrs,
                                            symlink_target,
                                        });
                                    }
                                }
                            }
                        }
                        off = off.saturating_add(e_rlen);
                    }
                }
            }
        }

        Some(Ext4Snapshot {
            partition_label: self.label.clone(),
            partition_offset: self.pslice.base_offset(),
            partition_size: self.pslice.size(),
            uuid: self.uuid.clone(),
            block_size: self.block_size,
            mkfs_time: self.mkfs_time,
            files,
            gaps: ctx.gaps,
        })
    }

    /// Resolve an absolute path inside this ext4 partition (without following symlinks) and
    /// return up to `max_bytes` of its file content directly in memory.
    pub fn read_path_bytes(&mut self, target_path: &str, max_bytes: usize) -> Option<Vec<u8>> {
        let mut ctx = ScanContext::new(&self.label, self.pslice.size());
        if !self.valid && !self.load_superblock(&mut ctx) {
            return None;
        }
        let components: Vec<&str> = target_path
            .trim()
            .split('/')
            .filter(|c| !c.is_empty() && *c != ".")
            .collect();
        if components.is_empty() {
            return None;
        }

        let mut cur_ino = 2u32;
        let bs = usize::try_from(self.block_size).unwrap_or(4096);

        for (depth, &comp) in components.iter().enumerate() {
            if depth > MAX_DIR_DEPTH {
                return None;
            }
            let dir_inode = self.read_inode(None, cur_ino)?;
            if dir_inode.file_type != 0x4000 {
                return None;
            }
            let is_htree = (dir_inode.flags & 0x0000_1000) != 0;
            let (dir_exts, _) = self.get_extents_or_blocks(&mut ctx, &dir_inode, target_path);

            let mut found_ino: Option<u32> = None;
            'search: for &(lblk, pblk, count, is_unwritten) in &dir_exts {
                if is_unwritten {
                    continue;
                }
                for bi in 0..count {
                    let cur_lblk = lblk.saturating_add(bi);
                    let cur_pblk = pblk.saturating_add(bi);
                    let Some(blk_data) = self.read_block(cur_pblk) else {
                        continue;
                    };
                    if is_htree && cur_lblk > 0 {
                        let f_ino = read_u32_le(&blk_data, 0).unwrap_or(1);
                        let f_rlen = usize::from(read_u16_le(&blk_data, 4).unwrap_or(0));
                        let f_nlen = read_u8(&blk_data, 6).unwrap_or(1);
                        let f_ft = read_u8(&blk_data, 7).unwrap_or(1);
                        if f_ino == 0 && f_rlen == bs && f_nlen == 0 && f_ft == 0 {
                            continue;
                        }
                    }
                    let mut off = 0usize;
                    while off.saturating_add(8) <= bs {
                        let e_ino = read_u32_le(&blk_data, off).unwrap_or(0);
                        let raw_rlen = usize::from(read_u16_le(&blk_data, off.saturating_add(4)).unwrap_or(0));
                        let e_rlen = if raw_rlen == 0xFFFF && bs == 65_536 {
                            65_536
                        } else {
                            raw_rlen
                        };
                        let e_nlen = usize::from(read_u8(&blk_data, off.saturating_add(6)).unwrap_or(0));
                        let e_ft = read_u8(&blk_data, off.saturating_add(7)).unwrap_or(0);
                        if e_rlen < 8 || (e_rlen % 4) != 0 || off.saturating_add(e_rlen) > bs {
                            break;
                        }
                        if e_ino == 0 && e_ft == 0xDE && e_rlen == 12 {
                            break;
                        }
                        if e_ino != 0 && e_nlen > 0 && 8usize.saturating_add(e_nlen) <= e_rlen {
                            let raw_name = blk_data
                                .get(off.saturating_add(8)..off.saturating_add(8).saturating_add(e_nlen))
                                .unwrap_or_default();
                            if raw_name == comp.as_bytes() {
                                found_ino = Some(e_ino);
                                break 'search;
                            }
                        }
                        off = off.saturating_add(e_rlen);
                    }
                }
            }
            cur_ino = found_ino?;
        }

        let target_inode = self.read_inode(None, cur_ino)?;
        if target_inode.file_type != 0x8000 {
            return None;
        }
        let (exts, _) = self.get_extents_or_blocks(&mut ctx, &target_inode, target_path);
        Some(self.read_inode_data(&target_inode, &exts, max_bytes))
    }
}

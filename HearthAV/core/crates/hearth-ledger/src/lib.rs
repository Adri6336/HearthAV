// SPDX-License-Identifier: GPL-2.0-only
//! Private service WAL, distinct from each desktop's account-owned WAL.
//! Only a bounded sequence of leaf commitments is readable by the independent guard.
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
use rusqlite::{params, Connection, Error, Result};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{self, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
    sync::atomic::{AtomicUsize, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "x86", target_arch = "riscv64")
))]
const O_NOFOLLOW: i32 = 0o400000;
#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "powerpc64",
        target_arch = "powerpc"
    )
))]
const O_NOFOLLOW: i32 = 0o100000;
#[cfg(not(all(
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "riscv64",
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "powerpc64",
        target_arch = "powerpc"
    )
)))]
compile_error!("Unsupported target architecture for O_NOFOLLOW");

static PUBLISH_SEQ: AtomicUsize = AtomicUsize::new(0);

/// RFC 2104 HMAC-SHA256 over arbitrary bytes.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        let hashed = Sha256::digest(key);
        for (dst, src) in block.iter_mut().zip(hashed.iter()) {
            *dst = *src;
        }
    } else {
        for (dst, src) in block.iter_mut().zip(key.iter()) {
            *dst = *src;
        }
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for ((i, o), k) in ipad.iter_mut().zip(opad.iter_mut()).zip(block.iter()) {
        *i ^= *k;
        *o ^= *k;
    }
    let inner = Sha256::new()
        .chain_update(ipad)
        .chain_update(data)
        .finalize();
    let outer = Sha256::new()
        .chain_update(opad)
        .chain_update(inner)
        .finalize();
    let mut out = [0u8; 32];
    for (dst, src) in out.iter_mut().zip(outer.iter()) {
        *dst = *src;
    }
    out
}

/// Constant-time verification of an HMAC-SHA256 checkpoint proof tag.
pub fn verify_hmac_sha256(key: &[u8], data: &[u8], tag: &[u8; 32]) -> bool {
    let expected = hmac_sha256(key, data);
    let mut diff = 0u8;
    for (a, b) in expected.iter().zip(tag.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

fn write_atomic(dir: &Path, name: &str, data: &[u8], mode: u32) -> io::Result<()> {
    let seq = PUBLISH_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!(".{name}.{}.{seq}.tmp", std::process::id()));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(O_NOFOLLOW)
        .open(&tmp)?;
    let write_res = (|| -> io::Result<()> {
        file.write_all(data)?;
        file.set_permissions(fs::Permissions::from_mode(mode))?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp, dir.join(name)) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

pub struct Ledger {
    db: Connection,
}
const WINDOW: i64 = 8192;
const RETAIN: i64 = 80000;
fn leaf(seq: i64, at: i64, action: &str, data: &str) -> Vec<u8> {
    Sha256::new()
        .chain_update([0])
        .chain_update(seq.to_le_bytes())
        .chain_update(at.to_le_bytes())
        .chain_update(action.as_bytes())
        .chain_update([0])
        .chain_update(data.as_bytes())
        .finalize()
        .to_vec()
}
fn node(previous: &[u8], entry: &[u8]) -> Vec<u8> {
    Sha256::new()
        .chain_update([1])
        .chain_update(previous)
        .chain_update(entry)
        .finalize()
        .to_vec()
}
impl Ledger {
    pub fn open(path: &Path) -> Result<Self> {
        let db = Connection::open(path)?;
        db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
          PRAGMA wal_autocheckpoint=256; PRAGMA max_page_count=131072;
          CREATE TABLE IF NOT EXISTS activity(seq INTEGER PRIMARY KEY,at INTEGER NOT NULL,action TEXT NOT NULL,
            data TEXT NOT NULL, leaf BLOB NOT NULL, hash BLOB NOT NULL) STRICT;
          CREATE TABLE IF NOT EXISTS activity_meta(id INTEGER PRIMARY KEY CHECK(id=1),sequence INTEGER NOT NULL,
            head BLOB NOT NULL, baseline INTEGER NOT NULL, anchor BLOB NOT NULL) STRICT;
          INSERT OR IGNORE INTO activity_meta VALUES(1,0,zeroblob(32),0,zeroblob(32));")?;
        let this = Self { db };
        this.verify()?;
        Ok(this)
    }
    fn bounds(&self) -> Result<(i64, Vec<u8>, i64, Vec<u8>)> {
        self.db.query_row(
            "SELECT sequence,head,baseline,anchor FROM activity_meta WHERE id=1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
    }
    pub fn verify(&self) -> Result<()> {
        let (last, head, mut seq, mut root) = self.bounds()?;
        if seq < 0
            || last < seq
            || last - seq > RETAIN
            || root.len() != 32
            || seq == 0 && root != [0; 32]
        {
            return Err(Error::InvalidQuery);
        }
        let mut stmt = self
            .db
            .prepare("SELECT seq,at,action,data,leaf,hash FROM activity ORDER BY seq")?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            seq = seq.checked_add(1).ok_or(Error::InvalidQuery)?;
            let hash = leaf(
                seq,
                r.get(1)?,
                r.get_ref(2)?.as_str()?,
                r.get_ref(3)?.as_str()?,
            );
            root = node(&root, &hash);
            if r.get::<_, i64>(0)? != seq
                || r.get::<_, Vec<u8>>(4)? != hash
                || r.get::<_, Vec<u8>>(5)? != root
            {
                return Err(Error::InvalidQuery);
            }
        }
        if last != seq || root != head {
            return Err(Error::InvalidQuery);
        }
        Ok(())
    }
    pub fn add(&mut self, action: &str, body: serde_json::Value) -> Result<()> {
        let data = body.to_string();
        if data.len() > 131072
            || action.len() > 64
            || !action
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._".contains(&b))
        {
            return Err(Error::InvalidQuery);
        }
        let at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::InvalidQuery)?
            .as_secs() as i64;
        let tx = self
            .db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let (seq, prev): (i64, Vec<u8>) =
            tx.query_row("SELECT sequence,head FROM activity_meta", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?;
        let seq = seq.checked_add(1).ok_or(Error::InvalidQuery)?;
        let hash = leaf(seq, at, action, &data);
        let root = node(&prev, &hash);
        tx.execute(
            "INSERT INTO activity VALUES(?,?,?,?,?,?)",
            params![seq, at, action, data, hash, root],
        )?;
        tx.execute(
            "UPDATE activity_meta SET sequence=?,head=?",
            params![seq, root],
        )?;
        if seq > RETAIN && seq % 100 == 1 {
            let cut = seq - RETAIN + 99;
            tx.execute("UPDATE activity_meta SET baseline=?1, anchor=(SELECT hash FROM activity WHERE seq=?1)",[cut])?;
            tx.execute("DELETE FROM activity WHERE seq<=?", [cut])?;
        }
        tx.commit()
    }
    pub fn proof(&self) -> Result<Vec<u8>> {
        let (last, head, base, anchor) = self.bounds()?;
        let start = base.max(last - WINDOW);
        let mut root = if start == base {
            anchor
        } else {
            self.db
                .query_row("SELECT hash FROM activity WHERE seq=?", [start], |r| {
                    r.get(0)
                })?
        };
        let mut bytes = start.to_le_bytes().to_vec();
        bytes.extend_from_slice(&root);
        let mut stmt = self
            .db
            .prepare("SELECT leaf FROM activity WHERE seq>? ORDER BY seq LIMIT 8192")?;
        for row in stmt.query_map([start], |r| r.get::<_, Vec<u8>>(0))? {
            let hash = row?;
            root = node(&root, &hash);
            bytes.extend(hash);
        }
        if root != head || bytes.len() != 40 + 32 * (last - start) as usize {
            return Err(Error::InvalidQuery);
        }
        Ok(bytes)
    }
    pub fn proof_mac(&self, key: &[u8]) -> Result<(Vec<u8>, [u8; 32])> {
        let proof = self.proof()?;
        let mac = hmac_sha256(key, &proof);
        Ok((proof, mac))
    }
    pub fn publish(&self, dir: &Path) -> io::Result<()> {
        self.publish_authenticated(dir, None)
    }
    pub fn publish_authenticated(&self, dir: &Path, key: Option<&[u8]>) -> io::Result<()> {
        let buf = self.proof().map_err(io::Error::other)?;
        write_atomic(dir, "checkpoint", &buf, 0o644)?;
        if let Some(secret) = key {
            let mac = hmac_sha256(secret, &buf);
            write_atomic(dir, "checkpoint.mac", &mac, 0o644)?;
        }
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn commits_are_linked() -> Result<()> {
        let mut ledger = Ledger::open(Path::new(":memory:"))?;
        ledger.add("fw.tamper", serde_json::json!({"n":1}))?;
        let one = ledger.proof()?;
        ledger.add("agent.denied", serde_json::json!({}))?;
        assert!(ledger.proof()?.starts_with(&one));
        ledger.verify()?;
        ledger
            .db
            .execute("UPDATE activity SET data='{}' WHERE seq=1", [])?;
        assert!(ledger.verify().is_err());
        Ok(())
    }

    #[test]
    fn hmac_matches_rfc4231_and_detects_tampering() {
        // RFC 4231 Test Case 2
        let expected: [u8; 32] = [
            0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e, 0x6a, 0x04, 0x24, 0x26, 0x08, 0x95,
            0x75, 0xc7, 0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83, 0x9d, 0xec, 0x58, 0xb9,
            0x64, 0xec, 0x38, 0x43,
        ];
        let tag = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(tag, expected);
        assert!(verify_hmac_sha256(
            b"Jefe",
            b"what do ya want for nothing?",
            &expected
        ));
        let mut flipped = expected;
        flipped.iter_mut().take(1).for_each(|b| *b ^= 1);
        assert!(!verify_hmac_sha256(
            b"Jefe",
            b"what do ya want for nothing?",
            &flipped
        ));
        // Long key (> 64 bytes) hashing path
        let long_key = [0xabu8; 80];
        let long_tag = hmac_sha256(&long_key, b"checkpoint-proof");
        assert!(verify_hmac_sha256(
            &long_key,
            b"checkpoint-proof",
            &long_tag
        ));
        assert!(!verify_hmac_sha256(
            &long_key,
            b"checkpoint-other",
            &long_tag
        ));
    }

    #[test]
    fn publish_writes_atomically_and_supports_hmac(
    ) -> std::result::Result<(), Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!("hearth-ledger-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;
        let mut ledger = Ledger::open(Path::new(":memory:"))?;
        ledger.add("coverage.start", serde_json::json!({}))?;
        ledger.publish(&dir)?;
        let raw = fs::read(dir.join("checkpoint"))?;
        assert_eq!(raw, ledger.proof()?);
        assert!(!dir.join("checkpoint.mac").exists());

        let key = b"test-checkpoint-hmac-key-32bytes";
        ledger.publish_authenticated(&dir, Some(key))?;
        let mac_bytes = fs::read(dir.join("checkpoint.mac"))?;
        let mac: [u8; 32] = mac_bytes
            .as_slice()
            .try_into()
            .map_err(|_| io::Error::other("unexpected mac length"))?;
        assert!(verify_hmac_sha256(key, &raw, &mac));
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn mesh_actions_with_digits_commit_and_verify() -> Result<()> {
        let mut ledger = Ledger::open(Path::new(":memory:"))?;
        for action in [
            "mesh.r3_corroborated_stasis",
            "mesh.r3_cluster_swarm",
            "mesh.r4_corroborated_heal",
            "mesh.r5_crossview_offline",
        ] {
            ledger.add(action, serde_json::json!({"ok": true}))?;
        }
        ledger.verify()?;
        let proof = ledger.proof()?;
        assert_eq!(proof.len(), 40 + 4 * 32);
        Ok(())
    }
}

// SPDX-License-Identifier: GPL-2.0-only
//! Private service WAL, distinct from each desktop's account-owned WAL.
//! Only a bounded sequence of leaf commitments is readable by the independent guard.
use rusqlite::{params, Connection, Error, Result};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{self, Write},
    os::unix::fs::PermissionsExt,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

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
                .all(|b| b.is_ascii_lowercase() || b"._".contains(&b))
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
    pub fn publish(&self, dir: &Path) -> io::Result<()> {
        let buf = self.proof().map_err(io::Error::other)?;
        let tmp = dir.join("checkpoint.new");
        let mut file = fs::File::create(&tmp)?;
        file.write_all(&buf)?;
        file.set_permissions(fs::Permissions::from_mode(0o644))?;
        fs::rename(tmp, dir.join("checkpoint"))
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
}

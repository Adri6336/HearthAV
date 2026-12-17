// SPDX-License-Identifier: GPL-2.0-only
use super::*;

fn endpoint(cgroup: u64, uid: u32, peer: IpAddr, port: u16) -> Result<[u8; 32]> {
    if cgroup <= 1
        || !(1000..60000).contains(&uid)
        || port == 0
        || peer != peer.to_canonical()
        || peer.is_loopback()
        || peer.is_unspecified()
        || peer.is_multicast()
    {
        return Err(bad("invalid app grant"));
    }
    let mut key = [0; 32];
    key[..8].copy_from_slice(&cgroup.to_ne_bytes());
    key[8..12].copy_from_slice(&uid.to_ne_bytes());
    key[12..14].copy_from_slice(&port.to_ne_bytes());
    match peer {
        IpAddr::V4(a) => {
            key[14] = 2;
            key[16..20].copy_from_slice(&a.octets());
        }
        IpAddr::V6(a) => {
            key[14] = 10;
            key[16..].copy_from_slice(&a.octets());
        }
    }
    Ok(key)
}
impl Plane {
    pub fn app_window(
        &mut self,
        cgroup: u64,
        uid: u32,
        peer: IpAddr,
        port: u16,
        ttl: Duration,
        once: bool,
    ) -> Result<()> {
        let key = endpoint(cgroup, uid, peer, port)?;
        if !self.lsm || !self.users.contains_key(&uid) || ttl > Duration::from_secs(600) {
            return Err(bad("unsupported app grant"));
        }
        if ttl.is_zero() {
            let m = map(&self.obj, "app_permissions")?;
            if let Err(e) = m.delete(&key) {
                if m.lookup(&key, MapFlags::ANY)
                    .map_err(Error::other)?
                    .is_some()
                {
                    return Err(Error::other(e));
                }
            }
            return Ok(());
        }
        let end = clock(libc::CLOCK_BOOTTIME)?
            .checked_add(ttl.as_nanos() as u64)
            .ok_or_else(|| bad("app lifetime overflow"))?;
        let mut window = [0; 16];
        window[..8].copy_from_slice(&end.to_ne_bytes());
        window[8..].copy_from_slice(&u64::from(once).to_ne_bytes());
        put(&self.obj, "app_permissions", &key, &window)
    }
    pub fn app_pending(&self, cgroup: u64, uid: u32, peer: IpAddr, port: u16) -> Result<bool> {
        let key = endpoint(cgroup, uid, peer, port)?;
        let Some(window) = map(&self.obj, "app_permissions")?
            .lookup(&key, MapFlags::ANY)
            .map_err(Error::other)?
        else {
            return Ok(false);
        };
        let stop = window
            .first_chunk::<8>()
            .ok_or_else(|| bad("invalid app deadline"))?;
        Ok(u64::from_ne_bytes(*stop) > clock(libc::CLOCK_BOOTTIME)?)
    }
}
#[test]
fn exact_endpoint_encoding() -> Result<()> {
    let key = endpoint(23, 1000, [192, 0, 2, 11].into(), 443)?;
    assert_eq!(key[14], 2);
    assert_eq!(key[16..20], [192, 0, 2, 11]);
    assert!(endpoint(1, 1000, [192, 0, 2, 11].into(), 443).is_err());
    assert!(endpoint(23, 1000, [127, 0, 0, 1].into(), 443).is_err());
    Ok(())
}

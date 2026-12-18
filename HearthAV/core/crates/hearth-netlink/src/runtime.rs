use crate::Revision;
use crate::{
    compile::{refresh, render, Layout, MARKER},
    socket::{attr, messages, request, Socket},
};
use std::ffi::{c_char, c_void, CString};
use std::time::{Duration, Instant};

const SUBSYS: u16 = 10 << 8;
const INET: u8 = 1;
const GROUP: u32 = 1 << (7 - 1);

// libnftables builds and submits a single nftnl/mnl NFNL_MSG_BATCH. No executable,
// shell, config include or path is involved. Only the typed compiler supplies text.
#[link(name = "libnftables.so.1", kind = "dylib", modifiers = "+verbatim")]
extern "C" {
    fn nft_ctx_new(flags: u32) -> *mut c_void;
    fn nft_ctx_free(ctx: *mut c_void);
    fn nft_ctx_buffer_error(ctx: *mut c_void) -> i32;
    fn nft_ctx_buffer_output(ctx: *mut c_void) -> i32;
    fn nft_run_cmd_from_buffer(ctx: *mut c_void, commands: *const c_char) -> i32;
    #[cfg(test)]
    fn nft_ctx_get_error_buffer(ctx: *mut c_void) -> *const c_char;
}

pub(super) fn transact(program: &str) -> Result<(), String> {
    let text = CString::new(program).map_err(|_| "Invalid compiler output")?;
    // SAFETY: context is owned locally, the buffer lives through the call, and
    // no output pointers are used after freeing the context.
    unsafe {
        let ctx = nft_ctx_new(0);
        if ctx.is_null() {
            return Err("Cannot open nftables".into());
        }
        let ok = nft_ctx_buffer_error(ctx) == 0
            && nft_ctx_buffer_output(ctx) == 0
            && nft_run_cmd_from_buffer(ctx, text.as_ptr()) == 0;
        #[cfg(test)]
        if !ok {
            let error = nft_ctx_get_error_buffer(ctx);
            if !error.is_null() {
                eprintln!("{}", std::ffi::CStr::from_ptr(error).to_string_lossy());
            }
        }
        nft_ctx_free(ctx);
        if !ok {
            return Err("Kernel rejected the atomic avfw update".into());
        }
    }
    Ok(())
}

fn owned_table(body: &[u8]) -> Result<Option<u64>, String> {
    let attrs = body.get(4..).ok_or("Missing nfgenmsg")?;
    if body.first() != Some(&INET) || attr(attrs, 1)? != Some(b"avfw\0") {
        return Ok(None);
    }
    // libnftnl's table comment userdata is an 8-bit type/length tuple.
    let mut expected = vec![0, (MARKER.len() + 1) as u8];
    expected.extend_from_slice(MARKER.as_bytes());
    expected.push(0);
    if attr(attrs, 6)? != Some(expected.as_slice()) {
        return Err("Refusing to replace an unrelated table named inet avfw".into());
    }
    let h = attr(attrs, 4)?.ok_or("Missing nftables handle")?;
    Ok(Some(u64::from_be_bytes(
        h.try_into().map_err(|_| "Bad table handle")?,
    )))
}

pub(super) fn existing() -> Result<Option<u64>, String> {
    let mut handle = None;
    request(
        libc::NETLINK_NETFILTER,
        SUBSYS + 1,
        &[INET, 0, 0, 0],
        Some(SUBSYS),
        |body| {
            if let Some(id) = owned_table(body)? {
                if handle.replace(id).is_some() {
                    return Err("Multiple inet avfw tables".into());
                }
            }
            Ok(())
        },
    )?;
    Ok(handle)
}

// NFT_MSG_GETSET dumps set definitions only. No timed peers or per-user
// element values are copied into the daemon.
pub(super) fn app_sets() -> Result<u32, String> {
    let mut mask = 0;
    request(
        libc::NETLINK_NETFILTER,
        SUBSYS + 10,
        &[INET, 0, 0, 0],
        Some(SUBSYS + 9),
        |body| {
            let attrs = body.get(4..).ok_or("Missing set header")?;
            if body.first() == Some(&INET) && attr(attrs, 1)? == Some(b"avfw\0") {
                mask |= super::apps::set_bit(attr(attrs, 2)?.ok_or("Missing set name")?);
            }
            Ok(())
        },
    )?;
    Ok(mask)
}

fn verify_base_chain(attrs: &[u8], hook: u32) -> Result<(), String> {
    // NFTA_CHAIN_HOOK nested hook number/priority, POLICY (NF_DROP), TYPE.
    let spec = attr(attrs, 4)?.ok_or("Missing firewall base-chain hook")?;
    if attr(spec, 1)? != Some(&hook.to_be_bytes())
        || attr(spec, 2)? != Some(&10u32.to_be_bytes())
        || attr(attrs, 5)? != Some(&0u32.to_be_bytes())
        || attr(attrs, 7)? != Some(b"filter\0")
    {
        return Err("Firewall base-chain hook or default policy changed".into());
    }
    Ok(())
}

fn layout(verify: bool) -> Result<Option<Layout>, String> {
    let mut names = Vec::new();
    request(
        libc::NETLINK_NETFILTER,
        SUBSYS + 4,
        &[INET, 0, 0, 0],
        Some(SUBSYS + 3),
        |body| {
            let attrs = body.get(4..).ok_or("Missing chain header")?;
            if body.first() == Some(&INET)
                && attr(attrs, 1)? == Some(b"avfw\0")
                && names.len() <= 10
            {
                let name = attr(attrs, 3)?
                    .and_then(|s| s.strip_suffix(&[0]))
                    .ok_or("Missing chain name")?;
                if verify {
                    match name {
                        b"host_input" => verify_base_chain(attrs, 1)?,
                        b"host_output" => verify_base_chain(attrs, 3)?,
                        _ => (),
                    }
                }
                names.push(String::from_utf8_lossy(name).into_owned());
            }
            Ok(())
        },
    )?;
    Ok(Layout::recognized(&names))
}

pub(super) fn verify_managed(profile: hearth_policy::Profile) -> Result<(), String> {
    let handle = existing()?.ok_or("Missing HearthAV firewall table")?;
    if !layout(true)?.is_some_and(|l| l.matches(profile)) || existing()? != Some(handle) {
        return Err("Active firewall layout does not match confirmed profile".into());
    }
    Ok(())
}

pub(super) fn install(revision: Option<&Revision>) -> Result<(), String> {
    if let Some(next) = revision {
        super::check_capacity(&next.effective)?;
        if let Some(handle) = existing()? {
            if let Some(old) = layout(false)? {
                let previous = app_sets()?;
                if existing()? != Some(handle) {
                    return Err("Firewall changed during preparation".into());
                }
                return transact(&refresh(&next.effective, &next.rate_exempt, &old, previous));
            }
        }
    }
    rebuild(revision)
}

/// Recovery must not get stuck behind a damaged or incompatible retained
/// set. Recheck ownership before the fallback transaction. Ordinary policy
/// updates never retry by throwing away active bans.
pub(super) fn restore(revision: Option<&Revision>) -> Result<(), String> {
    install(revision).or_else(|_| rebuild(revision))
}

pub(super) fn rebuild(revision: Option<&Revision>) -> Result<(), String> {
    if let Some(next) = revision {
        super::check_capacity(&next.effective)?;
    }
    replace(revision.map(|r| render(&r.effective, &r.rate_exempt)))
}

pub(super) fn recovery() -> Result<(), String> {
    replace(Some(crate::compile::recovery()))
}

pub(super) fn local_recovery() -> Result<(), String> {
    replace(Some(crate::compile::local_recovery()))
}

fn replace(program: Option<String>) -> Result<(), String> {
    // Delete by handle to avoid touching a same-name replacement in a race.
    // CREATE (exclusive) fails atomically if any unowned table appears.
    let mut commands = String::new();
    if let Some(handle) = existing()? {
        commands.push_str(&format!("delete table inet handle {handle}\n"));
    }
    if let Some(program) = program {
        commands.push_str(&program);
    }
    if !commands.is_empty() {
        transact(&commands)?;
    }
    Ok(())
}

#[derive(Default)]
struct Changes {
    pending: Option<Instant>,
    changed: bool,
}
impl Changes {
    fn event(&mut self, kind: u16, body: &[u8]) -> Result<(), String> {
        if kind >> 8 != 10 {
            return Ok(());
        }
        let attrs = body.get(4..).ok_or("Truncated nftables event")?;
        // NFT_MSG_NEWGEN terminates the batch and records the originating PID.
        // Do not confuse a netlink port ID with process identity.
        if kind == SUBSYS + 15 {
            if self.pending.take().is_some() {
                let pid = attr(attrs, 2)?;
                // SAFETY: Linux records the submitting thread ID. gettid has no arguments.
                let tid = unsafe { libc::gettid() };
                if pid != Some(&tid.to_be_bytes()) {
                    self.changed = true;
                }
            }
        } else if body.first() == Some(&INET) && attr(attrs, 1)? == Some(b"avfw\0") {
            self.pending.get_or_insert_with(Instant::now);
        }
        Ok(())
    }
}
pub(crate) struct Watcher {
    socket: Socket,
    changes: Changes,
    buffer: Vec<u8>,
}
impl Watcher {
    pub fn wait_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        std::os::fd::AsFd::as_fd(&self.socket)
    }
    pub fn partial(&self) -> bool {
        self.changes.pending.is_some()
    }

    pub fn open() -> Result<Self, String> {
        let socket = Socket::open(libc::NETLINK_NETFILTER, GROUP)?;
        socket.reserve_notifications()?;
        Ok(Self {
            socket,
            changes: Changes::default(),
            buffer: vec![0; 65536],
        })
    }
    pub fn changed(&mut self) -> Result<bool, String> {
        // A busy machine must still check its rollback deadline every loop.
        for _ in 0..512 {
            let Some(data) = self.socket.receive(&mut self.buffer, 0)? else {
                break;
            };
            messages(data, |m| self.changes.event(m.kind, m.body))?;
        }
        if self
            .changes
            .pending
            .is_some_and(|start| start.elapsed() > Duration::from_secs(1))
        {
            self.changes.pending = None;
            self.changes.changed = true;
        }
        Ok(std::mem::take(&mut self.changes.changed))
    }
}

#[cfg(test)]
pub(crate) fn fixture(commands: &str) -> Result<(), String> {
    assert!(std::fs::read_to_string("/proc/cmdline")
        .map_err(|e| e.to_string())?
        .split_whitespace()
        .any(|v| v == "hearth_firewall_guest"));
    transact(commands)
}

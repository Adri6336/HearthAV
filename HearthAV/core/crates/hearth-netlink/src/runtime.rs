use crate::Revision;
use crate::{
    compile::{refresh, render, Layout, MARKER},
    socket::{attr, messages, query, request, Socket},
};
use std::collections::BTreeMap;
use std::ffi::{c_char, c_void, CString};
use std::io;
use std::mem::{size_of, zeroed};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd};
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

fn verify_base_chain(attrs: &[u8], hook: u32, priority: i32, policy: u32) -> Result<(), String> {
    // NFTA_CHAIN_HOOK nested hook number/priority, POLICY (0=NF_DROP, 1=NF_ACCEPT), TYPE.
    let spec = attr(attrs, 4)?.ok_or("Missing firewall base-chain hook")?;
    if attr(spec, 1)? != Some(&hook.to_be_bytes())
        || attr(spec, 2)? != Some(&priority.to_be_bytes())
        || attr(attrs, 5)? != Some(&policy.to_be_bytes())
        || attr(attrs, 7)? != Some(b"filter\0")
    {
        return Err("Firewall base-chain hook or default policy changed".into());
    }
    Ok(())
}

fn layout(verify: Option<hearth_policy::Profile>) -> Result<Option<Layout>, String> {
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
                if let Some(profile) = verify {
                    let shadow = profile.log_only();
                    let strict_egress = profile.restricts_output() && !shadow;
                    let input_policy = u32::from(shadow);
                    let egress_policy = u32::from(!strict_egress);
                    match name {
                        b"early_threat_drop" => verify_base_chain(attrs, 1, -20, 1)?,
                        b"host_input" => verify_base_chain(attrs, 1, 10, input_policy)?,
                        b"host_forward" => verify_base_chain(attrs, 2, 10, egress_policy)?,
                        b"host_output" => verify_base_chain(attrs, 3, 10, egress_policy)?,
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

const CORE_SETS: [&[u8]; 24] = [
    b"protected4\0",
    b"protected6\0",
    b"inbound4\0",
    b"inbound6\0",
    b"c2_4\0",
    b"c2_6\0",
    b"rate_exempt4\0",
    b"rate_exempt6\0",
    b"seen4\0",
    b"seen6\0",
    b"burst4\0",
    b"burst6\0",
    b"ssh4\0",
    b"ssh6\0",
    b"ban4\0",
    b"ban6\0",
    b"repeat4\0",
    b"repeat6\0",
    b"serial4\0",
    b"serial6\0",
    b"history4\0",
    b"history6\0",
    b"prior4\0",
    b"prior6\0",
];

fn verify_sets(profile: hearth_policy::Profile) -> Result<bool, String> {
    let mut seen_core = 0u32;
    let mut unexpected = false;
    request(
        libc::NETLINK_NETFILTER,
        SUBSYS + 10,
        &[INET, 0, 0, 0],
        Some(SUBSYS + 9),
        |body| {
            let attrs = body.get(4..).ok_or("Missing set header")?;
            if body.first() == Some(&INET) && attr(attrs, 1)? == Some(b"avfw\0") {
                let name = attr(attrs, 2)?.ok_or("Missing set name")?;
                if let Some(pos) = CORE_SETS.iter().position(|&expected| expected == name) {
                    seen_core |= 1u32 << pos;
                } else if profile == hearth_policy::Profile::Strict
                    && super::apps::set_bit(name) != 0
                {
                    // Dynamic per-UID app set is allowed in Strict profile.
                } else {
                    unexpected = true;
                }
            }
            Ok(())
        },
    )?;
    let all_core = (1u32 << CORE_SETS.len()) - 1;
    Ok(!unexpected && seen_core == all_core)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ExpectedState {
    pub profile: hearth_policy::Profile,
    pub table_handle: Option<u64>,
    pub genid: Option<u32>,
    pub chain_rules: BTreeMap<String, Vec<u64>>,
}

pub(crate) fn current_genid() -> Result<u32, String> {
    let mut genid = None;
    query(
        libc::NETLINK_NETFILTER,
        SUBSYS + 16, // NFT_MSG_GETGEN
        &[0, 0, 0, 0],
        SUBSYS + 15, // NFT_MSG_NEWGEN
        |body| {
            let attrs = body.get(4..).ok_or("Missing genmsg header")?;
            let raw = attr(attrs, 1)?.ok_or("Missing NFTA_GEN_ID")?;
            genid = Some(u32::from_be_bytes(
                raw.try_into().map_err(|_| "Bad NFTA_GEN_ID")?,
            ));
            Ok(())
        },
    )?;
    genid.ok_or_else(|| "Missing nftables generation ID".into())
}

pub(crate) fn chain_rules() -> Result<BTreeMap<String, Vec<u64>>, String> {
    let mut rules: BTreeMap<String, Vec<u64>> = BTreeMap::new();
    request(
        libc::NETLINK_NETFILTER,
        SUBSYS + 7, // NFT_MSG_GETRULE
        &[INET, 0, 0, 0],
        Some(SUBSYS + 6), // NFT_MSG_NEWRULE
        |body| {
            let attrs = body.get(4..).ok_or("Missing rule header")?;
            if body.first() == Some(&INET) && attr(attrs, 1)? == Some(b"avfw\0") {
                let chain = attr(attrs, 2)?
                    .and_then(|s| s.strip_suffix(&[0]))
                    .ok_or("Missing rule chain name")?;
                // app_services is dynamically refreshed by Firewall::app_grants(&self)
                // and covered by genid verification; static policy chains are verified
                // by exact sorted rule-handle lists.
                if chain == b"app_services" {
                    return Ok(());
                }
                let handle_raw = attr(attrs, 3)?.ok_or("Missing rule handle")?;
                let handle = u64::from_be_bytes(
                    handle_raw.try_into().map_err(|_| "Bad rule handle")?,
                );
                rules
                    .entry(String::from_utf8_lossy(chain).into_owned())
                    .or_default()
                    .push(handle);
            }
            Ok(())
        },
    )?;
    for handles in rules.values_mut() {
        handles.sort_unstable();
    }
    Ok(rules)
}

pub(crate) fn capture_state(profile: hearth_policy::Profile) -> Option<ExpectedState> {
    let table_handle = existing().ok().flatten()?;
    let genid = current_genid().ok();
    let chain_rules = chain_rules().ok()?;
    Some(ExpectedState {
        profile,
        table_handle: Some(table_handle),
        genid,
        chain_rules,
    })
}

pub(crate) fn state_intact(
    expected: &ExpectedState,
    expected_genid: Option<u32>,
    live_handle: Option<u64>,
    live_genid: Option<u32>,
    chains_ok: bool,
    sets_ok: bool,
    live_rules: &BTreeMap<String, Vec<u64>>,
) -> bool {
    let Some(handle) = live_handle else {
        return false;
    };
    if expected.table_handle.is_some_and(|want| want != handle) {
        return false;
    }
    if !chains_ok || !sets_ok {
        return false;
    }
    if live_rules != &expected.chain_rules {
        return false;
    }
    // Any external modification during an ENOBUFS window (including `nft flush set`
    // which leaves chains, set headers, and rule handles unchanged) advances genid.
    expected_genid.is_some_and(|want| live_genid == Some(want))
}

pub(super) fn verify_expected_state(
    expected: &ExpectedState,
    expected_genid: Option<u32>,
) -> Result<bool, String> {
    let live_handle = existing()?;
    let Some(handle) = live_handle else {
        return Ok(false);
    };
    let chains_ok = match layout(Some(expected.profile)) {
        Ok(Some(l)) => l.matches(expected.profile),
        _ => false,
    };
    let sets_ok = verify_sets(expected.profile)?;
    let live_rules = chain_rules()?;
    let live_genid = current_genid().ok();
    if !state_intact(
        expected,
        expected_genid,
        Some(handle),
        live_genid,
        chains_ok,
        sets_ok,
        &live_rules,
    ) {
        return Ok(false);
    }
    Ok(existing()? == Some(handle))
}

pub(super) fn verify_managed(profile: hearth_policy::Profile) -> Result<(), String> {
    let handle = existing()?.ok_or("Missing HearthAV firewall table")?;
    if !layout(Some(profile))?.is_some_and(|l| l.matches(profile)) || existing()? != Some(handle) {
        return Err("Active firewall layout does not match confirmed profile".into());
    }
    Ok(())
}

pub(super) fn install(revision: Option<&Revision>) -> Result<(), String> {
    if let Some(next) = revision {
        super::check_capacity(&next.effective)?;
        if let Some(handle) = existing()? {
            if let Some(old) = layout(None)? {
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
pub(crate) struct Changes {
    pending: Option<Instant>,
    changed: bool,
    overflow: bool,
    last_clean_genid: Option<u32>,
}
impl Changes {
    pub(crate) fn event(&mut self, kind: u16, body: &[u8]) -> Result<(), String> {
        if kind >> 8 != 10 {
            return Ok(());
        }
        let attrs = body.get(4..).ok_or("Truncated nftables event")?;
        // NFT_MSG_NEWGEN terminates the batch and records the generation ID and PID.
        // Do not confuse a netlink port ID with process identity.
        if kind == SUBSYS + 15 {
            let genid = attr(attrs, 1)?
                .and_then(|raw| raw.try_into().ok())
                .map(u32::from_be_bytes);
            let pid = attr(attrs, 2)?;
            // SAFETY: Linux records the submitting thread ID. gettid has no arguments.
            let tid = unsafe { libc::gettid() };
            let own = pid == Some(&tid.to_be_bytes());
            if own {
                self.pending = None;
                if !self.changed && !self.overflow {
                    if let Some(id) = genid {
                        self.last_clean_genid = Some(id);
                    }
                }
            } else if self.pending.take().is_some() {
                self.changed = true;
            } else if !self.changed && !self.overflow {
                // Cleanly observed batch touching only unrelated tables: avfw is intact at genid.
                if let Some(id) = genid {
                    self.last_clean_genid = Some(id);
                }
            }
        } else if body.first() == Some(&INET) && attr(attrs, 1)? == Some(b"avfw\0") {
            self.pending.get_or_insert_with(Instant::now);
        }
        Ok(())
    }

    pub(crate) fn note_owned_genid(&mut self, genid: Option<u32>) {
        if !self.changed && !self.overflow {
            if let Some(id) = genid {
                self.last_clean_genid = Some(id);
            }
        }
    }

    pub(crate) fn last_clean_genid(&self) -> Option<u32> {
        self.last_clean_genid
    }

    pub(crate) fn on_receive_error(&mut self, err: &io::Error) -> Result<bool, String> {
        match err.raw_os_error() {
            // Netlink multicast buffer overflow: the kernel dropped one or more
            // notifications. Mark overflow so Watcher re-queries live inet avfw
            // generation ID, chains, sets, and exact rule handles before deciding.
            Some(libc::ENOBUFS) => {
                self.pending = None;
                self.overflow = true;
                Ok(true)
            }
            Some(libc::EINTR) => Ok(true),
            Some(libc::EAGAIN) => Ok(false),
            _ => Err(err.to_string()),
        }
    }

    pub(crate) fn take_changed(&mut self) -> bool {
        std::mem::take(&mut self.changed)
    }

    pub(crate) fn take_overflow(&mut self) -> bool {
        std::mem::take(&mut self.overflow)
    }
}

fn receive_event<'a>(fd: BorrowedFd<'_>, buf: &'a mut [u8]) -> io::Result<Option<&'a [u8]>> {
    let mut pfd = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: a single valid descriptor record is supplied.
    match unsafe { libc::poll(&mut pfd, 1, 0) } {
        0 => return Ok(None),
        1 => {}
        _ => return Err(io::Error::last_os_error()),
    }
    // SAFETY: All-zero fields, including padding, are valid for sockaddr_nl.
    let mut from: libc::sockaddr_nl = unsafe { zeroed() };
    from.nl_family = libc::AF_NETLINK as _;
    let mut len = size_of::<libc::sockaddr_nl>() as libc::socklen_t;
    // SAFETY: receive buffer and sender address are live mutable output ranges.
    let n = unsafe {
        libc::recvfrom(
            pfd.fd,
            buf.as_mut_ptr().cast(),
            buf.len(),
            libc::MSG_TRUNC | libc::MSG_DONTWAIT,
            (&mut from as *mut libc::sockaddr_nl).cast(),
            &mut len,
        )
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    if n == 0
        || n as usize > buf.len()
        || len as usize != size_of::<libc::sockaddr_nl>()
        || from.nl_pid != 0
        || from.nl_family != libc::AF_NETLINK as u16
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid Netlink sender or truncated data",
        ));
    }
    buf.get(..n as usize)
        .map(Some)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Invalid datagram length"))
}

pub(crate) struct Watcher {
    socket: Socket,
    changes: Changes,
    buffer: Vec<u8>,
}
impl Watcher {
    pub fn wait_fd(&self) -> BorrowedFd<'_> {
        self.socket.as_fd()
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
    pub fn note_owned_genid(&mut self, genid: Option<u32>) {
        self.changes.note_owned_genid(genid);
    }
    pub fn changed(&mut self, expected: Option<&ExpectedState>) -> Result<bool, String> {
        // A busy machine must still check its rollback deadline every loop.
        for _ in 0..512 {
            match receive_event(self.socket.as_fd(), &mut self.buffer) {
                Ok(None) => break,
                Ok(Some(data)) => {
                    messages(data, |m| self.changes.event(m.kind, m.body))?;
                }
                Err(err) if self.changes.on_receive_error(&err)? => continue,
                Err(_) => break,
            }
        }
        if self
            .changes
            .pending
            .is_some_and(|start| start.elapsed() > Duration::from_secs(1))
        {
            self.changes.pending = None;
            self.changes.changed = true;
        }
        let direct = self.changes.take_changed();
        let overflow = self.changes.take_overflow();
        if direct {
            return Ok(true);
        }
        if overflow {
            let Some(snapshot) = expected else {
                return Ok(false);
            };
            let genid = self.changes.last_clean_genid().or(snapshot.genid);
            // Re-query inet avfw genid, chains, sets, and exact rule handles before
            // deciding whether ENOBUFS masked a flush, set clear, or injected rule.
            return Ok(!verify_expected_state(snapshot, genid).unwrap_or(false));
        }
        Ok(false)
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

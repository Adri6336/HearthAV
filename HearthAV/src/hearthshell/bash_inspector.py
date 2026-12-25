# SPDX-License-Identifier: GPL-2.0-only
"""Opt-in clipboard checks for the graphical session. Never invoke a shell."""
import fcntl
from functools import partial
import html
import os
from pathlib import Path
import re
import sys
import threading
import time
import unicodedata

if __name__ == "__main__":
    if os.geteuid() == 0 or os.geteuid() != os.getuid():
        raise SystemExit("Run the Bash inspector as your desktop user.")
    os.umask(0o077)
    _here = Path(__file__).resolve().parent
    sys.path.insert(0, str(_here))
    if _here.parent.name == "src" and (_here.parents[1] / "hearthav").is_file():
        for _sub in sorted((_here.parents[1] / "src").iterdir()):
            if _sub.is_dir():
                sys.path.insert(0, str(_sub))

from hearthshell_sandbox import (
    DEFAULT_RUST_WORKER_BIN, HearthShellSandboxBroker, MAX_PASTE_BYTES, PRIVATE_TARGETS,
)

# A clipboard is mostly *not* code. Look only for short command prefixes or
# shell syntax here. All parsing and translation live in the confined worker.
COMMANDS = frozenset("""
: [ alias apt apt-cache apt-get apt-key apt-mark arch awk axel base64 bash basename bat bg
bun busybox bwrap cargo cat cd chgrp chmod chown chroot chrt chsh clear cmake command coproc
cp crontab curl cut dash date dd deno df diff dig dirname disown dmesg dnf docker dpkg dpkg-deb
du echo env eval exec exit expect export false fd file find firewall-cmd flatpak free gawk gcc
g++ gdb git apk aria2c brew builtin composer declare doas fetch flock ftp gem gnome-terminal
hash ionice let local ltrace lua luajit lwp-download mawk mkfifo nawk nodejs numactl nsenter
pnpm printenv pwsh readonly renice script setsid shopt ssh-add stdbuf strace strings systemd-run
taskset tclsh test trap true typeset unalias unshare xxd go gpg grep groupadd gunzip gzip head
history host hostname hostnamectl id ifconfig install ip iptables journalctl jq kill killall
ksh kubectl less ln locate ls lsblk lscpu lsmod lsof lspci make man md5sum mkdir mktemp mount
mv nano nc netcat nft nice node nohup npm npx openssl pacman passwd perl pg_dump pgrep php ping
pip pip3 pkexec pkill podman popd printf ps pushd pwd python python2 python3 read readlink
realpath reboot rg rm rmdir rpm rsync ruby sed setfacl sh sha256sum shellcheck shred shutdown
sleep snap socat sort source split ssh ssh-keygen scp sftp ss stat su sudo systemctl tail tar
tee time timeout tmux top touch tr tree truncate ufw umount uname uniq unset unzip useradd
usermod vi vim watch wc wget which whoami xargs xdg-open yarn yes yum zip zsh zypper
""".split())
# Common English words need extra evidence. Avoid triggering on prose like
# "make sure to ..." or "install the update".
AMBIGUOUS = frozenset("""
alias apt arch bat bg bun cargo cat clear curl cut date diff dig echo env exit expect export
false file find flock free gem go hash head history host id install kill less let local make
man mount nice ping read reboot script shutdown sleep snap sort source split stat tail tee
test time timeout top touch trap tree true watch yarn yes yum zip
""".split())
_VERSIONED_INTERP = re.compile(
    r"^(?:python[23](?:\.\d+)?|lua(?:\d+(?:\.\d+)?|jit)?|ruby\d+(?:\.\d+)?|php\d+(?:\.\d+)?|perl\d+(?:\.\d+)*)$"
)
_BRACE_EXP_CMD = re.compile(r"^(?:[^\s{};|&()]*\{[^}\s,\"']+,[^}\s]+\}[^\s;|]*)")
_EMPTY_ENV_ASSIGN = re.compile(r"^[A-Za-z_]\w*=[ \t]+")
_ZSH_PROCSUB = re.compile(r"(?:^|[\s;|&(])=\([^\s)]")
_IFS_SEP = re.compile(r"\$\{IFS(?:[^}\s]*)\}|\$IFS(?![A-Za-z0-9_])")
_LEADING_KW = re.compile(r"^(?:if|elif|while|until)[ \t]+")
_LEADING_TIME = re.compile(r"^time(?:[ \t]+-p)?[ \t]+")
_MULTILINE_COMPOUND = re.compile(
    r"(?m)(?:^[ \t]*(?:if|elif)[ \t]+\S[^\n]*\n[ \t]*then(?:\s|$|;)"
    r"|^[ \t]*(?:while|until)[ \t]+\S[^\n]*\n[ \t]*do(?:\s|$|;)"
    r"|^[ \t]*select[ \t]+[A-Za-z_]\w*[ \t]+in[ \t]+\S[^\n]*\n[ \t]*do(?:\s|$|;)"
    r"|^[ \t]*for[ \t]+(?:[A-Za-z_]\w*(?:[ \t]+in[ \t]+\S[^\n]*)?|\(\([^\n]*\)\))[ \t]*\n[ \t]*do(?:\s|$|;)"
    r"|^[ \t]*function[ \t]+[A-Za-z_][\w.-]*(?:[ \t]*\(\s*\))?[ \t]*\n[ \t]*\{)"
)
SHELL_START = re.compile(
    r"^(?:#![^\n]*\b(?:ba|da|k|z)?sh\b|(?:if|while|until)\s+(?:\[|.+;\s*(?:then|do)\b)"
    r"|for\s+(?:\w+\s+in\b|[A-Za-z_]\w*\s*;\s*do\b|\(\()"
    r"|select\s+[A-Za-z_]\w*\s+in\b.+;\s*do\b"
    r"|case\s+\S+\s+in\b|function\s+[A-Za-z_][\w.-]*(?:\s*\(\s*\))?\s*\{|\w+\s*\(\s*\)\s*\{|\[\[\s|\$\(|\(\("
    r"|\.{1,2}/\S+|/(?:usr/(?:local/)?)?s?bin/\S+|/(?:[^/\s*?\[\]]*[*?\[][^/\s]*)(?:/[^/\s]*)*(?=\s|$|[<>;|&])"
    r"|[\w/.~-]+\.sh(?:\s|$)"
    r"|[A-Za-z_]\w*=\S+[ \t]+(?:[./\w-]+/)?[A-Za-z_][\w.+-]*(?:\s|$)|set\s+-[a-zA-Z]|\.\s+\S+)"
)
SHELL_CHAIN = re.compile(r"(?:&&|\|\||[;|])\s*(?:[./\w-]+/)?([\w.+:-]+|\[)(?=\s|$|[;|])")
COMMAND = re.compile(r"([\w.+:-]+|\[)(?=\s|[<>;|&()]|$)")
LEADING_REDIR = re.compile(
    r"^(?:[0-9]{0,2}(?:<<<\s*\S+|(?:<<-?|>>|[<>]&?)\s*(?:(?:/|\.\.?/|~|&[0-9-]|['\"])[^\s<>;|&]*|\S*[/~]\S*))\s+)+"
)
_SPOOF_CHARS = frozenset(
    "\x1b\u0085\u2028\u2029\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"
)
_ANSI_C_ESC = re.compile(r"\\(?:x([0-9a-fA-F]{2})|([0-7]{1,3})|(.))")
MAX_STEPS, MAX_STEP_CHARS = 64, 1024


def _decode_ansi_c_chunk(s):
    def _rep(m):
        if m.group(1) is not None:
            return chr(int(m.group(1), 16))
        if m.group(2) is not None:
            return chr(int(m.group(2), 8) & 0xFF)
        ch = m.group(3)
        return {"n": "\n", "r": "\r", "t": "\t", "a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b"}.get(ch, ch)
    return _ANSI_C_ESC.sub(_rep, s)


def _extract_first_shell_word(line):
    """Extract and dequote/unbackslash the leading shell token in O(n) time."""
    out = []
    i = 0
    n = len(line)
    quoted = False
    while i < n:
        ch = line[i]
        if ch in " \t<>;|&()":
            break
        if ch == "\\" and i + 1 < n:
            quoted = True
            out.append(line[i + 1])
            i += 2
            continue
        if ch == "$" and i + 1 < n and line[i + 1] == "'":
            end = i + 2
            while end < n:
                if line[end] == "\\" and end + 1 < n:
                    end += 2
                    continue
                if line[end] == "'":
                    break
                end += 1
            if end < n and line[end] == "'":
                quoted = True
                out.append(_decode_ansi_c_chunk(line[i + 2:end]))
                i = end + 1
                continue
        if ch == "$" and i + 1 < n and line[i + 1] == '"':
            end = i + 2
            while end < n:
                if line[end] == "\\" and end + 1 < n:
                    end += 2
                    continue
                if line[end] == '"':
                    break
                end += 1
            if end < n and line[end] == '"':
                quoted = True
                seg = re.sub(r'\\(["\\$`])', r"\1", line[i + 2:end])
                out.append(seg)
                i = end + 1
                continue
        if ch == "$" and i + 1 < n and line[i + 1] == "{":
            end = line.find("}", i + 2)
            if end != -1:
                body = line[i + 2 : end]
                if body == "IFS" or body.startswith(("IFS:", "IFS%", "IFS#", "IFS/")):
                    i = end + 1
                    break
                quoted = True
                i = end + 1
                continue
        if ch == "$" and line.startswith("$IFS", i):
            after = i + 4
            if after >= n or not (line[after].isalnum() or line[after] == "_"):
                i = after
                break
        if ch == "$" and i + 1 < n and line[i + 1] in "@*":
            quoted = True
            i += 2
            continue
        if ch in ("'", '"'):
            end = i + 1
            while end < n:
                if ch == '"' and line[end] == "\\" and end + 1 < n:
                    end += 2
                    continue
                if line[end] == ch:
                    break
                end += 1
            if end < n and line[end] == ch:
                quoted = True
                seg = line[i + 1:end]
                if ch == '"':
                    seg = re.sub(r'\\(["\\$`])', r"\1", seg)
                out.append(seg)
                i = end + 1
                continue
        out.append(ch)
        i += 1
    word = "".join(out)
    return word, line[i:].strip(), quoted


def _is_known_command(word):
    return word in COMMANDS or bool(_VERSIONED_INTERP.match(word))


def _line_has_inline_shell_subst(line):
    return ("$(" in line or "<(" in line or ">(" in line
            or ("=(" in line and bool(_ZSH_PROCSUB.search(line))))


def _line_looks_like_bash(raw_line):
    line = raw_line.lstrip()
    if not line.isascii():
        line = "".join(c for c in line if unicodedata.category(c) != "Cf").lstrip()
    if not line or (line.startswith("#") and not line.startswith("#!")):
        return False
    if "$IFS" in line or "${IFS" in line:
        line = _IFS_SEP.sub(" ", line).lstrip()
        if not line:
            return False
    if _line_has_inline_shell_subst(line):
        return True
    if SHELL_START.match(line) or _BRACE_EXP_CMD.match(line):
        return True
    line = line.removeprefix("$ ").lstrip()
    # Unwrap arbitrary nesting of leading subshell `(`, brace group `{`, pipeline
    # negation `!`, compound keywords (`if`/`elif`/`while`/`until`/`time`),
    # leading redirections, and empty prefix env assignments (O(n) linear).
    unwrapped_kw = False
    while line:
        prev = line
        if line.startswith(("(", "{")):
            if _BRACE_EXP_CMD.match(line):
                return True
            line = line[1:].lstrip()
        elif line.startswith("!") and len(line) > 1 and line[1] in " \t":
            line = line[1:].lstrip()
        else:
            m_kw = _LEADING_KW.match(line) or _LEADING_TIME.match(line)
            if m_kw:
                unwrapped_kw = True
                line = line[m_kw.end():].lstrip()
                continue
            m_env = _EMPTY_ENV_ASSIGN.match(line)
            if m_env:
                line = line[m_env.end():].lstrip()
            else:
                m_redir = LEADING_REDIR.match(line)
                if m_redir:
                    line = line[m_redir.end():].lstrip()
        if line == prev:
            break
    if not line:
        return False
    if SHELL_START.match(line) or _BRACE_EXP_CMD.match(line):
        return True
    match = COMMAND.match(line)
    if match:
        word = match[1]
        args = line[match.end():].strip()
    else:
        word, args, _quoted = _extract_first_shell_word(line)
    # Also handle backslashed/quoted/param-prefixed verbs even when COMMAND matched a partial prefix
    if ("\\" in line[:32] or "'" in line[:32] or '"' in line[:32] or "$" in line[:32]):
        dq_word, dq_args, was_quoted = _extract_first_shell_word(line)
        if was_quoted and dq_word:
            if SHELL_START.match(dq_word + (" " + dq_args if dq_args else "")):
                return True
            word, args = dq_word, dq_args
    if word:
        if _is_known_command(word):
            if word not in AMBIGUOUS:
                return True
            shell_args = (
                args.startswith(("-", ".", "/", "~", "$", "'", '"', "|", ";", "&", "<", ">"))
                or (word == "go" and bool(args) and args.split()[0] in ("build", "run", "install", "test"))
                or any(x in args for x in (" |", " &&", " ||", " >", " <", "|", ";", "}", "="))
            )
            if shell_args:
                return True
            if unwrapped_kw and not args and word in ("true", "false", ":"):
                return True
        if args.startswith("--") or (args.startswith("-") and " " in args and "/" in args):
            return True
    if any(_is_known_command(m[1]) for m in SHELL_CHAIN.finditer(line)):
        return True
    return False


def reviewable(text):
    if not isinstance(text, str) or not text or len(text) > MAX_PASTE_BYTES or "\0" in text:
        return False
    try:
        return len(text.encode("utf-8")) <= MAX_PASTE_BYTES
    except UnicodeError:
        return False


def looks_like_bash(text):
    if not reviewable(text):
        return False
    # Terminal escape / C0-C1 control / BiDi / Unicode Tag / nonstandard newline / lone CR /
    # horizontal-pad pastejacking primitives must always reach the confined worker.
    normalized = text.replace("\r\n", "\n")
    if "\r" in normalized:
        return True
    if " " * 64 in normalized or "\t" * 16 in normalized:
        return True
    for c in normalized:
        o = ord(c)
        if ((o < 0x20 and c not in "\t\n") or o == 0x7F or (0x80 <= o <= 0x9F)
                or c in _SPOOF_CHARS or (0xE0000 <= o <= 0xE007F)):
            return True
    # Collapse POSIX backslash-newline line continuations before line-by-line inspection.
    joined = normalized.replace("\\\n", "")
    if "\n" in joined:
        norm_ml = _IFS_SEP.sub(" ", joined) if ("$IFS" in joined or "${IFS" in joined) else joined
        if _MULTILINE_COMPOUND.search(norm_ml):
            return True
    for raw_line in joined.split("\n"):
        if len(raw_line) > 2048:
            stripped_head = raw_line[:64].lstrip()
            if (not stripped_head.startswith("#") or stripped_head.startswith("#!")) and _line_has_inline_shell_subst(raw_line):
                return True
            if _line_looks_like_bash(raw_line[:2048]) or _line_looks_like_bash(raw_line[-2048:]):
                return True
            if any(_is_known_command(m[1]) for m in SHELL_CHAIN.finditer(raw_line)):
                return True
        elif _line_looks_like_bash(raw_line):
            return True
    return False


def plain_step(step):
    # The worker escapes XML. GTK receives literal text only, never markup.
    text = html.unescape(re.sub(r"^\d+\.\s*", "", step[:MAX_STEP_CHARS]))
    text = "".join(c if unicodedata.category(c) not in ("Cc", "Cf", "Cs", "Zl", "Zp")
                   else " " for c in text)
    return re.sub(r"`([^`]+)`", r"“\1”", text).strip()


def _energy_idle_timeout_s():
    """Scale warm sandbox worker idle lifetime to HearthAV's energy preference."""
    mode = "adaptive"
    try:
        import preferences_store
        data = preferences_store.private_json(preferences_store.NAME)
        if isinstance(data, dict):
            mode = str(data.get("energy", "adaptive")).lower()
    except Exception:
        mode = "adaptive"
    return {
        "economy": 20.0,
        "efficient": 20.0,
        "adaptive": 60.0,
        "balanced": 60.0,
        "performance": 120.0,
        "responsive": 120.0,
    }.get(mode, 60.0)


class WarmBrokerPool:
    """Battery-frugal single-worker warm pool for live clipboard inspection.

    Keeps one attested kernel-confined worker warm between copies (cutting
    subsequent inspections from ~180 ms to ~8 ms) and automatically reaps it
    after an idle window tuned by `preferences.energy`. `T4` hits, budget caps,
    and the 32-request ceiling still trigger immediate worker exit/respawn.
    """

    def __init__(self, *, idle_timeout_s=None, enable_rust_worker=None):
        self._idle_timeout_s = idle_timeout_s
        self._enable_rust_worker = enable_rust_worker
        self._lock = threading.Lock()
        self._broker = None
        self._timer = None
        self._timer_gen = 0
        self._closed = False

    def _cancel_timer_locked(self):
        self._timer_gen += 1
        if self._timer is not None:
            self._timer.cancel()
            self._timer = None

    def _arm_timer_locked(self):
        self._cancel_timer_locked()
        if self._closed or self._broker is None:
            return
        delay = self._idle_timeout_s if self._idle_timeout_s is not None else _energy_idle_timeout_s()
        if delay <= 0:
            return
        gen = self._timer_gen
        timer = threading.Timer(delay, self._reap_idle, args=(gen,))
        timer.daemon = True
        timer.start()
        self._timer = timer

    def _reap_idle(self, gen=None):
        with self._lock:
            if gen is not None and gen != self._timer_gen:
                return
            self._timer = None
            broker, self._broker = self._broker, None
        if broker is not None:
            try:
                broker.close()
            except Exception:
                pass

    def _get_broker_locked(self):
        if self._broker is None:
            if self._enable_rust_worker is None:
                optional = DEFAULT_RUST_WORKER_BIN
                rust_ok = optional.is_file() and os.access(optional, os.X_OK)
            else:
                rust_ok = bool(self._enable_rust_worker)
            self._broker = HearthShellSandboxBroker(
                python_bin="/usr/bin/python3",
                enable_rust_worker=rust_ok,
            )
        return self._broker

    def inspect_raw(self, text, *, compact=True):
        with self._lock:
            if self._closed:
                raise RuntimeError("WarmBrokerPool is closed")
            self._cancel_timer_locked()
            broker = self._get_broker_locked()
            try:
                return broker.inspect(text, compact=compact)
            except Exception:
                self._broker = None
                try:
                    broker.close()
                except Exception:
                    pass
                raise
            finally:
                self._arm_timer_locked()

    def inspect_drawer(self, text):
        result = self.inspect_raw(text, compact=True)
        tier, steps = display_report(result)
        return tier, steps, step_badges(result, steps)

    def close(self):
        with self._lock:
            self._closed = True
            self._cancel_timer_locked()
            broker, self._broker = self._broker, None
        if broker is not None:
            try:
                broker.close()
            except Exception:
                pass


def inspect(text, *, highlights=False):
    """Each check owns its workers. No clipboard data goes in argv, logs or files."""
    optional = DEFAULT_RUST_WORKER_BIN
    with HearthShellSandboxBroker(python_bin="/usr/bin/python3",
                                  enable_rust_worker=optional.is_file() and os.access(optional, os.X_OK)) as broker:
        result = broker.inspect(text, compact=True)
    tier, steps = display_report(result)
    if highlights:
        return tier, steps, step_badges(result, steps)
    return tier, steps


def inspect_full(
    text,
    *,
    cwd=None,
    local_context=True,
    fetch_remote=False,
    detonate=False,
    pin_stage=False,
    stage_dir=None,
    broker=None,
):
    """Comprehensive deterministic inspection fusing HearthRoom v2, Ring-1 local context,
    certified provider provenance, deep static binary explanation, optional KVM microVM
    detonation, and 5-axis non-compensatory holistic rating.

    Never executes untrusted commands on the host and never logs command text to disk.
    Outbound network fetches and KVM detonation remain strictly opt-in (`False` by default).
    """
    import contextlib
    import hashlib
    import hearthshell_detonate as hs_det
    import hearthshell_local_context as hs_local
    import hearthshell_provenance as hs_prov
    import hearthshell_rating as hs_rating
    from hearthshell_sandbox import SandboxError

    if not reviewable(text):
        raise ValueError("Command must be non-empty UTF-8 text within 256 KiB and contain no NUL bytes.")

    # Keep the Phase-2 Landlock+seccomp worker open across Steps 1, 2, and 3 so
    # untrusted local scripts/ELFs and --fetch-remote payloads are parsed inside
    # the confined worker rather than unconfined in Ring-1.
    with contextlib.ExitStack() as stack:
        if broker is not None:
            active_broker = broker
        else:
            optional = DEFAULT_RUST_WORKER_BIN
            active_broker = stack.enter_context(
                HearthShellSandboxBroker(
                    python_bin="/usr/bin/python3",
                    enable_rust_worker=optional.is_file() and os.access(optional, os.X_OK),
                )
            )

        def _confined_script(raw_bytes):
            try:
                return active_broker.inspect_script(raw_bytes)
            except SandboxError as exc:
                return {
                    "tier": "T3",
                    "tier_num": 3,
                    "headline": f"Confined worker failed while parsing script ({type(exc).__name__}).",
                    "plain_english_steps": [
                        f"Confined worker stopped while parsing this script ({type(exc).__name__}); treated as incomplete and risky."
                    ],
                    "extracted_iocs": {},
                    "limited": True,
                }

        def _confined_python(raw_bytes):
            try:
                return active_broker.inspect_python(raw_bytes)
            except SandboxError as exc:
                return {
                    "summary": f"Confined worker failed while parsing Python script ({type(exc).__name__}).",
                    "details": [],
                    "risk_notes": [f"Sandbox parser error: {type(exc).__name__}"],
                    "is_threat": True,
                    "limited": True,
                }

        def _confined_binary(raw_bytes, filename):
            try:
                return active_broker.inspect_binary(raw_bytes, filename=filename)
            except SandboxError as exc:
                sha = hashlib.sha256(raw_bytes).hexdigest()
                msg = (
                    f"Confined worker failed while parsing `{filename}` ({type(exc).__name__}); "
                    f"skipped unconfined parsing."
                )
                return {
                    "is_elf": False,
                    "kind": "error",
                    "format": "error",
                    "size_bytes": len(raw_bytes),
                    "sha256": sha,
                    "limited": True,
                    "payload_level": 3,
                    "payload_code": "B3",
                    "summary": msg,
                    "plain_english": [msg],
                }

        # 1. Kernel-confined Pillars A-E + C11 Atlas + HearthRoom v2 (PDG/DSL/E-Graph/NLG)
        raw = active_broker.inspect(text, compact=not local_context)

        # 2. Ring-1 local path/dpkg resolution + Phase-2 confined local script/binary parsing
        local_rep = None
        if local_context:
            local_rep = hs_local.inspect_local_context(
                raw,
                cwd=cwd,
                check_aliases=True,
                check_dpkg=True,
                check_manpages=True,
                inspect_scripts=True,
                inspect_binaries=True,
                script_analyzer=_confined_script,
                python_analyzer=_confined_python,
                binary_analyzer=_confined_binary,
            )

        # 3. Ring-1 supply-chain provider provenance (offline always; opt-in HTTPS fetch parsed in Phase-2 worker)
        urls = list((raw.get("extracted_iocs") or {}).get("urls") or [])
        provenance_reports = []
        detonation_reports = []
        pinned_commands = []

        for u in urls[:8]:
            prep = hs_prov.inspect_remote_url(
                u,
                allow_network=bool(fetch_remote),
                pin_stage=bool(pin_stage),
                stage_dir=stage_dir,
                script_analyzer=_confined_script,
                binary_analyzer=_confined_binary,
            )
            provenance_reports.append(prep)
            if prep.get("pinned_command"):
                pinned_commands.append(prep["pinned_command"])

    # 4. Opt-in hardware-virtualized KVM microVM detonation (never runs on host kernel!)
    if detonate:
        # Check staged/local ELF binaries if available, otherwise report host microVM readiness cleanly
        det_targets = []
        if local_rep:
            for item in local_rep.get("invoked_binaries") or []:
                brep = item.get("report") or {}
                if brep.get("kind") == "elf" and item.get("path"):
                    det_targets.append((item["path"], Path(item["path"])))
        if det_targets:
            for label_path, bpath in det_targets[:2]:
                raw_b, _, err = hs_local._open_read_regular(bpath, hs_local.MAX_LOCAL_BINARY_BYTES, follow_symlinks=False)
                if not err and raw_b is not None:
                    drep = hs_det.detonate_binary_bytes(raw_b, filename=bpath.name, allow_detonation=True)
                    drep["target"] = label_path
                    detonation_reports.append(drep)
        else:
            detonation_reports.append(hs_det.probe_microvm_environment())

    # 5. Holistic non-compensatory 5-axis rating fusion
    base_tier_num = int(raw.get("tier_num", 0))
    effect_types = list(raw.get("effect_types") or [])
    has_remote_exec = "REMOTE_CODE_EXEC_PIPE" in effect_types

    # Worst provenance across remote URLs and local context
    prov_order = {
        "P0": 0, "LOCAL_HIJACKED": 0, "P1": 1, "LOCAL_UNOWNED": 2,
        "P2": 3, "P3": 4, "P4": 5, "P5": 6, "LOCAL_VERIFIED": 6, "N/A": 9,
    }
    chosen_prov = "N/A"
    candidates = []
    for pr in provenance_reports:
        candidates.append(str(pr.get("tier", "P1")))
    if local_rep and local_rep.get("worst_provenance") not in (None, "N/A"):
        candidates.append(str(local_rep["worst_provenance"]))
    if candidates:
        chosen_prov = min(candidates, key=lambda t: prov_order.get(t, 1))

    # Worst payload level across embedded Pillar D artifacts, remote downloads, local binaries, & microVM
    payload_level = int(((raw.get("rating") or {}).get("axes") or {}).get("payload", {}).get("level", -1))
    for pr in provenance_reports:
        pl = int(pr.get("payload_level", -1))
        if pl > payload_level:
            payload_level = pl
    if local_rep:
        lb = int(local_rep.get("max_binary_payload_level", -1))
        if lb > payload_level:
            payload_level = lb
        ls = int(local_rep.get("max_script_tier_num", 0))
        if ls >= 3:
            base_tier_num = max(base_tier_num, ls)
    for dr in detonation_reports:
        if isinstance(dr.get("payload_level"), int) and dr["payload_level"] > payload_level:
            payload_level = dr["payload_level"]

    # Integrity level (spoofing / cloaking / obfuscation / pinning)
    integrity_level = int(((raw.get("rating") or {}).get("axes") or {}).get("integrity", {}).get("level", 0))
    any_cloaked = any(pr.get("cloaking_detected") for pr in provenance_reports)
    all_remote_pinned = bool(provenance_reports) and all(bool(pr.get("pinned_command")) for pr in provenance_reports)
    if any_cloaked:
        integrity_level = 4
    elif all_remote_pinned and integrity_level == 2:
        integrity_level = 0

    # Coverage
    coverage = str(((raw.get("rating") or {}).get("axes") or {}).get("coverage", {}).get("code", "HIGH"))
    any_sub_limited = (
        bool(local_rep and local_rep.get("limited"))
        or any(pr.get("limited") for pr in provenance_reports)
    )
    any_cloak_incomplete = any(pr.get("cloaking_probe_incomplete") for pr in provenance_reports)
    if raw.get("limited") or raw.get("truncated_over_256kib") or any_sub_limited:
        coverage = "LIMITED"
    elif fetch_remote and (any(pr.get("fetch_error") for pr in provenance_reports) or any_cloak_incomplete):
        coverage = "PARTIAL"
    elif detonate and any(dr.get("fallback") == "static_only" or not dr.get("available", True) for dr in detonation_reports):
        if coverage == "HIGH":
            coverage = "PARTIAL"

    # Intent: if a certified remote installer was downloaded, deeply inspected cleanly, and hash-pinned,
    # its command intent is calibrated to system/installer change (I2) rather than unverified RCE (I4).
    intent_level = max(base_tier_num, 2 if (raw.get("system_changes") or {}).get("uses_admin_privileges") else 0)
    if (
        has_remote_exec
        and all_remote_pinned
        and not any_cloak_incomplete
        and not any_sub_limited
        and chosen_prov in ("P2", "P3", "P4", "P5")
        and payload_level in (0, 1)
        and integrity_level <= 1
        and all(
            (pr.get("script_analysis") or {}).get("tier_num", 0) <= 2
            for pr in provenance_reports
            if pr.get("script_analysis")
        )
    ):
        intent_level = 2

    fused_rating = hs_rating.compute_holistic_rating(
        hs_rating.RatingInputs(
            base_tier_num=base_tier_num,
            intent_level=intent_level,
            provenance_tier=chosen_prov,
            payload_level=payload_level,
            integrity_level=integrity_level,
            coverage=coverage,
            has_remote_exec=has_remote_exec,
            is_hash_pinned=all_remote_pinned,
        )
    )

    # Build clean merged output (drop bulky raw pillar_b AST)
    report = {k: v for k, v in raw.items() if k != "pillar_b"}
    report["rating"] = fused_rating
    report["tier"] = fused_rating["tier"]
    report["tier_num"] = fused_rating["tier_num"]
    report["verdict"] = fused_rating["verdict"]
    # Zero False-Reassurance synchronization when Ring-1 context/provenance/detonation changes verdict
    if fused_rating["tier_num"] >= 4:
        report["recommendation"] = (
            "Do NOT paste or run this command in your terminal. "
            "Clear your clipboard immediately and discard the untrusted or compromised source."
        )
    elif fused_rating["tier_num"] == 3:
        report["recommendation"] = (
            "Do NOT run this command unless you personally authored and verified every target, provider, and binary."
        )
    elif fused_rating["tier_num"] == 2 and int(raw.get("tier_num", 0)) != 2:
        report["recommendation"] = (
            "Verified and inspected, but still modifies system or workspace state. Review the steps and use the hash-pinned command if running."
        )
    report["local_context"] = local_rep
    report["provenance"] = provenance_reports
    report["detonation"] = detonation_reports
    report["pinned_commands"] = pinned_commands
    report["ring1_parsers_confined"] = True
    return report


def step_badges(result, steps):
    """Match explanations to worker findings, never to keywords in user arguments."""
    badges = {}
    for effect in result.get("effects") or ():
        if not isinstance(effect, dict):
            continue
        severity = effect.get("severity")
        if not effect.get("is_threat") and severity not in ("MEDIUM", "HIGH", "CRITICAL"):
            continue
        kind = effect.get("effect_type")
        caption = {
            "REMOTE_CODE_EXEC_PIPE": "REMOTE EXEC", "DESTRUCTIVE_LOCAL_OP": "DESTRUCTIVE",
            "NETWORK_EXFIL_UPLOAD": "UPLOAD", "VISUAL_SPOOF_OR_PASTEJACK": "HIDDEN TEXT",
            "CREDENTIAL_SECRET_ACCESS": "CREDENTIALS", "PRIVILEGE_ESCALATION_AUTH": "PRIVILEGES",
        }.get(kind, "HIGH RISK")
        for sentence in effect.get("steps") or (effect.get("summary"),):
            if not isinstance(sentence, str):
                continue
            body = plain_step(sentence)
            if body not in steps:
                continue
            if kind == "REMOTE_CODE_EXEC_PIPE" and body.startswith("Downloads code from") and effect.get("steps"):
                badges[body] = ("DOWNLOAD", "caution")
            elif kind == "REMOTE_CODE_EXEC_PIPE" and body.endswith("with administrator privileges."):
                badges[body] = ("ADMIN EXEC", "danger")
            elif effect.get("is_threat") or severity in ("HIGH", "CRITICAL"):
                badges[body] = (caption, "danger")
            else:
                badges.setdefault(body, ("CAUTION", "caution"))
    for step in steps:
        if step.startswith(("Live Rust deep scanner ", "Deep inspection (“HearthProbe”)",
                            "Deep binary analysis (“HearthProbe”)", "Detected a decompression bomb ")):
            badges[step] = ("SCANNER ALERT", "danger")
    return badges


def display_report(result):
    """Keep stronger findings visible even when the explanation is partial."""
    tier = result["tier"]
    if tier not in ("T0", "T1", "T2", "T3", "T4"):
        raise ValueError("Incomplete inspection")
    steps = result.get("plain_english_steps")
    if not isinstance(steps, list):
        steps = []
    visible = []
    shortened = len(steps) > MAX_STEPS
    for raw in steps[:MAX_STEPS]:
        if not isinstance(raw, str):
            shortened = True
            continue
        step = plain_step(raw)
        if not step or len(raw) > MAX_STEP_CHARS:
            shortened = True
        if step:
            visible.append(step)
    effects = result.get("effects")
    no_effects = isinstance(effects, list) and not effects
    effects_malformed = not isinstance(effects, list)

    limits = []
    if (not visible and not no_effects) or shortened:
        limits.append("Some steps couldn’t be shown in full. Review the original command.")

    bridge = result.get("probe_bridge")
    if not isinstance(bridge, dict):
        bridge = {}
    views = bridge.get("views", [])
    malformed = effects_malformed or not isinstance(views, list) or not all(isinstance(v, dict) for v in views)
    if malformed:
        views = []
    verdict = bridge.get("rust_worker_verdict")
    if (malformed or result.get("truncated_over_256kib", True)
            or result.get("limited") or bridge.get("budget_capped", True)
            or verdict not in ("no-match", "disabled", "review") or bridge.get("rust_worker_incomplete_count")
            or (verdict == "review" and tier not in ("T3", "T4"))
            or any(v.get("truncated") or v.get("rust_verdict") in ("incomplete", "error") for v in views)):
        limits.append("HearthAV couldn’t complete all checks. Treat this review as incomplete.")
    if verdict == "disabled" and any(v.get("kind") in ("extracted_artifact", "deobf_layer") for v in views):
        limits.append("The optional scanner didn’t check the embedded content.")
    if no_effects and not limits and tier in ("T0", "T1"):
        if (not visible
                or visible == ["HearthAV couldn’t identify the effects of this command."]):
            visible = ["No executable shell commands found. Appears to be plain text or comments."]
    if limits and tier in ("T0", "T1", "T2"):
        tier = "unknown"
    return tier, limits + visible


class Inspector:
    """GTK callbacks are serialized. A new copy revokes every older decision."""

    def __init__(self, clipboard, drawer, dispatch, owner=None, analyze=partial(inspect, highlights=True),
                 window=None, loop=None, pool=None):
        self.clipboard = clipboard
        self.drawer = drawer
        self.dispatch = dispatch
        self.analyze = analyze
        self.owner = owner
        self.window = window
        self.loop = loop
        self.pool = pool
        self.reads = set()
        self.manual_request = self.cancel_selection = None
        self.focus_handler = None
        self.restored = None
        self.handler = None
        self.serial = 0
        self.pending = None
        self.working = False
        self.queued = None
        self.restoring = False
        self.writing = False
        self.own_write = None
        self.x11_oversize = False
        self.monitor = None
        self.drawer.on_close = self.finish

    def enable(self, lost=None):
        if self.handler is None:
            if self.owner is None:
                self.clipboard.subscribe(lambda: self.changed(self.clipboard, None), lost)
                self.handler = True
                return
            self.handler = self.clipboard.connect("owner-change", self.changed)
            if self.window is not None:
                self.focus_handler = self.window.connect("focus-in-event", self.refocus)

    def refocus(self, *_):
        # Focus-only compositors need not announce copies made in another
        # application. Earlier replies belong to the previous focus interval.
        if self.restoring:
            self.advance()
            self.restoring = False
            self.drawer.copy_failed()
        elif self.cancel_selection is not None:
            self.cancel_selection()
            self.manual_request = None
        self.request(recheck=True)
        return False

    def disable(self):
        if self.monitor is not None:
            self.monitor.cancel()
            self.monitor = None
        if self.handler is not None:
            if self.owner is None:
                self.clipboard.close()
            else:
                self.clipboard.disconnect(self.handler)
            self.handler = None
        if self.focus_handler is not None:
            self.window.disconnect(self.focus_handler)
            self.focus_handler = None
        self.restored = None
        self.own_write = None
        self.x11_oversize = False
        self.dismiss()
        if self.pool is not None:
            self.pool.close()

    def advance(self):
        self.serial += 1
        self.manual_request = None
        for cancel in tuple(self.reads):
            cancel()

    def dismiss(self):
        self.advance()
        self.restoring = False
        self.pending = self.queued = None
        self.drawer.hide()

    def changed(self, clipboard, event):
        if self.handler is None or self.writing:
            return
        self.x11_oversize = False
        active = self.window is None or self.window.is_active()
        # X11 identifies our own writes by owner. Some compositors omit
        # that field. Match one prompt echo by value on those displays.
        expected = self.own_write
        self.own_write = None
        if expected:
            owner, fingerprint, when, clearing = expected
            if owner is not None and owner == event.owner:
                return
            if event.owner is None and time.monotonic() - when < 1:
                if not active:
                    return
                # The earlier selection might already have been replaced.
                # Stop decisions based on its reply before comparing the echo.
                retry_copy = self.restoring and clearing
                retry_check = self.manual_request
                if retry_copy:
                    self.advance()
                elif self.cancel_selection is not None:
                    self.cancel_selection()
                    self.manual_request = None
                seq = self.serial

                def echo(clip, text, blocked=False):
                    if seq != self.serial:
                        return
                    if blocked or (text is not None and hash(text) != fingerprint):
                        self.restored = None
                        self.dismiss()
                        if text is not None:
                            self.request()
                    elif retry_copy:
                        self.restoring = False
                        if text is None:
                            self.drawer.copy_failed()
                        else:
                            self.finish(True)
                    elif retry_check and text is not None:
                        self.request(manual=True)

                self.read(echo)
                return
        self.restored = None
        self.dismiss()
        if active:
            self.request()

    def request(self, manual=False, recheck=False):
        if self.handler is None or self.restoring or (self.pending and not recheck):
            return
        if self.pending == "":
            self.dismiss()
        # Repeated shortcuts for one selection share its outstanding read.
        # An explicit request also upgrades an automatic prefix check.
        if self.manual_request is not None:
            self.manual_request |= manual
            return
        self.manual_request = manual
        seq = self.serial

        def received(clipboard, text, blocked=False):
            if seq != self.serial:
                return
            manual, self.manual_request = self.manual_request, None
            if self.window is not None:
                if not self.window.is_active() or (not manual and hash(text) == self.restored):
                    return
                self.restored = None
                if self.pending is not None:
                    if not blocked and (not text or text == self.pending):
                        return
                    self.dismiss()
            if manual and not reviewable(text):
                self.advance()
                # A dismissible message for Ctrl+K. Never a copyable selection.
                self.pending = ""
                self.drawer.unavailable()
                return
            if not manual and not looks_like_bash(text):
                return
            self.advance()
            self.pending = text
            self.drawer.loading(text)
            self.write("", self.cleared)

        self.read(received, selection=True)

    def read(self, received, selection=False):
        if self.owner is None:
            self.clipboard.read(PRIVATE_TARGETS, lambda text: received(self.clipboard, text))
            return
        if self.x11_oversize:
            # Repeated X11 transfers of one over-budget selection can return
            # only its prefix. Do not request it again until ownership changes.
            received(self.clipboard, None, True)
            return
        seq = self.serial
        timer = None
        boundary = None

        def cancel():
            nonlocal received, timer, boundary
            self.reads.discard(cancel)
            if self.cancel_selection is cancel:
                self.cancel_selection = None
            received = None
            boundary = None
            if timer is not None:
                self.loop.source_remove(timer)
                timer = None

        def complete(clipboard, text, *_, blocked=False):
            callback = received
            cancel()
            if callback and seq == self.serial:
                if self.window is not None and not self.window.is_active():
                    text = None
                callback(clipboard, text, blocked)

        def expired():
            nonlocal timer
            timer = None
            complete(self.clipboard, None)
            return False

        def ask(request, *args):
            try:
                request(*args)
            except (OSError, RuntimeError):
                if received is None:
                    raise  # An error inside an already completed callback.
                complete(self.clipboard, None)

        def confirm_boundary():
            if received is not None and seq == self.serial:
                ask(self.clipboard.request_targets, targets)
            return False

        def utf8(clipboard, payload, *_):
            nonlocal boundary
            if received is None or seq != self.serial:
                return
            if self.window is not None and not self.window.is_active():
                return complete(clipboard, None)
            # Request one advertised format. A failed or oversized transfer
            # ends this read before any encoding fallback or Python copy.
            length = payload.get_length() if payload is not None else -1
            x11 = False
            if length >= MAX_PASTE_BYTES and self.window is None:
                # Foreground-only GTK and X11 without owner notifications
                # must recheck the current selection on each manual request.
                display = clipboard.get_display()
                x11 = "x11" in type(display).__name__.lower()
                if x11 and length > MAX_PASTE_BYTES and display.supports_selection_notification():
                    self.x11_oversize = True
            if length < 0 or length > MAX_PASTE_BYTES:
                return complete(clipboard, None, blocked=length > MAX_PASTE_BYTES)
            raw = payload.get_data() if length else b""
            if raw is None or len(raw) != length or b"\0" in raw:
                return complete(clipboard, None, blocked=True)
            if boundary is not None:
                if raw != boundary:
                    return complete(clipboard, None, blocked=True)
            elif selection and x11 and length == MAX_PASTE_BYTES:
                # An interrupted X11 transfer can end at exactly the cap.
                # Recheck formats and bytes within the original deadline.
                boundary = raw
                if self.loop is not None:
                    self.loop.idle_add(confirm_boundary)
                else:
                    confirm_boundary()
                return
            try:
                text = raw.decode("utf-8")
            except UnicodeError:
                return complete(clipboard, None, blocked=True)
            complete(clipboard, text)

        def targets(clipboard, atoms, *args):
            if received is None or seq != self.serial:
                return
            if not atoms or (self.window is not None and not self.window.is_active()):
                return complete(clipboard, None)
            formats = {(atom.name() or "").lower(): atom for atom in atoms}
            if "" in formats or not PRIVATE_TARGETS.isdisjoint(formats):
                return complete(clipboard, None, blocked=True)
            target = formats.get("utf8_string") or formats.get("text/plain;charset=utf-8")
            contents = getattr(clipboard, "request_contents", None)
            if target is not None and callable(contents):
                ask(contents, target, utf8)
            elif boundary is not None:
                complete(clipboard, None, blocked=True)
            else:
                # Keep GTK conversion for owners offering only legacy text.
                ask(clipboard.request_text, complete)

        if self.loop is not None:
            timer = self.loop.timeout_add(2500, expired)
        self.reads.add(cancel)
        if selection:
            self.cancel_selection = cancel
        ask(self.clipboard.request_targets, targets)

    def write(self, text, done):
        seq = self.serial
        if self.owner is None:
            self.clipboard.write(text, lambda ok: done(ok) if self.serial == seq else None)
            return

        def verified(clipboard, current, *args):
            if seq == self.serial:
                done(current == text)

        self.writing = True
        try:
            self.clipboard.set_text(text, -1)
            self.own_write = self.owner(), hash(text), time.monotonic(), not text
        except Exception:
            done(False)
            return
        finally:
            self.writing = False
        self.read(verified)

    def cleared(self, ok):
        self.drawer.cleared(ok)
        # Bound work to one active job and the latest copy, even if an
        # application changes the clipboard faster than checks complete.
        if self.working:
            self.queued = self.serial
        else:
            self.start()

    def start(self):
        self.working = True
        seq, text = self.serial, self.pending
        failure = ("unknown", ["HearthAV couldn’t complete the local inspection. "
                               "Check the source before running this command."])

        def work():
            try:
                result = self.analyze(text)
            except Exception:
                # Exceptions can include the original input. Keep them private.
                result = failure
            self.dispatch(self.completed, seq, result)

        try:
            threading.Thread(target=work, daemon=True).start()
        except (OSError, RuntimeError):
            self.completed(seq, failure)

    def completed(self, seq, result):
        self.working = False
        if self.serial == seq:
            self.drawer.result(*result)
        if self.queued == self.serial:
            self.queued = None
            self.start()
        return False

    def finish(self, copy):
        if self.pending is None:
            return
        if not copy or not self.pending:
            self.dismiss()
            return
        if self.restoring:
            return
        self.restoring = True
        # Recheck before restoring, including if the command was dismissed
        # during analysis. Never put an older command over a newer copy.
        self.advance()
        self.queued = None
        seq = self.serial

        def restored(ok):
            self.restoring = False
            if ok:
                if self.window is not None:
                    self.restored = hash(self.pending)
                self.dismiss()
            else:
                self.drawer.copy_failed()

        def current(clipboard, text, *args):
            if seq != self.serial:
                return
            if text == "":
                self.write(self.pending, restored)
            elif text == self.pending:
                self.dismiss()
            elif text is None:
                restored(False)
            else:
                self.dismiss()

        self.read(current)


def available():
    import guard
    here = Path(__file__).resolve().parent

    def _helper_path(name):
        direct = here / name
        if direct.is_file():
            return direct
        if name != "hearthshell_sandbox_worker.py":
            for root in (here, here.parent.parent if here.parent.name == "src" else here):
                cand = root / "prebuilt" / name
                if cand.is_file():
                    return cand
        return direct

    helpers = (*guard.SHELL_NATIVE, "hearthshell_sandbox_worker.py")
    launcher = _helper_path("hs_sandbox_launcher")
    return (os.uname().machine in ("x86_64", "aarch64", "riscv64", "ppc64le")
            and all(_helper_path(f).is_file() and os.access(_helper_path(f), os.R_OK) for f in helpers)
            and os.access(launcher, os.X_OK))


def wayland():
    import gi
    gi.require_version("Gdk", "3.0")
    from gi.repository import Gdk
    return "wayland" in type(Gdk.Display.get_default()).__name__.lower()


def create(overlay=None, background=None, lost=None):
    from bash_drawer import Drawer
    from gi.repository import Gtk, Gdk, GLib
    pool = WarmBrokerPool()
    if background is not None:
        inspector = Inspector(background, Drawer(wayland=True), GLib.idle_add,
                              analyze=pool.inspect_drawer, pool=pool)
    else:
        inspector = Inspector(Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD), Drawer(overlay), GLib.idle_add,
                              lambda: Gdk.selection_owner_get(Gdk.SELECTION_CLIPBOARD),
                              analyze=pool.inspect_drawer,
                              window=overlay.get_toplevel() if overlay else None, loop=GLib, pool=pool)
    try:
        inspector.enable(lost)
    except OSError:
        pool.close()
        inspector.drawer.destroy()
        raise
    return inspector


def format_cli_report(report, *, verbose=False):
    """Format a holistic `inspect_full()` report for human-readable terminal output."""
    rating = report.get("rating") or {}
    grade = rating.get("grade", "?")
    tier = report.get("tier", "unknown")
    verdict = report.get("verdict", "UNKNOWN")
    tldr = plain_step(str(report.get("tldr") or report.get("headline") or ""))
    lines = [
        f"HearthShell Verdict: {tier} {verdict} (Grade {grade})",
    ]
    pills = rating.get("pills") or []
    if pills:
        lines.append("Scorecard: " + " | ".join(f"{p['axis']}: {p['code']} ({p['label']})" for p in pills))
    if tldr:
        lines.append(f"\nSummary: {tldr}")

    steps = [plain_step(s) for s in (report.get("plain_english_steps") or []) if isinstance(s, str)]
    if steps:
        lines.append("\nWhat it would do:")
        for idx, st in enumerate(steps, 1):
            lines.append(f"  {idx}. {st}")

    local_ctx = report.get("local_context") or {}
    local_steps = [plain_step(s) for s in (local_ctx.get("summary_steps") or [])]
    if local_steps:
        lines.append("\nLocal context:")
        for st in local_steps:
            lines.append(f"  - {st}")

    provs = report.get("provenance") or []
    if provs:
        lines.append("\nOnline provider provenance:")
        for pr in provs:
            off = pr.get("offline") or {}
            lines.append(f"  - [{pr.get('tier', '?')}] {plain_step(str(off.get('url', '')))}")
            for st in pr.get("summary_steps") or []:
                lines.append(f"      {plain_step(str(st))}")

    det = report.get("detonation") or []
    if det:
        lines.append("\nMicroVM behavioral check:")
        for d in det:
            msg = d.get("summary") or d.get("reason") or "Unavailable"
            lines.append(f"  - {plain_step(str(msg))}")

    pinned = report.get("pinned_commands") or []
    if pinned:
        lines.append("\nHash-pinned safe command (TOCTOU-proof):")
        for cmd in pinned:
            lines.append(f"  {cmd}")

    reasons = rating.get("reasons") or []
    if reasons:
        lines.append("\nRating notes:")
        for r in reasons:
            lines.append(f"  * {plain_step(str(r))}")

    if verbose:
        hr = report.get("hearthroom") or {}
        ptree = hr.get("proof_tree") or []
        if ptree:
            lines.append("\nProof tree (flags, mini-languages & nested commands):")
            for idx, node in enumerate(ptree, 1):
                if not isinstance(node, dict):
                    continue
                cmd_name = plain_step(str(node.get("command", "")))
                what_it_is = plain_step(str(node.get("what_it_is") or ""))
                ctx_tag = f" [{node['context']}]" if node.get("context") else ""
                lines.append(f"  [{idx}] {cmd_name}{ctx_tag}: {what_it_is}")
                for fl in node.get("flags") or []:
                    if isinstance(fl, dict):
                        f_tok = plain_step(str(fl.get("flag", "")))
                        f_val = plain_step(str(fl.get("value", "")))
                        f_mean = plain_step(str(fl.get("meaning", "")))
                        val_part = f"={f_val}" if f_val else ""
                        lines.append(f"      flag {f_tok}{val_part}: {f_mean}")
                    else:
                        lines.append(f"      flag {plain_step(str(fl))}")
                dsl_obj = node.get("dsl_breakdown")
                if isinstance(dsl_obj, dict) and dsl_obj.get("summary"):
                    lines.append(f"      dsl ({dsl_obj.get('language', 'embedded')}): {plain_step(str(dsl_obj['summary']))}")
                for sub in node.get("invoked_subcommands") or []:
                    if isinstance(sub, dict):
                        via = sub.get("context") or sub.get("command") or "nested"
                        lines.append(f"      nested ({via}): {plain_step(str(sub.get('summary', '')))}")

    rec = plain_step(str(report.get("recommendation") or ""))
    if rec:
        lines.append(f"\nRecommendation: {rec}")
    return "\n".join(lines)


def cli(argv):
    """CLI entrypoint for `hearthav inspect-cmd` (zero execution, zero history logging)."""
    import argparse
    import json

    parser = argparse.ArgumentParser(
        prog="hearthav inspect-cmd",
        description="Inspect and explain a shell command in plain English, check online provider provenance, and analyze binaries safely without running them.",
    )
    parser.add_argument("command", nargs="*", help="shell command string to inspect (omit when using --stdin or --file)")
    parser.add_argument("--stdin", action="store_true", help="read command text from standard input")
    parser.add_argument("--file", dest="script_file", help="read a local shell script file (O_NOFOLLOW, max 256 KiB)")
    parser.add_argument("--no-local-context", action="store_true", help="skip Ring-1 $PATH, dpkg, manpage, and local script checks")
    parser.add_argument("--fetch-remote", action="store_true", help="opt-in isolated HTTPS download & deep inspection of referenced URLs")
    parser.add_argument("--pin", action="store_true", help="stage verified downloads read-only and emit a TOCTOU-proof sha256sum-pinned command (requires --fetch-remote)")
    parser.add_argument("--detonate", action="store_true", help="opt-in hardware KVM microVM behavioral inspection for ELF binaries (never runs on host)")
    parser.add_argument("--verbose", "-v", action="store_true", help="show Zoom-2 proof tree with per-flag, DSL, and nested-command breakdowns")
    parser.add_argument("--json", dest="as_json", action="store_true", help="output structured machine-readable JSON")
    args = parser.parse_args(argv)

    if args.script_file:
        import hearthshell_local_context as hs_local
        raw_b, _, err = hs_local._open_read_regular(Path(args.script_file), MAX_PASTE_BYTES, follow_symlinks=False)
        if err or raw_b is None:
            print(f"HearthAV · Cannot safely read script file ({err or 'unreadable'}).", file=sys.stderr)
            return 2
        text = raw_b.decode("utf-8", errors="replace")
    elif args.stdin:
        raw_b = sys.stdin.buffer.read(MAX_PASTE_BYTES + 1)
        if len(raw_b) > MAX_PASTE_BYTES:
            print("HearthAV · Input exceeds 256 KiB inspection limit.", file=sys.stderr)
            return 2
        text = raw_b.decode("utf-8", errors="replace")
    elif args.command:
        text = " ".join(args.command)
    else:
        parser.print_help(sys.stderr)
        return 2

    if not available():
        print("HearthAV · Confined Bash inspector helpers are missing or not built. Run ./build-hearthshell.sh.", file=sys.stderr)
        return 2

    report = inspect_full(
        text,
        local_context=not args.no_local_context,
        fetch_remote=bool(args.fetch_remote),
        detonate=bool(args.detonate),
        pin_stage=bool(args.pin and args.fetch_remote),
    )
    if args.as_json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(format_cli_report(report, verbose=bool(args.verbose)))

    tier = str(report.get("tier", "unknown"))
    if tier in ("T3", "T4"):
        return 1
    return 0


def preview_startup(app, enabled):
    """Manage only our own fixed desktop entry in the per-user preview."""
    import events
    entry = Path.home() / ".config/autostart/hearthav-bash-inspector.desktop"
    try:
        path = os.fsencode(app).decode("utf-8")
    except UnicodeError:
        raise ValueError("The startup entry needs a home folder name encoded in UTF-8.") from None
    if re.search(r'[%\x00-\x1f"`$\\]', path):
        raise ValueError("Unsupported desktop path")
    contents = ('[Desktop Entry]\nType=Application\nName=HearthAV Bash inspector\n'
                f'Exec=/usr/bin/python3 -IB "{path}/bash_inspector.py"\nTerminal=false\n').encode("utf-8")
    if not enabled and not os.path.lexists(entry):
        return
    for parent in (entry.parent.parent, entry.parent):
        if os.path.lexists(parent) and not events.safe_state_path(parent, Path.home()):
            raise ValueError("Check permissions on the autostart folder.")
    if os.path.lexists(entry):
        if (entry.is_symlink() or not entry.is_file() or entry.stat().st_uid != os.getuid()
                or entry.stat().st_size > 4096 or entry.read_bytes() != contents):
            raise ValueError("Unexpected file in place of the Bash inspector startup entry.")
        if not enabled:
            entry.unlink()
    elif enabled:
        entry.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with entry.open("xb") as out:
            out.write(contents)


def session_watcher():
    """Installed editions keep one unprivileged listener after the console exits."""
    import scanner
    return scanner.HERE in (Path("/usr/lib/hearthav"), Path.home()/".local/share/hearthav-desktop")


def launch():
    from gi.repository import GLib
    GLib.spawn_async(["/usr/bin/python3", "-IB", str(Path(__file__).resolve())])


def watch_consent(inspector, stopped, log=None):
    """An opt-out from another window or the CLI also stops this listener."""
    import preferences_store
    from gi.repository import Gio, GLib
    settings = preferences_store.state_dir() / preferences_store.NAME
    try:
        monitor = Gio.File.new_for_path(str(settings)).monitor_file(Gio.FileMonitorFlags.NONE, None)
    except (OSError, GLib.Error):
        def unavailable():
            if inspector.handler is not None:
                inspector.disable()
                stopped()
            return False

        # The standalone listener enters Gtk.main() after this function.
        # Stop before ordinary input callbacks can run on the loop.
        GLib.idle_add(unavailable, priority=GLib.PRIORITY_HIGH)
        return
    inspector.monitor = monitor
    checking = False
    dirty = False

    def done(enabled):
        nonlocal checking
        checking = False
        if inspector.monitor is monitor:
            if not enabled:
                inspector.disable()
                stopped()
            elif dirty:
                changed()
        return False

    def verify():
        try:
            # In the console, reuse its serialized SQLite connection. Opening
            # a second activity log here can release its process-wide locks.
            enabled = preferences_store.read(log)["bash_inspector"]
        except Exception:
            enabled = False
        GLib.idle_add(done, enabled)

    def changed(*_):
        nonlocal checking, dirty
        if inspector.monitor is not monitor:
            return
        dirty = checking
        if not checking:
            checking = True
            try:
                threading.Thread(target=verify, daemon=True).start()
            except (OSError, RuntimeError):
                GLib.idle_add(done, False, priority=GLib.PRIORITY_HIGH)

    monitor.connect("changed", changed)
    changed()


def watch_source(loop, inspector, stopped):
    """End a background listener when its installed source goes away or changes."""
    source = Path(__file__)
    original = source.stat()

    def check():
        try:
            current = source.stat()
            if (os.path.samestat(original, current) and original.st_size == current.st_size
                    and original.st_ctime_ns == current.st_ctime_ns):
                return True
        except OSError:
            pass
        inspector.disable()
        stopped()
        return False

    loop.timeout_add_seconds(2, check)


def _wayland_session_env():
    """Detect whether GTK 3 will use Wayland from environment variables alone.

    Must never import `gi` or `Gdk` so calling it before `gi.require_version('Gtk', '3.0')`
    neither loads `Gdk 4.0` nor links `libwayland-client` ahead of `libgtk-layer-shell.so.0`.
    """
    backend = os.environ.get("GDK_BACKEND", "").strip().lower()
    if backend:
        backends = [part.strip() for part in backend.split(",") if part.strip()]
        if not backends:
            return False
        if backends[0] == "wayland":
            return True
        if "wayland" not in backends and "*" not in backends:
            return False
        if backends[0] == "x11" and os.environ.get("DISPLAY"):
            return False
    return bool(os.environ.get("WAYLAND_DISPLAY") or os.environ.get("WAYLAND_SOCKET")) or (
        os.environ.get("XDG_SESSION_TYPE", "").strip().lower() == "wayland"
    )


def _preload_wayland_layer_shell():
    """Preload libgtk-layer-shell.so.0 with RTLD_GLOBAL before Gtk imports libwayland-client."""
    if not _wayland_session_env():
        return False
    import ctypes
    try:
        ctypes.CDLL("libgtk-layer-shell.so.0", mode=ctypes.RTLD_GLOBAL)
        return True
    except OSError:
        return False


def run():
    import preferences_store
    import scanner
    _preload_wayland_layer_shell()
    import gi
    gi.require_version("Gtk", "3.0")
    from gi.repository import Gtk, GLib
    settings = scanner.STATE / preferences_store.NAME
    if not settings.is_file() or not available() or not Gtk.init_check()[0]:
        return
    gnome = sys.argv[1:] == ["--gnome"]
    if wayland():
        import bash_wayland
        # Without data control only the user-enabled Shell extension can
        # supply events. Never let both processes race for the session lock.
        use_extension = not bash_wayland.available()
        if use_extension != gnome:
            return
    elif gnome:
        return
    import events
    events.prepare()
    with open(scanner.STATE / "bash-inspector.lock", "a", opener=lambda path, flags:
            os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)) as lock:
        # A listener from the previous version releases the session lock
        # when its source watcher notices setup's atomic directory swap.
        attempts = 41 if sys.argv[1:] == ["--after-update"] else 1
        for attempt in range(attempts):
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if attempt + 1 == attempts:
                    return
                time.sleep(.1)
        # Recheck the opt-in after acquiring the session lock. Reads and
        # writes are serialized by the existing preferences transaction.
        try:
            enabled = preferences_store.read()["bash_inspector"]
        except (OSError, ValueError):
            return
        if not enabled:
            return
        background = None
        if gnome:
            import bash_gnome
            background = bash_gnome.Clipboard()
        elif wayland():
            background = bash_wayland.Clipboard()
        inspector = create(background=background, lost=Gtk.main_quit)
        watch_consent(inspector, Gtk.main_quit)
        watch_source(GLib, inspector, Gtk.main_quit)
        Gtk.main()


if __name__ == "__main__":
    run()

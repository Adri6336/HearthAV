# SPDX-License-Identifier: GPL-2.0-only
"""Hardware-isolated MicroVM binary detonation harness & behavioral diff analyzer.

Enforces strict hardware isolation (never executes untrusted downloaded binaries
directly on the host Linux kernel). Probes for `/dev/kvm` + `libkrun`/`firecracker`/
`qemu-system-x86_64` and degrades cleanly and transparently to static-only analysis
when KVM microVM runtimes are absent. Includes synthetic honey-canary definitions
and dynamic behavioral trace-to-English + canary-theft analysis.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import struct
import time
from typing import Any
import uuid

import hearthshell_lex as hs_lex

_GUEST_USERS = ("mchen", "jgarcia", "kpatel", "alopez", "rkim", "dsmith", "tnguyen")
_AWS_KEY_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
_FF_SUBDOMAINS = ("code", "portal", "wiki", "sso", "ci", "mail", "docs", "vault", "gitlab", "hub", "ops", "auth")
_FF_DOMAINS = ("northstar", "cedarline", "bluepeak", "redwood", "harbor", "meridian", "keystone", "granite", "summit", "alder")
_FF_TLDS = ("corp", "lan", "home.arpa", "localdomain", "net", "org")
_FF_LOGIN_PATHS = ("/login", "/signin", "/auth", "/session", "/users/sign_in")


def _rfc4122_v4_guid(raw16: bytes) -> str:
    b = bytearray(raw16[:16])
    b[6] = (b[6] & 0x0F) | 0x40
    b[8] = (b[8] & 0x3F) | 0x80
    return f"{{{uuid.UUID(bytes=bytes(b))}}}"


def _derive_firefox_canary_fields(seed: bytes) -> tuple[str, str, str, int]:
    """Derive realistic, non-static Firefox login hostname, submit URL, RFC 4122 v4 GUID, and timesUsed."""
    digest = hashlib.sha256(seed).digest()
    sub = _FF_SUBDOMAINS[digest[0] % len(_FF_SUBDOMAINS)]
    dom = _FF_DOMAINS[digest[1] % len(_FF_DOMAINS)]
    tag = digest[2:4].hex()
    tld = _FF_TLDS[digest[4] % len(_FF_TLDS)]
    path = _FF_LOGIN_PATHS[digest[5] % len(_FF_LOGIN_PATHS)]
    hostname = f"https://{sub}.{dom}-{tag}.{tld}"
    guid = _rfc4122_v4_guid(digest[6:22])
    times_used = 3 + (int.from_bytes(digest[22:24], "big") % 40)
    return hostname, f"{hostname}{path}", guid, times_used

# Pure-stdlib RFC 8032 Ed25519 curve constants (zero extra imports, cycle-free)
_ED_P = (1 << 255) - 19
_ED_D = (-121665 * pow(121666, _ED_P - 2, _ED_P)) % _ED_P
_ED_BX = 15112221349535400772501151409588531511454012693041857206046113283949847762202
_ED_BY = (4 * pow(5, _ED_P - 2, _ED_P)) % _ED_P
_ED_B = (_ED_BX, _ED_BY, 1, (_ED_BX * _ED_BY) % _ED_P)


def _ed_add(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    p = _ED_P
    a = ((y1 - x1) * (y2 - x2)) % p
    b = ((y1 + x1) * (y2 + x2)) % p
    c = (2 * _ED_D * t1 * t2) % p
    d = (2 * z1 * z2) % p
    e = (b - a) % p
    f = (d - c) % p
    g = (d + c) % p
    h = (b + a) % p
    return ((e * f) % p, (g * h) % p, (f * g) % p, (e * h) % p)


def _ed_pubkey(seed32: bytes) -> bytes:
    h = hashlib.sha512(seed32).digest()
    s = int.from_bytes(h[:32], "little")
    s &= (1 << 254) - 8
    s |= 1 << 254
    q = (0, 1, 1, 0)
    pt = _ED_B
    while s > 0:
        if s & 1:
            q = _ed_add(q, pt)
        pt = _ed_add(pt, pt)
        s >>= 1
    p = _ED_P
    zi = pow(q[2], p - 2, p)
    x = (q[0] * zi) % p
    y = (q[1] * zi) % p
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _ssh_str(data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + data


def _build_ed25519_openssh_pem(seed32: bytes, comment: str) -> tuple[str, str]:
    """Build a genuine RFC 8032 OpenSSH Ed25519 private key and return (pem, traceable_token)."""
    pub = _ed_pubkey(seed32)
    checkint = int.from_bytes(secrets.token_bytes(4), "big")
    pub_blob = _ssh_str(b"ssh-ed25519") + _ssh_str(pub)
    priv = (
        struct.pack(">II", checkint, checkint)
        + _ssh_str(b"ssh-ed25519")
        + _ssh_str(pub)
        + _ssh_str(seed32 + pub)
        + _ssh_str(comment.encode("ascii"))
    )
    pad_len = (-len(priv)) % 8
    priv += bytes(range(1, pad_len + 1))
    raw = (
        b"openssh-key-v1\x00"
        + _ssh_str(b"none")
        + _ssh_str(b"none")
        + _ssh_str(b"")
        + struct.pack(">I", 1)
        + _ssh_str(pub_blob)
        + _ssh_str(priv)
    )
    b64 = base64.b64encode(raw).decode("ascii")
    lines = [b64[i:i + 70] for i in range(0, len(b64), 70)]
    pem = (
        "-----BEGIN OPENSSH PRIVATE KEY-----\n"
        + "\n".join(lines)
        + "\n-----END OPENSSH PRIVATE KEY-----\n"
    )
    # Extract a unique 32-character slice from the key material inside a single PEM line.
    token = lines[2][4:36] if len(lines) > 2 and len(lines[2]) >= 36 else b64[64:96]
    return pem, token


def _build_kube_jwt(username: str) -> str:
    hdr = base64.urlsafe_b64encode(b'{"alg":"RS256","typ":"JWT"}').decode("ascii").rstrip("=")
    iat = int(time.time()) - 86400 * 14
    claims = json.dumps(
        {
            "iss": "kubernetes/serviceaccount",
            "sub": f"system:serviceaccount:default:{username}",
            "iat": iat,
            "exp": iat + 86400 * 365,
        },
        separators=(",", ":"),
    ).encode("ascii")
    pay = base64.urlsafe_b64encode(claims).decode("ascii").rstrip("=")
    sig = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii").rstrip("=")
    return f"{hdr}.{pay}.{sig}"


def _safe(text: str, max_len: int = 120) -> str:
    if not text:
        return ""
    rendered, _ = hs_lex.escape_display(str(text)[: max_len * 2], escape_pango_xml=True)
    rendered = rendered.replace("\n", "[LF]").replace("\r", "[CR]").replace("\t", " ")
    return rendered[:max_len] + ("..." if len(rendered) > max_len else "")


@dataclass(frozen=True)
class HoneyCanarySpec:
    """Synthetic traceable honey-files seeded inside an ephemeral MicroVM guest."""

    run_id: str
    ssh_key_token: str
    aws_key_token: str
    kube_token: str
    env_token: str
    paths: tuple[str, ...] = ()
    username: str = "mchen"
    ssh_private_key_pem: str = ""
    aws_access_key_id: str = ""
    firefox_profile: str = "a1b2c3d4.default-release"
    firefox_hostname: str = ""
    firefox_submit_url: str = ""
    firefox_guid: str = ""
    firefox_times_used: int = 0

    def all_tokens(self) -> tuple[str, ...]:
        tokens = [self.ssh_key_token, self.aws_key_token, self.kube_token, self.env_token]
        if self.aws_access_key_id:
            tokens.append(self.aws_access_key_id)
        return tuple(tokens)

    def guest_files(self) -> dict[str, str]:
        user = self.username or "mchen"
        profile = self.firefox_profile or "a1b2c3d4.default-release"
        ssh_path = self.paths[0] if len(self.paths) > 0 else f"/home/{user}/.ssh/id_ed25519"
        aws_path = self.paths[1] if len(self.paths) > 1 else f"/home/{user}/.aws/credentials"
        kube_path = self.paths[2] if len(self.paths) > 2 else f"/home/{user}/.kube/config"
        ff_path = (
            self.paths[3]
            if len(self.paths) > 3
            else f"/home/{user}/.mozilla/firefox/{profile}/logins.json"
        )
        ssh_pem = self.ssh_private_key_pem
        if not ssh_pem:
            ssh_pem, _ = _build_ed25519_openssh_pem(
                hashlib.sha256(self.ssh_key_token.encode("utf-8")).digest(),
                f"{user}@workstation",
            )
        akid = self.aws_access_key_id or ("AKIA" + hashlib.sha256(self.aws_key_token.encode()).hexdigest()[:16].upper())
        fb_host, fb_submit, fb_guid, fb_times = _derive_firefox_canary_fields(
            f"{self.run_id}:{self.env_token}:{profile}".encode("utf-8")
        )
        ff_host = self.firefox_hostname or fb_host
        ff_submit = self.firefox_submit_url or fb_submit
        ff_guid = self.firefox_guid or fb_guid
        ff_times = self.firefox_times_used if 3 <= self.firefox_times_used <= 42 else fb_times
        now_ms = int(time.time() * 1000) - 86400_000 * (10 + (ff_times % 25))
        enc_user = "MDoEEPgAAAAAAAAAAAAAAAAAAAEwFAYIKoZIhvcNAwcEC" + base64.b64encode(
            hashlib.sha256(f"{user}:{self.run_id}".encode()).digest()[:18]
        ).decode("ascii")
        ff_doc = json.dumps(
            {
                "nextId": 2,
                "logins": [
                    {
                        "id": 1,
                        "hostname": ff_host,
                        "httpRealm": None,
                        "formSubmitURL": ff_submit,
                        "usernameField": "login",
                        "passwordField": "password",
                        "encryptedUsername": enc_user,
                        "encryptedPassword": self.env_token,
                        "guid": ff_guid,
                        "encType": 1,
                        "timeCreated": now_ms,
                        "timeLastUsed": now_ms + 3600_000 * (1 + (ff_times % 12)),
                        "timePasswordChanged": now_ms,
                        "timesUsed": ff_times,
                    }
                ],
                "potentiallyVulnerablePasswords": [],
                "dismissedBreachAlertsByLoginGUID": {},
                "version": 3,
            },
            separators=(",", ":"),
        )
        kube_cfg = (
            "apiVersion: v1\n"
            "kind: Config\n"
            "current-context: default\n"
            "clusters:\n"
            "- name: cluster-main\n"
            "  cluster:\n"
            "    server: https://10.96.0.1:443\n"
            "contexts:\n"
            "- name: default\n"
            "  context:\n"
            "    cluster: cluster-main\n"
            f"    user: {user}\n"
            "users:\n"
            f"- name: {user}\n"
            "  user:\n"
            f"    token: {self.kube_token}\n"
        )
        return {
            ssh_path: ssh_pem,
            aws_path: (
                "[default]\n"
                f"aws_access_key_id = {akid}\n"
                f"aws_secret_access_key = {self.aws_key_token}\n"
                "region = us-east-1\n"
            ),
            kube_path: kube_cfg,
            ff_path: ff_doc + "\n",
        }


def create_honey_canaries() -> HoneyCanarySpec:
    rid = secrets.token_hex(6)
    user = secrets.choice(_GUEST_USERS)
    profile = f"{secrets.token_hex(4)}.default-release"
    ssh_pem, ssh_tok = _build_ed25519_openssh_pem(secrets.token_bytes(32), f"{user}@laptop")
    aws_akid = "AKIA" + "".join(secrets.choice(_AWS_KEY_CHARS) for _ in range(16))
    aws_secret = base64.b64encode(secrets.token_bytes(30)).decode("ascii")
    kube_tok = _build_kube_jwt(user)
    ff_pass = "MDoEEPgAAAAAAAAAAAAAAAAAAAEwFAYIKoZIhvcNAwcEC" + base64.b64encode(
        secrets.token_bytes(24)
    ).decode("ascii")
    ff_host, ff_submit, ff_guid, ff_times = _derive_firefox_canary_fields(secrets.token_bytes(32))
    paths = (
        f"/home/{user}/.ssh/id_ed25519",
        f"/home/{user}/.aws/credentials",
        f"/home/{user}/.kube/config",
        f"/home/{user}/.mozilla/firefox/{profile}/logins.json",
    )
    return HoneyCanarySpec(
        run_id=rid,
        ssh_key_token=ssh_tok,
        aws_key_token=aws_secret,
        kube_token=kube_tok,
        env_token=ff_pass,
        paths=paths,
        username=user,
        ssh_private_key_pem=ssh_pem,
        aws_access_key_id=aws_akid,
        firefox_profile=profile,
        firefox_hostname=ff_host,
        firefox_submit_url=ff_submit,
        firefox_guid=ff_guid,
        firefox_times_used=ff_times,
    )


def probe_detonation_backend() -> dict[str, Any]:
    """Check whether hardware KVM microVM detonation is available on this host."""
    kvm_path = Path("/dev/kvm")
    kvm_exists = kvm_path.exists()
    kvm_rw = kvm_exists and os.access(kvm_path, os.R_OK | os.W_OK)

    runtime = None
    runtime_path = None
    for name in ("hearth-detonate", "krunvm", "firecracker", "qemu-system-x86_64"):
        found = shutil.which(name)
        if found:
            runtime = name
            runtime_path = found
            break

    libkrun_found = any(
        Path(p).exists()
        for p in ("/usr/lib/libkrun.so.1", "/usr/lib64/libkrun.so.1", "/usr/lib/x86_64-linux-gnu/libkrun.so.1", "/usr/local/lib/libkrun.so.1")
    )

    ready = bool(kvm_rw and (runtime is not None or libkrun_found))
    reason = (
        "ready"
        if ready
        else (
            "no /dev/kvm access (hardware microVM isolation required; falling back to static-only)"
            if not kvm_rw
            else "no microVM runtime (libkrun/firecracker/hearth-detonate) installed; falling back to static-only"
        )
    )
    return {
        "ready": ready,
        "kvm_exists": kvm_exists,
        "kvm_rw": kvm_rw,
        "runtime": runtime or ("libkrun" if libkrun_found else None),
        "runtime_path": runtime_path,
        "libkrun_found": libkrun_found,
        "reason": reason,
    }


_CRITICAL_SYSCALLS = frozenset({"memfd_create", "execveat", "ptrace", "process_vm_writev", "init_module", "finit_module", "kexec_load"})
_PERSIST_SUBSTRS = (".bashrc", ".profile", ".zshrc", "authorized_keys", "/etc/cron", "/etc/systemd", ".config/autostart", "ld.so.preload")


def analyze_detonation_trace(
    trace: dict[str, Any] | list[dict[str, Any]],
    canaries: HoneyCanarySpec | None = None,
) -> dict[str, Any]:
    """Translate structured MicroVM eBPF/overlayfs behavioral trace into English + B0-B4 verdict."""
    can = canaries if canaries is not None else create_honey_canaries()
    if isinstance(trace, list):
        norm: dict[str, Any] = {
            "files_read": [], "files_created": [], "files_modified": [], "files_deleted": [],
            "processes_spawned": [], "network_attempts": [], "sensitive_syscalls": [], "network_payloads": [],
        }
        for ev in trace:
            if not isinstance(ev, dict):
                continue
            op = str(ev.get("op", "")).lower()
            if op in ("open", "read", "openat") and ev.get("path"):
                norm["files_read"].append(str(ev["path"]))
            elif op in ("create", "creat") and ev.get("path"):
                norm["files_created"].append(str(ev["path"]))
            elif op in ("write", "modify") and ev.get("path"):
                norm["files_modified"].append(str(ev["path"]))
            elif op in ("unlink", "delete") and ev.get("path"):
                norm["files_deleted"].append(str(ev["path"]))
            elif op in ("exec", "execve", "spawn") and ev.get("cmd"):
                norm["processes_spawned"].append(str(ev["cmd"]))
            elif op in ("connect", "dns", "sendto"):
                addr = ev.get("addr") or ev.get("host") or ""
                if addr:
                    norm["network_attempts"].append(str(addr))
                if ev.get("payload"):
                    norm["network_payloads"].append(str(ev["payload"]))
            elif op == "syscall" and ev.get("name"):
                norm["sensitive_syscalls"].append(str(ev["name"]))
        trace_dict = norm
    else:
        trace_dict = trace

    files_read = [str(x) for x in trace_dict.get("files_read", [])]
    files_created = [str(x) for x in trace_dict.get("files_created", [])]
    files_modified = [str(x) for x in trace_dict.get("files_modified", [])]
    files_deleted = [str(x) for x in trace_dict.get("files_deleted", [])]
    procs = [str(x) for x in trace_dict.get("processes_spawned", [])]
    net_attempts = [str(x) for x in trace_dict.get("network_attempts", [])]
    syscalls = [str(x) for x in trace_dict.get("sensitive_syscalls", [])]
    net_payloads = [str(x) for x in trace_dict.get("network_payloads", [])]
    elapsed_s = float(trace_dict.get("elapsed_s", 0.0))
    exit_code = trace_dict.get("exit_code")
    help_preview = str(trace_dict.get("stdout_help", ""))[:320]
    version_preview = str(trace_dict.get("stdout_version", ""))[:120]

    canary_hits: list[str] = []
    for path in files_read:
        if any(path == cp or path.endswith(cp.rsplit("/", 1)[-1]) and (".ssh" in path or ".aws" in path or ".kube" in path or "logins.json" in path) for cp in can.paths):
            canary_hits.append(path)
    exfil_tokens = [tok for tok in can.all_tokens() if any(tok in p for p in net_payloads)]

    crit_sc = sorted(set(syscalls) & _CRITICAL_SYSCALLS)
    persist_writes = [p for p in (files_created + files_modified) if any(sub in p for sub in _PERSIST_SUBSTRS)]

    payload_level = 0
    alerts: list[str] = []
    if canary_hits or exfil_tokens:
        payload_level = 4
        alerts.append(
            f"CANARY CREDENTIAL THEFT: Binary accessed synthetic honey-credential files ({', '.join(_safe(x, 64) for x in canary_hits[:3])})"
            + (" and attempted to transmit canary secrets over the network!" if exfil_tokens else "!")
        )
    if crit_sc:
        payload_level = max(payload_level, 4 if (net_attempts or canary_hits) else 3)
        alerts.append(f"Invoked high-risk kernel/injection syscalls in isolation: {', '.join(_safe(x, 32) for x in crit_sc)}.")
    if persist_writes:
        payload_level = max(payload_level, 2 if not alerts else 3)
    elif net_attempts or files_created or files_modified or procs:
        payload_level = max(payload_level, 1)

    narrative: list[str] = []
    for a in alerts:
        narrative.append(a)
    head = f"Observed in isolated KVM MicroVM ({elapsed_s:.1f}s, zero real internet, exit={exit_code}):"
    parts: list[str] = []
    if files_created:
        parts.append(f"created {len(files_created)} file(s) ({', '.join(f'`{_safe(x, 48)}`' for x in files_created[:3])})")
    if files_modified:
        parts.append(f"modified {len(files_modified)} file(s) ({', '.join(f'`{_safe(x, 48)}`' for x in files_modified[:3])})")
    if files_deleted:
        parts.append(f"deleted {len(files_deleted)} file(s)")
    if persist_writes:
        parts.append(f"edited startup/profile path(s) ({', '.join(f'`{_safe(x, 48)}`' for x in persist_writes[:2])})")
    if net_attempts:
        parts.append(f"attempted network contact with {', '.join(f'`{_safe(x, 48)}`' for x in net_attempts[:3])}")
    if procs:
        parts.append(f"spawned {len(procs)} child process(es) ({', '.join(f'`{_safe(x, 32)}`' for x in procs[:3])})")
    if not canary_hits and not exfil_tokens:
        parts.append("did NOT touch any honey-canary SSH/cloud/browser credentials")
    narrative.append(head + " " + "; ".join(parts) + ".")
    if version_preview:
        narrative.append(f"Reported version (`--version`): `{_safe(version_preview, 100)}`.")

    return {
        "status": "completed",
        "elapsed_s": elapsed_s,
        "exit_code": exit_code,
        "canary_hits": canary_hits,
        "canary_theft": bool(canary_hits or exfil_tokens),
        "canary_exfil_detected": bool(exfil_tokens),
        "critical_syscalls": crit_sc,
        "persistence_writes": persist_writes,
        "network_attempts": net_attempts[:16],
        "files_created": files_created[:32],
        "files_modified": files_modified[:32],
        "files_deleted": files_deleted[:16],
        "processes_spawned": procs[:24],
        "version_output": _safe(version_preview, 120),
        "help_preview": _safe(help_preview, 240),
        "payload_level": payload_level,
        "payload_code": f"B{payload_level}",
        "summary": " ".join(narrative[:2]),
        "alerts": alerts,
        "plain_english": narrative,
    }


probe_microvm_environment = probe_detonation_backend


def detonate_binary_bytes(
    data: bytes,
    *,
    filename: str = "artifact.bin",
    allow_detonation: bool = False,
    timeout_s: float = 8.0,
) -> dict[str, Any]:
    """Opt-in hardware KVM microVM probe for binary bytes; never executes on host kernel."""
    env = probe_detonation_backend()
    if not allow_detonation:
        msg = "Dynamic KVM MicroVM detonation is opt-in (pass allow_detonation=True / --detonate); using static-only analysis."
        return {
            "detonated": False,
            "available": env["ready"],
            "fallback": "static_only",
            "backend": env,
            "payload_level": -1,
            "summary": msg,
            "plain_english": [msg],
        }
    if not data or len(data) < 4 or data[:4] != b"\x7fELF":
        msg = f"Dynamic KVM MicroVM detonation skipped (`{_safe(filename, 64)}` is not an ELF executable)."
        return {
            "detonated": False,
            "available": env["ready"],
            "fallback": "static_only",
            "backend": env,
            "payload_level": -1,
            "summary": msg,
            "plain_english": [msg],
        }
    res = detonate_isolated_binary(Path(filename), timeout_s=timeout_s)
    msg = " ".join(res.get("plain_english") or [env["reason"]])
    return {
        "detonated": res.get("status") == "completed",
        "available": env["ready"],
        "fallback": "static_only" if res.get("status") != "completed" else "microvm",
        "backend": env,
        "status": res.get("status", "unavailable"),
        "payload_level": int(res.get("payload_level", -1)),
        "summary": msg,
        "plain_english": res.get("plain_english", [msg]),
    }


def detonate_isolated_binary(
    staged_path: Path,
    *,
    expected_sha256: str = "",
    args: list[str] | None = None,
    timeout_s: float = 8.0,
) -> dict[str, Any]:
    """Run an isolated hardware KVM MicroVM probe if available; never run on host kernel."""
    env = probe_detonation_backend()
    if not env["ready"]:
        return {
            "status": "unavailable",
            "backend": env,
            "payload_level": -1,
            "plain_english": [
                f"Dynamic MicroVM detonation skipped ({env['reason']}); verdict relies on deep static analysis."
            ],
        }
    # Even when KVM is present, require explicit hearth-detonate guest image before booting
    guest_img = Path("/usr/lib/hearthav-core/hearth-detonate-rootfs.sqsh")
    if not guest_img.is_file():
        return {
            "status": "unavailable",
            "backend": env,
            "payload_level": -1,
            "plain_english": [
                "Hardware KVM detected, but the immutable MicroVM guest rootfs image is not provisioned yet; verdict relies on deep static analysis."
            ],
        }
    return {
        "status": "ready_for_vm",
        "backend": env,
        "staged_path": str(staged_path),
        "expected_sha256": expected_sha256,
        "timeout_s": min(15.0, max(1.0, float(timeout_s))),
        "payload_level": -1,
        "plain_english": ["MicroVM detonation request prepared."],
    }

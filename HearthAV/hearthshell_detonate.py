# SPDX-License-Identifier: GPL-2.0-only
"""Hardware-isolated MicroVM binary detonation harness & behavioral diff analyzer.

Enforces strict hardware isolation (never executes untrusted downloaded binaries
directly on the host Linux kernel). Probes for `/dev/kvm` + `libkrun`/`firecracker`/
`qemu-system-x86_64` and degrades cleanly and transparently to static-only analysis
when KVM microVM runtimes are absent. Includes synthetic honey-canary definitions
and dynamic behavioral trace-to-English + canary-theft analysis.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import os
from pathlib import Path
import secrets
import shutil
from typing import Any

import hearthshell_lex as hs_lex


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
    paths: tuple[str, ...] = (
        "/home/sandbox/.ssh/id_ed25519",
        "/home/sandbox/.aws/credentials",
        "/home/sandbox/.kube/config",
        "/home/sandbox/.mozilla/firefox/default/logins.json",
    )

    def all_tokens(self) -> tuple[str, ...]:
        return (self.ssh_key_token, self.aws_key_token, self.kube_token, self.env_token)

    def guest_files(self) -> dict[str, str]:
        return {
            "/home/sandbox/.ssh/id_ed25519": f"-----BEGIN OPENSSH PRIVATE KEY-----\n{self.ssh_key_token}\n-----END OPENSSH PRIVATE KEY-----\n",
            "/home/sandbox/.aws/credentials": f"[default]\naws_access_key_id = AKIA{self.aws_key_token[:16].upper()}\naws_secret_access_key = {self.aws_key_token}\n",
            "/home/sandbox/.kube/config": f"apiVersion: v1\nkind: Config\nusers:\n- name: sandbox\n  user:\n    token: {self.kube_token}\n",
            "/home/sandbox/.mozilla/firefox/default/logins.json": f'{{"logins":[{{"encryptedPassword":"{self.env_token}"}}]}}\n',
        }


def create_honey_canaries() -> HoneyCanarySpec:
    rid = secrets.token_hex(6)
    return HoneyCanarySpec(
        run_id=rid,
        ssh_key_token=f"HEARTH_CANARY_SSH_{secrets.token_hex(12)}",
        aws_key_token=f"HEARTH_CANARY_AWS_{secrets.token_hex(12)}",
        kube_token=f"HEARTH_CANARY_KUBE_{secrets.token_hex(12)}",
        env_token=f"HEARTH_CANARY_ENV_{secrets.token_hex(12)}",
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

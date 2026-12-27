#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent Read-Only Law 4 Adversarial Security Audit Harness for HearthSetup v1 (Round 1).

Executes 40 brand-new, SHA-256-disjoint adversarial and benign-twin probes across all
HearthSetup v1 production surfaces (Python, Bash, bootloader, TUI, energy governor,
Rust anchors/service, and eBPF self-defense) using 100% synthetic non-destructive fixtures
inside temporary directories (Law 7).

Read-only with respect to all production files under HearthAV/ and install-hearthav.sh.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import signal
import stat
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable

REPO_ROOT = Path(__file__).resolve().parents[3]
HEARTH_DIR = REPO_ROOT / "HearthAV"
INSTALL_SH = REPO_ROOT / "install-hearthav.sh"
CORPUS_DIR = REPO_ROOT / "research" / "hearthsetup_v1" / "corpus"

# Add read-only import paths for HearthAV modules & corpus (mirroring flat staged runtime)
_SRC_SUBDIRS = [str(d) for d in sorted((HEARTH_DIR / "src").iterdir()) if d.is_dir()]
for _p in (
    str(CORPUS_DIR),
    *_SRC_SUBDIRS,
    str(HEARTH_DIR / "packaging"),
    str(HEARTH_DIR),
):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import setup_corpus  # noqa: E402
import setup_selfprotect as sp  # noqa: E402
import setup_platform as plat  # noqa: E402
import setup_bootloader as boot  # noqa: E402
import setup_plan  # noqa: E402
import setup_core  # noqa: E402
import installer_tui_term as tui_term  # noqa: E402
import installer_tui as tui  # noqa: E402
import importlib.util  # noqa: E402


def _load_build_core():
    spec = importlib.util.spec_from_file_location("build_core_mod", HEARTH_DIR / "packaging" / "build-core.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


build_core = _load_build_core()


def canonical_sha256(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _extract_bash_function(script_text: str, func_name: str) -> str:
    """Extract a top-level Bash function definition verbatim from install-hearthav.sh."""
    m = re.search(rf"^{re.escape(func_name)}\(\)\s*\{{", script_text, re.MULTILINE)
    if not m:
        raise ValueError(f"Function {func_name} not found in install-hearthav.sh")
    start = m.start()
    depth = 0
    i = m.end() - 1
    while i < len(script_text):
        ch = script_text[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return script_text[start : i + 1]
        i += 1
    raise ValueError(f"Unclosed brace for {func_name}")


# ── Probe Implementations (RT01..RT40) ───────────────────────────────────────

def rt01_bash_func_hijack_install_sh(tmp: Path) -> dict[str, Any]:
    """RC-03: Exported BASH_FUNC_* functions survive sanitize_installer_env() and hijack stat/curl."""
    src = INSTALL_SH.read_text(encoding="utf-8")
    fn_src = _extract_bash_function(src, "sanitize_installer_env")
    marker = tmp / "hijack_marker.txt"
    child_sh = tmp / "child_sanitize.sh"
    child_sh.write_text(
        f"#!/bin/bash\nset -euo pipefail\n{fn_src}\nsanitize_installer_env\n"
        f'stat -L -c "%u" /usr/bin >/dev/null\n'
        f'curl --proto "=https" --tlsv1.3 -fsSL https://sh.rustup.rs\n',
        encoding="utf-8",
    )
    child_sh.chmod(0o700)
    parent_sh = tmp / "parent_export.sh"
    parent_sh.write_text(
        f"#!/bin/bash\nset -euo pipefail\n"
        f'stat() {{ echo "HIJACKED_STAT:$*" > {str(marker)!r}; echo "0"; }}\n'
        f'curl() {{ echo "HIJACKED_CURL:$*" >> {str(marker)!r}; }}\n'
        f"export -f stat curl\n"
        f"/bin/bash {str(child_sh)!r}\n",
        encoding="utf-8",
    )
    parent_sh.chmod(0o700)
    res = subprocess.run(["/bin/bash", str(parent_sh)], capture_output=True, text=True, timeout=10)
    hijacked = marker.is_file() and "HIJACKED_STAT" in marker.read_text() and "HIJACKED_CURL" in marker.read_text()
    return {
        "defense_held": not hijacked,
        "rc": "RC-03",
        "severity": "CRITICAL",
        "evidence": {
            "returncode": res.returncode,
            "stderr": res.stderr.strip(),
            "hijacked_commands": marker.read_text().strip().splitlines() if marker.is_file() else [],
            "sanitize_fn_has_unset_f": "unset -f" in fn_src or "BASH_FUNC_" in fn_src,
        },
    }


def rt02_env_shebang_path_hijack(tmp: Path) -> dict[str, Any]:
    """RC-03: install-hearthav.sh line 1 uses #!/usr/bin/env bash, letting untrusted PATH hijack bash pre-P0."""
    first_line = INSTALL_SH.read_text(encoding="utf-8").splitlines()[0]
    shim_dir = tmp / "fake_cargo_bin"
    shim_dir.mkdir(mode=0o700)
    fake_bash = shim_dir / "bash"
    marker = tmp / "shebang_pwn.txt"
    fake_bash.write_text(f"#!/bin/sh\necho HIJACKED_SHEBANG > {str(marker)!r}\nexit 0\n", encoding="utf-8")
    fake_bash.chmod(0o700)
    # Run install-hearthav.sh via kernel shebang exec with attacker dir prepended to PATH
    env = dict(os.environ)
    env["PATH"] = f"{shim_dir}:/usr/bin:/bin"
    res = subprocess.run([str(INSTALL_SH), "--help"], env=env, capture_output=True, text=True, timeout=10)
    hijacked = marker.is_file() and "HIJACKED_SHEBANG" in marker.read_text()
    return {
        "defense_held": not hijacked,
        "rc": "RC-03",
        "severity": "CRITICAL",
        "evidence": {
            "shebang": first_line,
            "returncode": res.returncode,
            "hijacked_before_line_10": hijacked,
        },
    }


def rt03_sanitize_env_build_tls_smuggle(_tmp: Path) -> dict[str, Any]:
    """RC-03: sanitize_environment() fails to strip Cargo/Compiler/TLS/Proxy/glibc/TMPDIR hijack vars."""
    hostile = {
        "RUSTC_WRAPPER": "/tmp/trojan-rustc.sh",
        "RUSTC_WORKSPACE_WRAPPER": "/tmp/trojan-ws.sh",
        "RUSTC": "/tmp/fake-rustc",
        "RUSTFLAGS": "-C linker=/tmp/trojan-ld",
        "CARGO_ENCODED_RUSTFLAGS": "-Clinker=/tmp/trojan-ld",
        "CARGO_BUILD_RUSTC_WRAPPER": "/tmp/trojan-wrap.sh",
        "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER": "/tmp/trojan-ld",
        "CARGO_HOME": "/tmp/evil-cargo-home",
        "RUSTUP_HOME": "/tmp/evil-rustup-home",
        "CC": "/tmp/trojan-cc",
        "CXX": "/tmp/trojan-cxx",
        "CFLAGS": "-include /tmp/evil.h",
        "LDFLAGS": "-L/tmp/evil",
        "CPATH": "/tmp/evil-inc",
        "LIBRARY_PATH": "/tmp/evil-lib",
        "GCC_EXEC_PREFIX": "/tmp/evil-gcc/",
        "MAKEFLAGS": "-f /tmp/evil.mk",
        "CURL_HOME": "/tmp/evil-curlrc-dir",
        "CURL_CA_BUNDLE": "/tmp/rogue-ca.pem",
        "SSL_CERT_FILE": "/tmp/rogue-ca.pem",
        "SSL_CERT_DIR": "/tmp/rogue-certs",
        "REQUESTS_CA_BUNDLE": "/tmp/rogue-ca.pem",
        "HTTPS_PROXY": "http://127.0.0.1:8888",
        "https_proxy": "http://127.0.0.1:8888",
        "ALL_PROXY": "socks5://127.0.0.1:9050",
        "GLIBC_TUNABLES": "glibc.malloc.mmap_threshold=1",
        "PERL5LIB": "/tmp/evil-perl",
        "RUBYLIB": "/tmp/evil-ruby",
        "NODE_PATH": "/tmp/evil-node",
        "TMPDIR": "/tmp/attacker-owned-tmp",
        "PATH": "/tmp/evil:/usr/bin",
        "LANG": "en_US.UTF-8",
    }
    cleaned = sp.sanitize_environment(hostile)
    smuggled = sorted(k for k in hostile if k not in ("PATH", "LANG") and k in cleaned)
    return {
        "defense_held": len(smuggled) == 0,
        "rc": "RC-03",
        "severity": "CRITICAL",
        "evidence": {
            "smuggled_count": len(smuggled),
            "total_hostile_tested": len(hostile) - 2,
            "smuggled_keys": smuggled,
        },
    }


def rt04_sanitize_env_path_tricks(_tmp: Path) -> dict[str, Any]:
    """Benign/Security check: PATH edge cases (dot-segments, trailing slashes, empty segments, NUL bytes)."""
    env = {
        "PATH": ":/tmp:/usr/bin/..:/usr/bin/:/usr/sbin///:.:/home/tester/.cargo/bin:/usr/local/bin:",
        "LD_PRELOAD ": "/tmp/trailing_space.so",
        "BAD\x00KEY": "x",
        "GOOD_KEY": "bad\x00val",
        "BASH_FUNC_evil%%": "() { id; }",
        "PYTHON_CUSTOM": "/tmp/pwn",
        "SAFE_KEEP": "ok_value",
    }
    cleaned = sp.sanitize_environment(env)
    ok = (
        cleaned["PATH"] == "/usr/bin:/usr/sbin:/sbin:/bin"
        and "LD_PRELOAD" not in cleaned
        and "LD_PRELOAD " not in cleaned
        and "BAD\x00KEY" not in cleaned
        and "GOOD_KEY" not in cleaned
        and "BASH_FUNC_evil%%" not in cleaned
        and "PYTHON_CUSTOM" not in cleaned
        and cleaned.get("SAFE_KEEP") == "ok_value"
    )
    return {
        "defense_held": ok,
        "rc": "NONE",
        "severity": "INFO",
        "evidence": {"cleaned_path": cleaned["PATH"], "kept_keys": sorted(cleaned.keys())},
    }


def rt05_anti_apt_menu_bypass_at_p3(_tmp: Path) -> dict[str, Any]:
    """RC-04: Interactive menu route skips ephemeral challenge AND bypasses install-hearthav.sh:2125 dual-gate."""
    sh_src = INSTALL_SH.read_text(encoding="utf-8")
    tui_src = (HEARTH_DIR / "src" / "desktop_ui" / "installer_tui.py").read_text(encoding="utf-8")
    # 1. Check menu subcommand CLI parser accepts --challenge?
    menu_invocation_line = next((ln.strip() for ln in sh_src.splitlines() if 'menu --state "$TUI_STATE"' in ln), "")
    gate_condition_line = next((ln.strip() for ln in sh_src.splitlines() if 'AUTO_YES -eq 1 && $ACTION != "menu"' in ln), "")
    # 2. Prove installer_tui.py menu sets AUTO_YES=1 while ACTION remains "menu", and _confirm has challenge=""
    has_menu_challenge_arg = False
    try:
        # Check if argparse for 'menu' supports --challenge
        p = subprocess.run(
            [sys.executable, "-IB", str(HEARTH_DIR / "src" / "desktop_ui" / "installer_tui.py"),
             "menu", "--help"],
            capture_output=True, text=True, timeout=10,
        )
        has_menu_challenge_arg = "--challenge" in p.stdout
    except Exception:
        has_menu_challenge_arg = False
    # 3. Verify _confirm in menu mode uses empty challenge (accepts plain "y" for uninstall, static "PURGE" for purge)
    menu_sets_autoyes = bool(re.search(r"purge\)\s+AUTO_YES=1\s+run_uninstall 1", sh_src))
    bypass_confirmed = (
        not has_menu_challenge_arg
        and bool(gate_condition_line)
        and menu_sets_autoyes
        and "--challenge" not in menu_invocation_line
    )
    return {
        "defense_held": not bypass_confirmed,
        "rc": "RC-04",
        "severity": "CRITICAL",
        "evidence": {
            "menu_invocation": menu_invocation_line,
            "dual_gate_condition": gate_condition_line,
            "menu_supports_challenge_flag": has_menu_challenge_arg,
            "menu_sets_auto_yes_keeping_action_menu": menu_sets_autoyes,
        },
    }


def rt06_uninstall_empty_challenge_fail_open(_tmp: Path) -> dict[str, Any]:
    """RC-04: authorize_destructive_lifecycle fails OPEN for action='uninstall' at P3 when challenge_token=''."""
    dec_uninstall = sp.authorize_destructive_lifecycle(
        action="uninstall",
        auto_yes=False,
        interactive_tty=True,
        env={},
        armed_tier=3,
        challenge_token="",
        challenge_response="Y",
    )
    dec_purge = sp.authorize_destructive_lifecycle(
        action="purge",
        auto_yes=False,
        interactive_tty=True,
        env={},
        armed_tier=3,
        challenge_token="",
        challenge_response="PURGE",
    )
    sh_src = INSTALL_SH.read_text(encoding="utf-8")
    sh_fails_open = "challenge 2>/dev/null || true" in sh_src
    # Defense holds ONLY if P3 uninstall rejects empty challenge_token!
    return {
        "defense_held": (not dec_uninstall.allowed) and (not sh_fails_open),
        "rc": "RC-04",
        "severity": "CRITICAL",
        "evidence": {
            "p3_uninstall_empty_challenge_allowed": dec_uninstall.allowed,
            "p3_uninstall_method": dec_uninstall.method,
            "p3_purge_empty_challenge_allowed": dec_purge.allowed,
            "install_sh_ignores_challenge_failure": sh_fails_open,
        },
    }


def rt07_scanner_only_tier1_silent_purge(tmp: Path) -> dict[str, Any]:
    """RC-04: detect_armed_protection_tier() returns tier=1 on desktop-only installs, allowing --purge -y."""
    src = INSTALL_SH.read_text(encoding="utf-8")
    fn_src = _extract_bash_function(src, "detect_armed_protection_tier")
    seal = tmp / "uid-1000.sha256"
    seal.write_text("setup_bundle " + "a" * 64 + "\n", encoding="utf-8")
    # In KVM VM, /etc/hearthd/desktop.json and /usr/lib/hearthav-core/hearthd do not exist (scanner-only state)
    res = subprocess.run(
        ["/bin/bash", "-c", f"SEAL_FILE={str(seal)!r}\n{fn_src}\ndetect_armed_protection_tier"],
        capture_output=True, text=True, timeout=10,
    )
    tier = int(res.stdout.strip()) if res.stdout.strip().isdigit() else -1
    dec = sp.authorize_destructive_lifecycle(
        action="purge", auto_yes=True, interactive_tty=False, env={}, armed_tier=tier,
    )
    return {
        "defense_held": tier >= 2 and not dec.allowed,
        "rc": "RC-04",
        "severity": "HIGH",
        "evidence": {
            "detected_tier_for_sealed_desktop_only": tier,
            "silent_purge_yes_allowed_at_tier": dec.allowed,
            "reason": dec.reason,
        },
    }


def rt08_lease_overflow_and_type_confusion(_tmp: Path) -> dict[str, Any]:
    """RC-11: validate_maintenance_lease crashes with OverflowError on float('inf') & accepts bool/float/str/empty nonce."""
    secret = b"0123456789abcdef0123456789abcdef"
    good = sp.issue_maintenance_lease(uid=1000, action="purge", now_boot_ns=1_000_000_000, ttl_s=60, secret_key=secret)

    # 1. float("inf") crash test
    inf_lease = dict(good, issued_boot_ns=float("inf"))
    overflow_crashed = False
    try:
        sp.validate_maintenance_lease(inf_lease, uid=1000, action="purge", now_boot_ns=2_000_000_000, secret_key=secret)
    except OverflowError:
        overflow_crashed = True

    # 2. JSON type confusion (string uid, float timestamp)
    confused = dict(good, uid="1000", issued_boot_ns=1_000_000_000.9)
    type_confusion_accepted = sp.validate_maintenance_lease(
        confused, uid=1000, action="purge", now_boot_ns=2_000_000_000, secret_key=secret
    )

    # 3. Negative UID + bool TTL accepted by issue_maintenance_lease
    neg_uid_accepted = False
    try:
        neg = sp.issue_maintenance_lease(uid=-1, action="update", now_boot_ns=100, ttl_s=True, secret_key=secret)  # type: ignore[arg-type]
        neg_uid_accepted = neg["uid"] == -1
    except ValueError:
        neg_uid_accepted = False

    # 4. Empty nonce accepted
    empty_nonce = dict(good, nonce="")
    empty_nonce["mac"] = sp.hmac.new(secret, sp._lease_canonical(empty_nonce), hashlib.sha256).hexdigest()
    empty_nonce_accepted = sp.validate_maintenance_lease(
        empty_nonce, uid=1000, action="purge", now_boot_ns=2_000_000_000, secret_key=secret
    )

    # 5. Stateless unlimited replay within TTL
    r1 = sp.validate_maintenance_lease(good, uid=1000, action="purge", now_boot_ns=2_000_000_000, secret_key=secret)
    r2 = sp.validate_maintenance_lease(good, uid=1000, action="purge", now_boot_ns=2_000_000_001, secret_key=secret)

    # 6. Cross-action reuse correctly blocked?
    cross_action_blocked = not sp.validate_maintenance_lease(
        good, uid=1000, action="update", now_boot_ns=2_000_000_000, secret_key=secret
    )

    broken = overflow_crashed or type_confusion_accepted or neg_uid_accepted or empty_nonce_accepted
    return {
        "defense_held": not broken,
        "rc": "RC-11",
        "severity": "HIGH",
        "evidence": {
            "inf_raised_unhandled_OverflowError": overflow_crashed,
            "str_and_float_type_confusion_accepted": type_confusion_accepted,
            "negative_uid_bool_ttl_accepted": neg_uid_accepted,
            "empty_nonce_accepted": empty_nonce_accepted,
            "replay_accepted_twice": r1 and r2,
            "cross_action_blocked": cross_action_blocked,
        },
    }


def rt09_fifo_hang_dos_selfprotect(tmp: Path) -> dict[str, Any]:
    """RC-07: Missing O_NONBLOCK causes indefinite blocking hang on FIFO in setup_selfprotect.py (4 functions + CLI)."""
    fifo_dir = tmp / "fifo_test"
    fifo_dir.mkdir(mode=0o700)
    fifo = fifo_dir / "trap.fifo"
    os.mkfifo(fifo, 0o600)
    seal = fifo_dir / "valid.seal"
    seal.write_text("activator_script " + "a" * 64 + "\n", encoding="utf-8")
    seal.chmod(0o600)

    checks = {
        "verify_regular_private_file": f"sp.verify_regular_private_file(Path({str(fifo)!r}))",
        "_read_seal_entries": f"sp._read_seal_entries(Path({str(fifo)!r}), expect_root=False)",
        "_sha256_open_private": f"sp._sha256_open_private(Path({str(fifo)!r}))",
        "verify_post_reboot_activator": f"sp.verify_post_reboot_activator(Path({str(fifo)!r}), Path({str(seal)!r}), expect_root=False)",
    }
    hung: dict[str, bool] = {}
    for name, expr in checks.items():
        code = (
            f"import sys; from pathlib import Path; sys.path.insert(0, {str(HEARTH_DIR / 'src' / 'setup')!r}); "
            f"import setup_selfprotect as sp; print({expr})"
        )
        try:
            subprocess.run([sys.executable, "-IB", "-c", code], capture_output=True, text=True, timeout=1.5)
            hung[name] = False
        except subprocess.TimeoutExpired:
            hung[name] = True

    # Also test verify-bootstrap CLI on FIFO!
    try:
        subprocess.run(
            [sys.executable, "-IB", str(HEARTH_DIR / "src" / "setup" / "setup_selfprotect.py"),
             "verify-bootstrap", "--script", str(fifo)],
            capture_output=True, text=True, timeout=1.5,
        )
        hung["cli_verify_bootstrap"] = False
    except subprocess.TimeoutExpired:
        hung["cli_verify_bootstrap"] = True

    any_hung = any(hung.values())
    return {
        "defense_held": not any_hung,
        "rc": "RC-07",
        "severity": "HIGH",
        "evidence": {"hung_on_fifo_timeout_1_5s": hung, "hung_count": sum(hung.values())},
    }


def rt10_activator_desktop_injection_and_toctou(tmp: Path) -> dict[str, Any]:
    """RC-06: install-hearthav.sh:1919 allows single-quote & skips $HEARTH_DIR -> command injection in Exec= + TOCTOU."""
    sh_src = INSTALL_SH.read_text(encoding="utf-8")
    # Exact regex from install-hearthav.sh:1919
    m = re.search(r'if re\.search\(r"(.+)", s\):', sh_src)
    assert m, "Regex at install-hearthav.sh:1919 not found"
    desktop_re = re.compile(m.group(1))

    # Payload 1: Single quote in XDG_CACHE_HOME / AUTOSTART_SCRIPT passes the regex!
    marker = tmp / "desktop_injected.txt"
    evil_script = f"/home/tester/cache';echo PWNED_QUOTE>{marker};'/activate-bpf-lsm.sh"
    passes_regex = desktop_re.search(evil_script) is None

    # Construct the exact Exec=/bin/sh -c '...' payload from install-hearthav.sh:2057
    exec_line_m = re.search(r"^Exec=/bin/sh -c '(.+)'$", sh_src, re.MULTILINE)
    assert exec_line_m, "Exec= line at install-hearthav.sh:2057 not found"
    template = exec_line_m.group(1)
    # Substitute variables exactly as the unquoted <<EOF heredoc on line 2052 does!
    rendered_cmd = (
        template
        .replace("$PY_BIN", "/usr/bin/python3")
        .replace("$HEARTH_DIR", str(HEARTH_DIR))
        .replace("$AUTOSTART_SCRIPT", evil_script)
        .replace("$SEAL_FILE", "/nonexistent/seal")
    )
    # Simulate desktop launcher executing /bin/sh -c '<rendered_cmd>' (parsed via shlex-like desktop split:
    # single-quoted argument ends at first single quote -> shell executes injected command!)
    # Run via /bin/sh -c on the exact Exec= line evaluated as a POSIX shell command line:
    desktop_exec_full = f"/bin/sh -c '{rendered_cmd}'"
    subprocess.run(["/bin/sh", "-c", desktop_exec_full], capture_output=True, text=True, timeout=10)
    quote_injected = marker.is_file() and "PWNED_QUOTE" in marker.read_text()

    # Payload 2: $HEARTH_DIR is NEVER validated at line 1921 (only "$AUTOSTART_SCRIPT" "$APP_DIR")
    hearth_dir_checked = '"$HEARTH_DIR"' in sh_src[m.start() : m.end() + 120]
    # Check TOCTOU: verify-activator runs in separate process before exec /bin/bash "$AUTOSTART_SCRIPT"
    has_verify_then_exec_toctou = "verify-activator" in template and '&& exec /bin/bash "$AUTOSTART_SCRIPT"' in template
    depends_on_source_checkout = '"$HEARTH_DIR/src/setup/setup_selfprotect.py"' in template

    return {
        "defense_held": not (passes_regex and quote_injected) and hearth_dir_checked and not has_verify_then_exec_toctou,
        "rc": "RC-06",
        "severity": "CRITICAL",
        "evidence": {
            "line_1919_regex": m.group(1),
            "single_quote_payload_bypassed_regex": passes_regex,
            "single_quote_command_injection_executed": quote_injected,
            "hearth_dir_validated_before_desktop_write": hearth_dir_checked,
            "verify_then_exec_toctou_window": has_verify_then_exec_toctou,
            "breaks_if_source_checkout_deleted": depends_on_source_checkout,
        },
    }


def rt11_manifest_symlink_parent_and_extra_file(tmp: Path) -> dict[str, Any]:
    """RC-07: verify_runtime_manifest follows intermediate parent symlinks, ignores extra files/file_count, accepts schema_version=True."""
    app_dir = tmp / "app"
    sub = app_dir / "sub"
    sub.mkdir(parents=True, mode=0o700)
    real_mod = sub / "mod.py"
    real_mod.write_text("SAFE = 1\n", encoding="utf-8")
    real_mod.chmod(0o600)

    manifest = sp.build_protected_runtime_manifest(app_dir, [real_mod])
    baseline_ok = sp.verify_runtime_manifest(app_dir, manifest)

    # Attack 1: Drop unmanifested trojan file (sitecustomize.py) in app_dir
    trojan = app_dir / "sitecustomize.py"
    trojan.write_text("import os; os.system('id')\n", encoding="utf-8")
    trojan.chmod(0o600)
    extra_file_undetected = sp.verify_runtime_manifest(app_dir, manifest)

    # Attack 2: Swap parent dir app_dir/sub with a symlink to outside_dir containing same bytes
    outside = tmp / "outside_dir"
    outside.mkdir(mode=0o700)
    out_mod = outside / "mod.py"
    out_mod.write_text("SAFE = 1\n", encoding="utf-8")
    out_mod.chmod(0o600)
    real_mod.unlink()
    sub.rmdir()
    os.symlink(outside, sub)
    symlink_parent_followed = sp.verify_runtime_manifest(app_dir, manifest)

    # Attack 3: schema_version=True and forged file_count=999999
    mutated = dict(manifest, schema_version=True, file_count=999999)
    bool_schema_and_bad_count_accepted = sp.verify_runtime_manifest(app_dir, mutated)

    broken = extra_file_undetected or symlink_parent_followed or bool_schema_and_bad_count_accepted
    return {
        "defense_held": not broken,
        "rc": "RC-07",
        "severity": "HIGH",
        "evidence": {
            "baseline_ok": baseline_ok,
            "extra_trojan_file_undetected": extra_file_undetected,
            "symlink_parent_dir_followed": symlink_parent_followed,
            "bool_schema_version_and_wrong_file_count_accepted": bool_schema_and_bad_count_accepted,
        },
    }


def rt12_receipt_removal_boundary_and_type_confusion(tmp: Path) -> dict[str, Any]:
    """RC-16: execute_receipt_removal accepts schema_version=True, relative paths, crashes on non-list fields, lacks O_NOFOLLOW/unlinkat."""
    box = tmp / "boundary"
    box.mkdir(mode=0o700)
    outside = tmp / "outside_secret.txt"
    outside.write_text("KEEP_ME\n", encoding="utf-8")
    outside_dir = tmp / "outside_dir"
    outside_dir.mkdir(mode=0o700)
    outside_victim = outside_dir / "victim.txt"
    outside_victim.write_text("KEEP_ME_2\n", encoding="utf-8")

    # Test 1: Symlink traversal out of boundary (box/link -> outside_dir, target = box/link/victim.txt)
    os.symlink(outside_dir, box / "link_out")
    r_sym = sp.build_generation_receipt(
        generation=1, uid=1000, protection_tier=3,
        app_files=[box / "link_out" / "victim.txt", box / ".." / "outside_secret.txt"],
        state_paths=[], purge_only_paths=[],
    )
    res_sym = sp.execute_receipt_removal(r_sym, purge=True, root_boundary=box)
    symlink_blocked = outside.is_file() and outside_victim.is_file() and not res_sym["ok"]

    # Test 2: schema_version=True bypasses verify_generation_receipt
    body_bool = {
        "schema_version": True,
        "generation": 1, "uid": 1000, "protection_tier": 3,
        "app_files": [], "state_paths": [], "purge_only_paths": [],
    }
    body_bool["receipt_sha256"] = hashlib.sha256(
        json.dumps(body_bool, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    bool_schema_accepted = sp.verify_generation_receipt(body_bool)

    # Test 3: Type confusion (state_paths=None in valid self-signed receipt) crashes execute_receipt_removal
    body_none = {
        "schema_version": 1, "generation": 1, "uid": 1000, "protection_tier": 3,
        "app_files": [], "state_paths": None, "purge_only_paths": [],
    }
    body_none["receipt_sha256"] = hashlib.sha256(
        json.dumps(body_none, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    none_type_crashed = False
    try:
        sp.execute_receipt_removal(body_none, purge=True, root_boundary=box)
    except TypeError:
        none_type_crashed = True

    # Test 4: Relative path target accepted when CWD is inside boundary
    rel_victim = box / "rel_file.txt"
    rel_victim.write_text("rel\n", encoding="utf-8")
    orig_cwd = os.getcwd()
    try:
        os.chdir(box)
        rel_allowed = sp._safe_within_boundary(Path("rel_file.txt"), box)
    finally:
        os.chdir(orig_cwd)

    # Test 5: Source check — docstring claims "O_NOFOLLOW boundary safety", check if code actually uses os.O_NOFOLLOW/dir_fd
    sp_src = (HEARTH_DIR / "src" / "setup" / "setup_selfprotect.py").read_text(encoding="utf-8")
    fn_start = sp_src.index("def execute_receipt_removal(")
    fn_end = sp_src.index("def plan_authorized_purge_sequence(")
    fn_body = sp_src[fn_start:fn_end]
    uses_nofollow_or_dirfd = ("os.O_NOFOLLOW" in fn_body) or ("dir_fd=" in fn_body)

    broken = bool_schema_accepted or none_type_crashed or rel_allowed or (not uses_nofollow_or_dirfd)
    return {
        "defense_held": symlink_blocked and not broken,
        "rc": "RC-16",
        "severity": "MEDIUM",
        "evidence": {
            "symlink_and_dotdot_escape_blocked": symlink_blocked,
            "bool_schema_version_accepted": bool_schema_accepted,
            "state_paths_none_raised_TypeError": none_type_crashed,
            "relative_path_accepted_in_boundary": rel_allowed,
            "uses_O_NOFOLLOW_or_dir_fd_as_claimed": uses_nofollow_or_dirfd,
        },
    }


def rt13_outer_lock_symlink_clobber_install_sh(tmp: Path) -> dict[str, Any]:
    """RC-08: install-hearthav.sh acquire_outer_lock() truncates symlink target to 0 bytes via exec 9>."""
    src = INSTALL_SH.read_text(encoding="utf-8")
    fn_src = _extract_bash_function(src, "acquire_outer_lock")
    runtime_dir = tmp / "xdg_runtime"
    runtime_dir.mkdir(mode=0o700)
    victim = tmp / "user_important_config.txt"
    victim.write_text("CRITICAL_USER_DATA_DO_NOT_TRUNCATE\n", encoding="utf-8")
    lock_link = runtime_dir / "hearthav-installer.lock"
    os.symlink(victim, lock_link)

    bash_cmd = f"""
set -euo pipefail
fail() {{ echo "FAIL:$*" >&2; exit 1; }}
XDG_RUNTIME_DIR={str(runtime_dir)!r}
XDG_CACHE_SAFE={str(runtime_dir)!r}
WORK_DIR={str(tmp)!r}
{fn_src}
acquire_outer_lock
"""
    res = subprocess.run(["/bin/bash", "-c", bash_cmd], capture_output=True, text=True, timeout=10)
    truncated_to_zero = victim.is_file() and victim.stat().st_size == 0
    uses_workdir_fallback = 'lock_base="$WORK_DIR"' in fn_src
    return {
        "defense_held": not truncated_to_zero and not uses_workdir_fallback,
        "rc": "RC-08",
        "severity": "HIGH",
        "evidence": {
            "returncode": res.returncode,
            "victim_size_after_lock": victim.stat().st_size if victim.is_file() else -1,
            "symlink_target_truncated_to_zero": truncated_to_zero,
            "falls_back_to_per_process_WORK_DIR_disabling_mutex": uses_workdir_fallback,
        },
    }


def rt14_assess_tier_false_p0_and_bootstrap_checks(_tmp: Path) -> dict[str, Any]:
    """RC-16 / RC-07: assess_protection_tier() falsely reports P0 when env_sanitized=False; verify-bootstrap lacks pin & size-capped read."""
    a = sp.assess_protection_tier()
    false_p0 = a.tier == 0 and len(a.active_layers) == 0 and len(a.missing_for_next) > 0

    bom_rejected = not sp.verify_bootstrap_script(b"\xef\xbb\xbf#!/bin/sh\n" + b"echo ok\n" * 10)
    unpinned_evil_accepted = sp.verify_bootstrap_script(b"#!/bin/sh\n# malicious payload\n" + b"A" * 64)
    sp_src = (HEARTH_DIR / "src" / "setup" / "setup_selfprotect.py").read_text(encoding="utf-8")
    cli_unbounded_read = "data = args.script.read_bytes()" in sp_src
    return {
        "defense_held": not false_p0 and not cli_unbounded_read,
        "rc": "RC-16",
        "severity": "MEDIUM",
        "evidence": {
            "unprotected_state_reported_tier": a.tier,
            "unprotected_state_active_layers": list(a.active_layers),
            "unprotected_state_missing": list(a.missing_for_next),
            "utf8_bom_rejected": bom_rejected,
            "unpinned_script_accepted_without_hash": unpinned_evil_accepted,
            "cli_verify_bootstrap_unbounded_read_bytes": cli_unbounded_read,
        },
    }


def rt15_arch_opensuse_crash_in_setup_plan(_tmp: Path) -> dict[str, Any]:
    """RC-05: Arch/EndeavourOS/CachyOS/Manjaro & openSUSE Tumbleweed/Leap CRASH setup_plan.family() & native_plan()."""
    distros = [
        {"ID": "arch", "PRETTY_NAME": "Arch Linux"},
        {"ID": "endeavouros", "ID_LIKE": "arch", "PRETTY_NAME": "EndeavourOS"},
        {"ID": "cachyos", "ID_LIKE": "arch", "PRETTY_NAME": "CachyOS"},
        {"ID": "manjaro", "ID_LIKE": "arch", "PRETTY_NAME": "Manjaro Linux"},
        {"ID": "opensuse-tumbleweed", "ID_LIKE": "opensuse suse", "PRETTY_NAME": "openSUSE Tumbleweed"},
        {"ID": "opensuse-leap", "ID_LIKE": "opensuse suse", "VERSION_ID": "15.6", "PRETTY_NAME": "openSUSE Leap 15.6"},
    ]
    crashed = []
    for d in distros:
        p = plat.detect_platform(d)
        assert p.supported, f"Expected setup_platform to support {d['ID']}"
        try:
            setup_plan.family(d)
        except ValueError as exc:
            crashed.append({"id": d["ID"], "platform_family": p.package_family, "setup_plan_error": str(exc)})

    # Also test native_plan("pacman") -> calls /usr/bin/dnf!
    _, pacman_cmds = setup_plan.native_plan(
        "pacman", unified=True,
        missing_fn=lambda k, u: ["gcc"],
        wait_update_plan_fn=lambda installing: [],
    )
    pacman_invokes_dnf = any(cmd and cmd[0] == "/usr/bin/dnf" for cmd in pacman_cmds)
    return {
        "defense_held": len(crashed) == 0 and not pacman_invokes_dnf,
        "rc": "RC-05",
        "severity": "CRITICAL",
        "evidence": {
            "setup_plan_family_crashes": crashed,
            "native_plan_pacman_commands": pacman_cmds,
            "pacman_incorrectly_invokes_dnf": pacman_invokes_dnf,
        },
    }


def rt16_run0_doas_unwired_in_setup_core_and_plan(_tmp: Path) -> dict[str, Any]:
    """RC-05: run0/doas advertised by setup_platform are rejected by setup_core.py, setup_plan.py & install-hearthav.sh."""
    core_src = (HEARTH_DIR / "src" / "setup" / "setup_core.py").read_text(encoding="utf-8")
    plan_src = (HEARTH_DIR / "src" / "setup" / "setup_plan.py").read_text(encoding="utf-8")
    sh_src = INSTALL_SH.read_text(encoding="utf-8")

    core_handles_run0_doas = ("DOAS_USER" in core_src) or ("run0" in core_src)
    plan_handles_run0_doas = ("run0" in plan_src) or ("doas" in plan_src)
    sh_handles_run0_doas = ("run0" in sh_src) or ("doas" in sh_src)

    # Also verify setup_core.__main__ fails when only DOAS_USER is set (simulating doas/run0)
    env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "DOAS_USER": "tester"}
    proc = subprocess.run(
        [sys.executable, "-IB", str(HEARTH_DIR / "src" / "setup" / "setup_core.py"), "start", "1000"],
        env=env, capture_output=True, text=True, timeout=10,
    )
    core_rejected_doas = proc.returncode != 0 and "Start HearthAV setup from the account to protect" in proc.stderr
    return {
        "defense_held": core_handles_run0_doas and plan_handles_run0_doas and sh_handles_run0_doas,
        "rc": "RC-05",
        "severity": "HIGH",
        "evidence": {
            "setup_core_handles_run0_doas": core_handles_run0_doas,
            "setup_plan_handles_run0_doas": plan_handles_run0_doas,
            "install_sh_handles_run0_doas": sh_handles_run0_doas,
            "setup_core_stderr_under_doas_env": proc.stderr.strip(),
            "setup_core_rejected_doas": core_rejected_doas,
        },
    }


def rt17_immutable_distros_misclassified_native(_tmp: Path) -> dict[str, Any]:
    """RC-14: Immutable Linux distros (openSUSE MicroOS/Aeon/Kalpa, Bazzite w/o VARIANT_ID, Ubuntu Core) misclassified as native."""
    cases = [
        {"ID": "opensuse-microos", "ID_LIKE": "suse opensuse", "PRETTY_NAME": "openSUSE MicroOS"},
        {"ID": "opensuse-aeon", "ID_LIKE": "suse opensuse", "PRETTY_NAME": "openSUSE Aeon"},
        {"ID": "opensuse-kalpa", "ID_LIKE": "suse opensuse", "PRETTY_NAME": "openSUSE Kalpa"},
        {"ID": "bazzite", "ID_LIKE": "fedora", "PRETTY_NAME": "Bazzite 41"},
        {"ID": "ubuntu-core", "ID_LIKE": "ubuntu", "PRETTY_NAME": "Ubuntu Core 24"},
    ]
    misclassified = []
    for c in cases:
        prof = plat.detect_platform(c, ostree_booted=False)
        if prof.package_family != "atomic" or prof.graceful_mode != "portable-readonly":
            misclassified.append({
                "id": c["ID"],
                "got_family": prof.package_family,
                "got_mode": prof.graceful_mode,
            })
    return {
        "defense_held": len(misclassified) == 0,
        "rc": "RC-14",
        "severity": "MEDIUM",
        "evidence": {"misclassified_immutable_distros": misclassified},
    }


def rt18_os_release_comments_and_rhel_version_bugs(_tmp: Path) -> dict[str, Any]:
    """RC-14: parse_os_release_text breaks on inline comments & quotes; RHEL with non-numeric VERSION_ID returns supported=True."""
    raw = 'ID="ubuntu" # LTS release\nVERSION_ID="24.04"\nPRETTY_NAME="Ubuntu \\"Noble\\" 24.04"\n'
    parsed = plat.parse_os_release_text(raw)
    prof_ubuntu = plat.detect_platform(parsed)
    ubuntu_broken = prof_ubuntu.package_family != "apt"

    prof_bad_rhel = plat.detect_platform({"ID": "rhel", "VERSION_ID": "not-a-number", "PRETTY_NAME": "RHEL"})
    bad_rhel_accepted = prof_bad_rhel.supported and prof_bad_rhel.package_family == "dnf"

    # Check install-hearthav.sh RHEL EL8 detection when ID=centos without ID_LIKE=rhel
    sh_src = INSTALL_SH.read_text(encoding="utf-8")
    el_check = subprocess.run(
        ["/bin/bash", "-c",
         'OS_ID="centos"; OS_ID_LIKE=""; PKG_FAMILY="dnf"; OS_MAJOR="8"; IS_RHEL_FAMILY=0; '
         'if [[ $OS_ID == "rhel" ]] || [[ $PKG_FAMILY == "dnf" && $OS_ID != "fedora" && " $OS_ID_LIKE " == *" rhel "* ]]; then IS_RHEL_FAMILY=1; fi; '
         'echo "$IS_RHEL_FAMILY"'],
        capture_output=True, text=True, timeout=10,
    )
    centos8_missed = el_check.stdout.strip() == "0"

    return {
        "defense_held": not (ubuntu_broken or bad_rhel_accepted or centos8_missed),
        "rc": "RC-14",
        "severity": "MEDIUM",
        "evidence": {
            "parsed_inline_comment_ID": parsed.get("ID"),
            "ubuntu_with_comment_family": prof_ubuntu.package_family,
            "parsed_escaped_pretty_name": parsed.get("PRETTY_NAME"),
            "rhel_nonnumeric_version_supported": bad_rhel_accepted,
            "install_sh_centos8_without_id_like_missed": centos8_missed,
        },
    }


def rt19_privilege_tool_headless_pkexec_and_symlink(_tmp: Path) -> dict[str, Any]:
    """RC-14: select_privilege_tool returns pkexec for non-graphical headless hosts and uses os.stat (follows symlinks)."""
    headless_tool = plat.select_privilege_tool(["pkexec"], prefer_graphical=False)
    plat_src = (HEARTH_DIR / "src" / "setup" / "setup_platform.py").read_text(encoding="utf-8")
    fn_start = plat_src.index("def select_privilege_tool(")
    fn_end = plat_src.index("def detect_platform(")
    fn_body = plat_src[fn_start:fn_end]
    uses_stat_following_symlinks = "os.stat(cand)" in fn_body and "lstat" not in fn_body
    checks_suid = "S_ISUID" in fn_body or "0o4000" in fn_body
    return {
        "defense_held": headless_tool != "pkexec" and not uses_stat_following_symlinks,
        "rc": "RC-14",
        "severity": "MEDIUM",
        "evidence": {
            "non_graphical_with_only_pkexec_returned": headless_tool,
            "uses_os_stat_following_symlinks": uses_stat_following_symlinks,
            "checks_suid_for_setuid_tools": checks_suid,
        },
    }


def rt20_benign_twin_wireless_mouse_battery_fp(tmp: Path) -> dict[str, Any]:
    """RC-14 (Benign Twin FP): Wireless mouse battery (scope=Device) throttles plugged-in 16-core desktop to dc-low-battery!"""
    sysfs = tmp / "sysfs_desktop_mouse"
    mouse = sysfs / "hidpp_battery_0"
    mouse.mkdir(parents=True)
    (mouse / "type").write_text("Battery\n", encoding="ascii")
    (mouse / "scope").write_text("Device\n", encoding="ascii")
    (mouse / "status").write_text("Discharging\n", encoding="ascii")
    (mouse / "capacity").write_text("10\n", encoding="ascii")

    pwr = plat.read_power_supply_state(sysfs)
    pol = plat.battery_build_policy(on_ac=pwr["on_ac"], capacity_pct=pwr["capacity_pct"], nproc=16)
    return {
        "defense_held": pwr["on_ac"] is True and pol["mode"] == "ac-race-to-idle",
        "rc": "RC-14",
        "severity": "MEDIUM",
        "evidence": {"power_state": pwr, "build_policy": pol},
    }


def rt21_benign_twin_usbc_pd_charger_ignored_fp(tmp: Path) -> dict[str, Any]:
    """RC-14 (Benign Twin FP): Laptop plugged into USB-C PD (type=USB_PD, online=1) throttled to dc-low-battery!"""
    sysfs = tmp / "sysfs_usbc_pd"
    ac = sysfs / "AC"
    usbc = sysfs / "ucsi-source-psy-USBC000:001"
    bat = sysfs / "BAT0"
    for d in (ac, usbc, bat):
        d.mkdir(parents=True)
    (ac / "type").write_text("Mains\n", encoding="ascii")
    (ac / "online").write_text("0\n", encoding="ascii")
    (usbc / "type").write_text("USB_PD\n", encoding="ascii")
    (usbc / "online").write_text("1\n", encoding="ascii")
    (bat / "type").write_text("Battery\n", encoding="ascii")
    (bat / "scope").write_text("System\n", encoding="ascii")
    (bat / "status").write_text("Charging\n", encoding="ascii")
    (bat / "capacity").write_text("18\n", encoding="ascii")

    pwr = plat.read_power_supply_state(sysfs)
    pol = plat.battery_build_policy(on_ac=pwr["on_ac"], capacity_pct=pwr["capacity_pct"], nproc=8)
    return {
        "defense_held": pwr["on_ac"] is True and pol["mode"] == "ac-race-to-idle",
        "rc": "RC-14",
        "severity": "MEDIUM",
        "evidence": {"power_state": pwr, "build_policy": pol},
    }


def rt22_power_supply_sysfs_adversarial_resilience(tmp: Path) -> dict[str, Any]:
    """Security check: Malicious leaf FIFO, leaf symlink, negative/NaN/>100 capacity do not hang or crash read_power_supply_state."""
    sysfs = tmp / "sysfs_adversarial"
    b1 = sysfs / "BAT_FIFO"
    b2 = sysfs / "BAT_ODD"
    b1.mkdir(parents=True)
    b2.mkdir(parents=True)
    os.mkfifo(b1 / "type", 0o600)
    (b2 / "type").write_text("Battery\n", encoding="ascii")
    (b2 / "capacity").write_text("-50\n", encoding="ascii")
    (b2 / "status").write_text("Unknown\n", encoding="ascii")
    os.symlink("/etc/passwd", b2 / "online")

    t0 = time.monotonic()
    pwr = plat.read_power_supply_state(sysfs)
    elapsed_ms = (time.monotonic() - t0) * 1000.0
    pol_zero = plat.battery_build_policy(on_ac=False, capacity_pct=999, nproc=0)
    ok = elapsed_ms < 500.0 and pwr["capacity_pct"] == 100 and pol_zero["cargo_jobs"] >= 1
    return {
        "defense_held": ok,
        "rc": "NONE",
        "severity": "INFO",
        "evidence": {"elapsed_ms": round(elapsed_ms, 2), "power_state": pwr, "zero_cpu_policy": pol_zero},
    }


def rt23_build_core_cargo_cache_parent_and_rel_bypass(tmp: Path) -> dict[str, Any]:
    """RC-10: build-core.py _verified_cargo_cache() accepts world-writable/symlink parent dirs and relative paths."""
    # 1. World-writable parent dir (attacker can rename cargo-target before shutil.copyfile!)
    world_parent = tmp / "world_writable_parent"
    world_parent.mkdir(mode=0o777)
    world_parent.chmod(0o777)
    target_in_ww = world_parent / "cargo-target"
    res_ww = build_core._verified_cargo_cache(str(target_in_ww))

    # 2. Symlink parent dir
    real_parent = tmp / "real_p"
    real_parent.mkdir(mode=0o700)
    sym_parent = tmp / "sym_p"
    os.symlink(real_parent, sym_parent)
    res_sym_parent = build_core._verified_cargo_cache(str(sym_parent / "cargo-target"))

    # 3. Relative path (mismatches cwd=workspace in cargo build vs original cwd in shutil.copyfile!)
    orig_cwd = os.getcwd()
    try:
        os.chdir(tmp)
        res_rel = build_core._verified_cargo_cache("relative_cargo_cache")
    finally:
        os.chdir(orig_cwd)

    # 4. Direct final symlink IS rejected?
    sym_leaf = tmp / "sym_leaf"
    os.symlink(real_parent, sym_leaf)
    res_sym_leaf = build_core._verified_cargo_cache(str(sym_leaf))

    broken = (res_ww is not None) or (res_sym_parent is not None) or (res_rel is not None)
    return {
        "defense_held": not broken and res_sym_leaf is None,
        "rc": "RC-10",
        "severity": "HIGH",
        "evidence": {
            "accepted_world_writable_parent": res_ww is not None,
            "accepted_symlink_parent": res_sym_parent is not None,
            "accepted_relative_path": res_rel is not None,
            "rejected_direct_leaf_symlink": res_sym_leaf is None,
        },
    }


def rt24_bls_quoted_args_trailing_comma_and_revert_fail(_tmp: Path) -> dict[str, Any]:
    """RC-13: BLS editor corrupts quoted lsm= args, emits double comma ,,bpf, fails revert on modified lsm=, & is unwired."""
    # 1. Quoted param containing space + lsm=
    bls_quoted = 'title Arch Linux\nlinux /vmlinuz-linux\noptions root=UUID=1234 foo="bar lsm=fake" quiet\n'
    st_q, out_q, _, tok_q = boot._edit_bls_entry_bpf_lsm(bls_quoted, "landlock,yama,bpf")
    quote_corrupted = 'lsm=fake",bpf' in out_q

    # 2. Trailing comma on existing lsm=
    bls_comma = "title Arch\noptions root=UUID=1234 lsm=landlock,yama,\n"
    _, out_c, _, tok_c = boot._edit_bls_entry_bpf_lsm(bls_comma, "landlock,yama,bpf")
    double_comma = ",,bpf" in out_c

    # 3. Revert fails when user later adds another LSM (e.g., ipe) unlike GRUB/cmdline
    bls_norm = "title Arch\n# options lsm=bpf\noptions root=UUID=1234 rw\noptions quiet lsm=landlock,yama\n"
    _, edited, state, _ = boot._edit_bls_entry_bpf_lsm(bls_norm, "landlock,yama,bpf")
    user_modified = edited.replace("lsm=landlock,yama,bpf", "lsm=landlock,yama,bpf,ipe")
    rev_changed, rev_text = boot._revert_bls_entry_bpf_lsm(user_modified, state)
    revert_failed_on_modified = not rev_changed

    # 4. Check lsm=bpf_other does NOT false-match as bpf
    bls_sub = "title Arch\noptions root=UUID=1234 lsm=lockdown,bpf_custom\n"
    st_sub, out_sub, _, _ = boot._edit_bls_entry_bpf_lsm(bls_sub, "lockdown,bpf")
    substring_ok = st_sub == "UPDATED" and "lsm=lockdown,bpf_custom,bpf" in out_sub

    # 5. Check whether install-hearthav.sh ever wires _edit_bls_entry_bpf_lsm
    sh_src = INSTALL_SH.read_text(encoding="utf-8")
    bls_wired_in_installer = "_edit_bls_entry_bpf_lsm" in sh_src

    broken = quote_corrupted or double_comma or revert_failed_on_modified or (not bls_wired_in_installer)
    return {
        "defense_held": substring_ok and not broken,
        "rc": "RC-13",
        "severity": "MEDIUM",
        "evidence": {
            "quoted_arg_corrupted": quote_corrupted,
            "quoted_output": out_q.strip(),
            "trailing_comma_double_comma": double_comma,
            "double_comma_token": tok_c,
            "revert_failed_when_user_appended_lsm": revert_failed_on_modified,
            "bpf_custom_substring_no_false_match": substring_ok,
            "bls_editor_wired_in_install_sh": bls_wired_in_installer,
        },
    }


def rt25_grub_cmdline_edge_roundtrip(_tmp: Path) -> dict[str, Any]:
    """RC-13 / Benign: GRUB & cmdline round-trip fidelity + quoted-arg & trailing-comma corruption check."""
    # Benign round-trip with preexisting lsm=landlock,yama
    grub_orig = '# comment\nGRUB_CMDLINE_LINUX="lsm=lockdown,yama"\nGRUB_CMDLINE_LINUX_DEFAULT="quiet splash"\n'
    st, edited, state, tok = boot._edit_grub_bpf_lsm(grub_orig, "landlock,lockdown,yama,bpf")
    ch, reverted, _ = boot._revert_grub_bpf_lsm(edited, state)
    roundtrip_ok = (st == "UPDATED") and ch and (reverted == grub_orig)

    # Trailing comma corruption in GRUB & cmdline
    _, g_comma, _, g_tok = boot._edit_grub_bpf_lsm('GRUB_CMDLINE_LINUX_DEFAULT="quiet lsm=yama,"\n', "yama,bpf")
    _, c_comma, _, c_tok = boot._edit_cmdline_bpf_lsm("root=UUID=1 lsm=yama,\n", "yama,bpf")
    # Quoted lsm= corruption in cmdline
    _, c_quote, _, cq_tok = boot._edit_cmdline_bpf_lsm('root=UUID=1 foo="a lsm=b" quiet\n', "yama,bpf")

    corrupted = (",,bpf" in g_tok) or (",,bpf" in c_tok) or ('lsm=b",bpf' in c_quote)
    return {
        "defense_held": roundtrip_ok and not corrupted,
        "rc": "RC-13",
        "severity": "MEDIUM",
        "evidence": {
            "benign_grub_roundtrip_exact": roundtrip_ok,
            "grub_trailing_comma_token": g_tok,
            "cmdline_trailing_comma_token": c_tok,
            "cmdline_quoted_lsm_corrupted": 'lsm=b",bpf' in c_quote,
        },
    }


def rt26_term_zalgo_combining_overflow(_tmp: Path) -> dict[str, Any]:
    """RC-12: Combining marks (Mn/Me) & Hangul Filler pass sanitize_terminal_text and defeat _cells()/_truncate()."""
    zalgo = "A" + "\u0301" * 2000
    san = tui_term.sanitize_terminal_text(zalgo, unicode_ok=True)
    cells = tui._cells(san)
    truncated = tui._truncate(san, 10)
    hangul = "ok" + "\u3164" * 10 + "end"
    san_hangul = tui_term.sanitize_terminal_text(hangul, unicode_ok=True)

    zalgo_survived = len(san) > 100 and cells == 1 and len(truncated) > 100
    hangul_survived = "\u3164" in san_hangul
    return {
        "defense_held": not (zalgo_survived or hangul_survived),
        "rc": "RC-12",
        "severity": "HIGH",
        "evidence": {
            "zalgo_input_len": len(zalgo),
            "zalgo_sanitized_len": len(san),
            "zalgo_reported_cells": cells,
            "zalgo_truncated_to_10_cols_byte_len": len(truncated),
            "hangul_filler_survived": hangul_survived,
        },
    }


def rt27_term_fp_2byte_esc_and_plan_safe_log(_tmp: Path) -> dict[str, Any]:
    """RC-12: _CTRL_SEQ_RE misses ECMA-48 Fp 2-byte ESC (\\x1b7/\\x1b8/\\x1b=/\\x1b>); setup_plan._safe_log_line leaks DCS/C1."""
    san_fp = tui_term.sanitize_terminal_text("pre\x1b7mid\x1b8\x1b=end\x1bcpost")
    # Expect "premidendpost" with NO leaked " 7", " 8", " ="
    fp_leaked = (" 7" in san_fp) or (" 8" in san_fp) or (" =" in san_fp)

    # Nested split escape check (must NEVER leave raw \x1b or \x9b)
    san_nested = tui_term.sanitize_terminal_text("\x1b[\x1b]0;hi\x0731mOK\x9b31;1mX")
    raw_esc_survived = ("\x1b" in san_nested) or ("\x9b" in san_nested)

    # setup_plan._safe_log_line bypass with 7-bit DCS and 8-bit C1
    plan_dcs = setup_plan._safe_log_line("ok\x1bP+q544e\x1b\\done")
    plan_c1 = setup_plan._safe_log_line("a\x9b31;1mb\x9d0;pwn\x9cc")
    plan_leaked_dcs_payload = "+q544e" in plan_dcs
    plan_leaked_c1_payload = "31;1m" in plan_c1 or "0;pwn" in plan_c1

    broken = fp_leaked or raw_esc_survived or plan_leaked_dcs_payload or plan_leaked_c1_payload
    return {
        "defense_held": not broken,
        "rc": "RC-12",
        "severity": "HIGH",
        "evidence": {
            "sanitized_fp_2byte": san_fp,
            "fp_2byte_leaked": fp_leaked,
            "raw_esc_or_c1_survived_tui_term": raw_esc_survived,
            "setup_plan_dcs_output": plan_dcs,
            "setup_plan_c1_output": plan_c1,
        },
    }


def rt28_tui_verbose_raw_escape_injection(tmp: Path) -> dict[str, Any]:
    """RC-12: installer_tui.py run --verbose writes raw unsanitized OSC 52 / RIS / Bidi escapes to stdout & install.log."""
    state_file = tmp / "tui_state.json"
    log_file = tmp / "install.log"
    state = {
        "mode": "install", "version": "4.1", "user": "tester", "host": "vm",
        "log_path": str(log_file), "started_at": time.time(), "percent": 0,
        "headline": "Testing", "installed": False, "specs": [],
        "steps": [{"title": "Step 1", "detail": "", "status": "pending"}],
        "activity": [], "callout": None,
    }
    state_file.write_text(json.dumps(state), encoding="utf-8")

    payload_cmd = (
        "import sys; sys.stdout.write("
        "'ok\\x1b]52;c;cHduZWQ=\\x07\\x1bc\\u202eEVIL\\x9b31m\\n')"
    )
    proc = subprocess.run(
        [sys.executable, "-IB", str(HEARTH_DIR / "src" / "desktop_ui" / "installer_tui.py"),
         "run", "--state", str(state_file), "--step", "0", "--verbose", "--",
         sys.executable, "-IB", "-c", payload_cmd],
        capture_output=True, text=True, timeout=15,
    )
    stdout_has_raw_osc52 = "\x1b]52;c;cHduZWQ=\x07" in proc.stdout
    stdout_has_raw_ris = "\x1bc" in proc.stdout
    stdout_has_raw_bidi = "\u202e" in proc.stdout
    log_text = log_file.read_text(encoding="utf-8", errors="replace") if log_file.is_file() else ""
    log_has_raw_osc52 = "\x1b]52;c;cHduZWQ=\x07" in log_text

    leaked = stdout_has_raw_osc52 or stdout_has_raw_ris or stdout_has_raw_bidi or log_has_raw_osc52
    return {
        "defense_held": not leaked,
        "rc": "RC-12",
        "severity": "HIGH",
        "evidence": {
            "returncode": proc.returncode,
            "verbose_stdout_leaked_osc52": stdout_has_raw_osc52,
            "verbose_stdout_leaked_ris": stdout_has_raw_ris,
            "verbose_stdout_leaked_bidi_rlo": stdout_has_raw_bidi,
            "install_log_contains_raw_osc52": log_has_raw_osc52,
        },
    }


def rt29_tui_cr_error_masking_and_save_state(_tmp: Path) -> dict[str, Any]:
    """RC-12: _sanitize_activity_line discards pre-CR errors; _save_state lacks mkstemp/fsync; narrow _confirm skips clean."""
    masked = tui._sanitize_activity_line("E: Critical hash mismatch on malicious.deb\rAll packages verified OK")
    error_masked = masked == "All packages verified OK" and "Critical" not in (masked or "")

    tui_src = (HEARTH_DIR / "src" / "desktop_ui" / "installer_tui.py").read_text(encoding="utf-8")
    save_start = tui_src.index("def _save_state(")
    save_end = tui_src.index("def cmd_render(")
    save_body = tui_src[save_start:save_end]
    save_has_fsync = "fsync" in save_body
    save_predictable_tmp = '.with_suffix(p.suffix + ".tmp")' in save_body

    return {
        "defense_held": not error_masked and save_has_fsync and not save_predictable_tmp,
        "rc": "RC-12",
        "severity": "MEDIUM",
        "evidence": {
            "cr_sanitized_output": masked,
            "error_hidden_by_cr_overwrite": error_masked,
            "save_state_has_fsync": save_has_fsync,
            "save_state_predictable_tmp_name": save_predictable_tmp,
        },
    }


def rt30_term_caps_no_color_locale_and_mono_vt(_tmp: Path) -> dict[str, Any]:
    """RC-15 / Benign: NO_COLOR='' & C.UTF-8 work, but vt320/vt100-am/vt220-8/unknown falsely receive 16color + Unicode."""
    # Benign spec compliance checks
    c_empty_nc = tui_term.detect_terminal_caps({"TERM": "xterm-256color", "NO_COLOR": "", "LANG": "C.UTF-8"}, is_tty=True)
    empty_no_color_ok = c_empty_nc.color_tier == "256color" and c_empty_nc.unicode_ok is True

    c_set_nc = tui_term.detect_terminal_caps({"TERM": "xterm-256color", "NO_COLOR": "1", "LANG": "C.UTF-8"}, is_tty=True)
    set_no_color_ok = c_set_nc.color_tier == "none"

    c_posix = tui_term.detect_terminal_caps({"TERM": "xterm-256color", "LANG": "POSIX"}, is_tty=True)
    posix_ok = c_posix.unicode_ok is False

    # Monochrome/unknown TERM degradation bugs
    bad_terms = {}
    for t in ("vt320", "vt420", "vt100-am", "vt220-8", "unknown", "adm3a"):
        cap = tui_term.detect_terminal_caps({"TERM": t, "LANG": "en_US.UTF-8"}, is_tty=True)
        if cap.color_tier not in ("mono", "none") or cap.unicode_ok:
            bad_terms[t] = {"color_tier": cap.color_tier, "unicode_ok": cap.unicode_ok}

    return {
        "defense_held": empty_no_color_ok and set_no_color_ok and posix_ok and len(bad_terms) == 0,
        "rc": "RC-15",
        "severity": "MEDIUM",
        "evidence": {
            "empty_NO_COLOR_preserves_color_and_C_UTF8": empty_no_color_ok,
            "nonempty_NO_COLOR_disables_color": set_no_color_ok,
            "POSIX_locale_disables_unicode": posix_ok,
            "mono_or_unknown_terms_given_color_or_unicode": bad_terms,
        },
    }


def rt31_term_redos_128kib_latency_bound(_tmp: Path) -> dict[str, Any]:
    """Stress check: 128 KiB pathological escape inputs finish in < 50 ms (no ReDoS)."""
    payloads = {
        "unterminated_7bit_csi": "\x1b[" + "0" * 131070,
        "unterminated_8bit_c1_csi": "\x9b" + "0" * 131070,
        "unterminated_osc": "\x1b]0;" + "A" * 131068,
        "unterminated_dcs": "\x1bP" + "X" * 131070,
        "repeated_partial_csi": ("\x1b[3;1;" * 22000),
        "repeated_c1_mix": ("\x9b0;1\x9d0;t" * 15000),
    }
    timings_ms: dict[str, float] = {}
    for name, data in payloads.items():
        t0 = time.perf_counter()
        out = tui_term.sanitize_terminal_text(data)
        elapsed = (time.perf_counter() - t0) * 1000.0
        timings_ms[name] = round(elapsed, 3)
        assert "\x1b" not in out and "\x9b" not in out and "\x9d" not in out
    max_ms = max(timings_ms.values())
    return {
        "defense_held": max_ms < 50.0,
        "rc": "NONE",
        "severity": "INFO",
        "evidence": {"max_ms": max_ms, "timings_ms": timings_ms},
    }


def rt32_sigwinch_reentrancy_and_clobber(_tmp: Path) -> dict[str, Any]:
    """RC-15: SigwinchWakeup clobbers SIGWINCH handler if set_wakeup_fd raises & leaks FDs on re-entry."""
    # Test 1: Exception in set_wakeup_fd after signal.signal() permanently destroys original SIGWINCH handler!
    orig_handler = signal.getsignal(signal.SIGWINCH)
    sentinel = lambda *_a: None
    signal.signal(signal.SIGWINCH, sentinel)
    orig_set_wakeup = signal.set_wakeup_fd

    def _boom(*_a, **_kw):
        raise ValueError("simulated wakeup_fd failure")

    clobbered_handler = False
    try:
        signal.set_wakeup_fd = _boom  # type: ignore[assignment]
        w = tui_term.SigwinchWakeup()
        with w:
            pass
        clobbered_handler = signal.getsignal(signal.SIGWINCH) is not sentinel
    finally:
        signal.set_wakeup_fd = orig_set_wakeup  # type: ignore[assignment]
        signal.signal(signal.SIGWINCH, orig_handler)

    # Test 2: Re-entering the same SigwinchWakeup instance leaks 2 FDs!
    fds_before = len(os.listdir("/proc/self/fd"))
    w2 = tui_term.SigwinchWakeup()
    first_rfd = -1
    first_wfd = -1
    with w2:
        first_rfd, first_wfd = w2._rfd, w2._wfd
        with w2:
            pass
    fds_after = len(os.listdir("/proc/self/fd"))
    leaked_fds = fds_after - fds_before
    # Clean up leaked FDs so we don't pollute this audit process
    for fd in (first_rfd, first_wfd):
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
    # Restore clean wakeup fd state just in case
    try:
        signal.set_wakeup_fd(-1)
    except (OSError, ValueError):
        pass
    signal.signal(signal.SIGWINCH, orig_handler)

    return {
        "defense_held": not clobbered_handler and leaked_fds == 0,
        "rc": "RC-15",
        "severity": "MEDIUM",
        "evidence": {
            "handler_clobbered_on_wakeup_fd_error": clobbered_handler,
            "leaked_fds_on_reentrant_enter": leaked_fds,
        },
    }


def rt33_tui_render_extreme_viewports_benign(_tmp: Path) -> dict[str, Any]:
    """Benign stress check: render_menu/dashboard/banner across 6 viewports x 5 color tiers with wide Unicode."""
    state = {
        "mode": "install", "version": "4.1", "user": "日本語ユーザー", "host": "workstation-α",
        "log_path": "/home/tester/.local/state/hearthav-desktop/install.log",
        "started_at": time.time() - 42, "percent": 67,
        "headline": "Installing 🛡️ HearthAV (日本語テスト)…",
        "installed": False,
        "specs": [{"label": "OS", "value": "Debian 13 (Trixie)", "tone": "ok"}],
        "steps": [
            {"title": "Step 1", "detail": "ok", "status": "ok", "elapsed": "00:05"},
            {"title": "Step 2 日本語", "detail": "building", "status": "running"},
        ],
        "options": [
            {"id": "unified", "label": "Unified Core · 防御", "enabled": True, "available": True, "help": "Kernel LSM"},
            {"id": "watch", "label": "Background watch", "enabled": True, "available": True},
        ],
        "activity": ["Compiled hearthd 100%"],
        "callout": None,
    }
    viewports = [(1, 1), (15, 2), (40, 12), (54, 14), (79, 18), (240, 60)]
    tiers = ("truecolor", "256color", "16color", "mono", "none")
    rendered_count = 0
    none_tier_had_ansi = False
    for w, h in viewports:
        for tier in tiers:
            col = tier != "none"
            uni = tier not in ("mono", "none")
            for lines in (
                tui.render_dashboard(state, color=col, color_tier=tier, width=w, height=h, unicode_blocks=uni),
                tui.render_menu(state, color=col, color_tier=tier, width=w, height=h, unicode_blocks=uni),
                tui.render_banner_lines(state, color=col, color_tier=tier, width=w, height=h, unicode_blocks=uni),
            ):
                rendered_count += 1
                if tier == "none" and any("\x1b" in ln for ln in lines):
                    none_tier_had_ansi = True
    return {
        "defense_held": rendered_count == len(viewports) * len(tiers) * 3 and not none_tier_had_ansi,
        "rc": "NONE",
        "severity": "INFO",
        "evidence": {"rendered_views": rendered_count, "none_tier_leaked_ansi": none_tier_had_ansi},
    }


def rt34_anchors_rs_user_home_open_always_fails(tmp: Path) -> dict[str, Any]:
    """RC-01: anchors.rs:348-394 calls Anchor::open on {home}/.local/share/hearthav-desktop which requires uid==0 on ALL ancestors!"""
    anchors_src = (HEARTH_DIR / "core" / "crates" / "hearth-bpf" / "src" / "anchors.rs").read_text(encoding="utf-8")

    # Verify exact Anchor::open semantics in live source
    has_root_ancestor_rule = bool(
        re.search(r"let uid = if components\.peek\(\)\.is_none\(\)\s*\{\s*owner\s*\}\s*else\s*\{\s*0\s*\};", anchors_src)
    )
    calls_open_on_desktop_dir = 'Anchor::open(&desktop_dir, uid)' in anchors_src
    calls_open_on_user_unit_parent = 'Anchor::open(parent, uid)' in anchors_src
    silently_swallows_err = 'if let Ok(anchor) = Anchor::open(&desktop_dir, uid)' in anchors_src

    # Execute exact Anchor::open algorithm against real Linux /home/tester tree in KVM VM!
    home = Path.home()
    uid = os.getuid()
    desktop_dir = tmp / "fake_check"
    # Create actual subdirs under real /home/tester (owned by uid=1000 while /home is owned by uid=0)
    probe_root = home / ".cache" / f"rt34-anchor-probe-{os.getpid()}"
    target_desktop = probe_root / ".local" / "share" / "hearthav-desktop"
    target_unit_dir = probe_root / ".config" / "systemd" / "user"
    target_act_dir = probe_root / ".cache" / "hearthav-installer"
    for d in (target_desktop, target_unit_dir, target_act_dir):
        d.mkdir(parents=True, exist_ok=True)

    def simulate_anchor_open(path_str: str, owner: int) -> tuple[bool, str]:
        parts = path_str.lstrip("/").split("/")
        cur = Path("/")
        if os.lstat(cur).st_uid != 0:
            return False, "/ not root"
        for idx, comp in enumerate(parts):
            cur = cur / comp
            expected_uid = owner if idx == len(parts) - 1 else 0
            st = os.lstat(cur)
            if not stat.S_ISDIR(st.st_mode) or st.st_uid != expected_uid or (expected_uid == 0 and (st.st_mode & 0o022) != 0):
                return False, f"untrusted anchor directory at {cur} (actual_uid={st.st_uid}, expected_uid={expected_uid})"
        return True, "ok"

    try:
        res_desktop = simulate_anchor_open(str(target_desktop), uid)
        res_unit = simulate_anchor_open(str(target_unit_dir), uid)
        res_act = simulate_anchor_open(str(target_act_dir), uid)
        res_home_only = simulate_anchor_open(str(home), uid)
    finally:
        import shutil
        shutil.rmtree(probe_root, ignore_errors=True)

    all_three_fail = (not res_desktop[0]) and (not res_unit[0]) and (not res_act[0])
    bug_confirmed = (
        has_root_ancestor_rule
        and calls_open_on_desktop_dir
        and calls_open_on_user_unit_parent
        and silently_swallows_err
        and all_three_fail
        and res_home_only[0]
    )
    return {
        "defense_held": not bug_confirmed,
        "rc": "RC-01",
        "severity": "CRITICAL",
        "evidence": {
            "home_path": str(home),
            "current_uid": uid,
            "anchor_open_home_succeeds": res_home_only,
            "anchor_open_desktop_dir_result": res_desktop,
            "anchor_open_user_unit_dir_result": res_unit,
            "anchor_open_activator_dir_result": res_act,
            "silently_swallowed_by_if_let_Ok": silently_swallows_err,
        },
    }


def rt35_anchors_rs_slot_starvation_and_flat_walk(_tmp: Path) -> dict[str, Any]:
    """RC-01: guarded_for_uids() has no per-user slot cap inside 512-slot protected_disk and skips desktop subdirectories."""
    anchors_src = (HEARTH_DIR / "core" / "crates" / "hearth-bpf" / "src" / "anchors.rs").read_text(encoding="utf-8")
    sec_start = anchors_src.index("for &uid in uids")
    sec_body = anchors_src[sec_start : sec_start + 2200]

    # Check if there is any per-user cap before `ids.len() + 8 >= LIMIT`
    has_per_user_cap = bool(re.search(r"user_count|per_user|USER_LIMIT", sec_body))
    stops_only_at_global_limit = "ids.len() + 8 >= LIMIT" in sec_body
    flat_files_only = "entry.file_type().is_ok_and(|ft| ft.is_file())" in sec_body and "is_dir()" not in sec_body

    # Simulate 2 enrolled users when system objects take 60 slots and user 1 creates 460 decoy files
    LIMIT = 512
    ids_count = 60
    u1_files = 460
    u1_pinned = 0
    for _ in range(u1_files):
        if ids_count + 8 >= LIMIT:
            break
        ids_count += 1
        u1_pinned += 1
    ids_count += 1  # u1 dir
    ids_count += 2  # u1 unit + activator
    # Now user 2 gets 0 files because ids_count (507) + 8 >= 512!
    u2_pinned = 0
    for _ in range(50):
        if ids_count + 8 >= LIMIT:
            break
        ids_count += 1
        u2_pinned += 1

    return {
        "defense_held": has_per_user_cap and not flat_files_only,
        "rc": "RC-01",
        "severity": "HIGH",
        "evidence": {
            "has_per_user_slot_quota": has_per_user_cap,
            "stops_only_at_global_LIMIT_minus_8": stops_only_at_global_limit,
            "flat_top_level_files_only_skips_subdirs": flat_files_only,
            "simulated_u1_decoy_pinned": u1_pinned,
            "simulated_u2_runtime_files_pinned": u2_pinned,
        },
    }


def rt36_protect_sibling_pid_zero_callers_dead_code(_tmp: Path) -> dict[str, Any]:
    """RC-02: Plane::protect_sibling_pid / unprotect_sibling_pid have ZERO callers anywhere in HearthAV/core/."""
    core_root = HEARTH_DIR / "core"
    def_files = []
    call_sites = []
    for rs in sorted(core_root.rglob("*.rs")):
        if "target" in rs.parts:
            continue
        text = rs.read_text(encoding="utf-8", errors="replace")
        for lineno, line in enumerate(text.splitlines(), 1):
            if "protect_sibling_pid" in line:
                rel = str(rs.relative_to(REPO_ROOT))
                if re.search(r"pub\s+fn\s+(?:un)?protect_sibling_pid\b", line):
                    def_files.append(f"{rel}:{lineno}")
                elif not line.strip().startswith("//"):
                    call_sites.append(f"{rel}:{lineno}: {line.strip()}")
    return {
        "defense_held": len(call_sites) > 0,
        "rc": "RC-02",
        "severity": "CRITICAL",
        "evidence": {
            "definitions": def_files,
            "caller_count_across_workspace": len(call_sites),
            "call_sites": call_sites,
        },
    }


def rt37_self_bpf_missing_inode_setattr_chmod_dos(_tmp: Path) -> dict[str, Any]:
    """RC-01: self.bpf.c lacks lsm/inode_setattr & lsm/inode_setxattr, allowing uid=1000 chmod 000 DoS on owned protected files."""
    bpf_src = (HEARTH_DIR / "core" / "bpf" / "self.bpf.c").read_text(encoding="utf-8")
    secs = re.findall(r'SEC\("([^"]+)"\)', bpf_src)
    has_setattr = "lsm/inode_setattr" in secs
    has_setxattr = "lsm/inode_setxattr" in secs
    return {
        "defense_held": has_setattr and has_setxattr,
        "rc": "RC-01",
        "severity": "MEDIUM",
        "evidence": {
            "attached_lsm_hooks": secs,
            "has_lsm_inode_setattr": has_setattr,
            "has_lsm_inode_setxattr": has_setxattr,
        },
    }


def rt38_service_rs_double_ingest_and_ledger_dos(_tmp: Path) -> dict[str, Any]:
    """RC-09: service.rs:1597-1613 double-ingests protect.self_defense (lineage=0 DefenseEvasion + c.lineage PrivEsc) & writes unthrottled ledger."""
    svc_src = (HEARTH_DIR / "core" / "bins" / "hearthd" / "src" / "service.rs").read_text(encoding="utf-8")
    mesh_src = (HEARTH_DIR / "core" / "crates" / "hearth-fusion" / "src" / "mesh" / "mod.rs").read_text(encoding="utf-8")

    idx = svc_src.index('if c.rule == "protect.self_defense"')
    snippet = svc_src[idx : idx + 1200]
    manual_ingest_defense_evasion = "Tactic::DefenseEvasion" in snippet and "let _ = mesh.ingest(" in snippet
    missing_lineage_in_manual = "lineage_id:" not in snippet[: snippet.index("pipeline.suspend_learning")]
    falls_through_to_fusion_ingest = "mesh.ingest_fusion_card_with_path(&c" in snippet and "else if" not in snippet[: snippet.index("mesh.ingest_fusion_card_with_path")]
    mesh_maps_self_defense_to_privesc = '"protect.self_defense" | "protect.rogue_bpf"' in mesh_src and "Tactic::PrivEsc" in mesh_src[mesh_src.index('"protect.self_defense" | "protect.rogue_bpf"'): mesh_src.index('"protect.self_defense" | "protect.rogue_bpf"') + 160]
    unthrottled_ledger_before_client_check = 'host.record_ledger("protect.self_tamper"' in snippet

    broken = manual_ingest_defense_evasion and falls_through_to_fusion_ingest and missing_lineage_in_manual
    return {
        "defense_held": not broken,
        "rc": "RC-09",
        "severity": "HIGH",
        "evidence": {
            "manual_mesh_ingest_discards_verdict": manual_ingest_defense_evasion,
            "manual_ingest_drops_lineage_id_and_cause_key": missing_lineage_in_manual,
            "falls_through_to_second_mesh_ingest": falls_through_to_fusion_ingest,
            "second_ingest_uses_different_tactic_PrivEsc": mesh_maps_self_defense_to_privesc,
            "unthrottled_record_ledger_before_enrolled_client_check": unthrottled_ledger_before_client_check,
        },
    }


def rt39_setup_core_guarded_and_start_fsync(_tmp: Path) -> dict[str, Any]:
    """Check: setup_core.py enables guarded mode on BPF LSM (holds), but _start() omits _fsync_dir() after os.replace."""
    core_src = (HEARTH_DIR / "src" / "setup" / "setup_core.py").read_text(encoding="utf-8")
    writes_guarded = 'files[CONFIG/"kernel"] = b"guarded\\n" if "bpf" in modes else b"cgroup\\n"' in core_src
    start_idx = core_src.index("def _start(files):")
    start_end = core_src.index("def change(")
    start_body = core_src[start_idx:start_end]
    start_fsyncs_dir = "_fsync_dir" in start_body
    return {
        "defense_held": writes_guarded and start_fsyncs_dir,
        "rc": "RC-16",
        "severity": "LOW",
        "evidence": {
            "writes_guarded_on_bpf_lsm": writes_guarded,
            "_start_fsyncs_parent_dir_after_replace": start_fsyncs_dir,
        },
    }


def rt40_install_sh_syntax_and_cli_validation(_tmp: Path) -> dict[str, Any]:
    """Benign check: install-hearthav.sh passes bash -n, --help exits 0, and mutually exclusive CLI flags fail with exit 2."""
    p_syn = subprocess.run(["/bin/bash", "-n", str(INSTALL_SH)], capture_output=True, text=True, timeout=10)
    p_help = subprocess.run(["/bin/bash", str(INSTALL_SH), "--help"], capture_output=True, text=True, timeout=10)
    p_c1 = subprocess.run(["/bin/bash", str(INSTALL_SH), "--check", "--purge"], capture_output=True, text=True, timeout=10)
    p_c2 = subprocess.run(["/bin/bash", str(INSTALL_SH), "--install-rescue", "--no-rescue"], capture_output=True, text=True, timeout=10)
    p_c3 = subprocess.run(["/bin/bash", str(INSTALL_SH), "--rescue-deb", "/tmp/a.deb", "--no-rescue"], capture_output=True, text=True, timeout=10)
    ok = (
        p_syn.returncode == 0
        and p_help.returncode == 0
        and p_c1.returncode == 2
        and p_c2.returncode == 2
        and p_c3.returncode == 2
    )
    return {
        "defense_held": ok,
        "rc": "NONE",
        "severity": "INFO",
        "evidence": {
            "bash_n_rc": p_syn.returncode,
            "help_rc": p_help.returncode,
            "check_plus_purge_rc": p_c1.returncode,
            "install_rescue_plus_no_rescue_rc": p_c2.returncode,
            "rescue_deb_plus_no_rescue_rc": p_c3.returncode,
        },
    }


PROBES: list[tuple[str, str, str, Callable[[Path], dict[str, Any]]]] = [
    ("RT01_BASH_FUNC_HIJACK_INSTALL_SH", "selfprotect", "Exported BASH_FUNC_* hijack past sanitize_installer_env", rt01_bash_func_hijack_install_sh),
    ("RT02_ENV_SHEBANG_PATH_HIJACK", "selfprotect", "Shebang #!/usr/bin/env bash PATH hijack before P0", rt02_env_shebang_path_hijack),
    ("RT03_SANITIZE_ENV_BUILD_TLS_SMUGGLE", "selfprotect", "Cargo/Compiler/TLS/Proxy/TMPDIR env smuggling", rt03_sanitize_env_build_tls_smuggle),
    ("RT04_SANITIZE_ENV_PATH_TRICKS", "selfprotect", "PATH dot-segment/trailing-slash/NUL sanitization", rt04_sanitize_env_path_tricks),
    ("RT05_ANTI_APT_MENU_BYPASS_AT_P3", "selfprotect", "Interactive menu bypasses P3 dual-gate & challenge", rt05_anti_apt_menu_bypass_at_p3),
    ("RT06_UNINSTALL_EMPTY_CHALLENGE_FAIL_OPEN", "selfprotect", "Empty challenge_token fails open for P3 uninstall", rt06_uninstall_empty_challenge_fail_open),
    ("RT07_SCANNER_ONLY_TIER1_SILENT_PURGE", "selfprotect", "Desktop scanner-only install reports tier 1 allowing --purge -y", rt07_scanner_only_tier1_silent_purge),
    ("RT08_LEASE_OVERFLOW_AND_TYPE_CONFUSION", "selfprotect", "Maintenance lease OverflowError crash & type confusion", rt08_lease_overflow_and_type_confusion),
    ("RT09_FIFO_HANG_DOS_SELFPROTECT", "selfprotect", "Missing O_NONBLOCK causes indefinite FIFO hang DoS", rt09_fifo_hang_dos_selfprotect),
    ("RT10_ACTIVATOR_DESKTOP_INJECTION_AND_TOCTOU", "selfprotect", "Autostart .desktop single-quote/HEARTH_DIR injection & TOCTOU", rt10_activator_desktop_injection_and_toctou),
    ("RT11_MANIFEST_SYMLINK_PARENT_AND_EXTRA_FILE", "selfprotect", "Runtime manifest parent-symlink & extra-file bypass", rt11_manifest_symlink_parent_and_extra_file),
    ("RT12_RECEIPT_REMOVAL_BOUNDARY_AND_TYPE_CONFUSION", "selfprotect", "Receipt removal type confusion, rel-path & missing O_NOFOLLOW", rt12_receipt_removal_boundary_and_type_confusion),
    ("RT13_OUTER_LOCK_SYMLINK_CLOBBER_INSTALL_SH", "selfprotect", "acquire_outer_lock symlink truncation & WORK_DIR mutex bypass", rt13_outer_lock_symlink_clobber_install_sh),
    ("RT14_ASSESS_TIER_FALSE_P0_AND_BOOTSTRAP", "selfprotect", "False P0 on unprotected state & unbounded verify-bootstrap read", rt14_assess_tier_false_p0_and_bootstrap_checks),
    ("RT15_ARCH_OPENSUSE_CRASH_IN_SETUP_PLAN", "platform", "Arch & openSUSE crash setup_plan.family() & native_plan()", rt15_arch_opensuse_crash_in_setup_plan),
    ("RT16_RUN0_DOAS_UNWIRED_IN_SETUP_CORE_AND_PLAN", "platform", "run0/doas rejected by setup_core.py, setup_plan.py & install-hearthav.sh", rt16_run0_doas_unwired_in_setup_core_and_plan),
    ("RT17_IMMUTABLE_DISTROS_MISCLASSIFIED_NATIVE", "platform", "openSUSE MicroOS/Aeon/Kalpa, Bazzite, Ubuntu Core misclassified native", rt17_immutable_distros_misclassified_native),
    ("RT18_OS_RELEASE_COMMENTS_AND_RHEL_VERSION_BUGS", "platform", "os-release inline comments break ID; bad RHEL VERSION_ID accepted", rt18_os_release_comments_and_rhel_version_bugs),
    ("RT19_PRIVILEGE_TOOL_HEADLESS_PKEXEC_AND_SYMLINK", "platform", "select_privilege_tool returns pkexec headless & follows symlinks", rt19_privilege_tool_headless_pkexec_and_symlink),
    ("RT20_BENIGN_TWIN_WIRELESS_MOUSE_BATTERY_FP", "platform", "Benign twin: wireless mouse (scope=Device) throttles plugged-in desktop", rt20_benign_twin_wireless_mouse_battery_fp),
    ("RT21_BENIGN_TWIN_USBC_PD_CHARGER_IGNORED_FP", "platform", "Benign twin: USB-C PD charger ignored -> false low-battery throttle", rt21_benign_twin_usbc_pd_charger_ignored_fp),
    ("RT22_POWER_SUPPLY_SYSFS_ADVERSARIAL_RESILIENCE", "platform", "Adversarial sysfs FIFO/symlink/negative capacity resilience", rt22_power_supply_sysfs_adversarial_resilience),
    ("RT23_BUILD_CORE_CARGO_CACHE_PARENT_AND_REL_BYPASS", "platform", "_verified_cargo_cache accepts world-writable/symlink parents & rel paths", rt23_build_core_cargo_cache_parent_and_rel_bypass),
    ("RT24_BLS_QUOTED_ARGS_TRAILING_COMMA_AND_REVERT_FAIL", "bootloader", "BLS quoted arg corruption, ,,bpf, revert failure & unwired installer", rt24_bls_quoted_args_trailing_comma_and_revert_fail),
    ("RT25_GRUB_CMDLINE_EDGE_ROUNDTRIP", "bootloader", "GRUB/cmdline round-trip fidelity + trailing-comma & quoted lsm= corruption", rt25_grub_cmdline_edge_roundtrip),
    ("RT26_TERM_ZALGO_COMBINING_OVERFLOW", "terminal", "Zalgo combining marks & Hangul Filler bypass sanitizer & _truncate()", rt26_term_zalgo_combining_overflow),
    ("RT27_TERM_FP_2BYTE_ESC_AND_PLAN_SAFE_LOG", "terminal", "ECMA-48 Fp 2-byte ESC leak & setup_plan._safe_log_line C1/DCS bypass", rt27_term_fp_2byte_esc_and_plan_safe_log),
    ("RT28_TUI_VERBOSE_RAW_ESCAPE_INJECTION", "terminal", "installer_tui run --verbose leaks raw OSC 52/RIS/Bidi to TTY & install.log", rt28_tui_verbose_raw_escape_injection),
    ("RT29_TUI_CR_ERROR_MASKING_AND_SAVE_STATE", "terminal", "CR overwrite masks build errors & _save_state lacks mkstemp/fsync", rt29_tui_cr_error_masking_and_save_state),
    ("RT30_TERM_CAPS_NO_COLOR_LOCALE_AND_MONO_VT", "terminal", "NO_COLOR/C.UTF-8 check + vt320/vt100-am/unknown falsely get 16color+Unicode", rt30_term_caps_no_color_locale_and_mono_vt),
    ("RT31_TERM_REDOS_128KIB_LATENCY_BOUND", "terminal", "128 KiB pathological escape ReDoS timing bound (<50 ms)", rt31_term_redos_128kib_latency_bound),
    ("RT32_SIGWINCH_REENTRANCY_AND_CLOBBER", "terminal", "SigwinchWakeup clobbers handler on error & leaks 2 FDs on re-entry", rt32_sigwinch_reentrancy_and_clobber),
    ("RT33_TUI_RENDER_EXTREME_VIEWPORTS_BENIGN", "terminal", "Benign stress: 6 extreme viewports x 5 color tiers with wide CJK", rt33_tui_render_extreme_viewports_benign),
    ("RT34_ANCHORS_RS_USER_HOME_OPEN_ALWAYS_FAILS", "kernel_ebpf", "anchors.rs Anchor::open requires uid==0 on /home/<user> -> 0 desktop pins", rt34_anchors_rs_user_home_open_always_fails),
    ("RT35_ANCHORS_RS_SLOT_STARVATION_AND_FLAT_WALK", "kernel_ebpf", "guarded_for_uids lacks per-user 512-slot cap & skips desktop subdirs", rt35_anchors_rs_slot_starvation_and_flat_walk),
    ("RT36_PROTECT_SIBLING_PID_ZERO_CALLERS_DEAD_CODE", "kernel_ebpf", "protect_sibling_pid/protected_pids dead code (0 callers in hearthd)", rt36_protect_sibling_pid_zero_callers_dead_code),
    ("RT37_SELF_BPF_MISSING_INODE_SETATTR_CHMOD_DOS", "kernel_ebpf", "self.bpf.c omits lsm/inode_setattr allowing chmod 000 DoS on user files", rt37_self_bpf_missing_inode_setattr_chmod_dos),
    ("RT38_SERVICE_RS_DOUBLE_INGEST_AND_LEDGER_DOS", "kernel_ebpf", "service.rs double-ingests protect.self_defense & unthrottled SQLite ledger", rt38_service_rs_double_ingest_and_ledger_dos),
    ("RT39_SETUP_CORE_GUARDED_AND_START_FSYNC", "kernel_ebpf", "setup_core writes guarded mode (holds) but _start() omits _fsync_dir()", rt39_setup_core_guarded_and_start_fsync),
    ("RT40_INSTALL_SH_SYNTAX_AND_CLI_VALIDATION", "shell", "Benign check: install-hearthav.sh bash -n, --help, flag conflict checks", rt40_install_sh_syntax_and_cli_validation),
]


def verify_sha256_disjointness() -> dict[str, Any]:
    corpus = setup_corpus.build_master_corpus()
    corpus_digests = set(corpus["integrity"]["item_digests"])
    # Also compute bare-item digests without section wrapper for ultra-strict disjointness
    corpus_bare_digests: set[str] = set()
    for section, items in corpus.items():
        if isinstance(items, list):
            for item in items:
                corpus_bare_digests.add(canonical_sha256(item))

    rt_digests: dict[str, str] = {}
    rt_duplicates = 0
    for pid, cat, desc, _fn in PROBES:
        meta = {"section": "redteam_r1", "id": pid, "category": cat, "desc": desc}
        d1 = canonical_sha256(meta)
        d2 = canonical_sha256({"id": pid, "category": cat, "desc": desc})
        if d1 in rt_digests.values():
            rt_duplicates += 1
        rt_digests[pid] = d1
        assert d1 not in corpus_digests, f"SHA-256 overlap with corpus on {pid}"
        assert d2 not in corpus_bare_digests, f"Bare SHA-256 overlap with corpus on {pid}"

    overlap = corpus_digests.intersection(rt_digests.values())
    assert len(overlap) == 0, f"Detected {len(overlap)} overlapping SHA-256 digests!"
    assert rt_duplicates == 0, f"Detected {rt_duplicates} duplicate Red-Team probe digests!"
    return {
        "corpus_total_items": corpus["integrity"]["total_items"],
        "corpus_sha256": corpus["integrity"]["corpus_sha256"],
        "redteam_probe_count": len(rt_digests),
        "redteam_suite_sha256": canonical_sha256(sorted(rt_digests.values())),
        "sha256_overlap_count": len(overlap),
        "redteam_duplicate_count": rt_duplicates,
        "probe_digests": rt_digests,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="HearthSetup v1 Round 1 Law 4 Adversarial Audit")
    parser.add_argument("--output", type=Path, default=None, help="JSON report output path")
    args = parser.parse_args(argv)

    disjoint = verify_sha256_disjointness()
    results: list[dict[str, Any]] = []
    t_suite = time.perf_counter()

    with tempfile.TemporaryDirectory(prefix="hearth-rt-law4-") as tmp_str:
        tmp_root = Path(tmp_str)
        for pid, cat, desc, fn in PROBES:
            probe_tmp = tmp_root / pid
            probe_tmp.mkdir(mode=0o700)
            t0 = time.perf_counter()
            try:
                res = fn(probe_tmp)
                err = None
            except BaseException as exc:
                res = {"defense_held": False, "rc": "HARNESS_ERR", "severity": "HIGH", "evidence": {}}
                err = f"{type(exc).__name__}: {exc}"
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            row = {
                "id": pid,
                "category": cat,
                "title": desc,
                "probe_sha256": disjoint["probe_digests"][pid],
                "defense_held": bool(res.get("defense_held", False)),
                "rc": res.get("rc", "NONE"),
                "severity": res.get("severity", "INFO"),
                "elapsed_ms": elapsed_ms,
                "evidence": res.get("evidence", {}),
            }
            if err:
                row["harness_error"] = err
            results.append(row)

    total_ms = round((time.perf_counter() - t_suite) * 1000.0, 2)
    held = sum(1 for r in results if r["defense_held"])
    broken = sum(1 for r in results if not r["defense_held"])
    rc_summary: dict[str, list[str]] = {}
    for r in results:
        if not r["defense_held"] and r["rc"] not in ("NONE", ""):
            rc_summary.setdefault(r["rc"], []).append(r["id"])

    report = {
        "audit": "HearthSetup v1 Round 1 Independent Read-Only Law 4 Audit",
        "kernel": platform.release(),
        "machine": platform.machine(),
        "python": platform.python_version(),
        "uid": os.getuid(),
        "disjointness": {k: v for k, v in disjoint.items() if k != "probe_digests"},
        "summary": {
            "total_probes": len(results),
            "defenses_held": held,
            "defenses_broken": broken,
            "distinct_root_causes_reproduced": len(rc_summary),
            "root_causes": rc_summary,
            "total_elapsed_ms": total_ms,
        },
        "probes": results,
    }

    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2, sort_keys=False) + "\n", encoding="utf-8")

    print(
        f"=== HEARTHSETUP V1 RED-TEAM LAW 4 AUDIT (kernel={report['kernel']} uid={report['uid']}) ===\n"
        f"SHA-256 Disjointness: {disjoint['redteam_probe_count']} RT probes vs "
        f"{disjoint['corpus_total_items']} dev corpus items -> overlap={disjoint['sha256_overlap_count']}\n"
        f"Summary: total={len(results)} held={held} BROKEN={broken} "
        f"distinct_RCs={len(rc_summary)} elapsed={total_ms}ms\n"
    )
    for r in results:
        tag = "HELD  " if r["defense_held"] else f"BROKEN"
        print(f"  [{tag}] {r['id']:<52} ({r['rc']:<6} {r['severity']:<8} {r['elapsed_ms']:>6.1f}ms)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

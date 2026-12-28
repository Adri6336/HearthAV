#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Hardware-isolated QEMU/KVM test runner for HearthAV and HearthShell.

Provides both an importable API (`ensure_image`, `run_in_vm`) and a CLI
(`build`, `smoke`, `exec`) that execute commands inside an ephemeral,
air-gapped (`-nic none`) Linux KVM guest running as unprivileged `tester`
(uid=1000, gid=1000) with zero host filesystem leakage and zero host sudo.
"""

from __future__ import annotations

import argparse
import fnmatch
import io
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any, Sequence

IMAGE_TAG = "hearthav-kvm-testvm:v1"
VM_LAB_DIR = Path(__file__).resolve().parent
DEFAULT_REPO_ROOT = VM_LAB_DIR.parents[3]
DEFAULT_PACK_ROOTS: tuple[str, ...] = (
    "HearthAV",
    "install-hearthav.sh",
    "research/hearthshell_v3",
    "research/hearthshell_v4",
    "research/scanner_v5",
    "research/immune_ml_v2",
    "research/memory_inspector_v1",
    "research/hearthwall_v2",
    "research/hearthmesh_v1",
    "research/hearthsetup_v1",
    "research/personalization",
    "research/quiet_shield_v1",
    "research/silent_silicon_v1",
    "research/process_inspector_v1",
    "research/offline_rescue_v2",
    "research/hearthprobe_deep_v1",
    "research/hearthmesh_v2",
    "research/luna_tui_installer_v1",
    "research/installer_durability_v1",
    "research/auditing-methods",
    "research/hearthscale_v1",
)

_EXCLUDED_DIR_NAMES = frozenset({
    ".git",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".tox",
    "node_modules",
})
_EXCLUDED_DIR_GLOBS: tuple[str, ...] = ("dist*", "hearthshell-build.*")
_EXCLUDED_FILE_GLOBS: tuple[str, ...] = (
    "*.deb",
    "*.tar.gz",
    "*.tgz",
    "*.pyc",
    "*.pyo",
    "*.iso",
    "*.qcow2",
    "*.ext4",
)

_META_RE = re.compile(r"^===VM_META kernel=(\S+) landlock_abi=(-?\d+)===$", re.MULTILINE)
_START_MARKER = "===VM_JOB_START==="
_END_RE = re.compile(r"^===VM_JOB_END rc=(-?\d+)===$", re.MULTILINE)


def _check_kvm_device() -> None:
    """Fail closed if host /dev/kvm is missing or inaccessible."""
    kvm = Path("/dev/kvm")
    if not kvm.exists():
        raise RuntimeError("/dev/kvm does not exist on host; hardware KVM isolation is required")
    if not os.access(kvm, os.R_OK | os.W_OK):
        raise RuntimeError(
            "/dev/kvm is not readable/writable by current user; refusing software emulation fallback"
        )


def _docker_image_exists(image_tag: str) -> bool:
    proc = subprocess.run(
        ["docker", "image", "inspect", image_tag],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    return proc.returncode == 0


def ensure_image(rebuild: bool = False, *, image_tag: str = IMAGE_TAG) -> str:
    """Build the reusable KVM test VM Docker image if missing or when rebuild=True."""
    if not rebuild and _docker_image_exists(image_tag):
        return image_tag

    dockerfile = VM_LAB_DIR / "Dockerfile"
    if not dockerfile.is_file():
        raise FileNotFoundError(f"VM lab Dockerfile not found: {dockerfile}")

    cmd = ["docker", "build"]
    if rebuild:
        cmd.append("--no-cache")
    cmd.extend(["-t", image_tag, str(VM_LAB_DIR)])

    proc = subprocess.run(cmd, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"docker build failed for {image_tag} with exit code {proc.returncode}")
    return image_tag


def _should_skip_dir(rel_parts: tuple[str, ...], dir_name: str) -> bool:
    if dir_name in _EXCLUDED_DIR_NAMES:
        return True
    if any(fnmatch.fnmatch(dir_name, pat) for pat in _EXCLUDED_DIR_GLOBS):
        return True
    # Exclude Rust cargo build artifacts under HearthAV/core/target
    if rel_parts == ("HearthAV", "core") and dir_name == "target":
        return True
    return False


def _should_skip_file(file_name: str) -> bool:
    return any(fnmatch.fnmatch(file_name, pat) for pat in _EXCLUDED_FILE_GLOBS)


def _validate_rel_arcname(rel_path: str) -> str:
    norm = Path(rel_path)
    if norm.is_absolute() or ".." in norm.parts or not norm.parts:
        raise ValueError(f"Unsafe extra_files path rejected: {rel_path!r}")
    return norm.as_posix()


def _add_tar_bytes(tf: tarfile.TarFile, arcname: str, data: bytes, mode: int = 0o644) -> None:
    info = tarfile.TarInfo(name=arcname)
    info.size = len(data)
    info.mode = mode
    info.uid = 1000
    info.gid = 1000
    info.uname = "tester"
    info.gname = "tester"
    info.mtime = 0
    tf.addfile(info, io.BytesIO(data))


def pack_payload_tar(
    repo_root: Path,
    tar_path: Path,
    job_script: str,
    *,
    extra_files: dict[str, bytes | str] | None = None,
    pack_roots: tuple[str, ...] = DEFAULT_PACK_ROOTS,
) -> dict[str, int]:
    """Pack repository subtrees, `.vm_job.sh`, and optional extra files into a tar archive.

    Symlinks resolving outside `repo_root` and build/git artifacts are excluded so no
    unintended host state ever enters the guest payload image.
    """
    repo_resolved = repo_root.resolve()
    files_packed = 0
    bytes_packed = 0

    with tarfile.open(tar_path, mode="w", format=tarfile.PAX_FORMAT) as tf:
        for root_name in pack_roots:
            root_dir = repo_resolved / root_name
            if root_dir.is_file() and not root_dir.is_symlink():
                st = root_dir.stat()
                arcname = root_dir.relative_to(repo_resolved).as_posix()
                info = tf.gettarinfo(str(root_dir), arcname=arcname)
                info.uid = 1000
                info.gid = 1000
                info.uname = "tester"
                info.gname = "tester"
                info.mode = st.st_mode & 0o777
                with root_dir.open("rb") as fh:
                    tf.addfile(info, fh)
                files_packed += 1
                bytes_packed += st.st_size
                continue
            if not root_dir.is_dir():
                continue
            for dirpath, dirnames, filenames in os.walk(root_dir, topdown=True, followlinks=False):
                cur_dir = Path(dirpath)
                rel_dir = cur_dir.relative_to(repo_resolved)
                dirnames[:] = sorted(
                    d for d in dirnames if not _should_skip_dir(rel_dir.parts, d)
                )
                for fname in sorted(filenames):
                    if _should_skip_file(fname):
                        continue
                    fpath = cur_dir / fname
                    arcname = (rel_dir / fname).as_posix()
                    if fpath.is_symlink():
                        try:
                            target_resolved = fpath.resolve(strict=True)
                        except OSError:
                            continue
                        if not target_resolved.is_relative_to(repo_resolved):
                            continue
                        info = tarfile.TarInfo(name=arcname)
                        info.type = tarfile.SYMTYPE
                        info.linkname = os.readlink(fpath)
                        info.uid = 1000
                        info.gid = 1000
                        info.uname = "tester"
                        info.gname = "tester"
                        tf.addfile(info)
                        files_packed += 1
                        continue
                    if not fpath.is_file():
                        continue
                    st = fpath.stat()
                    info = tf.gettarinfo(str(fpath), arcname=arcname)
                    info.uid = 1000
                    info.gid = 1000
                    info.uname = "tester"
                    info.gname = "tester"
                    info.mode = st.st_mode & 0o777
                    with fpath.open("rb") as fh:
                        tf.addfile(info, fh)
                    files_packed += 1
                    bytes_packed += st.st_size

        if extra_files:
            for rel_key, content in sorted(extra_files.items()):
                arcname = _validate_rel_arcname(rel_key)
                raw = content.encode("utf-8") if isinstance(content, str) else bytes(content)
                mode = 0o755 if arcname.endswith(".sh") else 0o644
                _add_tar_bytes(tf, arcname, raw, mode=mode)
                files_packed += 1
                bytes_packed += len(raw)

        script_bytes = job_script.replace("\r\n", "\n").encode("utf-8")
        _add_tar_bytes(tf, ".vm_job.sh", script_bytes, mode=0o755)
        files_packed += 1
        bytes_packed += len(script_bytes)

    return {"files_packed": files_packed, "bytes_packed": bytes_packed}


def _build_job_script(command: str | Sequence[str]) -> str:
    if isinstance(command, str):
        body = command.strip("\n")
    else:
        body = " ".join(shlex.quote(str(arg)) for arg in command)
    return f"#!/usr/bin/env bash\n{body}\n"


def _parse_serial_output(raw_stdout: str) -> dict[str, Any]:
    text = raw_stdout.replace("\r\n", "\n").replace("\r", "\n")

    guest_kernel = ""
    landlock_abi = 0
    meta_match = _META_RE.search(text)
    if meta_match:
        guest_kernel = meta_match.group(1)
        landlock_abi = int(meta_match.group(2))

    end_matches = list(_END_RE.finditer(text))
    marker_rc: int | None = None
    saw_end_marker = False
    if end_matches:
        saw_end_marker = True
        marker_rc = int(end_matches[-1].group(1))

    start_idx = text.find(_START_MARKER)
    if start_idx != -1:
        after_start = start_idx + len(_START_MARKER)
        if after_start < len(text) and text[after_start] == "\n":
            after_start += 1
        if end_matches and end_matches[-1].start() >= after_start:
            job_stdout = text[after_start : end_matches[-1].start()]
        else:
            job_stdout = text[after_start:]
    else:
        job_stdout = text

    return {
        "guest_kernel": guest_kernel,
        "landlock_abi": landlock_abi,
        "job_stdout": job_stdout,
        "marker_rc": marker_rc,
        "saw_end_marker": saw_end_marker,
        "raw_console": text,
    }


def _collect_extracted_outputs(extracted_root: Path, output_dir: Path | None) -> tuple[list[str], int | None]:
    """Safely enumerate and optionally copy regular files from extracted `/out` volume."""
    output_files: list[str] = []
    file_rc: int | None = None
    if not extracted_root.is_dir():
        return output_files, file_rc

    root_resolved = extracted_root.resolve()
    dest_resolved: Path | None = None
    if output_dir is not None:
        output_dir.mkdir(parents=True, exist_ok=True)
        dest_resolved = output_dir.resolve()

    for dirpath, dirnames, filenames in os.walk(root_resolved, topdown=True, followlinks=False):
        cur = Path(dirpath)
        dirnames[:] = sorted(d for d in dirnames if not (cur / d).is_symlink())
        for fname in sorted(filenames):
            src = cur / fname
            if src.is_symlink() or not src.is_file():
                continue
            try:
                src_resolved = src.resolve(strict=True)
            except OSError:
                continue
            if not src_resolved.is_relative_to(root_resolved):
                continue
            rel = src_resolved.relative_to(root_resolved)
            rel_posix = rel.as_posix()

            if rel_posix == "exit_code":
                try:
                    raw_rc = src_resolved.read_text(encoding="utf-8", errors="replace").strip()
                    if raw_rc:
                        file_rc = int(raw_rc.splitlines()[0].strip())
                except (OSError, ValueError):
                    pass

            if dest_resolved is not None:
                dst = (dest_resolved / rel).resolve()
                if not dst.is_relative_to(dest_resolved):
                    continue
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src_resolved, dst)

            output_files.append(rel_posix)

    output_files.sort()
    return output_files, file_rc


def run_in_vm(
    repo_root: str | Path,
    command: str | Sequence[str],
    *,
    timeout_s: int | float = 240,
    memory_mb: int = 2048,
    cpus: int = 2,
    output_dir: str | Path | None = None,
    extra_files: dict[str, bytes | str] | None = None,
    image_tag: str = IMAGE_TAG,
    auto_build: bool = True,
    out_mb: int = 32,
    pack_roots: tuple[str, ...] = DEFAULT_PACK_ROOTS,
) -> dict[str, Any]:
    """Execute a command inside an ephemeral, air-gapped hardware KVM guest VM.

    Returns a dictionary containing:
        ok, exit_code, elapsed_s, guest_kernel, landlock_abi, stdout, stderr, output_files
    """
    _check_kvm_device()
    if auto_build:
        ensure_image(rebuild=False, image_tag=image_tag)

    repo_path = Path(repo_root).resolve()
    out_path = Path(output_dir).resolve() if output_dir is not None else None
    job_script = _build_job_script(command)

    tmpdir = Path(tempfile.mkdtemp(prefix="hearthav_vm_"))
    container_name = f"hearthav-vm-{uuid.uuid4().hex[:12]}"
    t0 = time.monotonic()

    try:
        (tmpdir / "extracted_out").mkdir(mode=0o755, exist_ok=True)
        payload_tar = tmpdir / "payload.tar"
        pack_payload_tar(
            repo_path,
            payload_tar,
            job_script,
            extra_files=extra_files,
            pack_roots=pack_roots,
        )

        docker_cmd = [
            "docker",
            "run",
            "--rm",
            "--name",
            container_name,
            "--device",
            "/dev/kvm",
            "--network",
            "none",
            "--cap-drop",
            "ALL",
            "--cap-add",
            "CHOWN",
            "--cap-add",
            "FOWNER",
            "--cap-add",
            "DAC_OVERRIDE",
            "--security-opt",
            "no-new-privileges:true",
            "-e",
            f"VM_MEMORY_MB={int(memory_mb)}",
            "-e",
            f"VM_CPUS={int(cpus)}",
            "-e",
            f"VM_OUT_MB={int(out_mb)}",
            "-e",
            f"HOST_UID={os.getuid()}",
            "-e",
            f"HOST_GID={os.getgid()}",
            "-v",
            f"{tmpdir}:/work:rw",
            image_tag,
        ]

        timed_out = False
        qemu_rc = -1
        raw_stdout = ""
        raw_stderr = ""
        try:
            proc = subprocess.run(
                docker_cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                errors="replace",
                timeout=float(timeout_s),
                check=False,
            )
            qemu_rc = proc.returncode
            raw_stdout = proc.stdout or ""
            raw_stderr = proc.stderr or ""
        except subprocess.TimeoutExpired as exc:
            timed_out = True
            raw_stdout = (
                exc.stdout.decode("utf-8", errors="replace")
                if isinstance(exc.stdout, bytes)
                else (exc.stdout or "")
            )
            raw_stderr = (
                exc.stderr.decode("utf-8", errors="replace")
                if isinstance(exc.stderr, bytes)
                else (exc.stderr or "")
            )
            subprocess.run(
                ["docker", "rm", "-f", container_name],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
            raw_stderr = (raw_stderr + f"\nVM timed out after {timeout_s}s\n").lstrip("\n")

        elapsed_s = round(time.monotonic() - t0, 3)
        parsed = _parse_serial_output(raw_stdout)
        output_files, file_rc = _collect_extracted_outputs(tmpdir / "extracted_out", out_path)

        if timed_out:
            exit_code = 124
        elif file_rc is not None:
            exit_code = file_rc
        elif parsed["marker_rc"] is not None:
            exit_code = parsed["marker_rc"]
        else:
            exit_code = qemu_rc if qemu_rc != 0 else 125

        ok = (
            not timed_out
            and qemu_rc == 0
            and parsed["saw_end_marker"]
            and exit_code == 0
        )

        return {
            "ok": ok,
            "exit_code": exit_code,
            "elapsed_s": elapsed_s,
            "guest_kernel": parsed["guest_kernel"],
            "landlock_abi": parsed["landlock_abi"],
            "stdout": parsed["job_stdout"],
            "stderr": raw_stderr,
            "output_files": output_files,
        }
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def _cli_build(args: argparse.Namespace) -> int:
    tag = ensure_image(rebuild=bool(args.rebuild), image_tag=args.image)
    print(f"Image ready: {tag}")
    return 0


def _cli_exec(args: argparse.Namespace) -> int:
    result = run_in_vm(
        repo_root=Path(args.repo_root),
        command=args.cmd,
        timeout_s=args.timeout,
        memory_mb=args.memory,
        cpus=args.cpus,
        output_dir=args.out_dir,
        image_tag=args.image,
    )
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        sys.stdout.write(result["stdout"])
        if result["stderr"]:
            sys.stderr.write(result["stderr"])
    return 0 if result["ok"] else (int(result["exit_code"]) or 1)


def _cli_smoke(args: argparse.Namespace) -> int:
    smoke_script = VM_LAB_DIR / "smoke_test.py"
    if not smoke_script.is_file():
        print(f"ERROR: smoke_test.py not found at {smoke_script}", file=sys.stderr)
        return 2
    cmd = [
        sys.executable,
        str(smoke_script),
        "--repo-root",
        str(Path(args.repo_root).resolve()),
        "--memory",
        str(args.memory),
        "--cpus",
        str(args.cpus),
        "--timeout",
        str(args.timeout),
        "--image",
        str(args.image),
    ]
    if args.json:
        cmd.append("--json")
    return subprocess.run(cmd, check=False).returncode


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for building, smoke-testing, and running jobs in the KVM VM lab."""
    parser = argparse.ArgumentParser(
        description="HearthAV hardware-isolated QEMU/KVM secure testing VM runner"
    )
    parser.add_argument("--image", default=IMAGE_TAG, help=f"Docker image tag (default: {IMAGE_TAG})")
    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_build = sub.add_parser("build", help="Build (or rebuild) the KVM test VM Docker image")
    p_build.add_argument("--rebuild", action="store_true", help="Force full --no-cache rebuild")
    p_build.set_defaults(func=_cli_build)

    p_smoke = sub.add_parser("smoke", help="Run the full KVM VM isolation & HearthShell smoke test")
    p_smoke.add_argument("--repo-root", default=str(DEFAULT_REPO_ROOT), help="Repository root path")
    p_smoke.add_argument("--memory", type=int, default=2048, help="Guest RAM in MiB")
    p_smoke.add_argument("--cpus", type=int, default=2, help="Guest vCPU count")
    p_smoke.add_argument("--timeout", type=int, default=240, help="Timeout in seconds")
    p_smoke.add_argument("--json", action="store_true", help="Emit JSON report")
    p_smoke.set_defaults(func=_cli_smoke)

    p_exec = sub.add_parser("exec", help="Execute a shell command inside an ephemeral KVM VM")
    p_exec.add_argument("--cmd", required=True, help="Shell command to execute inside /workspace")
    p_exec.add_argument("--out-dir", default=None, help="Host directory to extract /out files into")
    p_exec.add_argument("--timeout", type=int, default=240, help="Timeout in seconds")
    p_exec.add_argument("--memory", type=int, default=2048, help="Guest RAM in MiB")
    p_exec.add_argument("--cpus", type=int, default=2, help="Guest vCPU count")
    p_exec.add_argument("--repo-root", default=str(DEFAULT_REPO_ROOT), help="Repository root path")
    p_exec.add_argument("--json", action="store_true", help="Emit full JSON result dictionary")
    p_exec.set_defaults(func=_cli_exec)

    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())

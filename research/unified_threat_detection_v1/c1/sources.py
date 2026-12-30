"""Public input lock and exact paths staged for the two C1 lab boots."""

from pathlib import Path
import subprocess

from wire import digest

BASELINE = "46fcaa8e293a316e6cc27fdb9e04b4a8e4c2beb2"
CANDIDATE = "51d88c752f3ba0fc4f461e77205098f2a5411e75"
CHALLENGE = "ab73af38432004ede5a0ec40ffbb57fc68e68ee5"
PUBLIC_SHA256 = "ca7b97691a96a147c8fb09b0d7f397ba60787860d593d5a51ceecb514da2222c"
PUBLIC_BYTES = 5_788_602
PUBLIC_ROWS = 10_371
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
AV = ROOT / "HearthAV"
SHELL = AV / "src/hearthshell"
SCAN = AV / "src/scanning"
LAB = AV / "tests/vm/hearthshell_vm_lab"
PRODUCTION = (
    *(SHELL / f"hearthshell_{unit}.py" for unit in (
        "sandbox_worker", "python_ast", "deobf_env", "translate_rules", "parser",
        "lex", "atlas", "words", "ast")),
    SCAN / "hearthprobe_acg.py", SCAN / "hearthprobe_acg_rules.py",
    AV / "prebuilt/libhs_confinement.so",
)
LAB_FILES = (
    AV / "native/hearthshell/hs_confinement.c",
    *(LAB / name for name in ("vm_runner.py", "Dockerfile", "guest_init.sh",
                               "container_entrypoint.sh", "build_guest_artifacts.sh")),
)
CANDIDATES = (HERE / "h8.py", HERE / "h9.py")
HARNESS = tuple(HERE / f"{name}.py" for name in (
    "wire", "static_views", "stress", "sources", "worker", "campaign"))
PACK = (*CANDIDATES, *HARNESS, *PRODUCTION)
MEMORY = 512 * 1024 * 1024
WORKER_LIMIT = 180
BOOT_LIMIT = 420


def check_public(data):
    if (len(data) != PUBLIC_BYTES or data.count(b"\n") != PUBLIC_ROWS
            or digest(data) != PUBLIC_SHA256):
        raise ValueError("Expected the locked public C1 requests only")


def relative(path):
    return str(path.relative_to(ROOT))


def _verify(paths, commit):
    hashes = {}
    for path in paths:
        revision = f"{commit}:{relative(path)}"
        original = subprocess.check_output(["git", "show", revision], cwd=ROOT)
        if path.is_symlink() or path.read_bytes() != original:
            raise ValueError(f"Source drift at {revision}")
        hashes[relative(path)] = digest(original)
    return hashes


def manifest():
    """Allow unrelated edits. Refuse drift in any measured baseline or adapter input."""
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT).decode().strip()
    return {
        "baseline": BASELINE, "candidate": CANDIDATE, "challenge": CHALLENGE, "head": head,
        "production": _verify((*PRODUCTION, *LAB_FILES), BASELINE),
        "adapters": _verify((*CANDIDATES, HERE / "PROTOCOL.md"), CANDIDATE),
        "harness": _verify(HARNESS, head), "pack_roots": list(map(relative, PACK)),
        "public_sha256": PUBLIC_SHA256, "public_bytes": PUBLIC_BYTES, "public_rows": PUBLIC_ROWS,
        "worker_limit_s": WORKER_LIMIT, "worker_limit_bytes": MEMORY, "boot_limit_s": BOOT_LIMIT,
    }

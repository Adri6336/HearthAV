# SPDX-License-Identifier: GPL-2.0-only
"""Organic decoy file provisioning, HMAC manifest/inode-index storage, and cleanup."""
import base64
from collections import deque
from contextlib import ExitStack, contextmanager, suppress
import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import socket
import stat
import struct
import tempfile
import time
import zlib

from deception_evidence import PILLAR_CANARY_MUTATION, PILLAR_CREDENTIAL

STATE_FILE = "deception.json"
KEY_FILE = "deception.key"
MAX_STATE_BYTES = 262144
DECOY_PREDICATE_SOCK = "decoy-pred.sock"
MAX_PREDICATE_BATCH = 64
PREDICATE_RATE_LIMIT_PER_SEC = 120
_MAX_PREDICATE_MSG_BYTES = 8192

# ---------------------------------------------------------------------------
# RFC 8032 Pure-Python Ed25519 Key Derivation (Zero External Dependencies)
# ---------------------------------------------------------------------------
_ED25519_P = (1 << 255) - 19
_ED25519_D = (-121665 * pow(121666, _ED25519_P - 2, _ED25519_P)) % _ED25519_P
_ED25519_BX = 15112221349535400772501151409588531511454012693041857206046113283949847762202
_ED25519_BY = (4 * pow(5, _ED25519_P - 2, _ED25519_P)) % _ED25519_P
_ED25519_B = (_ED25519_BX, _ED25519_BY, 1, (_ED25519_BX * _ED25519_BY) % _ED25519_P)


def _ed25519_add(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    p = _ED25519_P
    a = ((y1 - x1) * (y2 - x2)) % p
    b = ((y1 + x1) * (y2 + x2)) % p
    c = (2 * _ED25519_D * t1 * t2) % p
    d = (2 * z1 * z2) % p
    e = (b - a) % p
    f = (d - c) % p
    g = (d + c) % p
    h = (b + a) % p
    return ((e * f) % p, (g * h) % p, (f * g) % p, (e * h) % p)


def _ed25519_pubkey(seed32: bytes) -> bytes:
    """Compute the 32-byte RFC 8032 Ed25519 public key from a 32-byte seed."""
    digest = hashlib.sha512(seed32).digest()
    scalar = int.from_bytes(digest[:32], "little")
    scalar &= (1 << 254) - 8
    scalar |= 1 << 254
    q = (0, 1, 1, 0)
    pt = _ED25519_B
    while scalar > 0:
        if scalar & 1:
            q = _ed25519_add(q, pt)
        pt = _ed25519_add(pt, pt)
        scalar >>= 1
    p = _ED25519_P
    zinv = pow(q[2], p - 2, p)
    x = (q[0] * zinv) % p
    y = (q[1] * zinv) % p
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _ssh_str(raw: bytes) -> bytes:
    return struct.pack(">I", len(raw)) + raw


# ---------------------------------------------------------------------------
# Kerckhoffs Organic Decoy Content Generators (Zero Static Tells)
# ---------------------------------------------------------------------------
def _derive(secret_key: bytes, label: str, nbytes: int = 16) -> bytes:
    return hmac.new(secret_key, label.encode("utf-8"), hashlib.sha256).digest()[:nbytes]


def _derive_hex(secret_key: bytes, label: str, chars: int = 8) -> str:
    return _derive(secret_key, label, (chars + 1) // 2).hex()[:chars]


_PROFILE_STEMS = ("default", "sync", "service", "work", "client", "remote", "local")
_SSH_USER_STEMS = ("mchen", "jgarcia", "kpatel", "alopez", "rkim", "dsmith", "tnguyen", "admin", "dev", "ops")
_SSH_HOST_STEMS = ("workstation", "laptop", "desktop", "devbox", "build", "node", "host", "studio")


def _ssh_decoy_content(secret_key: bytes, endpoint: str) -> bytes:
    """RFC 8032 deterministic valid OpenSSH Ed25519 private key (pure PEM envelope)."""
    seed = _derive(secret_key, f"ed25519-seed:{endpoint}", 32)
    pub = _ed25519_pubkey(seed)
    checkint = int.from_bytes(_derive(secret_key, f"ed25519-chk:{endpoint}", 4), "big")
    sel = _derive(secret_key, "ed25519-comment", 4)
    user = _SSH_USER_STEMS[sel[0] % len(_SSH_USER_STEMS)]
    host = _SSH_HOST_STEMS[sel[1] % len(_SSH_HOST_STEMS)]
    comment = f"{user}@{host}-{sel[2]:02x}".encode("ascii")

    pub_blob = _ssh_str(b"ssh-ed25519") + _ssh_str(pub)
    priv_block = (
        struct.pack(">II", checkint, checkint)
        + _ssh_str(b"ssh-ed25519")
        + _ssh_str(pub)
        + _ssh_str(seed + pub)
        + _ssh_str(comment)
    )
    pad_len = (-len(priv_block)) % 8
    priv_block += bytes(range(1, pad_len + 1))

    raw = (
        b"openssh-key-v1\x00"
        + _ssh_str(b"none")
        + _ssh_str(b"none")
        + _ssh_str(b"")
        + struct.pack(">I", 1)
        + _ssh_str(pub_blob)
        + _ssh_str(priv_block)
    )
    b64 = base64.b64encode(raw).decode("ascii")
    lines = [b64[i:i + 70] for i in range(0, len(b64), 70)]
    body = (
        "-----BEGIN OPENSSH PRIVATE KEY-----\n"
        + "\n".join(lines)
        + "\n-----END OPENSSH PRIVATE KEY-----\n"
    )
    return body.encode("ascii")


def _cred_config_content(secret_key: bytes, tcp_port: int, unix_sock: str) -> bytes:
    """Kerckhoffs-hardened service config embedding per-host active local traps."""
    sel = _derive(secret_key, "cred-profile", 4)
    stem = _PROFILE_STEMS[sel[0] % len(_PROFILE_STEMS)]
    suffix = _derive_hex(secret_key, "cred-suffix", 4)
    section = stem if (sel[1] & 1) == 0 else f"{stem}-{suffix}"
    access_token = base64.urlsafe_b64encode(_derive(secret_key, "access-token", 27)).decode("ascii").rstrip("=")
    refresh_key = _derive_hex(secret_key, "refresh-key", 32)
    text = (
        f"[{section}]\n"
        f"endpoint = http://127.0.0.1:{tcp_port}/v1/session\n"
        f"socket = {unix_sock}\n"
        f"access_token = {access_token}\n"
        f"refresh_key = {refresh_key}\n"
    )
    return text.encode("utf-8")


_PDF_PRODUCERS = (
    ("Cairo 1.18.0 (https://cairographics.org)", "LibreOffice 24.2"),
    ("Skia/PDF m126", "Chromium"),
    ("poppler-cairo 24.02", "Evince"),
    ("GPL Ghostscript 10.02.1", "Writer"),
)
_PDF_DEPARTMENTS = (
    "Engineering", "Operations", "Finance", "Facilities", "Procurement",
    "Research", "Logistics", "Product", "Compliance", "Infrastructure",
    "Customer Success", "Design", "Analytics", "Treasury", "Planning",
)
_PDF_TOPICS = (
    "Quarterly Budget Allocation", "Vendor Contract Reconciliation",
    "Hardware Renewal Schedule", "Regional Travel Summary",
    "Annual Depreciation Worksheet", "Service Level Review",
    "Inventory Valuation Ledger", "Project Milestone Overview",
    "Capital Expenditure Forecast", "Subscription Billing Audit",
)
_PDF_WORDS = (
    "adjusted", "allocation", "amended", "annual", "approved", "asset", "baseline",
    "billing", "branch", "budget", "calendar", "capacity", "category", "center",
    "cleared", "closing", "committed", "completed", "confirmed", "consolidated",
    "contract", "cost", "credit", "current", "cycle", "debit", "deferred",
    "delivery", "department", "deposit", "detail", "direct", "disbursement",
    "division", "draft", "effective", "equipment", "estimate", "exchange",
    "expense", "external", "facility", "fiscal", "fixed", "forecast", "freight",
    "general", "gross", "growth", "holding", "hosting", "internal", "itemized",
    "lease", "liability", "license", "line", "maintenance", "margin", "material",
    "monthly", "net", "network", "nominal", "office", "operating", "order",
    "overhead", "payable", "payment", "pending", "period", "planned", "posted",
    "primary", "prior", "procurement", "program", "projected", "purchase",
    "quarterly", "rate", "receipt", "receivable", "reconciled", "recurring",
    "regional", "renewal", "reserve", "retained", "revenue", "revised",
    "service", "settlement", "software", "standard", "statement", "storage",
    "subtotal", "supplies", "support", "taxable", "total", "transfer",
    "travel", "unit", "utilities", "variance", "vendor", "verified",
)


def _pdf_decoy_content(secret_key: bytes) -> bytes:
    """Valid 8-object FlateDecode PDF-1.7 document (~14 KiB, natural compressed entropy)."""
    meta_sel = _derive(secret_key, "pdf-meta", 16)
    producer, creator = _PDF_PRODUCERS[meta_sel[0] % len(_PDF_PRODUCERS)]
    dept = _PDF_DEPARTMENTS[meta_sel[1] % len(_PDF_DEPARTMENTS)]
    topic = _PDF_TOPICS[meta_sel[2] % len(_PDF_TOPICS)]
    year = 2023 + (meta_sel[3] % 4)
    month = 1 + (meta_sel[4] % 12)
    day = 1 + (meta_sel[5] % 28)
    hour = meta_sel[6] % 24
    minute = meta_sel[7] % 60
    sec = meta_sel[8] % 60
    pdf_date = f"D:{year:04d}{month:02d}{day:02d}{hour:02d}{minute:02d}{sec:02d}Z"

    # Build rich host-keyed tabular + prose PDF content stream (no static phrase tells)
    lines = [
        f"BT /F2 13 Tf 48 756 Td ({dept} - {topic}) Tj",
        f"/F1 9 Tf 0 -18 Td (Prepared {year:04d}-{month:02d}-{day:02d} | Fiscal Period Q{((month - 1) // 3) + 1} {year:04d}) Tj",
    ]
    seed = _derive(secret_key, "pdf-stream-seed", 32)
    nwords = len(_PDF_WORDS)
    for row in range(620):
        h = hashlib.sha256(seed + struct.pack("<I", row)).digest()
        code = f"{chr(65 + (h[0] % 26))}{chr(65 + (h[1] % 26))}-{int.from_bytes(h[2:4], 'little') % 9000 + 1000}"
        w1 = _PDF_WORDS[h[4] % nwords]
        w2 = _PDF_WORDS[h[5] % nwords]
        w3 = _PDF_WORDS[h[6] % nwords]
        w4 = _PDF_WORDS[h[7] % nwords]
        w5 = _PDF_WORDS[h[8] % nwords]
        dollars = (int.from_bytes(h[9:12], "little") % 98500) + 125
        cents = h[12] % 100
        rmon = 1 + (h[13] % 12)
        rday = 1 + (h[14] % 28)
        ref = h[15:19].hex()
        lines.append(
            f"0 -12 Td ({code}  {year:04d}-{rmon:02d}-{rday:02d}  {w1} {w2} {w3} {w4} {w5}  "
            f"{dollars:,}.{cents:02d}  {ref}) Tj"
        )
    lines.append("ET\n")
    compressed = zlib.compress("\n".join(lines).encode("ascii"), level=6)

    xmp_doc_id = _derive_hex(secret_key, "pdf-xmp-id", 32)
    xmp = (
        '<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?>\n'
        '<x:xmpmeta xmlns:x="adobe:ns:meta/">\n'
        '<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">\n'
        '<rdf:Description rdf:about="" '
        'xmlns:dc="http://purl.org/dc/elements/1.1/" '
        'xmlns:xmp="http://ns.adobe.com/xap/1.0/" '
        'xmlns:pdf="http://ns.adobe.com/pdf/1.3/">\n'
        f"<dc:format>application/pdf</dc:format>\n"
        f"<xmp:CreatorTool>{creator}</xmp:CreatorTool>\n"
        f"<pdf:Producer>{producer}</pdf:Producer>\n"
        f"<xmp:MetadataDate>{year:04d}-{month:02d}-{day:02d}T{hour:02d}:{minute:02d}:{sec:02d}Z</xmp:MetadataDate>\n"
        f"<dc:identifier>uuid:{xmp_doc_id}</dc:identifier>\n"
        "</rdf:Description>\n"
        "</rdf:RDF>\n"
        "</x:xmpmeta>\n"
        '<?xpacket end="w"?>\n'
    ).encode("utf-8")

    objs = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R /Metadata 7 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        (
            b"3 0 obj\n"
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Resources << /Font << /F1 5 0 R /F2 8 0 R >> >> /Contents 4 0 R >>\n"
            b"endobj\n"
        ),
        (
            f"4 0 obj\n<< /Length {len(compressed)} /Filter /FlateDecode >>\nstream\n".encode("ascii")
            + compressed
            + b"\nendstream\nendobj\n"
        ),
        b"5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
        (
            f"6 0 obj\n<< /Producer ({producer}) /Creator ({creator}) "
            f"/CreationDate ({pdf_date}) /ModDate ({pdf_date}) >>\nendobj\n"
        ).encode("ascii"),
        (
            f"7 0 obj\n<< /Type /Metadata /Subtype /XML /Length {len(xmp)} >>\nstream\n".encode("ascii")
            + xmp
            + b"endstream\nendobj\n"
        ),
        b"8 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>\nendobj\n",
    ]
    out = bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
    offsets = []
    for obj in objs:
        offsets.append(len(out))
        out.extend(obj)
    xref_pos = len(out)
    out.extend(f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode("ascii"))
    for off in offsets:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    id1 = _derive_hex(secret_key, "pdf-id-1", 32)
    id2 = _derive_hex(secret_key, "pdf-id-2", 32)
    out.extend(
        f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R /Info 6 0 R /ID [<{id1}> <{id2}>] >>\n"
        f"startxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    return bytes(out)


def _sample_organic_doc_name(docs_dir: Path, secret_key: bytes) -> str:
    """Derive a plausible filename blending with the host's Documents directory.

    Never uses static words like 'canary', 'honeypot', or 'bait'.
    """
    tag = _derive_hex(secret_key, "doc-name", 6)
    year = time.localtime().tm_year
    stems = []
    try:
        with os.scandir(docs_dir) as it:
            for entry in it:
                if entry.name.startswith(".") or not entry.is_file(follow_symlinks=False):
                    continue
                p = Path(entry.name)
                if p.suffix.lower() in (".pdf", ".docx", ".xlsx", ".txt", ".md") and 3 <= len(p.stem) <= 32:
                    stems.append(p.stem)
                if len(stems) >= 32:
                    break
    except OSError:
        pass
    if stems:
        # Match user's separator style (underscore, hyphen, or space)
        sample = stems[int(tag[:2], 16) % len(stems)]
        sep = "-" if "-" in sample else "_" if "_" in sample else " "
        return f"archive{sep}{year}{sep}{tag[:4]}.pdf"
    return f"notes_{year}_{tag[:4]}.pdf"


# ---------------------------------------------------------------------------
# Private Key & Manifest Persistence (0600, O_NOFOLLOW, HMAC-Verified)
# ---------------------------------------------------------------------------
@contextmanager
def _new_file(fd: int, name: str, data: bytes, mode: int, *, parent=None):
    """Own an exclusively created descriptor until its contents are published."""
    written = 0
    try:
        os.fchmod(fd, mode)
        written = os.write(fd, data)
        if written != len(data):
            raise OSError("Incomplete decoy write")
        st = os.fstat(fd)
        current = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if (st.st_nlink != 1 or not os.path.samestat(st, current)
                or st.st_ctime_ns != current.st_ctime_ns or st.st_size != len(data)
                or stat.S_IMODE(st.st_mode) != mode or os.pread(fd, len(data) + 1, 0) != data):
            raise OSError("Decoy file changed during publication")
        yield st
    except BaseException:
        # The original descriptor stays open through cleanup. An edit or a
        # different object at this name must survive even on a failed write.
        with suppress(OSError):
            st = os.fstat(fd)
            if (st.st_nlink == 1 and st.st_size == written
                    and os.pread(fd, len(data) + 1, 0) == data[:written]):
                current = os.stat(name, dir_fd=parent, follow_symlinks=False)
                if os.path.samestat(st, current) and st.st_ctime_ns == current.st_ctime_ns:
                    os.unlink(name, dir_fd=parent)
        raise
    finally:
        os.close(fd)


def _pin_private_dir(path: Path, *, create: bool = True) -> int:
    """Open or create a 0o700 owner-only directory without following symlinks."""
    if create:
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
    dfd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0))
    try:
        st = os.fstat(dfd)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid():
            raise ValueError("Unsafe private deception state directory")
        if stat.S_IMODE(st.st_mode) & 0o077:
            os.fchmod(dfd, 0o700)
        return dfd
    except Exception:
        os.close(dfd)
        raise


def _safe_write_private(path: Path, data: bytes, mode: int = 0o600) -> None:
    dfd = _pin_private_dir(path.parent, create=True)
    try:
        fd, name = tempfile.mkstemp(dir=f"/proc/self/fd/{dfd}")
        base = os.path.basename(name)
        with _new_file(fd, name, data, mode):
            os.fsync(fd)
            os.replace(base, path.name, src_dir_fd=dfd, dst_dir_fd=dfd)
        os.fsync(dfd)
    finally:
        os.close(dfd)


def _safe_read_private(path: Path, limit: int = MAX_STATE_BYTES) -> bytes:
    import guard
    mode = stat.S_IMODE(path.lstat().st_mode)
    if mode & 0o077:
        raise ValueError("Unsafe private deception state file")
    return guard.read_file(path, limit, os.getuid(), mode)


def _stored_key(state_dir: Path) -> bytes | None:
    try:
        raw = _safe_read_private(state_dir / KEY_FILE, 128)
    except FileNotFoundError:
        if os.path.lexists(state_dir / STATE_FILE):
            raise ValueError("The existing intrusion trap inventory is missing its verification key.") from None
        return None
    if len(raw) != 32:
        raise ValueError("The intrusion trap verification key needs review.")
    return raw


def _ensure_host_key(state_dir: Path) -> bytes:
    existing = _stored_key(state_dir)
    if existing is not None:
        return existing
    state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = state_dir / KEY_FILE
    key = secrets.token_bytes(32)
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
    with _new_file(fd, str(path), key, 0o600):
        os.fsync(fd)
    return key


INODE_INDEX_FILE = "decoy-inodes.json"
INODE_INDEX_KEY_FILE = "decoy-inodes.key"


def _ensure_inode_index_key(state_dir: Path) -> bytes:
    """Return an unwatched 32-byte HMAC key for the pathless decoy inode index."""
    path = state_dir / INODE_INDEX_KEY_FILE
    try:
        raw = _safe_read_private(path, 128)
        if len(raw) == 32:
            return raw
    except (FileNotFoundError, OSError, ValueError):
        pass
    state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    key = secrets.token_bytes(32)
    _safe_write_private(path, key, 0o600)
    return key


def _save_inode_index(state_dir: Path, payload: dict) -> None:
    """Publish a salted v2 opaque envelope (zero raw inode numbers on disk).

    Live scanners query `decoy-pred.sock` (SO_PEERCRED + executable-verified bounded
    membership predicate) rather than reading raw inode arrays from disk.
    """
    entries = []
    for group in ("decoys", "zombies"):
        for item in payload.get(group, ()):
            if not isinstance(item, dict):
                continue
            dev, ino = item.get("dev"), item.get("ino")
            ctime_ns = item.get("ctime_ns")
            if type(dev) is int and type(ino) is int:
                entries.append([dev, ino, ctime_ns if type(ctime_ns) is int else None])
            if len(entries) >= MAX_PREDICATE_BATCH:
                break
        if len(entries) >= MAX_PREDICATE_BATCH:
            break
    key = _ensure_inode_index_key(state_dir)
    entries_raw = json.dumps(entries, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    # Deterministic per-inventory HMAC salt binds the opaque envelope to the exact
    # managed set without storing a single raw (dev, ino, ctime_ns) integer on disk.
    salt = hmac.new(key, b"decoy-inodes-v2-salt:" + entries_raw, hashlib.sha256).hexdigest()[:32]
    claims = {"count": len(entries), "mode": "predicate", "salt": salt, "v": 2}
    body = json.dumps(claims, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")
    mac = hmac.new(key, body, hashlib.sha256).hexdigest()
    envelope = json.dumps({**claims, "mac": mac}, ensure_ascii=True, sort_keys=True).encode("ascii")
    path = state_dir / INODE_INDEX_FILE
    with suppress(FileNotFoundError):
        if _safe_read_private(path) == envelope:
            return
    _safe_write_private(path, envelope, 0o600)


def _predicate_socket_identity(path: Path) -> tuple[int, int, int] | None:
    """Verify a predicate socket is owner-only (0600), single-link, and non-symlink."""
    try:
        st = path.lstat()
    except OSError:
        return None
    if (
        not stat.S_ISSOCK(st.st_mode)
        or st.st_uid != os.getuid()
        or st.st_nlink != 1
        or (st.st_mode & 0o077)
    ):
        return None
    return (st.st_dev, st.st_ino, st.st_ctime_ns)


def _predicate_peer_cred(sock: socket.socket) -> tuple[int, int, int] | None:
    try:
        raw = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("iII"))
        pid, uid, gid = struct.unpack("iII", raw)
        if pid <= 0 or uid == 0xFFFFFFFF or gid == 0xFFFFFFFF:
            return None
        return (int(pid), int(uid), int(gid))
    except (OSError, struct.error):
        return None


def _normalize_inode_map(
    inodes: dict[tuple[int, int], int | None] | set[tuple[int, int]] | None,
) -> dict[tuple[int, int], int | None]:
    if not inodes:
        return {}
    if isinstance(inodes, dict):
        return {
            (int(k[0]), int(k[1])): (int(v) if type(v) is int else None)
            for k, v in inodes.items()
            if isinstance(k, tuple) and len(k) == 2
        }
    return {
        (int(k[0]), int(k[1])): None
        for k in inodes
        if isinstance(k, tuple) and len(k) == 2
    }


class DecoyPredicateServer:
    """Non-blocking AF_UNIX SEQPACKET server for bounded decoy membership predicates.

    Answers only `{"cmd": "check", "entries": [[dev, ino], ...]}` (1..64 entries) for
    same-UID, executable-verified HearthAV peers. Never supports full enumeration.
    Unverified callers are rejected and trigger an immediate `deception.meta_recon` alarm.
    """

    def __init__(
        self,
        state_dir: Path,
        *,
        managed_inodes: dict[tuple[int, int], int | None] | set[tuple[int, int]] | None = None,
        peer_verifier=None,
        on_unauthorized=None,
        rate_limit_per_sec: int = PREDICATE_RATE_LIMIT_PER_SEC,
    ) -> None:
        self.state_dir = Path(state_dir)
        self._inodes: dict[tuple[int, int], int | None] = _normalize_inode_map(managed_inodes)
        self._peer_verifier = peer_verifier
        self._on_unauthorized = on_unauthorized
        self.rate_limit_per_sec = max(1, int(rate_limit_per_sec))
        self._sock: socket.socket | None = None
        self._path: Path | None = None
        self._identity: tuple[int, int, int] | None = None
        self._rate_windows: dict[int, deque[float]] = {}

    def update_inodes(
        self, managed_inodes: dict[tuple[int, int], int | None] | set[tuple[int, int]]
    ) -> None:
        self._inodes = _normalize_inode_map(managed_inodes)

    def start(self) -> bool:
        if self._sock is not None:
            return True
        try:
            dfd = _pin_private_dir(self.state_dir, create=True)
        except (OSError, ValueError):
            return False
        sock_path = self.state_dir / DECOY_PREDICATE_SOCK
        if len(os.fsencode(sock_path)) > 104:
            os.close(dfd)
            return False
        srv: socket.socket | None = None
        try:
            if _predicate_socket_identity(sock_path) is not None:
                try:
                    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_CLOEXEC) as probe:
                        probe.settimeout(0.2)
                        probe.connect(str(sock_path))
                    return False
                except (OSError, StopIteration):
                    with suppress(OSError):
                        os.unlink(DECOY_PREDICATE_SOCK, dir_fd=dfd)
            srv = socket.socket(
                socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_NONBLOCK | socket.SOCK_CLOEXEC
            )
            bind_target = f"/proc/self/fd/{dfd}/{DECOY_PREDICATE_SOCK}"
            if len(os.fsencode(bind_target)) <= 104:
                srv.bind(bind_target)
            else:
                srv.bind(str(sock_path))
            os.chmod(DECOY_PREDICATE_SOCK, 0o600, dir_fd=dfd, follow_symlinks=False)
            srv.listen(8)
            ident = _predicate_socket_identity(sock_path)
            if ident is None:
                srv.close()
                return False
            self._sock = srv
            self._path = sock_path
            self._identity = ident
            return True
        except (OSError, StopIteration):
            if srv is not None:
                with suppress(OSError):
                    srv.close()
            return False
        finally:
            os.close(dfd)

    def fileno(self) -> int | None:
        if self._sock is None:
            return None
        try:
            fd = self._sock.fileno()
            return fd if isinstance(fd, int) and fd >= 0 else None
        except OSError:
            return None

    def close(self) -> None:
        sock, self._sock = self._sock, None
        path, ident = self._path, self._identity
        self._path = self._identity = None
        if sock is not None:
            with suppress(OSError):
                sock.close()
        if path is not None and ident is not None and _predicate_socket_identity(path) == ident:
            with suppress(OSError):
                path.unlink()

    def _allow_rate(self, peer_pid: int, now: float) -> bool:
        win = self._rate_windows.get(peer_pid)
        if win is None:
            if len(self._rate_windows) >= 128:
                self._rate_windows.clear()
            win = deque()
            self._rate_windows[peer_pid] = win
        cutoff = now - 1.0
        while win and win[0] < cutoff:
            win.popleft()
        if len(win) >= self.rate_limit_per_sec:
            return False
        win.append(now)
        return True

    def handle_request(
        self,
        req: object,
        *,
        peer_verified: bool,
        peer_pid: int,
        now: float | None = None,
    ) -> dict:
        ts = time.monotonic() if now is None else float(now)
        if not peer_verified:
            if self._on_unauthorized is not None:
                with suppress(Exception):
                    self._on_unauthorized(int(peer_pid), "unverified_peer")
            return {"ok": False, "error": "unauthorized", "alarm_meta_recon": True}
        if not self._allow_rate(int(peer_pid), ts):
            return {"ok": False, "error": "rate_limited"}
        if not isinstance(req, dict) or req.get("cmd") != "check":
            return {"ok": False, "error": "unsupported_cmd"}
        entries = req.get("entries")
        if not isinstance(entries, list) or not (1 <= len(entries) <= MAX_PREDICATE_BATCH):
            return {"ok": False, "error": "invalid_batch"}
        matches: list[bool] = []
        for row in entries:
            if not isinstance(row, list) or len(row) not in (2, 3):
                return {"ok": False, "error": "invalid_entry"}
            dev, ino = row[0], row[1]
            if type(dev) is not int or type(ino) is not int:
                return {"ok": False, "error": "invalid_entry"}
            ctime_req = row[2] if len(row) == 3 else None
            if ctime_req is not None and type(ctime_req) is not int:
                return {"ok": False, "error": "invalid_entry"}
            key = (dev, ino)
            if key not in self._inodes:
                matches.append(False)
            else:
                expected_ctime = self._inodes[key]
                matches.append(ctime_req is None or expected_ctime is None or ctime_req == expected_ctime)
        return {"ok": True, "matches": matches}

    def _verify_peer_pid(self, pid: int, uid: int) -> bool:
        if uid != os.getuid() or pid <= 0:
            return False
        if self._peer_verifier is not None:
            return bool(self._peer_verifier(pid))
        import self_identity as _si
        return bool(_si.is_hearthav_process(pid, uid=uid))

    def poll(self, *, max_clients: int = 16, now: float | None = None) -> int:
        srv = self._sock
        if srv is None:
            return 0
        ts = time.monotonic() if now is None else float(now)
        handled = 0
        for _ in range(max_clients):
            try:
                conn, _addr = srv.accept()
            except (BlockingIOError, OSError):
                break
            handled += 1
            with conn:
                cred = _predicate_peer_cred(conn)
                pid, uid = (cred[0], cred[1]) if cred is not None else (0, -1)
                verified = self._verify_peer_pid(pid, uid)
                if not verified:
                    self.handle_request({}, peer_verified=False, peer_pid=pid, now=ts)
                    wire_reply = {"ok": False, "error": "unauthorized"}
                    with suppress(OSError):
                        conn.sendall(
                            json.dumps(wire_reply, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")
                        )
                    continue
                conn.settimeout(0.2)
                try:
                    raw = conn.recv(_MAX_PREDICATE_MSG_BYTES + 1)
                    if not raw or len(raw) > _MAX_PREDICATE_MSG_BYTES:
                        raise ValueError("oversized or empty predicate request")
                    def _reject_const(_tok: str):
                        raise ValueError("invalid JSON constant")
                    req = json.loads(raw.decode("ascii"), parse_constant=_reject_const)
                    if not isinstance(req, dict):
                        raise ValueError("non-object predicate request")
                except (OSError, UnicodeDecodeError, ValueError, json.JSONDecodeError, RecursionError):
                    req = None
                resp = self.handle_request(req, peer_verified=True, peer_pid=pid, now=ts)
                with suppress(OSError):
                    conn.sendall(
                        json.dumps(resp, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")
                    )
        return handled


def query_decoy_predicate(
    state_dir: Path,
    entries: list[tuple[int, int] | tuple[int, int, int | None] | list[int]],
    *,
    timeout: float = 0.5,
) -> list[bool] | None:
    """Query the local decoy membership predicate socket for 1..64 `(dev, ino)` pairs."""
    if not entries or len(entries) > MAX_PREDICATE_BATCH:
        return None
    sock_path = Path(state_dir) / DECOY_PREDICATE_SOCK
    if len(os.fsencode(sock_path)) > 104 or _predicate_socket_identity(sock_path) is None:
        return None
    wire_entries = [list(e) for e in entries]
    payload = json.dumps(
        {"cmd": "check", "entries": wire_entries},
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("ascii")
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_CLOEXEC) as cli:
            cli.settimeout(timeout)
            cli.connect(str(sock_path))
            cred = _predicate_peer_cred(cli)
            if cred is None or cred[1] != os.getuid():
                return None
            cli.sendall(payload)
            raw = cli.recv(_MAX_PREDICATE_MSG_BYTES + 1)
            if not raw or len(raw) > _MAX_PREDICATE_MSG_BYTES:
                return None
    except OSError:
        return None
    try:
        reply = json.loads(raw.decode("ascii"))
    except (UnicodeDecodeError, ValueError, json.JSONDecodeError, RecursionError):
        return None
    if (
        isinstance(reply, dict)
        and reply.get("ok") is True
        and isinstance(reply.get("matches"), list)
        and len(reply["matches"]) == len(wire_entries)
        and all(type(m) is bool for m in reply["matches"])
    ):
        return list(reply["matches"])
    return None


def _save_manifest(state_dir: Path, key: bytes, payload: dict) -> None:
    body = json.dumps(payload, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")
    mac = hmac.new(key, body, hashlib.sha256).hexdigest()
    envelope = json.dumps({"v": 1, "mac": mac, "data": payload}, ensure_ascii=True, sort_keys=True).encode("ascii")
    if len(envelope) > MAX_STATE_BYTES:
        raise ValueError("The intrusion trap inventory is too large.")
    path = state_dir / STATE_FILE
    unchanged = False
    with suppress(FileNotFoundError):
        if _safe_read_private(path) == envelope:
            unchanged = True
    if not unchanged:
        _safe_write_private(path, envelope, 0o600)
    with suppress(OSError, ValueError):
        _save_inode_index(state_dir, payload)


def _load_manifest(state_dir: Path, key: bytes) -> dict | None:
    try:
        raw = _safe_read_private(state_dir / STATE_FILE)
        env = json.loads(raw.decode("ascii"))
        if not isinstance(env, dict) or env.get("v") != 1 or not isinstance(env.get("data"), dict):
            raise ValueError
        body = json.dumps(env["data"], ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")
        expected = hmac.new(key, body, hashlib.sha256).hexdigest()
        mac = env.get("mac")
        if not isinstance(mac, str) or not mac.isascii() or not hmac.compare_digest(mac, expected):
            raise ValueError
        return env["data"]
    except FileNotFoundError:
        return None
    except (ValueError, RecursionError):
        raise ValueError("The intrusion trap inventory could not be verified. Review the saved state.") from None


@contextmanager
def _decoy_parent(home: Path, path: Path):
    """Prepare only real directories beneath the selected home."""
    import scanner as _sc
    relative = path.parent.relative_to(home)
    if ".." in relative.parts:
        raise ValueError("Unexpected decoy directory")
    with ExitStack() as stack:
        parent = _sc.pinned(home)
        stack.callback(os.close, parent)
        for name in relative.parts:
            flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
            try:
                child = os.open(name, flags, dir_fd=parent)
            except FileNotFoundError:
                with suppress(FileExistsError):
                    os.mkdir(name, 0o700, dir_fd=parent)
                child = os.open(name, flags, dir_fd=parent)
            parent = child
            stack.callback(os.close, parent)
        yield parent


def _filesystem_id(fd: int) -> int:
    """Record the pinned filesystem when available. Zero never permits rebinding."""
    try:
        return os.fstatvfs(fd).f_fsid
    except (OSError, AttributeError):
        return 0


def _create_exclusive(home: Path, path: Path, content: bytes, mode: int) -> tuple[int, int, int, int] | None:
    """Create a decoy file exclusively (O_CREAT|O_EXCL|O_NOFOLLOW). Never overwrite."""
    with ExitStack() as stack:
        try:
            parent = stack.enter_context(_decoy_parent(home, path))
            flags = os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC
            fd = os.open(path.name, flags, mode, dir_fd=parent)
        except OSError:
            return None
        with _new_file(fd, path.name, content, mode, parent=parent) as st:
            return st.st_dev, st.st_ino, st.st_ctime_ns, _filesystem_id(fd)


def _record_matches(item: dict, st: os.stat_result, *, fsid: int | None = None) -> bool:
    # Btrfs can assign a different device number to a subvolume on reboot.
    # Only the managed-file path supplies a pinned fsid and verifies the digest.
    if fsid is not None and item.get("fsid") and item["fsid"] != fsid:
        return False
    if item.get("dev") != st.st_dev:
        if (not fsid or item.get("fsid") != fsid or type(item.get("dev")) is not int
                or type(item.get("ctime_ns")) is not int or item.get("managed") is not True):
            return False
    # Older manifests recorded only the device and inode. Also bind new
    # entries to ctime so that inode reuse and permission changes retire them.
    return (stat.S_ISREG(st.st_mode) and st.st_uid == os.getuid() and st.st_nlink == 1
            and st.st_ino == item.get("ino")
            and item.get("ctime_ns", st.st_ctime_ns) == st.st_ctime_ns)


def _current_record(item: dict) -> bool:
    try:
        return _record_matches(item, Path(item["path"]).lstat())
    except OSError:
        return False


@contextmanager
def _managed_file(item: dict, *, update: bool = False):
    """Check one bounded, single-link file before any update or removal."""
    import scanner as _sc
    if item.get("managed") is not True or item.get("role") not in ("ssh_cred", "config_cred", "doc_ransom"):
        raise ValueError("Not a managed decoy")
    path = Path(item["path"])
    with ExitStack() as stack:
        parent = _sc.pinned(path.parent)
        stack.callback(os.close, parent)
        pin = os.open(path.name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
        stack.callback(os.close, pin)
        st = os.fstat(pin)
        fsid = _filesystem_id(pin)
        if not _record_matches(item, st, fsid=fsid) or st.st_size > 65536:
            raise ValueError("Decoy identity changed")
        flags = os.O_RDWR if update else os.O_RDONLY
        fd = os.open(f"/proc/self/fd/{pin}", flags | os.O_CLOEXEC | os.O_NONBLOCK)
        stack.callback(os.close, fd)
        raw = os.pread(fd, st.st_size + 1, 0)
        if (len(raw) != st.st_size or hashlib.sha256(raw).hexdigest() != item.get("sha256")
                or _sc.stamp(os.fstat(fd)) != _sc.stamp(st)
                or _sc.stamp(path.lstat()) != _sc.stamp(st)
                or _sc.stamp(os.stat(path.name, dir_fd=parent, follow_symlinks=False)) != _sc.stamp(st)):
            raise ValueError("Decoy changed")
        # Migrate legacy records and refresh the live device only after all
        # checks succeed. Provisioning persists the authenticated manifest.
        item.update(dev=st.st_dev, ctime_ns=st.st_ctime_ns, fsid=fsid)
        yield fd, parent


def _untouched(item: dict) -> bool:
    try:
        with _managed_file(item):
            return True
    except (OSError, ValueError):
        return False


# ---------------------------------------------------------------------------
# Standard Installation Provisioner & Clean Uninstaller
# ---------------------------------------------------------------------------
class MonitorActive(ValueError):
    """Another process is using the same account's monitored inventory."""


@contextmanager
def _maintenance(state_dir: Path, *, create: bool = True, readonly: bool = False):
    """Coordinate maintenance with the existing exclusive lock in monitor.serve."""
    path = state_dir / "monitor.lock"
    if create:
        state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        pin = os.open(path, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        if not create:
            yield
            return
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    else:
        try:
            info = os.fstat(pin)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1
                    or info.st_mode & 0o077):
                raise ValueError("Review the HearthAV monitor lock before continuing.")
            fd = os.open(f"/proc/self/fd/{pin}", (os.O_RDONLY if readonly else os.O_RDWR) | os.O_CLOEXEC)
        finally:
            os.close(pin)
    try:
        try:
            fcntl.flock(fd, (fcntl.LOCK_SH if readonly else fcntl.LOCK_EX) | fcntl.LOCK_NB)
        except BlockingIOError:
            raise MonitorActive("The monitor is active. Change trap settings only while it is stopped.") from None
        if not os.path.samestat(os.fstat(fd), path.lstat()):
            raise ValueError("The HearthAV monitor lock changed.")
        yield
    finally:
        os.close(fd)


def inventory_busy(state_dir: Path) -> bool:
    """Preview maintenance eligibility without creating or reading watched files."""
    try:
        with _maintenance(state_dir, create=False, readonly=True):
            return False
    except MonitorActive:
        return True


def provision(home: Path | None = None, state_dir: Path | None = None, *, created: set | None = None,
              boot_service: bool = False) -> dict:
    """Provision per-host traps without overwriting existing user files."""
    import scanner as _sc
    home = Path(home) if home is not None else _sc.HOME
    state_dir = Path(state_dir) if state_dir is not None else _sc.STATE
    with _maintenance(state_dir):
        return _provision(home, state_dir, created=created, boot_service=boot_service)


def _provision(home: Path, state_dir: Path, *, created: set | None = None, boot_service: bool = False) -> dict:
    state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    key = _ensure_host_key(state_dir)
    manifest = _load_manifest(state_dir, key) or {
        "created_at": int(time.time()),
        "decoys": [],
        "zombies": [],
        "cold_real": [],
        "unix_socket": "",
        "tcp_port": 0,
    }

    # The packaged boot unit permits writes only inside its private state.
    # Keep existing desktop and portable listener locations unchanged.
    original = manifest.get("unix_socket", "")
    socket_dir = state_dir if boot_service else home/".cache"
    if not original or (boot_service and Path(original).parent == home/".cache"):
        sock_tag = _derive_hex(key, "unix-sock", 10)
        sock_path = socket_dir / f".session-sync-{sock_tag}.sock"
        try:
            with _decoy_parent(home, sock_path):
                manifest["unix_socket"] = str(sock_path)
        except OSError:
            manifest["unix_socket"] = original

    # Reserve a random high loopback port hint (re-bound dynamically at monitor startup)
    if not manifest.get("tcp_port"):
        port_seed = int.from_bytes(_derive(key, "tcp-port", 2), "big")
        manifest["tcp_port"] = 35000 + (port_seed % 24000)

    # Never adopt an unrelated replacement or an edited file as another trap.
    decoys = [item for item in manifest.get("decoys", []) if _untouched(item)]
    retained = len(decoys)
    existing_roles = {item["role"] for item in decoys}
    manifest["zombies"] = [item for item in manifest.get("zombies", []) if _current_record(item)]

    ssh_tag = _derive_hex(key, "ssh-key-name", 6)
    cfg_tag = _derive_hex(key, "cfg-dir", 6)
    endpoint = f"127.0.0.1:{manifest['tcp_port']}"

    replaced = None
    with ExitStack() as rollback:
        def add(role, pillar, path, content, mode):
            ident = _create_exclusive(home, path, content, mode)
            if ident is None:
                return False
            dev, ino, ctime_ns, fsid = ident
            item = {
                "role": role, "pillar": pillar, "path": str(path), "managed": True,
                "dev": dev, "ino": ino, "ctime_ns": ctime_ns, "fsid": fsid,
                "sha256": hashlib.sha256(content).hexdigest(),
            }
            rollback.callback(_remove_untouched, item)
            decoys.append(item)
            return True

        if "ssh_cred" not in existing_roles:
            add("ssh_cred", PILLAR_CREDENTIAL, home/".ssh"/f"id_ed25519_{ssh_tag}",
                _ssh_decoy_content(key, endpoint), 0o600)
        if "config_cred" not in existing_roles:
            add("config_cred", PILLAR_CREDENTIAL, home/".local/share"/f".sync-profile-{cfg_tag}"/"credentials.conf",
                _cred_config_content(key, manifest["tcp_port"], manifest["unix_socket"]), 0o600)
        elif boot_service and original != manifest["unix_socket"]:
            # Migrate an untouched legacy config through a separate file. Keep
            # the old one until the new inventory has been published.
            old = next(item for item in decoys if item["role"] == "config_cred")
            tag = _derive_hex(key, "cfg-dir-state", 6)
            if add("config_cred", PILLAR_CREDENTIAL, home/".local/share"/f".sync-profile-{tag}"/"credentials.conf",
                   _cred_config_content(key, manifest["tcp_port"], manifest["unix_socket"]), 0o600):
                decoys.remove(old)
                retained -= 1
                replaced = old
            else:
                manifest["unix_socket"] = original
        docs = home/"Documents"
        if "doc_ransom" not in existing_roles and docs.is_dir() and not docs.is_symlink():
            add("doc_ransom", PILLAR_CANARY_MUTATION, docs/_sample_organic_doc_name(docs, key),
                _pdf_decoy_content(key), 0o644)

        manifest["decoys"] = decoys
        _save_manifest(state_dir, key, manifest)
        rollback.pop_all()
    if replaced is not None:
        _remove_untouched(replaced)
    if created is not None:
        created.update((item["path"], item["dev"], item["ino"]) for item in decoys[retained:])
    return manifest


def _remove_untouched(item: dict) -> bool:
    try:
        with _managed_file(item) as (_, parent):
            os.unlink(Path(item["path"]).name, dir_fd=parent)
    except (OSError, ValueError):
        return False
    return True


def cleanup(state_dir: Path | None = None, *, only: set | None = None) -> int:
    """Remove untouched decoys, optionally restricted to one install's creations."""
    import scanner as _sc
    state_dir = Path(state_dir) if state_dir is not None else _sc.STATE
    try:
        with _maintenance(state_dir, create=False):
            return _cleanup(state_dir, only)
    except (OSError, ValueError):
        return 0


def _cleanup(state_dir: Path, only: set | None) -> int:
    key = _stored_key(state_dir)
    manifest = _load_manifest(state_dir, key) if key is not None else None
    if not manifest:
        return 0
    removed = 0
    for item in manifest.get("decoys", []):
        if only is not None and (item["path"], item["dev"], item["ino"]) not in only:
            continue
        if _remove_untouched(item):
            removed += 1
    return removed


def retire_credential(path: Path, state_dir: Path | None = None) -> dict:
    """Arm an existing real retired/revoked user credential as a Pillar-2 zombie trap."""
    import scanner as _sc
    state_dir = Path(state_dir) if state_dir is not None else _sc.STATE
    target = Path(path).expanduser().resolve(strict=True)
    st = target.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_nlink != 1:
        raise ValueError("Retired credential trap must be one unshared regular file owned by your account.")
    with _maintenance(state_dir):
        return _retire_credential(target, st, state_dir)


def _retire_credential(target: Path, st: os.stat_result, state_dir: Path) -> dict:
    key = _ensure_host_key(state_dir)
    manifest = _load_manifest(state_dir, key) or {"created_at": int(time.time()), "decoys": []}
    zombies = [z for z in manifest.get("zombies", []) if z.get("path") != str(target)]
    entry = {
        "role": "zombie_cred",
        "pillar": PILLAR_CREDENTIAL,
        "path": str(target),
        "dev": st.st_dev,
        "ino": st.st_ino,
        "ctime_ns": st.st_ctime_ns,
        "managed": False,
    }
    zombies.append(entry)
    manifest["zombies"] = zombies[-32:]
    _save_manifest(state_dir, key, manifest)
    return entry

# SPDX-License-Identifier: GPL-2.0-only
"""Unit and adversarial tests for `rescue_provenance`."""

from __future__ import annotations

import gzip
import hashlib
import json
from pathlib import Path
import sqlite3
import struct
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[3]
SRC_DIR = REPO_ROOT / "HearthAV" / "src" / "offline_rescue"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import rescue_provenance as rp  # noqa: E402


def _build_rpm_header(
    pkg_name: str,
    dirname: str,
    basename: str,
    digest_hex: str,
    *,
    with_magic: bool = True,
    algo_id: int = 8,
) -> bytes:
    """Build a minimal valid RPM v4 header blob for SQLite rpmdb tests."""
    store = bytearray()
    entries: list[tuple[int, int, int, int]] = []

    def add_str(tag: int, val: str) -> None:
        off = len(store)
        store.extend(val.encode("utf-8") + b"\x00")
        entries.append((tag, rp.RPM_TYPE_STRING, off, 1))

    def add_str_array(tag: int, vals: list[str]) -> None:
        off = len(store)
        for v in vals:
            store.extend(v.encode("utf-8") + b"\x00")
        entries.append((tag, rp.RPM_TYPE_STRING_ARRAY, off, len(vals)))

    def add_int32_array(tag: int, vals: list[int]) -> None:
        while len(store) % 4 != 0:
            store.append(0)
        off = len(store)
        for v in vals:
            store.extend(struct.pack(">I", v))
        entries.append((tag, rp.RPM_TYPE_INT32, off, len(vals)))

    add_str(rp.RPMTAG_NAME, pkg_name)
    add_str_array(rp.RPMTAG_BASENAMES, [basename])
    add_str_array(rp.RPMTAG_DIRNAMES, [dirname])
    add_int32_array(rp.RPMTAG_DIRINDEXES, [0])
    add_str_array(rp.RPMTAG_FILEDIGESTS, [digest_hex])
    add_int32_array(rp.RPMTAG_FILEDIGESTALGO, [algo_id])

    index = bytearray()
    for tag, rtype, off, count in entries:
        index.extend(struct.pack(">IIII", tag, rtype, off, count))
    prefix = rp.RPM_HEADER_MAGIC if with_magic else b""
    return prefix + struct.pack(">II", len(entries), len(store)) + bytes(index) + bytes(store)


def _build_elf_with_fdo_note(
    metadata: dict[str, object],
    *,
    is_64bit: bool = True,
    little_endian: bool = True,
    align: int = 4,
) -> bytes:
    """Build a minimal ELF with a single `PT_NOTE` segment carrying `.note.package`."""
    endian = "<" if little_endian else ">"
    ei_class = 2 if is_64bit else 1
    ei_data = 1 if little_endian else 2

    name = b"FDO\x00"
    desc = json.dumps(metadata, separators=(",", ":")).encode("utf-8") + b"\x00"
    name_pad = (len(name) + align - 1) & ~(align - 1)
    desc_pad = (len(desc) + align - 1) & ~(align - 1)
    note_hdr = struct.pack(f"{endian}III", len(name), len(desc), rp.NT_FDO_PACKAGING_METADATA)
    note_payload = note_hdr + name.ljust(name_pad, b"\x00") + desc.ljust(desc_pad, b"\x00")

    if is_64bit:
        eh_size = 64
        ph_size = 56
        ph_off = eh_size
        note_off = eh_size + ph_size
        ident = b"\x7fELF" + bytes([ei_class, ei_data, 1, 0]) + b"\x00" * 8
        ehdr = (
            ident
            + struct.pack(f"{endian}HHI", 3, 62, 1)
            + struct.pack(f"{endian}QQQ", 0, ph_off, 0)
            + struct.pack(f"{endian}IHHHHHH", 0, eh_size, ph_size, 1, 64, 0, 0)
        )
        phdr = struct.pack(
            f"{endian}IIQQQQQQ",
            rp.PT_NOTE,
            4,
            note_off,
            0,
            0,
            len(note_payload),
            len(note_payload),
            align,
        )
    else:
        eh_size = 52
        ph_size = 32
        ph_off = eh_size
        note_off = eh_size + ph_size
        ident = b"\x7fELF" + bytes([ei_class, ei_data, 1, 0]) + b"\x00" * 8
        ehdr = (
            ident
            + struct.pack(f"{endian}HHI", 3, 3, 1)
            + struct.pack(f"{endian}III", 0, ph_off, 0)
            + struct.pack(f"{endian}IHHHHHH", 0, eh_size, ph_size, 1, 40, 0, 0)
        )
        phdr = struct.pack(
            f"{endian}IIIIIIII",
            rp.PT_NOTE,
            note_off,
            0,
            0,
            len(note_payload),
            len(note_payload),
            4,
            align,
        )
    return ehdr + phdr + note_payload


class TestDpkgProvenanceOracle(unittest.TestCase):
    """Tests for dpkg md5sums, APT anchor cross-verification, and forgery detection."""

    def test_verified_anchored_and_unanchored_tier_a(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_path = root / "usr" / "bin" / "hello"
            bin_path.parent.mkdir(parents=True)
            data = b"benign-packaged-binary"
            bin_path.write_bytes(data)
            md5 = hashlib.md5(data).hexdigest()

            info_dir = root / "var" / "lib" / "dpkg" / "info"
            info_dir.mkdir(parents=True)
            (info_dir / "hello.md5sums").write_text(f"{md5}  usr/bin/hello\n", encoding="utf-8")

            # Unanchored local dpkg MUST NOT verify Tier-A path or bypass ClamAV.
            unanchored = rp.DpkgProvenanceOracle(root)
            v_un = unanchored.verify_path("/usr/bin/hello", is_tier_a=True)
            self.assertEqual(v_un.status, "unanchored")
            self.assertFalse(v_un.anchored)
            self.assertFalse(rp.can_bypass_clamav("/usr/bin/hello", v_un, "T0", is_tier_a=True))

            # Same unanchored entry on non-Tier-A path is allowed if clean.
            v_non_a = unanchored.verify_path("/usr/bin/hello", is_tier_a=False)
            self.assertEqual(v_non_a.status, "verified")
            self.assertTrue(rp.can_bypass_clamav("/usr/bin/hello", v_non_a, "T0", is_tier_a=False))
            self.assertFalse(rp.can_bypass_clamav("/usr/bin/hello", v_non_a, "T2", is_tier_a=False))

            # Anchored dpkg matching APT anchor verifies cleanly and allows bypass when static tier is clean.
            anchored = rp.DpkgProvenanceOracle(root, apt_anchors={"/usr/bin/hello": md5})
            v_ok = anchored.verify_path("/usr/bin/hello", is_tier_a=True)
            self.assertEqual(v_ok.status, "verified")
            self.assertTrue(v_ok.anchored)
            self.assertTrue(rp.can_bypass_clamav("/usr/bin/hello", v_ok, "T0", is_tier_a=True))

    def test_detects_forged_local_db_and_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_path = root / "usr" / "bin" / "ls"
            bin_path.parent.mkdir(parents=True)
            trojan = b"trojanized-binary"
            bin_path.write_bytes(trojan)
            trojan_md5 = hashlib.md5(trojan).hexdigest()
            good_md5 = hashlib.md5(b"authentic-ls").hexdigest()

            info_dir = root / "var" / "lib" / "dpkg" / "info"
            info_dir.mkdir(parents=True)
            (info_dir / "coreutils.md5sums").write_text(
                f"{trojan_md5}  usr/bin/ls\n"
                f"{good_md5}  ../../etc/shadow\n",
                encoding="utf-8",
            )

            oracle = rp.DpkgProvenanceOracle(root, apt_anchors={"/usr/bin/ls": good_md5})
            verdict = oracle.verify_path("/usr/bin/ls", is_tier_a=True)
            self.assertEqual(verdict.status, "forged")
            self.assertTrue(verdict.forged_db)
            self.assertTrue(verdict.tampered)
            self.assertFalse(rp.can_bypass_clamav("/usr/bin/ls", verdict, "T0", is_tier_a=True))
            self.assertTrue(any("path_traversal" in a for a in oracle.db_anomalies))

    def test_rejects_symlink_escape_for_md5sums(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as outside:
            root = Path(tmp)
            secret = Path(outside) / "evil.md5sums"
            secret.write_text(f"{'a' * 32}  usr/bin/evil\n", encoding="utf-8")
            info_dir = root / "var" / "lib" / "dpkg" / "info"
            info_dir.mkdir(parents=True)
            (info_dir / "evil.md5sums").symlink_to(secret)

            oracle = rp.DpkgProvenanceOracle(root)
            oracle.load()
            self.assertIn("evil", oracle.forged_packages)
            self.assertNotIn("/usr/bin/evil", oracle.local_md5)


class TestRpmAndPacmanOracles(unittest.TestCase):
    """Tests for read-only SQLite RPM DB and bounded gzip pacman mtree."""

    def test_rpm_sqlite_header_decoding_match_and_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            good = b"authentic-sudo-bytes"
            good_sha = hashlib.sha256(good).hexdigest()
            target = root / "usr" / "bin" / "sudo"
            target.parent.mkdir(parents=True)
            target.write_bytes(good)

            db_path = root / "usr" / "lib" / "sysimage" / "rpm" / "rpmdb.sqlite"
            db_path.parent.mkdir(parents=True)
            conn = sqlite3.connect(db_path)
            conn.execute("CREATE TABLE Packages (hnum INTEGER PRIMARY KEY, blob BLOB)")
            conn.execute("INSERT INTO Packages (blob) VALUES (?)", (_build_rpm_header("sudo", "/usr/bin/", "sudo", good_sha),))
            conn.commit()
            conn.close()

            oracle = rp.RpmProvenanceOracle(root, anchor_verified=True)
            v_ok = oracle.verify_path("/usr/bin/sudo", is_tier_a=True)
            self.assertEqual(v_ok.status, "verified")
            self.assertEqual(v_ok.package, "sudo")
            self.assertEqual(v_ok.digest_alg, "sha256")

            target.write_bytes(b"trojan-sudo-bytes")
            v_bad = oracle.verify_path("/usr/bin/sudo", is_tier_a=True)
            self.assertEqual(v_bad.status, "mismatch")
            self.assertTrue(v_bad.tampered)

            # Without anchor, Tier-A RPM entry must not bypass.
            unanchored = rp.RpmProvenanceOracle(root, anchor_verified=False)
            target.write_bytes(good)
            v_un = unanchored.verify_path("/usr/bin/sudo", is_tier_a=True)
            self.assertEqual(v_un.status, "unanchored")
            self.assertFalse(rp.can_bypass_clamav("/usr/bin/sudo", v_un, "T0", is_tier_a=True))

            # Reject intermediate directory symlinks inside root (RC-10).
            decoy_dir = root / "decoy_rpm"
            decoy_dir.mkdir()
            decoy_db = decoy_dir / "rpmdb.sqlite"
            dconn = sqlite3.connect(decoy_db)
            dconn.execute("CREATE TABLE Packages (hnum INTEGER PRIMARY KEY, blob BLOB)")
            dconn.execute("INSERT INTO Packages (blob) VALUES (?)", (_build_rpm_header("sudo", "/usr/bin/", "sudo", good_sha),))
            dconn.commit()
            dconn.close()
            sym_parent = root / "var" / "lib"
            sym_parent.mkdir(parents=True, exist_ok=True)
            (sym_parent / "rpm").symlink_to(decoy_dir)
            sym_oracle = rp.RpmProvenanceOracle(root, rpmdb_rel_path="var/lib/rpm/rpmdb.sqlite", anchor_verified=True)
            sym_oracle.load()
            self.assertEqual(sym_oracle.entries, {})
            self.assertIsNone(sym_oracle._resolve_db_path())

    def test_dpkg_non_md5_anchor_verification_and_zero_digest_fail_closed(self) -> None:
        # RC-01: SHA-256/SHA-1/SHA-512 APT anchors must actually be verified against file bytes.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_path = root / "usr" / "bin" / "tool"
            bin_path.parent.mkdir(parents=True)
            data = b"authentic-tool-bytes"
            bin_path.write_bytes(data)
            md5 = hashlib.md5(data).hexdigest()
            sha1 = hashlib.sha1(data).hexdigest()
            sha256 = hashlib.sha256(data).hexdigest()
            sha512 = hashlib.sha512(data).hexdigest()

            info_dir = root / "var" / "lib" / "dpkg" / "info"
            info_dir.mkdir(parents=True)
            (info_dir / "tool.md5sums").write_text(f"{md5}  usr/bin/tool\n", encoding="utf-8")

            # Matching SHA-256 / SHA-1 / SHA-512 anchors verify cleanly.
            for good_anchor in (sha1, sha256, sha512):
                v_ok = rp.DpkgProvenanceOracle(root, apt_anchors={"/usr/bin/tool": good_anchor}).verify_path(
                    "/usr/bin/tool", is_tier_a=True
                )
                self.assertEqual(v_ok.status, "verified")
                self.assertTrue(v_ok.anchored)
                self.assertTrue(rp.can_bypass_clamav("/usr/bin/tool", v_ok, "T0", is_tier_a=True))

            # Contradicting SHA-256 anchor must reject as forged.
            bad_sha256 = "f" * 64
            v_bad = rp.DpkgProvenanceOracle(root, apt_anchors={"/usr/bin/tool": bad_sha256}).verify_path(
                "/usr/bin/tool", is_tier_a=True
            )
            self.assertEqual(v_bad.status, "forged")
            self.assertTrue(v_bad.tampered)
            self.assertFalse(rp.can_bypass_clamav("/usr/bin/tool", v_bad, "T0", is_tier_a=True))

            # Missing file with only MD5 passed and SHA-256 anchor must fail closed (never verified).
            bin_path.unlink()
            v_miss = rp.DpkgProvenanceOracle(root, apt_anchors={"/usr/bin/tool": bad_sha256}).verify_path(
                "/usr/bin/tool", actual_digest=md5, is_tier_a=True
            )
            self.assertNotEqual(v_miss.status, "verified")
            self.assertFalse(v_miss.anchored)
            self.assertFalse(rp.can_bypass_clamav("/usr/bin/tool", v_miss, "T0", is_tier_a=True))

            # Caller passing explicit file_sha256 can still verify/catch contradiction without disk read.
            v_kw_bad = rp.DpkgProvenanceOracle(root, apt_anchors={"/usr/bin/tool": bad_sha256}).verify_path(
                "/usr/bin/tool", file_md5=md5, file_sha256=sha256, is_tier_a=True
            )
            self.assertEqual(v_kw_bad.status, "forged")
            v_kw_ok = rp.DpkgProvenanceOracle(root, apt_anchors={"/usr/bin/tool": sha256}).verify_path(
                "/usr/bin/tool", file_md5=md5, file_sha256=sha256, is_tier_a=True
            )
            self.assertEqual(v_kw_ok.status, "verified")

        # RC-11: verify_artifact must never return verified with zero digest fields.
        zero_dig = rp.verify_artifact({
            "layer": "L4",
            "payload": {"path": "/usr/bin/empty", "in_package_manifest": True, "provenance_anchored": True},
        })
        self.assertEqual(zero_dig["status"], "unverified_missing_digest")
        self.assertNotEqual(zero_dig["status"], "verified")

    def test_pacman_gzip_mtree_valid_and_bomb_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = b"authentic-grep"
            sha = hashlib.sha256(data).hexdigest()
            grep_path = root / "usr" / "bin" / "grep"
            grep_path.parent.mkdir(parents=True)
            grep_path.write_bytes(data)

            pkg_dir = root / "var" / "lib" / "pacman" / "local" / "grep-3.11-1"
            pkg_dir.mkdir(parents=True)
            (pkg_dir / "desc").write_text("%NAME%\ngrep\n%VERSION%\n3.11-1\n", encoding="utf-8")
            mtree_text = (
                "#mtree\n"
                f"./usr/bin/grep type=file sha256digest={sha}\n"
                f"./../../etc/passwd type=file sha256digest={sha}\n"
            ).encode("utf-8")
            (pkg_dir / "mtree").write_bytes(gzip.compress(mtree_text))

            oracle = rp.PacmanProvenanceOracle(root, anchor_verified=True)
            verdict = oracle.verify_path("/usr/bin/grep", is_tier_a=True)
            # Traversal inside grep's mtree marks the package forged!
            self.assertTrue(verdict.forged_db)
            self.assertTrue(any("pacman_path_traversal" in a for a in oracle.db_anomalies))

            # Clean mtree passes.
            clean_mtree = f"#mtree\n./usr/bin/grep type=file sha256digest={sha}\n".encode("utf-8")
            (pkg_dir / "mtree").write_bytes(gzip.compress(clean_mtree))
            clean_oracle = rp.PacmanProvenanceOracle(root, anchor_verified=True)
            v_ok = clean_oracle.verify_path("/usr/bin/grep", is_tier_a=True)
            self.assertEqual(v_ok.status, "verified")

            # Gzip bomb (>16 MiB decompressed) MUST be rejected cleanly.
            bomb_dir = root / "var" / "lib" / "pacman" / "local" / "bomb-1.0-1"
            bomb_dir.mkdir(parents=True)
            (bomb_dir / "desc").write_text("%NAME%\nbomb\n", encoding="utf-8")
            bomb_payload = gzip.compress(b"A" * (rp.MAX_MANIFEST_BYTES + 4096), compresslevel=9)
            self.assertLess(len(bomb_payload), 128 * 1024)
            (bomb_dir / "mtree").write_bytes(bomb_payload)

            bomb_oracle = rp.PacmanProvenanceOracle(root, anchor_verified=True)
            bomb_oracle.load()
            self.assertIn("bomb", bomb_oracle.forged_packages)
            self.assertTrue(any("bomb" in a for a in bomb_oracle.db_anomalies))


class TestElfFdoNoteAndCorpus(unittest.TestCase):
    """Tests for ELF `.note.package` parsing and corpus L4 fixtures."""

    def test_parse_elf_fdo_note_all_architectures(self) -> None:
        meta = {"type": "deb", "name": "openssh-server", "version": "1:9.6p1-1"}
        for is_64 in (True, False):
            for le in (True, False):
                elf = _build_elf_with_fdo_note(meta, is_64bit=is_64, little_endian=le)
                parsed = rp.parse_elf_fdo_package_note(elf)
                self.assertEqual(parsed, meta, f"failed for 64={is_64} le={le}")

        # Truncated / corrupt ELF returns None without crashing.
        self.assertIsNone(rp.parse_elf_fdo_package_note(b"\x7fELF\x02\x01" + b"\x00" * 10))
        self.assertIsNone(rp.parse_elf_fdo_package_note(b"not-an-elf"))

    def test_corpus_l4_and_benign_twins(self) -> None:
        corpus_path = REPO_ROOT / "research" / "offline_rescue_v2" / "corpus" / "rescue_v2_corpus.json"
        corpus = json.loads(corpus_path.read_text(encoding="utf-8"))
        for threat in corpus["threats"]:
            if threat["layer"] == "L4":
                res = rp.verify_artifact(threat)
                self.assertTrue(res["detected"], f"Missed L4 threat {threat['id']}: {res}")
                if threat["id"] == "T17_FORGED_LOCAL_DPKG_MD5SUMS":
                    self.assertTrue(res["forged_db"])

        for twin in corpus["benign_twins"]:
            if twin["id"].startswith(("B04_", "B05_", "B06_")):
                res = rp.verify_artifact(twin)
                self.assertFalse(res["detected"], f"False positive on {twin['id']}: {res}")
                self.assertEqual(res["status"], "verified")
                self.assertTrue(res["anchored"])

    def test_w1a_rpmdb_rejects_recursive_view_packages(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            db_path = root / "usr" / "lib" / "sysimage" / "rpm" / "rpmdb.sqlite"
            db_path.parent.mkdir(parents=True)
            conn = sqlite3.connect(str(db_path))
            try:
                conn.execute(
                    "CREATE VIEW Packages AS WITH RECURSIVE cnt(x) AS "
                    "(SELECT 1 UNION ALL SELECT x+1 FROM cnt WHERE x < 1000000) "
                    "SELECT x AS blob FROM cnt"
                )
                conn.commit()
            finally:
                conn.close()
            oracle = rp.RpmProvenanceOracle(root)
            oracle.load()
            self.assertEqual(oracle.entries, {})
            self.assertTrue(
                any(a == "rpm_packages_not_table" or a.startswith("rpm_sqlite_error:") for a in oracle.db_anomalies),
                oracle.db_anomalies,
            )

    def test_w1b_rpmdb_rejects_generated_zeroblob_and_checks_constraints(self) -> None:
        ddls = (
            (
                "CREATE TABLE Packages (id INT, blob BLOB GENERATED ALWAYS AS (zeroblob(100000000)) VIRTUAL)",
                "INSERT INTO Packages (id) VALUES (1)",
            ),
            (
                "CREATE TABLE Packages (id INT CHECK (length(blob) >= 0), blob BLOB)",
                None,
            ),
        )
        for idx, (ddl, ins) in enumerate(ddls):
            with self.subTest(case=idx), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                db_path = root / "usr" / "lib" / "sysimage" / "rpm" / "rpmdb.sqlite"
                db_path.parent.mkdir(parents=True)
                conn = sqlite3.connect(str(db_path))
                try:
                    conn.execute(ddl)
                    if ins:
                        conn.execute(ins)
                    conn.commit()
                finally:
                    conn.close()
                oracle = rp.RpmProvenanceOracle(root)
                oracle.load()
                self.assertEqual(oracle.entries, {})
                self.assertIn("rpm_packages_not_table", oracle.db_anomalies)


if __name__ == "__main__":
    unittest.main()

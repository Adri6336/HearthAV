#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""Validate an installed SteamOS desktop scanner in a disposable test guest."""
import argparse
import hashlib
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import zipfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path, help="Trusted setup file used for this test")
    parser.add_argument("sha256", help="Expected hash of that specific build")
    parser.add_argument("--refresh", action="store_true", help="Also run the online definition updater")
    args = parser.parse_args()
    if not __debug__ or not os.geteuid() or platform.freedesktop_os_release()["ID"] != "steamos":
        parser.error("Run as an ordinary SteamOS desktop user with assertions enabled.")
    home = Path.home()
    app = home / ".local/share/hearthav-desktop"
    assert hashlib.sha256(args.bundle.read_bytes()).hexdigest() == args.sha256
    assert (app / ".desktop-install").is_file()
    assert (app.parent / "applications/hearthav-desktop.desktop").is_file()
    assert not (home / ".config/systemd/user/hearthav-desktop.service").exists()
    assert not Path("/usr/bin/hearth-ctl").exists()
    assert not Path("/usr/bin/hearthav").exists()
    with zipfile.ZipFile(args.bundle) as bundle:
        for key in ("hearthav", "scanner.py", "desktop.py", "steam.py", "hearthprobe_containers.py"):
            assert (app / key).read_bytes() == bundle.read(key), key
    print("PASS installed desktop files", args.sha256, flush=True)

    sys.path.insert(0, str(app))
    import steam
    image = (app / "image.id").read_text().strip()
    if args.refresh:
        subprocess.run(steam.updater(image), timeout=600, check=True)
    for base in ("main", "daily", "bytecode"):
        assert any((steam.DATABASE / f"{base}.{ext}").is_file() for ext in ("cvd", "cld")), base
    if hasattr(steam, "needs_update"):  # Absent from the previous release.
        assert not steam.needs_update()

    def scan(*args, expected=0):
        cmd = steam.run(image, *args, app=app, database=steam.DATABASE, display=True)
        assert "--network=none" in cmd
        result = subprocess.run(cmd, text=True, capture_output=True, timeout=180)
        print(result.stdout, result.stderr, flush=True)
        assert result.returncode == expected
        return result.stdout

    scan("python3", "-IB", "-c", """
import socket, sys
sys.path.insert(0, "/opt/hearthav")
import desktop
assert desktop.HOME_ONLY
assert all(name == "lo" for _, name in socket.if_nameindex())
print("PASS home-only mode and loopback-only networking")
""")
    # The industry-standard, non-executable EICAR marker, built in memory.
    marker = (b"X5O!P%@AP[4" + bytes([92]) + b"PZX54(P^)7CC)7}$" +
              b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")
    with tempfile.TemporaryDirectory(dir=home) as temp:
        clean, test = Path(temp) / "clean.txt", Path(temp) / "inert.txt"
        clean.write_bytes(b"ordinary test notes\n")
        test.write_bytes(marker)
        output = scan("/opt/hearthav/hearthav", "scan", str(clean), str(test), expected=1)
        assert "[MATCH] " + str(test) in output and "eicar" in output.lower()
        assert "2 files" in output and "1 signature hits" in output
        assert "0 heuristic flags" in output and "0 limits" in output and "0 errors" in output
        assert clean.read_bytes() == b"ordinary test notes\n" and test.read_bytes() == marker
    print("PASS manual scan, clean control and unchanged fixtures")


if __name__ == "__main__":
    main()

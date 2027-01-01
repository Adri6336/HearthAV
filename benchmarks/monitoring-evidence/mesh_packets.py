#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise actual desktop packets against the private hearthd parser in a guest copy."""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import shutil
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
PRODUCT = HERE.parents[1] / "HearthAV"
sys.path.insert(0, str(PRODUCT / "tests"))
import _paths  # noqa: F401
import hearth_mesh_bridge as bridge


def receive(listener: socket.socket) -> list[bytes]:
    frames = []
    for _ in range(3):
        peer, _ = listener.accept()
        with peer:
            peer.settimeout(3)
            data = peer.recv(513)
            if not 0 < len(data) <= 512 or b"canary" in data:
                raise ValueError("invalid desktop observation")
            frames.append(data)
            peer.sendall(b"ok")
    return frames


def capture(where: Path) -> list[bytes]:
    path = where / "wall-cues"
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as listener:
        listener.settimeout(3)
        listener.bind(str(path))
        listener.listen(3)
        with ThreadPoolExecutor(max_workers=1) as workers:
            packets = workers.submit(receive, listener)
            for tampered in (False, True):
                verdict = {
                    "e_deep": 2.8,
                    "provenance": {"tampered": tampered},
                    "opinion": {"u": 0.9, "dissonance": 0.6},
                }
                bridge.handle_deep_probe_result(
                    object(), 4312, where / "canary", (7, 101), verdict,
                    sock_path=path, verify_owner=False,
                )
            report = {"tier_num": 4, "extracted_iocs": {"domains": ["canary.invalid"]}}
            if not bridge.emit_hearthshell_intent(report, sock_path=path, verify_owner=False):
                raise RuntimeError("missing intent acknowledgement")
            return packets.result()


def main() -> None:
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        packets = capture(root)
        core = root / "core"
        shutil.copytree(PRODUCT / "core", core, ignore=shutil.ignore_patterns("target"))
        for part in ("sensor", "lsm"):
            shutil.copytree(PRODUCT / "confinement" / part, root / "confinement" / part)
        src = core / "bins/hearthd/src"
        for i, packet in enumerate(packets):
            (src / f"desktop{i}.json").write_bytes(packet)
        shutil.copyfile(HERE / "mesh_packets.rs", src / "mesh_packets.rs")
        with (src / "mesh_orch.rs").open("a", encoding="utf-8") as module:
            module.write('\n#[cfg(test)]\n#[path = "mesh_packets.rs"]\nmod desktop_wire;\n')
        result = subprocess.run(
            ["cargo", "test", "--locked", "--offline", "-p", "hearthd",
             "--features", "live", "desktop_packets"],
            cwd=core, stdout=subprocess.PIPE, text=True,
        )
        print(result.stdout)
        result.check_returncode()
        if "test result: ok. 1 passed" not in result.stdout:
            raise RuntimeError("desktop interoperability test was not executed")
        print(json.dumps({"packet_bytes": [len(p) for p in packets]}))


if __name__ == "__main__":
    main()

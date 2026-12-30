"""Small offline reproducer for the two Python send paths and the Rust parser boundary."""

import ctypes
import json
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from inventory import check_contract
from public import BASELINE, canonical, digest
from sources import MONITORING, build, source_hashes


def main():
    source_hashes()
    sys.path.insert(0, str(MONITORING))
    from inputs import make_inputs
    data = make_inputs()
    check_contract(data)
    with tempfile.TemporaryDirectory(prefix="utd-wire-") as work:
        binary, _ = build(Path(work), canonical(data))
        native = ctypes.CDLL(str(binary))
        native.c0_replay.argtypes = []
        native.c0_replay.restype = ctypes.c_char_p
        results = json.loads(native.c0_replay())
    print("Baseline", BASELINE)
    for name, plane in (("intent", "intent"), ("deep_probe", "static")):
        frame = data["frames"][name].encode("ascii")
        observed = results["frames"][name]
        control = results["receiver"][plane]
        print(name, len(frame), "bytes", digest(frame))
        print("  Python sender", frame.decode())
        print("  Rust parse", observed)
        print("  Native control", data["receiver"][plane])
        print("  Control parsed as", control and control["plane"])
        if observed is not None or control is None or control["plane"] != plane:
            raise SystemExit("Changed baseline or failed control")


if __name__ == "__main__":
    main()

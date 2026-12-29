#!/usr/bin/env python3
"""Exercise only the existing pure roster and gate validators with fictitious inputs."""
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[4]
APP = ROOT / "HearthAV"
sys.path[:0] = [str(APP / "src" / name) for name in ("audit_policy", "unified_core")]
import guard
import managed
import generation


def roster(count):
    return "".join(f"lab{i}:x:{1000+i}:{1000+i}::/home/lab{i}:/bin/sh\n" for i in range(count))


def measure():
    root = "root:x:0:0::/root:/bin/sh\n"
    service = "uploads:x:234:234::/srv/uploads:/usr/sbin/nologin\n"
    cases = {
        "root_only": root, "service_only": root + service,
        "service_high_uid": root + service.replace(":234:234:", ":2100:2100:"),
        "interactive": root + roster(1), "mixed": root + service + roster(1),
        "nonstandard_home": root + roster(1).replace("/home/", "/srv/"),
        "boundary_64": root + roster(64), "boundary_65": root + roster(65),
    }
    outcomes = {}
    for name, data in cases.items():
        try:
            selected = guard.desktop_accounts(data)
        except ValueError as exc:
            outcomes[name] = {"error": str(exc)}
        else:
            outcomes[name] = {"selected_uids": sorted(selected),
                              "account_unit_count": len(managed.unit_names(selected))}
    gate = {}
    for directory in ("/home/lab0/uploads", "/srv/uploads", "/var/home/lab0/uploads"):
        try:
            managed.defense_policies({"gate": "1000 shadow " + directory + "\n"}, {1000: "lab0"})
        except ValueError as exc:
            gate[directory] = str(exc)
        else:
            gate[directory] = "accepted"
    sources = [Path(m.__file__) for m in (guard, managed, generation)]
    sources.append(APP / "src/audit_policy/shipping_manifest.json")
    return {
        "type": "direct Python function calls, synthetic data, no service activation",
        "release": guard.RELEASE, "rosters": outcomes, "python_gate": gate,
        "bundle_files": sorted(generation.PAYLOAD),
        "source_sha256": {str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest()
                          for p in sources},
    }


if __name__ == "__main__":
    print(json.dumps(measure(), indent=2, sort_keys=True))

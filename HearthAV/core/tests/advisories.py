#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare registry versions against a local RustSec checkout using Rust semver."""
from pathlib import Path
import json
import subprocess
import sys
import tempfile

try:
    import tomllib
except ImportError:
    import tomli as tomllib


CORE = Path(__file__).resolve().parents[1]
CHECK = r"""
fn main() {
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let mut fields = line.split('\t');
        let version = fields.next().unwrap().parse::<semver::Version>().unwrap();
        let allowed = fields.map(|s| s.parse::<semver::VersionReq>().unwrap()).collect::<Vec<_>>();
        println!("{}", allowed.iter().any(|range| range.matches(&version)));
    }
}
"""


def check_versions(rows):
    with tempfile.TemporaryDirectory() as tmp:
        helper = Path(tmp)/"compare"
        build = subprocess.check_output(["cargo", "build", "--locked", "--offline", "-p", "semver",
                                         "--message-format=json", "--target-dir", tmp], cwd=CORE, text=True)
        library, = (name for row in map(json.loads, build.splitlines())
                    if row.get("target", {}).get("name") == "semver"
                    for name in row.get("filenames", []) if name.endswith(".rlib"))
        subprocess.run(["rustc", "--edition=2021", "-L", "dependency="+str(Path(tmp)/"debug/deps"),
                        "--extern", "semver="+library, "-o", helper, "-"],
                       input=CHECK, text=True, check=True)
        request = "".join("\t".join([version, *ranges])+"\n" for _, version, _, ranges in rows)
        return subprocess.check_output([helper], input=request, text=True).splitlines()


def check(root):
    if not (root/"crates").is_dir():
        raise ValueError("Supply the root of the local RustSec advisory-db checkout")
    lock = tomllib.loads((CORE/"Cargo.lock").read_text())
    packages = [p for p in lock["package"] if p.get("source", "").startswith("registry+")]
    rows = []
    for package in packages:
        name = package["name"]
        for path in sorted((root/"crates"/name).glob("RUSTSEC-*.md")):
            data = tomllib.loads(path.read_text().split("```toml", 1)[1].split("```", 1)[0])
            entry = data["advisory"]
            if entry.get("withdrawn"):
                continue
            if entry["package"] != name:
                raise ValueError("unexpected package in advisory")
            versions = data.get("versions", {})
            rows.append((name, package["version"], entry, versions.get("patched", [])+versions.get("unaffected", [])))
    if not rows:
        raise ValueError("No advisory ranges were checked")
    print(len(packages), "registry packages and", len(rows), "version checks")
    vulnerability = False
    for (name, version, entry, _), clear in zip(rows, check_versions(rows), strict=True):
        if clear != "true":
            category = entry.get("informational", "vulnerability")
            print(name, version, entry["id"], category)
            vulnerability |= category == "vulnerability"
    return vulnerability


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Usage: advisories.py PATH_TO_RUSTSEC_ADVISORY_DB")
    raise SystemExit(int(check(Path(sys.argv[1]))))

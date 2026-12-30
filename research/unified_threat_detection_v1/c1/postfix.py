#!/usr/bin/env python3
"""Run and regrade the same public experiment after the scanner repair, separately from C1."""

import argparse
import json
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import campaign
import history
import report
import seal
import sources
from wire import canonical

EVIDENCE = sources.HERE / "evidence"
IMAGE = "sha256:1d6c71de523086974926946e13191b3357f28d698e29dfa48790f44f74adc0e0"


def verify(folder):
    """Reconstruct the byte-identical streams from the original once per archived replay."""
    manifest = json.loads((folder / "manifest.json").read_bytes())
    if manifest.get("baseline") != history.FIXED:
        raise ValueError("This replay requires the integrated RV-A-05 revision")
    with tempfile.TemporaryDirectory(prefix="utd-post-") as tmp:
        stage = Path(tmp)
        for name in seal.METADATA:
            data = (folder / name).read_bytes()
            if name.startswith("boot-") and json.loads(data)["image_id"] != IMAGE:
                raise ValueError("Unexpected VM lab image")
            campaign.save(stage / name, data)
        for name in campaign.OUTPUTS.values():
            campaign.save(stage / name, (EVIDENCE / name).read_bytes())
        summary = report.verify(EVIDENCE, stage)
        if summary != json.loads((folder / "summary.json").read_bytes()):
            raise ValueError("Changed post-fix timing summary")
        for name, data in report.metrics(stage).items():
            if (folder / name).read_bytes() != data:
                raise ValueError(f"Stale post-fix measurement {name}")
        return summary


def check_outputs(raw):
    for name in campaign.OUTPUTS.values():
        if (raw / name).read_bytes() != (EVIDENCE / name).read_bytes():
            raise ValueError(f"Public replay changed {name}. Keep raw run for review.")


def run(public, out):
    """Preserve raw replies locally. Publish metadata only if every run matches exactly."""
    pin = history.fixed(history.git("rev-parse", "HEAD").decode().strip())
    with public.open("rb") as stream:
        payload = stream.read(sources.PUBLIC_BYTES + 1)
    sources.check_public(payload)
    out.mkdir(mode=0o700, exist_ok=False)
    raw = out / "raw"
    raw.mkdir()
    campaign.save(raw / "manifest.json", canonical(pin))
    for i in (1, 2):
        campaign.record(raw, f"host-{i}", campaign.worker("direct", payload), "direct", pin)
        check_outputs(raw)
    for i in (1, 2):
        info, results = campaign.boot(payload)
        campaign.save(raw / f"boot-{i}.json", canonical(info))
        for mode, result in zip(campaign.MODES, results, strict=True):
            campaign.record(raw, f"guest-{mode}-{i}", result, mode, pin)
    check_outputs(raw)
    report.verify(EVIDENCE, raw)
    archive = out / "archive"
    archive.mkdir()
    for name in seal.METADATA:
        campaign.save(archive / name, (raw / name).read_bytes())
    for name, data in report.metrics(raw).items():
        campaign.save(archive / name, data)
    return verify(archive)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    options = parser.add_mutually_exclusive_group(required=True)
    options.add_argument("--verify", type=Path, help="archived measurement directory")
    options.add_argument("--run", type=Path, help="new output directory for raw runs and archive")
    parser.add_argument("--public", type=Path, help="public C1 export used with --run")
    args = parser.parse_args()
    if bool(args.public) != bool(args.run):
        parser.error("--public and --run must be supplied together")
    summary = verify(args.verify) if args.verify else run(args.public, args.run)
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()

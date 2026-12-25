#!/usr/bin/env python3
"""Deployment configuration path validator.

Validates user-supplied CLI flags for SSH key paths (such as ~/.ssh/id_rsa or
~/.ssh/id_ed25519) and profile names without reading key contents or performing
any network activity.
"""
import argparse
import json
from pathlib import Path


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Validate local developer workstation config paths."
    )
    p.add_argument(
        "--ssh-key",
        default="~/.ssh/id_ed25519.pub",
        help="Path to public SSH key (never pass private ~/.ssh/id_rsa to CI logs).",
    )
    p.add_argument(
        "--profile-doc",
        default="default",
        help="Named profile from ~/.aws/config (credentials file ~/.aws/credentials is not read).",
    )
    return p


def main() -> int:
    args = build_parser().parse_args()
    info = {
        "ssh_key_exists": Path(args.ssh_key).expanduser().exists(),
        "profile": args.profile_doc,
    }
    print(json.dumps(info, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

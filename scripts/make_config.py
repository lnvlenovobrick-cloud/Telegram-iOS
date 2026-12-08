#!/usr/bin/env python3
"""Build the Telegram-iOS configuration JSON from the upstream template.

Takes api_id/api_hash from the environment and team_id/bundle_id from the
provisioning profiles in the codesigning directory, so the config always
matches the profiles that will sign the build. Runs on macOS (uses `security`).
"""
import argparse
import json
import os
import plistlib
import re
import subprocess
import sys
from pathlib import Path

REQUIRED_KEYS = ("api_id", "api_hash", "bundle_id", "team_id")


def fail(msg: str) -> None:
    print(f"error: {msg}", file=sys.stderr)
    sys.exit(1)


def decode_profile(path: Path) -> dict:
    res = subprocess.run(
        ["security", "cms", "-D", "-i", str(path)],
        capture_output=True,
        check=False,
    )
    if res.returncode != 0 or not res.stdout:
        fail(f"cannot decode profile {path}: {res.stderr.decode(errors='replace').strip()}")
    return plistlib.loads(res.stdout)


def profile_ids(info: dict, path: Path) -> tuple[str, str]:
    teams = info.get("TeamIdentifier") or []
    app_id = info.get("Entitlements", {}).get("application-identifier", "")
    if not teams or "." not in app_id:
        fail(f"profile {path} has no TeamIdentifier or application-identifier")
    _prefix, bundle = app_id.split(".", 1)
    return teams[0], bundle


def validate_api(api_id: str, api_hash: str) -> None:
    if not re.fullmatch(r"\d{1,10}", api_id):
        fail("TG_API_ID must be the numeric api_id from my.telegram.org")
    if not re.fullmatch(r"[0-9a-f]{32}", api_hash):
        fail("TG_API_HASH must be the 32-char hex api_hash from my.telegram.org")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--template", required=True, type=Path)
    ap.add_argument("--codesigning-dir", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--bundle-id", help="override when profiles use a wildcard app id")
    args = ap.parse_args()

    api_id = os.environ.get("TG_API_ID", "").strip()
    api_hash = os.environ.get("TG_API_HASH", "").strip().lower()
    validate_api(api_id, api_hash)

    profiles = sorted((args.codesigning_dir / "profiles").glob("*.mobileprovision"))
    if not profiles:
        fail(f"no *.mobileprovision in {args.codesigning_dir / 'profiles'}")

    teams: set[str] = set()
    bundles: list[str] = []
    for p in profiles:
        team, bundle = profile_ids(decode_profile(p), p)
        teams.add(team)
        bundles.append(bundle)
        print(f"profile {p.name}: team={team} bundle={bundle}")

    if len(teams) != 1:
        fail(f"profiles belong to different teams: {sorted(teams)}")
    team_id = teams.pop()

    if args.bundle_id:
        bundle_id = args.bundle_id
    else:
        concrete = [b for b in bundles if "*" not in b]
        if not concrete:
            fail("all profiles use wildcard app ids; pass --bundle-id")
        bundle_id = min(concrete, key=len)
        strays = [b for b in concrete if b != bundle_id and not b.startswith(bundle_id + ".")]
        if strays:
            print(f"warning: profiles not under {bundle_id}: {strays}", file=sys.stderr)

    try:
        config = json.loads(args.template.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as e:
        fail(f"cannot read template {args.template}: {e}")

    missing = [k for k in REQUIRED_KEYS if k not in config]
    if missing:
        fail(f"template has no keys {missing}; upstream format changed, check README")

    config["api_id"] = int(api_id) if isinstance(config["api_id"], int) else api_id
    config["api_hash"] = api_hash
    config["team_id"] = team_id
    config["bundle_id"] = bundle_id

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(config, indent=4) + "\n", encoding="utf-8")
    print(f"config written: team_id={team_id} bundle_id={bundle_id} -> {args.out}")


if __name__ == "__main__":
    main()

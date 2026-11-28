#!/usr/bin/env python3
"""Set or rotate the owner consent password without echoing or logging it."""
import getpass
import os
import sys
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from owner_auth import make_password_hash

def main() -> int:
    if os.geteuid() != 0:
        print("Run as root, for example: sudo python3 scripts/set-owner-password.py", file=sys.stderr)
        return 2
    if not sys.stdin.isatty():
        print("Interactive terminal required; never pass your password as CLI arguments.", file=sys.stderr)
        return 2
    first = getpass.getpass("New owner password (14-128 characters): ")
    second = getpass.getpass("Repeat password: ")
    if first != second:
        print("Passwords do not match.", file=sys.stderr)
        return 2
    try:
        stored = make_password_hash(first)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    destination = ROOT / "data/secrets/owner-password-hash"
    destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=".owner-", dir=destination.parent)
    try:
        os.write(fd, (stored + "\n").encode("ascii"))
        os.fsync(fd)
        os.fchmod(fd, 0o400)
        os.fchown(fd, 10001, 0)
    finally:
        os.close(fd)
    os.replace(temporary, destination)
    print("Password hash saved. Recreating MCP container to refresh its read-only bind mount...")
    try:
        subprocess.run(["docker", "compose", "up", "-d", "--no-deps", "--force-recreate", "mcp"], cwd=ROOT, check=True)
        subprocess.run(["bash", "scripts/smoke-test.sh"], cwd=ROOT, check=True)
    except (OSError, subprocess.CalledProcessError):
        print("Password saved, but service restart/smoke failed. Fix Docker before authorizing clients.", file=sys.stderr)
        return 1
    print("Owner password active. Existing OAuth access tokens remain valid; revoke separately if needed.")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())

"""Polling outbound read-only agent for Windows, Linux and Termux.

Never runs commands, reads files, captures screen or changes VPN.
Requires manual owner approval and HTTPS endpoint.
"""
import argparse
import json
import os
import platform
import secrets
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

import urllib.error
import urllib.request
from readonly_worker import run_readonly_job



def endpoint(value):
    parsed = urlsplit(value)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("A valid HTTPS gateway URL is required")
    if parsed.path.rstrip("/") != "/mcplunex":
        raise ValueError("Expected public gateway https://host/mcplunex")
    return value.rstrip("/")


def save_identity(path: Path, identity: dict):
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise ValueError("Unsafe identity file")
    path.parent.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        os.chmod(path.parent, 0o700)
    # refuse overwriting an existing identity
    with path.open("x", encoding="utf-8") as file:
        json.dump(identity, file)
        file.write("\n")
    if os.name == "posix":
        os.chmod(path, 0o600)


def detect_platform():
    if os.environ.get("ANDROID_ROOT") or sys.platform == "android":
        return "android"
    if sys.platform == "win32":
        return "windows"
    return "linux"


class GatewayClient:
    def __init__(self, base: str):
        self.base = endpoint(base)

    def request(self, method: str, path: str, *, json_data=None, headers=None):
        data = json.dumps(json_data or {}, separators=(",", ":")).encode("utf-8")
        request = urllib.request.Request(self.base + path, data=data, method=method,
            headers={"Content-Type": "application/json", "Accept": "application/json", **(headers or {})})
        try:
            with urllib.request.urlopen(request, timeout=15) as result:
                return result.status, json.loads(result.read(8192))
        except urllib.error.HTTPError as error:
            return error.code, {}


def call(client, method, path, **kwargs):
    status, payload = client.request(method, path, json_data=kwargs.get("json"), headers=kwargs.get("headers"))
    if status < 200 or status >= 300:
        raise ValueError(f"Gateway returned HTTP {status}")
    return payload


def enroll(client, display_name: str, kind: str, identity_path: Path):
    if identity_path.exists():
        raise ValueError("Identity already exists: use monitor instead")
    nonce = secrets.token_urlsafe(36)
    pairing = call(client, "POST", "/agent/pair/start", json={
        "label": display_name,
        "device_type": kind,
        "client_nonce": nonce
    })
    print("Pair this agent using the owner's secure approval page.", flush=True)
    print("Pairing request:", pairing["request_id"], flush=True)
    print("One-time code:", pairing["pairing_code"], flush=True)
    print("The one-time code is NOT an API key.", flush=True)
    for _ in range(120):
        time.sleep(5)
        status, result = client.request("POST", "/agent/pair/exchange", json_data={
            "request_id": pairing["request_id"],
            "client_nonce": nonce
        })
        if status == 202:
            continue
        if status != 200:
            raise ValueError(f"Pairing exchange HTTP {status}")
        save_identity(identity_path, result)
        print("Device paired. Local credential stored privately.", flush=True)
        return
    raise TimeoutError("Pairing expired")


class TemporaryGatewayFailure(Exception):
    """Transient network/gateway response; not an authorization failure."""


def _status_ok(status: int, operation: str) -> None:
    if status in (401, 403):
        raise PermissionError("Device revoked or credential denied")
    if status == 429 or status >= 500:
        raise TemporaryGatewayFailure("Temporary gateway error")
    if status != 200:
        raise ValueError(f"{operation} HTTP {status}")


def poll_once(client, device_id: str, credential: str, readonly_work: bool) -> None:
    headers = {"Authorization": "Bearer " + credential}
    status, _ = client.request("POST", "/agent/heartbeat",
                               json_data={"device_id": device_id}, headers=headers)
    _status_ok(status, "Heartbeat")
    print("Read-only agent heartbeat acknowledged", time.strftime("%Y-%m-%d %H:%M:%S"), flush=True)
    if not readonly_work:
        return
    status, response = client.request("POST", "/agent/work/lease",
                                      json_data={"device_id": device_id}, headers=headers)
    _status_ok(status, "Readonly work lease")
    job = response.get("job")
    if job is None:
        return
    # The agent executes one built-in host.info function only.
    # No shell commands, input payloads or file paths are supported.
    result = run_readonly_job(job)
    complete_status, _ = client.request("POST", "/agent/work/result",
                                        json_data={"device_id": device_id,
                                                   "job_id": job["id"],
                                                   "lease": job["lease"], "result": result},
                                        headers=headers)
    if complete_status != 200:
        print("Read-only result rejected or expired", flush=True)
    else:
        print("Read-only host.info result acknowledged", flush=True)


def monitor(client, identity_path: Path, interval: int, readonly_work: bool = False):
    if not identity_path.is_file():
        raise ValueError("Agent is not enrolled")
    identity = json.loads(identity_path.read_text(encoding="utf-8"))
    credential, device_id = identity["credential"], identity["device_id"]
    retry_delay = interval
    while True:
        try:
            poll_once(client, device_id, credential, readonly_work)
            retry_delay = interval
        except (urllib.error.URLError, TimeoutError, ConnectionError, TemporaryGatewayFailure):
            # Never log URL, Authorization header, device credential or exception text.
            print("Gateway temporarily unreachable; will retry", flush=True)
            retry_delay = min(300, max(interval, retry_delay * 2))
        # Authentication failures still stop the agent. Only transient network
        # outages are retried; owner revoke/deny remains effective.
        time.sleep(retry_delay)

def main(argv=None):
    parser = argparse.ArgumentParser(description="Lunex read-only outbound device agent")
    parser.add_argument("--gateway", default="https://rikagro.ru/mcplunex")
    parser.add_argument("--identity", type=Path, default=Path.home() / ".lunex-agent" / "identity.json")
    sub = parser.add_subparsers(dest="action", required=True)
    pair = sub.add_parser("pair")
    pair.add_argument("--name", default=platform.node()[:64])
    pair.add_argument("--type", choices=("linux", "windows", "android"), default=detect_platform())
    watch = sub.add_parser("monitor")
    watch.add_argument("--interval", type=int, default=30)
    watch.add_argument("--readonly-work", action="store_true", help="Opt-in fixed host.info worker only")
    args = parser.parse_args(argv)
    endpoint(args.gateway)
    client = GatewayClient(args.gateway)
    if args.action == "pair":
        enroll(client, args.name, args.type, args.identity)
    else:
        if not 10 <= args.interval <= 300:
            parser.error("Heartbeat interval must be 10–300s")
        monitor(client, args.identity, args.interval, readonly_work=args.readonly_work)


if __name__ == "__main__":
    main()

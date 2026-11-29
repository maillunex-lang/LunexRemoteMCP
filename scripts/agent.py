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
from typed_worker import run_typed_job
from approved_worker import run_approved_job, ApprovedWorkerError, AliveWatchdog
from sandbox_reader import default_root, read_text_file, SandboxError
from binary_source import BinarySourceError, read_bounded_chunk
import base64

try:
    from exec_grant import (
        LocalGrantReplayLog, load_secret, GrantError, load_owner_public_key,
    )
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from exec_grant import (
        LocalGrantReplayLog, load_secret, GrantError, load_owner_public_key,
    )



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

    def request(self, method: str, path: str, *, json_data=None, headers=None,
                timeout: float = 15):
        data = json.dumps(json_data or {}, separators=(",", ":")).encode("utf-8")
        request = urllib.request.Request(self.base + path, data=data, method=method,
            headers={"Content-Type": "application/json", "Accept": "application/json", **(headers or {})})
        try:
            with urllib.request.urlopen(request, timeout=timeout) as result:
                return result.status, json.loads(result.read(8192))
        except urllib.error.HTTPError as error:
            return error.code, {}
        except TimeoutError:
            raise
        except urllib.error.URLError as error:
            if isinstance(error.reason, TimeoutError) or "timed out" in str(error).lower():
                raise TimeoutError("gateway request timed out") from error
            raise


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


def relay_once(client, device_id: str, credential: str, *, root=None) -> None:
    """One bounded source-only text relay poll. Read-only sandbox, no paths from remote."""
    headers = {"Authorization": "Bearer " + credential}
    status, payload = client.request("POST", "/agent/relay/source",
                                     json_data={"device_id": device_id}, headers=headers)
    if status in (401, 403):
        raise PermissionError("Agent relay authorization rejected")
    if status in (404, 405):
        # Enables phased client rollout against an older gateway safely.
        return
    if status in (429,) or status >= 500:
        raise TemporaryGatewayFailure("Relay temporarily unavailable")
    if status != 200:
        raise ValueError(f"Relay HTTP {status}")
    job = payload.get("job")
    if job is None:
        return
    if not isinstance(job, dict) or set(job) != {"id","filename","lease","deadline_epoch"}:
        raise ValueError("Invalid relay job")
    if type(job["deadline_epoch"]) is not int or int(time.time()) >= job["deadline_epoch"]:
        return
    # Filename is validated locally by sandbox_reader, not a path.
    try:
        data = read_text_file(default_root() if root is None else root, job["filename"])
    except (SandboxError, OSError, UnicodeError):
        print("Relay sandbox file unavailable; ticket expires without transmission", flush=True)
        return
    if data["truncated"]:
        print("Relay sandbox content exceeds limit; ticket expires", flush=True)
        return
    value = data["text"]
    if len(value.encode("utf-8")) > 4096:
        return
    result, _ = client.request("POST", "/agent/relay/submit",
                               json_data={"device_id":device_id, "id":job["id"],
                                          "lease":job["lease"], "text":value}, headers=headers)
    if result == 200:
        print("Relay text accepted for delivery", flush=True)
    elif result not in (409,):
        print("Relay submission refused", flush=True)


def binary_once(client, device_id: str, credential: str,
                *, source_root: Path) -> None:
    """One exact-path, owner-granted source chunk from a locally approved folder.

    It does not execute remote commands or receive arbitrary filesystem read
    access. The operator must explicitly enable this poller and its root.
    """
    headers={"Authorization":"Bearer "+credential}
    status,payload=client.request("POST","/agent/binary/source",
                                  json_data={"device_id":device_id},headers=headers)
    if status in (404,405):
        return
    _status_ok(status,"Binary source")
    job=payload.get("job")
    if job is None:
        return
    required={"id","lease","offset","max_bytes","total_bytes","file_sha256",
              "source_path","deadline_epoch"}
    if not isinstance(job,dict) or set(job)!=required:
        raise ValueError("Invalid binary source job")
    if type(job["deadline_epoch"]) is not int or int(time.time()) >= job["deadline_epoch"]:
        return
    try:
        raw=read_bounded_chunk(
            configured_root=source_root,exact_path=job["source_path"],
            offset=job["offset"],max_bytes=job["max_bytes"],
            expected_size=job["total_bytes"],expected_sha256=job["file_sha256"])
    except (BinarySourceError,OSError):
        # No path or sensitive exception text is emitted to logs.
        print("Binary source denied by local sandbox or file changed",flush=True)
        return
    result,_=client.request("POST","/agent/binary/submit",
                             json_data={"device_id":device_id,"id":job["id"],
                                        "lease":job["lease"],"offset":job["offset"],
                                        "data_base64":base64.b64encode(raw).decode("ascii")},
                             headers=headers)
    if result==200:
        print("Binary fragment submitted",flush=True)
    elif result not in (409,):
        print("Binary fragment not accepted",flush=True)


def _poll_readonly(client, device_id: str, headers: dict) -> None:
    status, response = client.request("POST", "/agent/work/lease",
                                      json_data={"device_id": device_id}, headers=headers)
    _status_ok(status, "Readonly work lease")
    job = response.get("job")
    if job is None:
        return
    # Built-in host.info only — no shell, payloads or paths.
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


def _poll_typed_diag(client, device_id: str, headers: dict) -> None:
    status, response = client.request("POST", "/agent/diag/lease",
                                      json_data={"device_id": device_id}, headers=headers)
    if status in (404, 405):
        return
    _status_ok(status, "Typed diagnostics lease")
    job = response.get("job")
    if job is None:
        return
    # Fixed operation ID only; worker uses stdlib / kernel interfaces.
    result = run_typed_job(job)
    complete_status, _ = client.request(
        "POST", "/agent/diag/result",
        json_data={"device_id": device_id, "job_id": job["id"],
                   "lease": job["lease"], "result": result},
        headers=headers)
    if complete_status != 200:
        print("Typed diagnostics result rejected or expired", flush=True)
    else:
        print("Typed diagnostics acknowledged", flush=True)


def _poll_approved_exec(client, device_id: str, headers: dict, platform_kind: str,
                        *, grant_secret: bytes, owner_pubkey: bytes,
                        replay_log: LocalGrantReplayLog) -> None:
    status, response = client.request(
        "POST", "/agent/exec/lease",
        json_data={"device_id": device_id, "platform": platform_kind}, headers=headers)
    if status in (404, 405):
        return
    _status_ok(status, "Approved exec lease")
    job = response.get("job")
    if job is None:
        return

    def poll_alive() -> tuple[bool, bool]:
        """Return (ok_contact, should_cancel). Short timeout — never blocks local deadline."""
        try:
            alive_status, alive = client.request(
                "POST", "/agent/exec/alive",
                json_data={"device_id": device_id, "job_id": job["id"], "lease": job["lease"]},
                headers=headers, timeout=1.5)
        except (TimeoutError, urllib.error.URLError, ConnectionError, OSError):
            return False, False  # silence handled by AliveWatchdog fail-closed
        if alive_status != 200:
            return True, True
        return True, not bool(alive.get("continue"))

    watchdog = AliveWatchdog(poll_alive, interval=0.4, max_silence=3.0)
    watchdog.start()

    def on_spawned() -> None:
        # Spawn receipt only after Popen succeeded (R4 / R3-MEDIUM-C).
        start_status, _ = client.request(
            "POST", "/agent/exec/started",
            json_data={"device_id": device_id, "job_id": job["id"], "lease": job["lease"]},
            headers=headers, timeout=5)
        if start_status != 200:
            raise ApprovedWorkerError("start receipt rejected")

    result = None
    try:
        try:
            result = run_approved_job(
                job, grant_secret=grant_secret, owner_pubkey=owner_pubkey,
                replay_log=replay_log, cancel_check=watchdog.should_cancel,
                on_spawned=on_spawned, metadata_only=True, require_real_bwrap=True)
        except ApprovedWorkerError:
            print("Approved exec refused by local worker policy", flush=True)
            return
    finally:
        watchdog.stop()
    complete_status, _ = client.request(
        "POST", "/agent/exec/result",
        json_data={"device_id": device_id, "job_id": job["id"], "lease": job["lease"],
                   "command_sha256": job["command_sha256"], "result": result},
        headers=headers)
    if complete_status != 200:
        print("Approved exec result rejected or expired", flush=True)
    else:
        print("Approved exec result acknowledged", flush=True)


def poll_once(client, device_id: str, credential: str, readonly_work: bool,
              *, relay_source: bool = False, binary_source_root: Path | None = None,
              typed_diagnostics: bool = False, approved_exec: bool = False,
              grant_secret: bytes | None = None,
              owner_pubkey: bytes | None = None,
              replay_log: LocalGrantReplayLog | None = None) -> None:
    headers = {"Authorization": "Bearer " + credential}
    status, _ = client.request("POST", "/agent/heartbeat",
                               json_data={"device_id": device_id}, headers=headers)
    _status_ok(status, "Heartbeat")
    print("Read-only agent heartbeat acknowledged", time.strftime("%Y-%m-%d %H:%M:%S"), flush=True)
    if relay_source:
        relay_once(client, device_id, credential)
    if binary_source_root is not None:
        binary_once(client, device_id, credential, source_root=binary_source_root)
    if readonly_work:
        _poll_readonly(client, device_id, headers)
    if typed_diagnostics:
        _poll_typed_diag(client, device_id, headers)
    if approved_exec:
        if grant_secret is None or owner_pubkey is None or replay_log is None:
            raise ValueError("Gate B requires grant secret, owner pubkey and replay log")
        _poll_approved_exec(client, device_id, headers, detect_platform(),
                            grant_secret=grant_secret, owner_pubkey=owner_pubkey,
                            replay_log=replay_log)


def monitor(client, identity_path: Path, interval: int, readonly_work: bool = False,
            *, relay_source: bool = False, binary_source_root: Path | None = None,
            typed_diagnostics: bool = False, approved_exec: bool = False,
            grant_secret: bytes | None = None,
            owner_pubkey: bytes | None = None,
            replay_log: LocalGrantReplayLog | None = None):
    if not identity_path.is_file():
        raise ValueError("Agent is not enrolled")
    identity = json.loads(identity_path.read_text(encoding="utf-8"))
    credential, device_id = identity["credential"], identity["device_id"]
    retry_delay = interval
    while True:
        try:
            poll_once(client, device_id, credential, readonly_work,
                      relay_source=relay_source,
                      binary_source_root=binary_source_root,
                      typed_diagnostics=typed_diagnostics,
                      approved_exec=approved_exec,
                      grant_secret=grant_secret,
                      owner_pubkey=owner_pubkey,
                      replay_log=replay_log)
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
    watch.add_argument("--typed-diagnostics", action="store_true",
                       help="Opt-in M4.4 Gate A fixed diagnostics (os.identity/uptime/disk.free)")
    watch.add_argument("--approved-exec", action="store_true",
                       help="Opt-in M4.4 Gate B Linux one-shot owner-approved commands only")
    watch.add_argument("--exec-grant-secret-file", type=Path, default=None,
                       help="Shared HMAC secret file for lease transport integrity")
    watch.add_argument("--owner-exec-pubkey-file", type=Path, default=None,
                       help="Owner Ed25519 public key file (64 hex chars) for attestation verify")
    watch.add_argument("--exec-replay-db", type=Path,
                       default=Path.home() / ".lunex-agent" / "exec-replay.sqlite3",
                       help="Local durable anti-replay DB for exec grant nonces")
    watch.add_argument("--relay-source", action="store_true",
                       help="Opt-in source-only fixed text sandbox relay, no writes")
    watch.add_argument("--binary-source-root", type=Path, default=None,
                       help="Operator-opted local absolute folder for exact file chunk reads")
    args = parser.parse_args(argv)
    endpoint(args.gateway)
    client = GatewayClient(args.gateway)
    if args.action == "pair":
        enroll(client, args.name, args.type, args.identity)
    else:
        if not 10 <= args.interval <= 300:
            parser.error("Heartbeat interval must be 10–300s")
        if args.binary_source_root is not None and not args.binary_source_root.is_absolute():
            parser.error("Binary source root must be an absolute operator path")
        grant_secret = None
        owner_pubkey = None
        replay_log = None
        if args.approved_exec:
            if detect_platform() == "windows":
                parser.error("Windows Gate B is disabled (no reliable unprivileged isolation)")
            if args.exec_grant_secret_file is None:
                parser.error("--exec-grant-secret-file required with --approved-exec")
            if args.owner_exec_pubkey_file is None:
                parser.error("--owner-exec-pubkey-file required with --approved-exec")
            try:
                grant_secret = load_secret(path=args.exec_grant_secret_file)
            except GrantError:
                parser.error("Invalid exec grant secret file")
            try:
                owner_pubkey = load_owner_public_key(path=args.owner_exec_pubkey_file)
            except GrantError:
                parser.error("Invalid owner exec public key file")
            replay_log = LocalGrantReplayLog(args.exec_replay_db)
        monitor(client, args.identity, args.interval,
                readonly_work=args.readonly_work, relay_source=args.relay_source,
                binary_source_root=args.binary_source_root,
                typed_diagnostics=args.typed_diagnostics,
                approved_exec=args.approved_exec,
                grant_secret=grant_secret,
                owner_pubkey=owner_pubkey,
                replay_log=replay_log)


if __name__ == "__main__":
    main()

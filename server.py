"""Lunex Remote MCP: read-only MVP. No remote command execution or secret exposure."""
import hmac
import os
import platform
import shutil
import socket
import time
from pathlib import Path

from mcp.server.auth.provider import AccessToken
from mcp.server.auth.settings import AuthSettings
from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import AnyHttpUrl

TOKEN_FILE = Path(os.environ.get("LUNEX_REMOTE_TOKEN_FILE", "/etc/lunex-remote/token"))
ALLOWED_ROOT = Path(os.environ.get("LUNEX_REMOTE_READ_ROOT", "/opt/lunex-remote")).resolve()
HOST = os.environ.get("LUNEX_REMOTE_BIND", "127.0.0.1")
PORT = int(os.environ.get("LUNEX_REMOTE_PORT", "18798"))
RESOURCE_URL = os.environ.get("LUNEX_REMOTE_RESOURCE_URL", "https://rikagro.ru/remote/mcp")
ISSUER_URL = os.environ.get("LUNEX_REMOTE_ISSUER_URL", "https://rikagro.ru")

class StaticBearerVerifier:
    async def verify_token(self, token: str) -> AccessToken | None:
        try:
            expected = TOKEN_FILE.read_text(encoding="utf-8").strip()
        except (OSError, UnicodeError):
            return None
        if not expected or not hmac.compare_digest(token.encode(), expected.encode()):
            return None
        return AccessToken(token=token, client_id="lunex-owner", scopes=["remote:read"])

mcp = FastMCP(
    "Lunex Remote",
    instructions="Read-only diagnostics. This server cannot run shell commands, modify files, or control a desktop.",
    host=HOST,
    port=PORT,
    streamable_http_path="/mcp",
    stateless_http=True,
    json_response=True,
    token_verifier=StaticBearerVerifier(),
    auth=AuthSettings(
        issuer_url=AnyHttpUrl(ISSUER_URL),
        resource_server_url=AnyHttpUrl(RESOURCE_URL),
        required_scopes=["remote:read"],
    ),
    transport_security=TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=["127.0.0.1:*", "localhost:*", "rikagro.ru"],
    ),
)

@mcp.tool()
def ping() -> dict:
    """Check that the Lunex Remote MCP service is responding."""
    return {"ok": True, "service": "Lunex Remote MCP", "mode": "read-only", "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}

@mcp.tool()
def vps_info() -> dict:
    """Return non-sensitive VPS OS, CPU count and disk usage."""
    disk = shutil.disk_usage("/")
    return {
        "host": socket.gethostname(),
        "system": platform.system(),
        "release": platform.release(),
        "cpu_count": os.cpu_count(),
        "disk_total_bytes": disk.total,
        "disk_used_bytes": disk.used,
        "disk_free_bytes": disk.free,
    }

@mcp.tool()
def list_files(relative_path: str = ".") -> dict:
    """List names, kinds and sizes beneath the dedicated application folder only."""
    if Path(relative_path).is_absolute():
        return {"error": "Only relative paths are permitted"}
    target = (ALLOWED_ROOT / relative_path).resolve()
    if not target.is_relative_to(ALLOWED_ROOT):
        return {"error": "Path outside application folder"}
    if not target.is_dir():
        return {"error": "Not a directory"}
    entries = []
    for item in sorted(target.iterdir(), key=lambda p: p.name)[:50]:
        if item.name.startswith(".") or item.name in ("__pycache__", "token", "secrets"):
            continue
        if item.is_symlink():
            continue
        entries.append({"name": item.name, "directory": item.is_dir(), "size": item.stat().st_size if item.is_file() else None})
    return {"path": str(target.relative_to(ALLOWED_ROOT)), "entries": entries, "truncated": len(list(target.iterdir())) > 50}

if __name__ == "__main__":
    mcp.run(transport="streamable-http")

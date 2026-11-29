"""Lunex Remote MCP: authenticated, read-only diagnostic gateway."""
import hmac
from html import escape
import os
import secrets
import platform
import shutil
import socket
import time
from pathlib import Path
from urllib.parse import urlparse

from mcp.server.auth.provider import AccessToken
from mcp.server.auth.settings import AuthSettings, ClientRegistrationOptions, RevocationOptions
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import AnyHttpUrl
from starlette.requests import Request
from starlette.responses import JSONResponse, HTMLResponse, RedirectResponse

from oauth_provider import SQLiteOAuthProvider
from roadmap_engine import RoadmapError, current_manifest, organize as organize_roadmap, context as task_context
from device_registry import DeviceRegistry, DeviceError
from security_policy import SecurityPolicy, PolicyError
from task_queue import TaskQueue, TaskError
from owner_session import OwnerSessionStore, COOKIE_NAME, CSRF_COOKIE_NAME, SESSION_TTL
from readonly_work import ReadonlyWorkQueue, WorkError, validate_report
from file_relay import EphemeralFileRelay, FileRelayError
from binary_transfer import BinaryChunkRelay, ChunkRelayError, CHUNK_BYTES
import base64
import binascii
from transfer_grants import TransferGrants, TransferGrantError
from file_broker_queue import WindowsFileQueue, FileQueueError
from transfer_grants import normalized_scope, inside_scope
from panel_delegation import PanelDelegation, PanelDelegationError

TOKEN_FILE = Path(os.environ.get("LUNEX_REMOTE_TOKEN_FILE", "/etc/lunex-remote/token"))
ALLOWED_ROOT = Path(os.environ.get("LUNEX_REMOTE_READ_ROOT", "/opt/lunex-remote")).resolve()
HOST = os.environ.get("LUNEX_REMOTE_BIND", "127.0.0.1")
PORT = int(os.environ.get("LUNEX_REMOTE_PORT", "18798"))
RESOURCE_URL = os.environ.get("LUNEX_REMOTE_RESOURCE_URL", "http://127.0.0.1:18798/mcp")
ISSUER_URL = os.environ.get("LUNEX_REMOTE_ISSUER_URL", "http://127.0.0.1:18798")
AUTH_MODE = os.environ.get("LUNEX_REMOTE_AUTH_MODE", "static")
if AUTH_MODE not in ("static", "oauth"):
    raise ValueError("Invalid LUNEX_REMOTE_AUTH_MODE")
OAUTH_DB = Path(os.environ.get("LUNEX_REMOTE_OAUTH_DB", "/var/lib/lunex-remote/oauth.sqlite3"))
OWNER_PASSWORD_FILE = Path(os.environ.get("LUNEX_REMOTE_OWNER_PASSWORD_FILE", "/etc/lunex-remote/owner-password-hash"))
DEVICE_DB = Path(os.environ.get("LUNEX_REMOTE_DEVICE_DB", "/var/lib/lunex-remote/devices.sqlite3"))
SECURITY_DB = Path(os.environ.get("LUNEX_REMOTE_SECURITY_DB", "/var/lib/lunex-remote/security.sqlite3"))
TASK_DB = Path(os.environ.get("LUNEX_REMOTE_TASK_DB", "/var/lib/lunex-remote/tasks.sqlite3"))
OWNER_SESSION_DB = Path(os.environ.get("LUNEX_REMOTE_OWNER_SESSION_DB", "/var/lib/lunex-remote/owner-sessions.sqlite3"))
READONLY_WORK_DB = Path(os.environ.get("LUNEX_REMOTE_READONLY_WORK_DB", "/var/lib/lunex-remote/readonly-work.sqlite3"))
TRANSFER_GRANTS_DB = Path(os.environ.get("LUNEX_REMOTE_TRANSFER_GRANTS_DB",
                                      str(DEVICE_DB.with_name("transfer-grants.sqlite3"))))
origin = urlparse(RESOURCE_URL)
if origin.scheme not in ("https", "http") or not origin.netloc:
    raise ValueError("Invalid LUNEX_REMOTE_RESOURCE_URL")
if origin.scheme != "https" and origin.hostname not in ("localhost", "127.0.0.1", "::1"):
    raise ValueError("Public MCP URL must use HTTPS")
host_values = os.environ.get("LUNEX_REMOTE_ALLOWED_HOSTS", origin.hostname or "")
allowed_hosts = ["127.0.0.1:*", "localhost:*"] + [x.strip() for x in host_values.split(",") if x.strip()]

class StaticBearerVerifier:
    async def verify_token(self, token: str) -> AccessToken | None:
        try:
            expected = TOKEN_FILE.read_text(encoding="utf-8").strip()
        except (OSError, UnicodeError):
            return None
        if not expected or not hmac.compare_digest(token.encode(), expected.encode()):
            return None
        return AccessToken(token=token, client_id="lunex-owner", scopes=["remote:read"])

oauth_provider = (
    SQLiteOAuthProvider(OAUTH_DB, OWNER_PASSWORD_FILE, ISSUER_URL, RESOURCE_URL) if AUTH_MODE == "oauth" else None
)
device_registry = DeviceRegistry(DEVICE_DB) if AUTH_MODE == "oauth" else None
security_policy = SecurityPolicy(SECURITY_DB) if AUTH_MODE == "oauth" else None
task_queue = TaskQueue(TASK_DB, security_policy) if security_policy else None
owner_sessions = OwnerSessionStore(OWNER_SESSION_DB) if oauth_provider else None
readonly_work = ReadonlyWorkQueue(READONLY_WORK_DB, security_policy) if security_policy else None
file_relay = EphemeralFileRelay(security_policy, device_registry) if security_policy else None
transfer_grants = TransferGrants(TRANSFER_GRANTS_DB, device_registry) if device_registry else None
binary_relay = BinaryChunkRelay(transfer_grants) if transfer_grants else None
panel_delegation = PanelDelegation(OWNER_SESSION_DB) if oauth_provider else None
WINDOWS_FILE_DB = Path(os.environ.get("LUNEX_REMOTE_WINFILE_DB", str(TRANSFER_GRANTS_DB.with_name("windows-file.sqlite3"))))
windows_file_queue = WindowsFileQueue(WINDOWS_FILE_DB, transfer_grants, security_policy) if transfer_grants and security_policy else None


def cleanup_delegated_resources(affected: dict) -> None:
    """Fail closed: rights marked revoked before clean-up; replay on restart."""
    for job_id in affected["jobs"]:
        binary_relay.cancel(job_id,owner_confirmed=True)
    for device_id,job_id in affected["readonly_jobs"]:
        readonly_work.cancel(device_id,job_id)
    for grant_id in affected["grants"]:
        transfer_grants.revoke(grant_id,owner_confirmed=True)
    for device_id in affected["policies"]:
        if any(d["id"]==device_id and d["status"]=="active"
               for d in device_registry.list_devices()):
            security_policy.set_policy(device_id,"deny",actor="owner-delegation-revoked")
    panel_delegation.complete_cleanup()


def expire_delegated_access() -> None:
    """Called on startup, owner dashboard, and authenticated device heartbeats."""
    if not panel_delegation:
        return
    affected=panel_delegation.collect_cleanup()
    if any(affected[key] for key in ("grants","jobs","policies","readonly_jobs")):
        cleanup_delegated_resources(affected)
    if affected["expired_count"] and security_policy:
        security_policy.record_owner_event("panel.delegation.expired")


# Recover incomplete prior owner revocations before accepting HTTP traffic.
expire_delegated_access()

mcp = FastMCP(
    "Lunex Remote",
    instructions="Read-only diagnostics. Cannot run shell commands, write files or control a desktop.",
    host=HOST,
    port=PORT,
    streamable_http_path="/mcp",
    stateless_http=True,
    json_response=True,
    token_verifier=None if oauth_provider else StaticBearerVerifier(),
    auth_server_provider=oauth_provider,
    auth=AuthSettings(
        issuer_url=AnyHttpUrl(ISSUER_URL),
        resource_server_url=AnyHttpUrl(RESOURCE_URL),
        required_scopes=["remote:read"],
        client_registration_options=ClientRegistrationOptions(
            enabled=bool(oauth_provider),
            valid_scopes=["remote:read", "offline_access", "files:transfer"],
            default_scopes=["remote:read", "offline_access"],
        ),
        revocation_options=RevocationOptions(enabled=bool(oauth_provider)),
    ),
    transport_security=TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=allowed_hosts,
    ),
)

@mcp.custom_route("/healthz", methods=["GET"])
async def healthz(request: Request) -> JSONResponse:
    return JSONResponse({"ok": True, "service": "Lunex Remote", "mode": "read-only"})

if oauth_provider:
    @mcp.custom_route("/", methods=["GET"])
    async def consent_view(request: Request) -> HTMLResponse:
        ticket = request.query_params.get("ticket", "")
        details = oauth_provider.pending_details(ticket)
        if details is None:
            if not ticket:
                return HTMLResponse(
                    "<!doctype html><html lang='ru'><meta charset='utf-8'>"
                    "<meta name='viewport' content='width=device-width,initial-scale=1'>"
                    "<title>Lunex Remote</title><h1>Lunex Remote MCP</h1>"
                    "<p>Для подтверждения доступа начните подключение MCP в ChatGPT.</p>"
                    "<p>Ожидание OAuth-запроса. На этой странице нет доступа к файлам или терминалу.</p></html>",
                    headers={"Cache-Control": "no-store", "X-Frame-Options": "DENY"},
                )
            return HTMLResponse("<h1>Authorization request expired or invalid</h1>", status_code=400)
        headers = {
            "Cache-Control": "no-store", "Referrer-Policy": "no-referrer",
            "X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'",
        }
        app_name = escape(str(details["client_name"]))
        destination = escape(str(details["redirect_uri"]))
        scopes = escape(", ".join(details["scopes"]))
        action = escape(ISSUER_URL.rstrip("/") + "/owner/approve", quote=True)
        ticket_html = escape(ticket, quote=True)
        elevated = "files:transfer" in details["scopes"]
        consent_explanation = (
            "FILE TRANSFER REQUEST: this scope lets ChatGPT request exact-file jobs "
            "only inside owner-approved folders. It never grants shell, file deletion "
            "or desktop control. You may revoke folder grants independently."
            if elevated else
            "Read-only diagnostics only. This does not grant shell or desktop control."
        )
        html = (
            "<!doctype html><html lang='en'><meta charset='utf-8'>"
            "<meta name='viewport' content='width=device-width,initial-scale=1'>"
            "<title>Lunex Remote access request</title>"
            "<style>body{font:16px system-ui;max-width:620px;margin:3rem auto;padding:1rem;}"
            "input{font-size:1rem;width:100%;padding:.7rem;box-sizing:border-box;}"
            "button{font-size:1rem;padding:.7rem;margin:.5rem 1rem .5rem 0;}</style>"
            "<h1>Authorize Lunex Remote</h1>"
            f"<p><b>{app_name}</b> requests access to Lunex Remote MCP.</p>"
            f"<p>Redirect destination: <code>{destination}</code></p>"
            f"<p>Requested scopes: <code>{scopes}</code></p>"
            "<p>" + escape(consent_explanation) + "</p>"
            f"<form method='post' action='{action}' id='owner-consent'>"
            f"<input type='hidden' name='ticket' value='{ticket_html}'>"
            "<label>Пароль владельца (не передаётся MCP-клиенту):"
            "<input type='password' name='owner_secret' required autocomplete='off'></label>"
            "<button type='submit' name='decision' value='approve'>Разрешить доступ</button>"
            "<button type='submit' name='decision' value='deny' formnovalidate>Отказать</button>"
            "</form><script>document.getElementById('owner-consent').addEventListener('submit',"
            "function(e){let btn=e.submitter;if(!btn)return;"
            "setTimeout(function(){document.querySelectorAll('#owner-consent button').forEach(function(b){b.disabled=true;});},0);"
            "});</script></html>"
        )
        return HTMLResponse(html, headers=headers)

    def consent_result(destination: str, approved: bool = True):
        from html import escape
        target = escape(destination, quote=True)
        heading = "Доступ разрешён" if approved else "Доступ отклонён"
        return HTMLResponse(
            "<!doctype html><html lang='ru'><meta charset='utf-8'>"
            "<meta name='viewport' content='width=device-width, initial-scale=1'>"
            f"<meta http-equiv='refresh' content='2;url={target}'>"
            "<style>body{font:18px system-ui;max-width:560px;margin:12vh auto;padding:24px}"
            "a{display:inline-block;padding:14px;background:#176b52;color:white;border-radius:8px}</style>"
            f"<h1>{heading}</h1><p>Возвращаемся в ChatGPT…</p>"
            f"<a id='return-chatgpt' href='{target}' rel='noreferrer'>Вернуться в ChatGPT</a>"
            "<p>Если переход не произошёл автоматически, нажмите кнопку.</p></html>",
            headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer",
                     "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"},
        )

    @mcp.custom_route("/owner/approve", methods=["POST"])
    async def consent_submit(request: Request):
        form = await request.form()
        ticket = str(form.get("ticket", ""))
        decision = str(form.get("decision", ""))
        if decision not in ("approve", "deny"):
            return HTMLResponse("<h1>Недопустимый запрос</h1>", status_code=400)
        if oauth_provider.pending_details(ticket) is None:
            if decision == "approve":
                destination = oauth_provider.replay_redirect(ticket)
                if destination:
                    return consent_result(destination)
            return HTMLResponse("<h1>Запрос уже использован или истёк</h1>"
                                "<p>Вернитесь в ChatGPT и начните подключение заново.</p>",
                                status_code=400, headers={"Cache-Control": "no-store"})
        if decision == "approve":
            owner_secret = str(form.get("owner_secret", ""))
            if not oauth_provider.authenticate_owner(ticket, owner_secret):
                return HTMLResponse("Owner authentication failed", status_code=403, headers={"Cache-Control": "no-store"})
        destination = oauth_provider.complete_authorization(ticket, approved=(decision == "approve"))
        if destination is None:
            return HTMLResponse("Authorization request was already used", status_code=400)
        return consent_result(destination, decision == "approve")



if device_registry:
    @mcp.custom_route("/agent/pair/start", methods=["POST"])
    async def device_pair_start(request: Request) -> JSONResponse:
        if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
            return JSONResponse({"error": "JSON body required"}, status_code=415)
        if int(request.headers.get("content-length", "0") or "0") > 2048:
            return JSONResponse({"error": "Request too large"}, status_code=413)
        try:
            data = await request.json()
            result = device_registry.request_pairing(data["label"], data["device_type"], data["client_nonce"])
        except (ValueError, KeyError, TypeError, DeviceError):
            return JSONResponse({"error": "Invalid pairing request"}, status_code=400)
        return JSONResponse(result, status_code=201, headers={"Cache-Control": "no-store"})

    @mcp.custom_route("/agent/pair/exchange", methods=["POST"])
    async def device_pair_exchange(request: Request) -> JSONResponse:
        try:
            data = await request.json()
            result = device_registry.exchange(data["request_id"], data["client_nonce"])
        except (ValueError, KeyError, TypeError, DeviceError):
            return JSONResponse({"error": "Invalid exchange"}, status_code=400)
        if result is None:
            return JSONResponse({"status": "pending"}, status_code=202, headers={"Cache-Control": "no-store"})
        security_policy.record_owner_event("device.paired", device_id=result["device_id"])
        return JSONResponse(result, headers={"Cache-Control": "no-store"})

    @mcp.custom_route("/agent/heartbeat", methods=["POST"])
    async def device_heartbeat(request: Request) -> JSONResponse:
        try:
            credentials = request.headers.get("authorization", "")
            if not credentials.startswith("Bearer "):
                raise ValueError("Missing credential")
            data = await request.json()
            valid = device_registry.heartbeat(data["device_id"], credentials[7:])
            if valid:
                expire_delegated_access()
        except (ValueError, KeyError, TypeError, DeviceError):
            valid = False
        return JSONResponse({"ok": True} if valid else {"error": "Denied"},
                            status_code=200 if valid else 401,
                            headers={"Cache-Control": "no-store"})

    def authenticated_agent(request: Request, device_id: str) -> bool:
        bearer = request.headers.get("authorization", "")
        return (bearer.startswith("Bearer ") and
                device_registry.authenticate(device_id, bearer[7:]) is not None)

    @mcp.custom_route("/agent/work/lease", methods=["POST"])
    async def agent_readonly_lease(request: Request) -> JSONResponse:
        try:
            if len(await request.body()) > 512:
                raise WorkError("Request too large")
            data = await request.json()
            device_id = data["device_id"]
            if not authenticated_agent(request, device_id):
                return JSONResponse({"error":"Denied"}, status_code=401,
                                    headers={"Cache-Control":"no-store"})
            result = readonly_work.lease(device_id)
        except (ValueError, KeyError, TypeError, WorkError):
            return JSONResponse({"error":"Denied"}, status_code=400,
                                headers={"Cache-Control":"no-store"})
        return JSONResponse({"job":result},headers={"Cache-Control":"no-store"})

    @mcp.custom_route("/agent/work/result", methods=["POST"])
    async def agent_readonly_result(request: Request) -> JSONResponse:
        try:
            if len(await request.body()) > 2048:
                raise WorkError("Request too large")
            data = await request.json()
            device_id = data["device_id"]
            if not authenticated_agent(request, device_id):
                return JSONResponse({"error":"Denied"}, status_code=401,
                                    headers={"Cache-Control":"no-store"})
            ok = readonly_work.complete(device_id, data["job_id"], data["lease"], data["result"])
        except (ValueError, KeyError, TypeError, WorkError):
            return JSONResponse({"error":"Invalid result"}, status_code=400,
                                headers={"Cache-Control":"no-store"})
        return JSONResponse({"ok":bool(ok)},status_code=200 if ok else 409,
                            headers={"Cache-Control":"no-store"})

    # M4.3: explicitly permitted text relay. No server-side file or shell access.
    async def relay_body(request: Request, limit: int = 5500) -> dict:
        if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
            raise FileRelayError("JSON request required")
        if int(request.headers.get("content-length", "0") or "0") > limit:
            raise FileRelayError("Request too large")
        body = bytearray()
        async for part in request.stream():
            body.extend(part)
            if len(body) > limit:
                raise FileRelayError("Request too large")
        import json
        parsed = json.loads(body)
        if not isinstance(parsed, dict) or set(parsed) - {"device_id", "id", "lease", "text", "sha256"}:
            raise FileRelayError("Invalid relay shape")
        return parsed

    @mcp.custom_route("/agent/relay/source", methods=["POST"])
    async def relay_claim_source(request: Request) -> JSONResponse:
        try:
            data = await relay_body(request, 300)
            if set(data) != {"device_id"}:
                raise FileRelayError("Invalid source request")
            if not authenticated_agent(request, data["device_id"]):
                return JSONResponse({"error":"Denied"}, status_code=401)
            result = file_relay.claim_source(data["device_id"])
        except (ValueError, KeyError, TypeError, FileRelayError):
            return JSONResponse({"error":"Denied"}, status_code=400)
        return JSONResponse({"job":result}, headers={"Cache-Control":"no-store"})

    @mcp.custom_route("/agent/relay/submit", methods=["POST"])
    async def relay_submit_text(request: Request) -> JSONResponse:
        try:
            data = await relay_body(request)
            if set(data) != {"device_id", "id", "lease", "text"}:
                raise FileRelayError("Invalid submit request")
            if not authenticated_agent(request, data["device_id"]):
                return JSONResponse({"error":"Denied"}, status_code=401)
            ok = file_relay.submit_text(data["device_id"], data["id"], data["lease"], data["text"])
        except (ValueError, KeyError, TypeError, FileRelayError):
            return JSONResponse({"error":"Invalid relay payload"}, status_code=400)
        return JSONResponse({"ok":bool(ok)}, status_code=200 if ok else 409,
                            headers={"Cache-Control":"no-store"})

    @mcp.custom_route("/agent/relay/destination", methods=["POST"])
    async def relay_claim_destination(request: Request) -> JSONResponse:
        try:
            data = await relay_body(request, 300)
            if set(data) != {"device_id"}:
                raise FileRelayError("Invalid destination request")
            if not authenticated_agent(request, data["device_id"]):
                return JSONResponse({"error":"Denied"}, status_code=401)
            result = file_relay.claim_destination(data["device_id"])
        except (ValueError, KeyError, TypeError, FileRelayError):
            return JSONResponse({"error":"Denied"}, status_code=400)
        return JSONResponse({"job":result}, headers={"Cache-Control":"no-store"})

    @mcp.custom_route("/agent/relay/ack", methods=["POST"])
    async def relay_acknowledge(request: Request) -> JSONResponse:
        try:
            data = await relay_body(request, 500)
            if set(data) != {"device_id", "id", "lease", "sha256"}:
                raise FileRelayError("Invalid acknowledge request")
            if not authenticated_agent(request, data["device_id"]):
                return JSONResponse({"error":"Denied"}, status_code=401)
            ok = file_relay.acknowledge(
                data["device_id"], data["id"], data["lease"], data["sha256"])
        except (ValueError, KeyError, TypeError, FileRelayError):
            return JSONResponse({"error":"Invalid acknowledgement"}, status_code=400)
        return JSONResponse({"ok":bool(ok)}, status_code=200 if ok else 409,
                            headers={"Cache-Control":"no-store"})

    # M6.3: Binary transport is device-authenticated and owner task scoped.
    # No arbitrary filesystem operations on the gateway; 64 KiB chunks only.
    async def binary_body(request: Request, allowed: set[str], limit: int = 91000) -> dict:
        if request.headers.get("content-type","").split(";")[0].strip().lower() != "application/json":
            raise ChunkRelayError("JSON request required")
        try:
            length = int(request.headers.get("content-length", "0") or "0")
        except ValueError:
            raise ChunkRelayError("Invalid content length")
        if length > limit or length < 0:
            raise ChunkRelayError("Body too large")
        body = bytearray()
        async for part in request.stream():
            body.extend(part)
            if len(body) > limit:
                raise ChunkRelayError("Body too large")
        import json
        try:
            obj=json.loads(body)
        except (UnicodeError, ValueError):
            raise ChunkRelayError("Invalid JSON")
        if not isinstance(obj, dict) or set(obj) != allowed:
            raise ChunkRelayError("Invalid payload fields")
        return obj

    def binary_agent_valid(request: Request, device_id) -> bool:
        return authenticated_agent(request,device_id)

    @mcp.custom_route("/agent/binary/source", methods=["POST"])
    async def binary_source(request: Request) -> JSONResponse:
        try:
            data=await binary_body(request,{"device_id"},300)
            if not binary_agent_valid(request,data["device_id"]):
                return JSONResponse({"error":"Denied"},status_code=401)
            job=binary_relay.source_claim(data["device_id"])
        except (ValueError,TypeError,KeyError,ChunkRelayError):
            return JSONResponse({"error":"Invalid request"},status_code=400)
        return JSONResponse({"job":job},headers={"Cache-Control":"no-store"})

    @mcp.custom_route("/agent/binary/submit", methods=["POST"])
    async def binary_submit(request: Request) -> JSONResponse:
        try:
            obj=await binary_body(request,{"device_id","id","lease","offset","data_base64"})
            if not binary_agent_valid(request,obj["device_id"]):
                return JSONResponse({"error":"Denied"},status_code=401)
            value=obj["data_base64"]
            if not isinstance(value,str) or len(value)>87384:
                raise ChunkRelayError("Invalid fragment encoding")
            raw=base64.b64decode(value,validate=True)
            result=binary_relay.source_submit(obj["device_id"],obj["id"],obj["lease"],
                                              obj["offset"],raw)
        except (ValueError,TypeError,KeyError,ChunkRelayError,binascii.Error):
            return JSONResponse({"error":"Invalid fragment"},status_code=400)
        return JSONResponse({"ok":bool(result)},status_code=200 if result else 409,
                            headers={"Cache-Control":"no-store"})

    @mcp.custom_route("/agent/binary/destination", methods=["POST"])
    async def binary_destination(request: Request) -> JSONResponse:
        try:
            obj=await binary_body(request,{"device_id"},300)
            if not binary_agent_valid(request,obj["device_id"]):
                return JSONResponse({"error":"Denied"},status_code=401)
            job=binary_relay.destination_claim(obj["device_id"])
            if job:
                payload=job.copy()
                payload["data_base64"]=base64.b64encode(payload.pop("data")).decode("ascii")
                job=payload
        except (ValueError,TypeError,KeyError,ChunkRelayError):
            return JSONResponse({"error":"Invalid request"},status_code=400)
        return JSONResponse({"job":job},headers={"Cache-Control":"no-store"})

    @mcp.custom_route("/agent/binary/ack", methods=["POST"])
    async def binary_ack(request: Request) -> JSONResponse:
        try:
            obj=await binary_body(request,{"device_id","id","lease","offset","chunk_sha256",
                                           "final_sha256"},600)
            if not binary_agent_valid(request,obj["device_id"]):
                return JSONResponse({"error":"Denied"},status_code=401)
            ok=binary_relay.destination_ack(
                obj["device_id"],obj["id"],obj["lease"],obj["offset"],
                obj["chunk_sha256"],final_sha256=obj["final_sha256"])
        except (ValueError,TypeError,KeyError,ChunkRelayError):
            return JSONResponse({"error":"Invalid acknowledgement"},status_code=400)
        return JSONResponse({"ok":bool(ok)},status_code=200 if ok else 409,
                            headers={"Cache-Control":"no-store"})

    # Browser Origin is scheme://host[:port], never includes the reverse-proxy path.
    # Cookie Path, in contrast, must include the publicly visible prefix.
    _owner_issuer = urlparse(ISSUER_URL)
    if _owner_issuer.scheme not in ("http", "https") or not _owner_issuer.netloc:
        raise ValueError("Invalid public owner issuer URL")
    OWNER_ORIGIN = _owner_issuer.scheme + "://" + _owner_issuer.netloc
    OWNER_PREFIX = _owner_issuer.path.rstrip("/") + "/owner/devices"
    OWNER_URL = OWNER_ORIGIN + OWNER_PREFIX
    PUBLIC_TLS = _owner_issuer.scheme == "https"


    # M4.5-F1 isolated typed file transport, opt-in agent only.
    @mcp.custom_route("/agent/file/lease", methods=["POST"])
    async def agent_file_lease(request: Request) -> JSONResponse:
        try:
            if len(await request.body()) > 512:
                raise FileQueueError("Request too large")
            data = await request.json()
            device_id = data["device_id"]
            if not authenticated_agent(request, device_id):
                return JSONResponse({"error": "Denied"}, status_code=401)
            job = windows_file_queue.lease(device_id)
            return JSONResponse({"job": job}, headers={"Cache-Control": "no-store"})
        except (ValueError, TypeError, KeyError, FileQueueError):
            return JSONResponse({"error": "Denied"}, status_code=400)

    @mcp.custom_route("/agent/file/alive", methods=["POST"])
    async def agent_file_alive(request: Request) -> JSONResponse:
        try:
            if len(await request.body()) > 512:
                raise FileQueueError("Request too large")
            data = await request.json()
            if not authenticated_agent(request, data["device_id"]):
                return JSONResponse({"error": "Denied"}, status_code=401)
            alive = windows_file_queue.still_active(
                data["device_id"], data["job_id"], data["lease"])
            return JSONResponse({"continue": bool(alive)}, headers={"Cache-Control": "no-store"})
        except (ValueError, TypeError, KeyError, FileQueueError):
            return JSONResponse({"error": "Denied"}, status_code=400)

    @mcp.custom_route("/agent/file/started", methods=["POST"])
    async def agent_file_started(request: Request) -> JSONResponse:
        try:
            if len(await request.body()) > 512:
                raise FileQueueError("Request too large")
            data = await request.json()
            if not authenticated_agent(request, data["device_id"]):
                return JSONResponse({"error": "Denied"}, status_code=401)
            ok = windows_file_queue.mark_started(
                data["device_id"], data["job_id"], data["lease"])
            return JSONResponse({"ok": ok}, status_code=200 if ok else 409,
                                headers={"Cache-Control": "no-store"})
        except (ValueError, TypeError, KeyError, FileQueueError):
            return JSONResponse({"error": "Denied"}, status_code=400)

    @mcp.custom_route("/agent/file/result", methods=["POST"])
    async def agent_file_result(request: Request) -> JSONResponse:
        try:
            if len(await request.body()) > 45000:
                raise FileQueueError("Request too large")
            data = await request.json()
            if not authenticated_agent(request, data["device_id"]):
                return JSONResponse({"error": "Denied"}, status_code=401)
            accepted = windows_file_queue.complete(
                data["device_id"], data["job_id"], data["lease"], data["result"])
            return JSONResponse({"ok": accepted}, status_code=200 if accepted else 409,
                                headers={"Cache-Control": "no-store"})
        except (ValueError, TypeError, KeyError, FileQueueError):
            return JSONResponse({"error": "Denied"}, status_code=400)

    def owner_device_page(body: str, *, status_code: int = 200) -> HTMLResponse:
        return HTMLResponse(
            "<!doctype html><html lang='ru'><meta charset='utf-8'>"
            "<meta name='viewport' content='width=device-width,initial-scale=1'>"
            "<style>body{font:16px system-ui;max-width:640px;margin:2rem auto;padding:1rem}"
            "input,button,select{padding:.75rem;margin:.5rem 0;width:100%;box-sizing:border-box}</style>"
            "<h1>Lunex Remote · Устройства</h1>" +
            body.replace("action='/owner/devices/", "action='" + escape(OWNER_URL, quote=True) + "/"),
            status_code=status_code,
            headers={"Cache-Control": "no-store", "X-Frame-Options": "DENY",
                     "Referrer-Policy": "same-origin", "X-Content-Type-Options": "nosniff",
                     "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'"}
        )

    def owner_csrf(request: Request) -> str | None:
        token = request.cookies.get(COOKIE_NAME, "")
        csrf = request.cookies.get(CSRF_COOKIE_NAME, "")
        return csrf if owner_sessions.validate(token, csrf) else None

    def valid_owner_action(request: Request, form) -> bool:
        if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/x-www-form-urlencoded":
            return False
        csrf = owner_csrf(request)
        if csrf is None or form.get("csrf") != csrf:
            return False
        return request.headers.get("origin", "") == OWNER_ORIGIN

    def secret_form(name: str, button: str, fields: str, csrf: str) -> str:
        # Never put the owner's password in the HTML or URL.
        return (
            "<form method='post' action='/owner/devices/" + escape(name) + "'>"
            "<input type='hidden' name='csrf' value='" + escape(csrf, quote=True) + "'>"
            + fields + "<button type='submit'>" + escape(button) + "</button></form>"
        )

    @mcp.custom_route("/owner/devices", methods=["GET"])
    async def owner_devices(request: Request) -> HTMLResponse:
        csrf = owner_csrf(request)
        if csrf is not None:
            return owner_device_dashboard(csrf)
        return owner_device_page(
            "<p>Пароль владельца необходим один раз для 15-минутной защищённой сессии.</p>"
            "<form method='post' action='/owner/devices/login'>"
            "<label>Пароль владельца<input type='password' name='owner_secret' "
            "required autocomplete='off'></label>"
            "<button type='submit'>Открыть заявки</button></form>"
        )

    def delegation_form(csrf: str) -> str:
        clients=oauth_provider.list_chatgpt_clients()
        current=panel_delegation.current()
        header="<h2>Управление через ChatGPT</h2>"
        description=("<p>Отзывное делегирование зарегистрированному ChatGPT. "
                     "Срок 30 дней, доступ прекращается немедленно после отзыва. "
                     "Разрешены только доступные и проверенные MCP-действия панели: "
                     "устройства, ограниченные файловые разрешения, передачи и "
                     "диагностика. Без shell, секретов, удаления системных файлов "
                     "или обхода локальных ограничений агента.</p>")
        if current:
            listed="; ".join("ChatGPT ("+escape(c["client_id"][:10])+"), до "+
                             escape(time.strftime("%d.%m.%Y %H:%M UTC",
                                                 time.gmtime(c["expires"])))
                             for c in current)
            return (header+description+"<p><b>Доступ включён:</b> "+listed+"</p>"+
                    secret_form("delegate-revoke","НЕМЕДЛЕННО ОТОЗВАТЬ ДОСТУП ChatGPT","",csrf))
        if not clients:
            return header+description+"<p>Зарегистрированный ChatGPT не найден. Подключи MCP через OAuth.</p>"
        if len(clients)==1:
            choice=("<input type='hidden' name='client_id' value='"+
                    escape(clients[0]["client_id"],quote=True)+"'>")
        else:
            choice=("<label>Подключение<select name='client_id' required>"+
                    "".join("<option value='"+escape(c["client_id"],quote=True)+"'>"
                            +escape(c["name"]+" ("+c["client_id"][:10]+")")+"</option>"
                            for c in clients)+"</select></label>")
        return (header+description+"<p><b>Сейчас выключено.</b></p>"+
                secret_form("delegate-enable","Предоставить доступ ChatGPT на 30 дней",
                            choice,csrf))

    def owner_device_dashboard(csrf: str) -> HTMLResponse:
        expire_delegated_access()
        items = device_registry.list_pending()
        rows = "".join(
            "<p>" + escape(i["label"]) + " (" + escape(i["platform"]) + ") "
            + "ID: " + escape(i["request_id"]) + "</p>"
            for i in items
        ) or "<p>Новых заявок нет.</p>"
        entries = "".join(
            "<li>" + escape(d["name"]) + " (" + escape(d["platform"]) + ") "
            + escape(d["status"]) + " · policy: "
            + escape(security_policy.policy(d["id"])["policy"]) + " · ID "
            + escape(d["id"]) + "</li>"
            for d in device_registry.list_devices()
        )
        events = "".join(
            "<li>" + escape(e["event"]) + ": " + escape(e["outcome"]) + "</li>"
            for e in security_policy.audit(limit=12)
        )
        tasks = "".join(
            "<li>" + escape(t["device_id"]) + ": " + escape(t["action"]) +
            " (" + escape(t["state"]) + ")</li>"
            for t in task_queue.list_pending(limit=12)
        ) or "<li>Нет ожидающих запросов.</li>"
        audit_check = "OK" if security_policy.verify_audit() else "ОШИБКА ЦЕЛОСТНОСТИ"
        approve_fields = (
            "<label>Request ID<input name='request_id' required></label>"
            "<label>Одноразовый код с устройства<input name='pairing_code' required></label>"
        )
        revoke_fields = "<label>Device ID для отзыва<input name='device_id' required></label>"
        policy_fields = (
            "<label>Device ID<input name='device_id' required></label>"
            "<label>Режим<select name='policy'><option value='deny'>deny</option>"
            "<option value='readonly'>readonly</option></select></label>"
        )
        pending_delete_rows = "".join(
            "<li>Устройство <code>" + escape(x["device_id"]) + "</code> · "
            "Папка <code>" + escape(x["scope"]) + "</code> · "
            "Файл <code>" + escape(x["path"]) + "</code> · "
            "SHA файла <code>" + escape(x["file_sha256"]) + "</code> · "
            "Job ID <code>" + escape(x["job_id"]) + "</code> · "
            "SHA заявки <code>" + escape(x["request_sha256"]) + "</code></li>"
            for x in windows_file_queue.pending_deletes(owner_confirmed=True)
        ) or "<li>Нет запросов на удаление.</li>"
        return owner_device_page(
            delegation_form(csrf) +
            "<h2>Ожидающие устройства</h2>" + rows +
            secret_form("approve", "Разрешить подключение", approve_fields, csrf) +
            "<h2>Подключённые устройства</h2><ul>" + entries + "</ul>" +
            secret_form("policy", "Изменить политику", policy_fields, csrf) +
            secret_form("revoke", "Отозвать устройство", revoke_fields, csrf) +
            "<h2>Read-only запросы host.info</h2>" +
            secret_form("readonly-request", "Запросить сведения об ОС",
                        "<label>Device ID<input name='device_id' required></label>", csrf) +
            secret_form("readonly-result", "Проверить результат",
                        "<label>Job ID<input name='job_id' required></label>"
                        "<label>Device ID<input name='device_id' required></label>", csrf) +
            secret_form("readonly-cancel", "Отменить запрос",
                        "<label>Job ID<input name='job_id' required></label>"
                        "<label>Device ID<input name='device_id' required></label>", csrf) +
            "<h2>Очередь запросов (без выполнения команд)</h2><ul>" + tasks + "</ul>" +
            "<h2>Журнал безопасности</h2><p>Проверка цепочки: " + escape(audit_check) + "</p>"
            "<ul>" + events + "</ul>" +
            
            "<h2>M4.5-F1 · Windows File Broker (отключён на агенте по умолчанию)</h2>" +
            "<p>Для доступа требуются действующее файловое разрешение, политика Windows-устройства "
            "и явное включение агента. Режим файлов не разрешает PowerShell, CMD или удалённые команды.</p>" +
            secret_form("file-policy", "Включить только файловое чтение/запись (без shell)",
                        "<label>Windows Device ID<input name='device_id' required></label>"
                        "<label><input type='checkbox' name='confirm_file_only' value='1' required>"
                        "Разрешаю только типизированные файловые операции в папках с отдельными grants</label>", csrf) +
            "<p>Ожидающие удаления, полный путь и SHA заявки:</p><ul>" + pending_delete_rows + "</ul>" +
            secret_form("file-delete-approve", "Подтвердить перенос файла в корзину",
                        "<label>Job ID<input name='job_id' required></label>"
                        "<label>Полный SHA-256 заявки<input name='request_sha256' minlength='64' maxlength='64' required></label>", csrf) +
"<h2>Файловые разрешения (не запускают передачу)</h2>" +
            "<p>Разрешение только на чтение или запись файлов. Доступ к командам, экрану"
            " и удалению НЕ предоставляется. Для каждой передачи понадобится отдельное"
            " задание по точному пути.</p>" +
            "<ul>" + "".join("<li>" + escape(next((device["name"] for device in device_registry.list_devices() if device["id"]==d["device_id"]), "Устройство") + " | " + d["direction"] + " | " +
                        d["scope"] + " | до " + str(d["max_bytes"]//1048576) + " МБ | ID " +
                        d["grant_id"]) + "</li>"
                        for d in transfer_grants.list_grants(owner_confirmed=True)) + "</ul>" +
            secret_form("file-grant", "Разрешить указанную папку",
                        "<label>Устройство<select name='device_id' required>"
                        "<option value=''>Выберите устройство</option>" +
                        "".join("<option value='" + escape(d["id"], quote=True) + "'>" +
                                escape(d["name"] + " (" + d["platform"] + ")") + "</option>"
                                for d in device_registry.list_devices() if d["status"] == "active") +
                        "</select></label>"
                        "<label>Тип<select name='direction'><option value='send'>Отправлять</option>"
                        "<option value='receive'>Получать</option></select></label>"
                        "<label>Папка на устройстве<input name='scope' required "
                        "placeholder='C:\\LunexMMORPG\\Builds'></label>"
                        "<label>Максимальный размер файла, МБ<input type='number' name='max_mb' value='500' min='1' max='2048' required></label>"
                        "<label>Срок действия, дней<input type='number' name='days' value='7' min='1' max='30' required></label>", csrf) +
            secret_form("file-revoke", "Отозвать файловый доступ",
                        "<label>Разрешение<select name='grant_id' required>"
                        "<option value=''>Выберите разрешение</option>" +
                        "".join("<option value='" + escape(g["grant_id"],quote=True) + "'>" +
                                escape(next((d["name"] for d in device_registry.list_devices() if d["id"]==g["device_id"]),
                                            "Устройство") + " | " + g["direction"] + " | " + g["scope"]) + "</option>"
                                for g in transfer_grants.list_grants(owner_confirmed=True)) +
                        "</select></label>", csrf) +
            "<h2>Бинарные задания по конкретному файлу</h2>"
            "<p>Требуются ДВА действующих файловых разрешения. Исходный файл "
            "проверяется по абсолютному пути и SHA-256. Максимум 2 ГиБ. "
            "Права на команды/экран не выдаются.</p>" +
            "<ul>" + "".join("<li>" + escape(t["filename"] + " | " + t["state"] +
                                            " | " + str(t["sent_bytes"]) + "/" +
                                            str(t["total_bytes"]) + " байт") + "</li>"
                                for t in binary_relay.list_receipts(owner_confirmed=True)) + "</ul>" +
            secret_form("binary-create", "Создать файловое задание",
                        "<label>Источник<select name='source' required><option value=''>Выберите</option>" +
                        "".join("<option value='" + escape(d["id"],quote=True) + "'>" +
                                escape(d["name"] + " (" + d["platform"] + ")") + "</option>"
                                for d in device_registry.list_devices() if d["status"]=="active") +
                        "</select></label>"
                        "<label>Получатель<select name='destination' required><option value=''>Выберите</option>" +
                        "".join("<option value='" + escape(d["id"],quote=True) + "'>" +
                                escape(d["name"] + " (" + d["platform"] + ")") + "</option>"
                                for d in device_registry.list_devices() if d["status"]=="active") +
                        "</select></label>"
                        "<label>Разрешение источника<select name='source_grant' required>" +
                        "<option value=''>Выберите</option>" +
                        "".join("<option value='" + escape(g["grant_id"],quote=True) + "'>" +
                                escape(g["scope"] + " (send)") + "</option>"
                                for g in transfer_grants.list_grants(owner_confirmed=True)
                                if g["direction"]=="send") + "</select></label>"
                        "<label>Разрешение получателя<select name='destination_grant' required>" +
                        "<option value=''>Выберите</option>" +
                        "".join("<option value='" + escape(g["grant_id"],quote=True) + "'>" +
                                escape(g["scope"] + " (receive)") + "</option>"
                                for g in transfer_grants.list_grants(owner_confirmed=True)
                                if g["direction"]=="receive") + "</select></label>"
                        "<label>Полный путь к файлу<input name='source_path' required></label>"
                        "<label>Папка получателя<input name='destination_path' "
                        "value='app-private:relay-inbox' required></label>"
                        "<label>Имя файла<input name='filename' required></label>"
                        "<label>Размер, байт<input name='total_bytes' inputmode='numeric' required></label>"
                        "<label>SHA-256 файла<input name='sha256' required></label>", csrf) +
            secret_form("binary-cancel", "Отменить бинарную передачу",
                        "<label>Задание<select name='id' required><option value=''>Выберите</option>" +
                        "".join("<option value='" + escape(t["id"],quote=True) + "'>" +
                                escape(t["filename"] + " | " + t["state"]) + "</option>"
                                for t in binary_relay.list_receipts(owner_confirmed=True)) +
                        "</select></label>", csrf) +
            "<h2>Пробная передача текста (до 4 КБ)</h2>" +
            secret_form("relay-create", "Создать заявку на передачу",
                        select_device("source") + select_device("destination") +
                        "<label>Имя файла из выделенной песочницы<input name='filename' required "
                        "value='probe_m41.txt'></label>", csrf) +
            "<h3>Передачи</h3><ul>" +
            "".join("<li>" + escape(g["filename"] + " | " + g["state"]) + "</li>"
                    for g in file_relay.list_receipts(owner_authenticated=True)) + "</ul>" +
            secret_form("relay-status", "Проверить передачу",
                        select_transfer(), csrf) +
            secret_form("relay-cancel", "Отменить передачу",
                        select_transfer(), csrf) +
            secret_form("logout", "Выйти", "", csrf)
        )

    @mcp.custom_route("/owner/devices/login", methods=["POST"])
    async def owner_device_login(request: Request) -> HTMLResponse:
        if request.headers.get("origin", "") != OWNER_ORIGIN:
            return owner_device_page("<p>Источник запроса отклонён.</p>", status_code=403)
        try:
            body = await request.body()
        except Exception:
            return owner_device_page("<p>Неверный запрос.</p>", status_code=400)
        if len(body) > 2048:
            return owner_device_page("<p>Слишком большой запрос.</p>", status_code=413)
        address = request.client.host if request.client else "unknown"
        if not owner_sessions.login_allowed(address):
            return owner_device_page("<p>Слишком много попыток. Попробуйте позже.</p>", status_code=429)
        form = await request.form()
        secret = str(form.get("owner_secret", ""))
        if not oauth_provider.check_owner_secret(secret):
            owner_sessions.failed_login(address)
            return owner_device_page("<p>Доступ запрещён.</p>", status_code=403)
        token, csrf = owner_sessions.successful_login(address)
        response = owner_device_dashboard(csrf)
        response.set_cookie(COOKIE_NAME, token, max_age=SESSION_TTL, path=OWNER_PREFIX,
                            secure=PUBLIC_TLS, httponly=True, samesite="strict")
        # A separate SameSite cookie is validated together with the HTML hidden form value.
        # It is never available to other origins, and can never authenticate by itself.
        response.set_cookie(CSRF_COOKIE_NAME, csrf, max_age=SESSION_TTL, path=OWNER_PREFIX,
                            secure=PUBLIC_TLS, httponly=True, samesite="strict")
        return response

    @mcp.custom_route("/owner/devices/approve", methods=["POST"])
    async def owner_device_approve(request: Request) -> HTMLResponse:
        form = await request.form()
        if not valid_owner_action(request, form):
            return owner_device_page("<p>Сессия или CSRF недействительны.</p>", status_code=403)
        ok = device_registry.approve(str(form.get("request_id", "")),
                                     str(form.get("pairing_code", "")))
        security_policy.record_owner_event("device.pair.approved", outcome="success" if ok else "denied")
        return owner_device_page("<p>Заявка подтверждена. Вернитесь к агенту.</p>" if ok else
                                 "<p>Неверная или просроченная заявка.</p>",
                                 status_code=200 if ok else 400)

    @mcp.custom_route("/owner/devices/revoke", methods=["POST"])
    async def owner_device_revoke(request: Request) -> HTMLResponse:
        form = await request.form()
        if not valid_owner_action(request, form):
            return owner_device_page("<p>Сессия или CSRF недействительны.</p>", status_code=403)
        device_id = str(form.get("device_id", ""))
        ok = device_registry.revoke(device_id)
        security_policy.record_owner_event("device.revoked",
                                           device_id=device_id if ok else None,
                                           outcome="success" if ok else "denied")
        return owner_device_page("<p>Доступ устройства отозван.</p>" if ok else
                                 "<p>Устройство не найдено.</p>",
                                 status_code=200 if ok else 400)

    @mcp.custom_route("/owner/devices/policy", methods=["POST"])
    async def owner_device_policy(request: Request) -> HTMLResponse:
        form = await request.form()
        if not valid_owner_action(request, form):
            return owner_device_page("<p>Сессия или CSRF недействительны.</p>", status_code=403)
        device_id = str(form.get("device_id", ""))
        mode = str(form.get("policy", ""))
        if mode not in ("deny", "readonly"):
            return owner_device_page("<p>Режим записи пока запрещён.</p>", status_code=403)
        active = any(d["id"] == device_id and d["status"] == "active"
                     for d in device_registry.list_devices())
        if not active:
            return owner_device_page("<p>Устройство не подключено.</p>", status_code=404)
        security_policy.set_policy(device_id, mode, actor="owner-session")
        return owner_device_page("<p>Политика устройства изменена на "
                                 + escape(mode) + ".</p>")

    @mcp.custom_route("/owner/devices/logout", methods=["POST"])
    async def owner_device_logout(request: Request) -> HTMLResponse:
        form = await request.form()
        if not valid_owner_action(request, form):
            return owner_device_page("<p>Сессия или CSRF недействительны.</p>", status_code=403)
        owner_sessions.revoke(request.cookies.get(COOKIE_NAME, ""))
        response = owner_device_page("<p>Вы вышли из кабинета.</p>")
        response.delete_cookie(COOKIE_NAME, path=OWNER_PREFIX)
        response.delete_cookie(CSRF_COOKIE_NAME, path=OWNER_PREFIX)
        return response

    @mcp.custom_route("/owner/devices/readonly-request", methods=["POST"])
    async def owner_readonly_request(request: Request) -> HTMLResponse:
        form = await request.form()
        if not valid_owner_action(request, form):
            return owner_device_page("<p>Недействительная сессия или CSRF.</p>",status_code=403)
        device_id = str(form.get("device_id",""))
        registered = any(d["id"] == device_id and d["status"] == "active"
                         for d in device_registry.list_devices())
        if not registered:
            return owner_device_page("<p>Устройство не подключено.</p>",status_code=404)
        try:
            result = readonly_work.request(device_id,"host.info",secrets.token_urlsafe(24))
        except (ValueError, WorkError):
            return owner_device_page("<p>Политика устройства запрещает чтение.</p>",status_code=403)
        return owner_device_page("<p>Запрос принят. Job ID: <code>" +
                                 escape(result["id"]) + "</code>. "
                                 "Повторно откройте кабинет, чтобы проверить результат.</p>")

    @mcp.custom_route("/owner/devices/readonly-result", methods=["POST"])
    async def owner_readonly_result(request: Request) -> HTMLResponse:
        form = await request.form()
        if not valid_owner_action(request, form):
            return owner_device_page("<p>Недействительная сессия или CSRF.</p>",status_code=403)
        device_id = str(form.get("device_id",""))
        job = readonly_work.get(device_id,str(form.get("job_id","")))
        if job is None:
            return owner_device_page("<p>Запрос не найден.</p>",status_code=404)
        if not security_policy.evaluate(device_id,"host.info")["allowed"]:
            return owner_device_page("<p>Доступ к результату запрещён.</p>",status_code=403)
        result = job["result"]
        display = ("<p>Статус: " + escape(job["status"]) + "</p>")
        if result is not None:
            display += ("<p>OS: " + escape(result["system"]) +
                        "; version: " + escape(result["release"]) +
                        "; CPU: " + str(result["cpu_count"]) + "</p>")
        return owner_device_page(display)

    @mcp.custom_route("/owner/devices/readonly-cancel", methods=["POST"])
    async def owner_readonly_cancel(request: Request) -> HTMLResponse:
        form = await request.form()
        if not valid_owner_action(request, form):
            return owner_device_page("<p>Недействительная сессия или CSRF.</p>",status_code=403)
        device_id = str(form.get("device_id",""))
        ok = readonly_work.cancel(device_id,str(form.get("job_id","")))
        return owner_device_page("<p>Запрос отменён.</p>" if ok else
                                 "<p>Запрос не найден или уже завершён.</p>",
                                 status_code=200 if ok else 404)


    async def relay_owner_form(request: Request, *, max_bytes: int = 1200,
                               max_fields: int = 6) -> dict | None:
        # Fail before reading a POST body when Origin/session is invalid.
        if request.headers.get("origin", "") != OWNER_ORIGIN or owner_csrf(request) is None:
            return None
        if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/x-www-form-urlencoded":
            return None
        try:
            content_length = int(request.headers.get("content-length", "0") or "0")
        except ValueError:
            return None
        if content_length < 0 or content_length > max_bytes:
            return None
        data = bytearray()
        async for part in request.stream():
            data.extend(part)
            if len(data) > max_bytes:
                return None
        from urllib.parse import parse_qs
        try:
            form = parse_qs(data.decode("utf-8", "strict"), keep_blank_values=False,
                            max_num_fields=max_fields, strict_parsing=True)
        except (UnicodeError, ValueError):
            return None
        csrf = owner_csrf(request)
        if not form or any(len(values) != 1 for values in form.values()) or form.get("csrf") != [csrf]:
            return None
        return {key: values[0] for key, values in form.items()}

    def select_transfer() -> str:
        return ("<label>Передача<select name='transfer_id' required>"
                "<option value=''>Выберите передачу</option>" +
                "".join("<option value='" + escape(r["id"],quote=True) + "'>" +
                        escape(r["filename"] + " | " + r["state"]) + "</option>"
                        for r in file_relay.list_receipts(owner_authenticated=True)) +
                "</select></label>")

    def select_device(label: str) -> str:
        # Owner form shows names, not user-entered raw device IDs.
        options = [d for d in device_registry.list_devices() if d["status"] == "active"]
        return ("<label>" + escape(label) + "<select name='" + escape(label, quote=True) +
                "' required>" + "<option value=''>Выберите устройство</option>" +
                "".join("<option value='" + escape(d["id"], quote=True) + "'>" +
                        escape(d["name"] + " (" + d["platform"] + ")") + "</option>"
                        for d in options) + "</select></label>")

    def revoke_panel_resources() -> dict:
        affected=panel_delegation.revoke_all(owner_confirmed=True)
        cleanup_delegated_resources(affected)
        return affected

    @mcp.custom_route("/owner/devices/delegate-enable", methods=["POST"])
    async def owner_delegate_enable(request: Request) -> HTMLResponse:
        try:
            form=await relay_owner_form(request)
            if form is None or set(form)!={"client_id","csrf"}:
                return owner_device_page("<p>Сессия или CSRF недействительны.</p>",status_code=403)
            client=form["client_id"]
            if client not in {x["client_id"] for x in oauth_provider.list_chatgpt_clients()}:
                return owner_device_page("<p>Незарегистрированный клиент отклонён.</p>",status_code=403)
            revoke_panel_resources()
            panel_delegation.enable(client,30,owner_confirmed=True)
            try:
                security_policy.record_owner_event("panel.delegation.enabled")
            except BaseException:
                revoke_panel_resources()
                raise
        except (ValueError,TypeError,PanelDelegationError,PolicyError):
            return owner_device_page("<p>Не удалось включить доступ.</p>",status_code=403)
        return owner_device_page("<p>Доступ ChatGPT включён на 30 дней. "
                                 "В любой момент можно отозвать в кабинете.</p>")

    @mcp.custom_route("/owner/devices/delegate-revoke", methods=["POST"])
    async def owner_delegate_revoke(request: Request) -> HTMLResponse:
        form=await relay_owner_form(request)
        if form is None or set(form)!={"csrf"}:
            return owner_device_page("<p>Сессия или CSRF недействительны.</p>",status_code=403)
        revoke_panel_resources()
        security_policy.record_owner_event("panel.delegation.revoked")
        return owner_device_page("<p>Доступ ChatGPT отозван. "
                                 "Делегированные разрешения и задания отменены.</p>")

    @mcp.custom_route("/owner/devices/file-grant", methods=["POST"])
    async def owner_file_grant(request: Request) -> HTMLResponse:
        created_grant_id = None
        try:
            form = await relay_owner_form(request)
            if form is None or set(form) != {"device_id","direction","scope","max_mb","days","csrf"}:
                return owner_device_page("<p>Недействительная сессия или CSRF.</p>", status_code=403)
            listed = [d for d in device_registry.list_devices()
                      if d["id"] == form["device_id"] and d["status"] == "active"]
            if len(listed) != 1:
                raise TransferGrantError("Unknown device")
            limit_mb = int(form["max_mb"])
            days = int(form["days"])
            if not (1 <= limit_mb <= 2048 and 1 <= days <= 30):
                raise TransferGrantError("Invalid grant bounds")
            result = transfer_grants.grant(
                listed[0]["id"], listed[0]["platform"], form["direction"],
                form["scope"], limit_mb * 1024 * 1024, days * 86400,
                owner_confirmed=True)
            created_grant_id = result["grant_id"]
            security_policy.record_owner_event(
                "file.grant.created", device_id=listed[0]["id"])
        except (ValueError, KeyError, TypeError, TransferGrantError):
            if created_grant_id:
                transfer_grants.revoke(created_grant_id,owner_confirmed=True)
            return owner_device_page("<p>Файловое разрешение отклонено.</p>",status_code=403)
        return owner_device_page("<p>Файловое разрешение добавлено. Можно отозвать ниже."
                                 " Оно НЕ включает выполнение команд или автоматическую передачу.</p>")

    @mcp.custom_route("/owner/devices/file-revoke", methods=["POST"])
    async def owner_file_revoke(request: Request) -> HTMLResponse:
        try:
            form = await relay_owner_form(request)
            if form is None or set(form) != {"grant_id","csrf"}:
                return owner_device_page("<p>Недействительная сессия или CSRF.</p>", status_code=403)
            before = [g for g in transfer_grants.list_grants(owner_confirmed=True)
                      if g["grant_id"] == form["grant_id"]]
            success = transfer_grants.revoke(form["grant_id"],owner_confirmed=True)
            if success and before:
                security_policy.record_owner_event("file.grant.revoked", device_id=before[0]["device_id"])
        except (ValueError, KeyError, TypeError, TransferGrantError):
            success = False
        return owner_device_page("<p>Разрешение отозвано.</p>" if success else
                                 "<p>Разрешение не найдено.</p>",
                                 status_code=200 if success else 404)


    @mcp.custom_route("/owner/devices/file-policy", methods=["POST"])
    async def owner_windows_file_policy(request: Request) -> HTMLResponse:
        try:
            form = await relay_owner_form(request)
            if form is None or set(form) != {"device_id", "confirm_file_only", "csrf"} or (
                    form["confirm_file_only"] != "1"):
                raise FileQueueError("Owner session/CSRF required")
            candidates = [d for d in device_registry.list_devices()
                          if d["id"] == form["device_id"] and d["platform"] == "windows"
                          and d["status"] == "active"]
            if len(candidates) != 1:
                raise FileQueueError("Paired Windows device required")
            security_policy.set_policy(candidates[0]["id"], "allowlist",
                                       ["host.info", "files.list", "files.read", "files.write"],
                                       actor="owner-browser-file-only")
        except (ValueError, KeyError, FileQueueError, PolicyError):
            return owner_device_page("<p>Политика файлов не изменена.</p>", status_code=403)
        return owner_device_page("<p>Разрешены только файловые действия, подчинённые отдельным folder grants. "
                                 "Для немедленной блокировки отзови grant или установи deny.</p>")

    @mcp.custom_route("/owner/devices/file-delete-approve", methods=["POST"])
    async def owner_windows_file_delete_approve(request: Request) -> HTMLResponse:
        try:
            form = await relay_owner_form(request)
            if form is None or set(form) != {"job_id", "request_sha256", "csrf"}:
                raise FileQueueError("Owner session/CSRF required")
            ok = windows_file_queue.approve_delete(
                form["job_id"], form["request_sha256"], owner_confirmed=True)
            if ok:
                security_policy.record_owner_event("file.task.created")
        except (ValueError, KeyError, FileQueueError):
            ok = False
        return owner_device_page("<p>Одноразовое удаление подтверждено.</p>" if ok else
                                 "<p>Подтверждение не принято.</p>",
                                 status_code=200 if ok else 403)

    @mcp.custom_route("/owner/devices/binary-create", methods=["POST"])
    async def owner_binary_create(request: Request) -> HTMLResponse:
        try:
            form=await relay_owner_form(request,max_bytes=2400,max_fields=10)
            required={"source","destination","source_grant","destination_grant","source_path",
                      "destination_path","filename","total_bytes","sha256","csrf"}
            if form is None or set(form)!=required:
                return owner_device_page("<p>Недействительная сессия или CSRF.</p>",status_code=403)
            created=binary_relay.create(
                source=form["source"],destination=form["destination"],
                source_grant=form["source_grant"],destination_grant=form["destination_grant"],
                source_path=form["source_path"],destination_path=form["destination_path"],
                filename=form["filename"],total_bytes=int(form["total_bytes"]),
                sha256=form["sha256"],owner_confirmed=True)
            security_policy.record_owner_event("file.task.created",device_id=form["source"])
        except (ValueError,TypeError,KeyError,ChunkRelayError,TransferGrantError):
            return owner_device_page("<p>Файловое задание отклонено.</p>",status_code=403)
        return owner_device_page("<p>Задание принято, откройте кабинет для просмотра статуса.</p>")

    @mcp.custom_route("/owner/devices/binary-cancel", methods=["POST"])
    async def owner_binary_cancel(request: Request) -> HTMLResponse:
        form=await relay_owner_form(request)
        if form is None or set(form)!={"id","csrf"}:
            return owner_device_page("<p>Недействительная сессия или CSRF.</p>",status_code=403)
        ok=binary_relay.cancel(form["id"],owner_confirmed=True)
        if ok:
            security_policy.record_owner_event("file.task.cancelled")
        return owner_device_page("<p>Передача отменена.</p>" if ok
                                 else "<p>Задание не найдено/завершено.</p>",
                                 status_code=200 if ok else 404)

    @mcp.custom_route("/owner/devices/relay-create", methods=["POST"])
    async def relay_owner_create(request: Request) -> HTMLResponse:
        try:
            form = await relay_owner_form(request)
            if form is None or set(form) != {"source","destination","filename","csrf"}:
                return owner_device_page("<p>Недействительная сессия или CSRF.</p>", status_code=403)
            created = file_relay.create(form["source"],form["destination"],
                                        form["filename"], owner_authenticated=True)
        except (FileRelayError, ValueError, TypeError):
            return owner_device_page("<p>Заявка на передачу отклонена.</p>", status_code=403)
        return owner_device_page("<p>Transfer ID: <code>" + escape(created["id"]) +
                                 "</code>. Время жизни 3 минуты. Статус: queued.</p>")

    @mcp.custom_route("/owner/devices/relay-status", methods=["POST"])
    async def relay_owner_status(request: Request) -> HTMLResponse:
        form = await relay_owner_form(request)
        if form is None or set(form) != {"transfer_id","csrf"}:
            return owner_device_page("<p>Недействительная сессия или CSRF.</p>", status_code=403)
        result = file_relay.receipt(form["transfer_id"], owner_authenticated=True)
        if result is None:
            return owner_device_page("<p>Передача не найдена.</p>", status_code=404)
        return owner_device_page("<p>Статус передачи: " + escape(result["state"]) +
                                 "; имя: " + escape(result["filename"]) + "</p>")

    @mcp.custom_route("/owner/devices/relay-cancel", methods=["POST"])
    async def relay_owner_cancel(request: Request) -> HTMLResponse:
        form = await relay_owner_form(request)
        if form is None or set(form) != {"transfer_id","csrf"}:
            return owner_device_page("<p>Недействительная сессия или CSRF.</p>", status_code=403)
        ok = file_relay.cancel(form["transfer_id"], owner_authenticated=True)
        return owner_device_page("<p>Передача отменена.</p>" if ok else
                                 "<p>Передача уже завершена или не найдена.</p>",
                                 status_code=200 if ok else 404)



ROADMAP_ROOT = Path(os.environ.get("LUNEX_REMOTE_ROADMAP_ROOT", Path(__file__).resolve().parent)).resolve()


@mcp.tool()
def roadmap_overview() -> dict:
    """List project stages and available task IDs without reading unrelated documents."""
    try:
        data = current_manifest(ROADMAP_ROOT)
        return {
            "stage_count": len(data.get("stages", [])),
            "task_count": len(data.get("tasks", [])),
            "stages": [{"id": stage["id"], "status": stage["status"],
                        "path": stage["path"], "task_ids": stage["tasks"]}
                       for stage in data.get("stages", [])],
            "read_only": True,
        }
    except (RoadmapError, OSError, ValueError) as exc:
        return {"error": str(exc), "read_only": True}


@mcp.tool()
def roadmap_organize_preview() -> dict:
    """Dry-run an organizational roadmap update; NEVER writes files (use approved local CLI for apply)."""
    try:
        return {**organize_roadmap(ROADMAP_ROOT, apply=False), "read_only": True,
                "note": "Preview only. Applying edits requires an authorized project-local agent."}
    except (RoadmapError, OSError, ValueError) as exc:
        return {"error": str(exc), "read_only": True}


@mcp.tool()
def roadmap_task_context(task_id: str, budget_chars: int = 6000, paths_only: bool = True) -> dict:
    """Select only documents needed for one roadmap task; default returns paths, not full text."""
    try:
        return task_context(ROADMAP_ROOT, task_id, budget_chars, content=not paths_only)
    except (RoadmapError, OSError, ValueError) as exc:
        return {"error": str(exc), "read_only": True}


@mcp.tool()
def connected_devices() -> dict:
    """List only paired devices, heartbeat freshness and default-deny policies. Cannot control devices."""
    if device_registry is None or security_policy is None:
        return {"available": False, "reason": "OAuth device inventory not enabled",
                "devices": [], "read_only": True}
    now = int(time.time())
    entries = []
    for device in device_registry.list_devices():
        last_seen = device["last_seen"]
        is_online = (device["status"] == "active" and last_seen is not None
                     and 0 <= now - last_seen <= 90)
        entries.append({
            "device_id": device["id"],
            "name": device["name"], "platform": device["platform"],
            "status": "online" if is_online else (
                "revoked" if device["status"] != "active" else "offline"),
            "last_seen_epoch": last_seen,
            "remote_access_policy": security_policy.policy(device["id"])["policy"],
        })
    return {
        "available": True, "devices": entries, "read_only": True,
        "note": "All remote commands, filesystem writes and desktop control are disabled.",
    }


def transfer_scope_allowed() -> bool:
    """This elevated scope is never implicit for existing remote:read tokens."""
    token = get_access_token()
    return bool(token is not None and "files:transfer" in token.scopes)


def panel_client_id() -> str | None:
    """Only OAuth token's verified client ID + current owner-side delegation."""
    if not oauth_provider or not panel_delegation:
        return None
    expire_delegated_access()
    token=get_access_token()
    if token is None or "remote:read" not in token.scopes:
        return None
    client_id=token.client_id
    return client_id if panel_delegation.active(client_id) else None


def panel_device_named(name: str):
    if not isinstance(name,str) or not name or len(name)>128:
        return None
    matches=[d for d in device_registry.list_devices()
             if d["name"]==name and d["status"]=="active"]
    return matches[0] if len(matches)==1 else None


def panel_safe_scope(kind: str, scope: str) -> bool:
    """Reject system/credential directories even for a delegated panel."""
    try:
        scope=normalized_scope(scope,kind)
    except TransferGrantError:
        return False
    if kind=="android":
        return scope=="app-private:relay-inbox"
    if kind=="windows":
        # No drive roots, user profile, or system configuration.
        parts=scope.lower().replace("/","\\").split("\\")
        if len(parts)<3 or not all(parts[:2]):
            return False
        segments=parts[1:]
        if segments[0] in ("windows","program files","program files (x86)",
                           "programdata","$recycle.bin","system volume information"):
            return False
        if segments[0]=="users":
            return len(segments)>=6 and segments[2:6]==[
                "appdata","local","lunexremotemcp","binary-test"]
        if any(x in (".ssh",".config",".lunex-agent","secrets","credentials",
                     ".git",".env","keys") for x in segments):
            return False
        return len(segments)>=2
    if kind=="linux":
        return ((scope.startswith("/home/gamedev/exports/") or
                 scope=="/home/gamedev/exports" or
                 scope.startswith("/srv/exports/") or scope=="/srv/exports")
                and not any(x in (".ssh",".config",".env","secrets","keys")
                            for x in scope.split("/")))
    return False


def file_request_internal(*, source_name: str, destination_name: str,
                          source_path: str, total_bytes: int, sha256: str,
                          delegated: bool = False) -> dict:
    if not oauth_provider or not device_registry or not transfer_grants or not binary_relay:
        return {"error":"File transfer gateway not configured"}
    if not (transfer_scope_allowed() or (delegated and panel_client_id() is not None)):
        return {"error":"files:transfer or active owner delegation required."}
    from pathlib import PureWindowsPath, PurePosixPath
    if not isinstance(source_name,str) or not isinstance(destination_name,str):
        return {"error":"Device names required"}
    sources = [d for d in device_registry.list_devices()
               if d["status"]=="active" and d["name"]==source_name]
    destinations = [d for d in device_registry.list_devices()
                    if d["status"]=="active" and d["name"]==destination_name]
    if len(sources)!=1 or len(destinations)!=1 or sources[0]["id"]==destinations[0]["id"]:
        return {"error":"Select two unique paired device names"}
    s,d=sources[0],destinations[0]
    if s["platform"] not in ("windows","linux") or d["platform"]!="android":
        return {"error":"M6.3 pilot supports Windows/Linux to Android private inbox only"}
    if not isinstance(source_path,str):
        return {"error":"Exact source path required"}
    filename=(PureWindowsPath(source_path).name if s["platform"]=="windows"
              else PurePosixPath(source_path).name)
    try:
        from binary_transfer import check_filename
        check_filename(filename)
        if type(total_bytes) is not int or not (1<=total_bytes<=2*1024**3):
            return {"error":"Invalid file size"}
        if not isinstance(sha256,str) or len(sha256)!=64:
            return {"error":"SHA-256 required"}
        grants=transfer_grants.list_grants(owner_confirmed=True)
        src=[g for g in grants if g["device_id"]==s["id"] and
             g["direction"]=="send" and
             transfer_grants.permits(g["grant_id"],s["id"],"send",source_path,total_bytes)]
        dst=[g for g in grants if g["device_id"]==d["id"] and
             g["direction"]=="receive" and
             transfer_grants.permits(g["grant_id"],d["id"],"receive",
                                     "app-private:relay-inbox",total_bytes)]
        if len(src)!=1 or len(dst)!=1:
            return {"error":"Requires exactly one active owner-approved source and destination file scope"}
        job=binary_relay.create(
            source=s["id"],destination=d["id"],
            source_grant=src[0]["grant_id"],destination_grant=dst[0]["grant_id"],
            source_path=source_path,destination_path="app-private:relay-inbox",
            filename=filename,total_bytes=total_bytes,sha256=sha256,
            owner_confirmed=True)
        try:
            security_policy.record_owner_event("file.task.created",device_id=s["id"])
        except BaseException:
            binary_relay.cancel(job["id"],owner_confirmed=True)
            raise
        return {"id":job["id"],"name":filename,"status":job["state"],
                "sent_bytes":0,"total_bytes":total_bytes}
    except (ValueError,TypeError,ChunkRelayError,TransferGrantError):
        return {"error":"Transfer request rejected"}


@mcp.tool()
def file_transfer_request(source_name: str, destination_name: str, source_path: str,
                          total_bytes: int, sha256: str) -> dict:
    """Request ONE exact file transfer with elevated files:transfer OAuth and owner grants.

    The exact file's size and SHA-256 must be known, and BOTH sender and
    recipient directory grants must already have been granted by the owner.
    No shell, deletion, listing arbitrary folders or desktop permission.
    """
    return file_request_internal(source_name=source_name,destination_name=destination_name,
                                 source_path=source_path,total_bytes=total_bytes,sha256=sha256)


@mcp.tool()
def file_transfer_status(job_id: str) -> dict:
    """Check a previously created file transfer; requires files:transfer OAuth."""
    if not transfer_scope_allowed() or binary_relay is None:
        return {"error":"files:transfer authorization required"}
    receipt=binary_relay.receipt(job_id,owner_confirmed=True)
    return receipt if receipt is not None else {"error":"Transfer not found"}


@mcp.tool()
def file_transfer_cancel(job_id: str) -> dict:
    """Cancel an existing exact-file transfer; requires files:transfer OAuth."""
    if not transfer_scope_allowed() or binary_relay is None:
        return {"error":"files:transfer authorization required"}
    ok=binary_relay.cancel(job_id,owner_confirmed=True)
    if ok:
        security_policy.record_owner_event("file.task.cancelled")
    return {"cancelled":bool(ok)}


@mcp.tool()
def panel_status() -> dict:
    """Is this exact OAuth client delegated by the owner? Does not enable anything."""
    token=get_access_token()
    enabled=panel_client_id() is not None
    return {"delegated":enabled,
            "client_name":"ChatGPT" if token and enabled else None,
            "capabilities":["devices","file_grants","file_transfers",
                            "device_readonly_policy","host_info"] if enabled else [],
            "note":"Only owner browser can enable or revoke. No shell, secrets, desktop or arbitrary file access."}


@mcp.tool()
def panel_devices() -> dict:
    """Read paired devices and their policy after owner delegated ChatGPT."""
    if not panel_client_id():return {"error":"Owner panel delegation is disabled"}
    return connected_devices()


@mcp.tool()
def panel_file_grants() -> dict:
    """List current folder-specific send/receive grants after delegation."""
    if not panel_client_id():return {"error":"Owner panel delegation is disabled"}
    grants=transfer_grants.list_grants(owner_confirmed=True)
    names={d["id"]:d["name"] for d in device_registry.list_devices()}
    return {"grants":[{"grant_id":g["grant_id"],"device_name":names.get(g["device_id"],"unknown"),
                       "direction":g["direction"],"scope":g["scope"],
                       "max_bytes":g["max_bytes"],"expires":g["expires"]} for g in grants]}


@mcp.tool()
def panel_file_grant(device_name: str, direction: str, directory: str,
                     max_mb: int = 50, days: int = 1) -> dict:
    """Grant a bounded safe folder to a paired device with delegated owner authority.

    Denies system/profile credential paths, drive roots, and Android external
    storage. No shell/delete access, max 500MiB for at most 7 days.
    """
    client_id=panel_client_id()
    if not client_id:return {"error":"Owner panel delegation is disabled"}
    device=panel_device_named(device_name)
    if not device or direction not in ("send","receive") or type(max_mb) is not int or not (
            1<=max_mb<=500) or type(days) is not int or not (1<=days<=7) or not (
            panel_safe_scope(device["platform"],directory)):
        return {"error":"Directory/device/direction rejected by delegated safety policy"}
    try:
        seconds=min(days*86400,panel_delegation.remaining_seconds(client_id))
        if seconds < 60:
            return {"error":"Delegation expires too soon for this folder grant"}
        result=transfer_grants.grant(device["id"],device["platform"],direction,directory,
                                     max_mb*1048576,seconds,owner_confirmed=True)
        if not panel_delegation.track_grant(client_id,result["grant_id"]):
            transfer_grants.revoke(result["grant_id"],owner_confirmed=True)
            return {"error":"Delegation expired or revoked"}
        try:
            security_policy.record_delegate_event("panel.file.grant",device_id=device["id"])
        except BaseException:
            transfer_grants.revoke(result["grant_id"],owner_confirmed=True)
            raise
        return {"grant_id":result["grant_id"],"device_name":device_name,
                "direction":direction,"directory":directory,"max_mb":max_mb,
                "expires":result["expires"]}
    except (ValueError,TypeError,TransferGrantError,PolicyError):
        return {"error":"Scoped folder grant rejected"}


@mcp.tool()
def panel_file_revoke(grant_id: str) -> dict:
    """Revoke one folder permission; prevents further source/dest chunk leases."""
    if not panel_client_id():return {"error":"Owner panel delegation is disabled"}
    grants=transfer_grants.list_grants(owner_confirmed=True)
    match=next((x for x in grants if x["grant_id"]==grant_id),None)
    if match is None:return {"revoked":False}
    ok=transfer_grants.revoke(grant_id,owner_confirmed=True)
    if ok:security_policy.record_delegate_event("panel.file.revoke",device_id=match["device_id"])
    return {"revoked":ok}


@mcp.tool()
def panel_transfer_request(source_name: str,destination_name: str,
                           source_path: str,total_bytes: int,sha256: str) -> dict:
    """Queue ONE exact-file send. Needs separate active source/destination grants.

    Sender agent's local directory root still applies. Never runs OS commands.
    """
    client_id=panel_client_id()
    if not client_id:return {"error":"Owner panel delegation is disabled"}
    result=file_request_internal(source_name=source_name,destination_name=destination_name,
        source_path=source_path,total_bytes=total_bytes,sha256=sha256,delegated=True)
    if "id" not in result:return result
    if not panel_delegation.track_job(client_id,result["id"]):
        binary_relay.cancel(result["id"],owner_confirmed=True)
        return {"error":"Delegation revoked during transfer request"}
    try:
        security_policy.record_delegate_event("panel.file.request")
    except BaseException:
        binary_relay.cancel(result["id"],owner_confirmed=True)
        raise
    return result


@mcp.tool()
def panel_transfer_status(job_id: str) -> dict:
    """Get progress for an exact-file transfer after owner delegation."""
    if not panel_client_id():return {"error":"Owner panel delegation is disabled"}
    return binary_relay.receipt(job_id,owner_confirmed=True) or {"error":"No such transfer"}


@mcp.tool()
def panel_transfer_cancel(job_id: str) -> dict:
    """Cancel transfer without shell or file deletion."""
    if not panel_client_id():return {"error":"Owner panel delegation is disabled"}
    ok=binary_relay.cancel(job_id,owner_confirmed=True)
    if ok:security_policy.record_delegate_event("panel.file.cancel")
    return {"cancelled":bool(ok)}


@mcp.tool()
def panel_device_policy(device_name: str,mode: str) -> dict:
    """Owner-delegated deny/readonly only, never full or arbitrary commands."""
    client_id=panel_client_id()
    if not client_id:return {"error":"Owner panel delegation is disabled"}
    device=panel_device_named(device_name)
    if device is None or mode not in ("deny","readonly"):
        return {"error":"Only active paired device and deny/readonly permitted"}
    if mode=="readonly" and not panel_delegation.track_policy(client_id,device["id"]):
        return {"error":"Delegation expired"}
    if not panel_delegation.active(client_id):
        return {"error":"Delegation revoked"}
    security_policy.set_policy(device["id"],mode,actor="owner-delegated-mcp")
    if mode=="readonly" and not panel_delegation.active(client_id):
        security_policy.set_policy(device["id"],"deny",actor="owner-delegation-revoked")
        return {"error":"Delegation revoked"}
    try:
        security_policy.record_delegate_event("panel.device.policy",device_id=device["id"])
    except BaseException:
        if mode=="readonly":
            security_policy.set_policy(device["id"],"deny",actor="owner-delegation-failclosed")
        raise
    return {"device_name":device_name,"policy":mode}


@mcp.tool()
def panel_host_info_request(device_name: str) -> dict:
    """Queue typed host.info (not shell) for a device already on readonly."""
    if not panel_client_id():return {"error":"Owner panel delegation is disabled"}
    device=panel_device_named(device_name)
    if device is None:return {"error":"Device not found"}
    try:
        request=readonly_work.request(device["id"],"host.info",secrets.token_urlsafe(24))
        if not panel_delegation.track_readonly_job(panel_client_id() or "",device["id"],request["id"]):
            readonly_work.cancel(device["id"],request["id"])
            return {"error":"Delegation revoked during request"}
        try:
            security_policy.record_delegate_event("panel.readonly.request",device_id=device["id"])
        except BaseException:
            readonly_work.cancel(device["id"],request["id"])
            raise
        return {"device_name":device_name,"job_id":request["id"],"state":request["status"]}
    except (ValueError,WorkError,PolicyError,KeyError):
        return {"error":"Device must be readonly and paired"}


@mcp.tool()
def panel_host_info_result(device_name: str,job_id: str) -> dict:
    """Get one typed host.info result; never exposes files or secret credentials."""
    if not panel_client_id():return {"error":"Owner panel delegation is disabled"}
    device=panel_device_named(device_name)
    if device is None:return {"error":"Device not found"}
    result=readonly_work.get(device["id"],job_id)
    if not result:return {"error":"No such readonly job"}
    if not security_policy.evaluate(device["id"],"host.info")["allowed"]:
        return {"error":"Readonly policy disabled"}
    return {"device_name":device_name,"state":result["status"],"result":result["result"]}


@mcp.tool()
def panel_pending_devices() -> dict:
    """List pending device pairing requests, but never disclose pairing codes."""
    if not panel_client_id():return {"error":"Owner panel delegation is disabled"}
    return {"pending":device_registry.list_pending()}


@mcp.tool()
def panel_device_approve(request_id: str,pairing_code: str) -> dict:
    """Approve a physical pairing request with the nine-digit code supplied by user.

    Never issues or guesses device codes; user must possess the agent display.
    """
    if not panel_client_id():return {"error":"Owner panel delegation is disabled"}
    ok=device_registry.approve(request_id,pairing_code)
    security_policy.record_delegate_event("panel.device.approve",
                                           outcome="success" if ok else "denied")
    return {"approved":bool(ok)}


@mcp.tool()
def panel_device_revoke(device_name: str) -> dict:
    """Revoke one named paired device, requiring later physical re-pairing.

    Only use on explicit user instruction. This cannot revoke the owner login.
    """
    if not panel_client_id():return {"error":"Owner panel delegation is disabled"}
    device=panel_device_named(device_name)
    if device is None:return {"revoked":False}
    ok=device_registry.revoke(device["id"])
    if ok:
        for grant in transfer_grants.list_grants(owner_confirmed=True):
            if grant["device_id"]==device["id"]:
                transfer_grants.revoke(grant["grant_id"],owner_confirmed=True)
        security_policy.record_delegate_event("panel.device.revoke",
                                               device_id=device["id"])
    return {"revoked":bool(ok),"device_name":device_name}


@mcp.tool()
def panel_host_info_cancel(device_name: str,job_id: str) -> dict:
    """Cancel a queued typed host.info job; no shell or file changes."""
    if not panel_client_id():return {"error":"Owner panel delegation is disabled"}
    device=panel_device_named(device_name)
    if not device:return {"error":"Device not found"}
    ok=readonly_work.cancel(device["id"],job_id)
    if ok:security_policy.record_delegate_event("panel.readonly.cancel",device_id=device["id"])
    return {"cancelled":bool(ok)}


@mcp.tool()
def panel_security_audit(limit: int=20) -> dict:
    """Read recent hash-chain audit outcomes without secrets or request bodies."""
    if not panel_client_id():return {"error":"Owner panel delegation is disabled"}
    if type(limit) is not int or not (1<=limit<=50):
        return {"error":"Invalid audit limit"}
    entries=security_policy.audit(limit=limit)
    return {"integrity_ok":security_policy.verify_audit(),
            "events":[{"time":r["happened_at"],"event":r["event"],
                       "actor":r["actor"],"outcome":r["outcome"]}
                      for r in entries]}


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
    p = Path(relative_path)
    if p.is_absolute() or any(part in ("..", "secrets", "__pycache__") or (part.startswith(".") and part != ".") for part in p.parts):
        return {"error": "Path forbidden"}
    target = (ALLOWED_ROOT / p).resolve()
    if not target.is_relative_to(ALLOWED_ROOT):
        return {"error": "Path outside application folder"}
    if not target.is_dir():
        return {"error": "Not a directory"}
    entries = []
    total = 0
    for item in sorted(target.iterdir(), key=lambda entry: entry.name):
        if item.name.startswith(".") or item.name in ("__pycache__", "token", "secrets") or item.is_symlink():
            continue
        total += 1
        if len(entries) < 50:
            entries.append({"name": item.name, "directory": item.is_dir(), "size": item.stat().st_size if item.is_file() else None})
    return {"path": str(target.relative_to(ALLOWED_ROOT)), "entries": entries, "truncated": total > 50}

if __name__ == "__main__":
    mcp.run(transport="streamable-http")


# M4.5-F1: typed Windows file operations, async jobs, no arbitrary command path.
def _winfile_request(device_name: str, grant_id: str, operation: str, args: dict) -> dict:
    if not panel_client_id() or not transfer_scope_allowed():
        return {"error": "Owner delegation and explicit files:transfer OAuth required"}
    device = panel_device_named(device_name)
    if not device or device["platform"] != "windows":
        return {"error": "Active Windows device required"}
    job = None
    try:
        job = windows_file_queue.propose(device["id"], grant_id, operation, args)
        if not panel_delegation.active(panel_client_id()):
            windows_file_queue.cancel(device["id"], job["job_id"])
            return {"error": "Delegation revoked during proposal"}
        security_policy.record_delegate_event("panel.file.request",
                                              device_id=device["id"])
        return {"device_name": device_name, **job,
                "note": "Agent must opt in; delete additionally requires owner HTTPS approval"}
    except (ValueError, KeyError, TypeError, FileQueueError, PolicyError):
        if job is not None:
            windows_file_queue.cancel(device["id"], job["job_id"])
        return {"error": "File operation denied by scope, policy or request validation"}

@mcp.tool()
def panel_fs_drives(device_name: str, grant_id: str) -> dict:
    """Show only owner-granted Windows drive, never enumerate unapproved disks."""
    return _winfile_request(device_name, grant_id, "drives", {"path": ""})

@mcp.tool()
def panel_fs_list(device_name: str, grant_id: str, path: str = "") -> dict:
    """List entries inside one approved Windows folder."""
    return _winfile_request(device_name, grant_id, "list", {"path": path})

@mcp.tool()
def panel_fs_stat(device_name: str, grant_id: str, path: str) -> dict:
    """Typed file/directory metadata, no content."""
    return _winfile_request(device_name, grant_id, "stat", {"path": path})

@mcp.tool()
def panel_fs_search(device_name: str, grant_id: str, path: str = "",
                    pattern: str = "*") -> dict:
    """Bounded filename search within a single approved root."""
    return _winfile_request(device_name, grant_id, "search",
                            {"path": path, "pattern": pattern})

@mcp.tool()
def panel_fs_read(device_name: str, grant_id: str, path: str) -> dict:
    """Read UTF-8 text, maximum 32 KiB; result retrieved via status."""
    return _winfile_request(device_name, grant_id, "read", {"path": path})

@mcp.tool()
def panel_fs_read_lines(device_name: str, grant_id: str, path: str,
                        start: int = 1, count: int = 100) -> dict:
    """Read a bounded line range of a small UTF-8 file."""
    return _winfile_request(device_name, grant_id, "read_lines",
                            {"path": path, "start": start, "count": count})

@mcp.tool()
def panel_fs_sha256(device_name: str, grant_id: str, path: str) -> dict:
    """Compute SHA-256 of a file in an approved root."""
    return _winfile_request(device_name, grant_id, "sha256", {"path": path})

@mcp.tool()
def panel_fs_mkdir(device_name: str, grant_id: str, path: str) -> dict:
    """Create one directory under an approved write grant."""
    return _winfile_request(device_name, grant_id, "mkdir", {"path": path})

@mcp.tool()
def panel_fs_create_file(device_name: str, grant_id: str, path: str,
                         text: str) -> dict:
    """Create a new UTF-8 file; never overwrite an existing path."""
    return _winfile_request(device_name, grant_id, "create_file",
                            {"path": path, "text": text, "expected_sha256": "missing"})

@mcp.tool()
def panel_fs_edit(device_name: str, grant_id: str, path: str,
                  expected_sha256: str, text: str) -> dict:
    """Atomic text replace, exact expected SHA-256 required, on-root backup."""
    return _winfile_request(device_name, grant_id, "edit",
                            {"path": path, "text": text, "expected_sha256": expected_sha256})

@mcp.tool()
def panel_fs_copy(device_name: str, grant_id: str, path: str,
                  destination: str, expected_sha256: str) -> dict:
    """Copy one small file inside the write-granted root, no overwrite."""
    return _winfile_request(device_name, grant_id, "copy",
                            {"path": path, "destination": destination,
                             "expected_sha256": expected_sha256})

@mcp.tool()
def panel_fs_move(device_name: str, grant_id: str, path: str,
                  destination: str, expected_sha256: str) -> dict:
    """Move one file inside the write-granted root, no overwrite."""
    return _winfile_request(device_name, grant_id, "move",
                            {"path": path, "destination": destination,
                             "expected_sha256": expected_sha256})

@mcp.tool()
def panel_fs_delete(device_name: str, grant_id: str, path: str,
                    expected_sha256: str) -> dict:
    """Propose soft-delete; ALWAYS requires separate owner browser hash confirmation."""
    return _winfile_request(device_name, grant_id, "delete",
                            {"path": path, "expected_sha256": expected_sha256})

@mcp.tool()
def panel_fs_status(device_name: str, job_id: str) -> dict:
    """Read completed typed-file result; current owner grant is rechecked."""
    if not panel_client_id() or not transfer_scope_allowed():
        return {"error": "Owner delegation and files:transfer OAuth required"}
    device = panel_device_named(device_name)
    if not device or device["platform"] != "windows":
        return {"error": "Windows device missing"}
    job = windows_file_queue.get(device["id"], job_id)
    return job if job else {"error": "Job missing"}

@mcp.tool()
def panel_fs_cancel(device_name: str, job_id: str) -> dict:
    """Cancel an unstarted file job or mark inflight work revoked."""
    if not panel_client_id() or not transfer_scope_allowed():
        return {"error": "Owner delegation and files:transfer OAuth required"}
    device = panel_device_named(device_name)
    if not device or device["platform"] != "windows":
        return {"error": "Windows device missing"}
    return {"cancelled": windows_file_queue.cancel(device["id"], job_id)}

#!/usr/bin/env python3
"""Verify discovery, DCR, explicit consent, PKCE, MCP, refresh/revocation."""
import argparse
import asyncio
import base64
import hashlib
from html.parser import HTMLParser

class ReturnLink(HTMLParser):
    url = None
    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "a" and attrs.get("id") == "return-chatgpt":
            self.url = attrs.get("href")

def return_url(response):
    parser = ReturnLink()
    parser.feed(response.text)
    assert parser.url
    return parser.url

import secrets
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

async def run(base: str, secret_path: Path):
    secret = secret_path.read_text(encoding="utf-8").strip()
    redirect_uri = "http://127.0.0.1:39191/callback"
    parsed_url = urlsplit(base)
    origin = parsed_url.scheme + "://" + parsed_url.netloc
    prefix = parsed_url.path.rstrip("/")
    discovery = origin + "/.well-known/oauth-authorization-server" + prefix
    resource_metadata = origin + "/.well-known/oauth-protected-resource" + prefix + "/mcp"
    async with httpx.AsyncClient(base_url=base + "/", follow_redirects=False, timeout=15) as client:
        authmeta = await client.get(discovery)
        assert authmeta.status_code == 200, (authmeta.status_code, authmeta.text[:200])
        meta = authmeta.json()
        assert meta["issuer"].rstrip("/") == base
        assert meta["code_challenge_methods_supported"] == ["S256"]
        resource = await client.get(resource_metadata)
        assert resource.status_code == 200, (resource.status_code, resource.text[:200])
        assert resource.json()["resource"] == base + "/mcp"
        reg = await client.post("/register", json={
            "client_name": "Lunex OAuth smoke test",
            "redirect_uris": [redirect_uri],
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "scope": "remote:read offline_access",
        })
        assert reg.status_code == 201, (reg.status_code, reg.text[:450])
        client_id = reg.json()["client_id"]
        verifier = secrets.token_urlsafe(64)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
        params = dict(
            client_id=client_id, redirect_uri=redirect_uri, response_type="code",
            code_challenge_method="S256", code_challenge=challenge,
            scope="remote:read offline_access", state="smoke-state",
            resource=base + "/mcp",
        )
        authorize = await client.get("/authorize", params=params)
        assert authorize.status_code == 302, (authorize.status_code, authorize.text[:200])
        next_url = authorize.headers["location"]
        assert next_url.startswith(base + "/?ticket=")
        page = await client.get(next_url)
        assert page.status_code == 200 and "Разрешить доступ" in page.text
        ticket = parse_qs(urlsplit(next_url).query)["ticket"][0]
        bad = await client.post("/owner/approve", data={
            "ticket": ticket, "decision": "approve", "owner_secret": "invalid-test-secret",
        })
        assert bad.status_code == 403
        approved = await client.post("/owner/approve", data={
            "ticket": ticket, "decision": "approve", "owner_secret": secret,
        })
        assert approved.status_code == 200, (approved.status_code, approved.text[:300])
        repeated = await client.post("/owner/approve", data={
            "ticket": ticket, "decision": "approve", "owner_secret": "invalid-test-secret",
        })
        assert repeated.status_code == 200, (repeated.status_code, repeated.text[:250])
        assert return_url(repeated) == return_url(approved)
        target = urlsplit(return_url(approved))
        assert target.scheme == "http" and target.netloc == "127.0.0.1:39191"
        parsed = parse_qs(target.query)
        assert parsed["state"] == ["smoke-state"]
        assert parsed["iss"] == [base]
        auth_code = parsed["code"][0]
        wrong = await client.post("/token", data={
            "grant_type": "authorization_code", "code": auth_code, "client_id": client_id,
            "redirect_uri": redirect_uri, "code_verifier": "incorrect-verifier",
        })
        assert wrong.status_code == 400
        token = await client.post("/token", data={
            "grant_type": "authorization_code", "code": auth_code, "client_id": client_id,
            "redirect_uri": redirect_uri, "code_verifier": verifier,
        })
        assert token.status_code == 200, (token.status_code, token.text[:300])
        after_exchange = await client.post("/owner/approve", data={
            "ticket": ticket, "decision": "approve", "owner_secret": "invalid-test-secret",
        })
        assert after_exchange.status_code == 400
        tokens = token.json()
        assert tokens["access_token"] and tokens["refresh_token"]
        reused = await client.post("/token", data={
            "grant_type": "authorization_code", "code": auth_code, "client_id": client_id,
            "redirect_uri": redirect_uri, "code_verifier": verifier,
        })
        assert reused.status_code == 400
        noauth = await client.post("/mcp", headers={"Content-Type": "application/json"}, json={
            "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {},
        })
        assert noauth.status_code == 401
    async with streamablehttp_client(base + "/mcp", headers={
        "Authorization": "Bearer " + tokens["access_token"],
    }, timeout=15) as (read, write, _):
        async with ClientSession(read, write) as session:
            await session.initialize()
            tools = [t.name for t in (await session.list_tools()).tools]
            assert tools == ["roadmap_overview", "roadmap_organize_preview", "roadmap_task_context", "connected_devices", "file_transfer_request", "file_transfer_status", "file_transfer_cancel", "panel_status", "panel_devices", "panel_file_grants", "panel_file_grant", "panel_file_revoke", "panel_transfer_request", "panel_transfer_status", "panel_transfer_cancel", "panel_device_policy", "panel_host_info_request", "panel_host_info_result", "panel_pending_devices", "panel_device_approve", "panel_device_revoke", "panel_host_info_cancel", "panel_diag_request", "panel_diag_result", "panel_diag_cancel", "panel_command_propose", "panel_command_status", "panel_gate_b_status", "panel_security_audit", "ping", "vps_info", "list_files"]
            ping = await session.call_tool("ping", {})
            assert not ping.isError
    async with httpx.AsyncClient(base_url=base + "/", follow_redirects=False, timeout=15) as client:
        refresh = await client.post("/token", data={
            "grant_type": "refresh_token", "client_id": client_id,
            "refresh_token": tokens["refresh_token"],
        })
        assert refresh.status_code == 200, (refresh.status_code, refresh.text[:300])
        newer = refresh.json()
        assert newer["access_token"] != tokens["access_token"]
        old_token = await client.post("/mcp", headers={
            "Authorization": "Bearer " + tokens["access_token"],
        }, json={"jsonrpc": "2.0", "id": 5, "method": "tools/list", "params": {}})
        assert old_token.status_code == 401
        revoke = await client.post("/revoke", data={
            "client_id": client_id, "client_secret": "", "token": newer["refresh_token"],
        })
        assert revoke.status_code == 200, (revoke.status_code, revoke.text[:300])
        revoked = await client.post("/mcp", headers={
            "Authorization": "Bearer " + newer["access_token"],
        }, json={"jsonrpc": "2.0", "id": 6, "method": "tools/list", "params": {}})
        assert revoked.status_code == 401
    print("OAUTH_HTTP_FLOW_OK discovery/DCR/consent/PKCE/MCP/refresh/rotate/revoke/401")

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-url", default="http://127.0.0.1:18820")
    parser.add_argument("--owner-secret-file", required=True, type=Path)
    args = parser.parse_args()
    asyncio.run(run(args.base_url.rstrip("/"), args.owner_secret_file))

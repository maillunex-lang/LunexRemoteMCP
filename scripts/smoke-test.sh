#!/usr/bin/env bash
# End-to-end smoke check, does not print bearer credentials.
set -Eeuo pipefail
cd "$(dirname "$0")/.."
[[ -f .env && -f data/secrets/token ]] || { echo "Install data missing"; exit 1; }
PORT="$(sed -n 's/^LUNEX_REMOTE_LOCAL_PORT=//p' .env | head -1)"
[[ "$PORT" =~ ^[0-9]+$ ]] || { echo "Invalid local port"; exit 1; }
ready=0
for i in $(seq 1 40); do
  code="$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PORT/healthz" || true)"
  if [[ "$code" == "200" ]]; then ready=1; break; fi
  sleep 1
done
[[ "$ready" == 1 ]] || { echo "MCP health endpoint did not become ready"; exit 1; }
code="$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PORT/mcp")"
[[ "$code" == "401" ]] || { echo "Unauthorized request unexpectedly returned HTTP $code"; exit 1; }
AUTH_MODE="$(sed -n 's/^LUNEX_REMOTE_AUTH_MODE=//p' .env | head -1)"
if [[ "$AUTH_MODE" == oauth ]]; then
  metadata_http="$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PORT/.well-known/oauth-authorization-server")"
  [[ "$metadata_http" == 200 ]] || { echo "OAuth discovery HTTP $metadata_http"; exit 1; }
  registration_http="$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PORT/register")"
  [[ "$registration_http" == 405 ]] || { echo "OAuth registration route HTTP $registration_http"; exit 1; }
  echo "MCP_SMOKE_PASS health/401/oauth_discovery"
  exit 0
fi
docker compose exec -T mcp python - <<'PY'
import asyncio
from pathlib import Path
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

async def main():
    token = Path("/run/lunex/token").read_text().strip()
    async with streamablehttp_client("http://127.0.0.1:8000/mcp", headers={"Authorization": "Bearer " + token}, timeout=15.0) as (read, write, _):
        async with ClientSession(read, write) as session:
            await session.initialize()
            tools = [tool.name for tool in (await session.list_tools()).tools]
            assert tools == ["roadmap_overview", "roadmap_organize_preview", "roadmap_task_context", "connected_devices", "file_transfer_request", "file_transfer_status", "file_transfer_cancel", "panel_status", "panel_devices", "panel_file_grants", "panel_file_grant", "panel_file_revoke", "panel_transfer_request", "panel_transfer_status", "panel_transfer_cancel", "panel_device_policy", "panel_host_info_request", "panel_host_info_result", "panel_pending_devices", "panel_device_approve", "panel_device_revoke", "panel_host_info_cancel", "panel_diag_request", "panel_diag_result", "panel_diag_cancel", "panel_command_propose", "panel_command_status", "panel_gate_b_status", "panel_security_audit", "ping", "vps_info", "list_files"], tools
            ping = await session.call_tool("ping", {})
            assert not ping.isError and '"ok": true' in str(ping.content)
            roadmap = await session.call_tool("roadmap_overview", {})
            assert not roadmap.isError and "stage_count" in str(roadmap.content)
            small_context = await session.call_tool("roadmap_task_context", {"task_id": "M17.3", "paths_only": True})
            assert not small_context.isError and "AGENTS.md" in str(small_context.content)
            traversal = await session.call_tool("list_files", {"relative_path": "../"})
            assert not traversal.isError and "Path forbidden" in str(traversal.content)
    print("MCP_AUTHORIZED_SMOKE_OK ping/tools/list/traversal")
asyncio.run(main())
PY
echo "MCP_SMOKE_PASS health/401/auth"

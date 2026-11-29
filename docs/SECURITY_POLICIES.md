# M3.4 · Policies, owner approval and audit

**Status 2026-11-29:** security kernel and readonly inventory implemented. M4.4 R2 remediates independent audit findings for typed diagnostics + Linux one-shot owner-approved exec **in PR only** (not production; re-review required). Standing shell and MCP-driven command approval remain **not enabled**. See [SAFE_COMMAND.md](SAFE_COMMAND.md) and [remediation](reviews/M4.4-SECURITY-REMEDIATION.md).

## Data flow and trust boundary

1. ChatGPT uses an approved OAuth client with `remote:read` scope. OAuth access to the gateway is not a permission to execute shell, browse arbitrary files, view secrets, or change a host.
2. An agent has its own secret, granted by owner-approved pairing, which is not an OAuth token. Agents currently send heartbeat only.
3. `security_policy.py` stores policies in a separate private SQLite `/state/security.sqlite3`, default `deny` per device; supported modes are `deny`, `readonly`, `allowlist`, `full`.
4. Read-only actions: `device.inventory`, `host.info`, `files.list`, `files.read`. High-risk operations: `command.execute`, `files.write`, `desktop.control`. Policies alone are insufficient for high-risk actions: the owner must additionally approve a short-lived, **single-use** ticket bound to a specific device and action.
5. The gateway rechecks the device policy *when consuming the ticket* to prevent execution after rights were revoked or reduced. In this increment, no executor can consume the ticket to run commands. Tickets are an internal security primitive only.
6. Owner approval/revocation of pairing is logged as fixed event types, never with owner passwords, tokens, request contents, command arguments, or OAuth codes. The ledger contains SHA-256 hash chaining to detect accidental/manual historical changes. It is **tamper-evident, not immutable**: a database administrator can still rewrite an entire chain. A future M7 backup/external audit anchor will be needed for stronger guarantees.
7. `connected_devices` is a read-only MCP tool showing paired device ID, user-set name, platform, online/offline/revoked status, last heartbeat and effective policy. The tool exposes no private bearer credential, IP address, MAC address, paths, files or command output. Only an authenticated OAuth MCP client with `remote:read` can invoke it.
8. Owner's secured login form `/mcplunex/owner/devices` shows an audit summary and integrity check. Owner policy changes via web/MCP deliberately remain disabled pending CSRF protection, rate limits, explicit elevated scopes, audit hardening and end-to-end testing.

## Permitted and forbidden claims

- Implemented: deny-by-default policy engine; device-specific allowlist, readonly/full configurations in private service code; one-use owner approval tickets; audit hashes and checks; read-only device status tool.
- NOT implemented: remote command execution, PowerShell/Bash, file read/write on a remote agent, desktop/screenshot, Android application, owner-admin policy UI, signed job execution, scoped `remote:write` OAuth.
- Operator can still use Termalin for development. Shipping the gateway itself does not depend on Termalin.
- The current Windows and VPS agents **must not** be replaced or granted write access during this increment. Their VPN and services remain untouched.

## Testing and rollout

- Unit tests cover wrong device ID, blocked actions, readonly vs full, exact allowlist, policy persistence, approval expiry, device/action binding, concurrent single-use, revoked policies, denied approval and tamper detection.
- HTTP integration tests exercise pairing, owner approval, heartbeat, revocation and read-only inventory. OAuth/static smoke tests check tool-list parity and mandatory 401 without auth.
- Only publish and restart the isolated `lunex-remote-m2-check` MCP Docker container after tests and secure database backup. Verify both registered host heartbeats remain fresh afterward.

## Deployment evidence

GitHub Actions run 46189533596: green across all three jobs. Live Docker version `845d076` confirmed healthy; Windows/VPS heartbeat preserved; read-only inventory shows two active devices, both denied remote operations by default. MCP read-only tool discovery inside Docker confirms seven tools; ChatGPT plugin discovery may remain cached until refreshed and has **not** yet proved the new tool call.

## M6.4 · Delegated owner dashboard

The existing remote:read OAuth scope stays read-only unless the owner explicitly activates a time-bounded, client_id-bound delegation on the HTTPS owner page. Each delegated MCP tool rechecks the verified OAuth client ID and SQLite state. Revocation/expiry block new actions immediately and cancel tracked queued jobs and grants; interrupted cleanup replays on restart. The privilege ceiling is only typed panel operations (pairing, safe grants, transfer requests, host.info, deny/readonly), never shell, desktop, arbitrary file reads/deletions or owner credentials. Full implementation and limitations: docs/PANEL_DELEGATION.md.

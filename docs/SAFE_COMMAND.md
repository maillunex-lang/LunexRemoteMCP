# M4.4 · Safe remote command path (Gate A + Gate B)

**Status 2026-11-29 (R2):** code + unit/ASGI tests in PR after independent security FAIL and remediation. **Not deployed. No physical live acceptance claimed.** Windows Gate B disabled.

See [M4.4-SECURITY-REVIEW.md](reviews/M4.4-SECURITY-REVIEW.md) and [M4.4-SECURITY-REMEDIATION.md](reviews/M4.4-SECURITY-REMEDIATION.md).

## Threat model (summary)

| Threat | Mitigation |
|---|---|
| ChatGPT / stolen OAuth token runs shell | Panel delegation never grants shell. MCP propose-only. Owner HTTPS Origin+CSRF + full SHA-256 confirm. |
| Arbitrary command text for diagnostics | Gate A: fixed operation IDs only. |
| Replay / forged lease / forged grant | SQLite lease hash; HMAC-signed grant (`LUNEX_EXEC_GRANT_SECRET`); local nonce replay DB; SecurityPolicy ticket consumed at lease. |
| Unbounded agent memory from child output | Streaming pipes; hard 16 KiB retain-and-discard per stream (not post-hoc truncation of an unbounded buffer). |
| Host escape / secret FS access | Fail-closed **bubblewrap** sandbox + `NO_NEW_PRIVS` + enforced rlimits + allowlisted absolute bins + dedicated 0700 cwd. |
| Mid-flight revoke | `/agent/exec/alive` + process-group kill. |
| Descendant survival | New session + `killpg` + bwrap `--die-with-parent` / PID namespace. |
| Output secret exfiltration | MCP metadata-only (hashes/outcome); owner previews redacted; audit never stores command bodies. |

## Gate A — typed diagnostics

Unchanged intent: `os.identity` / `host.uptime` / `disk.free`, readonly policy, `--typed-diagnostics`, no shell.

## Gate B — one-shot owner-approved exec (Linux only)

### Runtime requirements (fail closed)

1. Gateway: `LUNEX_EXEC_GRANT_SECRET` or `LUNEX_EXEC_GRANT_SECRET_FILE` (≥32 chars). Never commit the secret.
2. Agent non-root identity; `LUNEX_SAFE_EXEC_CWD` absolute directory owned by agent, mode `0700`.
3. `bubblewrap` (`bwrap`) installed.
4. Agent flags: `--approved-exec --exec-grant-secret-file /path --exec-replay-db …`
5. Device policy `allowlist`/`full` including `command.execute`; each command still needs owner one-shot approve.

### Flow

1. MCP `panel_command_propose` → awaiting_owner.
2. Owner confirms **full** SHA-256 + device in HTTPS panel (or paste+hash create).
3. Server issues SecurityPolicy ticket + durable job.
4. Agent leases → receives HMAC grant → verifies → claims nonce → `started` receipt → sandboxed exec with alive polling.
5. Result metadata-only to MCP; approval consumed; replay impossible.

### Windows blocker

`WINDOWS_GATE_B_ENABLED = False`. See review § “Safe design for future Windows Gate B”.

## Deploy / rollback (owner-controlled; do not auto-deploy)

Same as R1 plus: provision grant secret on gateway+agent, install bubblewrap, create `LUNEX_SAFE_EXEC_CWD`, keep policies deny until a deliberate window. Rollback: remove `--approved-exec` / `--typed-diagnostics`, restore unit/task XML, rotate/delete grant secret.

## Tests

Regression coverage for all 10 R1 findings (see remediation report). Full unittest suite must stay green in CI (bubblewrap installed in CI image for Gate B job).

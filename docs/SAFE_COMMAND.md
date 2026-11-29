# M4.4 · Safe remote command path (Gate A + Gate B)

**Status 2026-11-29 (R4):** code + real bubblewrap CI E2E + owner Ed25519 attestation in PR after R3 FAIL. **Not deployed. No physical live acceptance claimed.** Windows Gate B disabled.

See [R3 review](reviews/M4.4-SECURITY-REVIEW-R3.md), [R4 remediation](reviews/M4.4-SECURITY-REMEDIATION-R4.md).

## Threat model (summary)

| Threat | Mitigation |
|---|---|
| ChatGPT / stolen OAuth token runs shell | Panel delegation never grants shell. MCP propose-only. Owner HTTPS Origin+CSRF + full SHA-256 confirm. |
| Arbitrary command text for diagnostics | Gate A: fixed operation IDs only. |
| Gateway forges owner approval | **Owner Ed25519 attestation** verified by agent with public key; HMAC is transport-only. Independent mode: signing key never on gateway. Escrow mode: signing key on gateway host (weaker; documented). |
| Replay / forged lease | HMAC lease grant + local nonce replay DB + SecurityPolicy ticket consumed at lease. |
| Unbounded agent memory from child output | Streaming pipes; hard 16 KiB retain-and-discard per stream. |
| Host escape / secret FS access | Fail-closed **real bubblewrap** (pid/net/ipc, cap-drop ALL, RO binds, no /home,/etc secrets) + allowlisted bins + dedicated 0700 cwd (symlink-safe). |
| Mid-flight revoke / network stall | `AliveWatchdog` (short HTTPS) + **local deadline independent of network**; silence → fail-closed kill. |
| Descendant survival | bwrap PID namespace + `--die-with-parent` + `killpg`; cgroup.kill when delegated. |
| Output secret exfiltration | MCP metadata-only (hashes/outcome); owner previews redacted. |
| False “started” before launch | `/agent/exec/started` only after successful sandbox `Popen`. |

## Gate A — typed diagnostics

Unchanged: `os.identity` / `host.uptime` / `disk.free`, readonly policy, `--typed-diagnostics`, no shell.

## Gate B — one-shot owner-approved exec (Linux only)

### Runtime requirements (fail closed)

1. Gateway: `LUNEX_EXEC_GRANT_SECRET` (≥32 chars) + `LUNEX_OWNER_EXEC_PUBKEY` (64 hex). Optional escrow `LUNEX_OWNER_EXEC_SIGNING_KEY_FILE`.
2. Agent non-root; `LUNEX_SAFE_EXEC_CWD` absolute, owned, mode `0700`, no symlink in path.
3. `bubblewrap` installed; isolation probe must succeed.
4. Agent: `--approved-exec --exec-grant-secret-file … --owner-exec-pubkey-file … --exec-replay-db …`
5. Device policy allowlist/full including `command.execute`; each command still needs owner one-shot approve.

### Flow

1. MCP `panel_command_propose` → awaiting_owner.
2. Owner confirms full SHA-256; gateway records **Ed25519 owner attestation** (escrow sign or external signature).
3. SecurityPolicy ticket + durable job.
4. Agent leases → verifies owner attestation + HMAC → claims nonce → **Popen sandbox** → `started` receipt → AliveWatchdog + local deadline.
5. Result metadata-only to MCP; approval consumed.

### Trust model notes

- **HMAC** proves gateway↔agent lease integrity, not independent owner intent.
- **Ed25519** proves owner attestation over device + command hash + approval + TTL + nonce.
- Escrow signing on the gateway host does **not** protect against gateway host compromise; use independent key custody for that claim.

### Windows blocker

`WINDOWS_GATE_B_ENABLED = False`.

## Deploy / rollback (owner-controlled; do not auto-deploy)

Provision grant secret, owner pubkey (+ optional signing key), bubblewrap, `LUNEX_SAFE_EXEC_CWD`, keep policies deny until a deliberate window. Rollback: remove `--approved-exec` / rotate keys.

## Tests

- Unit/regression: `tests/test_approved_exec.py` (shim allowed only for non-isolation mechanics).
- **Sandbox evidence:** `tests/test_bwrap_isolation.py` — real bwrap only; BLOCKED skip if unavailable (never counted as PASS).
- CI installs bubblewrap for `test` and `oauth-http` jobs.

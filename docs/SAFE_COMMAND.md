# M4.4 · Safe remote command path (Gate A + Gate B)

**Status 2026-11-29:** code + unit/ASGI tests in PR. **Not deployed. No physical live acceptance claimed.**

## Threat model (summary)

| Threat | Mitigation |
|---|---|
| ChatGPT / stolen OAuth token runs shell | 30-day panel delegation never grants shell. MCP may only *propose*. Owner HTTPS Origin+CSRF approval of exact text required. |
| Arbitrary command text over the wire for diagnostics | Gate A transports fixed operation IDs only (`os.identity`, `host.uptime`, `disk.free`). No argv/script/shell. |
| Replay / forged lease | Durable SQLite lease hash, single completion, terminal expiry, device-bound auth. |
| Privilege escalation on agent host | Linux Gate B refuses root; `shell=False`; rlimits; cleared env; cwd `/tmp`. Windows Gate B **disabled** (blocker below). |
| Output / secret exfiltration | Result envelope capped; stdout/stderr previews ≤512 B; full streams hashed not logged; audit never stores command bodies. |
| Policy revoke race | Policy re-checked on lease and complete; cancel fail-closed. |
| Wildcard / standing shell grant | One-shot approval ID + SHA-256 + device + TTL; consumed flag prevents reuse. |

## Gate A — typed diagnostics

1. Owner or delegated MCP selects **device name** + one of `os.identity` / `host.uptime` / `disk.free`.
2. Device policy must allow `host.diagnostics` (readonly or allowlist including it).
3. Agent opt-in: `--typed-diagnostics`. Worker uses stdlib / `/proc` / `GetTickCount64` — **never** `shell=True`.
4. Timeout ≤20 s conceptually; results strictly typed and ≤16 KiB JSON.

MCP tools: `panel_diag_request`, `panel_diag_result`, `panel_diag_cancel`.

## Gate B — one-shot owner-approved exec

1. ChatGPT may call `panel_command_propose` (exact text). Job stays `awaiting_owner`.
2. Owner opens HTTPS panel, reads literal command + SHA-256, approves or pastes manually.
3. Device policy must be `allowlist` (or `full`) including `command.execute`. Readonly is insufficient.
4. Agent opt-in: `--approved-exec` (Linux only). Verifies hash, runs `subprocess.run(argv, shell=False, ...)`.
5. Result: exit code, timeout flag, truncated previews, content hashes. Approval consumed.

### Windows blocker (honest)

`WINDOWS_GATE_B_ENABLED = False`. The outbound Windows agent has no reliable unprivileged restricted-token / real S4U isolation without elevation. Enabling shell behind an argv blacklist would be security theater. Director must choose a later isolation approach before Windows Gate B is turned on.

## Deploy / rollback (owner-controlled; do not auto-deploy)

### Preconditions

- Backup gateway state DBs under `/var/lib/lunex-remote/` (oauth, devices, security, sessions, readonly-work, **typed-diagnostics**, **approved-exec**, transfer-grants).
- Do **not** change Amnezia VPN, game services, SSH, firewall, or Termalin Connector.
- Keep production agents on heartbeat-only until a controlled opt-in.

### Gateway (Docker)

1. Pull the approved image/commit after CI green and director merge decision.
2. Restart only the isolated MCP container; verify `/healthz` and both agent heartbeats.
3. Leave device policies at `deny` until a deliberate test window.

### Linux VPS agent (systemd example)

```ini
# After backing up the unit file:
ExecStart=/usr/bin/python3 /opt/lunex-agent/agent.py monitor \
  --gateway https://rikagro.ru/mcplunex \
  --readonly-work --typed-diagnostics --approved-exec
User=lunex-cmd
# lunex-cmd must be non-root, no sudo, limited filesystem ACLs.
```

Rollback: restore previous unit without `--typed-diagnostics` / `--approved-exec`, `systemctl daemon-reload && systemctl restart …`.

### Windows Scheduled Task

- Gate A: add `--typed-diagnostics` only after backup of task XML; keep S4U/heartbeat model already accepted for host.info.
- Gate B: **do not enable** `--approved-exec` on Windows while the blocker stands.

Rollback: restore prior task XML; confirm VPN and game clients untouched.

## Tests covered in this package

- Accepted typed ops (Linux worker; Windows shapes validated in queue).
- Unauthenticated agent, other OAuth client, deny policy, mismatched device, forged lease, replay, expiry, cancel, timeout/output limits, injection-as-literal-argv, Windows Gate B disabled, offline agent (job remains until cancel/expiry).

Physical E2E on real LUNEX/VPS remains a separate director acceptance after independent security review.

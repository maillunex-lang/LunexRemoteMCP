# Lunex Remote MCP roadmap

- **M0**: Public repository, official MCP SDK, loopback-only read-only VPS diagnostics, static bearer token, scoped file listing, smoke tests.
- **M1**: Real OAuth 2.1 / PKCE resource authorization, dynamic registration if required by the ChatGPT client, token revocation, per-tool scopes, TLS and redirect validation.
- **M2**: Outbound Windows agent compatible with VPN; Windows system diagnostics and read-only file listing; identity and host trust.
- **M3**: SSH/SFTP and PowerShell with per-host authorization, command policy, confirmation prompts, audit trail and timeouts.
- **M4**: Screenshots, mouse/keyboard, consent prompts, session state and pause/stop.
- **M5**: Long-running jobs and APK downloads with integrity checks, resumable transfer, per-project permissions.
- **M6**: CI, unit/integration/security tests, clean install on a new VPS, emergency revocation, backup/export.

## Acceptance checks

For each milestone: verify no secrets in Git; verify unauthorized HTTP request fails; verify all diagnostic tools cannot mutate files or traverse protected directories; avoid breaking existing Nginx services or VPN; test connection independently before treating ChatGPT plugin integration as done.

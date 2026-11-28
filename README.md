# Lunex Remote MCP

**Open-source, self-hosted MCP remote-management gateway for Linux and Windows.**

**Current version:** read-only Linux MCP diagnostic MVP. The Windows agent, SSH, PowerShell, desktop control, OAuth and jobs are planned, **not available**. This repository contains the complete source code and unattended installer for the current MVP.

## One-command deployment (Ubuntu/Debian)

On a **clean VPS** with a domain pointing to its public IP and free TCP 80/443 (plus UDP 443), run as an administrator:

```bash
curl -fsSL https://raw.githubusercontent.com/maillunex-lang/LunexRemoteMCP/main/scripts/install.sh | sudo bash -s -- --domain mcp.example.com --email admin@example.com
```

Replace the example domain and email. The installer uses Docker Compose, starts Caddy for automatic Let's Encrypt HTTPS, creates a strong random bearer token **locally**, and starts a read-only MCP service. The endpoint becomes `https://mcp.example.com/mcp`. It never uploads the token to GitHub or prints it.

**Existing website on 80/443?** Do not run HTTPS mode. Install in **local-only mode**, which does not touch current Nginx or public ports:

```bash
curl -fsSL https://raw.githubusercontent.com/maillunex-lang/LunexRemoteMCP/main/scripts/install.sh | sudo bash
```

This listens only on `127.0.0.1:18799` and **is not exposed to the Internet**. To use it remotely, provide a secured HTTPS reverse proxy and update the `.env` resource URL, issuer and allowed hosts accordingly. A working existing Nginx proxy example is in `deploy/nginx-snippet.conf` (adapt domain, port and path for your setup).

Installing an arbitrary remote script with sudo carries risk. Review `scripts/install.sh` before using it. Future releases will publish pinned install artifacts.

## First-run checks

```bash
cd /opt/lunex-remote
docker compose ps
curl -i http://127.0.0.1:18799/healthz  # only when installed locally
curl -i http://127.0.0.1:18799/mcp      # must be HTTP 401 without authorization
```

The token is stored at `/opt/lunex-remote/data/secrets/token` (host UID 10001, mode 0400). Handle it as a password. Docker runs as an unprivileged user with a read-only filesystem and a loopback-only host port. No host files, SSH socket or Docker socket are mounted.

For manual MCP clients that support bearer auth, read the token securely **on the server** and provide it only to your trusted client. Do not copy it into chat or public logs. The server currently uses a static bearer token; OAuth/PKCE interactive authorization for ChatGPT **is not yet implemented**.

## Updating

```bash
sudo bash /opt/lunex-remote/scripts/update.sh
```

This fast-forwards the Git repository and rebuilds/restarts containers. It keeps existing token and `.env`; if tracked files have local edits it refuses to overwrite them. Back up your token, local settings and Caddy volumes before migration.

## Code layout

- `server.py`: official MCP SDK; read-only tools `ping`, `vps_info`, `list_files`; bearer verification.
- `compose.yaml`, `Dockerfile`: isolated server; opt-in Caddy HTTPS profile.
- `scripts/install.sh`, `scripts/update.sh`: unattended deployment and update.
- `tests/` and `.github/workflows/ci.yml`: repeatable tests.
- `docs/ROADMAP.md`, `docs/PROJECT_STATUS.md`: mandatory milestone status.
- `deploy/`: Caddyfile and legacy systemd/Nginx examples.

## Design constraints

We do not publish secrets, hard-code a production IP or require Termalin. Only the SSH access or console needed to initiate installation comes from the operator. Do not expose unauthenticated remote command execution. VPN, existing game servers and current Nginx configurations are not changed by the local-only installer.

## License

MIT. This project is independent of Termalin.

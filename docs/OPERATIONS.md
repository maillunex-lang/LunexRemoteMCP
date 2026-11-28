# Operations and security notes

## Hosting modes

1. **Local**: default port `18799` on 127.0.0.1. No public ingress. Useful on a VPS already hosting games via Nginx.
2. **HTTPS**: Caddy listens on 80/443. Use only a **fresh** VPS or a host where those ports are free. The DNS record for the configured domain must point at this machine, and inbound TCP 80/443 must be reachable for the ACME challenge. OAuth server is implemented; actual ChatGPT client connection remains to be verified.

## Config and credentials

Installation stores `.env` at the working directory and token at `data/secrets/token`. Both are untracked (see .gitignore and .dockerignore). Never commit them. Do not copy them into chat. Only the container UID 10001 and host root should read the token.

The Caddy HTTPS data/config are Docker named volumes. These are not backed up by this MVP. Before migrating a live instance, preserve `.env`, the token and the Caddy volumes securely.

## Owner consent password

When OAuth mode is enabled, run `sudo python3 scripts/set-owner-password.py` from an interactive SSH terminal. It writes only a salted scrypt hash and recreates the MCP container to activate the new password. Never send the password to a chatbot. Until the password is configured, owner approval is disabled.

## Existing Nginx

For an existing web server, use local mode on an unused port, then point **your existing** HTTPS reverse proxy to it. Rewrite any path prefixes consistently. For the permanent `https://rikagro.ru/mcplunex/` endpoint use `deploy/nginx-mcplunex.conf` with the correct local port. The portable local-only installer does not alter Nginx or any other website.

## Isolation

Container runs as UID 10001 with no capabilities, read-only filesystem, a 32 MiB tmpfs, no socket mounts and no host filesystem access. MCP lists only its `/app` files, with symlinks, dotpaths, secrets and parent traversal excluded.

## Recovery

`cd /opt/lunex-remote && docker compose ps`

`docker compose logs --tail=80 mcp`

A 401 response without token is correct. If Caddy fails to obtain TLS, inspect public DNS, firewall and any service listening on ports 80/443. Avoid exposing a plain HTTP MCP port to the Internet.

## Safety gates before later milestones

M2: OAuth with PKCE, consent, revocation and tests implemented; ChatGPT acceptance remains outstanding. M3-M5: per-device authentication, approval of dangerous operations and immutable audit. M7: back up/restore/migration tests. Full remote management must not be enabled without these gates.

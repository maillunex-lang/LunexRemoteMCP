# Lunex Remote MCP

Self-hosted MCP remote-management gateway for **Windows and Linux**. Currently an intentionally limited, read-only VPS proof of concept.

## Implemented

- Official Python MCP SDK with Streamable HTTP on a loopback-only listener.
- Bearer authentication (random, server-side token; never commit the token).
- `ping`, `vps_info`, and `list_files` restricted to the application directory.
- Reverse proxy route `https://rikagro.ru/remote/mcp` (when deployed).
- systemd service. No shell, desktop, SSH or write access exposed.

## Security / limitations

**Do not expose an unauthenticated remote shell to the Internet.** No OAuth authorization flow is implemented yet: the static bearer token supports only manual clients; ChatGPT's OAuth setup is **not ready**. The protected-resource metadata references an issuer that will need a proper OAuth implementation before end-user ChatGPT connection.

Future milestones: secure OAuth (PKCE + consent + revocation), outbound Windows agent and mutual authentication, host policy and approvals, SSH/SFTP, GUI screenshots/controls, job lifecycle, audit logging, tests and packaging. Never put tokens, certificates, connection secrets or internal config in this public repository.

## Development

Requires Python 3.11+.

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
export LUNEX_REMOTE_TOKEN_FILE=/absolute/private/token
export LUNEX_REMOTE_READ_ROOT="$(pwd)"
python server.py
```

By default it binds to `127.0.0.1:18798`. For production use `deploy/lunex-remote.service` and an HTTPS reverse proxy. The Bearer token must be stored outside the Git repository, owned by the service account and mode 0400. Credentials must never be embedded in screenshots, logs or pull requests.

## Roadmap

See [docs/ROADMAP.md](docs/ROADMAP.md).

## License

MIT. This repository does not include Termalin code and is not affiliated with Termalin.

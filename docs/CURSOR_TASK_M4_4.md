# Задание Cursor M4.4, P0, первый цикл

Репозиторий: maillunex-lang/LunexRemoteMCP. Статус: НАЗНАЧЕНО, не принято. Только feature branch и PR. Не деплоить.

Читай AGENTS.md, docs/roadmap/AGENT_ROUTER.md, docs/DIRECTOR_MVP.md, docs/SECURITY_POLICIES.md, docs/READONLY_WORK.md, docs/OWNER_SECURITY.md, docs/TASK_QUEUE.md, docs/PANEL_DELEGATION.md. Обследуй server.py, readonly_work.py, security_policy.py, scripts/agent.py, scripts/readonly_worker.py и тесты. Переиспользуй существующие OAuth, device registry, owner delegation, SQLite queue, audit.

## Сделать
1. Типизированная безопасная удалённая диагностика для Windows и Linux из ChatGPT: пользователь выбирает device name и один фиксированный operation ID (идентификатор ОС/аптайм/свободный диск), НЕ произвольный shell. Новый MCP request/status/cancel, gateway endpoints, outbound polling, agent-side fixed argv / стандартные системные API без shell=True. Не принимать command text, interpreter/script и произвольные args по сети.
2. Защита: exact OAuth client delegated identity, per-device scope, deny/readonly, durable SQLite state, lease TTL, anti-replay, timeout <= 20 sec, stdout/stderr bounded <=16 KiB, sanitized result, cancellation/revoke fail closed. Device credentials and owner secrets never leave endpoints. No root/SYSTEM/elevation or writes. No change VPN/SSH/game services.
3. Tests: accepted Windows+Linux typed operations, unauthenticated/other OAuth client, deny, mismatched device, forged lease, replay, expiry, revoke race, timeout/output limit, offline agent, restart. Full Python unit suite and CI. Include threat model and rollback/deploy instructions for Windows Scheduled Task and VPS systemd, with backups. No unsafe log of command output.
4. Maintain docs/ROADMAP.md, docs/PROJECT_STATUS.md and docs/roadmap/catalog.json in same PR; regenerate indexes via scripts/roadmap.py organize --apply and validate. Mark only evidence-supported states, NEVER claim physical live acceptance from code-only tests.

## Выход
Branch feature/m4-4-safe-command; push PR, list modified files, tests, CI, security caveats and exact rollout steps. Do not merge PR on your own. No second parallel coding agent. A separate future task will consider explicitly owner-approved arbitrary commands after security audit.

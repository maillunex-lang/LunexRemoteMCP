# История изменений

## 2026-11-29 · M4.4-DEPLOY-01 (PASS_WITH_LIMITATIONS)
- PR #1 merged: content `574a2f7`, merge `b82f7a3`.
- Isolated test deploy `/opt/lunex-m44-test` on `127.0.0.1:18899` (OAuth, escrow Ed25519, Gate A + Linux Gate B); production unchanged.
- R5-LITE-01/02 added to roadmap; priority M4.4 practical → M4.5 → M4.6 → M4.7.
- Report: `docs/reports/2026-11-29-M4.4-DEPLOY-01.md`.

## 2026-11-29 · M4.4-R2 security remediation (код, не деплой)
- Закрыты все 10 замечаний независимого аудита: stream caps, bwrap fail-closed, mid-flight cancel, killpg, HMAC grants, metadata-only MCP, SHA binding, docs.
- 246 локальных unittest; отчёт `docs/reviews/M4.4-SECURITY-REMEDIATION.md`; merge запрещён до re-review.

## 2026-11-29 · M4.4 PR (код, не деплой)
- Gate A: typed diagnostics `os.identity` / `host.uptime` / `disk.free` через outbound agent.
- Gate B: one-shot owner HTTPS approval (exact text+SHA-256+device+TTL); Linux unprivileged `shell=False`; Windows Gate B отключён (blocker).
- 241 локальных unittest; docs/SAFE_COMMAND.md + отчёт; production не трогали.

## 2026-11-29 · Директорский приоритет Termalin Independence
- M4.4 safe commands → M4.5 file operations → M4.6 jobs → M7.1 recovery → M4.7 live no-Termalin acceptance.
- Cursor один активный исполнитель, второй ChatGPT агент свободен; M6.5+ отложены.

## 2026-11-29
- M6.3: физический тест малого бинарного файла Windows→Android, 70000/70000, delivered.
- M6.4: реальное делегирование ChatGPT, создание/отзыв scoped grants и передача подтверждены.
- M17.8: актуализация статусов, компактный handoff, план M6.5–M6.8; прежние номера сохранены.
- Предыдущие технические результаты: [PROJECT_STATUS](PROJECT_STATUS.md), [история Git](https://github.com/maillunex-lang/LunexRemoteMCP/commits/main/).
- Доказательства: [отчёт M6](reports/2026-11-29-M6-E2E.md).

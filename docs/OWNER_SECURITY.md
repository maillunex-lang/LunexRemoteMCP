# M3.7 · Owner session, CSRF, policy administration (security first)

Priority P0. Before enabling remote actions, fix the owner browser flow: do not repeatedly transmit owner password via unrestricted POST forms; use short-lived signed cookie session bound to an owner login, strict SameSite, HttpOnly, Secure in public TLS, anti-CSRF tokens, hard request body bounds, per-IP/session login throttling, and deny-by-default policy updates scoped to paired devices.

## Invariants

1. Owner password never enters ChatGPT, URL, logs or plaintext storage.
2. Successful owner login generates a random 256-bit session token and independent anti-CSRF token. Store only SHA-256 digests in private SQLite; TTL 15 minutes; session rotates after expiry; logout explicitly revokes session.
3. All owner mutations (pairing, revoke, policies, intent accept/reject/cancel) require valid owner session, same-origin check AND matching CSRF. Owner password can be required again for high-risk policy changes. Do not rely on read-only OAuth scope as owner identity.
4. Rate limit failed logins per short IP bucket; exact choices are not exposed in error messages. Real reverse proxy headers must not be blindly trusted from arbitrary client inputs.
5. Support only deny and readonly in first public owner UI. Enabling full or allowlist containing writes stays disabled until hardened signed task transport, sandbox, explicit higher OAuth scopes and physical acceptance.
6. Existing Windows and VPS agents remain heartbeat-only. No outgoing arbitrary command channel is introduced by this package.
7. Make all mutations auditable without printing bearer strings or plaintext input.

## Acceptance

- Unit + ASGI integration checks for no/invalid/expired session, CSRF mismatch, wrong-origin, rate limit, policy downgrade immediately denies, existing device pairing & revoke work, read-only MCP cannot elevate rights.
- Existing OAuth, paired device credentials, and heartbeat survive container update.
- GitHub CI green, independent Docker smoke, backups, roadmap refreshed and accurate status.

This is M3.7 security gate and must precede M4 remote execution.

## Live deployment evidence

Commit `82610ad` installed, CI 46190649035 green 3/3 jobs, 95 tests. Gateway healthy; registered Windows and VPS heartbeat preserved, both policies deny; no remote execution or elevated OAuth scopes. Owner dashboard physical mobile acceptance not yet performed.

## M3.16: reverse-proxy Origin / cookie-path regression (2026-11-29)

- Public issuer: `https://rikagro.ru/mcplunex`, but the HTTP browser `Origin` is precisely `https://rikagro.ru` (scheme + authority, no path). Previous comparison with the full issuer caused a 403 even for the owner's legitimate login.
- Browser cookie Path must be `/mcplunex/owner/devices`, not the upstream internal `/owner/devices`, otherwise the browser cannot send session/CSRF cookies back to the public owner dashboard.
- Fixed `server.py` to derive `OWNER_ORIGIN` and `OWNER_PREFIX` from the URL parser, preserving the original same-origin and CSRF enforcement. URLs for forms remain absolute under the public prefix.
- Added `tests/test_owner_public_proxy.py`: real public-prefix ASGI proxy simulation, login, owner-only pending device approval, strict SameSite/Secure/HttpOnly cookie path, CSRF/Origin rejection, exchange and logout. Uses only synthetic ephemeral credentials/devices.
- All existing owner tests remain in place. No passwords, tokens, agent credentials or user files are logged or committed. Rollback uses the prior Docker image and integrity-checked copies of six state databases.

**M3.16 публичная приёмка:** CI 46194559975 успешно (3/3). Gateway Docker обновлён до `12be03c` и healthy. Правильный Origin `https://rikagro.ru` проходит precheck; неправильный пароль возвращает отказ по паролю, не по источнику. Чужой Origin отклоняется. Все политики устройств `deny`, MCP без OAuth возвращает 401. Физический вход владельца пока не выполнялся.

## Browser form referrer policy follow-up

Owner HTML now uses same-origin rather than no-referrer, preserving strict Origin and CSRF checks. Browser acceptance remains required.

## M3.17: реальный браузер Chromium + Referrer-Policy

- В публичном owner HTML заменён `Referrer-Policy: no-referrer` на `same-origin`, не меняя строгое сравнение Origin, SameSite/HttpOnly/Secure cookies или CSRF.
- CI [46194817469](https://github.com/maillunex-lang/LunexRemoteMCP/actions/runs/46194817469): 3/3 success; runtime gateway `081703d` healthy.
- Отдельный headless Chromium 159 с мобильным Pixel 7 профилем открывает именно `https://rikagro.ru/mcplunex/owner/devices`, отправляет форму с **придуманным неверным** паролем. Зафиксировано `Origin: https://rikagro.ru`, `Referer: https://rikagro.ru/mcplunex/owner/devices`, ответ `Доступ запрещён` вместо `Источник запроса отклонён`. Реальный пароль владельца не использовался, ввод/запрос не логировался.
- Сценарий в браузере iQOO 15R должен подтвердить пользователь. При повторном отказе нужна точная версия браузера или информация о включённом in-app/VPN браузере; НЕ разрешать `Origin: null` без анализа.

## Owner approval для files:transfer (M6.3)

Обычный OAuth `remote:read` **никогда** не предоставляет право файловой передачи. В M6.3 зарегистрирован дополнительный *opt-in* `files:transfer`, который не входит в default scopes. Повторное подключение приложения с новым scope требует явного согласия владельца. Даже с таким токеном нужны заранее созданные и действующие owner grants на **две** папки, направление send/receive, срок действия, предел размера, точный файл, SHA-256 и активные сопряжённые устройства. MCP `file_transfer_request/status/cancel` отказывает без повышенного scope. Нет shell/desktop/delete прав или произвольного обхода каталогов.

Пилот не завершён: файлы сохраняются во внутренней папке Android, перезапуск VPS теряет незавершённый in-memory transfer, 64-КиБ/30-с polling медленный. Физические передачи между устройствами не принимать без отдельного реального теста и последующего аудита.

## M6.4 · ChatGPT OAuth delegation с кнопкой отзыва

Владелец включает конкретного ранее зарегистрированного ChatGPT OAuth client_id через HTTPS owner-панель, защищённую login cookie, строгим Origin и CSRF. Никакой фоновый grant, самостоятельная регистрация OAuth или старый remote:read token сами по себе не дают файловых прав. При включённой делегации каждый MCP tool сверяет client_id и действующее разрешение в SQLite. При отзыве/истечении автоматически блокируются новые вызовы, отменяются отслеженные переданные задания, отзывались созданные файловые grants, readonly меняется в deny; при сбое незавершённая очистка воспроизводится после рестарта. Нет owner-password/token forwarding, системного shell или обхода sandbox. Полные правила: docs/PANEL_DELEGATION.md.

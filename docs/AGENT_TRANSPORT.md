# M3: Device pairing and outbound agents

**Priority P0**. Implement secure discovery and read-only inventory first, before any shell, SFTP, desktop or command-execution features. The user wants three classes: Ubuntu VPS, Windows 11 notebook and Android 17 phone.

## Threat boundaries

- ChatGPT is authenticated by OAuth scope remote:read. An agent is authenticated separately using a random, per-device 256-bit bearer credential, never an OAuth client token.
- The owner explicitly approves each device with a short-lived pairing request initiated from that device. A paired agent can only submit read-only heartbeat metadata and poll. No agent can execute a command remotely in this increment.
- Agent credential must never be shown in ChatGPT, in web query parameters, debug output or public GitHub. Store in a local 0600/Windows user file.
- The device registry is a private SQLite database inside /state, managed by uid 10001, preserved across Docker restarts. No remote code execution or access to local filesystem through the public MCP until M3 policy/approval/audit gate is completed.
- Agent connects **outbound HTTPS** to https://rikagro.ru/mcplunex/agent/... . No incoming port to the notebook; no changes to Amnezia VPN.
- The gateway accepts pairing with a one-time numeric code only via owner login page with password. Code can be reused only until approved; limit retries, expiration, and table size. Agent receives its credential via the same protected TLS session from its initiated exchange, never via an unauthenticated lookup.
- Unpaired device remains unable to call heartbeat or expose host details to ChatGPT. Owner may revoke paired devices.
- Agent responses must be capped; do not expose IP, filenames, passwords, MAC, username, tokens, installed apps.

## Staging plan

| Task | Priority | Status | Acceptance |
|---|---|---|---|
| M3.1 | P0 | IMPLEMENTED | Device SQLite registry, expiring pairing, owner approval and revocation tests |
| M3.2 | P0 | PAIRED Windows+VPS, reboot check open | Outbound Windows/Linux read-only agent, persistent local identity and reconnect |
| M3.3 | P0 | TEST APK PUBLISHED; DEVICE PAIRING PENDING | Native Android 17 agent, owner pairing, Keystore, foreground dataSync with platform time limits |
| M3.4 | P0 | SECURITY CORE + READONLY MCP, further gates open | OAuth owner-visible device inventory and audit |
| M3.5 | P0 | PLANNED | E2E Windows and VPS, then Android with user's explicit install/approval |
| M3.6 | P0 | CODE READY, no execution | Safe durable queue with per-device intent types, idempotency, cancellation and expiry |
| M3.7 | P0 | CODE READY, pending CI | 15-minute owner session, origin/CSRF, rate limits and deny/readonly settings |

## Source code and future gates

References: docs/ROADMAP.md, docs/DOMAIN_AND_OAUTH.md, docs/TERMALIN_PARITY.md.

No reliance on Termalin once installed. For portable use, installer sets gateway URL by domain. A separate Android APK must be signed and explicitly installed by the owner; an Android app cannot be silently installed using MCP.

## Реализовано в инкременте M3.1

`device_registry.py`: приватная SQLite-база с отделёнными хешированными идентификаторами, one-time pairing code, client nonce binding, TTL 10 минут, пароль владельца для подтверждения, немедленный отзыв, лимит заявок и до 5 попыток неправильного кода. `scripts/agent.py`: исходящий агент для Python 3.12+ Windows/Linux/Termux, только Python standard library (без установки пакетов), только heartbeat, без команд. HTML-кабинет: `https://rikagro.ru/mcplunex/owner/devices`, пароль вводится вручную на нашем домене. Ключи никогда не выдаются в ChatGPT.

Пока **не завершено**: полноценный защищённый список в ChatGPT со scopes, rate limiting по IP на gateway, UI-сессия вместо повторного ввода пароля, Windows-автозапуск, Android APK, подписанные релизы, реальные многодневные тесты, команды и файлы, отдельное проведение ревизии аудит-логов.

## Quickstart (requires owner approval, no credentials in ChatGPT)

- Copy `scripts/agent.py` from the exact published GitHub commit to the owned computer.
- Run `python scripts/agent.py pair --name MyLaptop --type windows` or `python3 scripts/agent.py pair --name VPS --type linux`.
- Note request ID and one-time code **on your own device**, then visit the secure owner page `https://rikagro.ru/mcplunex/owner/devices`, enter owner password, request ID and code.
- After pairing, start `python scripts/agent.py monitor` in a separate terminal. This increment supports heartbeat only and never runs local shell commands.
- Android/Termux can test the protocol with Python, but full Android service and APK are not yet shipped.

## Действительная приёмка 2026-11-29

- Windows LUNEX-Windows: пользователь подтвердил сопряжение; сервер зафиксировал действительный heartbeat, ноутбук с включённым Amnezia VPN.
- Windows: добавлена задача Планировщика `LunexRemoteAgent` по событию входа `maill`, no interactive elevation; запуск после reboot пока не проверен.
- VPS Ubuntu: исходящий скрипт установлен в `/home/gamedev/.local/share/lunex-agent/agent.py`, системный юнит `lunex-vps-agent.service` включён, но ещё не запущен, пока владелец не подтвердит VPS-pairing (код действует 10 минут). Приёмку считать выполненной только после фактического heartbeat.
- Не меняли VPN, firewall, Nginx и существующие игровые службы. Текущий агент не управляет файлами/командами/экраном.

### M3: подтверждение VPS
Владелец подтвердил VPS pairing. Служба lunex-vps-agent.service запущена; heartbeat Windows и VPS подтверждён. Автозапуск после реальной перезагрузки ещё не проверен. Следующий шаг: дополнительные ограничения и аудит с повышенной защищённостью.

## M3.4: защищённое ядро правил и журнал

Добавлен [SECURITY_POLICIES.md](SECURITY_POLICIES.md) с диаграммой доверия, политиками по устройству и условиями безопасной выдачи разрешений. МCP получил только read-only `connected_devices`; текущие агентские процессы Windows/VPS не менялись. Изоляция `/state/security.sqlite3`, deny по умолчанию, привязанные к устройству одноразовые approvals и SHA-256 цепочка аудита. Нельзя считать журнал неизменяемым до внешнего закрепления. API исполнения команд и редактирования пока отсутствуют.

## M3.6 intent queue

[Описание очереди](TASK_QUEUE.md): SQLite intent-only request database, no execution or command transport yet. Status is visible after owner login. Real Windows and VPS agent programs unchanged.

## M3.7 кабинет владельца

[OWNER_SECURITY.md](OWNER_SECURITY.md) описывает короткую сессию, CSRF, rate-limit и безопасное переключение deny/readonly для зарегистрированных устройств. Обновление агентов не требуется. Веб-кабинет не даёт разрешения исполнять команды и изменять файлы.

## M3.8–M3.11: четыре read-only задачи

[READONLY_WORK.md](READONLY_WORK.md): строгая очередь host.info, отдельный opt-in worker, anti-replay + cancellation, тесты. Старые агенты и VPN не изменяются.

## Windows scheduler recovery

Windows-агент использует S4U для неинтерактивного запуска под существующей учётной записью `maill`. Старый код 267011 означает «ещё не запускался», а не ошибку Python. Подтверждены Running/267009, один процесс, heartbeat и настоящий ответ host.info. VPN не меняли; физический reboot-тест будет M3.14.

## Android Agent 0.1.0 built

Добавлен собственный Android APK (Java, SDK 36) без зависимости от Termux и платных SDK. Исходники и тесты описаны в [ANDROID_AGENT.md](ANDROID_AGENT.md). Обмен ключом использует существующие endpoints /agent/pair/start и /agent/pair/exchange, owner password остаётся только в браузере. Тестовый APK собран, но ещё **не установлен и не сопряжён** с реальным iQOO 15R. Android 15+ ограничивает длительность работы dataSync foreground-сервиса; 24/7 соединение не обещаем. Файлы, экран и shell недоступны.

Android test 0.1.0 опубликован: [GitHub Releases](https://github.com/maillunex-lang/LunexRemoteMCP/releases/download/android-agent-v0.1.0-alpha/Lunex-Agent-0.1.0-test.apk). Проверка APK с GitHub: SHA-256 980a675b1d7338acd51c93bdf8179c27e0a7534be1eb5e9a6fbe1f6e2c66b5ef. Независимая Android-сборка GitHub Actions 46193911036 success; серверный CI 46193911037 3/3 success. Установка и сопряжение на телефоне владельца ещё не проводились.


Android M3.18 Keystore hotfix 0.1.1 published: [signed test APK](https://github.com/maillunex-lang/LunexRemoteMCP/releases/download/android-agent-v0.1.1-alpha/Lunex-Agent-0.1.1-test.apk). Keeps the same test signing key as 0.1.0 and adds separate network/HTTP/Keystore errors. GitHub Android CI 46233313915 and server CI 46233313910 pass. Phone-side owner pairing remains required.

## Windows/Ubuntu reconnection repair M3.19

See [AGENT_RELIABILITY.md](AGENT_RELIABILITY.md). Windows Start-ScheduledTask manually restored heartbeat after Task Scheduler exit=1. Added AtStartup and AtLogOn triggers, StartWhenAvailable, kept VPN/S4U and account. A robust bounded retry has been implemented in agent.py; approval and rollout still separately tracked.

# Lunex Remote MCP: генеральная дорожная карта
**Версия плана:** 2026-11-29 · **Приоритетная цель:** собственный полностью открытый, переносимый аналог Termalin для работы ChatGPT с Windows, VPS и Unity без подписки и платных API.

Основной публичный MCP: `https://rikagro.ru/mcplunex/mcp`. Страница владельца: `https://rikagro.ru/mcplunex/`. При переезде VPS сохраняется домен, меняются DNS и защищённое серверное состояние.

**СРОЧНЫЙ ПРИОРИТЕТ (директор, 2026-11-29):** [Termalin Independence MVP](DIRECTOR_MVP.md). M4.4 → M4.5/M4.6 → M7.1 → M4.7. M6.5+ отложены после автономной Windows/VPS работы. Все этапы и паритет 36/36 сохранены.


**M4.5-F1 Windows File Broker (feature branch only; NOT ACCEPTED, 2026-11-29):** typed Windows disk/list/stat/search/read/line-range/SHA and owner-scoped create/edit/copy/move/mkdir/soft-delete implemented as independent opt-in candidate. Existing TransferGrants/owner panel/OAuth reused, 15 MCP tools, per-job queue and GitHub Windows CI. **No merge, deploy, agent activation or Windows Gate B.** Independent Windows TOCTOU/ACL review and physical isolated-VM acceptance remain mandatory. See [WINDOWS_FILE_BROKER.md](WINDOWS_FILE_BROKER.md) and [architecture](design/WINDOWS_EXECUTION_ARCHITECTURE.md).

**Начало работы:** [текущий статус](PROJECT_STATUS.md) · [ближайшие задачи](NEXT_TASKS.md) · [история изменений](CHANGELOG.md) · [навигатор](roadmap/INDEX.md).

## Источники и критерии покрытия

- [TERMALIN_PARITY.md](TERMALIN_PARITY.md): **все 36 подтверждённых прямых вызовов** подключённого облачного Termalin MCP (названия, назначения, наши приоритеты, этапы).
- [FEATURE_BACKLOG.md](FEATURE_BACKLOG.md): **232 дополнительных пункта** из 12 разделов прикреплённого каталога плюс отдельно выявленные возможности из официальной документации.
- [UNITY_INTEGRATION.md](UNITY_INTEGRATION.md): утверждённая интеграция CoplayDev Unity MCP.
- [DOMAIN_AND_OAUTH.md](DOMAIN_AND_OAUTH.md): единый домен, OAuth и миграция VPS.
- Важно: каталог различает собственные hosted MCP-инструменты, возможности через обычные CLI, функции локального Termalin desktop и будущие предложения Lunex. Мы **не называем** CLI-операции или расширения прямыми методами Termalin.

## Приоритеты и волны реализации

| Очередь | Этап | Приоритет | Состояние | Результат и условие приёмки |
|---:|---|---|---|---|
| 0 | **M0: диагностический MCP** | P0 | **ЗАВЕРШЕНО** | HTTPS, auth, ping/vps_info/list_files в закрытой папке; 401 без токена и отрицательные тесты |
| 0 | **M1: автономное развёртывание** | P0 | **ЗАВЕРШЕНО (Ubuntu)** | Публичный GitHub, Docker, установщик одной командой, CI на чистом Ubuntu; Debian и публичный ACME на другом VPS ещё не проверены |
| 1 | **M17: Roadmap Intelligence Engine** | **P0, первый приоритет** | **ЯДРО ГОТОВО** | Автоматическая иерархия этап→задача→источники, выборочный контекст и экономия токенов, каталог, проверки зависимостей, CLI и read-only MCP. [Спецификация](ROADMAP_ENGINE.md) |
| 2 | **M2: ChatGPT OAuth** | P0 | **ПОДКЛЮЧЕНО, ДОРАБОТКИ** | OAuth/PKCE, SQLite, DCR, consent, refresh/revoke, 3 CI job пройдены; реальный ChatGPT подтвердил OAuth и вызвал ping + roadmap_task_context; внешняя авторизация принята |
| 3 | **M18: Intelligence Engine** | **P0, следующий после M2/M17** | **M18.1 ГОТОВО** | [Архитектура памяти и оркестрации](INTELLIGENCE_ENGINE.md): project memory, durable tasks, AutoContinue, skills, context optimizer, review, multi-agent; строгие scope/approval gate |
| 4 | **M3: защищённые агенты + permissions** | P0 | **Три агента online; host.info проверен; reboot и расширенные права открыты** | Windows + Linux исходящий транспорт с включённым VPN; pairing, отзываемые устройства, scoped tokens, full/allowlist/readonly, approval center, immutable audit, secret redaction, dry-run; автозапуск |
| 5 | **M4: команды, файлы и фоновые задания** | P0 | **P0 СРОЧНО: M4.4 назначен Cursor, shell/SFTP/jobs ещё не приняты** | Вызовы **hosts_list, generate_password, ssh_exec, ssh_exec_many, job_start/status/stop/list, sftp_list/read/write/delete/rename/mkdir**, многопоточность и безопасный отказ |
| 6 | **M6: большие файлы и сборки** | P1 | **M6.3/4 проверены; M6.5+ после срочного независимого MVP** | Передача бинарных файлов по частям, resume/SHA, большие APK без переполнения чат-контекста, приватные временные URL, задания Unity/Godot/Android, логи и отмена |
| 7 | **M7: backup/update/restore** | P1 | ОЖИДАЕТ | **backup_create/list/job_create**, шифрование, ключи владельца, расписание, tested restore, перенос состояния, обновление и откат. **Минимальный rollback и backup-gate должны появиться уже в M3/M4** перед рискованными записями |
| 8 | **M9: Unity MCP** | P1 | УТВЕРЖДЕНО, ОЖИДАЕТ | CoplayDev upstream audit, локальное подключение Windows-агента, проекты, сцены/C#/prefab, тесты/APK, Unity project lock, работа из ChatGPT на телефоне; отдельный адаптер Unity 2018 |
| 9 | **M5: удалённый рабочий стол** | P1 | ОЖИДАЕТ | **desktop_list/open/screenshot/click/move/type/key/scroll/wait**, view/control, явное одобрение и аварийное отключение, сокрытие секретов; RDP/VNC/desktop capture |
| 10 | **M10: мониторинг и безопасность хостов** | P1 | ОЖИДАЕТ | **server_metrics, alerts_list, updates_list**; CPU/GPU/temp/battery/disk/network/SMART, процессы, сервисы, контейнеры, CVE/TLS, PSI, уведомления, 1–90 дней истории |
| 11 | **M11: базы данных и внутренние сайты** | P1 | ОЖИДАЕТ | **data_query/tables/schema** PostgreSQL/MySQL/MariaDB/SQLite/Redis/MongoDB; **web_link_create/list/update/delete** с частным HTTP proxy, защитой SSRF и отзывом ссылок |
| 12 | **M12: системное администрирование и DevOps** | P2 | ОЖИДАЕТ | ОС/сервисы, пакеты, PowerShell/Bash, Git/gh/CI, Nginx/TLS/DNS, Docker/K8s, безопасные миграции, архивы, локализация и инструменты разработки из backlog |
| 13 | **M13: координация ИИ-исполнителей** | P2 | ОЖИДАЕТ | Project Manager/Memory, Roadmap Manager, handoff, director/executor/auditor, очереди, checkpoints, Task Recovery, locks, аудит и безопасное автопродолжение |
| 14 | **M14: управление игровыми серверами** | P2 | ОЖИДАЕТ | Миры, GM, серверные логи, аккаунты, тестовые боты, патчи, ресурсы, нагрузочные тесты, совместимость и контролируемые миграции БД |
| 15 | **M15: desktop/web-клиент Termalin parity** | P2/P3 | ОЖИДАЕТ | Live terminal, persistent SSH, session recording/replay, watch grid, port forwarding/SOCKS, SFTP/FTP/S3 dual-pane, snippets, terminal history, key agent, импорт хостов, Web UI, 2FA/passkeys, командная работа |
| 16 | **M8: выпуск и полная приёмка v1.0** | P0-gate | ОЖИДАЕТ | **36/36** прямых сценариев из матрицы проверены на настоящих Windows/Linux, Unity и GUI проверены, живой ChatGPT MCP, чистая установка и восстановление на другом VPS, security audit, backup/rollback, CI зелёный, релиз закреплён по версии |
| 17 | **M16: необязательные расширения** | P3 | ОЖИДАЕТ | Доп. ОС (macOS/FreeBSD/ARM/OpenWrt), плагин SDK/marketplace, local AI bridge, build farm, оптимизаторы и остальные перспективные пункты backlog; не блокируют v1.0, если не влияют на безопасность |

**Порядок важнее номера этапа:** номера M0–M9 сохранены для совместимости с предыдущей историей проекта, а последовательность указана в колонке «Очередь». Дополнительные пункты могут выполняться внутри других этапов по зависимости; общую архитектуру, разрешения и аудит нельзя отложить.

## Функциональные приёмочные ворота

1. **Аутентификация и авторизация (M2–M3).** Никаких удалённых команд до проверки OAuth и политик. Согласие на опасные изменения, защита VPN/SSH/firewall, журнал «кто/когда/какой хост/какое действие/результат».
2. **Транспорт (M3).** ПК подключается к VPS **исходящим** безопасным каналом. Работающий Amnezia VPN не отключать и не менять. Устройства можно отозвать. Сервер не раскрывает приватные локальные порты.
3. **Командное и файловое ядро (M4).** Минимально все 14 прямых сценариев группы «выполнение команд + файлы», включая host listing, пароль, 4 job calls и 6 файловых. Каждая операция в безопасной тестовой песочнице.
4. **Переносимость (M1/M7).** Все исходники, Windows/Linux агенты, установщики, шаблоны, миграции, тесты и лицензии в GitHub; реальные токены и пароли только на собственных машинах. Полный re-deploy без Termalin, без платных API.
5. **Параллельная работа и Unity (M9).** Управление одним выбранным проектом; блокировки на запись исключают конфликты ChatGPT, Cursor и Codex. Сборка APK только при разрешённых ресурсах и подтверждении.
6. **Паритет (M8).** Проверять отдельно все 36 прямых методов, не присваивать статус «готово» только из-за общего `ssh_exec`. Достаточно реализовать эквивалентные безопасные действия, точные имена могут отличаться.
7. **UI и дополнительные функции (M15/M16).** Desktop-функции и наши расширения живут в отдельной матрице; они **не входят** в число 36 hosted методов.

## Политика статуса и отчётности

После каждого этапа и каждой законченной группы задач в **одном Git-коммите** обновлять `docs/ROADMAP.md`, `docs/PROJECT_STATUS.md`, соответствующую строку матрицы и тестовый отчёт. Записывать дату, SHA реализации, подтверждённые вызовы, тесты безопасности и остаточные ограничения. Нельзя считать этап завершённым только по наличию кода или работающему контейнеру.

Существующие службы, проекты игр, Nginx и VPN не менять без отдельного согласованного задания. Домен остаётся `rikagro.ru`, вход владельца `/mcplunex/`. Тестировать отдельно от производственных сервисов.

## Проверенные факты на дату планирования

- **M0:** подтверждён авторизованный HTTPS MCP; исходная база `83d1b78`.
- **M1:** GitHub-hosted Ubuntu fresh install + Docker + тесты, GitHub Actions `46181040052` success.
- **M2:** реальный HTTPS OAuth smoke + GitHub Actions `46183215921` success (3 jobs). Личная авторизация владельца проверена в ChatGPT: ping и roadmap_task_context; UI-тест подтверждён.
- **M18:** приоритет P0 утверждён; первая итерация памяти реализуется с SQLite без платных API.
- **M9:** утверждён **только план**; CoplayDev Unity MCP ещё не внедрён.
- **Покрытие:** 36 Termalin MCP methods занесены в матрицу; 232 дополнительных позиций из каталога и новые функции официальных источников запланированы. Не путать «в планах» и «готово».

## Источники

- Каталог владельца `Termalin_Complete_Functionality_Catalog.md` (2026-11-29), все его 18 разделов и оговорки.
- https://termal.in/docs/mcp-tools/ (локальный и hosted MCP могут различаться по количеству и версии).
- https://termal.in/features/, https://termal.in/docs/ и https://termal.in/changelog/.

<!-- LUNEX_ROADMAP_NAV_START -->
## Навигатор по этапам (Lunex Roadmap Engine)

Читайте только нужный этап и задачу. [Правила для ИИ](roadmap/AGENT_ROUTER.md).

| Этап | Статус | Документация |
|---|---|---|
| M0 | ЗАВЕРШЕНО | [Документы M0](stages/M0/INDEX.md) |
| M1 | ЗАВЕРШЕНО (Ubuntu) | [Документы M1](stages/M1/INDEX.md) |
| M17 | ЯДРО ГОТОВО | [Документы M17](stages/M17/INDEX.md) |
| M2 | ПОДКЛЮЧЕНО, ДОРАБОТКИ | [Документы M2](stages/M2/INDEX.md) |
| M18 | M18.1 ГОТОВО | [Документы M18](stages/M18/INDEX.md) |
| M3 | Три агента online; host.info проверен; reboot и расширенные права открыты | [Документы M3](stages/M3/INDEX.md) |
| M4 | P0 СРОЧНО: M4.4 назначен Cursor, shell/SFTP/jobs ещё не приняты | [Документы M4](stages/M4/INDEX.md) |
| M6 | M6.3/4 проверены; M6.5+ после срочного независимого MVP | [Документы M6](stages/M6/INDEX.md) |
| M7 | ОЖИДАЕТ | [Документы M7](stages/M7/INDEX.md) |
| M9 | УТВЕРЖДЕНО, ОЖИДАЕТ | [Документы M9](stages/M9/INDEX.md) |
| M5 | ОЖИДАЕТ | [Документы M5](stages/M5/INDEX.md) |
| M10 | ОЖИДАЕТ | [Документы M10](stages/M10/INDEX.md) |
| M11 | ОЖИДАЕТ | [Документы M11](stages/M11/INDEX.md) |
| M12 | ОЖИДАЕТ | [Документы M12](stages/M12/INDEX.md) |
| M13 | ОЖИДАЕТ | [Документы M13](stages/M13/INDEX.md) |
| M14 | ОЖИДАЕТ | [Документы M14](stages/M14/INDEX.md) |
| M15 | ОЖИДАЕТ | [Документы M15](stages/M15/INDEX.md) |
| M8 | ОЖИДАЕТ | [Документы M8](stages/M8/INDEX.md) |
| M16 | ОЖИДАЕТ | [Документы M16](stages/M16/INDEX.md) |

Остальной текст дорожной карты сохраняется без изменений.
<!-- LUNEX_ROADMAP_NAV_END -->

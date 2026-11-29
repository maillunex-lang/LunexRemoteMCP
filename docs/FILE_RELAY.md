# M4.2A · Малый файловый мост, изолированное ядро (не публичный API)

**Дата:** 2026-11-29. **Статус:** только библиотека `file_relay.py` и unit/security тесты. **Передача файлов между устройствами в действующем Lunex MCP ещё не включена.**

## Цель

Сначала безопасно передавать маленькие разрешённые текстовые данные между уже сопряжёнными Windows, Linux и Android через VPS. Большие APK/архивы оставлены на M6, доступ к игровым проектам и произвольным дискам здесь запрещён.

Оператор должен явно авторизовать заявку, а каждое устройство отдельно аутентифицируется. Обе стороны имеют ранее выданную политику `readonly`. По умолчанию политика всех устройств `deny`; простое наличие этого Python-модуля ничего не разрешает.

## Реализовано только в ядре

- `EphemeralFileRelay` полностью **в памяти**, не хранит текст в SQLite, не открывает файлы, не использует shell или внешний HTTP.
- Только плоские базовые имена `.txt`, `.md`, `.json` и ASCII, без подпапок/путей, NTFS ADS, скрытых и зарезервированных Windows имён. Лимит содержимого: **4096 байт UTF-8**, запрет бинарных управляющих байтов.
- Одновременно максимум 8 заданий, TTL **180 секунд**, одноразовые независимые случайные lease-токены по **45 секунд**, SHA-256 payload, сверка при подтверждении.
- Источник может получить ticket только с совпадающим `device_id`, получатель только со своим. Для каждого этапа заново сверяются активный статус в реестре и режимы `readonly`.
- Для отменённых и доставленных заданий текст немедленно удаляется из памяти, после истечения TTL он недоступен. Политика `deny` мгновенно блокирует новые операции при проверке, повторное повышение до `readonly` не оживляет старые ticket, так как сохраняется идентификатор последнего события смены политики.
- Owner flag должен иметь строгое значение boolean `True`, и пока API владельца **не подключён**. Ошибки и receipts не раскрывают содержимое или lease.
- `tests/test_file_relay.py`: 13 тестов, включая посторонние устройства, замены политики в одну секунду, неверные токены/хеши, пересылку UTF-8, ограничение очереди, одноразовую выдачу при параллельных вызовах, отмену и недопустимые имена.

## Слои, которые нельзя преждевременно включать

1. **Owner+CSRF**: форма только для проверенной сессии, явный выбор SOURCE и DESTINATION из активных устройств. Запрет CSRF / чужого Origin.
2. **Agent auth**: endpoint получает bearer отдельно на каждом шаге, разрешает только свой ticket и не принимает произвольный путь или команду. Все тела ограничены длиной до парсинга.
3. **Источник**: Windows/Linux агент использует только существующую `sandbox_reader.default_root()` и `read_text_file`. Никаких `C:\\ForbiddenWorld`, `C:\\LunexMMORPG`, `C:\\Source` или иных рабочих папок; в Android пользовательские файлы не читаем.
4. **Получатель Android**: отдельный явно установленный APK-обработчик с сохранением только в app-private inbox. Ни WRITE_EXTERNAL_STORAGE, ни Accessibility, ни root.
5. **Аудит и гонки политик**: до публичного endpoint проверить последовательность owner approval, revoke/deny, policy changes, истечение, чужой токен, сетевые повторы, dual claim, reboot и неожиданную остановку агента. Согласовать контроль изменений политик под конкурентными транзакциями.
6. **Физическая приёмка**: маленький заранее созданный тестовый файл Windows → VPS → Android, подтверждение SHA-256 и явного согласия владельца. Не считать M4 готовым до этого.
7. **Большие файлы / APK**: M6 с приватными временными URL, докачкой чанков, квотами, SHA-256 и отсутствием переполнения чат-контекста. Нынешнее ядро ограничено 4 КиБ и не предназначено для APK.

## Безопасность внедрения

Эта стадия **НЕ меняет** публичный сервер и не обновляет APK. Модуль не импортируется действующим Docker-шлюзом, нет маршрута, нет передачи тестового файла между устройствами. Реестр остаётся с политиками `deny`; VPN/SSH/RDP и игровые службы не изменены. Вся отправка файлов в реальную сеть будет оформлена отдельным этапом M4.3 со строгими gate.

## Приёмка локального ядра 2026-11-29

- GitHub Actions [46234183037](https://github.com/maillunex-lang/LunexRemoteMCP/actions/runs/46234183037) 3/3 SUCCESS; на VPS 156 Python-тестов, из них 13 новых file relay.
- Исходники публикации: `94e5f96`; действующий отдельный Docker-шлюз на `081703d` остался healthy, **НЕ импортирует** `file_relay.py`.
- Физическая проверка: Windows LUNEX, VPS Lunex, iQOO 15R online, все в `deny`; audit hash chain OK. Проверки реальной доставки файлов ещё не проводились.

## M4.3 · HTTPS implementation prepared (2026-11-29)

- Public owner route form additions `relay-create/status/cancel` scoped to session, Origin and CSRF. Each owner form is read via bounded HTTP streaming (1200 bytes), rejects extra form fields. No file path from HTTP.
- Agent routes `/agent/relay/source/submit/destination/ack` each require device-bound Bearer token and reject other JSON fields; bounded 300–5500 byte request body; HTTPS via existing Nginx public prefix.
- Relay remains ephemeral server memory: 4096-byte UTF-8 allowlist, 3-minute TTL, 45-second leases, SHA-256, one-time source/destination. Deny/revoke/new policy revision invalidates pending transfers.
- Python Windows/Linux agent adds explicit opt-in `--relay-source` flag. Source reads from fixed `sandbox_reader.default_root()` only; no arbitrary paths, shell, or app secrets.
- Android 0.1.2 receives only via HTTPS into `getFilesDir()/relay-inbox/` with SHA-256 and one-time file create, no external storage permissions. No user-provided filenames used as directory paths.
- 168 local Python tests pass: owner CSRF, stranger credentials, replay/lease/cancel/revoke/policy, Android source-contract checks. APK build on VPS succeeded, same local test signing certificate. Real APK installation and Windows→Android file delivery are not yet confirmed.
- No automatic acceptance: before live rollout require independent CI green, SQLite integrity-backed snapshot, Docker health, no-token 401, verify all three devices in policy deny. Actual transfer only with owner-approved temporary readonly.


## M4.3 · Живой шлюз и подготовленный Windows (2026-11-29)

- Исходный commit `8c34ee3`; серверный CI [46234661425](https://github.com/maillunex-lang/LunexRemoteMCP/actions/runs/46234661425) 3/3 SUCCESS; Android CI [46234661532](https://github.com/maillunex-lang/LunexRemoteMCP/actions/runs/46234661532) SUCCESS. Локально 168 Python-тестов.
- Шесть SQLite БД сохранены средствами SQLite backup, `PRAGMA integrity_check=ok`, на VPS в `/root/lunex-backups/m43-gateway-before-20261129T064258Z` (0700 каталог, 0600 копии). Внешний Docker-шлюз обновлён до `8c34ee3` (healthy); owner UI HTTP 200, без токена relay source/destination HTTP 401, audit chain OK.
- Windows LUNEX: `agent.py` загружен из фиксированного `8c34ee3`, SHA-256 `de783e4bdbd3c3e0861aa446d5e93f0efa94eec1876467acd983d0525cff2ef7`, резервная копия `%LOCALAPPDATA%\LunexRemoteMCP\backups\agent-before-m43-20261129T114333.py`; запущена ровно одна задача Scheduled Task `LunexRemoteAgent` с `--relay-source`. Источник ограничен `%LOCALAPPDATA%\LunexRemoteMCP\read-sandbox`. Windows VPN active.
- Android `0.1.2` предварительно собран в самостоятельную **VPS-signed TEST APK** и опубликован: [скачать APK](https://github.com/maillunex-lang/LunexRemoteMCP/releases/download/android-agent-v0.1.2-alpha/Lunex-Agent-0.1.2-test.apk). Проверены `apksigner`, versionCode=3, signing cert SHA-256 `d3e4037e2948f33648da5479511f98b5f51dd08855db20fcb04f91b007003501`; GitHub-download SHA-256 `6dad4cfbd0cd976a8352aae013afc7b71e95ee68057ed2ea499c85790de09ae0` совпадает с VPS побайтово.
- VPS Lunex, Windows LUNEX и iQOO 15R **online**, у всех `policy=deny`. Контролируемый реальный перенос маленького тестового файла ещё не выполнялся. Для него владелец должен установить APK `0.1.2`, через защищённый owner UI разрешить обоим участникам `readonly` и сделать конкретную заявку. Сразу после теста восстановить `deny`.
- **Нельзя считать M4.3 физически принятой** до проверки записи в Android app-private inbox, SHA-256, отмены, восстановления deny и наблюдаемого результата на iQOO. Публичный API не предоставляет shell, передачу APK, произвольные пути или права файловой записи.

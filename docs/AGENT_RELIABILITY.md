# M3.19 · Надёжность исходящих агентов и автозапуск Windows

**29 ноября 2026.** По запросу владельца, без перезагрузки Windows, без выключения Amnezia VPN, без изменений игровых проектов.

## Диагностика

- Реестр шлюза: iQOO 15R **online**, Lunex-VPS **online**, LUNEX-Windows **offline** около семи часов. Политики всех устройств **deny** и аудит целостен.
- На Windows Task Scheduler задача `LunexRemoteAgent` имела статус `Ready`, прошлый результат `1`, активных Python-monitor-процессов 0. Прежде стоял **только AtLogOn** пользователя maill; отдельного AtStartup не было.
- Ручная проверка от имени maill показала успешные HTTPS запросы `heartbeat=200` и `work/lease=200`. `Start-ScheduledTask` восстановил `Running` и ровно один monitor-процесс.
- До изменения task XML экспортирован в `%LOCALAPPDATA%\\LunexRemoteMCP\\backups\\LunexRemoteAgent-before-startup-20261129T113016.xml`. Обновлены ТОЛЬКО триггеры AtStartup + AtLogOn(maill) и `StartWhenAvailable=true`; сохранены S4U, Limited, действия и VPN. **Реальный автозапуск после перезагрузки не проверен**, M3.14 остаётся открытой.

## Исправление источников

`scripts/agent.py` теперь имеет `poll_once`, `TemporaryGatewayFailure` и bounded retry. При URLError/TimeoutError/ConnectionError, HTTP 429 и 5xx: повтор через 60 → 120 → 240 → максимум 300 секунд, сброс задержки на 30 секунд после успеха. Для 401/403 немедленное завершение, отсутствие попытки обойти отзыв. Все сообщения об ошибке обобщённые, не выводят credential, nonce, путь или исключение.

`tests/test_agent_reconnect.py`: 6 тестов transient/recovery, rate-limit, no secrets, fatal deny и сохранение read-only host.info, 5-минутный предел backoff. Существующий публичный MCP и API не менялись.

## Доставка и безопасность

- Агентские файлы обновлять с сохранением резервной копии и сверкой SHA-256 исходника/доставленного файла.
- На Windows останавливать/запускать только задачу `LunexRemoteAgent`, не трогать другие процессы, RDP и VPN.
- На VPS перезапускать только `lunex-vps-agent.service`, оставить Nginx и Docker/игры без изменений.
- Глобальные политики остаются `deny`; исполнять только разрешённый `host.info`, никаких команд или файлов.
- Если сеть отсутствует долго, агент остаётся активен и повторяет исходящие HTTPS запросы. Для Android 17 отдельные фоновые лимиты foreground dataSync остаются актуальны.

## Ограничения

Проверка самоподнятия агента после **физического reboot** Windows и сценарий зависимого от сети запуска остаются M3.14. Новое обновление не даёт прав shell, SFTP или экрану.

## Реальное внедрение

- CI [46233889734](https://github.com/maillunex-lang/LunexRemoteMCP/actions/runs/46233889734): 3/3 green.
- Windows: резервная копия `%LOCALAPPDATA%\LunexRemoteMCP\backups\agent-before-m319-20261129T113245.py`; новый файл сверён по SHA-256 `1253f78669136ac2bb98e33c2a583ea3c4257eb0ad35d579ecdab0587892c3bf`. Перезапущена только штатная scheduled task, результат Running/1 процесс. VPN active.
- VPS: backup `/root/lunex-backups/vps-agent-m319-before-20261129T063301Z.py`; установлен тот же SHA-256 с владельцем gamedev и 0600, перезапущен только `lunex-vps-agent.service`, active, NRestarts=0.
- Сервер: iQOO 15R, Windows LUNEX, VPS Lunex **online**, все политики `deny`, audit chain OK, Nginx и VPS agent active.
- M3.14 не закрыт: после реального Windows reboot требуется подтвердить, что AtStartup с S4U сам восстановил heartbeat.

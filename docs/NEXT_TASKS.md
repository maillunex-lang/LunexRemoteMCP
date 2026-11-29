# Ближайшие задачи

Актуально 2026-11-29. Начать с M6.5; M6.7 может выполняться независимо после M6.4 при отсутствии конфликтов. Порядок предварительный, не разрешение на рискованные изменения.

| ID | Задача | Зависимости | Приёмка |
|---|---|---|---|
| M6.5 | Скорость, durable resume, Nginx template | M6.3 | Бенчмарк 1/100 MiB и APK, SHA, restart/revoke |
| M6.6 | Android Downloads / SAF | M6.5 | Явный выбор папки, SHA, Android 17 |
| M6.7 | Управление разрешёнными корнями | M6.4 | Owner allowlist, отзыв, audit, без Termalin |
| M6.8 | Все шесть направлений | M6.5/6/7 | Физические тесты всех пар |

Не забыть: физический reboot Windows/VPS, текстовый relay E2E, отдельный OAuth files:transfer, owner revoke/expiry live, shell/SFTP и backup/restore gates. Полная очередь: [ROADMAP](ROADMAP.md).

Перед работой: проверить Git HEAD, зависимости в [catalog](roadmap/catalog.json), открыть индекс нужного этапа. Не менять VPN, игровые службы и чужие проекты. После работы обновить каталог, статус, отчёт и матрицу; regenerate + validate; commit/push.

# Очередь: срочная независимость от Termalin

Решение директора 2026-11-29. Сначала Windows/VPS управление, затем большие файлы и desktop. Подробнее: [DIRECTOR_MVP](DIRECTOR_MVP.md) и [задание Cursor](CURSOR_TASK_M4_4.md).

| Порядок | Задача | Статус |
|---|---|---|
| 1 | M4.4: typed diagnostics + owner-approved one-shot command Windows/Linux | R2 remediated in PR #1; ждёт independent re-review + CI; merge/deploy запрещены; Windows Gate B off |
| 2 | M4.5: scoped file read/write | Planned |
| 3 | M4.6: durable job operations | Planned |
| 4 | M7.1: independent backup/deploy/rollback/recovery | Planned |
| 5 | M4.7: physical Termalin OFF test | Planned |
| Позже | M6.5+ large files, Downloads, cross-device, M5 remote desktop, M9 Unity | Deprioritized, not cancelled |

Директор ChatGPT оценивает PR, CI, безопасность и физические тесты. Второму ChatGPT агенту пока не назначено работ. Не трогать VPN, игровые сервисы, firewall, SSH, Termalin Connector. Полный каталог: [ROADMAP](ROADMAP.md).

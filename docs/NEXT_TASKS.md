# Очередь: срочная независимость от Termalin

Решение директора 2026-11-29; обновление после **PASS_WITH_LIMITATIONS** + M4.4-DEPLOY-01. Подробнее: [DIRECTOR_MVP](DIRECTOR_MVP.md), [DEPLOY-01](reports/2026-11-29-M4.4-DEPLOY-01.md).

| Порядок | Задача | Статус |
|---|---|---|
| 1 | **M4.4: практическая приёмка Linux** на изолированном тесте (`127.0.0.1:18899`) | Merged `b82f7a3` (content `574a2f7`); isolated test up; physical acceptance open; Windows Gate B off |
| 1a | M4.4-R5-LITE-01: независимое owner Ed25519 (без escrow) | Planned |
| 1b | M4.4-R5-LITE-02: cgroup v2 kill на агенте | Planned |
| 2 | **M4.5: управление файлами** | Planned |
| 3 | **M4.6: фоновые задания** | Planned |
| 4 | **M4.7: практическая приёмка без Termalin** | Planned |
| 5 | M7.1: independent backup/deploy/rollback/recovery | Planned (после файлов/jobs по необходимости) |
| Позже | M6.5+ large files, Downloads, cross-device, M5 remote desktop, M9 Unity | Deprioritized, not cancelled |

Production не менять этим пакетом. Не трогать VPN, игровые сервисы, firewall, SSH, Termalin Connector. Полный каталог: [ROADMAP](ROADMAP.md).

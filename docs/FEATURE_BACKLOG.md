# Полный функциональный backlog Lunex Remote MCP

Версия: 2026-11-29. Основа: предоставленный владельцем каталог `Termalin_Complete_Functionality_Catalog.md` (разделы 07–18) и сопоставление с официальными материалами Termalin. Здесь **12 групп / 232 пункта** помимо 36 непосредственных методов из [TERMALIN_PARITY.md](TERMALIN_PARITY.md). Категории строго различаются: свойства интеграции, действия с помощью CLI, функции локального приложения и собственные предложения. **Все перечисленные здесь пункты являются требованиями, а не утверждением о готовности**.

## Приоритеты

P0: необходимая безопасность и архитектура, без них нельзя давать удалённое управление. P1: ядро полноценной замены Termalin, задачи разработки и большие файлы. P2: расширенная админка/игры/desktop. P3: необязательные улучшения без задержки основного релиза.

## Раздел 07. Архитектура, политики и границы

*Источник категории: Свойства, не прямые методы; базовый приоритет P0, целевой этап M2–M3.*

| Возможность | Приоритет | Этап |
|---|---|---|
| Исходящий Connector | P0 | M3 |
| Краткоживущая аутентификация | P0 | M3 |
| OAuth | P0 | M2 |
| Политика full | P0 | M3 |
| Политика allowlist | P0 | M3 |
| Политика readonly | P0 | M3 |
| Аудит операций | P0 | M3 |
| Работа с Windows | P0 | M2–M3 |
| Работа с Linux/macOS | P0 | M2–M3 |
| Ограничение sftp_read | P0 | M2–M3 |
| Ограничение sftp_write | P0 | M2–M3 |
| Ограничение desktop_type | P0 | M2–M3 |
| Ограничение ssh_exec | P0 | M2–M3 |
| Секреты и доступ | P0 | M3 |

## Раздел 08. ОС и приложения

*Источник категории: Shell/PowerShell; базовый приоритет P1, целевой этап M12.*

| Возможность | Приоритет | Этап |
|---|---|---|
| Установка приложений | P1 | M12 |
| Удаление приложений | P1 | M12 |
| Службы | P1 | M12 |
| Процессы | P1 | M12 |
| Автозагрузка | P1 | M12 |
| Планировщик | P1 | M12 |
| Пользователи | P1 | M12 |
| Переменные окружения | P1 | M12 |
| Реестр Windows | P1 | M12 |
| Драйверы | P1 | M12 |
| Перезагрузка и выключение | P1 | M12 |
| Инвентаризация системы | P1 | M12 |

## Раздел 09. Аппаратная диагностика

*Источник категории: Shell/системные датчики; базовый приоритет P1, целевой этап M10.*

| Возможность | Приоритет | Этап |
|---|---|---|
| Температура CPU | P1 | M10 |
| Температура GPU | P1 | M10 |
| Температура дисков | P1 | M10 |
| SMART | P1 | M10 |
| Батарея ноутбука | P1 | M10 |
| CPU | P1 | M10 |
| GPU | P1 | M10 |
| ОЗУ | P1 | M10 |
| Сеть | P1 | M10 |
| Питание | P1 | M10 |

## Раздел 10. Разработка и тестирование

*Источник категории: CLI / установленные SDK; базовый приоритет P1, целевой этап M9, M12.*

| Возможность | Приоритет | Этап |
|---|---|---|
| Создание проектов | P1 | M9, M12 |
| Редактирование исходников | P1 | M9, M12 |
| Сборка | P1 | M9, M12 |
| Unity | P1 | M9, M12 |
| Godot | P1 | M9, M12 |
| Unreal Engine | P1 | M9, M12 |
| Android APK | P1 | M9, M12 |
| Android AAB | P1 | M9, M12 |
| Подпись пакетов | P1 | M9, M12 |
| ADB | P1 | M9, M12 |
| Тесты | P1 | M9, M12 |
| Отладка | P1 | M9, M12 |
| Зависимости | P1 | M9, M12 |
| Документация | P1 | M9, M12 |
| Локализация | P1 | M9, M12 |

## Раздел 11. Git и GitHub

*Источник категории: git/gh CLI; базовый приоритет P1, целевой этап M12.*

| Возможность | Приоритет | Этап |
|---|---|---|
| Git clone | P1 | M12 |
| Git status/diff | P1 | M12 |
| Commit | P1 | M12 |
| Push/pull/fetch | P1 | M12 |
| Branches | P1 | M12 |
| Merge/rebase | P1 | M12 |
| Tags | P1 | M12 |
| Rollback | P1 | M12 |
| Git LFS | P1 | M12 |
| GitHub CLI | P1 | M12 |
| CI/CD | P1 | M12 |

## Раздел 12. Сеть и серверная инфраструктура

*Источник категории: CLI/админские утилиты; базовый приоритет P2, целевой этап M12.*

| Возможность | Приоритет | Этап |
|---|---|---|
| DNS | P2 | M12 |
| Firewall | P2 | M12 |
| VPN | P0 | M3 |
| SSH-сервер | P2 | M12 |
| Nginx | P2 | M12 |
| Apache | P2 | M12 |
| TLS/SSL | P2 | M12 |
| Порты | P2 | M12 |
| Маршрутизация | P2 | M12 |
| Reverse proxy | P2 | M12 |
| Ping/traceroute/curl | P2 | M12 |
| Bandwidth | P2 | M12 |
| SSH-туннели | P2 | M12 |
| NAT | P2 | M12 |

## Раздел 13. Docker и развёртывание

*Источник категории: CLI/оркестрация; базовый приоритет P1, целевой этап M12.*

| Возможность | Приоритет | Этап |
|---|---|---|
| Docker containers | P1 | M12 |
| Docker Compose | P1 | M12 |
| Docker build | P1 | M12 |
| Docker logs | P1 | M12 |
| Docker volumes | P1 | M12 |
| Docker networks | P1 | M12 |
| Kubernetes | P1 | M12 |
| Развёртывание | P1 | M12 |
| Миграция | P1 | M12 |
| Оптимизация | P1 | M12 |
| Балансировка | P1 | M12 |

## Раздел 14. Продвинутые файлы, архивы и доставка

*Источник категории: CLI/транспорт; базовый приоритет P1, целевой этап M6, M12.*

| Возможность | Приоритет | Этап |
|---|---|---|
| HTTP-загрузка | P1 | M6, M12 |
| FTP/SFTP-клиенты | P1 | M6, M12 |
| ZIP/RAR/7z/TAR | P1 | M6, M12 |
| Парольные архивы | P1 | M6, M12 |
| Хеширование | P1 | M6, M12 |
| Поиск дубликатов | P1 | M6, M12 |
| Сравнение папок | P1 | M6, M12 |
| Инкрементальная передача | P1 | M6, M12 |
| Дедупликация | P1 | M6, M12 |
| Символические ссылки | P1 | M6, M12 |
| Манифесты | P1 | M6, M12 |
| Поиск крупных файлов | P1 | M6, M12 |
| Очистка | P1 | M6, M12 |
| Бинарный анализ | P1 | M6, M12 |
| Конвертация | P1 | M6, M12 |
| Кодировки | P1 | M6, M12 |
| Облачная выгрузка | P1 | M6, M12 |
| Ссылка на файл | P1 | M6, M12 |
| Поиск по содержимому | P1 | M6, M12 |
| Восстановление | P1 | M6, M12 |

## Раздел 15. Игровые серверы

*Источник категории: CLI/API игрового проекта; базовый приоритет P2, целевой этап M14.*

| Возможность | Приоритет | Этап |
|---|---|---|
| Запуск игровых миров | P2 | M14 |
| Профилирование | P2 | M14 |
| Сетевые пакеты | P2 | M14 |
| Игроки | P2 | M14 |
| Game Master | P2 | M14 |
| Миры | P2 | M14 |
| Обновления | P2 | M14 |
| Ресурсы | P2 | M14 |
| Локализация | P2 | M14 |
| Нагрузочные тесты | P2 | M14 |
| Боты для тестирования | P2 | M14 |
| Падения | P2 | M14 |
| Совместимость | P2 | M14 |
| Миграции БД | P2 | M14 |

## Раздел 16. Безопасность и автоматизация

*Источник категории: CLI/системные службы; базовый приоритет P0/P2, целевой этап M3, M13.*

| Возможность | Приоритет | Этап |
|---|---|---|
| Поиск секретов | P0 | M3 |
| Антивирусная проверка | P0/P2 | M3, M13 |
| Аудит прав | P0 | M3 |
| Аудит зависимостей | P0/P2 | M3, M13 |
| Аудит Firewall | P0/P2 | M3, M13 |
| Мониторинг сертификатов | P0/P2 | M3, M13 |
| Контроль целостности | P1 | M13 |
| Логи безопасности | P0/P2 | M3, M13 |
| IP ACL | P0/P2 | M3, M13 |
| Python/PowerShell/Bash | P0/P2 | M3, M13 |
| Параллельные задачи | P0/P2 | M3, M13 |
| Периодические сценарии | P0/P2 | M3, M13 |
| Обработка логов | P0/P2 | M3, M13 |
| Автовосстановление сервисов | P0/P2 | M3, M13 |
| Бэкапы по расписанию | P0/P2 | M3, M13 |

## Раздел 17. Локальный desktop/client Termalin

*Источник категории: Документация desktop, не 36 hosted методов; базовый приоритет P2, целевой этап M15.*

| Возможность | Приоритет | Этап |
|---|---|---|
| Persistent SSH | P2 | M15 |
| Port Forwarding | P2 | M15 |
| SOCKS Proxy | P2 | M15 |
| Live Terminal | P2 | M15 |
| Shared Session | P2 | M15 |
| Session Recording | P2 | M15 |
| Session Replay | P2 | M15 |
| Watch Grid | P2 | M15 |
| FTP Client | P2 | M15 |
| S3 Client | P2 | M15 |
| Telnet | P3 | M15 |
| Snippets | P2 | M15 |
| Autocomplete | P2 | M15 |
| Session Restore | P2 | M15 |
| SSH Key Agent | P2 | M15 |
| Cloud Sync | P3 | M15 |
| Passkeys | P2 | M15 |
| Two-Factor Auth | P2 | M15 |
| Team Access | P2 | M15 |
| Web Terminal | P2 | M15 |
| Telegram Alerts | P2 | M15 |
| Webhook Alerts | P2 | M15 |
| Fixed IP | P3 | M15 |
| Host Import | P2 | M15 |
| AI Assistant | P2 | M15 |

## Раздел 18. Дополнительные расширения Lunex Gateway

*Источник категории: Собственные предложения, не Termalin API; базовый приоритет P1/P3, целевой этап M6, M13, M14, M16.*

| Возможность | Приоритет | Этап |
|---|---|---|
| Fast Transfer | P1 | M6 |
| Resume Transfer | P1 | M6 |
| Live Terminal Streaming | P1/P3 | M6, M13, M14, M16 |
| Live Desktop Streaming | P1/P3 | M6, M13, M14, M16 |
| Project Manager | P1 | M13 |
| Project Memory | P1 | M13 |
| AutoContinue | P1/P3 | M6, M13, M14, M16 |
| Roadmap Manager | P1 | M13 |
| Build Manager | P1 | M9 |
| GitHub Manager | P1 | M12 |
| Android Manager | P1 | M9 |
| VPN Guardian | P0 | M3 |
| Hardware Monitor | P1 | M10 |
| Disk Guardian | P1 | M10 |
| Rollback Manager | P1 | M7 |
| Secret Vault | P0 | M3 |
| Multi-Agent Lock | P0 | M4, M9 |
| Task Recovery | P1/P3 | M6, M13, M14, M16 |
| Visual Testing | P1/P3 | M6, M13, M14, M16 |
| Database Manager | P1/P3 | M6, M13, M14, M16 |
| Web File Manager | P1/P3 | M6, M13, M14, M16 |
| Wake-on-LAN | P1/P3 | M6, M13, M14, M16 |
| One-Click Deploy | P0 | M1 |
| Self-Update | P1/P3 | M6, M13, M14, M16 |
| Plugin Doctor | P1/P3 | M6, M13, M14, M16 |
| Smart Task Queue | P1/P3 | M6, M13, M14, M16 |
| Task Dependencies | P1/P3 | M6, M13, M14, M16 |
| Task Priority | P1/P3 | M6, M13, M14, M16 |
| Safe Mode | P0 | M3 |
| Dry Run | P0 | M3 |
| Approval Center | P0 | M3 |
| Auto Repair | P1/P3 | M6, M13, M14, M16 |
| Checkpoint System | P1/P3 | M6, M13, M14, M16 |
| Transaction Manager | P1/P3 | M6, M13, M14, M16 |
| Resource Scheduler | P1/P3 | M6, M13, M14, M16 |
| Temperature Guardian | P1 | M10 |
| Battery Guardian | P1/P3 | M6, M13, M14, M16 |
| Network Guardian | P1/P3 | M6, M13, M14, M16 |
| Smart Cache | P1/P3 | M6, M13, M14, M16 |
| Context Compressor | P1/P3 | M6, M13, M14, M16 |
| Project Indexer | P1/P3 | M6, M13, M14, M16 |
| Semantic Search | P1/P3 | M6, M13, M14, M16 |
| Project Knowledge Base | P1/P3 | M6, M13, M14, M16 |
| Decision History | P1/P3 | M6, M13, M14, M16 |
| Agent Handoff | P1 | M13 |
| Director Mode | P1/P3 | M6, M13, M14, M16 |
| Executor Mode | P1/P3 | M6, M13, M14, M16 |
| Auditor Mode | P1/P3 | M6, M13, M14, M16 |
| Project Locks | P0 | M4, M9 |
| Unity Lock | P0 | M9 |
| Build Farm | P1/P3 | M6, M13, M14, M16 |
| Artifact Registry | P1/P3 | M6, M13, M14, M16 |
| APK Inspector | P1/P3 | M6, M13, M14, M16 |
| APK Distributor | P1 | M6 |
| Release Manager | P1/P3 | M6, M13, M14, M16 |
| Delta Updates | P1/P3 | M6, M13, M14, M16 |
| Service Discovery | P1/P3 | M6, M13, M14, M16 |
| Dependency Graph | P1/P3 | M6, M13, M14, M16 |
| Infrastructure Map | P1/P3 | M6, M13, M14, M16 |
| Health Check | P1/P3 | M6, M13, M14, M16 |
| Disaster Recovery | P1 | M7 |
| Plugin SDK | P1/P3 | M6, M13, M14, M16 |
| Plugin Marketplace | P3 | M16 |
| MCP Bridge | P2 | M16 |
| Local AI Bridge | P3 | M16 |
| Token Statistics | P1/P3 | M6, M13, M14, M16 |
| Offline Agent | P1/P3 | M6, M13, M14, M16 |
| Event Bus | P1/P3 | M6, M13, M14, M16 |
| API Gateway | P0 | M2–M3 |
| Self Diagnostics | P1 | M10 |
| Portable Installation | P0 | M1 |

## Дополнения из официальной документации, не смешивать с hosted API

| Возможность из официальных источников | Приоритет | Этап | Контекст |
|---|---|---|---|
| Локальный MCP терминальных сессий (`terminal_open/run/run_many/sessions/hosts`) | P2 | M15 | Встроенный локальный MCP desktop, отдельный от облачного |
| Локальные MCP порты и туннели (`tunnel_open/close/list`) | P2 | M15 | Не в подтверждённых 36 методов нашего соединения |
| Двухпанельный файловый менеджер и host-to-host/S3 transfer | P1 | M6, M15 | Desktop/web-клиент |
| SFTP/FTP/S3 browser + редактор файлов | P2 | M15 | Клиентский UI, не полноценный hosted MCP |
| Расширенный GUI-клиент БД (13 движков) | P2 | M11, M15 | GUI desktop/web, в нашем hosted `data_*` перечислены пять движков |
| Командная история и подсказки для конкретного хоста | P2 | M15 | UI-функции desktop |
| Запись и повтор SSH/AI-сессий; настройка сроков хранения | P2 | M15 | Отдельный механизм от аудита MCP |
| Мониторинг PSI, inode, OOM, I/O и предсказание заполнения диска | P1 | M10 | Источники метрик, alert rules |
| Оповещения email/Telegram/webhook/push; правила mute/dedup/quiet | P1 | M10 | Мониторинг и web/desktop |
| Синхронизация настроек, импорт PuTTY/MobaXterm/SSH config/CSV | P2 | M15 | Desktop/web-client |
| Агент для FreeBSD/OpenWrt/ARM/RISC-V и Docker | P3 | M16 | Дополнительные платформы, после Windows/Ubuntu |
| Менеджер ключей и безопасный agent forwarding | P2 | M15 | Отдельная безопасность key custodian |
| Командная и поустройственная аудит-история | P0 | M3 | Сквозной обязательный аудит |
| Набор инструментов SSH локального MCP (обособленный от hosted MCP) | P2 | M15 | Надо повторно сверить конкретный актуальный список версии |

Официальные источники: https://termal.in/features/ · https://termal.in/docs/ · https://termal.in/docs/mcp-tools/ · https://termal.in/changelog/. Функции отличаются по планам и платформам; не утверждаем, что все они реализованы в нашем подключённом облачном интерфейсе.

## Условия приёмки каждой функции

1. Команда и схема MCP + тест с валидной авторизацией; отказ без авторизации и вне политики.
2. Ограничения времени, объёма данных, файловых путей, ресурсов и безопасный откат, если применимо.
3. Проверка на изолированном тестовом Windows или Linux хосте, без изменения рабочих игр и VPN.
4. Исходники, документация и тесты в публичном GitHub; никаких секретов.
5. Обновить статусы в `docs/ROADMAP.md`, `docs/PROJECT_STATUS.md` и эту матрицу.

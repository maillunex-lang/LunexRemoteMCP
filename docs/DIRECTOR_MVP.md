# Termalin Independence MVP: решение директора 2026-11-29

Цель: до завершения подписки Termalin обеспечить управление Windows LUNEX и Ubuntu VPS из ChatGPT через собственный Lunex MCP. Не требуется ждать реализации всех 36 методов Termalin.

## Исходное состояние
Работают OAuth, владелец и делегированная панель, HTTPS outbound agents Windows/VPS, Android Agent, малый бинарный E2E Windows→Android. **Произвольное удалённое исполнение команд, полнофункциональный SFTP, durable jobs, desktop control и автономное восстановление пока не приняты.** Рабочие политики deny by default.

## Приоритет P0
1. M4.4: защищённое Windows/Linux исполнение через текущий outbound agent. Первый gate: типизированная read-only диагностика. Второй gate В ЭТОЙ ЖЕ M4.4: реальная одноразовая команда по точному owner-approved тексту/хешу и устройству, под ограниченной непривилегированной учётной записью, с отдельным независимым security review перед production.
2. M4.5: scoped file list/read/write/mkdir/rename; owner-controlled roots, no system/secret/VPN paths, atomic writes/rollback.
3. M4.6: durable start/status/stop/list tasks, bounded logs, cancellation/reconnect.
4. M7.1: независимый от Termalin bootstrap, deploy, backup/recovery/rollback с owner-controlled emergency path.
5. M4.7: реальный Termalin-OFF тест Windows и VPS через только Lunex MCP, включая команду, файл, задание, revoke, restart/recovery.

После MVP: M6.5 speed, M6.6 Downloads, M6.7 roots, M6.8 all-pairs, M5 desktop, M9 Unity и прочие функции. Этапы не отменять.

## Исполнители
ChatGPT в этом чате: директор, аудит PR/CI, контролируемый rollout и приёмка. Cursor: единственный исполнитель кода M4.4, отдельная ветка и PR без production deploy. Другой ChatGPT-агент: свободен, подключить только для независимого security review по необходимости. Один writer на файл, без конфликтующих задач. Не отключать Amnezia VPN и Termalin Connector, не менять игровые службы/порты/SSH/firewall/другие проекты. Без платных API.

## Граница безопасности
Существующая 30-дневная кнопка не означает право выполнять shell. Для новых операций нужны отдельная минимальная авторизация, привязка к конкретному device, owner-approved scope, отзыв, TTL, lease/anti-replay, ограничение времени/вывода и аудит. Произвольные команды являются частью M4.4 только после отдельного browser owner approval конкретного содержимого, ограниченной OS identity, независимого ревью и физического испытания. 30-дневная делегация панели сама по себе НЕ даёт shell-доступ.

MVP DONE: через собственный MCP без Termalin на реальных Windows/VPS приняты разрешённые команды, ограниченный файловый доступ, фоновые задания, отзыв, реконнект, backup и независимое восстановление. Это не полный паритет Termalin и не доступ к экрану/Android файловой системе.

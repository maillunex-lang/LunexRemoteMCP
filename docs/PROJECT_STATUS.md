# Lunex Remote MCP: текущее состояние

Актуализировано: **2026-11-29**

## Завершённые этапы

**M0 — ПРИНЯТ:** HTTP MCP authorize, initialize, tools/list, ping, отклонение path traversal, HTTP 401 без токена; базовый коммит `83d1b78`.

**M1 — ПРИНЯТ для проверенного Ubuntu окружения:** installer, Docker Compose, Caddy, обновления, CI на чистом Ubuntu runner. Отчёт GitHub Actions: https://github.com/maillunex-lang/LunexRemoteMCP/actions/runs/46181040052 (success).

## M2 — В РАБОТЕ (серверная часть проверена)

**Утверждённые адреса независимо от VPS:**
- Страница владельца: https://rikagro.ru/mcplunex/
- MCP: https://rikagro.ru/mcplunex/mcp
- OAuth issuer: https://rikagro.ru/mcplunex
- Discovery: https://rikagro.ru/.well-known/oauth-authorization-server/mcplunex
- Resource metadata: https://rikagro.ru/.well-known/oauth-protected-resource/mcplunex/mcp

**Реализовано:** собственный OAuth2/PKCE, SQLite state, DCR, consent, scrypt owner password, ограничения на попытки, refresh token rotation, revocation. Исходники не содержат секретов, файловая запись/SSH/PowerShell/GUI не экспонируются.

**Физическая проверка:** на нынешнем VPS отдельно запущен тестовый MCP `/opt/lunex-remote-m2-check` на `127.0.0.1:18820`; Nginx проксирует только `/mcplunex/` и два well-known URL. Публичный HTTPS выдаёт HTTP 200 странице, HTTP 401 MCP без токена, HTTP 200 OAuth metadata. Полный OAuth integration smoke через внешний URL прошёл: регистрация, запрос согласия, неверный/верный тестовый пароль, PKCE, вызов MCP ping, обновление и отзыв токенов. Caddy HTTPS-конфигурация локально проверена и тестовый Caddy остановлен.

**Независимый CI для OAuth:** GitHub Actions run `46183215921` успешно завершил три задания `oauth-http`, `test` и `fresh-install` на GitHub-hosted Ubuntu. Полный OAuth HTTP-протокол с временными тестовыми учётными данными подтверждён в отдельном runner.

**Что ещё не проверено:** непосредственное создание/подключение плагина в ChatGPT с личным паролем владельца и публичный Caddy ACME на новом чистом VPS. M2 **не завершён**, пока ChatGPT не вызовет `ping` после разрешения владельца.

**Действующие службы:** старый диагностический MCP на loopback порту 18798 и Nginx остаются active. Windows, VPN и игровые сервисы не изменены.

## Следующий шаг

1. Опубликовать новый OAuth код и пройти CI.
2. Активировать пароль владельца **в интерактивном SSH**, не передавая пароль в чат.
3. Подключить URL `https://rikagro.ru/mcplunex/mcp` в ChatGPT как пользовательский MCP и проверить вызов `ping`.
4. После приёмки обновить ROADMAP и STATUS и начать M3 (Windows/Linux агенты).

Полная инструкция по переносу домена: [DOMAIN_AND_OAUTH.md](DOMAIN_AND_OAUTH.md).

## M9 — Unity Integration (утверждено владельцем)

Добавлена интеграция в план, не установлена. Спецификация: [UNITY_INTEGRATION.md](UNITY_INTEGRATION.md).

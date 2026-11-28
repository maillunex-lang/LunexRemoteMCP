# PROJECT STATUS: Lunex Remote MCP
Дата: 2026-11-29

## M0 — ПРИНЯТ
- Базовый коммит: `83d1b78`.
- Реальный тест: MCP SDK клиент подключился к `https://rikagro.ru/remote/mcp` по токену, выполнил initialize, tools/list и вызвал ping без ошибок.
- Тест без токена: HTTPS 401 Unauthorized.
- Служба `lunex-remote.service` active на VPS. Приложение ограничено чтением выделенного каталога.

## M1 — В РАБОТЕ
- Подготовлены Dockerfile, Compose, локальный режим 127.0.0.1, отдельный профиль Caddy TLS, scripts/install.sh, scripts/update.sh, 5 unit-тестов и GitHub Actions.
- Статические проверки: bash -n, py_compile, unittest (5/5), docker compose config --quiet прошли.
- Нужна проверка чистого развёртывания именно из GitHub в отдельной директории с отдельным портом, затем повторная установка и проверка CI. Нельзя считать M1 завершённым до подтверждения этих результатов.
- Текущий системный MCP на порт 18798 и Nginx не меняем; новый контейнер ставим отдельно.

## Ограничения
OAuth, ChatGPT-логин, Windows/Linux-агенты, терминал, GUI, фоновые задания и скачивание APK ещё не реализованы. Bearer токен хранится на VPS; не печатать в отчётах.

## Следующий шаг
Изолированный end-to-end Docker install на этом VPS, затем проверка установки на чистой машине.

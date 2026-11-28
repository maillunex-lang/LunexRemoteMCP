# Lunex Agent для Android · M3.3

**Дата:** 2026-11-29. **Версия:** 0.1.0, тестовая. **Статус:** исходники и сборка APK готовы, установка и физическое сопряжение iQOO 15R владельцем ещё не подтверждены.

## Исследование GitHub

| Проект | Репозиторий | Что изучено / решение |
|---|---|---|
| MeshCentral Android Agent | https://github.com/Ylianst/MeshCentralAndroidAgent | Образец отдельного нативного Android-агента, QR-подключения и мониторинга; Apache-2.0 |
| PocketMCP | https://github.com/axonixtools/PocketMCP | Foreground service, lifecycle start/stop, доступ к MCP; MIT |
| Termux:API | https://github.com/termux/termux-api | Работа с Android API, батареей; GPLv3, код и библиотека не включены |
| ConnectBot | https://github.com/connectbot/connectbot | Для будущего SSH/SFTP, не требуется для первого heartbeat APK |

Решение: написать собственный небольшой Java Android-клиент без сторонних runtime-библиотек, GPL-кода, Termux, платных API и root. Сервер уже поддерживает тип `android`, менять продуктивную схему OAuth/SQLite/Nginx не требуется.

## Android-пакет

- Package: `ru.rikagro.lunexagent`.
- SDK: `minSdk=29`, `targetSdk=36`, `compileSdk=36`, JDK 17; Android 17 совместимость пока подтверждена компиляцией по SDK, а не физической установкой.
- Проект: `android/app/src/main/AndroidManifest.xml`, `android/app/src/main/java/ru/rikagro/lunexagent/`.
- Компиляция без Gradle и Maven: `bash scripts/build_android_test.sh` (локально установлен Android SDK Build Tools 36.0.0, aapt2/javac/d8/zipalign/apksigner).
- Выходной файл: `android/build/Lunex-Agent-0.1.0-test.apk`. Подписан **тестовым ключом**, проверен `apksigner verify`. Использовать только для испытаний. Для публичного релиза потребуется независимый владелец release-ключа.
- Стандартная система TLS; единственный origin `https://rikagro.ru`, маршруты только `/mcplunex/agent/...`. Redirects отклоняются.
- В Android Keystore создаётся AES-256-GCM ключ и шифруются сохранённые `device_id`, `credential`, временные `client_nonce`, код и Request ID. Android backup запрещён.
- Пара `request_id` + 9-значный одноразовый код отображается в приложении. Владелец одобряет на `https://rikagro.ru/mcplunex/owner/devices` с собственным паролем, **пароль в агент не передаётся**. По возвращении в приложение оно завершает обмен и сохраняет credential.
- Фоновая работа: только явно запущенная foreground dataSync служба с видимым уведомлением и кнопкой остановки. Каждые 30 сек: heartbeat. При разрешённой серверной политике допускается только строго типизированное `host.info`, без файлов/команд/скриншотов.
- Приложение отображает уровень батареи и свободную ОЗУ **локально**; эти показатели на VPS пока не пересылаются.

## Разрешения

Только `INTERNET`, `ACCESS_NETWORK_STATE`, `POST_NOTIFICATIONS`, `FOREGROUND_SERVICE` и `FOREGROUND_SERVICE_DATA_SYNC`. Нет доступа к фото, хранилищу, сообщениям, контактам, геолокации, микрофону, камере, Accessibility или root. Нет inbound-порта и мобильного web-сервера.

**Android 15+ ограничивает длительность работы foreground `dataSync` (типично 6 часов на период 24 часа).** Непрерывную круглосуточную службу до отдельного решения по Android background policy не гарантировать. Нет `BOOT_COMPLETED`: после перезагрузки пользователь запускает агент вручную. OEM battery manager iQOO может ограничивать фоновую работу.

## Процедура физической приёмки

1. Установить тестовый APK, разрешив установку из выбранного доверенного источника.
2. Запустить `Lunex Agent`, нажать «Подключить iQOO 15R».
3. На телефоне скопировать Request ID и код. Перейти по кнопке в кабинет владельца, авторизоваться и подтвердить заявку.
4. Вернуться в APK. Дождаться «iQOO 15R подключён!», нажать «Включить безопасную связь» и разрешить уведомления.
5. Инженер проверяет в шлюзе `LUNEX-Windows`, `Lunex-VPS`, `iQOO 15R` и свежие heartbeat, политика всех устройств `deny`.
6. Опционально на короткое время предоставить телефону `readonly`, проверить типизированный `host.info`, вернуть `deny`, проверить audit.
7. Проверить работу при включённом Amnezia VPN, блокировке экрана и после закрытия приложения. Не выключать VPN и не перезагружать Windows ради подключения Android.

## Явно не выполнено

- Фактическая установка, проверка поведения на Android 17 и сопряжение телефона владельцем.
- Подтверждённая долговременная фоновая работа на iQOO 15R.
- Файловый мост Android↔Windows↔VPS, передача APK, уведомления от сборок.
- Управление экраном, удалённая мышь, ADB, произвольные shell-команды, доступ к приватным приложениям.
- Release-подпись для RuStore/Google Play, публикация в магазине.

## Тесты и выпуск

`tests/test_android_agent.py` проверяет AndroidManifest и запрещённые полномочия; CI `.github/workflows/android.yml` собирает тестовый APK с одноразовым debug-ключом. Локальная сборка прошла `aapt2`, `javac`, `d8`, `zipalign`, `apksigner`; GitHub Actions и физическая установка оцениваются отдельно.

Собранный на VPS тестовый APK SHA-256: `980a675b1d7338acd51c93bdf8179c27e0a7534be1eb5e9a6fbe1f6e2c66b5ef` (25 КБ). APK в GitHub Releases публикуется как **предрелиз**. Интеграции Termalin и VPN менять не нужно.

## Предрелиз опубликован

- **Скачать APK:** https://github.com/maillunex-lang/LunexRemoteMCP/releases/download/android-agent-v0.1.0-alpha/Lunex-Agent-0.1.0-test.apk
- Версия/тег: `android-agent-v0.1.0-alpha`, тестовый ключ.
- SHA-256: `980a675b1d7338acd51c93bdf8179c27e0a7534be1eb5e9a6fbe1f6e2c66b5ef`. Скачанный из GitHub asset проверен повторно на VPS, совпадает с исходным APK.
- GitHub Actions: Android [46193911036](https://github.com/maillunex-lang/LunexRemoteMCP/actions/runs/46193911036) success; MCP [46193911037](https://github.com/maillunex-lang/LunexRemoteMCP/actions/runs/46193911037) success, 3/3. Локальных тестов 132.
- **Остаётся:** владелец устанавливает APK, проводит pairing на реальном iQOO 15R; до этого никакого третьего live-агента нет.

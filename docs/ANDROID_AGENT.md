# Lunex Agent для Android · M3.3

**Дата:** 2026-11-29. **Актуальная тестовая версия:** 0.1.1. **Статус:** подписанная APK опубликована, GitHub CI успешно, ожидается физическая проверка iQOO 15R. Исторический предрелиз 0.1.0 сохранён ниже.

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

## 0.1.1 · Исправление сбоя сопряжения на iQOO 15R

**Обнаружено по снимку приложения и журналу сервера:** два запроса Android 17 / I2508 на `/agent/pair/start` успешно получили HTTP 201, однако приложение показало «Ошибка подключения к VPS». Причина в исходниках 0.1.0: после успешного ответа сервера `SecureStore.write` передавал собственный IV в `Cipher.init(ENCRYPT_MODE, AndroidKeyStore-key, GCMParameterSpec)`, что Keystore при обязательной рандомизации отклоняет. Это согласуется с документацией Android `KeyGenParameterSpec.Builder.setRandomizedEncryptionRequired` (https://developer.android.com/reference/android/security/keystore/KeyGenParameterSpec.Builder).

**Решение:** `Cipher.init(Cipher.ENCRYPT_MODE, key())`, затем `cipher.getIV()` после шифрования; проверяем длину 12 байт и сохраняем прежний формат IV + AES-GCM ciphertext/tag. Дешифрование по сохранённому IV не меняется. Рандомизация **не** отключается, ключи не экспортируются. Приложение теперь различает этапы: отказ VPS HTTP, HTTPS ошибка, ошибка шифрования локального Request ID, ошибка сохранения выданного после подтверждения устройства credential. Тексты исключают значения ключей, IV, nonce, Request ID и внутренний exception message.

- `versionCode=2`, `versionName=0.1.1`, package `ru.rikagro.lunexagent`, SDK min29/target36.
- Тот же **локальный тестовый ключ подписи** на VPS, SHA-256 сертификата `d3e4037e2948f33648da5479511f98b5f51dd08855db20fcb04f91b007003501`. Значит, файл устанавливается **поверх 0.1.0** без удаления приложения и его сохранённых данных. Не используйте отдельную GitHub Actions APK, подписанную временным ключом CI, для обновления поверх VPS-сборки.
- Новые статические регрессионные тесты `tests/test_android_keystore_fix.py`; сборка VPS, апксигнатура/zipalign, общий suite (137) успешны. Действительная Android Keystore проверяется только на телефоне после обновления APK.
- Действующие Nginx, MCP, Windows, Linux, игра и Amnezia VPN не изменяются. Верификация owner-approved pairing и heartbeat остаётся этапом M3.15.

**Исторические значения SHA-256 и ссылки выше относятся только к старому выпуску 0.1.0.** Новую ссылку и SHA-256 указать после создания предрелиза 0.1.1.


## Выпуск 0.1.1 опубликован и проверен

- **Скачать обновление APK:** https://github.com/maillunex-lang/LunexRemoteMCP/releases/download/android-agent-v0.1.1-alpha/Lunex-Agent-0.1.1-test.apk
- Тег: `android-agent-v0.1.1-alpha`, тестовый предрелиз.
- SHA-256: `103937142047609a166179e20f35b4e23367cf40ff092dcb16139356ff3750ec`, проверен при скачивании выпущенного APK из GitHub на VPS (`cmp` PASS).
- Сертификат SHA-256: `d3e4037e2948f33648da5479511f98b5f51dd08855db20fcb04f91b007003501`, точное совпадение с тестовой APK 0.1.0, `versionCode=2` > 1, package прежний. **Разрешено установить APK поверх 0.1.0 без удаления и очистки данных.**
- Android CI: [46233313915](https://github.com/maillunex-lang/LunexRemoteMCP/actions/runs/46233313915) SUCCESS. Серверный CI: [46233313910](https://github.com/maillunex-lang/LunexRemoteMCP/actions/runs/46233313910) SUCCESS, 3/3 jobs. Локально 137 тестов.
- На пользовательском iQOO 15R установка этой версии и реальное сопряжение пока НЕ подтверждены, это следующий физический шаг. Если код пары старый, создай новый в приложении после обновления. Не выключай VPN.
- **Не использовать Android APK, подписанные временным ключом GitHub CI, вместо ссылки выше:** разные сертификаты препятствуют безопасному обновлению поверх 0.1.0. Скачивай подписанный VPS-ключом актив выше.

## 0.1.2 · Limited text relay receiver (preview)

- `versionCode=3`, `versionName=0.1.2`, package unchanged, **same test signing certificate** as versions 0.1.0 and 0.1.1.
- Incoming owner-approved 4 KiB UTF-8 transfers: app-private `getFilesDir()/relay-inbox`, transfer ID + validated basename, SHA-256 verify before writing, unique file create and fsync. No photos/storage/Accessibility permissions.
- Foreground dataSync behavior and Android 17 energy limitations unchanged. No general file browser or APK download introduced.
- Built on VPS and verified by `apksigner`; independent GitHub build and real user install still required before acceptance.


## 0.1.2 · Готовая тестовая APK для обновления поверх 0.1.1

- **[Скачать Lunex Agent 0.1.2](https://github.com/maillunex-lang/LunexRemoteMCP/releases/download/android-agent-v0.1.2-alpha/Lunex-Agent-0.1.2-test.apk)**. Тестовый релиз `android-agent-v0.1.2-alpha` (не для магазина).
- SHA-256 установленного на GitHub файла `6dad4cfbd0cd976a8352aae013afc7b71e95ee68057ed2ea499c85790de09ae0`, подтверждён скачиванием обратно на VPS и `cmp` PASS. Сертификат тот же, что у 0.1.1, пакет `ru.rikagro.lunexagent`, versionCode=3.
- Android CI 46234661532 SUCCESS; серверный 46234661425 3/3 SUCCESS. Приложение получает только маленький (4 KiB) текст через owner-approved relay, проверяет SHA-256, сохраняет в app-private `relay-inbox`. Новых Android sensitive permissions нет.
- **Физический тест не завершён:** требуется установить на iQOO 15R через «Обновить», без удаления/сброса данных, и выполнить одну конкретную владельцем одобренную передачу. Если приложение под Android 17 не сможет открыть app-private inbox или background worker остановится, зафиксировать и исправить отдельно.

## 0.1.3 · App-private binary receive candidate

- VersionCode 4, versionName 0.1.3, same package/signing certificate, upgrade over 0.1.2 without app data deletion.
- Additional `BinaryInbox.java` handles incoming 64KiB binary chunks, private temporary .part files, SHA-256 verification before final rename, idempotent final ACK. No new Android sensitive permissions.
- Java compile successful locally; signed test APK build `android/build/Lunex-Agent-0.1.3-test.apk`. Not yet installed or physically accepted on iQOO 15R.
- Android foreground dataSync limits and 30s heartbeat remain, large files require throughput and restart recovery improvements. SAF external folder support not yet implemented.

## 0.1.3 · Опубликованный тестовый релиз

- [Скачать APK 0.1.3](https://github.com/maillunex-lang/LunexRemoteMCP/releases/download/android-agent-v0.1.3-alpha/Lunex-Agent-0.1.3-test.apk), 33 266 байт, SHA-256 `a4533bb8953f998b76a889f7e9eb6186bf4995978fc50ec859cde661524a1e5c`, GitHub download verified with `cmp`.
- Cert SHA-256 `d3e4037e2948f33648da5479511f98b5f51dd08855db20fcb04f91b007003501`, тот же, что в установленной 0.1.2. Устанавливать поверх приложения, без удаления и очистки сопряжения.
- CI Android [46236841272](https://github.com/maillunex-lang/LunexRemoteMCP/actions/runs/46236841272) passed. Внутренний каталог файла не виден в обычной папке Android «Загрузки». Экспорт SAF, ускоренный поток и физическая приёмка Android 17 остаются задачами следующих циклов.

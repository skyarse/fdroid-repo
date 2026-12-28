# Skyarse Android

Подписанный F-Droid-репозиторий для установки и обновления стабильных Android-приложений Skyarse через F-Droid, Droid-ify или Neo Store.

## Подключение

Откройте страницу [Skyarse Android](https://skyarse.github.io/fdroid-repo/) на телефоне и нажмите **«Добавить в F-Droid / Droid-ify»** или отсканируйте QR-код в приложении.

Для ручного добавления укажите адрес и отпечаток сертификата:

- **Адрес репозитория:** `https://skyarse.github.io/fdroid-repo/repo`
- **Отпечаток SHA-256:** `B610 0560 293D 02D4 9847 FDE4 27AA EDE3 1DFF B8B7 B20E F22A 11C5 F0ED 5A8C 947F`

После подключения репозитория установите [Planlet](https://github.com/skyarse/Planlet) или [WuWa Map Sync](https://github.com/skyarse/Wuwa-Map-Sync) (на телефоне — Map Companion). Новые стабильные версии приходят автоматически через F-Droid / Droid-ify.

## Проверка и публикация

Открытый сертификат подписи репозитория хранится в [repo-signing-cert.pem](repo-signing-cert.pem). Приватный ключ подписи хранится только в зашифрованных GitHub Actions Secrets.

Для добавления приложения укажите его Android ID, имя, репозиторий в аккаунте `skyarse`, шаблон имени APK и ожидаемый SHA-256 отпечаток сертификата подписи APK (`signer_sha256`) в [apps.json](apps.json). Публичный стабильный релиз с тегом `vX.Y.Z` должен содержать подписанный APK и файл `SHA256SUMS`.

Проверка новых релизов выполняется каждый час на 27-й минуте по UTC. Для внеочередной публикации запустите **Actions → Skyarse Android → Run workflow → main**. Перед деплоем в GitHub Pages выполняются проверка контрольных сумм и сертификата APK, сканирование Trivy (исходники и распакованные APK) и верификация подписей `index-v1.jar`, `entry.jar` и `index-v2.json`. При ошибке предыдущий каталог остаётся доступен.

## Лицензия

Код издателя каталога распространяется по [GNU General Public License v3.0](LICENSE). У каждого приложения в каталоге своя лицензия (для [Planlet](https://github.com/skyarse/Planlet) — GPL-3.0-only).

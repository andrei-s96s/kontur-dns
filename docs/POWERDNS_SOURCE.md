# Исходники PowerDNS Recursor

Образы «Контур DNS» включают PowerDNS Recursor по GPLv2 с исключением для OpenSSL. Уведомления PowerDNS входят в [исходный комплект](../dns-engine/licenses).

Релизы от v0.1.0-alpha.1 до v0.1.5 используют PowerDNS Recursor 5.4.9. Публичная аттестация образа для amd64 указывает на коммит [7a3f052](https://github.com/PowerDNS/pdns/tree/7a3f05221f9fccdaa70fd1c495653841c7977f55) и рецепт `Dockerfile-recursor`. «Контур DNS» использует бинарник из этого образа.

[Скачать соответствующие исходники PowerDNS Recursor 5.4.9](https://github.com/andrei-s96s/kontur-dns/releases/download/v0.1.5/pdns-recursor-5.4.9-corresponding-source.tar.gz)

Комплект содержит исходный релиз PowerDNS, дерево исходников точного коммита с рецептами сборки, подмодуль сборщика, исходники зафиксированных зависимостей Cargo и лицензионные уведомления. Для следующих релизов комплект автоматически публикуется рядом с бинарными архивами. Смена базового образа требует обновить привязку к исходникам в `deploy/package-powerdns-source.sh`.

# Zapret TV & Mobile Bridge

[![Windows checks](https://github.com/for1lord/zapret-lan-bridge/actions/workflows/windows.yml/badge.svg)](https://github.com/for1lord/zapret-lan-bridge/actions/workflows/windows.yml)
[![License: MIT](https://img.shields.io/github/license/for1lord/zapret-lan-bridge)](LICENSE)
[![Latest release](https://img.shields.io/github/v/release/for1lord/zapret-lan-bridge)](https://github.com/for1lord/zapret-lan-bridge/releases/latest)

Локальный шлюз и HTTP/PAC-прокси для Smart TV, телефонов и Telegram. Работает на компьютере с Windows, ставится службой. Python и Rust не нужны.

## Быстрый старт

1. Скачайте ZIP из [Releases](https://github.com/for1lord/zapret-lan-bridge/releases/latest) и распакуйте в любую папку.
2. Запустите `service.bat` от имени администратора.
3. Выберите `1` и номер стратегии: например, `12` — `general (ALT12)`.
4. Пункт `3` покажет адрес панели и ссылки для устройств.

> [!IMPORTANT]
> Нужны Windows x64 и права администратора. Скачивайте ZIP из Releases, а не `Source code`: в архиве `ZapretTVBridge.exe`, `winws.exe`, WinDivert, списки и пресеты. Обновление — `ZapretTVBridge.exe --install-zip`; не распаковывайте ZIP поверх работающего шлюза.
>
> **Только для доверенной сети.** Ссылка Telegram содержит секрет: не публикуйте панель в интернете и не пересылайте ссылку. Бинарники в архиве не подписаны; хеш `.sha256` проверяет целостность, но не заменяет подпись издателя.

Обновление с v1.29 и раньше: при `Sharing violation` остановите старую установку пунктом `2`, распакуйте новый ZIP в отдельную папку, перенесите `tg_secret.txt` и пользовательские файлы `lists/*-user.txt`. Подробности — в [установке](docs/install.md).

## Документация

- [Установка и управление](docs/install.md)
- [Телевизоры и телефоны](docs/devices.md)
- [Telegram](docs/telegram.md)
- [Трафик ПК через шлюз](docs/pc-proxy.md)
- [Решение проблем](docs/troubleshooting.md)

## Лицензия

MIT, см. [LICENSE](LICENSE).

Упрощение панели в v1.40.14 выполнено при участии [Codex](https://github.com/codex).

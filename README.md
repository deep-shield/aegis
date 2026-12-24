# Aegis Browser

Aegis — локальный браузер на Python, PyQt6 и QtWebEngine с Tor-режимом.
Проект не требует сборки exe и не изменяет WDAC или SAC.

## Возможности

- Tor Expert Bundle для Windows с автоматическим запуском.
- Веб-трафик через SOCKS5 `127.0.0.1:9050`.
- Блокировщик трекеров, рекламы и опасных доменов.
- Ручное обновление блок-листа через HTTPS/Tor.
  Автообновление отключено по умолчанию: OpenPhish не подписывает фид,
  поэтому cryptographic integrity источника не гарантируется.
- Hardening QtWebEngine: mixed content, clipboard, local file access,
  hyperlink auditing и DNS prefetch в Tor-режиме.
- HTTPS-only и строгий режим безопасности.
- Блокировка WebRTC, геолокации, камеры, микрофона и уведомлений
  в строгом режиме.
- Большая поисковая строка на главной странице через DuckDuckGo.
- Переводчик через Google Translate (текст отправляется в Google).
- Уничтожение вкладок, cookies, кэша и истории при закрытии,
  если включена опция `wipe_on_close`.
- Премиальный интерфейс главной с аватаркой.
- Иконка и аватарка приложения, splash-экран с прогрессом Tor.
- Быстрый режим и локальный HTTP-кэш до 50 МБ.
- Лёгкая sandbox для всей сессии на Windows Job Object.
- Приватные вкладки и off-the-record профиль.
- Локальный AI через Ollama. Удалённый AI в Tor-режиме отключён.

## Требования

- Windows 10 или 11, x64.
- Python и пакеты `PyQt6`, `PyQt6-WebEngine`.
- Официальный Tor Expert Bundle для Windows.
- `curl` для обновления блок-листов через Tor.

## Запуск

1. Разместить официальный Tor Expert Bundle в каталоге `tor/` со структурой:

   ```text
   tor/
     tor/
       tor.exe
     data/
       geoip
       geoip6
   ```

2. Запустить `START.bat` или:

   ```bash
   python main.py
   ```

3. Настройки находятся в `config.ini`. Шаблон: `config.example.ini`.

Tor запускается автоматически и ожидает `Bootstrapped 100%`.
Если Tor не запустился, браузер не переключается на прямой IP.

## Строгий режим безопасности

Строгий режим включает:

- HTTPS-only;
- блокировку WebRTC;
- блокировку геолокации, камеры, микрофона и уведомлений;
- защиту от DNS-утечек при включённом Tor.

Отдельный режим `strict_js` полностью запрещает JavaScript.
Часть сайтов после этого может не работать.

## Быстрый режим

Быстрый режим отключает автоматическую загрузку изображений, иконок
и плагинов, а также включает локальный disk cache до 50 МБ.
Приватные вкладки кэш не используют.

## In-memory профиль и wipe

При `wipe_on_close = 1` обычный профиль работает в off-the-record
режиме с memory cache. Persistent profile и disk cache не создаются.
Job Object не ограничивает запись на диск; Tor и Windows также могут
создавать собственные временные данные.

## Лёгкая sandbox для всей сессии

Дополнительный слой на Windows Job Object:

- ограничение числа активных процессов;
- лимиты памяти процесса и всей сессии;
- отдельный статус `Sandbox` в нижней строке.

Это не полная файловая, реестровая или сетевая изоляция
и не гарантия 100% защиты от эксплойтов.

## Тесты

```bash
python -m py_compile main.py test_aegis.py tor_ip_test.py
python test_aegis.py
```

Ожидаемый результат: `ALL TESTS PASSED`.

Дополнительный сетевой smoke-тест Tor:

```bash
QT_QPA_PLATFORM=offscreen python tor_ip_test.py
```

Тест открывает `api.ipify.org` и проверяет Tor-IP и блокировку WebRTC.
Offscreen-сообщения GPU/Skia на Windows могут появляться,
но это не Python-ошибка.

## Ограничения

- Tor не обеспечивает абсолютную анонимность.
- Браузер не может полностью скрыть CPU, GPU, RAM и сетевой адаптер.
- Провайдер может видеть факт использования Tor.
- QtWebEngine использует значительное количество ОЗУ.
- Настройки применяются после перезапуска браузера.
- `config.ini` содержит локальные настройки и возможные API-ключи;
  он исключён из `.gitignore`.

## Структура

```text
main.py              браузер, TorManager и SessionSandbox
ui_home.py           премиальная главная страница
test_aegis.py        юнит-тесты
tor_ip_test.py       сетевой smoke-тест Tor
START.bat            запуск на Windows
avatar.png           аватарка для splash-экрана
avatar-home.png      уменьшенная аватарка для главной
aegis.ico            иконка приложения
config.example.ini   шаблон настроек
blocklist.txt        локальный блок-лист
cache/               локальный HTTP-кэш, исключён из git
session-data/        локальное хранилище браузера, исключён из git
tor/                 официальный Tor Expert Bundle, исключён из git
```

# Прототип на Python

> Это первая версия, на которой подбирались стратегии. Само приложение — в корне репозитория
> (`engine/`, `app/`). Прототип оставлен для истории и экспериментов: `sudo python3 obhod.py -v`.

# obhod — свой «запрет» для macOS

## Приложение «Обход» (app/)

Нативное приложение для строки меню + служба на Swift, без Python и без терминала.

- `app/engine/` — движок (`obhod-engine`): HTTP/SOCKS5-прокси, DoH, нарезка TLS, фейк-пакеты
  через raw-сокет, управление системным PAC (`--manage-proxy`), самообучение на «молчащих» IP.
- `app/ui/` — приложение (SwiftUI, macOS 13+): статус, вкл/выкл, «Проверить»,
  «Подобрать настройки» (перебор стратегий по каждой группе сайтов), список, журнал,
  установка/удаление службы через стандартное окно пароля macOS.
- `app/resources/hostlist.txt` — список по умолчанию с группами `[youtube]`, `[blocked]`, `[meta]`.
- `app/build.sh` — сборка `build/Obhod.app` (Apple Silicon + Intel, ad-hoc подпись) и `build/Obhod.dmg`.

Установленная служба: `/Library/LaunchDaemons/local.obhod.plist`,
`/Library/Application Support/obhod/` (движок, `hostlist.txt`, `state.json`), лог `/Library/Logs/obhod.log`.

Ниже — исходный прототип на Python (`obhod.py`, `obhod.sh`), на котором подбирались стратегии.

Локальный прокси `127.0.0.1:1080`, который режет первый пакет TLS так, чтобы DPI провайдера
не узнал домен. Браузер отправляет через него только домены из `hostlist.txt` (через системный
PAC), всё остальное идёт напрямую. DNS для этих доменов прокси резолвит сам через DoH
(DNS роутера YouTube не отдаёт).

## Установка / управление

```
sudo ./obhod.sh install   # полный режим: демон под root, фейк-пакеты, всё из списка
./obhod.sh install        # без root: только YouTube
./obhod.sh status         # работает ли, сколько соединений
./obhod.sh test           # проверить сайты через прокси
./obhod.sh off / on       # выключить / включить PAC
sudo ./obhod.sh uninstall # убрать всё
```

Список доменов (правится без sudo, перечитывается на лету):
`/Library/Application Support/obhod/hostlist.txt` (полный режим) или
`~/Library/Application Support/obhod/hostlist.txt` (без root).
Лог: `/Library/Logs/obhod.log` или `~/Library/Logs/obhod.log`.

## Что работало на тестовой сети (16.11.2026, один из провайдеров РФ)

| Что | Результат |
|---|---|
| YouTube: сайт, видео (googlevideo), превью, аватарки, API плеера, YouTube Music | ✅ без root, ~4–5 МБ/с |
| Discord, X/Twitter, rutracker, LinkedIn, Medium, Patreon | ✅ только под root (фейк-пакеты `badseq`/`md5`) |
| Facebook | ✅ под root |
| Instagram, WhatsApp Web | ✅ под root; их собственные IP закрыты, прокси ходит через соседние IP Meta (`ip=` в списке) |
| Голос в Discord, звонки WhatsApp | ❌ это UDP, через прокси не идёт |
| Сайты на Amazon EC2, SoundCloud | ❌ «заморозка» по IP после ~14 КБ, фейки не помогают → только туннель (`via=` в приложении) или VPN |
| ChatGPT, Spotify, Claude | ✖ блок со стороны самого сервиса (гео), это не DPI → только VPN/прокси |

Фейки с TTL (`fake_ttlN`) у этого провайдера не работают ни при каком TTL 3–8.

## Как это работает

DPI ищет ключевое слово (`youtube`, `googlevideo`) в каждом фрагменте. Стратегия по умолчанию
`splitkw_tlsreckw` режет ClientHello на две TLS-записи **и** два TCP-сегмента в одной точке —
посередине слова (`you|tube`, `googl|evideo`). По отдельности оба приёма не работают.

Для сайтов из реестра DPI собирает поток целиком, поэтому нужен фейк-пакет (как winws/nfqws в
Windows-запрете): прокси берёт настоящие seq/ack из `TCP_INFO` ядра и через raw-сокет шлёт перед
настоящим ClientHello поддельный (SNI `www.google.com`) с неверным seq и TCP-MD5-опцией. DPI его
принимает и пропускает соединение, а сервер такой пакет отбрасывает. Стратегия по умолчанию —
`fake_badseq_md5_splitkw_tlsreckw`; без root она сама упрощается до `splitkw_tlsreckw`.

Подбор стратегии без перезапуска — имя стратегии передаётся как логин прокси:

```
curl -x socks5h://fake_ttl5_splitkw_tlsreckw:x@127.0.0.1:1080 https://discord.com/
```

Все токены стратегии — в шапке `obhod.py`.

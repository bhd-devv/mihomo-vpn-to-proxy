# VPN Proxy Manager — дизайн

Дата: 2026-12-03. Джерело логіки: `jrd-tg-farm`, гілка `tf-21-add-socks5-support-via-mihomo-for-nord-vpn-provide`.

## Мета

Вебзастосунок, що створює проксі (SOCKS5 + HTTP на одному порту) поверх тунелів VPN-провайдерів
через один Mihomo. Проксі доступні іншим контейнерам на сервері, назовні не публікуються.

## Сервіси (`docker-compose.yml`, деплой через Coolify)

| Сервіс | Роль | Мережі |
| --- | --- | --- |
| `web` | Next.js UI + BFF `/api/*` → `api`. Єдиний сервіс з доменом | `internal` |
| `api` | FastAPI, генерація конфігу, reconciler, health-check | `internal` |
| `mihomo` | Mihomo v1.19.34 з патчами farm (traffic, SOCKS5 policy v2). Контролер тільки через Unix-сокет | `internal` + зовнішня `PROXY_NETWORK` (alias `PROXY_HOST`) |
| `postgres` | Дані | `internal` |

## Провайдери

- **Surfshark** — WireGuard. Джерело: приватний ключ (зареєстрований у кабінеті Surfshark) або `.conf`.
  Сервери з публічного каталогу gluetun, завантажується при старті API.
- **NordVPN** — SOCKS5-сервери `*.socks.nordhold.net:1080` з service credentials.

## Потік

1. Оператор додає джерело (секрет шифрується Fernet-ключем, похідним від `SECRET_KEY`).
2. «Створити»: джерело + країна + N. Сервери обираються автоматично, без повторів у межах джерела;
   кожен проксі отримує порт з пулу та випадкові логін/пароль.
3. Reconciler рендерить детермінований конфіг (`MATCH,REJECT`, без fallback), робить `PUT /configs`
   і перевіряє маркер операції через `GET /proxies`. Після рестарту Mihomo (новий boot id) конфіг
   застосовується повторно з БД.
4. Перевірка: запит через сам listener на `PROBE_URL` → вихідний IP і затримка; статус `ready`/`failed`.
   Одразу після створення, періодично та вручну.

## Безпека

- `ADMIN_USERNAME` / `ADMIN_PASSWORD` в env; логін видає JWT у HttpOnly cookie на домені `web`.
- `api` не має домену; Mihomo API недоступне по мережі.
- Кожен listener аутентифікує клієнта; апстрім SOCKS5 перевіряється патченим Mihomo.

## Поза межами v1

Лічильники трафіку, історія IP/подій, PIA, ручний WireGuard.

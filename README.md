# VPN Proxy Manager

Вебзастосунок для створення проксі (SOCKS5 + HTTP на одному порту) поверх тунелів VPN-провайдерів
через один [Mihomo](https://github.com/MetaCubeX/mihomo). Логіка та образ Mihomo перенесені з
`jrd-tg-farm` (TF-17 / TF-21).

- **Surfshark**: WireGuard. Джерело — приватний ключ, зареєстрований у кабінеті Surfshark, або `.conf`.
- **NordVPN**: SOCKS5-сервери `*.socks.nordhold.net` із *service credentials*.

Кожен проксі є окремим listener-ом Mihomo з власним портом, логіном і паролем. Він веде лише в
свій тунель (`MATCH,REJECT`): прямого виходу чи fallback на інший тунель немає.

## Склад

| Сервіс | Що робить |
| --- | --- |
| `web` | Next.js UI + BFF. **Єдиний сервіс із доменом** (порт 3000) |
| `api` | FastAPI: джерела, створення, застосування конфігу Mihomo, перевірки |
| `mihomo` | Mihomo v1.19.34 з патчами farm; API керування доступне лише через Unix-сокет |
| `postgres` | Дані; секрети зашифровані ключем, похідним від `SECRET_KEY` |

## Як інші контейнери користуються проксі

`mihomo` під'єднаний до зовнішньої Docker-мережі `PROXY_NETWORK` (за замовчуванням `coolify`)
з аліасом `PROXY_HOST` (за замовчуванням `mihomo-proxy`). Контейнер у цій мережі використовує:

```
socks5://USER:PASS@mihomo-proxy:20000
http://USER:PASS@mihomo-proxy:20000
```

Рядки можна скопіювати або експортувати в UI. Порти на хост **не** публікуються.
Якщо застосунок-споживач у Coolify не бачить `mihomo-proxy`, увімкніть у ньому
*Connect To Predefined Network* або додайте йому зовнішню мережу `coolify`.

## Деплой у Coolify

1. **New Resource → Docker Compose** (з цього репозиторію), файл `docker-compose.yml`.
2. **Environment Variables** (див. `.env.example`):
   - `ADMIN_USERNAME`, `ADMIN_PASSWORD`: вхід у дашборд;
   - `SECRET_KEY`: `openssl rand -hex 32`. **Не змінюйте його після запуску**: збережені креди стануть нечитабельними;
   - `POSTGRES_PASSWORD`;
   - за потреби `PROXY_NETWORK`, `PROXY_HOST`, `PORT_RANGE_START`, `PORT_RANGE_END`.
3. **Domains**: вкажіть домен лише для сервісу `web`, наприклад `https://vpn.example.com:3000`
   (`:3000` — це порт контейнера для проксі Coolify).
4. Deploy. Перша збірка компілює Mihomo з вихідного коду й триває кілька хвилин.

## Локально

```bash
cp .env.example .env              # заповнити SECRET_KEY, паролі; COOKIE_SECURE=false
docker network create coolify     # замінює мережу Coolify
docker compose -f docker-compose.yml -f docker-compose.local.yml up -d --build
# http://localhost:3000
```

Тести бекенду: `cd backend && uv run pytest`.

## Як це працює

1. Джерело зберігається зашифрованим.
2. «Створити проксі»: джерело → країна → кількість. Сервери, які це джерело (або той самий ключ
   WireGuard) вже використовує, пропускаються.
3. Фоновий reconciler рендерить детермінований конфіг, робить `PUT /configs` і перевіряє маркер
   операції. Після рестарту Mihomo конфіг відновлюється з БД автоматично.
4. Перевірка робить запит через сам listener на `PROBE_URL` і отримує вихідний IP та затримку.
   Запускається одразу після створення, кожні `CHECK_INTERVAL_SECONDS` і вручну.

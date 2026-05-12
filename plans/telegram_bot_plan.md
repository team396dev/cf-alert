# План реализации Telegram-бота cf-alert (Python + Cloudflare API + PostgreSQL)

## Цели
- Добавление аккаунтов Cloudflare по API-токену + названию, валидация и хранение в Postgres.
- Мониторинг критичных изменений (перехват трафика/редиректы/подмена контента) по всем валидным аккаунтам.
- Оповещения в Telegram (ALERT) с подробными деталями и ссылками для быстрого реагирования.
- Управление: список аккаунтов, удаление аккаунтов.

## Технологии
- UV virtual env
- Язык: Python 3.14.3
- Бот: на базе python-telegram-bot
- Cloudflare API: пакет `cloudflare` (официальный Python wrapper)
- БД: PostgreSQL (docker-compose), SQLAlchemy + Alembic для миграций
- Фоновые задачи: APScheduler (async) или встроенный asyncio loop + periodic tasks
- Контейнеры: Docker/Docker-compose
- Конфигурация: `.env` (TOKEN, DB URL, polling intervals)

## Модель данных (PostgreSQL)
- `accounts`:
  - `id` (UUID PK)
  - `name` (str)
  - `api_token` (encrypted/hashed at rest — либо KMS/Vault, либо pgcrypto/локальный ключ)
  - `status` (enum: active/invalid)
  - `created_at`, `updated_at`
  - метаданные валидации (последняя проверка, причина ошибки)
- `zones` (кэш видимых зон per account, для ускорения мониторинга):
  - `id` (UUID PK)
  - `account_id` (FK)
  - `zone_id`, `zone_name`
  - `last_seen_at`
- `alerts` (лог отправленных уведомлений):
  - `id` (UUID PK)
  - `account_id`, `zone_id`
  - `category` (enum: dns, redirect, worker, ssl, waf, access, origin, account)
  - `severity` (info/warn/critical)
  - `payload` (JSON diff/детали)
  - `sent_at`
- `snapshots` (минимально необходимые состояния для диффов):
  - `dns_records` (zone_id, hash/payload)
  - `rulesets` (redirect/security/cache) — hash/payload
  - `page_rules` — hash/payload
  - `workers` (scripts, routes, bindings) — hash/payload
  - `ssl_settings` — hash/payload
  - `load_balancers` — hash/payload
  - `account_audit_cursor` — позиция в audit log
  - timestamps
  (структуру можно денормализовать, но цель — быстрый diff по зонам)

## Критичные объекты для мониторинга (минимальный охват)
- DNS: A/AAAA/CNAME/TXT/NS/CAA + proxied/TTL; nameserver, DNSSEC
- Redirects: Redirect Rules (rulesets), Page Rules с 301/302; Transform/Request rules, меняющие host/path
- Workers: scripts (код/версия), routes, bindings; cron triggers; критичные KV namespaces/keys (опционально)
- Load Balancer/Origin: origin pools изменения, health-check thresholds
- SSL/TLS: режим (off/flexible/full/full strict), min TLS, Authenticated Origin Pulls, истечение edge/origin certs
- WAF/Firewall: Firewall rules, WAF custom rules, security level/BIC/Bot Fight toggles
- Access/Account: API tokens (если доступно через audit), account members/roles, audit log события
- Origin защита: allowlist/pinning (если используется), Always Use HTTPS/HSTS

## Workflow бота
- Навигация через кнопки (Reply/Inline keyboards): «Добавить аккаунт», «Список аккаунтов», «Удалить аккаунт», «Обновить статус», «Назад». Команды дублируют кнопки для power users.

1) **Добавить аккаунт**
   - Кнопка: запросить `api_token` + `account_name` (валидация на заполненность).
   - Валидация токена: запрос `/user/tokens/verify` или базовый вызов (zones list). Если нет доступа → отклонить.
   - Сохранить в БД (status=active), при ошибке — status=invalid + причина.

2) **Просмотр аккаунтов**
   - Кнопка: вывести список активных/недействительных (name, создан, статус).

3) **Удаление аккаунта**
   - Кнопка: выбрать аккаунт по ID/name (inline list); удалить (soft-delete или hard-delete); чистим связанные зоны/снапшоты.

4) **Мониторинг (периодический цикл)**
   - По всем active accounts:
     - Обновить список зон (кэш).
     - Для каждой зоны получить актуальные состояния целевых объектов.
     - Вычислить дифф с последним снапшотом; новые значения хэшировать для быстрой проверки.
     - При наличии изменений — сформировать ALERT и записать снапшот.
   - Частоты (пример):
     - audit log: каждые 2–5 мин (малый объём, быстрые сигналы)
     - DNS/redirects/workers/SSL/WAF: каждые 5–10 мин
     - LB/origin: каждые 10–15 мин
   - Бэк-офф/квоты: учитывать rate limits CF; шардирование по времени.

5) **Формат ALERT (Telegram)**
   - Заголовок: `[ALERT][zone][category][severity]`
   - Основное: что изменилось (старое → новое), кто/когда (из audit, если доступно), затронутый объект и ссылка в CF-дэшборд.
   - Примеры payload:
     - DNS: `A example.com -> 203.0.113.10 (was 198.51.100.5), proxied=true`
     - Redirect: `Rule added: path /* -> https://attacker.tld (301)`
     - Worker: `Script updated (hash change) on route /*`
     - SSL: `Mode full->flexible`, `AOP disabled`, `Edge cert expires in 3d`
   - Severity маппинг (пример):
     - critical: DNS/redirect/worker/origin/SSL mode change, nameserver change, AOP off
     - warn: WAF/bot toggles, cache/security level, expiring cert <=7d
     - info: не влияющее на трафик

6) **Безопасность хранения токенов**
   - Шифрование api_token в БД (pgcrypto или локальный keyfile/KMS env).
   - Маскирование в логах. Ограничить доступ по ролям к командам управления.

## API вызовы (минимальный набор)
- Верификация токена: `/user/tokens/verify` или `zones list`
- Зоны: `GET /zones`
- DNS: `GET /zones/:zone_id/dns_records`
- Nameservers/DNSSEC: `GET /zones/:zone_id` (ns/dnssec fields)
- Rulesets: `GET /zones/:zone_id/rulesets` (redirect/security/transform)
- Page Rules: `GET /zones/:zone_id/pagerules`
- Workers: `GET /zones/:zone_id/workers/scripts`, `.../routes`, `.../schedules`
- KV (опц.): `GET /accounts/:account_id/storage/kv/namespaces`
- Load Balancers: `GET /zones/:zone_id/load_balancers`
- SSL/TLS settings: `GET /zones/:zone_id/settings` (ssl, min_tls, aop, hsts)
- WAF/Firewall: `GET /zones/:zone_id/firewall/rules`, `GET /zones/:zone_id/rulesets` (managed/custom)
- Audit log: `GET /accounts/:account_id/audit_logs` (cursor-based)

## Архитектура компонентов
- `bot/handlers.py` — команды: add, list, delete; ввод токена/названия.
- `cf/client.py` — обёртка над Cloudflare SDK + retry + rate limit handling.
- `monitor/runner.py` — планировщик задач, обходит аккаунты/зоны, делает диффы.
- `monitor/differs.py` — сравнение снапшотов по категориям.
- `store/models.py` — SQLAlchemy модели; `store/repo.py` — CRUD.
- `alerts/notifier.py` — форматирование и отправка в Telegram.
- `config.py` — env/config загрузка.
- `main.py` — точка входа (бот + планировщик).
- `docker-compose.yml` — Postgres + бот.

## Дифф и хранение снапшотов (упрощённо)
- Сериализовать объекты в стабильный JSON, сортировка ключей → sha256 для быстрого сравнения.
- Хранить последнюю копию per (zone, category); при изменении — сохранять новую.
- Для audit log — сохранять cursor и последние события для дедупликации.

## MVP чек-лист
- Команды бота: /start, add_account, list_accounts, delete_account.
- Валидация токена и сохранение.
- Мониторинг DNS + Redirect rules + Workers + SSL mode + Audit log.
- ALERT в Telegram с диффом.
- Docker-compose с Postgres.

## Расширения (после MVP)
- Вебхуки Telegram вместо polling.
- UI для настроек частоты/категорий на аккаунт/зону.
- Поддержка KV ключевых хэшей, LB/Origin health, WAF детальнее.
- RBAC для операторов бота.
- Метрики/обсервабилити (Prometheus/Grafana).

## Риски и хард-моменты
- Rate limits CF: нужен backoff и шардирование запросов.
- Шифрование токенов: не хранить в открытом виде.
- Качество диффов rulesets (версии API могут отличаться) — нужна нормализация полей.
- Размер DNS/rulesets при сотнях зон — оптимизировать частоту и кэшировать ETag/Last-Modified, если доступны.

## Стартовые интервалы (пример)
- Audit: 2 мин
- DNS/Redirect/Workers/SSL/WAF: 5–10 мин
- LB/Origin: 10–15 мин

## Формат уведомления (шаблон)
```
[ALERT][<severity>][<zone>][<category>]
<what_changed>
old: <old_value>
new: <new_value>
by: <actor if available>
time: <timestamp>
link: <dashboard URL>
```

Готов приступить к кодовой части, если нужно — добавлю docker-compose и каркас бота. 

 напечатанные шаги: набросать каркас (бот + БД), добавить команды, реализовать валидацию токена, добавить мониторинг DNS/redirect/workers/SSL, оповещения.

step by step we have: done with drafting the plan. Next step will be implemented code.

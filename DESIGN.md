# vpn-monitor — Концепция и архитектура

Терминология проекта зафиксирована в [GLOSSARY.md](GLOSSARY.md).

## 1. Цель проекта

Локальный диагностический инструмент для macOS, который объединяет в одном месте состояние **Local VPN на Mac** и **маршрутизации на роутере (`podkop` / `sing-box`)**, чтобы:
1. С одного взгляда понимать, **что сейчас живо, а что отвалилось** (интернет, DNS, `Local VPN`, конкретные `Outbound` на роутере и сами VLESS-серверы `Outbound Endpoint`).
2. По введённому доменному имени видеть **полный маршрут** (`Domain Trace`: Mac → роутер → правило/`Outbound`) и **`Egress`** (выходной IP, страну, город, ASN), который увидит целевой сайт.

---

## 2. Целевое окружение

- **Локальная машина**: macOS (демон и клиенты запускаются локально).
  - Пример домашней сети: `en0` в подсети `192.168.1.x`, за NAT перед роутером `podkop` (`192.168.2.1`).
- **Local VPN на Mac**:
  - **NetBird** (`utun*` с IP из `100.64.0.0/10`, процесс/CLI `netbird`).
  - **Amnezia** (`utun*` с IPv4, процессы `AmneziaVPN` / `AmneziaWG`).
  - Системные `utun*` (без IPv4 / только link-local `fe80::`) скрываются; прочие активные `utun*` с IPv4 отображаются как `Unknown VPN (utunX)`.
- **Роутер**: OpenWrt + `podkop` (`sing-box 1.14.4-pdk-r26`).
  - Clash API: `http://192.168.2.1:9090` (опциональный `secret` через конфиг или `CLASH_SECRET`).
  - Работает только `tproxy-in` (SOCKS/HTTP/mixed inbound не открыты); `GET /proxies` не отдаёт IP серверов `Outbound`.
  - **Вне домашней сети**: роутер опционален. При недоступности Clash API демон грациозно деградирует в локальный режим (слой Mac, `Local VPN`, DNS, `Canary`), помечая роутер как `OFFLINE`, и автоматически переподключается при возвращении в домашнюю сеть.

---

## 3. Стек и архитектура

- **Язык**: Go.
- **Модель**: клиент-сервер, поставляемый одним бинарником `vpn-monitor`:
  - `vpn-monitor serve` — локальный фоновый демон на `http://127.0.0.1:<port>` (JSON API + SSE для live-обновлений).
  - Жизненный цикл: ручной запуск `vpn-monitor serve` + опциональный `launchd` LaunchAgent (`vpn-monitor service install | uninstall | status`). CLI не форкает демон скрыто — при остановленном демоне возвращает понятную ошибку с подсказкой.
  - Клиенты подключаются к демону по HTTP/SSE: на Этапе 1 — CLI, на Этапе 2 — встроенный Web UI (`embed`), TUI опционально позже.
- **Конфигурация**: `~/.config/vpn-monitor/config.yaml` (переопределяется флагом `--config` или переменной `VPN_MONITOR_CONFIG`) с рабочими дефолтами для всех интервалов, порогов и портов.

### Зачем нужен фоновый сервер
- Периодически проверяет задержки `Outbound` через Clash API и доступность `Outbound Endpoint` по TCP.
- Отслеживает изменения локальных сетевых интерфейсов, `Local VPN`, маршрутов и DNS на Mac.
- Периодически проверяет список `Canary`-сайтов.
- Хранит ленту `Event` в кольцевом буфере в памяти за интерфейсом хранилища (чтобы позже подключить персистентность без изменения вызывающего кода) и кэш `Egress` (TTL 30 мин).

---

## 4. Функциональные требования

### 4.1. Сводный статус («светофор») — `vpn-monitor status [--json]`
- **Слой Mac**:
  - активные сетевые интерфейсы (`en0`, активные `Local VPN` с автоопределением **NetBird** / **Amnezia** / `Unknown VPN`);
  - текущий default route;
  - текущий системный DNS.
- **Слой роутера (`podkop`)** (или `OFFLINE` вне дома):
  - список proxy-`Outbound` из Clash API (`direct`/`block` исключены из delay-проверок);
  - периодический опрос `GET /proxies/{name}/delay` раз в 30 сек (таймаут 5 сек):
    - `OK` — задержка в норме;
    - `SLOW` — задержка > 500 ms (порог настраивается);
    - `DEAD` — после **2 неудачных замеров подряд** (восстановление в `OK` с **1 успешного**);
  - для `Outbound` с заданным в конфиге `Outbound Endpoint` (`host:port`):
    - статус прямого TCP-коннекта через физический интерфейс `en0` (`IP_BOUND_IF`, раз в 30–60 сек) — `TCP OK <ms>` / `UNREACHABLE` (отделяет бан/падение VLESS-сервера от сбоя внутри `sing-box`);
    - `Egress` (страна, город, ASN по IP сервера).
- **Контрольные сайты (`Canary`)**:
  - настраиваемый список сайтов для проверки разных контуров (прямой РФ, зарубежный через `podkop`, рабочий через NetBird и т.д.);
  - периодический лёгкий HTTP HEAD/GET (раз в 60 сек) с фиксацией DNS/TCP/TLS/HTTP и исходящего интерфейса Mac;
  - опциональное поле `expected_via` (например, `netbird`, `router`, `direct`);
  - статусы: `OK` / `SLOW` / `WRONG_ROUTE` / `FAIL`.

### 4.2. Диагностика домена (`Domain Trace`) — `vpn-monitor check <domain> [--json] [-v]`
Пример ожидаемого вывода:
```text
Domain:   google.com
DNS:      142.250.74.46 [OK] (via 192.168.2.1, 14ms)
Mac:      en0 → Router 192.168.2.1 (Local VPN bypassed)
Router:   podkop [rule_set ×14] → Outbound [MAIN-out]
Egress:   185.x.x.x (🇳🇱 Netherlands, Amsterdam · ASxxxxx)
Result:   ✅ TCP/TLS/HTTP OK (48ms)
```

Механика `Domain Trace`:
1. **DNS**: резолв домена, замер времени ответа и классификация:
   - `OK` — обычный маршрутизируемый IP;
   - `FAKE_IP` — диапазон `198.18.0.0/15` (штатный режим `sing-box`, не ошибка);
   - `STUB` — `0.0.0.0`, `127.0.0.1`, `::` или совпадение с опциональным списком IP-заглушек из конфига;
   - `ERROR` — `NXDOMAIN`, `SERVFAIL`, таймаут.
2. **Маршрут на Mac**: определение исходящего интерфейса (`route get`) — `en0` (на роутер) или `Local VPN` (`utunX`).
   - Если домен перехвачен `Local VPN`: роутер в пути домена не участвует (`Router: bypassed (via <Local VPN>)`), `Egress` берётся для данного `utunX`.
3. **Маршрут на роутере (`podkop`)**:
   - открывается TCP/TLS probe-соединение к `<domain>:443` и удерживается до ~1.5 сек до фиксации в Clash API `/connections`;
   - матчинг по `metadata.host == <domain>` (фолбэк `destinationIP`) и свежести `start >= probeStart - 2s` (с `sourcePort` только как tie-breaker из-за возможного NAT, см. [ADR-0001](docs/adr/0001-router-nat-and-egress-strategy.md));
   - длинная строка `rule` сокращается в CLI (`rule_set ×N`), полная строка доступна в `--json` и `-v/--verbose`.
4. **`Egress` (глазами сайта)**:
   - источник GeoIP: `ipinfo.io/json` (IP, страна, город, ASN) с фолбэком на `cloudflare.com/cdn-cgi/trace`, кэш в памяти 30 мин (авто-инвалидация при смене сети/VPN), без локальной GeoLite2 БД;
   - для `Local VPN` — запрос через `IP_BOUND_IF` на `utunX`;
   - для `Outbound` роутера — по IP заданного `Outbound Endpoint` (если указан в конфиге), плюс авто-привязка для `Outbound`, через который фактически прошёл фоновый запрос к `ipinfo.io` (и опциональный `socks_proxy` на будущее).
5. **Проверка доступности**: TCP → TLS → HTTP с понятным вердиктом, на каком этапе произошёл сбой.

### 4.3. Лента событий — `vpn-monitor events [--follow] [--limit N] [--json]`
- Плоская лента `Event` о переходах состояний: `outbound.down` / `outbound.recovered`, `endpoint.down` / `endpoint.recovered`, `vpn.up` / `vpn.down`, `canary.down` / `canary.recovered` / `canary.wrong_route`, `dns.changed`, `route.changed`, `router.offline` / `router.online`.
- События восстановления несут поле `duration` (длительность предыдущего сбоя).
- Live-стрим через SSE (`--follow`).

---

## 5. План по этапам

### Этап 1 — MVP (Сервер + CLI)
- Инициализация Go-модуля, конфига (`~/.config/vpn-monitor/config.yaml`) и интерфейса хранилища `Event` (in-memory ring buffer).
- Сервер (`vpn-monitor serve` на `127.0.0.1:<port>`, JSON + SSE):
  - коллектор состояния Mac (интерфейсы, `Local VPN` NetBird/Amnezia, маршруты, DNS);
  - клиент Clash API роутера (`proxies`, `connections`, `delay`) с грациозной деградацией `OFFLINE`;
  - проверщик `Outbound Endpoint` (TCP через `en0`) и определитель/кэш `Egress` (`ipinfo.io` + fallback);
  - проверщик `Canary` (с поддержкой `expected_via`);
  - диагностический движок `Domain Trace`;
  - лента `Event` и HTTP/SSE API.
- CLI-клиент:
  - `vpn-monitor status [--json]`
  - `vpn-monitor check <domain> [--json] [-v]`
  - `vpn-monitor events [--follow] [--limit N] [--json]`
  - `vpn-monitor service install | uninstall | status`

### Этап 2 — Интерактивный Web UI
- Встроенный Web UI (`embed`) поверх существующего HTTP/SSE API: «светофор» состояния, интерактивная форма `Domain Trace`, live-лента `Event`.

### После Этапа 2 (backlog)
- Персистентное хранилище `Event` (SQLite / JSONL поверх существующего интерфейса).
- macOS-уведомления (Notification Center) при падении `Outbound` / `Outbound Endpoint` / `Local VPN`.
- Опциональный TUI (`bubbletea`) и/или menu bar app.

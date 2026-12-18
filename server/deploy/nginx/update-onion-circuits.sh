#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# Onion-вход балансировщика: пределы частоты по цепочке Tor, а не общие
# на всех пользователей Tor. Запускается НА gasapp-lb под sudo:
#
#     sudo bash ~/update-onion-circuits.sh          включить
#     sudo bash ~/update-onion-circuits.sh --undo   вернуть Tor на прежний вход
#
# Зачем. Для nginx все пользователи onion приходят с одного адреса — Tor
# на этой машине, — и бюджет входа был один на всех: 6000 запросов в
# минуту (100 в секунду) и 300 поисков по имени. Несколько сотен человек
# в переписке — или одно приложение, которое повторяет запросы, — и 429
# получали все разом: «нет связи» при живом Tor (ревизия 2026-12-18).
#
# Что меняется.
#
# * nginx, /etc/nginx/conf.d/gasapp.conf, блок onion (порт 8444):
#   - второй вход: тот же адрес, порт 8446, `proxy_protocol` — сюда Tor
#     передаёт номер цепочки;
#   - пределы по цепочке — такие же, как у прямого входа по адресу:
#     1200 запросов в минуту, 30 поисков по имени, 6 регистраций,
#     200 соединений;
#   - общий потолок входа выше: 30000 запросов в минуту (было 6000),
#     1500 поисков (было 300), 10000 соединений (было 4000).
#   Прежний вход 8444 остаётся и работает как прежде.
# * Tor, /etc/tor/torrc, сервис API (тот, что ведёт на <адрес>:8444):
#   порт назначения 8444 → 8446 и `HiddenServiceExportCircuitID haproxy`.
#   Ключи и адрес onion не меняются; tor перечитывает настройку (reload)
#   без остановки.
#
# 🔐 Номер цепочки — счётчик Tor на этой машине: о человеке он не говорит
# ничего, в журналы не попадает (они в блоке onion выключены), живёт
# только в памяти пределов nginx.
#
# Порядок без простоя: сначала nginx слушает оба входа (старый — как
# прежде), потом Tor переходит на новый. Сбой на любом шаге — копия
# возвращается. Перед правкой — копии *.before-onion-circuits рядом с
# файлами. Повторный запуск безопасен: уже сделанное пропускается.
#
# Для проверки на копиях (без служб): NGINX_CONF, TORRC, NO_SERVICES=1.

set -euo pipefail

NGINX_CONF="${NGINX_CONF:-/etc/nginx/conf.d/gasapp.conf}"
TORRC="${TORRC:-/etc/tor/torrc}"
TOR_UNIT="${TOR_UNIT:-tor@default}"
NO_SERVICES="${NO_SERVICES:-0}"
NGINX_BACKUP="$NGINX_CONF.before-onion-circuits"
TORRC_BACKUP="$TORRC.before-onion-circuits"

die() { echo "✖ $1" >&2; exit 1; }
say() { echo "• $1"; }

[[ $EUID -eq 0 ]] || die "запустите через sudo: sudo bash $0"
[[ -f "$NGINX_CONF" ]] || die "нет $NGINX_CONF — это точно gasapp-lb?"
[[ -f "$TORRC" ]] || die "нет $TORRC — onion здесь не системный tor? Пришлите: systemctl status $TOR_UNIT"
command -v python3 > /dev/null || die "нет python3"

# Проверка torrc до перечитывания: с ошибкой tor при reload не падает, но
# и сервиса не заводит, а при следующем перезапуске не встанет.
verify_tor() {
    local defaults=/usr/share/tor/tor-service-defaults-torrc
    if [[ -f "$defaults" ]]; then
        tor --defaults-torrc "$defaults" -f "$TORRC" --RunAsDaemon 0 --verify-config
    else
        tor -f "$TORRC" --verify-config
    fi
}

reload_tor() {
    [[ "$NO_SERVICES" == 1 ]] && return 0
    systemctl reload "$TOR_UNIT"
    sleep 3
    [[ "$(systemctl is-active "$TOR_UNIT" 2> /dev/null || true)" == active ]]
}

if [[ "${1:-}" == "--undo" ]]; then
    [[ -f "$TORRC_BACKUP" ]] || die "нет копии $TORRC_BACKUP — возвращать нечего"
    cp -p "$TORRC_BACKUP" "$TORRC"
    verify_tor > /dev/null || die "tor не принимает даже прежнюю настройку — пришлите: journalctl -u $TOR_UNIT -n 30"
    reload_tor || die "$TOR_UNIT не активен после reload — пришлите: journalctl -u $TOR_UNIT -n 30"
    say "Tor снова ведёт на вход 8444 (как до правки). nginx с двумя входами оставлен — он не мешает."
    exit 0
fi

# --- 1. nginx: второй вход и пределы по цепочке ------------------------------

[[ -f "$NGINX_BACKUP" ]] || cp -a "$NGINX_CONF" "$NGINX_BACKUP"
say "копия nginx: $NGINX_BACKUP"

addr="$(python3 - "$NGINX_CONF" <<'PY'
import re
import sys

path = sys.argv[1]
raw = open(path, encoding="utf-8", newline="").read()
nl = "\r\n" if "\r\n" in raw else "\n"
lines = raw.split(nl)

def fail(message):
    print(message, file=sys.stderr)
    print("Файл на сервере отличается от шаблона — ничего не записано.", file=sys.stderr)
    sys.exit(2)

onion = [
    (index, match)
    for index, line in enumerate(lines)
    if (match := re.match(r"^(\s*)listen\s+(\S+):8444\s+ssl(\s+http2)?\s*;\s*$", line))
]
if len(onion) != 1:
    fail(f"строк «listen <адрес>:8444 ssl …;» найдено {len(onion)}, нужна одна")
index, match = onion[0]
indent, addr, http2 = match.group(1), match.group(2), match.group(3) or ""

changes = []
if not any(re.match(rf"^\s*listen\s+{re.escape(addr)}:8446\s", line) for line in lines):
    lines.insert(index + 1, f"{indent}listen {addr}:8446 ssl{http2} proxy_protocol;")
    changes.append(f"вход {addr}:8446 с номером цепочки")

ZONES = [
    "limit_req_zone  $proxy_protocol_addr zone=gasapp_onion_circuit_discovery:10m rate=30r/m;",
    "limit_req_zone  $proxy_protocol_addr zone=gasapp_onion_circuit_general:10m   rate=1200r/m;",
    "limit_req_zone  $proxy_protocol_addr zone=gasapp_onion_circuit_signup:10m    rate=6r/m;",
    "limit_conn_zone $proxy_protocol_addr zone=gasapp_onion_circuit_conn:10m;",
]
if not any("zone=gasapp_onion_circuit_general" in line for line in lines):
    at = next(
        (i for i, line in enumerate(lines)
         if re.match(r"^\s*limit_conn_zone\s+\$server_name\s+zone=gasapp_onion_conn:", line)),
        None,
    )
    if at is None:
        fail("нет строки «limit_conn_zone $server_name zone=gasapp_onion_conn…»")
    lines[at:at] = ["# Пределы onion по цепочке Tor (update-onion-circuits.sh)."] + ZONES
    changes.append("зоны пределов по цепочке")

RATES = {"general": 30000, "discovery": 1500}
for i, line in enumerate(lines):
    zone = re.match(
        r"^(\s*limit_req_zone\s+\$server_name\s+zone=gasapp_onion_(general|discovery):\S+\s+rate=)(\d+)(r/m;.*)$",
        line,
    )
    if zone and int(zone.group(3)) < RATES[zone.group(2)]:
        lines[i] = f"{zone.group(1)}{RATES[zone.group(2)]}{zone.group(4)}"
        changes.append(f"общий потолок {zone.group(2)}: {RATES[zone.group(2)]} в минуту (было {zone.group(3)})")

CIRCUIT_BURST = {"general": 200, "discovery": 40, "signup": 6}
SHARED_BURST = {"general": 1000, "discovery": 300}
out = []
listen = ""
found = {"general": 0, "conn": 0}
i = 0
while i < len(lines):
    line = lines[i]
    if re.match(r"\s*listen\s", line):
        listen = line
    in_onion = ":8444" in listen or ":8446" in listen
    following = lines[i + 1] if i + 1 < len(lines) else ""
    conn = re.match(r"^(\s*)limit_conn\s+gasapp_onion_conn\s+(\d+)\s*;\s*$", line)
    req = re.match(r"^(\s*)limit_req\s+zone=gasapp_onion_(general|discovery|signup)\s+burst=(\d+)\s+nodelay\s*;\s*$", line)
    if in_onion and conn:
        found["conn"] += 1
        have = int(conn.group(2))
        out.append(f"{conn.group(1)}limit_conn gasapp_onion_conn {max(have, 10000)};")
        if have < 10000:
            changes.append(f"соединений на вход: 10000 (было {have})")
        if "gasapp_onion_circuit_conn" not in following:
            out.append(f"{conn.group(1)}limit_conn gasapp_onion_circuit_conn 200;")
    elif in_onion and req:
        kind, have = req.group(2), int(req.group(3))
        if kind == "general":
            found["general"] += 1
        burst = max(have, SHARED_BURST.get(kind, have))
        out.append(f"{req.group(1)}limit_req zone=gasapp_onion_{kind} burst={burst} nodelay;")
        if f"gasapp_onion_circuit_{kind}" not in following:
            out.append(f"{req.group(1)}limit_req zone=gasapp_onion_circuit_{kind} burst={CIRCUIT_BURST[kind]} nodelay;")
            changes.append(f"предел по цепочке: {kind}")
    else:
        out.append(line)
    i += 1

if found["general"] == 0 or found["conn"] != 1:
    fail(f"в блоке onion не нашёл пределов (limit_req general: {found['general']}, limit_conn: {found['conn']})")

open(path, "w", encoding="utf-8", newline="").write(nl.join(out))
for change in dict.fromkeys(changes):
    print(f"  ✔ {change}", file=sys.stderr)
if not changes:
    print("  = nginx: всё уже сделано", file=sys.stderr)
print(addr)
PY
)" || { cp -a "$NGINX_BACKUP" "$NGINX_CONF"; die "nginx не изменён (копия возвращена)"; }

if ! nginx -t; then
    cp -a "$NGINX_BACKUP" "$NGINX_CONF"
    die "nginx -t не прошёл — копия возвращена, nginx не перезагружен"
fi
if [[ "$NO_SERVICES" != 1 ]]; then
    systemctl reload nginx
    sleep 2
    # Через переменную, а не `ss | grep -q`: с pipefail ранний выход grep
    # роняет ss по SIGPIPE, и рабочий вход откатывался бы как «не слушает».
    listening="$(ss -Hltn "( sport = :8446 )")"
    [[ -n "$listening" ]] || {
        cp -a "$NGINX_BACKUP" "$NGINX_CONF"
        systemctl reload nginx
        die "nginx не слушает 8446 после reload — копия возвращена; пришлите: nginx -T | grep -n 8446"
    }
fi
say "nginx слушает $addr:8446 (вход 8444 — как прежде)"

# Монитор сервера считает новый слушающий порт чужим и поднял бы тревогу
# «Слушают лишние порты: 8446/tcp» (`gasapp-monitor.sh`, check_ports).
MONITOR_ENV="${MONITOR_ENV:-/etc/gasapp/monitor.env}"
if [[ -f "$MONITOR_ENV" ]] && ! grep -Eq '^GASAPP_ALLOWED_PORTS=.*[" ]8446[" /]' "$MONITOR_ENV"; then
    sed -i '/^GASAPP_ALLOWED_PORTS=/ s/"$/ 8446"/' "$MONITOR_ENV"
    say "монитор: порт 8446 — свой ($(grep '^GASAPP_ALLOWED_PORTS=' "$MONITOR_ENV"))"
fi

# --- 2. Tor: сервис API — на новый вход, с номером цепочки --------------------

[[ -f "$TORRC_BACKUP" ]] || cp -p "$TORRC" "$TORRC_BACKUP"
say "копия torrc: $TORRC_BACKUP"

service_dir="$(python3 - "$TORRC" "$addr" <<'PY'
import re
import sys

path, addr = sys.argv[1], sys.argv[2]
raw = open(path, encoding="utf-8", newline="").read()
nl = "\r\n" if "\r\n" in raw else "\n"
lines = raw.split(nl)

port = re.compile(rf"^(\s*HiddenServicePort\s+443\s+){re.escape(addr)}:(8444|8446)(\s*)$")
export = re.compile(r"^\s*HiddenServiceExportCircuitID\s")
service_dir = re.compile(r"^\s*HiddenServiceDir\s")

# Блоки: до первого HiddenServiceDir — общее; дальше каждый сервис — от
# своего HiddenServiceDir до следующего (так их читает tor).
blocks = [[]]
for line in lines:
    if service_dir.match(line):
        blocks.append([])
    blocks[-1].append(line)

dirs = []
for block in blocks[1:]:
    at = next((i for i, line in enumerate(block) if port.match(line)), None)
    if at is None:
        continue
    dirs.append(block[0].split(None, 1)[1].strip())
    match = port.match(block[at])
    block[at] = f"{match.group(1)}{addr}:8446{match.group(3)}"
    # Номер цепочки — одной строкой: прежние (где бы ни стояли) убираются,
    # новая — сразу за портом.
    block[:] = [line for line in block if not export.match(line)]
    at = next(i for i, line in enumerate(block) if port.match(line))
    block.insert(at + 1, "HiddenServiceExportCircuitID haproxy")
out = [line for block in blocks for line in block]

if not dirs:
    print(f"в torrc нет «HiddenServicePort 443 {addr}:8444» — сервис API ведёт не сюда; "
          "ничего не записано. Пришлите: sudo grep -E '^HiddenService' " + path, file=sys.stderr)
    sys.exit(2)
if len(dirs) > 1:
    print(f"на {addr}:8444 ведут {len(dirs)} сервиса: {', '.join(dirs)} — переведены все", file=sys.stderr)

open(path, "w", encoding="utf-8", newline="").write(nl.join(out))
print(dirs[0])
PY
)" || { cp -p "$TORRC_BACKUP" "$TORRC"; die "torrc не изменён (копия возвращена)"; }

service_dir="${service_dir%/}"
api_before="$(tr -d '\r\n' < "$service_dir/hostname" 2> /dev/null || true)"

if ! out="$(verify_tor 2>&1)"; then
    cp -p "$TORRC_BACKUP" "$TORRC"
    echo "$out" | tail -n 5 >&2
    die "tor не принял настройку — torrc возвращён как был, tor не трогали"
fi
say "tor --verify-config: настройка верна"

if ! reload_tor; then
    cp -p "$TORRC_BACKUP" "$TORRC"
    [[ "$NO_SERVICES" == 1 ]] || systemctl restart "$TOR_UNIT" || true
    die "$TOR_UNIT не активен после reload — torrc возвращён, tor перезапущен; пришлите: journalctl -u $TOR_UNIT -n 30"
fi

api_after="$(tr -d '\r\n' < "$service_dir/hostname" 2> /dev/null || true)"
[[ "$api_before" == "$api_after" ]] ||
    die "🔴 адрес API в $service_dir сменился ($api_before → $api_after) — ничего не делайте и пришлите вывод"
say "адрес API тот же: ${api_after:-(не прочитан: $service_dir/hostname)}"

if [[ "$NO_SERVICES" == 1 ]]; then
    say "проверка на копиях — службы не трогались"
    exit 0
fi

# --- 3. Проверка: соединения пошли на новый вход ------------------------------

say "жду соединений на новом входе (до 2 минут)…"
for _ in $(seq 1 24); do
    fresh="$(ss -Htn state established "( sport = :8446 )" | wc -l)"
    if [[ "$fresh" -gt 0 ]]; then
        old="$(ss -Htn state established "( sport = :8444 )" | wc -l)"
        say "✔ готово: на новом входе $fresh соединений, на прежнем ещё $old (они доживут и закроются сами)"
        exit 0
    fi
    sleep 5
done
echo "⚠ за 2 минуты на 8446 соединений нет. Если приложение через Tor работает — просто тихо;"
echo "  проверьте позже: ss -Htn state established '( sport = :8446 )' | wc -l"
echo "  Если связи нет — верните прежний вход: sudo bash $0 --undo"

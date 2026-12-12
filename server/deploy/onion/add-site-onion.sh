#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
#
# Включает второй onion-адрес — для сайтов мини-приложений (магазин GAS) —
# и печатает строку для tools/release.conf. Адрес API при этом
# НЕ меняется: скрипт это проверяет.
#
#   sudo sh add-site-onion.sh [контейнер] [SERVER_ONION] [upstream-сайтов] [домен]
#
#   контейнер       — по умолчанию gasapp-onion;
#   SERVER_ONION    — адрес API из tools/release.conf (`….onion:443`):
#                     ключ в томе обязан ему соответствовать;
#   upstream-сайтов — куда onion-адрес сайтов ведёт соединения; по
#                     умолчанию тот же узел, что у API, порт 443 (nginx,
#                     где живёт shop.gasapp.eu);
#   домен           — для строки SITE_ONIONS, по умолчанию shop.gasapp.eu.
#
# Запускать на машине, где работает контейнер, из папки, куда
# скопирован server/deploy/onion (Dockerfile и docker-compose.yml
# версии 1.3.5+ — по ним собирается новый образ).
#
# 🔴 Чем опасно сделать это руками. `docker compose up` из другой папки
# — это другой проект compose и другой, ПУСТОЙ том: ключ API остался бы
# в старом томе, tor завёл бы новый адрес, и все, кто сидит в режиме Tor,
# остались бы без связи (адрес API зашит в каждую сборку). Поэтому
# скрипт:
#   1. переносит ключ API из слоя контейнера в том (save-fast-keys.sh);
#   2. копирует весь том ключей на хост (только root, 0600);
#   3. пересоздаёт контейнер в ТОМ ЖЕ проекте compose и с ТЕМ ЖЕ томом
#      (по имени, найденному у работающего контейнера);
#   4. сверяет адрес API: другой — возвращает копию ключей и
#      перезапускает; не вышло — останавливается с подсказкой.
#
# Повторный запуск безопасен: адрес сайтов уже есть — только печатает.
set -eu

CONTAINER="${1:-gasapp-onion}"
EXPECTED="${2:-}"
SITE_UPSTREAM="${3:-}"
DOMAIN="${4:-shop.gasapp.eu}"

HERE="$(cd "$(dirname "$0")" && pwd)"
KEYS_PATH=/var/lib/tor/gasapp

die() { echo "✖ $1" >&2; exit 1; }
say() { echo "• $1"; }

[ "$(id -u)" -eq 0 ] || die "нужен root: sudo sh $0 …"
[ -f "$HERE/docker-compose.yml" ] && [ -f "$HERE/Dockerfile" ] && [ -f "$HERE/save-fast-keys.sh" ] ||
  die "рядом со скриптом нет docker-compose.yml, Dockerfile или save-fast-keys.sh — скопируйте всю папку server/deploy/onion"
grep -q GASAPP_SITE_UPSTREAM "$HERE/entrypoint.sh" ||
  die "entrypoint.sh рядом старый (без GASAPP_SITE_UPSTREAM) — скопируйте папку из репозитория 1.3.5+"

inspect() { docker inspect --format "$1" "$CONTAINER"; }

docker inspect "$CONTAINER" > /dev/null 2>&1 || die "контейнера $CONTAINER нет"
[ "$(inspect '{{.State.Running}}')" = true ] ||
  die "$CONTAINER не работает: запустите его прежним способом и повторите (ключи читаются из работающего)"

# --- Что за контейнер: проект compose, служба, том ключей, окружение ----

PROJECT="$(inspect '{{index .Config.Labels "com.docker.compose.project"}}')"
SERVICE="$(inspect '{{index .Config.Labels "com.docker.compose.service"}}')"
[ -n "$PROJECT" ] ||
  die "$CONTAINER создан не через docker compose — пересоздавать вслепую нельзя, пришлите вывод: docker inspect $CONTAINER"
[ "$SERVICE" = onion ] ||
  die "служба compose у $CONTAINER — «$SERVICE», а не «onion»: пришлите вывод docker inspect $CONTAINER"

VOLUME="$(inspect '{{range .Mounts}}{{if eq .Destination "'"$KEYS_PATH"'"}}{{.Name}}{{end}}{{end}}')"
VOLUME_TYPE="$(inspect '{{range .Mounts}}{{if eq .Destination "'"$KEYS_PATH"'"}}{{.Type}}{{end}}{{end}}')"
[ -n "$VOLUME" ] && [ "$VOLUME_TYPE" = volume ] ||
  die "в $CONTAINER к $KEYS_PATH не подключён именованный том — пришлите вывод docker inspect $CONTAINER"

env_of() {
  inspect '{{range .Config.Env}}{{println .}}{{end}}' | sed -n "s/^$1=//p" | head -n 1
}
UPSTREAM="$(env_of GASAPP_UPSTREAM)"
ONION_PORT="$(env_of GASAPP_ONION_PORT)"
BRIDGES="$(env_of GASAPP_TOR_BRIDGES)"
CURRENT_SITE="$(env_of GASAPP_SITE_UPSTREAM)"
[ -n "$UPSTREAM" ] || die "у $CONTAINER не задан GASAPP_UPSTREAM — пришлите вывод docker inspect $CONTAINER"
ONION_PORT="${ONION_PORT:-443}"
if [ -z "$SITE_UPSTREAM" ]; then
  SITE_UPSTREAM="${UPSTREAM%:*}:443"
fi

say "проект compose: $PROJECT, том ключей: $VOLUME"
say "API ведёт на $UPSTREAM, сайты поведут на $SITE_UPSTREAM"

# --- Уже включено — только напечатать ----------------------------------

site_in_volume() {
  docker exec "$CONTAINER" sh -c "cat $KEYS_PATH/sites/hostname 2> /dev/null || true" | tr -d '\r\n'
}
if [ -n "$CURRENT_SITE" ]; then
  SITE="$(site_in_volume)"
  if [ -n "$SITE" ]; then
    echo
    echo "✔ адрес для сайтов уже есть: $SITE (ведёт на $CURRENT_SITE)"
    echo
    echo "В tools/release.conf:"
    echo "SITE_ONIONS=$DOMAIN=$SITE:443"
    exit 0
  fi
fi

# --- 1. Ключ API — в томе -----------------------------------------------

sh "$HERE/save-fast-keys.sh" "$CONTAINER" "$EXPECTED"
API="$(docker exec "$CONTAINER" cat "$KEYS_PATH/fast/hostname" | tr -d '\r\n')"
[ -n "$API" ] || die "после переноса в томе нет адреса API — дальше нельзя"

# --- 2. Копия ключей на хост --------------------------------------------

umask 077
BACKUP_DIR=/root/gasapp-onion-backup
mkdir -p "$BACKUP_DIR"
chmod 0700 "$BACKUP_DIR"
BACKUP="$BACKUP_DIR/keys-$(date +%Y%m%d-%H%M%S).tar"
docker cp "$CONTAINER:$KEYS_PATH" - > "$BACKUP"
chmod 0600 "$BACKUP"
tar -tf "$BACKUP" | grep -q 'fast/hs_ed25519_secret_key$' ||
  die "в копии $BACKUP нет секретного ключа API — дальше нельзя"
say "копия ключей: $BACKUP"

# --- 3. Пересоздание в том же проекте и с тем же томом -------------------

OVERRIDE="$(mktemp "$HERE/.override-XXXXXX")"
trap 'rm -f "$OVERRIDE"' EXIT
cat > "$OVERRIDE" <<EOF
# Временный файл add-site-onion.sh: том ключей — тот же, что у работавшего
# контейнера, по имени, из какой бы папки ни запускали compose.
volumes:
  gasapp-onion-keys:
    external: true
    name: $VOLUME
EOF

say "сборка образа и пересоздание $CONTAINER…"
GASAPP_UPSTREAM="$UPSTREAM" \
GASAPP_ONION_PORT="$ONION_PORT" \
GASAPP_SITE_UPSTREAM="$SITE_UPSTREAM" \
GASAPP_TOR_BRIDGES="$BRIDGES" \
  docker compose -p "$PROJECT" -f "$HERE/docker-compose.yml" -f "$OVERRIDE" up -d --build onion

# --- 4. Сверка адресов ----------------------------------------------------

# Печатает адрес из журнала контейнера: $1 — «GasApp onion» или
# «GasApp site onion»; $2 — сколько таких строк пропустить (они от
# прежнего запуска того же контейнера). Ждёт до 3 минут.
wait_line() {
  skip="${2:-0}"
  tries=0
  while [ "$tries" -lt 90 ]; do
    line="$(docker logs "$CONTAINER" 2>&1 | sed -n "s/^$1: //p" | sed -n "$((skip + 1)),\$p" | tail -n 1)"
    if [ -n "$line" ]; then
      echo "${line%:*}"
      return 0
    fi
    tries=$((tries + 1))
    sleep 2
  done
  return 1
}

restore() {
  echo "✖ $1" >&2
  echo "  возвращаю копию ключей $BACKUP и перезапускаю…" >&2
  # Строки прежнего запуска в журнале остаются: ждать новую.
  before="$(docker logs "$CONTAINER" 2>&1 | grep -c '^GasApp onion: ' || true)"
  docker stop "$CONTAINER" > /dev/null
  docker cp - "$CONTAINER:/var/lib/tor/" < "$BACKUP"
  docker start "$CONTAINER" > /dev/null
  back="$(wait_line 'GasApp onion' "$before" || true)"
  if [ "$back" = "$API" ]; then
    echo "  адрес API снова $API — связь у сборок есть. Пришлите вывод скрипта." >&2
  else
    echo "  🔴 адрес API всё ещё «$back», а нужен $API. Ключи — в $BACKUP;" >&2
    echo "  ничего больше не делайте и пришлите вывод скрипта." >&2
  fi
  exit 1
}

NEW_API="$(wait_line 'GasApp onion')" || restore "новый контейнер не напечатал адрес API за 3 минуты"
[ "$NEW_API" = "$API" ] || restore "адрес API сменился: был $API, стал $NEW_API"
say "адрес API тот же: $API"

SITE="$(wait_line 'GasApp site onion')" ||
  die "адрес для сайтов не появился за 3 минуты: docker logs $CONTAINER"

# Копия ещё раз — теперь и с ключом сайтов: его адрес тоже уйдёт в сборку.
FINAL="$BACKUP_DIR/keys-$(date +%Y%m%d-%H%M%S)-with-sites.tar"
docker cp "$CONTAINER:$KEYS_PATH" - > "$FINAL"
chmod 0600 "$FINAL"

echo
echo "✔ адрес для сайтов: $SITE (ведёт на $SITE_UPSTREAM)"
echo "✔ копия ключей обоих адресов: $FINAL"
echo "  🔐 Это секретные ключи: держите копию вне сервера (зашифрованный диск),"
echo "  потеря ключа сайтов — новая сборка с новым адресом."

# Копия для переноса к себе — в домашнюю папку того, кто звал sudo.
if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ]; then
  OWNER_HOME="$(getent passwd "$SUDO_USER" | cut -d: -f6)"
  if [ -n "$OWNER_HOME" ] && [ -d "$OWNER_HOME" ]; then
    install -m 0600 -o "$SUDO_USER" "$FINAL" "$OWNER_HOME/gasapp-onion-keys.tar"
    echo "  Для переноса: ~/gasapp-onion-keys.tar ($SUDO_USER, 0600) — заберите"
    echo "  к себе и сотрите здесь: shred -u ~/gasapp-onion-keys.tar"
  fi
fi
echo
echo "В tools/release.conf:"
echo "SITE_ONIONS=$DOMAIN=$SITE:443"

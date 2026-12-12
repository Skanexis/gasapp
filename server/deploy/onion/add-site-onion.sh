#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
#
# Включает второй onion-адрес — для сайтов мини-приложений (магазин GAS) —
# и печатает строку для tools/release.conf. Адрес API при этом
# НЕ меняется: скрипт это проверяет.
#
#   sudo sh add-site-onion.sh <SERVER_ONION> [домен]
#
#   SERVER_ONION — адрес API из tools/release.conf (`….onion:443`): по нему
#                  скрипт находит ключ API и сверяет, что тот на месте;
#   домен        — для строки SITE_ONIONS, по умолчанию shop.gasapp.eu.
#
# Сам узнаёт, как поднят onion на этой машине:
#
# * Системный tor (`tor@default`, /etc/tor/torrc — так на gasapp-lb,
#   ДЕПЛОЙ-С-НУЛЯ.md шаг 19). В torrc дописывается сервис сайтов в
#   /var/lib/tor/gasapp-sites, tor перечитывает настройку (`reload`, без
#   остановки: API не прерывается). Ключ API лежит на диске и не
#   трогается. Сервис сайтов ведёт на 127.0.0.1:8445 — вход onion nginx
#   магазина (gas.conf.template проекта GAS) — и шлёт туда номер цепочки
#   Tor (HiddenServiceExportCircuitID): лимиты магазина считаются на
#   посетителя, а не на всех пользователей Tor разом.
#
# * Контейнер `gasapp-onion` (server/deploy/onion, РАЗВЁРТЫВАНИЕ.md).
#   Пересоздаётся в ТОМ ЖЕ проекте compose и с ТЕМ ЖЕ томом ключей
#   (`docker compose up` из другой папки — другой, пустой том: tor завёл
#   бы новый адрес API, и все, кто в режиме Tor, остались бы без связи).
#   Запускать из папки, куда скопирован server/deploy/onion 1.3.5+.
#   Сайты ведут на <узел API>:443 (контейнер до 127.0.0.1 хоста не
#   достаёт), лимиты магазина — общие на всех пользователей Tor.
#
# В обоих случаях: копия ключей на хосте (только root, 0600) до и после,
# при сбое — возврат прежнего, и копия для переноса к себе в домашней
# папке того, кто звал sudo. Повторный запуск безопасен: адрес сайтов
# уже есть — только печатает.
#
# Переопределить: CONTAINER (gasapp-onion), SITE_UPSTREAM, TORRC
# (/etc/tor/torrc), TOR_UNIT (tor@default), SITES_DIR
# (/var/lib/tor/gasapp-sites).
set -eu

EXPECTED="${1:-}"
DOMAIN="${2:-shop.gasapp.eu}"
CONTAINER="${CONTAINER:-gasapp-onion}"
TORRC="${TORRC:-/etc/tor/torrc}"
TOR_UNIT="${TOR_UNIT:-tor@default}"
SITES_DIR="${SITES_DIR:-/var/lib/tor/gasapp-sites}"
SITES_DIR="${SITES_DIR%/}"

HERE="$(cd "$(dirname "$0")" && pwd)"
BACKUP_DIR=/root/gasapp-onion-backup

die() { echo "✖ $1" >&2; exit 1; }
say() { echo "• $1"; }

[ "$(id -u)" -eq 0 ] || die "нужен root: sudo sh $0 <SERVER_ONION>"
[ -n "$EXPECTED" ] || die "укажите адрес API: sudo sh $0 <SERVER_ONION из tools/release.conf>"
EXPECTED_HOST="${EXPECTED%:*}"
case "$EXPECTED_HOST" in
  *.onion) ;;
  *) die "$EXPECTED — не onion-адрес" ;;
esac

umask 077
mkdir -p "$BACKUP_DIR"
chmod 0700 "$BACKUP_DIR"

stamp() { date +%Y%m%d-%H%M%S; }

# Строка для сборки.
print_line() {
  echo
  echo "В tools/release.conf:"
  echo "SITE_ONIONS=$DOMAIN=$1:443"
}

# Копия ключей для переноса к себе — в домашнюю папку того, кто звал sudo.
copy_for_owner() {
  echo "✔ копия ключей обоих адресов: $1"
  echo "  🔐 Это секретные ключи: держите копию вне сервера (зашифрованный диск),"
  echo "  потеря ключа сайтов — новая сборка с новым адресом."
  if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ]; then
    owner_home="$(getent passwd "$SUDO_USER" | cut -d: -f6)"
    if [ -n "$owner_home" ] && [ -d "$owner_home" ]; then
      install -m 0600 -o "$SUDO_USER" "$1" "$owner_home/gasapp-onion-keys.tar"
      echo "  Для переноса: ~/gasapp-onion-keys.tar ($SUDO_USER, 0600) — заберите"
      echo "  к себе и сотрите здесь: shred -u ~/gasapp-onion-keys.tar"
    fi
  fi
}

# =========================================================================
# Системный tor
# =========================================================================

system_tor() {
  command -v systemctl > /dev/null || die "нет systemctl"
  [ "$(systemctl is-active "$TOR_UNIT" 2> /dev/null || true)" = active ] ||
    die "$TOR_UNIT не работает — сначала разберитесь с ним: journalctl -u $TOR_UNIT -n 30"

  # Ключ API: каталог сервиса, чей адрес — SERVER_ONION.
  api_dir=""
  for dir in $(sed -n 's/^[[:space:]]*HiddenServiceDir[[:space:]][[:space:]]*//p' "$TORRC"); do
    dir="${dir%/}"
    if [ "$(cat "$dir/hostname" 2> /dev/null | tr -d '\r\n')" = "$EXPECTED_HOST" ]; then
      api_dir="$dir"
    fi
  done
  [ -n "$api_dir" ] ||
    die "ни один HiddenServiceDir в $TORRC не держит $EXPECTED_HOST — пришлите вывод: sudo grep -E '^HiddenService' $TORRC"
  [ "$api_dir" != "$SITES_DIR" ] || die "$SITES_DIR — это каталог API, выберите другой SITES_DIR"
  say "системный tor ($TOR_UNIT), ключ API: $api_dir"

  # Уже включено — только напечатать.
  if grep -Eq "^[[:space:]]*HiddenServiceDir[[:space:]]+$SITES_DIR/?[[:space:]]*\$" "$TORRC"; then
    site="$(cat "$SITES_DIR/hostname" 2> /dev/null | tr -d '\r\n')"
    [ -n "$site" ] ||
      die "в $TORRC уже есть $SITES_DIR, а адреса нет — пришлите: journalctl -u $TOR_UNIT -n 30"
    echo
    echo "✔ адрес для сайтов уже есть: $site"
    print_line "$site"
    exit 0
  fi
  # Ключ сайтов остался от прошлого раза (откат шага): tor возьмёт его,
  # и адрес будет прежним — тем, что уже в сборке.
  kept="$(cat "$SITES_DIR/hostname" 2> /dev/null | tr -d '\r\n')"
  [ -z "$kept" ] || say "ключ сайтов уже лежит в $SITES_DIR — адрес останется прежним: $kept"

  site_upstream="${SITE_UPSTREAM:-127.0.0.1:8445}"
  say "сайты поведут на $site_upstream (вход onion nginx магазина)"

  # Копия: torrc и ключ API.
  backup="$BACKUP_DIR/keys-$(stamp).tar"
  tar -C / -cf "$backup" "${TORRC#/}" "${api_dir#/}"
  chmod 0600 "$backup"
  tar -tf "$backup" | grep -q 'hs_ed25519_secret_key$' ||
    die "в копии $backup нет секретного ключа API — дальше нельзя"
  say "копия torrc и ключа API: $backup"

  previous="$BACKUP_DIR/torrc-$(stamp).before-sites"
  cp -p "$TORRC" "$previous"

  cat >> "$TORRC" << EOF

# GasApp: сайты мини-приложений (магазин GAS) — свой onion-адрес
# (server/deploy/onion/add-site-onion.sh). Номер цепочки Tor уходит в nginx
# заголовком PROXY: лимиты магазина считаются на посетителя.
HiddenServiceDir $SITES_DIR/
HiddenServicePort 443 $site_upstream
HiddenServiceExportCircuitID haproxy
HiddenServiceEnableIntroDoSDefense 1
HiddenServicePoWDefensesEnabled 1
EOF

  # Проверка до перечитывания: с ошибкой в torrc tor при reload не
  # падает, но и сервиса не заводит; при следующем перезапуске — не встанет.
  defaults=/usr/share/tor/tor-service-defaults-torrc
  if [ -f "$defaults" ]; then
    check="tor --defaults-torrc $defaults -f $TORRC --RunAsDaemon 0 --verify-config"
  else
    check="tor -f $TORRC --verify-config"
  fi
  if ! out="$($check 2>&1)"; then
    cp -p "$previous" "$TORRC"
    echo "$out" | tail -n 5 >&2
    die "tor не принял настройку — torrc возвращён как был, tor не трогали"
  fi
  say "tor --verify-config: настройка верна"

  systemctl reload "$TOR_UNIT"

  tries=0
  site=""
  while [ "$tries" -lt 60 ]; do
    site="$(cat "$SITES_DIR/hostname" 2> /dev/null | tr -d '\r\n')"
    [ -n "$site" ] && break
    tries=$((tries + 1))
    sleep 2
  done

  if [ "$(systemctl is-active "$TOR_UNIT" 2> /dev/null || true)" != active ]; then
    cp -p "$previous" "$TORRC"
    systemctl restart "$TOR_UNIT" || true
    die "$TOR_UNIT остановился после reload — torrc возвращён, tor перезапущен; пришлите: journalctl -u $TOR_UNIT -n 30"
  fi
  [ "$(tr -d '\r\n' < "$api_dir/hostname")" = "$EXPECTED_HOST" ] ||
    die "🔴 адрес API в $api_dir больше не $EXPECTED_HOST — ничего не делайте и пришлите вывод (копия: $backup)"
  say "адрес API тот же: $EXPECTED_HOST"
  [ -n "$site" ] ||
    die "адрес для сайтов не появился за 2 минуты — пришлите: journalctl -u $TOR_UNIT -n 30"

  final="$BACKUP_DIR/keys-$(stamp)-with-sites.tar"
  tar -C / -cf "$final" "${TORRC#/}" "${api_dir#/}" "${SITES_DIR#/}"
  chmod 0600 "$final"

  echo
  echo "✔ адрес для сайтов: $site (ведёт на $site_upstream)"
  copy_for_owner "$final"
  print_line "$site"
}

# =========================================================================
# Контейнер gasapp-onion
# =========================================================================

KEYS_PATH=/var/lib/tor/gasapp

inspect() { docker inspect --format "$1" "$CONTAINER"; }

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

container() {
  [ -f "$HERE/docker-compose.yml" ] && [ -f "$HERE/Dockerfile" ] && [ -f "$HERE/save-fast-keys.sh" ] ||
    die "рядом со скриптом нет docker-compose.yml, Dockerfile или save-fast-keys.sh — скопируйте всю папку server/deploy/onion"
  grep -q GASAPP_SITE_UPSTREAM "$HERE/entrypoint.sh" ||
    die "entrypoint.sh рядом старый (без GASAPP_SITE_UPSTREAM) — скопируйте папку из репозитория 1.3.5+"
  [ "$(inspect '{{.State.Running}}')" = true ] ||
    die "$CONTAINER не работает: запустите его прежним способом и повторите (ключи читаются из работающего)"

  project="$(inspect '{{index .Config.Labels "com.docker.compose.project"}}')"
  service="$(inspect '{{index .Config.Labels "com.docker.compose.service"}}')"
  [ -n "$project" ] ||
    die "$CONTAINER создан не через docker compose — пересоздавать вслепую нельзя, пришлите вывод: docker inspect $CONTAINER"
  [ "$service" = onion ] ||
    die "служба compose у $CONTAINER — «$service», а не «onion»: пришлите вывод docker inspect $CONTAINER"

  volume="$(inspect '{{range .Mounts}}{{if eq .Destination "'"$KEYS_PATH"'"}}{{.Name}}{{end}}{{end}}')"
  volume_type="$(inspect '{{range .Mounts}}{{if eq .Destination "'"$KEYS_PATH"'"}}{{.Type}}{{end}}{{end}}')"
  [ -n "$volume" ] && [ "$volume_type" = volume ] ||
    die "в $CONTAINER к $KEYS_PATH не подключён именованный том — пришлите вывод docker inspect $CONTAINER"

  env_of() {
    inspect '{{range .Config.Env}}{{println .}}{{end}}' | sed -n "s/^$1=//p" | head -n 1
  }
  upstream="$(env_of GASAPP_UPSTREAM)"
  onion_port="$(env_of GASAPP_ONION_PORT)"
  bridges="$(env_of GASAPP_TOR_BRIDGES)"
  current_site="$(env_of GASAPP_SITE_UPSTREAM)"
  [ -n "$upstream" ] || die "у $CONTAINER не задан GASAPP_UPSTREAM — пришлите вывод docker inspect $CONTAINER"
  onion_port="${onion_port:-443}"
  site_upstream="${SITE_UPSTREAM:-${upstream%:*}:443}"

  say "контейнер $CONTAINER, проект compose: $project, том ключей: $volume"
  say "API ведёт на $upstream, сайты поведут на $site_upstream"

  # Уже включено — только напечатать.
  if [ -n "$current_site" ]; then
    site="$(docker exec "$CONTAINER" sh -c "cat $KEYS_PATH/sites/hostname 2> /dev/null || true" | tr -d '\r\n')"
    if [ -n "$site" ]; then
      echo
      echo "✔ адрес для сайтов уже есть: $site (ведёт на $current_site)"
      print_line "$site"
      exit 0
    fi
  fi

  # 1. Ключ API — в томе.
  sh "$HERE/save-fast-keys.sh" "$CONTAINER" "$EXPECTED"
  api="$(docker exec "$CONTAINER" cat "$KEYS_PATH/fast/hostname" | tr -d '\r\n')"
  [ -n "$api" ] || die "после переноса в томе нет адреса API — дальше нельзя"

  # 2. Копия ключей на хост.
  backup="$BACKUP_DIR/keys-$(stamp).tar"
  docker cp "$CONTAINER:$KEYS_PATH" - > "$backup"
  chmod 0600 "$backup"
  tar -tf "$backup" | grep -q 'fast/hs_ed25519_secret_key$' ||
    die "в копии $backup нет секретного ключа API — дальше нельзя"
  say "копия ключей: $backup"

  # 3. Пересоздание в том же проекте и с тем же томом.
  override="$(mktemp "$HERE/.override-XXXXXX")"
  trap 'rm -f "$override"' EXIT
  cat > "$override" << EOF
# Временный файл add-site-onion.sh: том ключей — тот же, что у работавшего
# контейнера, по имени, из какой бы папки ни запускали compose.
volumes:
  gasapp-onion-keys:
    external: true
    name: $volume
EOF

  say "сборка образа и пересоздание $CONTAINER…"
  GASAPP_UPSTREAM="$upstream" \
  GASAPP_ONION_PORT="$onion_port" \
  GASAPP_SITE_UPSTREAM="$site_upstream" \
  GASAPP_TOR_BRIDGES="$bridges" \
    docker compose -p "$project" -f "$HERE/docker-compose.yml" -f "$override" up -d --build onion

  # 4. Сверка адресов; адрес API другой — вернуть копию ключей.
  restore() {
    echo "✖ $1" >&2
    echo "  возвращаю копию ключей $backup и перезапускаю…" >&2
    # Строки прежнего запуска в журнале остаются: ждать новую.
    before="$(docker logs "$CONTAINER" 2>&1 | grep -c '^GasApp onion: ' || true)"
    docker stop "$CONTAINER" > /dev/null
    docker cp - "$CONTAINER:/var/lib/tor/" < "$backup"
    docker start "$CONTAINER" > /dev/null
    back="$(wait_line 'GasApp onion' "$before" || true)"
    if [ "$back" = "$api" ]; then
      echo "  адрес API снова $api — связь у сборок есть. Пришлите вывод скрипта." >&2
    else
      echo "  🔴 адрес API всё ещё «$back», а нужен $api. Ключи — в $backup;" >&2
      echo "  ничего больше не делайте и пришлите вывод скрипта." >&2
    fi
    exit 1
  }

  new_api="$(wait_line 'GasApp onion')" || restore "новый контейнер не напечатал адрес API за 3 минуты"
  [ "$new_api" = "$api" ] || restore "адрес API сменился: был $api, стал $new_api"
  say "адрес API тот же: $api"

  site="$(wait_line 'GasApp site onion')" ||
    die "адрес для сайтов не появился за 3 минуты: docker logs $CONTAINER"

  final="$BACKUP_DIR/keys-$(stamp)-with-sites.tar"
  docker cp "$CONTAINER:$KEYS_PATH" - > "$final"
  chmod 0600 "$final"

  echo
  echo "✔ адрес для сайтов: $site (ведёт на $site_upstream)"
  copy_for_owner "$final"
  print_line "$site"
}

# =========================================================================

if command -v docker > /dev/null 2>&1 && docker inspect "$CONTAINER" > /dev/null 2>&1; then
  container
elif [ -f "$TORRC" ] && grep -q '^[[:space:]]*HiddenServiceDir' "$TORRC"; then
  system_tor
else
  die "onion-сервиса не нашёл: нет ни контейнера $CONTAINER, ни HiddenServiceDir в $TORRC"
fi

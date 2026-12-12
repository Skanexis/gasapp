#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
#
# Переносит ключи быстрого onion-сервиса из слоя контейнера в том —
# ДО обновления образа (1.3.5).
#
#   sh server/deploy/onion/save-fast-keys.sh [контейнер] [ожидаемый-адрес]
#
# 🔴 Зачем. До 1.3.5 ключи лежали в /var/lib/tor/gasapp-fast, а том
# монтировался в /var/lib/tor/gasapp — то есть РЯДОМ. Ключи жили только
# в слое контейнера, и любое `docker compose up -d` с новым образом
# сменило бы onion-адрес сервера. Адрес зашит в каждую установленную
# копию приложения (SERVER_ONION), отката на выходной узел у неё нет:
# все, кто сидит в режиме Tor, остались бы без связи до новой версии
# в магазинах.
#
# Скрипт идемпотентный: ключи уже в томе — он только печатает адрес.
# Контейнер не останавливается и не пересоздаётся: это делает шаг
# обновления после него.
set -eu

CONTAINER="${1:-gasapp-onion}"
EXPECTED="${2:-}"

die() { echo "✖ $1" >&2; exit 1; }

docker inspect "$CONTAINER" > /dev/null 2>&1 ||
  die "контейнера $CONTAINER нет: запустите скрипт ДО пересоздания, пока старый работает"

# Том на месте? Без него переносить некуда.
docker exec "$CONTAINER" sh -c 'mkdir -p /var/lib/tor/gasapp' ||
  die "в контейнере нет /var/lib/tor/gasapp (том не смонтирован)"

in_volume=$(docker exec "$CONTAINER" sh -c 'cat /var/lib/tor/gasapp/fast/hostname 2> /dev/null || true' | tr -d '\r\n')
in_layer=$(docker exec "$CONTAINER" sh -c 'cat /var/lib/tor/gasapp-fast/hostname 2> /dev/null || true' | tr -d '\r\n')

if [ -z "$in_volume" ] && [ -z "$in_layer" ]; then
  die "ключей быстрого сервиса нет ни в томе, ни в слое: адрес уже потерян — заведите новый и выпустите сборку с ним"
fi

if [ -n "$in_volume" ]; then
  if [ -n "$in_layer" ] && [ "$in_volume" != "$in_layer" ]; then
    die "в томе адрес $in_volume, а в слое $in_layer — разберитесь, какой из них в сборке (SERVER_ONION), прежде чем обновлять"
  fi
  echo "✔ ключи уже в томе: $in_volume"
else
  docker exec "$CONTAINER" sh -c '
    set -eu
    mkdir -p /var/lib/tor/gasapp/fast
    cp -a /var/lib/tor/gasapp-fast/. /var/lib/tor/gasapp/fast/
    chown -R debian-tor:debian-tor /var/lib/tor/gasapp
    chmod 0700 /var/lib/tor/gasapp/fast'
  moved=$(docker exec "$CONTAINER" cat /var/lib/tor/gasapp/fast/hostname | tr -d '\r\n')
  [ "$moved" = "$in_layer" ] || die "после переноса в томе $moved, а был $in_layer"
  echo "✔ ключи перенесены в том: $moved"
  in_volume="$moved"
fi

if [ -n "$EXPECTED" ]; then
  [ "${EXPECTED%:*}" = "$in_volume" ] ||
    die "в томе $in_volume, а ожидался $EXPECTED (SERVER_ONION из tools/release.conf)"
  echo "✔ адрес совпадает с ожидаемым"
fi

echo
echo "Дальше можно обновлять образ: адрес $in_volume переживёт пересоздание."

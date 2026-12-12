#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
#
# Собирает torrc из окружения и запускает tor.
#
#   GASAPP_UPSTREAM    — куда вести onion-порт: onion-вход балансировщика
#                       (`адрес:8444`, РАЗВЁРТЫВАНИЕ.md), не узел API напрямую
#                       (TLS остаётся сквозным — onion его не заменяет).
#   GASAPP_ONION_PORT  — порт onion-адреса, по умолчанию 443.
#   GASAPP_SITE_UPSTREAM — второй onion-адрес — для сайтов на этом же
#                       балансировщике (магазин GAS, shop.gasapp.eu):
#                       `узел:443`, то есть обычный HTTPS-вход nginx.
#                       Пусто — второго сервиса нет.
#                       Нужен свой адрес, а не адрес API: сайт идёт на 443
#                       nginx со своими сертификатами и своими лимитами,
#                       а onion-вход API (8444) — только для самого API.
#   GASAPP_SITE_ONION_PORT — порт второго адреса, по умолчанию 443.
#
# Onion-сервис — быстрый (single onion service): со стороны сервера один
# узел Tor вместо трёх, путь клиент → сервер — четыре узла вместо шести,
# каждый запрос через Tor заметно быстрее. Скрывать, где стоит сервер,
# незачем: gasapp.eu и так публичен; клиент остаётся анонимным, как прежде.
# Прежний (анонимный, трёхузловой) режим убран (решение владельца,
# 2026-11-26). Ключи — в /var/lib/tor/gasapp/fast, то есть В ТОМЕ: tor
# не переводит каталог анонимного сервиса в этот режим, поэтому адрес
# новый — его вписывают в сборку (GASAPP_SERVER_ONION, gasappServerOnion).
#
# 🔴 До 1.3.5 ключи лежали в /var/lib/tor/gasapp-fast — РЯДОМ с томом,
# в слое контейнера: любое пересоздание контейнера сменило бы
# onion-адрес, а вместе с ним отобрало связь у всех установленных
# копий в режиме Tor (адрес зашит в сборку и не имеет отката на
# выходной узел). Перенос старых ключей — ниже и в
# server/deploy/onion/save-fast-keys.sh (запускать ДО обновления образа).
# Мостов нет: быстрый сервис ходит к узлам Tor напрямую.
#
#   GASAPP_TOR_BRIDGES — больше не поддерживается (см. выше): заданные
#                       мосты — ошибка запуска, а не тихий откат.
#                       «snowflake» — официальные мосты snowflake из
#                       образа (добывать ничего не нужно);
#                       либо строки мостов через «\n», либо файл
#                       /etc/gasapp/bridges.txt (том). Поддерживаются
#                       obfs4, meek_lite, webtunnel (lyrebird) и snowflake.
set -eu

: "${GASAPP_UPSTREAM:?задайте GASAPP_UPSTREAM=узел:порт сервера GasApp}"
ONION_PORT="${GASAPP_ONION_PORT:-443}"

SERVICE_DIR=/var/lib/tor/gasapp/fast
mkdir -p "$SERVICE_DIR"

# Ключи прежнего места (до 1.3.5, слой контейнера) — в том, если
# они ещё там и в томе пусто: адрес не должен смениться.
if [ ! -s "$SERVICE_DIR/hostname" ] && [ -s /var/lib/tor/gasapp-fast/hostname ]; then
  cp -a /var/lib/tor/gasapp-fast/. "$SERVICE_DIR/"
  echo "onion: ключи быстрого сервиса перенесены в том"
fi

if [ -n "${GASAPP_SITE_UPSTREAM:-}" ]; then
  SITE_DIR=/var/lib/tor/gasapp/sites
  SITE_PORT="${GASAPP_SITE_ONION_PORT:-443}"
  mkdir -p "$SITE_DIR"
fi

chown -R debian-tor:debian-tor /var/lib/tor
chmod 0700 "$SERVICE_DIR"
if [ -n "${SITE_DIR:-}" ]; then
  chmod 0700 "$SITE_DIR"
fi

if [ "${GASAPP_TOR_BRIDGES:-}" = snowflake ]; then
  BRIDGES="$(cat /usr/share/gasapp/snowflake-bridges.txt)"
else
  BRIDGES="$(printf '%b' "${GASAPP_TOR_BRIDGES:-}")"
fi
if [ -z "$BRIDGES" ] && [ -s /etc/gasapp/bridges.txt ]; then
  BRIDGES="$(cat /etc/gasapp/bridges.txt)"
fi

if [ -n "$BRIDGES" ]; then
  echo "мосты не поддерживаются: быстрый onion-сервис ходит к узлам Tor напрямую" >&2
  exit 1
fi

{
  echo "# Только onion-сервис: без SOCKS для клиентов и без ретрансляции."
  echo "SocksPort 0"
  echo "DataDirectory /var/lib/tor"
  echo "Log notice stdout"
  echo
  echo "# Быстрый onion-сервис: местоположение сервера не скрывается"
  echo "# (оно публично), клиенты анонимны как прежде."
  echo "HiddenServiceSingleHopMode 1"
  echo "HiddenServiceNonAnonymousMode 1"
  echo "HiddenServiceDir $SERVICE_DIR"
  echo "HiddenServiceVersion 3"
  echo "HiddenServicePort ${ONION_PORT} ${GASAPP_UPSTREAM}"

  # Второй сервис — сайты мини-приложений (магазин GAS): свой
  # адрес и свой ключ, чтобы по нему не ходили в API.
  if [ -n "${SITE_DIR:-}" ]; then
    echo
    echo "HiddenServiceDir $SITE_DIR"
    echo "HiddenServiceVersion 3"
    echo "HiddenServicePort ${SITE_PORT} ${GASAPP_SITE_UPSTREAM}"
  fi

} > /etc/tor/torrc

# Адрес печатается, как только tor его создаст: его вписывают в сборку
# приложения (gasappServerOnion).
( while [ ! -s "$SERVICE_DIR/hostname" ]; do sleep 1; done
  echo "GasApp onion: $(cat "$SERVICE_DIR/hostname"):${ONION_PORT}"
  if [ -n "${SITE_DIR:-}" ]; then
    while [ ! -s "$SITE_DIR/hostname" ]; do sleep 1; done
    # Этот адрес идёт в SITE_ONIONS (tools/release.conf) видом
    # «shop.gasapp.eu=<адрес>:443».
    echo "GasApp site onion: $(cat "$SITE_DIR/hostname"):${SITE_PORT}"
  fi ) &

exec su -s /bin/sh debian-tor -c "tor -f /etc/tor/torrc"

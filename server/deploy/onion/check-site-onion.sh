#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
#
# Проверяет onion-адрес сайтов так, как его открывает телефон: через
# настоящий Tor, TLS и сертификат — на домене, соединение — на onion.
# Печатает код ответа и время трёх запросов подряд: первый строит путь
# к сервису (дескриптор, точка входа, цепочка встречи), следующие идут
# по готовой цепочке — так открывается магазин после прогрева в
# приложении.
#
#   sudo sh check-site-onion.sh <адрес.onion[:443]> [домен]
#
# Запускать на любом сервере с Docker и доступом к сети Tor
# (gasapp-lb подходит). Tor и curl ставятся во временный контейнер,
# который удаляется после проверки; на сервере ничего не остаётся.
set -eu

ONION="${1:?укажите адрес: sh $0 <адрес.onion> [домен]}"
ONION="${ONION%:*}"
DOMAIN="${2:-shop.gasapp.eu}"

case "$ONION" in
  *.onion) ;;
  *) echo "✖ $ONION — не onion-адрес" >&2; exit 1 ;;
esac

if docker run --rm -e ONION="$ONION" -e DOMAIN="$DOMAIN" -e DEBIAN_FRONTEND=noninteractive \
  debian:trixie-slim sh -c '
  set -e
  echo "• ставлю tor и curl во временный контейнер…"
  apt-get update -qq > /dev/null
  apt-get install -y -qq --no-install-recommends tor curl ca-certificates > /dev/null
  tor --SocksPort 9050 --DataDirectory /tmp/tor --Log "notice file /tmp/tor.log" --RunAsDaemon 1 > /dev/null
  echo "• жду подключения к сети Tor…"
  i=0
  until grep -q "Bootstrapped 100%" /tmp/tor.log 2> /dev/null; do
    i=$((i + 1))
    if [ "$i" -ge 180 ]; then
      echo "✖ Tor не подключился за 3 минуты:" >&2
      tail -n 5 /tmp/tor.log >&2
      exit 1
    fi
    sleep 1
  done
  bad=0
  for n in 1 2 3; do
    line=$(curl -s -o /dev/null --max-time 120 -x socks5h://127.0.0.1:9050 \
      --connect-to "$DOMAIN:443:$ONION:443" \
      -w "код %{http_code}; соединение %{time_connect} с, TLS готов %{time_appconnect} с, ответ %{time_total} с" \
      "https://$DOMAIN/") || line="✖ не прошёл (curl $?)"
    echo "запрос $n: $line"
    case "$line" in
      "код 200;"*) ;;
      *) bad=1 ;;
    esac
  done
  exit "$bad"
'; then
  echo
  echo "✅ код 200 у всех трёх. Первый — с постройкой пути к сервису (обычно"
  echo "   5–15 с); второй и третий — по готовой цепочке, около секунды."
else
  echo
  echo "✖ не все запросы получили код 200 — пришлите вывод выше целиком." >&2
  exit 1
fi

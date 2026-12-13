#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# Обычное подключение (не Tor) не отправляло сообщения: анонимные запросы
# приложение ведёт через мост прямого подключения (`gasapp-tor/src/direct.rs`),
# а тот пишет в запросе имя-фронт `api.gasapp.invalid` (или `g7.api.gasapp.invalid`
# с номером группы). TLS выбирает нужный блок по SNI, но запрос nginx разбирает
# по Host — такого имени не знал, отдавал блоку по умолчанию, и на ЛЮБОЙ
# анонимный запрос приходило 404 (проверено 2026-12-13). Через Tor работало:
# у onion-входа блок на своём адресе один и принимает любое имя.
#
# Добавляет имена фронта в server_name публичного блока API. Безопасно: блок
# по-прежнему выбирается только по SNI настоящего имени (чужое SNI —
# ssl_reject_handshake), имена в зоне .invalid нигде не существуют.
#
#   scp …/server/deploy/nginx/update-direct-front.sh gasapp-lb:
#   ssh -t gasapp-lb 'sudo bash ~/update-direct-front.sh'
set -euo pipefail

f=/etc/nginx/conf.d/gasapp.conf
backup="$f.before-direct-front"

[[ $EUID -eq 0 ]] || { echo "Запустите через sudo"; exit 1; }
[[ -f "$f" ]] || { echo "Нет $f — это точно gasapp-lb?"; exit 1; }
[[ -f "$backup" ]] || cp -a "$f" "$backup"
echo "Копия: $backup"

python3 - "$f" <<'PY'
import re
import sys

path = sys.argv[1]
lines = open(path, encoding="utf-8").read().split("\n")
names = "api.gasapp.invalid ~^g[0-9]+\\.api\\.gasapp\\.invalid$"
listen = ""
changed = found = False
out = []
for line in lines:
    if re.match(r"\s*server\s*\{", line):
        listen = ""
    if re.match(r"\s*listen\s", line):
        listen += line
    match = re.match(r"^(\s*)server_name\s+(.+?);\s*$", line)
    # Публичный вход: «listen 443 ssl http2», не блок по умолчанию.
    if match and re.search(r"listen\s+443\s+ssl", listen) and "default_server" not in listen and not found:
        found = True
        if "api.gasapp.invalid" in match.group(2):
            print(f"  = server_name уже с фронтом: {match.group(2)}")
        else:
            line = f"{match.group(1)}server_name {match.group(2)} {names};"
            changed = True
            print(f"  ✔ server_name: {match.group(2)} + {names}")
    out.append(line)

if not found:
    print("Не найден server_name публичного блока (listen 443 ssl) — ничего не записано.")
    sys.exit(2)
if changed:
    open(path, "w", encoding="utf-8").write("\n".join(out))
PY

if ! nginx -t; then
    echo "nginx -t не прошёл — возвращаю копию"
    cp -a "$backup" "$f"
    exit 1
fi
systemctl reload nginx
sleep 1

domain="$(awk '/listen 443 ssl http2/ {p=1} p && /server_name/ {print $2; exit}' "$f")"
ok=1
for host in api.gasapp.invalid g7.api.gasapp.invalid "$domain"; do
    code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 \
        --resolve "$domain:443:127.0.0.1" -H "Host: $host" "https://$domain/v1/kt/heads" || true)"
    echo "  Host: $host → $code"
    [[ "$code" == "200" ]] || ok=0
done
if (( ok )); then
    echo "✔ готово: обычное подключение снова отправляет сообщения"
else
    echo "✖ не все ответы 200 — пришлите вывод. Откат: cp -a $backup $f && systemctl reload nginx"
    exit 1
fi

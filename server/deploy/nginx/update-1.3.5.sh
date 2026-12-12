#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# nginx балансировщика: что изменилось в шаблоне gasapp.conf после 1.3.3.
# Запускается НА gasapp-lb под sudo:
#
#     sudo bash ~/update-1.3.5.sh
#
# Меняется одна настройка, в двух блоках server (прямой вход 443 и
# onion 8444):
#
#   * client_header_timeout 15s → 90s.
#
# Зачем. Приложение держит к узлу заранее открытые потоки Tor («горячие»):
# поток открыт, но запрос по нему ещё не послан. Пока запроса нет, nginx
# считает, что клиент тянет с заголовками, и рвёт соединение по
# client_header_timeout. С 15 секундами горячий поток жил 8 с, и пауза
# в переписке дольше восьми секунд означала новую постройку цепочки —
# те самые «первое сообщение после паузы идёт пять секунд».
#
# 🔐 Чем платим. client_header_timeout — защита от slowloris: соединений,
# которые висят и ничего не присылают. Потолок соединений не меняется
# (limit_conn 4000 на вход), и 90 секунд при нём — это 4000 × ~16 КБ
# буфера ≈ 64 МБ памяти в худшем случае. Приложение открывает не больше
# шести потоков на телефон, то есть потолок — около 650 человек
# одновременно; до него далеко, и он прежний.
#
# Повторный запуск безопасен: уже изменённое пропускается. Перед правкой —
# копия gasapp.conf.before-1.3.5; `nginx -t` не прошёл — копия
# возвращается и nginx не перезагружается.

set -euo pipefail

f=/etc/nginx/conf.d/gasapp.conf
backup="$f.before-1.3.5"

[[ $EUID -eq 0 ]] || { echo "Запустите через sudo"; exit 1; }
[[ -f "$f" ]] || { echo "Нет $f — это точно gasapp-lb?"; exit 1; }

[[ -f "$backup" ]] || cp -a "$f" "$backup"
echo "Копия: $backup"

python3 - "$f" <<'PY'
import re
import sys

path = sys.argv[1]
text = open(path, encoding="utf-8").read()

# client_header_timeout — в двух блоках server: прямой вход (443) и onion
# (8444). Блок узнаётся по последней строке listen перед строкой, как
# в update-1.3.3.sh.
lines = text.split("\n")
out = []
listen = ""
done = {"direct": False, "onion": False}
for line in lines:
    if re.match(r"\s*listen\s", line):
        listen = line
    match = re.match(r"^(\s*)client_header_timeout(\s+)(\d+)s;\s*$", line)
    if match and ("443" in listen or "8444" in listen):
        block = "onion" if "8444" in listen else "direct"
        indent, gap, have = match.group(1), match.group(2), int(match.group(3))
        if have < 90:
            line = f"{indent}client_header_timeout{gap}90s;"
            print(f"  ✔ client_header_timeout {block}: 90 с (было {have})")
        else:
            print(f"  = client_header_timeout {block}: уже {have} с")
        done[block] = True
    out.append(line)
text = "\n".join(out)

missing = [block for block, ok in done.items() if not ok]
if missing:
    print("\nНе найдено: client_header_timeout " + ", ".join(missing))
    print("Файл на сервере отличается от шаблона — ничего не записано.")
    sys.exit(2)

open(path, "w", encoding="utf-8").write(text)
PY

if ! nginx -t; then
    echo "nginx -t не прошёл — возвращаю копию"
    cp -a "$backup" "$f"
    exit 1
fi
systemctl reload nginx
echo "✔ nginx перезагружен с новыми настройками"
grep -nE 'client_header_timeout|keepalive_timeout' "$f"

#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# nginx балансировщика: место для звеньев автоматической копии.
# Запускается НА gasapp-lb под sudo:
#
#     sudo bash ~/update-backups.sh
#
# Добавляется одно место, в двух блоках server (прямой вход 443 и
# onion 8444):
#
#   location ~ "^/v1/backups/[0-9]+$"  — client_max_body_size 34m.
#
# Зачем. Автоматическая копия кладёт на узел звенья до 32 МБ шифротекста
# (PUT /v1/backups/<номер>). Общий предел тела у входа — 4 МБ, и без
# этого места крупное звено отверг бы сам балансировщик (413), а копия
# переписки с фото так и не легла бы на сервер.
#
# 🔐 Чем платим. Запрос анонимный — ячейку открывает секрет из ключа
# восстановления, а не аккаунт, — поэтому узел требует proof-of-work
# загрузки (как у вложений) и держит не больше восьми загрузок сразу.
# Лимиты частоты — общие лимиты входа, как у медиа канала.
#
# Повторный запуск безопасен: уже добавленное пропускается. Перед правкой —
# копия gasapp.conf.before-backups; `nginx -t` не прошёл — копия
# возвращается и nginx не перезагружается.

set -euo pipefail

f=/etc/nginx/conf.d/gasapp.conf
backup="$f.before-backups"

[[ $EUID -eq 0 ]] || { echo "Запустите через sudo"; exit 1; }
[[ -f "$f" ]] || { echo "Нет $f — это точно gasapp-lb?"; exit 1; }

[[ -f "$backup" ]] || cp -a "$f" "$backup"
echo "Копия: $backup"

python3 - "$f" <<'PY'
import re
import sys

path = sys.argv[1]
lines = open(path, encoding="utf-8").read().split("\n")

PLACE = 'location ~ "^/v1/backups/[0-9]+$" {'
# Новое место встаёт перед местом регистрации — оно есть в обоих блоках.
ANCHOR = re.compile(r'^(\s*)location ~ "\^/v1/\(accounts/')


def place(indent, zone, timeout, note):
    body = [
        f"{indent}{PLACE}",
        f"{indent}    limit_req zone={zone} burst=200 nodelay;",
        f"{indent}    limit_req_status 429;",
        f"{indent}    client_max_body_size 34m;",
    ]
    if note:
        body.append(f"{indent}    # {note}")
    body += [
        f"{indent}    client_body_timeout {timeout};",
        f"{indent}    proxy_pass https://gasapp_nodes;",
        f"{indent}}}",
        "",
    ]
    return body


# Блок server узнаётся по строкам listen (как в update-1.3.5.sh): onion —
# 8444, прямой вход — 443. Каждый блок просматривается целиком, чтобы
# знать, есть ли в нём место уже.
blocks = {"direct": {"has": False, "anchor": None}, "onion": {"has": False, "anchor": None}}
listen = ""
for index, line in enumerate(lines):
    if re.match(r"\s*server\s*\{", line):
        listen = ""
    if re.match(r"\s*listen\s", line):
        listen = line
    if "8444" in listen:
        block = "onion"
    elif "443" in listen and "default_server" not in listen:
        block = "direct"
    else:
        continue
    if PLACE in line:
        blocks[block]["has"] = True
    match = ANCHOR.match(line)
    if match and blocks[block]["anchor"] is None:
        blocks[block]["anchor"] = (index, match.group(1))

for name, info in blocks.items():
    if not info["has"] and info["anchor"] is None:
        print(f"\nНе найдено место регистрации в блоке {name}.")
        print("Файл на сервере отличается от шаблона — ничего не записано.")
        sys.exit(2)

zones = {
    "direct": ("gasapp_general", "120s", None),
    "onion": ("gasapp_onion_general", "300s", "Через Tor тридцать мегабайт идут дольше."),
}
# С конца файла, чтобы номера строк выше не сдвигались.
pending = sorted(
    ((info["anchor"][0], name, info["anchor"][1]) for name, info in blocks.items() if not info["has"]),
    reverse=True,
)
for index, name, indent in pending:
    zone, timeout, note = zones[name]
    lines[index:index] = place(indent, zone, timeout, note)
    print(f"  ✔ /v1/backups/ {name}: тело до 34 МБ")
for name, info in blocks.items():
    if info["has"]:
        print(f"  = /v1/backups/ {name}: уже есть")

open(path, "w", encoding="utf-8").write("\n".join(lines))
PY

if ! nginx -t; then
    echo "nginx -t не прошёл — возвращаю копию"
    cp -a "$backup" "$f"
    exit 1
fi
systemctl reload nginx
echo "✔ nginx перезагружен с новыми настройками"
grep -nE 'v1/backups|client_max_body_size' "$f"

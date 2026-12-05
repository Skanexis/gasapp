#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# nginx балансировщика: всё, что изменилось в шаблоне gasapp.conf после 1.3.
# Запускается НА gasapp-lb под sudo:
#
#     sudo bash ~/update-1.3.3.sh
#
# Живой /etc/nginx/conf.d/gasapp.conf собран из шаблона (prepare-bundle.sh
# подставил домен и адреса), поэтому файл не заменяется целиком — меняются
# только эти строки:
#
#   * лимиты: discovery 30/мин, burst 40 nodelay (было 20/мин, burst 5 с
#     очередью — 3-е и 4-е сообщение подряд ждали по 3, 6, 9 с); общий
#     1200/мин, burst 200; onion discovery — burst 100 nodelay;
#   * keepalive_timeout: прямой вход 180 с, onion 300 с (было 60) — пауза в
#     переписке не стоит нового TLS;
#   * ssl_buffer_size 4k — первый байт ответа API сразу.
#
# Повторный запуск безопасен: уже изменённое пропускается. Перед правкой —
# копия gasapp.conf.before-1.3.3; `nginx -t` не прошёл — копия возвращается
# и nginx не перезагружается.

set -euo pipefail

f=/etc/nginx/conf.d/gasapp.conf
backup="$f.before-1.3.3"

[[ $EUID -eq 0 ]] || { echo "Запустите через sudo"; exit 1; }
[[ -f "$f" ]] || { echo "Нет $f — это точно gasapp-lb?"; exit 1; }

[[ -f "$backup" ]] || cp -a "$f" "$backup"
echo "Копия: $backup"

python3 - "$f" <<'PY'
import re
import sys

path = sys.argv[1]
text = open(path, encoding="utf-8").read()
problems = []


def limit(pattern, replacement, already, what):
    """Меняет строку лимита; уже новая — пропускает; нет ни той ни другой — проблема."""
    global text
    if re.search(already, text, flags=re.M):
        print(f"  = {what}: уже")
        return
    new, count = re.subn(pattern, replacement, text, flags=re.M)
    if count == 0:
        problems.append(what)
        print(f"  ✘ {what}: строка не найдена")
        return
    text = new
    print(f"  ✔ {what} ({count})")


limit(r"(zone=gasapp_discovery:10m\s+)rate=20r/m;", r"\1rate=30r/m;",
      r"zone=gasapp_discovery:10m\s+rate=30r/m;", "discovery 30/мин")
limit(r"(zone=gasapp_general:10m\s+)rate=600r/m;", r"\1rate=1200r/m;",
      r"zone=gasapp_general:10m\s+rate=1200r/m;", "общий 1200/мин")
limit(r"limit_req zone=gasapp_discovery burst=5;", "limit_req zone=gasapp_discovery burst=40 nodelay;",
      r"limit_req zone=gasapp_discovery burst=40 nodelay;", "discovery burst 40 nodelay")
limit(r"limit_req zone=gasapp_onion_discovery burst=50;", "limit_req zone=gasapp_onion_discovery burst=100 nodelay;",
      r"limit_req zone=gasapp_onion_discovery burst=100 nodelay;", "onion discovery burst 100 nodelay")

general_old = len(re.findall(r"limit_req zone=gasapp_general burst=100 nodelay;", text))
general_new = len(re.findall(r"limit_req zone=gasapp_general burst=200 nodelay;", text))
if general_old:
    text = text.replace("limit_req zone=gasapp_general burst=100 nodelay;",
                        "limit_req zone=gasapp_general burst=200 nodelay;")
    print(f"  ✔ общий burst 200 ({general_old})")
elif general_new:
    print("  = общий burst 200: уже")
else:
    problems.append("общий burst")
    print("  ✘ общий burst: строка не найдена")

# keepalive и ssl_buffer_size — в двух блоках server: прямой вход (443) и
# onion (8444). Блок узнаётся по последней строке listen перед строкой.
lines = text.split("\n")
out = []
listen = ""
done = {"direct": False, "onion": False}
for index, line in enumerate(lines):
    if re.match(r"\s*listen\s", line):
        listen = line
    match = re.match(r"^(\s*)keepalive_timeout(\s+)(\d+)s;\s*$", line)
    if match and ("443" in listen or "8444" in listen):
        onion = "8444" in listen
        want = 300 if onion else 180
        block = "onion" if onion else "direct"
        indent, gap, have = match.group(1), match.group(2), int(match.group(3))
        if have == 60:
            line = f"{indent}keepalive_timeout{gap}{want}s;"
            print(f"  ✔ keepalive {block}: {want} с")
        else:
            print(f"  = keepalive {block}: уже {have} с")
        out.append(line)
        # ssl_buffer_size — сразу за keepalive, если в блоке его ещё нет.
        rest = "\n".join(lines[index + 1:])
        block_rest = rest.split("\nserver {", 1)[0]
        if "ssl_buffer_size" not in block_rest:
            out.append(f"{indent}ssl_buffer_size       4k;")
            print(f"  ✔ ssl_buffer_size {block}: 4k")
        else:
            print(f"  = ssl_buffer_size {block}: уже")
        done[block] = True
        continue
    out.append(line)
text = "\n".join(out)
for block, ok in done.items():
    if not ok:
        problems.append(f"keepalive {block}")
        print(f"  ✘ keepalive {block}: блок не найден")

if problems:
    print("\nНе изменено: " + ", ".join(problems))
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
grep -nE 'limit_req(_zone)? |keepalive_timeout|ssl_buffer_size' "$f"

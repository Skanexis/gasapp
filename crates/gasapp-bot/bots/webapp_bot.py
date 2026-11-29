# SPDX-License-Identifier: Apache-2.0
"""Бот с мини-приложением: сайт внутри GasApp.

    python webapp_bot.py ./mybot https://shop.example.org

На любое сообщение бот отвечает кнопкой «Открыть магазин». Страница по
адресу из второго аргумента получает `window.GasApp.WebApp` (см. PAGE
ниже — её можно положить на свой сайт как есть) и:

* отдаёт `initData` своему серверу, а тот спрашивает движок
  `verifyWebAppData` — кто открыл, без сервера GasApp;
* по кнопке «Заказать» вызывает `sendData`, и бот получает событие
  `web_app_data`.

Здесь проверка показана прямо в боте: страница отправляет `initData`
вместе с заказом. На настоящем сайте проверяйте `initData` на своём
сервере до того, как показать человеку его данные.
"""

import json
import sys

from gasapp import Bot, BotError

# Страница мини-приложения — пример для своего сайта.
PAGE = """<!doctype html>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>
  body { margin: 0; font: 16px system-ui; padding: 24px;
         background: var(--bg); color: var(--fg); }
  button { width: 100%; padding: 14px; border: 0; border-radius: 12px;
           font: 600 16px system-ui; background: var(--btn); color: var(--btn-fg); }
</style>
<h2>Магазин</h2>
<p id="who"></p>
<button id="order">Заказать кофе</button>
<script>
  const app = window.GasApp.WebApp;
  const t = app.themeParams;
  document.body.style.setProperty('--bg', t.bg_color);
  document.body.style.setProperty('--fg', t.text_color);
  document.body.style.setProperty('--btn', t.button_color);
  document.body.style.setProperty('--btn-fg', t.button_text_color);
  // Только для приветствия: верить имени можно лишь после проверки.
  document.getElementById('who').textContent = 'Привет, @' + app.initDataUnsafe.user;
  document.getElementById('order').onclick = () => {
    app.HapticFeedback.impactOccurred('medium');
    app.sendData(JSON.stringify({ item: 'coffee', init_data: app.initData }));
  };
  app.ready();
</script>
"""


def offer(bot, who, url):
    bot.call(
        "sendMessage",
        to=who,
        text="Магазин — прямо в GasApp.",
        buttons=[[{"text": "Открыть магазин", "web_app": url}]],
    )


def main():
    bot = Bot(sys.argv[1])
    url = sys.argv[2]
    origin = "/".join(url.split("/")[:3])

    for event in bot.events():
        who = event.get("from")
        if not who:
            continue

        try:
            if event["event"] == "message":
                offer(bot, who, url)
            elif event["event"] == "web_app_data":
                order = json.loads(event["data"])
                # 🔐 Кто открыл — по подписи ключом человека.
                user = bot.call("verifyWebAppData", init_data=order["init_data"], origin=origin)
                bot.call("sendMessage", to=who,
                         text=f"Заказ принят: {order['item']} для @{user['username']}.")
        except BotError as error:
            if error.code == "peer_unconfirmed":
                bot.call("trustContact", username=who)
                offer(bot, who, url)
            else:
                print("не вышло:", error.code, file=sys.stderr)
        except (ValueError, KeyError):
            print("негодные данные мини-приложения", file=sys.stderr)


if __name__ == "__main__":
    main()

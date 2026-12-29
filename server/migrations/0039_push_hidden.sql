-- SPDX-License-Identifier: AGPL-3.0-only
--
-- 0039: скрытый пуш — уведомления выключены в GasApp, а приложение смахнуто
-- (2026-12-30).
--
-- ⚡ Тихий пуш (0038) смахнутое приложение не будит: iOS его просто не
-- доставляет. Будит она расширение уведомлений — но только ради пуша,
-- который собирается показать. `apns-hidden` и `apns-sandbox-hidden` — такой
-- пуш: расширение забирает конверты, не расшифровывая, и убирает уведомление
-- до показа. Собеседник видит вторую галочку, человек — ничего.
--
-- Убирать уведомление Apple разрешает не всем: на это нужно право
-- `com.apple.developer.usernotifications.filtering`, его выдают по заявке.
-- Приложение называет такой токен, только если собрано с этим правом;
-- до тех пор здесь остаётся `apns-quiet`.
--
-- 🔐 Apple видит то же, что и раньше: устройству что-то пришло, и когда.

ALTER TABLE push_tokens DROP CONSTRAINT push_provider_known;
ALTER TABLE push_tokens ADD CONSTRAINT push_provider_known
    CHECK (provider IN ('fcm', 'apns', 'apns-sandbox', 'apns-quiet', 'apns-sandbox-quiet',
                        'apns-hidden', 'apns-sandbox-hidden', 'unified'));

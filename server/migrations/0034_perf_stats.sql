-- SPDX-License-Identifier: AGPL-3.0-only
--
-- 0034: замеры скорости приложений — мониторинг, пока скорость доводится
-- (решение владельца, 2026-12-05).
--
-- Приложение раз в несколько минут присылает анонимную сводку
-- (`POST /v1/perf`): платформа, версия, маршрут сети (Tor, напрямую, свой
-- прокси) и длительности этапов — сетевых запросов по словарю API,
-- ожидания замка ядра, отправки и приёма. Узел не хранит её как есть: он
-- складывает длительности в почасовую гистограмму, и админ-центр
-- показывает по ней медиану, 90-й перцентиль и максимум.
--
-- 🔐 Ни аккаунта, ни устройства, ни адреса: строка — час, платформа,
-- версия, маршрут, этап и счётчики. Отличить по ней одного человека от
-- другого нельзя. Хранится 60 дней (`retention`).

CREATE TABLE perf_stats (
    hour      TIMESTAMPTZ NOT NULL,
    platform  TEXT        NOT NULL CHECK (platform IN ('ios', 'android', 'other')),
    app       TEXT        NOT NULL CHECK (app ~ '^[0-9.]{0,16}$'),
    route     TEXT        NOT NULL CHECK (route IN ('direct', 'tor', 'proxy')),
    stage     TEXT        NOT NULL CHECK (length(stage) BETWEEN 1 AND 96),
    samples   BIGINT      NOT NULL,
    total_ms  BIGINT      NOT NULL,
    max_ms    INTEGER     NOT NULL,
    -- Сколько замеров попало в каждую корзину (`gasapp_server_db::perf::BUCKETS_MS`).
    buckets   BIGINT[]    NOT NULL,
    PRIMARY KEY (hour, platform, app, route, stage)
);

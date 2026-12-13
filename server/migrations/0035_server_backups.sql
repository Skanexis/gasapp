-- SPDX-License-Identifier: AGPL-3.0-only
--
-- 0035: автоматические резервные копии на нашем сервере (решение
-- владельца, 2026-12-13).
--
-- Человек вводит recovery key один раз, и приложение само раз в сутки
-- кладёт сюда очередное звено цепочки копий (`gasapp-backup`): полный
-- снимок, затем инкременты. На новом телефоне достаточно ввести тот же
-- ключ — звенья скачиваются отсюда.
--
-- 🔐 Что сервер здесь хранит и чего не знает
--
-- Хранит: адрес ячейки, номера звеньев, шифроблобы и день последней
-- записи. Не знает: чья это копия. Ни аккаунта, ни устройства, ни
-- адреса: ячейку называет SHA-256 от секрета, выведенного из recovery
-- key (`gasapp_backup::server`), а загрузка анонимна — право на место
-- доказывает proof-of-work, как у вложений. Секрет приходит заголовком
-- каждого запроса и нигде не сохраняется: из дампа базы ни прочитать
-- ячейку, ни записать в неё нельзя.
--
-- Содержимое зашифровано ключом, выведенным из того же recovery key
-- через Argon2id, — у сервера его нет.
--
-- Время огрублено до дня: час и минута ежедневной записи говорили бы,
-- когда человек обычно открывает приложение.

CREATE TABLE backup_slots (
    -- SHA-256 секрета ячейки.
    slot_id    BYTEA PRIMARY KEY CHECK (octet_length(slot_id) = 32),
    -- Когда в ячейку последний раз писали или читали. Ячейка, которой
    -- не касались год, удаляется (`retention`): столько же живёт и
    -- аккаунт, не появлявшийся в сети.
    touched_on DATE  NOT NULL DEFAULT CURRENT_DATE
);

CREATE INDEX backup_slots_by_touch ON backup_slots (touched_on);

CREATE TABLE backup_links (
    slot_id    BYTEA   NOT NULL REFERENCES backup_slots (slot_id) ON DELETE CASCADE,
    -- 0 — полный снимок, дальше инкременты подряд. Предел — длина
    -- цепочки формата (`gasapp_backup::MAX_CHAIN_LEN`).
    generation INTEGER NOT NULL CHECK (generation BETWEEN 0 AND 127),
    -- Шифроблоб звена: до 32 МиБ (`gasapp_server_db::backups`).
    payload    BYTEA   NOT NULL CHECK (octet_length(payload) BETWEEN 1 AND 33554432),
    PRIMARY KEY (slot_id, generation)
);

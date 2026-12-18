// SPDX-License-Identifier: Apache-2.0

//! Очередь отправки.
//!
//! Своё текстовое сообщение записывается в переписку сразу, со статусом
//! «отправляется», — без сети и без замка ядра. Доставляет его потом
//! обработчик очереди (`gasapp-core`, `Client::flush_outbox`), по порядку
//! написания. Отдельной таблицы нет: очередь — это свои сообщения
//! «отправляется» без вложения. Так сообщение не может оказаться в
//! очереди, но не в переписке, или наоборот.

use gasapp_types::{ChatId, MessageId, Result, Timestamp};
use rusqlite::params;

use crate::{storage_error, uuid_from_slice, MessageStatus, Storage};

/// Сообщение в очереди отправки.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueuedMessage {
    /// Идентификатор: уходит внутри сообщения, по нему собеседник найдёт
    /// его при правке, удалении и квитанции.
    pub id: MessageId,
    /// Переписка.
    pub chat_id: ChatId,
    /// Текст.
    pub text: String,
    /// На какое сообщение отвечает.
    pub reply_to: Option<MessageId>,
    /// Когда написано.
    pub timestamp: Timestamp,
}

impl Storage {
    /// «Не отправлено» → снова в очередь, с новым временем: правило пяти
    /// минут (`fail_stale_sends`) считает от него, и сообщение встаёт
    /// в конец переписки — туда, где оно теперь и уйдёт. Только свой
    /// текст: загрузку вложения повторяет платформа.
    ///
    /// Вместе с ним в очередь встают все не ушедшие тексты той же
    /// переписки — **в прежнем порядке**, по миллисекунде друг за другом.
    /// 🔴 Прежде вставало одно нажатое, с временем нажатия: четыре
    /// застрявших сообщения, повторённые снизу вверх, уходили и стояли
    /// задом наперёд (запись экрана 2026-12-18), а неповторённые висели.
    ///
    /// Возвращает, поставлено ли нажатое.
    ///
    /// # Errors
    ///
    /// [`gasapp_types::GasAppError::Storage`] — запись не удалась.
    pub fn requeue_failed(&self, id: &MessageId, now: Timestamp) -> Result<bool> {
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| gasapp_types::GasAppError::Storage)?;
        let transaction = connection.transaction().map_err(storage_error)?;
        let failed: Vec<Vec<u8>> = {
            let mut statement = transaction
                .prepare(
                    "SELECT m.message_id FROM messages AS m
                      WHERE m.chat_id = (SELECT chat_id FROM messages WHERE message_id = ?)
                        AND m.status = ? AND m.sender_id != m.chat_id
                        AND NOT EXISTS (SELECT 1 FROM attachments AS a WHERE a.message_id = m.message_id)
                      ORDER BY m.timestamp, m.rowid",
                )
                .map_err(storage_error)?;
            let rows = statement
                .query_map(
                    params![id.as_bytes(), MessageStatus::Failed.as_u8()],
                    |row| row.get::<_, Vec<u8>>(0),
                )
                .map_err(storage_error)?;
            rows.collect::<std::result::Result<_, _>>()
                .map_err(storage_error)?
        };
        if !failed.iter().any(|found| found.as_slice() == id.as_bytes()) {
            return Ok(false);
        }
        for (step, message) in (0_i64..).zip(&failed) {
            let at = now.as_millis().saturating_add(step);
            transaction
                .execute(
                    "UPDATE messages SET status = ?, timestamp = ?, updated_at = ?
                      WHERE message_id = ? AND status = ?",
                    params![
                        MessageStatus::Pending.as_u8(),
                        at,
                        at,
                        message,
                        MessageStatus::Failed.as_u8()
                    ],
                )
                .map_err(storage_error)?;
        }
        transaction.commit().map_err(storage_error)?;
        Ok(true)
    }

    /// Переписка, в которой лежит сообщение.
    ///
    /// # Errors
    ///
    /// [`gasapp_types::GasAppError::Storage`] — чтение не удалось.
    pub fn message_chat(&self, id: &MessageId) -> Result<Option<ChatId>> {
        use rusqlite::OptionalExtension as _;
        let connection = self
            .connection
            .lock()
            .map_err(|_| gasapp_types::GasAppError::Storage)?;
        let chat = connection
            .query_row(
                "SELECT chat_id FROM messages WHERE message_id = ?",
                params![id.as_bytes()],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()
            .map_err(storage_error)?;
        chat.map(|bytes| uuid_from_slice(&bytes).map(ChatId::from_uuid))
            .transpose()
    }

    /// Очередь отправки: свои текстовые «отправляется», старые первыми.
    ///
    /// Вложения не входят: у них своя загрузка, и повторяет её человек.
    ///
    /// # Errors
    ///
    /// [`gasapp_types::GasAppError::Storage`] — чтение не удалось.
    pub fn queued_outgoing(&self, limit: u32) -> Result<Vec<QueuedMessage>> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| gasapp_types::GasAppError::Storage)?;
        let mut statement = connection
            .prepare_cached(
                "SELECT m.message_id, m.chat_id, m.content, r.reply_to, m.timestamp
                   FROM messages AS m
                   LEFT JOIN message_replies AS r ON r.message_id = m.message_id
                  WHERE m.status = ? AND m.sender_id != m.chat_id
                    AND NOT EXISTS (SELECT 1 FROM attachments AS a WHERE a.message_id = m.message_id)
                  ORDER BY m.timestamp, m.created_at
                  LIMIT ?",
            )
            .map_err(storage_error)?;
        let rows = statement
            .query_map(params![MessageStatus::Pending.as_u8(), limit], |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, Option<Vec<u8>>>(3)?,
                    row.get::<_, i64>(4)?,
                ))
            })
            .map_err(storage_error)?;

        let mut queue = Vec::new();
        for row in rows {
            let (id, chat, content, reply, timestamp) = row.map_err(storage_error)?;
            queue.push(QueuedMessage {
                id: MessageId::from_uuid(uuid_from_slice(&id)?),
                chat_id: ChatId::from_uuid(uuid_from_slice(&chat)?),
                text: String::from_utf8_lossy(&content).into_owned(),
                reply_to: reply
                    .map(|bytes| uuid_from_slice(&bytes).map(MessageId::from_uuid))
                    .transpose()?,
                timestamp: Timestamp::from_millis(timestamp),
            });
        }
        Ok(queue)
    }
}

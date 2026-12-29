// SPDX-License-Identifier: Apache-2.0

//! Реакции на сообщения и ответы (цитаты).
//!
//! Реакция — одна от каждой стороны на сообщение: новая заменяет прежнюю,
//! пустая снимает. Ответ — ссылка сообщения на то, на которое оно отвечает.

use gasapp_types::{ChatId, GasAppError, MessageId, Result, Timestamp};
use rusqlite::{params, OptionalExtension as _};

use crate::{storage_error, uuid_from_slice, Storage};

/// Реакция в переписке.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredReaction {
    /// Сообщение, на которое реакция.
    pub message_id: MessageId,
    /// Своя ли.
    pub mine: bool,
    /// Эмодзи.
    pub emoji: String,
}

impl Storage {
    /// Ставит реакцию (`None` — снимает).
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — запись не удалась.
    pub fn set_reaction(
        &self,
        message_id: &MessageId,
        mine: bool,
        emoji: Option<&str>,
        now: Timestamp,
    ) -> Result<()> {
        let connection = self.connection.lock().map_err(|_| GasAppError::Storage)?;
        match emoji {
            Some(emoji) => connection.execute(
                "INSERT OR REPLACE INTO message_reactions (message_id, mine, emoji, updated_at)
                 VALUES (?, ?, ?, ?)",
                params![
                    message_id.as_bytes(),
                    i64::from(mine),
                    emoji,
                    now.as_millis()
                ],
            ),
            None => connection.execute(
                "DELETE FROM message_reactions WHERE message_id = ? AND mine = ?",
                params![message_id.as_bytes(), i64::from(mine)],
            ),
        }
        .map_err(storage_error)?;
        Ok(())
    }

    /// Реакции на сообщения чата — одним запросом.
    ///
    /// `since` — время самого старого сообщения на экране: у прежних читать
    /// незачем. Прежде на каждое новое сообщение перечитывалось реакции
    /// всей переписки, и длинный чат открывался и обновлялся тем дольше, чем
    /// он длиннее. `CROSS JOIN` — порядок обхода: сначала сообщения окна (по
    /// индексу), потом реакции к ним; сам `SQLite` мог начать с другой таблицы.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — чтение не удалось.
    pub fn reactions_in_chat(
        &self,
        chat_id: &ChatId,
        since: Timestamp,
    ) -> Result<Vec<StoredReaction>> {
        let connection = self.connection.lock().map_err(|_| GasAppError::Storage)?;
        let mut statement = connection
            .prepare_cached(
                "SELECT r.message_id, r.mine, r.emoji FROM messages m
                  CROSS JOIN message_reactions r ON r.message_id = m.message_id
                  WHERE m.chat_id = ? AND m.timestamp >= ?
                  ORDER BY r.updated_at",
            )
            .map_err(storage_error)?;
        let rows = statement
            .query_map(params![chat_id.as_bytes(), since.as_millis()], |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })
            .map_err(storage_error)?;
        let mut reactions = Vec::new();
        for row in rows {
            let (id, mine, emoji) = row.map_err(storage_error)?;
            reactions.push(StoredReaction {
                message_id: MessageId::from_uuid(uuid_from_slice(&id)?),
                mine: mine != 0,
                emoji,
            });
        }
        Ok(reactions)
    }

    /// Текст сообщения — для пересылки.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — чтение не удалось.
    pub fn message_text(&self, message_id: &MessageId) -> Result<Option<String>> {
        let connection = self.connection.lock().map_err(|_| GasAppError::Storage)?;
        connection
            .query_row(
                "SELECT content FROM messages WHERE message_id = ?",
                params![message_id.as_bytes()],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()
            .map(|content| content.map(|bytes| String::from_utf8_lossy(&bytes).into_owned()))
            .map_err(storage_error)
    }

    /// Запоминает, на какое сообщение отвечает это.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — запись не удалась.
    pub fn set_reply(&self, message_id: &MessageId, reply_to: &MessageId) -> Result<()> {
        let connection = self.connection.lock().map_err(|_| GasAppError::Storage)?;
        connection
            .execute(
                "INSERT OR IGNORE INTO message_replies (message_id, reply_to) VALUES (?, ?)",
                params![message_id.as_bytes(), reply_to.as_bytes()],
            )
            .map_err(storage_error)?;
        Ok(())
    }

    /// Ответы в чате, начиная с `since`: сообщение → то, на которое оно
    /// отвечает (окно — как у [`Storage::reactions_in_chat`]).
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — чтение не удалось.
    pub fn replies_in_chat(
        &self,
        chat_id: &ChatId,
        since: Timestamp,
    ) -> Result<Vec<(MessageId, MessageId)>> {
        let connection = self.connection.lock().map_err(|_| GasAppError::Storage)?;
        let mut statement = connection
            .prepare_cached(
                "SELECT r.message_id, r.reply_to FROM messages m
                  CROSS JOIN message_replies r ON r.message_id = m.message_id
                  WHERE m.chat_id = ? AND m.timestamp >= ?",
            )
            .map_err(storage_error)?;
        let rows = statement
            .query_map(params![chat_id.as_bytes(), since.as_millis()], |row| {
                Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
            })
            .map_err(storage_error)?;
        let mut replies = Vec::new();
        for row in rows {
            let (id, to) = row.map_err(storage_error)?;
            replies.push((
                MessageId::from_uuid(uuid_from_slice(&id)?),
                MessageId::from_uuid(uuid_from_slice(&to)?),
            ));
        }
        Ok(replies)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{MessageStatus, StoredMessage};
    use gasapp_types::{AccountId, Ciphertext};

    fn open_temp() -> (Storage, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("каталог");
        let path = dir.path().join("reactions.db");
        let storage = Storage::new(path.to_str().expect("путь"), &[7u8; 32]).expect("база");
        (storage, dir)
    }

    const START: Timestamp = Timestamp::from_millis(0);

    fn message(storage: &Storage, chat: ChatId) -> MessageId {
        message_at(storage, chat, 1)
    }

    fn message_at(storage: &Storage, chat: ChatId, at: i64) -> MessageId {
        let id = MessageId::generate();
        storage
            .save_message(&StoredMessage {
                id,
                chat_id: chat,
                sender_id: AccountId::generate(),
                timestamp: Timestamp::from_millis(at),
                content: Ciphertext::new(vec![1]),
                status: MessageStatus::Sent,
                message_type: 0,
                expires_at: None,
            })
            .unwrap();
        id
    }

    /// Экран читает хвост переписки: реакции и ответы старше него не
    /// перечитываются, а самое старое сообщение окна — ещё в нём.
    #[test]
    fn only_the_visible_window_is_read() {
        let (storage, _dir) = open_temp();
        let chat = ChatId::generate();
        let now = Timestamp::from_millis(9);
        let ids: Vec<MessageId> = (1..=4).map(|at| message_at(&storage, chat, at)).collect();
        for id in &ids {
            storage.set_reaction(id, true, Some("👍"), now).unwrap();
            storage.set_reply(id, &ids[0]).unwrap();
        }

        let since = Timestamp::from_millis(3);
        let mut reacted: Vec<MessageId> = storage
            .reactions_in_chat(&chat, since)
            .unwrap()
            .into_iter()
            .map(|reaction| reaction.message_id)
            .collect();
        reacted.sort_by_key(|id| ids.iter().position(|known| known == id));
        assert_eq!(reacted, ids[2..]);
        assert_eq!(storage.replies_in_chat(&chat, since).unwrap().len(), 2);
    }

    #[test]
    fn one_reaction_per_side_and_replies_per_chat() {
        let (storage, _dir) = open_temp();
        let chat = ChatId::generate();
        let first = message(&storage, chat);
        let second = message(&storage, chat);
        let elsewhere = message(&storage, ChatId::generate());

        let now = Timestamp::from_millis(5);
        storage.set_reaction(&first, true, Some("👍"), now).unwrap();
        storage.set_reaction(&first, true, Some("❤️"), now).unwrap();
        storage
            .set_reaction(&first, false, Some("😂"), now)
            .unwrap();
        storage
            .set_reaction(&elsewhere, false, Some("🔥"), now)
            .unwrap();
        let reactions = storage.reactions_in_chat(&chat, START).unwrap();
        assert_eq!(reactions.len(), 2);
        assert!(reactions.iter().any(|r| r.mine && r.emoji == "❤️"));

        storage.set_reaction(&first, true, None, now).unwrap();
        assert_eq!(storage.reactions_in_chat(&chat, START).unwrap().len(), 1);

        storage.set_reply(&second, &first).unwrap();
        // Ответ не переписывается.
        storage.set_reply(&second, &elsewhere).unwrap();
        assert_eq!(
            storage.replies_in_chat(&chat, START).unwrap(),
            vec![(second, first)]
        );
    }
}

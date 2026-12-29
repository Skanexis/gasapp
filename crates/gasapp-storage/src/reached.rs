// SPDX-License-Identifier: Apache-2.0

//! Номера ушедших конвертов — чтобы узнать, дошли ли они до телефона.
//!
//! Сервер, приняв конверт, называет его номер. Пока получатель заперт
//! PIN, квитанция «доставлено» от него прийти не может, но его телефон уже
//! забрал конверт по пушу, и сервер это знает. Отправитель спрашивает
//! анонимно — по номеру (`gasapp-core`, `Client::await_reached`), — и
//! сообщение становится «доставлено».
//!
//! Запись живёт, пока сообщение «отправлено»: квитанция, прочтение, ответ
//! сервера «дошло» или трое суток её стирают. 🔐 В копии она не уходит, а
//! вместе с сообщением исчезает и она: номер конверта — след переписки.

use gasapp_types::{ChatId, GasAppError, MessageId, Result, Timestamp};
use rusqlite::params;

use crate::{storage_error, uuid_from_slice, MessageStatus, Storage};

/// Сколько помнить номер конверта: дольше спрашивать незачем — телефон,
/// не забравший сообщение трое суток, покажет квитанцию, когда включится.
const KEEP_MILLIS: i64 = 3 * 24 * 60 * 60 * 1000;

/// Запись о сообщении, которого ещё нет в переписке, не чистится столько:
/// вложение записывается сразу после отправки, а не до неё.
const SETTLE_MILLIS: i64 = 60 * 1000;

impl Storage {
    /// Запоминает номера конвертов, которыми ушло сообщение (по одному на
    /// устройство собеседника). Заодно стирает отжившие.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — запись не удалась.
    pub fn remember_sent_envelopes(
        &self,
        chat_id: &ChatId,
        message_id: &MessageId,
        envelope_ids: &[String],
        now: Timestamp,
    ) -> Result<()> {
        if envelope_ids.is_empty() {
            return Ok(());
        }
        let connection = self.connection.lock().map_err(|_| GasAppError::Storage)?;
        let transaction = crate::scope::Scope::begin(&connection).map_err(storage_error)?;
        // ⚡ `NOT EXISTS` по ключу, а не `NOT IN` по списку: список неушедших
        // собирался перебором всех сообщений базы — на каждую отправку.
        transaction
            .execute(
                "DELETE FROM sent_envelopes
                  WHERE sent_at < ?1
                     OR (sent_at < ?2 AND NOT EXISTS (
                            SELECT 1 FROM messages AS m
                             WHERE m.message_id = sent_envelopes.message_id
                               AND m.status IN (?3, ?4)
                        ))",
                params![
                    now.as_millis().saturating_sub(KEEP_MILLIS),
                    now.as_millis().saturating_sub(SETTLE_MILLIS),
                    i64::from(MessageStatus::Pending.as_u8()),
                    i64::from(MessageStatus::Sent.as_u8()),
                ],
            )
            .map_err(storage_error)?;
        for envelope in envelope_ids {
            transaction
                .execute(
                    "INSERT OR REPLACE INTO sent_envelopes
                         (envelope_id, message_id, chat_id, sent_at)
                     VALUES (?, ?, ?, ?)",
                    params![
                        envelope,
                        message_id.as_bytes(),
                        chat_id.as_bytes(),
                        now.as_millis()
                    ],
                )
                .map_err(storage_error)?;
        }
        transaction.commit().map_err(storage_error)
    }

    /// Переписки, где есть «отправлено» с известными номерами конвертов,
    /// — где сообщение свежее, та первой.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — чтение не удалось.
    pub fn chats_awaiting_reach(&self, now: Timestamp) -> Result<Vec<ChatId>> {
        let connection = self.connection.lock().map_err(|_| GasAppError::Storage)?;
        let mut statement = connection
            .prepare_cached(
                "SELECT e.chat_id FROM sent_envelopes AS e
                   JOIN messages AS m ON m.message_id = e.message_id
                  WHERE m.status = ? AND e.sent_at >= ?
                  GROUP BY e.chat_id ORDER BY MAX(e.sent_at) DESC",
            )
            .map_err(storage_error)?;
        let rows = statement
            .query_map(
                params![
                    i64::from(MessageStatus::Sent.as_u8()),
                    now.as_millis().saturating_sub(KEEP_MILLIS)
                ],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .map_err(storage_error)?;
        let mut chats = Vec::new();
        for row in rows {
            chats.push(ChatId::from_uuid(uuid_from_slice(
                &row.map_err(storage_error)?,
            )?));
        }
        Ok(chats)
    }

    /// Номера конвертов «отправленных» сообщений переписки, свежие первыми,
    /// не больше `limit`.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — чтение не удалось.
    pub fn envelopes_awaiting_reach(
        &self,
        chat_id: &ChatId,
        limit: usize,
        now: Timestamp,
    ) -> Result<Vec<String>> {
        let connection = self.connection.lock().map_err(|_| GasAppError::Storage)?;
        let mut statement = connection
            .prepare_cached(
                "SELECT e.envelope_id FROM sent_envelopes AS e
                   JOIN messages AS m ON m.message_id = e.message_id
                  WHERE e.chat_id = ? AND m.status = ? AND e.sent_at >= ?
                  ORDER BY e.sent_at DESC, e.rowid DESC LIMIT ?",
            )
            .map_err(storage_error)?;
        let rows = statement
            .query_map(
                params![
                    chat_id.as_bytes(),
                    i64::from(MessageStatus::Sent.as_u8()),
                    now.as_millis().saturating_sub(KEEP_MILLIS),
                    i64::try_from(limit).unwrap_or(i64::MAX),
                ],
                |row| row.get::<_, String>(0),
            )
            .map_err(storage_error)?;
        rows.collect::<std::result::Result<_, _>>()
            .map_err(storage_error)
    }

    /// Конверты дошли до телефона: их сообщения — «доставлено». Прочитанное
    /// назад не откатывается. Возвращает, когда ушло каждое сообщение,
    /// сменившее статус.
    ///
    /// 🔐 Только номера этой переписки: ответ на вопрос об одной не
    /// меняет другую.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — запись не удалась.
    pub fn mark_envelopes_reached(
        &self,
        chat_id: &ChatId,
        envelope_ids: &[String],
        now: Timestamp,
    ) -> Result<Vec<Timestamp>> {
        use rusqlite::OptionalExtension as _;
        let connection = self.connection.lock().map_err(|_| GasAppError::Storage)?;
        let transaction = crate::scope::Scope::begin(&connection).map_err(storage_error)?;
        let mut changed = Vec::new();
        for envelope in envelope_ids {
            let sent_at: Option<i64> = transaction
                .query_row(
                    "SELECT sent_at FROM sent_envelopes WHERE envelope_id = ? AND chat_id = ?",
                    params![envelope, chat_id.as_bytes()],
                    |row| row.get(0),
                )
                .optional()
                .map_err(storage_error)?;
            // Номер другой переписки либо второй конверт того же сообщения.
            let Some(sent_at) = sent_at else {
                continue;
            };
            let updated = transaction
                .execute(
                    "UPDATE messages SET status = ?, updated_at = ?
                      WHERE status = ? AND message_id IN (
                          SELECT message_id FROM sent_envelopes WHERE envelope_id = ?
                      )",
                    params![
                        i64::from(MessageStatus::Delivered.as_u8()),
                        now.as_millis(),
                        i64::from(MessageStatus::Sent.as_u8()),
                        envelope,
                    ],
                )
                .map_err(storage_error)?;
            if updated > 0 {
                changed.push(Timestamp::from_millis(sent_at));
            }
            transaction
                .execute(
                    "DELETE FROM sent_envelopes WHERE message_id IN (
                         SELECT message_id FROM sent_envelopes WHERE envelope_id = ?
                     )",
                    params![envelope],
                )
                .map_err(storage_error)?;
        }
        transaction.commit().map_err(storage_error)?;
        Ok(changed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::StoredMessage;
    use gasapp_types::{AccountId, Ciphertext};

    fn open_temp() -> (Storage, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("каталог");
        let path = dir.path().join("reached.db");
        let storage = Storage::new(path.to_str().expect("путь"), &[7u8; 32]).expect("база");
        (storage, dir)
    }

    fn at(millis: i64) -> Timestamp {
        Timestamp::from_millis(millis)
    }

    fn message(storage: &Storage, chat: ChatId, status: MessageStatus) -> MessageId {
        let id = MessageId::generate();
        storage
            .save_message(&StoredMessage {
                id,
                chat_id: chat,
                sender_id: AccountId::generate(),
                timestamp: at(1_000),
                content: Ciphertext::new(b"text".to_vec()),
                status,
                message_type: 0,
                expires_at: None,
            })
            .expect("сообщение");
        id
    }

    fn status(storage: &Storage, id: &MessageId) -> MessageStatus {
        let value: u8 = storage
            .connection
            .lock()
            .unwrap()
            .query_row(
                "SELECT status FROM messages WHERE message_id = ?",
                params![id.as_bytes()],
                |row| row.get(0),
            )
            .unwrap();
        MessageStatus::from_u8(value)
    }

    #[test]
    fn a_reached_envelope_delivers_its_message_only() {
        let (storage, _dir) = open_temp();
        let chat = ChatId::generate();
        let other = ChatId::generate();
        let first = message(&storage, chat, MessageStatus::Sent);
        let second = message(&storage, chat, MessageStatus::Sent);
        let foreign = message(&storage, other, MessageStatus::Sent);
        // Два устройства собеседника — два конверта одного сообщения.
        storage
            .remember_sent_envelopes(&chat, &first, &["a1".into(), "a2".into()], at(2_000))
            .unwrap();
        storage
            .remember_sent_envelopes(&chat, &second, &["b".into()], at(3_000))
            .unwrap();
        storage
            .remember_sent_envelopes(&other, &foreign, &["c".into()], at(4_000))
            .unwrap();

        assert_eq!(
            storage.chats_awaiting_reach(at(5_000)).unwrap(),
            vec![other, chat],
            "свежая переписка — первой"
        );
        assert_eq!(
            storage
                .envelopes_awaiting_reach(&chat, 10, at(5_000))
                .unwrap(),
            vec!["b".to_owned(), "a2".to_owned(), "a1".to_owned()]
        );
        assert_eq!(
            storage
                .envelopes_awaiting_reach(&chat, 1, at(5_000))
                .unwrap(),
            vec!["b".to_owned()]
        );

        // Номер чужой переписки в ответе ничего не меняет.
        assert_eq!(
            storage
                .mark_envelopes_reached(&chat, &["a2".into(), "c".into()], at(6_000))
                .unwrap(),
            vec![at(2_000)]
        );
        assert_eq!(status(&storage, &first), MessageStatus::Delivered);
        assert_eq!(status(&storage, &second), MessageStatus::Sent);
        assert_eq!(status(&storage, &foreign), MessageStatus::Sent);
        // Второй конверт того же сообщения больше не спрашивается.
        assert_eq!(
            storage
                .envelopes_awaiting_reach(&chat, 10, at(6_000))
                .unwrap(),
            vec!["b".to_owned()]
        );
    }

    #[test]
    fn a_read_message_is_not_asked_about_and_not_rolled_back() {
        let (storage, _dir) = open_temp();
        let chat = ChatId::generate();
        let read = message(&storage, chat, MessageStatus::Sent);
        storage
            .remember_sent_envelopes(&chat, &read, &["r".into()], at(2_000))
            .unwrap();
        storage
            .set_message_status(&read, MessageStatus::Read, at(3_000))
            .unwrap();
        assert!(storage.chats_awaiting_reach(at(4_000)).unwrap().is_empty());
        assert_eq!(
            storage
                .mark_envelopes_reached(&chat, &["r".into()], at(4_000))
                .unwrap(),
            Vec::<Timestamp>::new()
        );
        assert_eq!(status(&storage, &read), MessageStatus::Read);
    }

    /// 🔐 Номера не копятся и не переживают сообщение.
    #[test]
    fn envelope_numbers_leave_with_the_message_and_with_time() {
        let (storage, _dir) = open_temp();
        let chat = ChatId::generate();
        let gone = message(&storage, chat, MessageStatus::Sent);
        let kept = message(&storage, chat, MessageStatus::Sent);
        storage
            .remember_sent_envelopes(&chat, &gone, &["g".into()], at(2_000))
            .unwrap();
        storage
            .remember_sent_envelopes(&chat, &kept, &["k".into()], at(2_000))
            .unwrap();
        storage.delete_message(&gone, at(3_000)).unwrap();
        let count = |storage: &Storage| -> i64 {
            storage
                .connection
                .lock()
                .unwrap()
                .query_row("SELECT count(*) FROM sent_envelopes", [], |row| row.get(0))
                .unwrap()
        };
        assert_eq!(count(&storage), 1, "удалённое сообщение оставило номер");

        // Вложение записывается после отправки: его номер чистка не трогает
        // минуту, а сироту старше — стирает.
        let later = MessageId::generate();
        storage
            .remember_sent_envelopes(&chat, &later, &["l".into()], at(4_000))
            .unwrap();
        storage
            .remember_sent_envelopes(&chat, &kept, &["k2".into()], at(5_000))
            .unwrap();
        assert_eq!(count(&storage), 3);
        storage
            .remember_sent_envelopes(&chat, &kept, &["k3".into()], at(4_000 + SETTLE_MILLIS + 1))
            .unwrap();
        assert_eq!(count(&storage), 3, "сирота осталась");

        // Трое суток — и о старых больше не спрашивают.
        let long = at(5_000 + KEEP_MILLIS + SETTLE_MILLIS);
        assert!(storage.chats_awaiting_reach(long).unwrap().is_empty());
        storage
            .remember_sent_envelopes(&chat, &kept, &["fresh".into()], long)
            .unwrap();
        assert_eq!(count(&storage), 1);
    }
}

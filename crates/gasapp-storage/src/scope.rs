// SPDX-License-Identifier: Apache-2.0

//! Транзакции, которые вкладываются в пачку записей.
//!
//! [`Scope`] — точка сохранения `SQLite`: вне пачки она начинает и
//! фиксирует собственную транзакцию (как прежняя `transaction()`), внутри
//! [`Storage::batch`] — становится её частью. Так приём сотни конвертов —
//! одна фиксация и одна точка журнала, а не сотни.

use std::ops::Deref;

use gasapp_types::{GasAppError, Result};
use rusqlite::Connection;

use crate::{checkpoint_truncate, storage_error, Storage};

/// Точка сохранения: фиксируется [`Scope::commit`], иначе откатывается.
pub(crate) struct Scope<'c> {
    connection: &'c Connection,
    done: bool,
}

impl<'c> Scope<'c> {
    /// Начинает точку сохранения.
    pub(crate) fn begin(connection: &'c Connection) -> rusqlite::Result<Self> {
        connection.execute_batch("SAVEPOINT gasapp_scope")?;
        Ok(Self {
            connection,
            done: false,
        })
    }

    /// Фиксирует записанное (внутри пачки — передаёт пачке).
    pub(crate) fn commit(mut self) -> rusqlite::Result<()> {
        self.done = true;
        self.connection.execute_batch("RELEASE gasapp_scope")
    }
}

impl Drop for Scope<'_> {
    fn drop(&mut self) {
        if !self.done {
            let _ = self
                .connection
                .execute_batch("ROLLBACK TO gasapp_scope; RELEASE gasapp_scope");
        }
    }
}

impl Deref for Scope<'_> {
    type Target = Connection;

    fn deref(&self) -> &Connection {
        self.connection
    }
}

impl Storage {
    /// Пачка записей одной транзакцией: одна фиксация и одна точка
    /// журнала в конце вместо своих на каждую запись.
    ///
    /// Записанное фиксируется и при ошибке посреди пачки — как прежде,
    /// когда каждая запись фиксировалась сама: обработанное раньше сбоя
    /// не теряется.
    ///
    /// 🔐 Точка журнала (`wal_checkpoint(TRUNCATE)`) после фиксации
    /// обязательна: внутри пачки записи секретов (сессии) и удаления её
    /// откладывают, и без неё прежние состояния оставались бы в журнале
    /// (находка W-1, см. `checkpoint_after_secret_write`).
    ///
    /// # Errors
    ///
    /// Ошибка `work`; [`GasAppError::Storage`] — пачку не удалось начать
    /// или зафиксировать.
    pub fn batch<T>(&self, work: impl FnOnce() -> Result<T>) -> Result<T> {
        {
            let connection = self.connection.lock().map_err(|_| GasAppError::Storage)?;
            connection
                .execute_batch("BEGIN IMMEDIATE")
                .map_err(storage_error)?;
        }
        let outcome = work();
        let connection = self.connection.lock().map_err(|_| GasAppError::Storage)?;
        if let Err(error) = connection.execute_batch("COMMIT") {
            let _ = connection.execute_batch("ROLLBACK");
            return Err(storage_error(error));
        }
        // Занятый читатель бывает лишь мгновение (busy_timeout ждёт); не
        // вышло — точка повторится со следующей записью секрета.
        let _ = checkpoint_truncate(&connection);
        outcome
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::{MessageStatus, StoredMessage};
    use gasapp_types::{AccountId, ChatId, Ciphertext, MessageId, Timestamp};

    fn message(chat: ChatId) -> StoredMessage {
        StoredMessage {
            id: MessageId::generate(),
            chat_id: chat,
            sender_id: AccountId::generate(),
            timestamp: Timestamp::from_millis(1),
            content: Ciphertext::new(vec![1]),
            status: MessageStatus::Delivered,
            message_type: 0,
            expires_at: None,
        }
    }

    #[test]
    fn a_batch_commits_everything_and_leaves_no_journal() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("batch.db");
        let storage = Storage::new(path.to_str().unwrap(), &[7u8; 32]).unwrap();
        let chat = ChatId::generate();

        let first = storage
            .batch(|| {
                let mut ids = Vec::new();
                for _ in 0..20 {
                    let stored = message(chat);
                    storage.save_message(&stored)?;
                    ids.push(stored.id);
                }
                // Удаление внутри пачки: своя транзакция удаления —
                // вложенная, точка журнала — после пачки.
                storage.delete_message(&ids[0], Timestamp::from_millis(2))?;
                Ok(ids[0])
            })
            .unwrap();

        let left = storage.load_messages(&chat, 50).unwrap();
        assert_eq!(left.len(), 19);
        assert!(left.iter().all(|row| row.id != first));
        // 🔐 После пачки журнал пуст: удалённое и прежние состояния не
        // остаются в `-wal` (находка W-1).
        let wal = dir.path().join("batch.db-wal");
        assert!(!wal.exists() || std::fs::metadata(&wal).unwrap().len() == 0);
    }

    #[test]
    fn work_done_before_an_error_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("partial.db");
        let storage = Storage::new(path.to_str().unwrap(), &[7u8; 32]).unwrap();
        let chat = ChatId::generate();

        let outcome: Result<()> = storage.batch(|| {
            storage.save_message(&message(chat))?;
            Err(GasAppError::Network)
        });

        assert!(matches!(outcome, Err(GasAppError::Network)));
        assert_eq!(storage.load_messages(&chat, 10).unwrap().len(), 1);
        // Пачка закрыта: следующая запись — обычная, и она тоже сохраняется.
        storage.save_message(&message(chat)).unwrap();
        assert_eq!(storage.load_messages(&chat, 10).unwrap().len(), 2);
    }
}

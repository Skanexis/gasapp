// SPDX-License-Identifier: Apache-2.0

//! Транзакции, которые вкладываются в пачку записей.
//!
//! [`Scope`] — точка сохранения `SQLite`: вне пачки она начинает и
//! фиксирует собственную транзакцию (как прежняя `transaction()`), внутри
//! [`Storage::batch`] — становится её частью. Так приём сотни конвертов —
//! одна фиксация и одна точка журнала, а не сотни.

use std::ops::Deref;
use std::sync::atomic::Ordering;

use gasapp_types::{GasAppError, Result};
use rusqlite::Connection;

use crate::{storage_error, truncate_journal, Storage};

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
    /// обязательна, если в пачке писался секрет (сессия, предключи) или
    /// удалялась переписка: сами они внутри пачки её откладывают, и без
    /// неё прежние состояния оставались бы в журнале (находка W-1, см.
    /// `checkpoint_after_secret_write`). ⚡ Пачке без них (статусы, текст в
    /// очередь) точка не нужна: она стоила бы второго сброса на диск.
    ///
    /// Внутри уже открытой пачки `work` просто становится её частью.
    ///
    /// # Errors
    ///
    /// Ошибка `work`; [`GasAppError::Storage`] — пачку не удалось начать
    /// или зафиксировать.
    pub fn batch<T>(&self, work: impl FnOnce() -> Result<T>) -> Result<T> {
        {
            let connection = self.connection.lock().map_err(|_| GasAppError::Storage)?;
            if !connection.is_autocommit() {
                drop(connection);
                return work();
            }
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
        // вышло — отметка остаётся, и точку поставит следующая пачка либо
        // следующая запись секрета.
        if self.checkpoint_due.swap(false, Ordering::AcqRel)
            && truncate_journal(&connection).is_err()
        {
            self.checkpoint_due.store(true, Ordering::Release);
        }
        outcome
    }

    /// Пачка, которой достаточно пережить смерть процесса, а не отключение
    /// питания: фиксация без сброса на диск (`synchronous = NORMAL`).
    ///
    /// ⚡ Сброс на диск — почти вся цена короткой записи, а делается она под
    /// замком ядра. Записанное видно всем соединениям сразу и переживает
    /// убитое приложение; пропасть может только с питанием, и только хвостом
    /// — база остаётся целой, а сделанное раньше неё — на месте.
    ///
    /// 🔐 Не для того, что нельзя потерять: состояние сессии (ключ был бы
    /// использован дважды), принятое сообщение (сервер его уже удалил),
    /// написанное человеком. Годится отметкам и итогам, которые
    /// восстановятся сами.
    ///
    /// # Errors
    ///
    /// Как у [`Storage::batch`].
    pub fn batch_relaxed<T>(&self, work: impl FnOnce() -> Result<T>) -> Result<T> {
        {
            let connection = self.connection.lock().map_err(|_| GasAppError::Storage)?;
            if connection.is_autocommit() {
                connection
                    .execute_batch("PRAGMA synchronous = NORMAL")
                    .map_err(storage_error)?;
            } else {
                // Внутри чужой пачки — её часть и её надёжность.
                drop(connection);
                return work();
            }
        }
        let outcome = self.batch(work);
        self.connection
            .lock()
            .map_err(|_| GasAppError::Storage)?
            .execute_batch("PRAGMA synchronous = FULL")
            .map_err(storage_error)?;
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

    /// ⚡ Без секретов и удалений точка журнала не ставится, 🔐 а запись
    /// сессии внутри пачки её требует — и после фиксации журнал пуст.
    #[test]
    fn the_journal_is_truncated_only_after_a_secret() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("due.db");
        let storage = Storage::new(path.to_str().unwrap(), &[7u8; 32]).unwrap();
        let chat = ChatId::generate();
        let journal =
            || std::fs::metadata(dir.path().join("due.db-wal")).map_or(0, |journal| journal.len());
        let save_session = || {
            storage.save_session(
                &chat,
                &gasapp_protocol::keys::SessionState::from_serialized(gasapp_types::Secret::new(
                    vec![5],
                )),
                Timestamp::from_millis(3),
            )
        };
        save_session().unwrap();
        assert_eq!(journal(), 0);

        storage
            .batch(|| storage.save_message(&message(chat)))
            .unwrap();
        assert!(journal() > 0, "лишняя точка журнала");

        storage
            .batch(|| {
                storage.save_message(&message(chat))?;
                save_session()
            })
            .unwrap();
        assert_eq!(journal(), 0, "прежнее состояние сессии осталось в журнале");
    }

    /// Пачка внутри пачки — её часть: одна фиксация, и точка журнала — тоже
    /// одна, после внешней.
    #[test]
    fn a_batch_inside_a_batch_joins_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested.db");
        let storage = Storage::new(path.to_str().unwrap(), &[7u8; 32]).unwrap();
        let other = Storage::new(path.to_str().unwrap(), &[7u8; 32]).unwrap();
        let chat = ChatId::generate();

        storage
            .batch(|| {
                storage.batch(|| storage.save_message(&message(chat)))?;
                assert_eq!(
                    other.load_messages(&chat, 10)?.len(),
                    0,
                    "внутренняя пачка зафиксировала внешнюю"
                );
                storage.save_message(&message(chat))
            })
            .unwrap();
        assert_eq!(other.load_messages(&chat, 10).unwrap().len(), 2);
    }

    /// ⚡ Лёгкая пачка видна другим соединениям сразу, 🔐 а обычные записи после
    /// неё снова сбрасываются на диск — и после ошибки посреди неё тоже.
    #[test]
    fn a_relaxed_batch_restores_full_durability() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("relaxed.db");
        let storage = Storage::new(path.to_str().unwrap(), &[7u8; 32]).unwrap();
        let other = Storage::new(path.to_str().unwrap(), &[7u8; 32]).unwrap();
        let chat = ChatId::generate();
        let level = || -> i64 {
            storage
                .connection
                .lock()
                .unwrap()
                .query_row("PRAGMA synchronous", [], |row| row.get(0))
                .unwrap()
        };
        assert_eq!(level(), 2, "обычная запись — со сбросом на диск");

        storage
            .batch_relaxed(|| {
                assert_eq!(level(), 1);
                storage.save_message(&message(chat))
            })
            .unwrap();
        assert_eq!(other.load_messages(&chat, 10).unwrap().len(), 1);
        assert_eq!(level(), 2);

        // Внутри обычной пачки — её часть.
        storage
            .batch(|| storage.batch_relaxed(|| storage.save_message(&message(chat))))
            .unwrap();
        assert_eq!(other.load_messages(&chat, 10).unwrap().len(), 2);
        assert_eq!(level(), 2);

        let failed: Result<()> = storage.batch_relaxed(|| Err(GasAppError::Network));
        assert!(matches!(failed, Err(GasAppError::Network)));
        assert_eq!(level(), 2, "после ошибки надёжность не вернулась");
    }

    /// 🔴 Фиксация не удалась (кончилось место) — пачка отвечает ошибкой, что
    /// бы ни вернула работа, и в базе не остаётся ничего: приём по этой
    /// ошибке не подтверждает конверты серверу.
    #[test]
    fn a_failed_commit_is_an_error_and_keeps_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("full.db");
        let storage = Storage::new(path.to_str().unwrap(), &[7u8; 32]).unwrap();
        let chat = ChatId::generate();

        storage
            .connection
            .lock()
            .unwrap()
            .commit_hook(Some(|| true));
        let outcome = storage.batch(|| {
            storage.save_message(&message(chat))?;
            Ok("принято")
        });
        assert!(matches!(outcome, Err(GasAppError::Storage)));

        storage
            .connection
            .lock()
            .unwrap()
            .commit_hook(None::<fn() -> bool>);
        assert!(storage.load_messages(&chat, 10).unwrap().is_empty());
        // Следующая пачка — как обычно.
        storage
            .batch(|| storage.save_message(&message(chat)))
            .unwrap();
        assert_eq!(storage.load_messages(&chat, 10).unwrap().len(), 1);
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

// SPDX-License-Identifier: Apache-2.0

//! «Дошло до телефона»: вторая галочка, пока собеседник заперт PIN.
//!
//! Квитанция «доставлено» шифрована, и отправить её может только открытое
//! приложение собеседника. Свёрнутое iOS через полминуты запирается, и
//! вторая галочка ждала, пока человек его откроет, хотя пуш давно пришёл.
//! Теперь телефон собеседника по пушу забирает конверты, не расшифровывая
//! (`gasapp_ffi::notify::notify_fetch`), сервер это видит, а отправитель
//! спрашивает здесь — по номерам, под которыми сервер принял его конверты.
//!
//! # 🔐 Что видно серверу
//!
//! Вопрос анонимный и об одной переписке: он идёт той же цепочкой Tor, что
//! и сами конверты ([`Grouping`]), и сервер не узнаёт ничего, чего не знал
//! по отправке. Номера разных переписок в одном вопросе не смешиваются
//! никогда — они связали бы разговоры одним отправителем.
//!
//! Ответ сервера «дошло» ставит только «доставлено», никогда «прочитано»:
//! о прочтении говорит собеседник сам, шифром.

use gasapp_net::client::{Grouping, Transport, MAX_STATUS_IDS};
use gasapp_types::{canonical_username, ChatId, MessageId, Result, Timestamp};

use super::Client;

/// Узел отвечает на вопрос «дошло ли» — а значит, и помнит прежние ключи
/// доступа (миграция 0037 сервера): свой можно менять
/// ([`Client::refresh_access_key`]).
pub(super) const SERVER_KNOWS_REACH: &str = "server.knows_reach";

/// Что известно о ждущих второй галочки после вопроса.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Reach {
    /// Сколько сообщений стало «доставлено».
    pub delivered: usize,
    /// Когда каждое из них ушло на сервер — для замера скорости.
    pub sent_at: Vec<Timestamp>,
    /// Сколько конвертов переписки ещё ждёт.
    pub waiting: usize,
}

impl<T: Transport> Client<T> {
    /// Запоминает номера конвертов ушедшего сообщения. Сбой записи не
    /// мешает отправке: вторая галочка придёт с квитанцией.
    pub(crate) fn note_envelopes(
        &self,
        chat_id: &ChatId,
        message_id: &MessageId,
        numbers: &[String],
        now: Timestamp,
    ) {
        let _ = self
            .storage
            .remember_sent_envelopes(chat_id, message_id, numbers, now);
    }

    /// Собеседники, чьи телефоны ещё не подтвердили наши сообщения, — где
    /// сообщение свежее, тот первым. Без сети.
    ///
    /// # Errors
    ///
    /// [`gasapp_types::GasAppError::Storage`] — чтение не удалось.
    pub fn reach_peers(&self, now: Timestamp) -> Result<Vec<String>> {
        let chats = self.storage.chats_awaiting_reach(now)?;
        if chats.is_empty() {
            return Ok(Vec::new());
        }
        let contacts = self.storage.list_contacts(u32::MAX)?;
        Ok(chats
            .iter()
            .filter_map(|chat| {
                contacts
                    .iter()
                    .filter(|contact| !contact.replaced && contact.chat_id == Some(*chat))
                    .find_map(|contact| contact.username.clone())
            })
            .collect())
    }

    /// Дошли ли сообщения до телефона собеседника. Узел держит вопрос до
    /// `wait_secs` секунд, пока не дошло ни одно; дошедшие становятся
    /// «доставлено». Спрашивать нечего — без сети.
    ///
    /// Состояния сессий не касается: платформа зовёт вне замка ядра, и
    /// отправка не ждёт удержанного вопроса.
    ///
    /// # Errors
    ///
    /// * [`gasapp_types::GasAppError::SessionNotFound`] — узел прежней
    ///   версии такого вопроса не знает;
    /// * [`gasapp_types::GasAppError::Network`] — сбой соединения.
    pub fn await_reached(
        &self,
        peer_username: &str,
        wait_secs: u32,
        now: Timestamp,
    ) -> Result<Reach> {
        let peer_username = canonical_username(peer_username)?;
        let (identity, _) = self.load_identity()?;
        let Some(chat_id) = self.known_chat_of(&peer_username, &identity)? else {
            return Ok(Reach::default());
        };
        let asked = self
            .storage
            .envelopes_awaiting_reach(&chat_id, MAX_STATUS_IDS, now)?;
        if asked.is_empty() {
            return Ok(Reach::default());
        }
        let reached = {
            let _group = Grouping::peer(&peer_username);
            self.api.sealed_status(&asked, wait_secs)?
        };
        if !self.setting_bool(SERVER_KNOWS_REACH, false)? {
            self.set_setting_bool(SERVER_KNOWS_REACH, true)?;
        }
        // 🔐 Только спрошенное: лишние номера в ответе ничего не меняют.
        let reached: Vec<String> = reached
            .into_iter()
            .filter(|number| asked.contains(number))
            .collect();
        let sent_at = self
            .storage
            .mark_envelopes_reached(&chat_id, &reached, now)?;
        let waiting = self
            .storage
            .envelopes_awaiting_reach(&chat_id, MAX_STATUS_IDS, now)?
            .len();
        Ok(Reach {
            delivered: sent_at.len(),
            sent_at,
            waiting,
        })
    }
}

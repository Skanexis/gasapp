// SPDX-License-Identifier: Apache-2.0

//! Очередь отправки: сообщение в переписке сразу, доставка — следом.
//!
//! Прежде отправка сначала ждала замок ядра — а его держали приём,
//! квитанции и копии своим устройствам, каждый со своими запросами через
//! Tor, — и только потом записывала сообщение. Всё это время оно жило
//! лишь на экране: вышел из чата — пропало, а потом «воскресало», когда
//! отправка дожидалась своей очереди.
//!
//! Теперь:
//!
//! 1. [`Client::queue_message`] записывает сообщение «отправляется» —
//!    без сети и без замка ядра (платформа зовёт его на клиенте
//!    локальных записей). Миллисекунды; сообщение уже в базе и
//!    переживёт и выход из чата, и выгрузку приложения.
//! 2. [`Client::flush_outbox`] доставляет очередь по порядку написания.
//!    Нет сети — сообщения остаются «отправляется» и уходят сами, когда
//!    она появится; «не отправлено» — отказ получателя или ключа либо
//!    пять минут без доставки (`fail_stale_sends`), и тогда «Повторить».
//!
//! 🔐 Проверки ключа те же, что у прямой отправки: доставка идёт через
//! `deliver_text`, и непроверенному или сменившемуся ключу сообщение не
//! уйдёт.

use std::collections::{HashMap, HashSet};

use gasapp_net::client::Transport;
use gasapp_storage::MessageStatus;
use gasapp_types::{
    canonical_username, ChatId, GasAppError, MessageId, PublicKeyBytes, Result, Timestamp,
};
use rand_core::{CryptoRng, RngCore};

use super::{derive_chat_id, ChatRequest, Client};

/// Сколько сообщений берётся из очереди за проход.
const OUTBOX_BATCH: u32 = 64;

/// После скольких сбоев сети подряд сообщение — «не отправлено», хотя
/// сервер в остальном отвечает: получатель, видимо, не принимает.
const OUTBOX_NETWORK_ATTEMPTS: u32 = 6;

/// Итог прохода по очереди.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OutboxReport {
    /// Доставлено.
    pub sent: u32,
    /// Стало «не отправлено».
    pub failed: u32,
    /// Осталось в очереди.
    pub remaining: u32,
    /// Остановились из-за сети: повторить, когда она появится.
    pub offline: bool,
}

impl<T: Transport> Client<T> {
    /// Ставит текст в очередь отправки: в переписке сразу, «отправляется».
    ///
    /// Без сети. `None` — чат с этим именем ещё не заведён (первое
    /// сообщение новому собеседнику): его ключ узнаётся из сети, и такое
    /// сообщение отправляется прямо (`send_message_deferred`).
    ///
    /// # Errors
    ///
    /// [`GasAppError::InvalidArgument`] — имя не разобрано;
    /// [`GasAppError::Storage`] — запись не удалась.
    pub fn queue_message(
        &self,
        peer_username: &str,
        text: &str,
        reply_to: Option<MessageId>,
        now: Timestamp,
    ) -> Result<Option<MessageId>> {
        let peer_username = canonical_username(peer_username)?;
        let (identity, _) = self.load_identity()?;
        let Some(chat_id) = self.known_chat_of(&peer_username, &identity)? else {
            return Ok(None);
        };

        let message_id = MessageId::generate();
        // Переписку начинаем мы — отметка до записи (как в
        // `send_message_with`): запись заводит состояние чата.
        if self.storage.chat_request_state(&chat_id)?.is_none()
            && self.storage.load_session(&chat_id)?.is_none()
        {
            self.storage
                .set_chat_request_state(&chat_id, ChatRequest::Outgoing)?;
        }
        self.store_message(
            &chat_id,
            message_id,
            text,
            now,
            true,
            MessageStatus::Pending,
        )?;
        if let Some(target) = &reply_to {
            self.storage.set_reply(&message_id, target)?;
        }
        self.storage.touch_chat(&chat_id, Some(&message_id), now)?;
        Ok(Some(message_id))
    }

    /// Доставляет очередь отправки по порядку написания.
    ///
    /// `keep_going` спрашивается перед каждым сообщением: `false` —
    /// остановиться (приложение уходит в фон, замок нужен другому).
    ///
    /// Сбой сети останавливает переписку, в которой он случился:
    /// следующее сообщение в неё не обгонит неотправленное. Другие
    /// переписки продолжают.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — очередь не прочиталась.
    pub fn flush_outbox<R: RngCore + CryptoRng>(
        &self,
        now: Timestamp,
        rng: &mut R,
        keep_going: &dyn Fn() -> bool,
    ) -> Result<OutboxReport> {
        self.flush_outbox_round(now, rng, keep_going, false)
    }

    /// Проход по очереди; `one_per_chat` — не больше одного сообщения в
    /// каждую переписку, остальные — в `remaining`.
    ///
    /// Так платформа доставляет серию сообщений одному собеседнику
    /// кругами: между кругами — свежий discovery для каждого вне замка
    /// ядра (`prefetch_discovery`), и под замком остаётся один запрос на
    /// сообщение. 🔐 Discovery по-прежнему свой у каждого сообщения:
    /// снятое с аккаунта устройство и подменённый ключ замечаются на
    /// первом же.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — очередь не прочиталась.
    pub fn flush_outbox_round<R: RngCore + CryptoRng>(
        &self,
        now: Timestamp,
        rng: &mut R,
        keep_going: &dyn Fn() -> bool,
        one_per_chat: bool,
    ) -> Result<OutboxReport> {
        // Проход уже идёт (его доставка уступила замок): этот — пустой,
        // «осталось» — платформа повторит чуть позже.
        if self
            .outbox_running
            .swap(true, std::sync::atomic::Ordering::AcqRel)
        {
            return Ok(OutboxReport {
                remaining: 1,
                ..OutboxReport::default()
            });
        }
        let _running = OutboxRunning(&self.outbox_running);
        // Не ушедшее за пять минут — «не отправлено», с повтором по
        // нажатию: в очереди оно больше не стоит.
        let stale = self.fail_stale_sends(now)?;
        let queue = self.storage.queued_outgoing(OUTBOX_BATCH)?;
        let mut report = OutboxReport {
            // Экран перечитает переписку и покажет «Повторить».
            failed: u32::try_from(stale).unwrap_or(u32::MAX),
            ..OutboxReport::default()
        };
        if queue.is_empty() {
            return Ok(report);
        }

        let (identity, _) = self.load_identity()?;
        let names = self.chat_usernames(&self.own_account(&identity)?)?;
        let mut stopped: HashSet<ChatId> = HashSet::new();

        for message in &queue {
            // Не наш чат «один на один» (заменённый ключ, группа):
            // доставлять некому — решит `fail_stale_sends`.
            let Some(name) = names.get(&message.chat_id) else {
                continue;
            };
            if stopped.contains(&message.chat_id) || !keep_going() {
                report.remaining = report.remaining.saturating_add(1);
                continue;
            }
            // В эту переписку уже доставляет другой (`flush_outbox_peer`).
            let Some(_busy) = self.claim_chat(&message.chat_id) else {
                stopped.insert(message.chat_id);
                report.remaining = report.remaining.saturating_add(1);
                continue;
            };

            let sent = self.deliver_text(
                name,
                &message.text,
                message.reply_to,
                message.id,
                &identity,
                Some(&message.chat_id),
                true,
                now,
                rng,
            );
            match sent {
                Ok(_) => {
                    self.forget_outbox_attempts(&message.id);
                    report.sent = report.sent.saturating_add(1);
                    if one_per_chat {
                        // Следующее в эту переписку — в следующем круге.
                        stopped.insert(message.chat_id);
                    }
                }
                Err(GasAppError::Network)
                    if self.outbox_attempt(&message.id) < OUTBOX_NETWORK_ATTEMPTS =>
                {
                    // Сети нет — снова в очередь (доставка пометила его
                    // «не отправлено»): уйдёт, когда сеть появится.
                    self.storage
                        .set_message_status(&message.id, MessageStatus::Pending, now)?;
                    stopped.insert(message.chat_id);
                    report.offline = true;
                    report.remaining = report.remaining.saturating_add(1);
                }
                Err(_) => {
                    // Отказ ключа, получателя или сервера: повтором не
                    // уйдёт. «Не отправлено» — человек решит сам.
                    self.forget_outbox_attempts(&message.id);
                    self.storage
                        .set_message_status(&message.id, MessageStatus::Failed, now)?;
                    report.failed = report.failed.saturating_add(1);
                }
            }
        }
        Ok(report)
    }

    /// «Не отправлено» — тому, что не ушло за пять минут (как в начале
    /// [`Client::flush_outbox_round`]); для доставки по переписками
    /// ([`Client::flush_outbox_peer`]). Возвращает, сколько таких.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — запись не удалась.
    pub fn fail_stale_outbox(&self, now: Timestamp) -> Result<u32> {
        Ok(u32::try_from(self.fail_stale_sends(now)?).unwrap_or(u32::MAX))
    }

    /// Доставляет первое в очереди сообщение одной переписки.
    ///
    /// Платформа зовёт это для разных собеседников из разных потоков:
    /// доставка уступает замок ядра на время запроса через Tor
    /// (`client::yielding`), и сообщения в разные переписки идут
    /// параллельно, а не одно за другим. В одну переписку — по одному и по
    /// порядку написания: пока доставка в неё идёт, второй вызов для неё
    /// возвращает «осталось», ничего не отправляя.
    ///
    /// `remaining` — сколько ещё ждёт в этой переписке.
    ///
    /// 🔐 Проверки те же, что у [`Client::flush_outbox_round`]: доставка —
    /// через `deliver_text`, discovery — свой у каждого сообщения.
    ///
    /// # Errors
    ///
    /// [`GasAppError::InvalidArgument`] — имя не разобрано;
    /// [`GasAppError::Storage`] — очередь не прочиталась.
    pub fn flush_outbox_peer<R: RngCore + CryptoRng>(
        &self,
        peer_username: &str,
        now: Timestamp,
        rng: &mut R,
    ) -> Result<OutboxReport> {
        let peer_username = canonical_username(peer_username)?;
        let (identity, _) = self.load_identity()?;
        let mut report = OutboxReport::default();
        let Some(chat_id) = self.known_chat_of(&peer_username, &identity)? else {
            return Ok(report);
        };
        let Some(_busy) = self.claim_chat(&chat_id) else {
            report.remaining = 1;
            return Ok(report);
        };
        let queue: Vec<_> = self
            .storage
            .queued_outgoing(OUTBOX_BATCH)?
            .into_iter()
            .filter(|message| message.chat_id == chat_id)
            .collect();
        let Some(message) = queue.first() else {
            return Ok(report);
        };
        let waiting = u32::try_from(queue.len().saturating_sub(1)).unwrap_or(u32::MAX);

        match self.deliver_text(
            &peer_username,
            &message.text,
            message.reply_to,
            message.id,
            &identity,
            Some(&chat_id),
            true,
            now,
            rng,
        ) {
            Ok(_) => {
                self.forget_outbox_attempts(&message.id);
                report.sent = 1;
                report.remaining = waiting;
            }
            Err(GasAppError::Network)
                if self.outbox_attempt(&message.id) < OUTBOX_NETWORK_ATTEMPTS =>
            {
                self.storage
                    .set_message_status(&message.id, MessageStatus::Pending, now)?;
                report.offline = true;
                report.remaining = waiting.saturating_add(1);
            }
            Err(_) => {
                self.forget_outbox_attempts(&message.id);
                self.storage
                    .set_message_status(&message.id, MessageStatus::Failed, now)?;
                report.failed = 1;
                report.remaining = waiting;
            }
        }
        Ok(report)
    }

    /// Занять переписку для доставки; `None` — в неё уже доставляют.
    fn claim_chat(&self, chat: &ChatId) -> Option<ChatBusy<'_>> {
        let mut busy = self.outbox_busy.lock().ok()?;
        busy.insert(*chat).then(|| ChatBusy {
            busy: &self.outbox_busy,
            chat: *chat,
        })
    }

    /// «Повторить» у не ушедшего текста: снова в очередь, тем же
    /// сообщением — без дубля у собеседника. Возвращает, поставлено ли.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — запись не удалась.
    pub fn retry_message(&self, id: &MessageId, now: Timestamp) -> Result<bool> {
        if !self.storage.requeue_failed(id, now)? {
            return Ok(false);
        }
        self.forget_outbox_attempts(id);
        if let Some(chat) = self.storage.message_chat(id)? {
            self.storage.touch_chat(&chat, Some(id), now)?;
        }
        Ok(true)
    }

    /// Собеседники, которым есть что доставлять, — чтобы платформа
    /// запросила их discovery заранее, вне замка ядра
    /// (`prefetch_discovery`): доставка тогда — один запрос через Tor.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — чтение не удалось.
    pub fn outbox_peers(&self) -> Result<Vec<String>> {
        let queue = self.storage.queued_outgoing(OUTBOX_BATCH)?;
        if queue.is_empty() {
            return Ok(Vec::new());
        }
        let (identity, _) = self.load_identity()?;
        let names = self.chat_usernames(&self.own_account(&identity)?)?;
        let mut peers: Vec<String> = Vec::new();
        for message in &queue {
            if let Some(name) = names.get(&message.chat_id) {
                if !peers.contains(name) {
                    peers.push(name.clone());
                }
            }
        }
        Ok(peers)
    }

    /// Сколько ждёт доставки в переписку с этим собеседником.
    ///
    /// # Errors
    ///
    /// [`GasAppError::InvalidArgument`] — имя не разобрано;
    /// [`GasAppError::Storage`] — чтение не удалось.
    pub fn outbox_count_for(&self, peer_username: &str) -> Result<u32> {
        let peer_username = canonical_username(peer_username)?;
        let (identity, _) = self.load_identity()?;
        let Some(chat_id) = self.known_chat_of(&peer_username, &identity)? else {
            return Ok(0);
        };
        let count = self
            .storage
            .queued_outgoing(OUTBOX_BATCH)?
            .iter()
            .filter(|message| message.chat_id == chat_id)
            .count();
        Ok(u32::try_from(count).unwrap_or(u32::MAX))
    }

    /// Есть ли что доставлять.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — чтение не удалось.
    pub fn outbox_pending(&self) -> Result<bool> {
        Ok(!self.storage.queued_outgoing(1)?.is_empty())
    }

    /// Переписки «один на один» и имена собеседников в них.
    fn chat_usernames(&self, own: &PublicKeyBytes) -> Result<HashMap<ChatId, String>> {
        let mut names = HashMap::new();
        for contact in self.storage.list_contacts(u32::MAX)? {
            if contact.replaced {
                continue;
            }
            let (Some(username), Ok(key)) = (
                contact.username,
                <[u8; 32]>::try_from(contact.identity_key.as_slice()),
            ) else {
                continue;
            };
            names.insert(derive_chat_id(own, &PublicKeyBytes::new(key)), username);
        }
        Ok(names)
    }

    /// Ещё одна неудачная попытка; возвращает, сколько их было до неё.
    fn outbox_attempt(&self, id: &MessageId) -> u32 {
        self.outbox_attempts.lock().map_or(0, |mut attempts| {
            let count = attempts.entry(*id).or_insert(0);
            let before = *count;
            *count = count.saturating_add(1);
            before
        })
    }

    fn forget_outbox_attempts(&self, id: &MessageId) {
        if let Ok(mut attempts) = self.outbox_attempts.lock() {
            attempts.remove(id);
        }
    }
}

/// Освобождает переписку после доставки — и при ошибке тоже.
struct ChatBusy<'a> {
    busy: &'a std::sync::Mutex<HashSet<ChatId>>,
    chat: ChatId,
}

impl Drop for ChatBusy<'_> {
    fn drop(&mut self) {
        if let Ok(mut busy) = self.busy.lock() {
            busy.remove(&self.chat);
        }
    }
}

/// Снимает отметку «проход идёт» — и при ошибке тоже.
struct OutboxRunning<'a>(&'a std::sync::atomic::AtomicBool);

impl Drop for OutboxRunning<'_> {
    fn drop(&mut self) {
        self.0.store(false, std::sync::atomic::Ordering::Release);
    }
}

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
//!    она появится, сколько бы попыток ни сорвалось; «не отправлено» —
//!    отказ получателя или ключа либо сутки без доставки
//!    (`fail_stale_sends`), и тогда «Повторить».
//!
//! 🔐 Проверки ключа те же, что у прямой отправки: доставка идёт через
//! `deliver_text`, и непроверенному или сменившемуся ключу сообщение не
//! уйдёт.

use std::collections::{HashMap, HashSet};

use gasapp_media::descriptor::AttachmentDescriptor;
use gasapp_net::client::{Transport, MAX_SERIES};
use gasapp_protocol::content::Content;
use gasapp_protocol::keys::IdentityKeyPair;
use gasapp_storage::outbox::QueuedMessage;
use gasapp_storage::MessageStatus;
use gasapp_types::{
    canonical_username, ChatId, GasAppError, MessageId, Plaintext, PublicKeyBytes, Result,
    Timestamp,
};
use rand_core::{CryptoRng, RngCore};

use super::{derive_chat_id, parse_public_key, verified_sealed_kem, ChatRequest, Client};

/// Сколько сообщений берётся из очереди за проход.
pub(crate) const OUTBOX_BATCH: u32 = 64;

/// Предел текста одной серии (`flush_outbox_peer`): конверты серии —
/// одно тело запроса, и оно с запасом меньше предела сервера.
const OUTBOX_SERIES_BYTES: usize = 256 * 1024;

/// Сколько серий в одну переписку бывает в пути одновременно.
///
/// ⚡ Было по одной. Через Tor круг занимает секунды, и всё, что человек
/// написал, пока первая серия в пути, ждало её: собеседник получал
/// сообщения пачками, хотя писали их по одному («если писать много,
/// сообщения отправляются пачками»). Теперь вторая уходит сразу,
/// по своей цепочке.
///
/// Больше двух не нужно: это уже две цепочки Tor на одну переписку,
/// а шифрование серий всё равно идёт по порядку под замком ядра.
///
/// 🔐 Порядок у собеседника не страдает: сообщения показываются по
/// времени отправителя, а ратчет и так обязан принимать конверты не по
/// порядку — сервер вправе переставить их сам.
pub(crate) const CHAT_SERIES_PARALLEL: usize = 2;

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

/// Своё сообщение, которое уходит: текст либо загруженные вложения с
/// подписью.
#[derive(Clone, Copy)]
pub(super) struct Outgoing<'a> {
    pub(super) id: MessageId,
    pub(super) text: &'a str,
    pub(super) descriptors: &'a [Vec<u8>],
    pub(super) reply_to: Option<MessageId>,
}

impl Outgoing<'_> {
    /// Содержимое, каким его увидит собеседник.
    pub(super) fn content(&self) -> Content {
        let body = self.text.to_owned();
        let reply_to = self.reply_to.map(|target| *target.as_uuid().as_bytes());
        let id = *self.id.as_uuid().as_bytes();
        if self.descriptors.is_empty() {
            Content::Text { body, reply_to, id }
        } else {
            Content::Attachments {
                body,
                descriptors: self.descriptors.to_vec(),
                reply_to,
                id,
            }
        }
    }
}

impl<'a> From<&'a QueuedMessage> for Outgoing<'a> {
    fn from(message: &'a QueuedMessage) -> Self {
        Self {
            id: message.id,
            text: &message.text,
            descriptors: &message.descriptors,
            reply_to: message.reply_to,
        }
    }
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
    /// `GasAppError::InvalidArgument` — имя не разобрано;
    /// [`GasAppError::Storage`] — запись не удалась.
    pub fn queue_message(
        &self,
        peer_username: &str,
        text: &str,
        reply_to: Option<MessageId>,
        now: Timestamp,
    ) -> Result<Option<MessageId>> {
        self.enqueue(peer_username, text, &[], reply_to, now)
    }

    /// То же для загруженных вложений ([`Client::upload_attachment`]) с
    /// подписью `body`.
    ///
    /// ⚡ Прежде после загрузки сообщение уходило прямо, и обрыв связи или
    /// блокировка в этот миг стоили всей загрузки: файл начинали заново.
    /// Теперь загруженное — такое же сообщение в базе, как текст.
    ///
    /// # Errors
    ///
    /// Как у [`Client::queue_message`]; [`GasAppError::Malformed`] —
    /// описание не проходит проверку.
    pub fn queue_uploaded(
        &self,
        peer_username: &str,
        descriptors: &[Vec<u8>],
        body: &str,
        now: Timestamp,
    ) -> Result<Option<MessageId>> {
        if descriptors.is_empty() {
            return Err(GasAppError::Malformed);
        }
        for encoded in descriptors {
            AttachmentDescriptor::from_bytes(encoded)?;
        }
        self.enqueue(peer_username, body, descriptors, None, now)
    }

    fn enqueue(
        &self,
        peer_username: &str,
        text: &str,
        descriptors: &[Vec<u8>],
        reply_to: Option<MessageId>,
        now: Timestamp,
    ) -> Result<Option<MessageId>> {
        let peer_username = canonical_username(peer_username)?;
        let identity = self.own_identity()?;
        let Some(chat_id) = self.known_chat_of(&peer_username, &identity)? else {
            return Ok(None);
        };

        let message_id = MessageId::generate();
        // ⚡ Одной фиксацией: сообщение, ответ и место в списке — это
        // нажатие «отправить», и каждый лишний сброс на диск человек ждёт.
        self.storage.batch(|| {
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
            self.store_descriptors(&message_id, descriptors, now)?;
            if let Some(target) = &reply_to {
                self.storage.set_reply(&message_id, target)?;
            }
            self.storage.touch_chat(&chat_id, Some(&message_id), now)
        })?;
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
    /// сообщение. 🔐 Discovery по-прежнему свой у каждой отправки:
    /// снятое с аккаунта устройство и подменённый ключ замечаются на
    /// первой же.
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
        // Не ушедшее за сутки — «не отправлено», с повтором по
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

        let identity = self.own_identity()?;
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
            // Уже отдано серии, что сейчас в пути (`flush_outbox_peer`):
            // отправить его ещё раз значило бы дубль у собеседника.
            if self.message_in_flight(&message.id) {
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
                message.into(),
                &identity,
                Some(&message.chat_id),
                true,
                now,
                rng,
            );
            match sent {
                Ok(_) => {
                    report.sent = report.sent.saturating_add(1);
                    if one_per_chat {
                        // Следующее в эту переписку — в следующем круге.
                        stopped.insert(message.chat_id);
                    }
                }
                Err(GasAppError::Network) => {
                    // Сети нет — снова в очередь (доставка пометила его
                    // «не отправлено»): уйдёт, когда сеть появится.
                    // 🔴 Сколько бы раз подряд: прежде шесть сбоев делали
                    // его «не отправлено», а на мобильной сети и через мосты
                    // Tor шесть повторов очереди — полминуты без связи
                    // (запись экрана 2026-12-16: «Non inviato» у сообщений,
                    // которые ушли бы сами через минуту). Предел — время
                    // (`fail_stale_sends`), а не число попыток.
                    self.storage
                        .set_message_status(&message.id, MessageStatus::Pending, now)?;
                    stopped.insert(message.chat_id);
                    report.offline = true;
                    report.remaining = report.remaining.saturating_add(1);
                }
                Err(_) => {
                    // Отказ ключа, получателя или сервера: повтором не
                    // уйдёт. «Не отправлено» — человек решит сам.
                    self.storage
                        .set_message_status(&message.id, MessageStatus::Failed, now)?;
                    report.failed = report.failed.saturating_add(1);
                }
            }
        }
        Ok(report)
    }

    /// «Не отправлено» — тому, что не ушло за сутки (как в начале
    /// [`Client::flush_outbox_round`]); для доставки по переписками
    /// ([`Client::flush_outbox_peer`]). Возвращает, сколько таких.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — запись не удалась.
    pub fn fail_stale_outbox(&self, now: Timestamp) -> Result<u32> {
        Ok(u32::try_from(self.fail_stale_sends(now)?).unwrap_or(u32::MAX))
    }

    /// Доставляет очередь одной переписки — серией: всё, что накопилось
    /// (до [`MAX_SERIES`] сообщений), одним кругом через Tor.
    ///
    /// ⚡ Прежде — по одному сообщению за вызов: порядок требовал дождаться
    /// каждого, и десять сообщений подряд шли десятью кругами (секунды
    /// каждый). Теперь discovery и проверки ключа — один раз на серию,
    /// сообщения шифруются по порядку, и каждому устройству собеседника вся
    /// серия уходит одним запросом (`send_series_to_devices`). Пока серия в
    /// пути, написанное следом копится и уходит следующей.
    ///
    /// Платформа зовёт это для разных собеседников из разных потоков:
    /// доставка уступает замок ядра на время запроса через Tor
    /// (`client::yielding`), и разные переписки идут параллельно. В одну —
    /// одна серия за раз: пока доставка в неё идёт, второй вызов для неё
    /// возвращает «осталось», ничего не отправляя.
    ///
    /// `remaining` — сколько ещё ждёт в этой переписке.
    ///
    /// 🔐 Проверки ключа те же, что у одиночной отправки (`deliver_text`):
    /// непроверенному или сменившемуся ключу серия не уйдёт. Discovery —
    /// свой у каждой серии (запрошенный заранее берётся один раз), как
    /// прежде у каждого сообщения.
    ///
    /// # Errors
    ///
    /// `GasAppError::InvalidArgument` — имя не разобрано;
    /// [`GasAppError::Storage`] — очередь не прочиталась.
    pub fn flush_outbox_peer<R: RngCore + CryptoRng>(
        &self,
        peer_username: &str,
        now: Timestamp,
        rng: &mut R,
    ) -> Result<OutboxReport> {
        let peer_username = canonical_username(peer_username)?;
        // 🔐⚡ Одна цепочка Tor на этот разговор, как у прямой отправки
        // (`Client::send_message_with`): discovery собеседника, эти конверты
        // и прошлые сервер и так связывает получателем. 🔴 Прежде очередь —
        // то есть почти все тексты — шла без группы: каждое сообщение брало
        // из запаса новую цепочку и проходило TLS заново, хотя рядом было
        // открыто соединение, которым разговор только что спросил discovery.
        let _group = gasapp_net::client::Grouping::peer(&peer_username);
        let identity = self.own_identity()?;
        let mut report = OutboxReport::default();
        let Some(chat_id) = self.known_chat_of(&peer_username, &identity)? else {
            return Ok(report);
        };
        let Some(_busy) = self.claim_chat(&chat_id) else {
            report.remaining = 1;
            return Ok(report);
        };
        // Из очереди — то, чего нет в другой серии, что сейчас в пути:
        // иначе два прохода отправили бы одно сообщение дважды.
        // Выбор и пометка — под замком ядра, который доставка уступает
        // только после них (`client::yielding`).
        let queue: Vec<_> = self
            .storage
            .queued_outgoing(OUTBOX_BATCH)?
            .into_iter()
            .filter(|message| message.chat_id == chat_id)
            .filter(|message| !self.message_in_flight(&message.id))
            .collect();
        if queue.is_empty() {
            return Ok(report);
        }

        // Серия — подряд по порядку написания, пока умещается.
        let mut bytes = 0usize;
        let mut take = 0usize;
        for message in queue.iter().take(MAX_SERIES) {
            bytes = message.descriptors.iter().map(Vec::len).fold(
                bytes.saturating_add(message.text.len()),
                usize::saturating_add,
            );
            if take > 0 && bytes > OUTBOX_SERIES_BYTES {
                break;
            }
            take = take.saturating_add(1);
        }
        let series = queue.get(..take).unwrap_or_default();
        let waiting = u32::try_from(queue.len().saturating_sub(take)).unwrap_or(u32::MAX);
        report.remaining = waiting;
        let _in_flight = self.hold_in_flight(series);

        let outcomes =
            match self.deliver_texts(&peer_username, &chat_id, series, &identity, now, rng) {
                Ok(outcomes) => outcomes,
                // Discovery, ключ или устройства: итог первого сообщения,
                // остальные ждут следующего вызова — как прежде, по одному.
                Err(error) => std::iter::once(Some(Err(error)))
                    .chain(series.iter().skip(1).map(|_| None))
                    .collect(),
            };

        let mut refused = Vec::new();
        for (message, outcome) in series.iter().zip(outcomes) {
            match outcome {
                Some(Ok(())) => {
                    report.sent = report.sent.saturating_add(1);
                }
                // Сеть — остаётся в очереди, сколько бы раз подряд (как
                // выше): «отправляется», как и было.
                Some(Err(GasAppError::Network)) => {
                    report.offline = true;
                    report.remaining = report.remaining.saturating_add(1);
                }
                Some(Err(_)) => {
                    refused.push(message.id);
                    report.failed = report.failed.saturating_add(1);
                }
                // Не отправлялось: серия остановилась раньше — ждёт
                // следующего вызова, «отправляется», как и было.
                None => {
                    report.remaining = report.remaining.saturating_add(1);
                }
            }
        }
        if !refused.is_empty() {
            self.storage.batch(|| {
                refused.iter().try_for_each(|id| {
                    self.storage
                        .set_message_status(id, MessageStatus::Failed, now)
                })
            })?;
        }
        Ok(report)
    }

    /// Серия текстов одному собеседнику ([`Client::flush_outbox_peer`]).
    /// Итог — по каждому сообщению на его месте: `None` — не отправлялось.
    ///
    /// Одно сообщение — прежним путём (`deliver_text`). Серия — те же шаги
    /// один раз: discovery, проверки ключа, таймер, устройства; затем
    /// сообщения по порядку — каждому устройству одним запросом.
    ///
    /// # Errors
    ///
    /// Как у `deliver_text` — до шифрования: discovery, ключ, устройства.
    #[allow(clippy::too_many_arguments)]
    fn deliver_texts<R: RngCore + CryptoRng>(
        &self,
        peer_username: &str,
        queued_chat: &ChatId,
        series: &[QueuedMessage],
        identity: &IdentityKeyPair,
        now: Timestamp,
        rng: &mut R,
    ) -> Result<Vec<Option<Result<()>>>> {
        self.take_discovery_stale(peer_username);
        let first = self.deliver_texts_once(peer_username, queued_chat, series, identity, now, rng);
        // ⚡ Серия шла по запомненному ответу discovery, а он устарел (`409`
        // либо отказ ключу доступа) и ни одно сообщение не ушло: ещё раз —
        // со свежим ответом и всеми проверками ключа (как `deliver_text`).
        let nothing_sent = first.as_ref().map_or(true, |outcomes| {
            !outcomes
                .iter()
                .any(|outcome| matches!(outcome, Some(Ok(()))))
        });
        if nothing_sent && self.take_discovery_stale(peer_username) {
            return self.deliver_texts_once(peer_username, queued_chat, series, identity, now, rng);
        }
        first
    }

    #[allow(clippy::too_many_arguments)]
    fn deliver_texts_once<R: RngCore + CryptoRng>(
        &self,
        peer_username: &str,
        queued_chat: &ChatId,
        series: &[QueuedMessage],
        identity: &IdentityKeyPair,
        now: Timestamp,
        rng: &mut R,
    ) -> Result<Vec<Option<Result<()>>>> {
        let single = |message: &QueuedMessage, rng: &mut R| {
            self.deliver_text(
                peer_username,
                message.into(),
                identity,
                Some(queued_chat),
                true,
                now,
                rng,
            )
            .map(|_| ())
        };
        let (Some(first), true) = (series.first(), series.len() > 1) else {
            return Ok(series
                .first()
                .map(|message| vec![Some(single(message, rng))])
                .unwrap_or_default());
        };

        let peer = self.discover_for_message(peer_username, now)?;
        let peer_identity = parse_public_key(&peer.identity_key)?;
        // 🔐 До шифрования — как у одиночной: ключ, названный сервером, —
        // тот, что известен для этого имени; половины и ключ sealed sender
        // — проверенные (`deliver_text`).
        self.check_advertised_identity(
            peer_username,
            &peer_identity,
            peer.pq_identity_key.as_deref(),
            now,
        )?;
        let peer_pq = self.verified_peer_pq(&peer, &peer_identity, now)?;
        let peer_kem = verified_sealed_kem(&peer, &peer_identity, &peer_pq)?;
        let chat_id = derive_chat_id(&self.own_account(identity)?, &peer_identity);

        // Ключ под этим именем сменился и принят: первое — прежним путём
        // (оно переносит сообщение в новый чат), остальные — следом.
        if chat_id != *queued_chat {
            return Ok(std::iter::once(Some(single(first, rng)))
                .chain(series.iter().skip(1).map(|_| None))
                .collect());
        }

        // Чат без своего таймера следует общему: собеседник узнаёт срок до
        // сообщений (`client::timers`).
        self.announce_default_timer(peer_username, &chat_id, now, rng);
        let existing = self.storage.load_session(&chat_id)?;
        self.note_outgoing(&chat_id, existing.is_none())?;
        let targets = self.peer_targets(&peer, &peer_identity, &peer_pq, &peer_kem, now)?;

        let contents: Vec<Content> = series
            .iter()
            .map(|message| Outgoing::from(message).content())
            .collect();
        let plaintexts = contents
            .iter()
            .map(|content| Ok(Plaintext::new(content.to_bytes()?)))
            .collect::<Result<Vec<_>>>()?;

        let results = self.send_series_to_devices(
            identity,
            &chat_id,
            &peer_identity,
            &targets,
            &plaintexts,
            now,
            rng,
        );

        // ⚡ Итог серии — одной фиксацией, а не двумя на каждое сообщение, и без
        // сброса на диск: пропадёт с питанием — серия уйдёт ещё раз, и
        // собеседник узнает сообщения по номерам.
        if results.iter().any(|result| matches!(result, Some(Ok(_)))) {
            self.storage.batch_relaxed(|| {
                for (message, result) in series.iter().zip(&results) {
                    if let Some(Ok(numbers)) = result {
                        self.storage
                            .set_message_status(&message.id, MessageStatus::Sent, now)?;
                        self.note_envelopes(&chat_id, &message.id, numbers, now);
                    }
                }
                Ok(())
            })?;
        }
        // Копии своим устройствам, фото, сверка журнала — следом
        // (`run_post_send`), одной серией на собеседника.
        self.post_send
            .lock()
            .map_err(|_| GasAppError::Storage)?
            .extend(
                contents
                    .into_iter()
                    .zip(&results)
                    .filter_map(|(content, result)| {
                        matches!(result, Some(Ok(_)))
                            .then(|| (peer_identity, peer_username.to_owned(), content))
                    }),
            );
        Ok(results
            .into_iter()
            .map(|result| result.map(|sent| sent.map(|_| ())))
            .collect())
    }

    /// Занять место под серию в переписку; `None` — в пути уже
    /// [`CHAT_SERIES_PARALLEL`].
    fn claim_chat(&self, chat: &ChatId) -> Option<ChatBusy<'_>> {
        let mut busy = self.outbox_busy.lock().ok()?;
        let running = busy.entry(*chat).or_insert(0);
        if *running >= CHAT_SERIES_PARALLEL {
            return None;
        }
        *running = running.saturating_add(1);

        Some(ChatBusy {
            busy: &self.outbox_busy,
            chat: *chat,
        })
    }

    /// Отдано ли сообщение серии, которая сейчас в пути.
    pub(super) fn message_in_flight(&self, id: &MessageId) -> bool {
        self.outbox_inflight
            .lock()
            .is_ok_and(|in_flight| in_flight.contains(id))
    }

    /// Помечает серию «в пути» до конца доставки.
    fn hold_in_flight(&self, series: &[QueuedMessage]) -> InFlight<'_> {
        let ids: Vec<MessageId> = series.iter().map(|message| message.id).collect();
        if let Ok(mut in_flight) = self.outbox_inflight.lock() {
            in_flight.extend(ids.iter().copied());
        }

        InFlight {
            in_flight: &self.outbox_inflight,
            ids,
        }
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
        let identity = self.own_identity()?;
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
    /// `GasAppError::InvalidArgument` — имя не разобрано;
    /// [`GasAppError::Storage`] — чтение не удалось.
    pub fn outbox_count_for(&self, peer_username: &str) -> Result<u32> {
        let peer_username = canonical_username(peer_username)?;
        let identity = self.own_identity()?;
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
}

/// Освобождает переписку после доставки — и при ошибке тоже.
struct ChatBusy<'a> {
    busy: &'a std::sync::Mutex<HashMap<ChatId, usize>>,
    chat: ChatId,
}

impl Drop for ChatBusy<'_> {
    fn drop(&mut self) {
        if let Ok(mut busy) = self.busy.lock() {
            let done = busy.get_mut(&self.chat).is_none_or(|running| {
                *running = running.saturating_sub(1);
                *running == 0
            });
            if done {
                busy.remove(&self.chat);
            }
        }
    }
}

/// Снимает пометку «в пути» с серии — и при ошибке тоже: иначе её
/// сообщения остались бы в очереди невидимыми для следующих проходов.
struct InFlight<'a> {
    in_flight: &'a std::sync::Mutex<HashSet<MessageId>>,
    ids: Vec<MessageId>,
}

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        if let Ok(mut in_flight) = self.in_flight.lock() {
            for id in &self.ids {
                in_flight.remove(id);
            }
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

#[cfg(test)]
mod tests {
    use super::*;
    use gasapp_net::client::{HttpRequest, HttpResponse};
    use gasapp_storage::Storage;

    /// Транспорт без сети: занятость переписки сети не касается.
    struct NoNetwork;

    impl Transport for NoNetwork {
        fn execute(&self, _request: &HttpRequest) -> Result<HttpResponse> {
            Err(GasAppError::Network)
        }
    }

    fn open_client() -> (Client<NoNetwork>, tempfile::TempDir) {
        let directory = tempfile::tempdir().expect("каталог");
        let path = directory
            .path()
            .join("gasapp.db")
            .to_string_lossy()
            .into_owned();
        let storage = Storage::new(&path, &[0x5Au8; 32]).expect("база");

        (Client::new(NoNetwork, storage), directory)
    }

    /// ⚡ В одну переписку бывает две серии в пути — вторая не ждёт
    /// круга первой через Tor; третья ждёт.
    #[test]
    fn a_chat_takes_two_series_at_a_time() {
        let (client, _dir) = open_client();
        let chat = ChatId::from_uuid(uuid::Uuid::from_u128(7));

        let first = client.claim_chat(&chat).expect("первая");
        let second = client.claim_chat(&chat).expect("вторая");
        assert!(client.claim_chat(&chat).is_none(), "третья ждёт");

        drop(second);
        let third = client.claim_chat(&chat).expect("место освободилось");

        drop(first);
        drop(third);
        assert!(client.claim_chat(&chat).is_some(), "переписка свободна");
    }

    /// 🔐 Сообщение, отданное серии, второй серии не достаётся: иначе
    /// параллельные проходы отправили бы его дважды.
    #[test]
    fn a_message_in_flight_is_not_taken_twice() {
        let (client, _dir) = open_client();
        let message = QueuedMessage {
            id: MessageId::from_uuid(uuid::Uuid::from_u128(11)),
            chat_id: ChatId::from_uuid(uuid::Uuid::from_u128(7)),
            text: "привет".to_owned(),
            descriptors: Vec::new(),
            reply_to: None,
            timestamp: Timestamp::from_millis(0),
        };

        assert!(!client.message_in_flight(&message.id));
        {
            let _held = client.hold_in_flight(std::slice::from_ref(&message));
            assert!(client.message_in_flight(&message.id));
        }
        // Доставка кончилась — сообщение снова видно очереди (сбой сети
        // вернул бы его в неё же).
        assert!(!client.message_in_flight(&message.id));
    }
}

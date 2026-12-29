// SPDX-License-Identifier: Apache-2.0

//! Имена, которыми назвались собеседники, — до сверки с сервером.
//!
//! Имя приходит вместе с ключом доступа (первое сообщение нового
//! собеседника), с копией отправленного со своего другого устройства и с
//! историей для нового. Это заявление: принимается оно, только если
//! discovery называет для него тот же ключ. Сверка — сеть, и посреди приёма
//! ей не место: он пишет в базу одной транзакцией.
//!
//! 🔴 Прежде сверка шла один раз, из памяти. Оборвалась связь или приложение
//! закрылось в этот миг — и чат оставался без имени навсегда: ключ доступа
//! собеседник присылает однажды, а без имени ему не ответить. Теперь имя ждёт
//! в базе и сверяется, пока сервер не ответит.
//!
//! 🔐 Ждущее имя стирается вместе с перепиской
//! ([`gasapp_storage::Storage::delete_chat`]) и через неделю само; пока его
//! сверяют, переписку могли отклонить — тогда ответ ничего не меняет.

use gasapp_net::client::Transport;
use gasapp_types::{ChatId, GasAppError, PublicKeyBytes, Result, Timestamp};

use super::{canonical_username, hex, parse_public_key, peer_account, Client};

/// Ждущие сверки: `claimed_name:<чат>` → когда названо, ключ, имя.
const CLAIM_PREFIX: &str = "claimed_name:";

/// Сколько имя ждёт сверки.
const KEEP_MILLIS: i64 = 7 * 24 * 60 * 60 * 1000;

/// Сервер не ответил — следующая попытка не раньше.
const RETRY_MILLIS: i64 = 30 * 1000;

/// Больше имён не ждёт: их число задают собеседники.
const MAX_WAITING: usize = 512;

/// Имён за один проход: каждое — круг через Tor.
const MAX_PER_PASS: usize = 32;

/// Названное имя.
struct Claim {
    at: i64,
    chat_id: ChatId,
    peer: PublicKeyBytes,
    name: String,
}

impl Claim {
    fn parse(key: &str, value: &str) -> Option<Self> {
        let chat = uuid::Uuid::parse_str(key.strip_prefix(CLAIM_PREFIX)?).ok()?;
        let mut parts = value.splitn(3, '\n');
        Some(Self {
            at: parts.next()?.parse().ok()?,
            peer: parse_public_key(parts.next()?).ok()?,
            name: canonical_username(parts.next()?).ok()?,
            chat_id: ChatId::from_uuid(chat),
        })
    }
}

impl<T: Transport> Client<T> {
    /// Запоминает имя, которым назвался собеседник. Без сети: зовётся
    /// посреди приёма, внутри его транзакции.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — запись не удалась.
    pub(super) fn note_claimed_name(
        &self,
        chat_id: &ChatId,
        peer: &PublicKeyBytes,
        name: &str,
        now: Timestamp,
    ) -> Result<()> {
        // Имя прислал собеседник — неканоничное не ищется вовсе.
        let Ok(name) = canonical_username(name) else {
            return Ok(());
        };
        // Под этим именем уже известен именно этот ключ — сверять нечего.
        if self
            .storage
            .contact_identity_by_username(&name)?
            .is_some_and(|known| known.as_slice() == peer.as_bytes())
        {
            return Ok(());
        }
        let key = format!("{CLAIM_PREFIX}{chat_id}");
        if self.storage.setting_text(&key)?.is_none()
            && self.storage.settings_text_with_prefix(CLAIM_PREFIX)?.len() >= MAX_WAITING
        {
            return Ok(());
        }
        self.storage.set_setting_text(
            &key,
            &format!("{}\n{}\n{name}", now.as_millis(), hex(peer.as_bytes())),
        )?;
        self.set_claims_due(Some(now));
        Ok(())
    }

    /// Сверяет ждущие имена с discovery. Возвращает, появилось ли хоть одно.
    ///
    /// Сервер не ответил — остальные ждут: повтор — со следующим приёмом, не
    /// раньше чем через полминуты.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — сбой базы; сетевые сбои не ошибка.
    pub(super) fn accept_claimed_names(&self, now: Timestamp) -> Result<bool> {
        {
            let mut due = self.claims_due.lock().map_err(|_| GasAppError::Storage)?;
            let wait = due.map(|at| at.as_millis().saturating_sub(now.as_millis()));
            // Часы телефона перевели назад — не ждать прежнего времени.
            if !wait.is_some_and(|wait| wait <= 0 || wait > RETRY_MILLIS) {
                return Ok(false);
            }
            // Названное во время прохода поставит отметку заново.
            *due = None;
        }

        let waiting = self.storage.settings_text_with_prefix(CLAIM_PREFIX)?;
        let more = waiting.len() > MAX_PER_PASS;
        let mut named = false;
        for (key, value) in waiting.into_iter().take(MAX_PER_PASS) {
            let claim = Claim::parse(&key, &value)
                .filter(|claim| now.as_millis().saturating_sub(claim.at) <= KEEP_MILLIS);
            if let Some(claim) = claim {
                match self.settle_claim(&key, &value, &claim, now) {
                    Ok(accepted) => named |= accepted,
                    Err(error) => {
                        self.set_claims_due(Some(Timestamp::from_millis(
                            now.as_millis().saturating_add(RETRY_MILLIS),
                        )));
                        return match error {
                            GasAppError::Network => Ok(named),
                            other => Err(other),
                        };
                    }
                }
            }
            // Пока шёл запрос, собеседник мог назваться заново — новое ждёт.
            if self.storage.setting_text(&key)?.as_deref() == Some(value.as_str()) {
                self.storage.delete_setting_text(&key)?;
            }
        }
        if more {
            self.set_claims_due(Some(now));
        }
        Ok(named)
    }

    /// Принимает имя, если оно его.
    ///
    /// 🔐 Заявленное имя сверяется с discovery: сервер обязан отдать
    /// по нему тот же identity-ключ, что у отправителя. Иначе
    /// назвавшийся чужим именем получил бы наш ответ — точнее, ответ
    /// ушёл бы настоящему владельцу имени, в другой чат, и человек
    /// не понял бы, кому написал.
    fn settle_claim(&self, key: &str, value: &str, claim: &Claim, now: Timestamp) -> Result<bool> {
        // Через кеш: квитанция этому собеседнику, которая уходит следом,
        // возьмёт тот же ответ, а не спросит сервер второй раз.
        let found = match self.discover_for_send(&claim.name, now) {
            Ok(found) => found,
            Err(GasAppError::Network) => return Err(GasAppError::Network),
            // Нет такого имени.
            Err(_) => return Ok(false),
        };
        let Ok(advertised) = parse_public_key(&found.identity_key) else {
            return Ok(false);
        };
        if advertised != claim.peer {
            return Ok(false);
        }
        // 🔐 Переписку отклонили, пока шёл запрос, — и имя стёрто с ней.
        if self.storage.setting_text(key)?.as_deref() != Some(value) {
            return Ok(false);
        }

        self.storage.save_contact(
            &peer_account(&claim.peer),
            claim.peer.as_bytes(),
            Some(&claim.name),
            Some(&claim.chat_id),
            now,
        )?;

        // Пост-квантовая половина собеседника, начавшего переписку:
        // без неё safety number не посчитать. Подмена здесь — запись
        // в журнал и отказ при отправке, но не повод потерять имя.
        let _ = self.verified_peer_pq(&found, &advertised, now);

        Ok(true)
    }

    fn set_claims_due(&self, at: Option<Timestamp>) {
        if let Ok(mut due) = self.claims_due.lock() {
            *due = at;
        }
    }
}

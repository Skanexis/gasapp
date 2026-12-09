// SPDX-License-Identifier: Apache-2.0

//! Пост-квантовая половина identity в клиенте.
//!
//! * своя: seed ML-DSA-65 в зашифрованной базе, публикация на сервере
//!   (при регистрации, у прежних аккаунтов — обслуживанием ключей);
//! * чужая: приходит от сервера вместе с классическим ключом.
//!   Принимается, только если
//!   1. привязана к классическому ключу собеседника гибридной подписью
//!      (`pq_identity::verify_binding`) — иначе сервер выдал бы свой
//!      ML-DSA-ключ рядом с настоящим классическим;
//!   2. её хеш совпадает с запомненным при первой встрече или со ссылки
//!      собеседника — иначе это подмена, `IdentityChanged`.
//!
//! Хеш пост-квантовой половины входит в safety number: сверка вживую
//! покрывает обе половины.

use gasapp_net::api::DiscoveryResponse;
use gasapp_net::client::Transport;
use gasapp_protocol::keys::IdentityKeyPair;
use gasapp_protocol::pq_identity::{self, PqIdentityKeyPair, PQ_SEED_LEN};
use gasapp_protocol::{Fingerprint, SafetyNumber};
use gasapp_types::{AccountId, GasAppError, PublicKeyBytes, Result, Timestamp};
use rand_core::RngCore;

use super::{hex, parse_public_key, peer_account, unhex, Client};

impl<T: Transport> Client<T> {
    /// Своя пост-квантовая половина; заводится при первом обращении.
    pub(super) fn own_pq_identity(&self) -> Result<PqIdentityKeyPair> {
        if let Some((seed, _)) = self.storage.own_pq_identity()? {
            return Ok(PqIdentityKeyPair::from_seed(&seed));
        }

        let mut seed = zeroize::Zeroizing::new([0u8; PQ_SEED_LEN]);
        rand_core::OsRng.fill_bytes(seed.as_mut());
        self.storage.init_own_pq_identity(&seed)?;

        // Перечитывается: при гонке двух потоков в базе останется первый.
        let (stored, _) = self
            .storage
            .own_pq_identity()?
            .ok_or(GasAppError::Storage)?;

        Ok(PqIdentityKeyPair::from_seed(&stored))
    }

    /// Открытая часть и привязка — если своя половина ещё не опубликована.
    pub(super) fn pending_pq_publication(
        &self,
        identity: &IdentityKeyPair,
    ) -> Result<Option<(String, String)>> {
        let published = self
            .storage
            .own_pq_identity()?
            .is_some_and(|(_, published)| published.is_some());

        if published {
            return Ok(None);
        }

        let pq = self.own_pq_identity()?;

        Ok(Some((
            hex(&pq.public()),
            hex(&pq_identity::bind(identity, &pq)?),
        )))
    }

    /// Хеш пост-квантовой половины своего **аккаунта**: на подключённом
    /// устройстве — записанной при связывании, иначе — своей
    /// (`docs/protocol/MULTI-DEVICE.md`).
    pub(super) fn own_pq_hash(&self) -> Result<[u8; 32]> {
        if let Some((_, account_pq)) = self.storage.own_account_identity()? {
            return Ok(pq_identity::pq_identity_hash(&account_pq));
        }
        Ok(pq_identity::pq_identity_hash(
            &self.own_pq_identity()?.public(),
        ))
    }

    /// 🔐 Пост-квантовая половина собеседника из ответа discovery —
    /// проверенная привязкой и сверенная с запомненной.
    ///
    /// Первая встреча запоминает хеш (доверие при первом использовании —
    /// как у классического ключа; писать всё равно можно только после
    /// сверки или по ссылке). Несовпадение — подмена: `IdentityChanged`
    /// и запись в журнал безопасности.
    ///
    /// # Errors
    ///
    /// * [`GasAppError::Uninitialized`] — у собеседника нет
    ///   пост-квантовой половины: без неё гибридные подписи не проверить;
    /// * [`GasAppError::InvalidSignature`] — привязка не сходится;
    /// * [`GasAppError::IdentityChanged`] — половина не та, что запомнена.
    pub(super) fn verified_peer_pq(
        &self,
        peer: &DiscoveryResponse,
        peer_identity: &PublicKeyBytes,
        now: Timestamp,
    ) -> Result<Vec<u8>> {
        let (Some(public), Some(binding)) = (&peer.pq_identity_key, &peer.identity_binding) else {
            return Err(GasAppError::Uninitialized);
        };

        let public = unhex(public)?;
        pq_identity::verify_binding(peer_identity, &public, &unhex(binding)?)?;

        self.remember_peer_pq(&peer_account(peer_identity), &public, now)?;

        Ok(public)
    }

    /// Сверяет хеш пост-квантовой половины с запомненным; запоминает,
    /// если его ещё нет.
    pub(super) fn remember_peer_pq(
        &self,
        account: &AccountId,
        pq_public: &[u8],
        now: Timestamp,
    ) -> Result<()> {
        let hash = pq_identity::pq_identity_hash(pq_public);

        match self.storage.contact_pq_hash(account)? {
            Some(known) if known == hash => Ok(()),
            Some(_) => {
                self.storage
                    .log_security_event("pq_identity_changed", None, now)?;

                Err(GasAppError::IdentityChanged)
            }
            None => self.storage.set_contact_pq_hash(account, &hash),
        }
    }

    /// Добирает пост-квантовые половины контактов, у которых её ещё нет.
    ///
    /// 🔴 Прежде её добирал экран сверки — в тот самый миг, когда человек
    /// его открыл: круг через Tor, и при любом сбое вместо цифр
    /// «код пока не удалось получить». У контактов, заведённых до
    /// пост-квантовой половины или из входящего сообщения старого
    /// клиента, экран не работал вовсе.
    ///
    /// Теперь это делается заранее, в окне обслуживания (замок ядра
    /// отпускается на время запроса), и код безопасности показывается
    /// без сети — мгновенно.
    ///
    /// Возвращает, скольким контактам половина добрана. Сбой по одному
    /// контакту не мешает остальным: следующий проход попробует снова.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — список контактов не прочитался.
    pub fn fill_missing_contact_pq(&self, now: Timestamp, limit: usize) -> Result<usize> {
        // 🔐 Окно обслуживания: на время каждого запроса платформа
        // отпускает замок ядра — иначе этот добор держал бы его все свои
        // круги через Tor и стал бы той самой задержкой, от которой
        // он избавляет. Проверки от этого не меняются: ответ сверяется
        // с известным ключом и записывается уже после него.
        let _window = super::yielding::maintenance_window();
        let mut filled = 0;
        for row in self.storage.list_contacts(u32::MAX)? {
            if filled >= limit {
                break;
            }
            // Заменённый ключ не трогаем: имя ведёт уже к другому,
            // и discovery по нему ответил бы про новый.
            if row.replaced {
                continue;
            }
            let Some(name) = row.username.clone() else {
                continue;
            };
            if self.storage.contact_pq_hash(&row.account_id)?.is_some() {
                continue;
            }
            let Ok(identity) = row
                .identity_key
                .as_slice()
                .try_into()
                .map(PublicKeyBytes::new)
            else {
                continue;
            };
            // Этот контакт — не тот ключ, что сервер называет для имени
            // (смена ключа): половину добирать нечему, решает человек.
            let Ok(found) = self.discover_for_receipt(&name, now) else {
                continue;
            };
            if parse_public_key(&found.identity_key).ok() != Some(identity) {
                continue;
            }
            // 🔐 Проверки те же, что на экране сверки: привязка к
            // классическому ключу и совпадение с запомненным хешем.
            if self.verified_peer_pq(&found, &identity, now).is_ok() {
                filled = filled.saturating_add(1);
            }
        }

        Ok(filled)
    }

    /// Safety number по гибридным отпечаткам: классический ключ ‖ хеш
    /// пост-квантовой половины с каждой стороны.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Uninitialized`] — пост-квантовая половина
    /// собеседника ещё не известна.
    pub(super) fn hybrid_safety_number(
        &self,
        own: &PublicKeyBytes,
        peer: &PublicKeyBytes,
    ) -> Result<SafetyNumber> {
        let peer_hash = self
            .storage
            .contact_pq_hash(&peer_account(peer))?
            .ok_or(GasAppError::Uninitialized)?;

        let own_print =
            Fingerprint::compute_hybrid(own, &self.own_pq_hash()?, peer_account(own).as_bytes());
        let peer_print =
            Fingerprint::compute_hybrid(peer, &peer_hash, peer_account(peer).as_bytes());

        Ok(SafetyNumber::new(&own_print, &peer_print))
    }
}

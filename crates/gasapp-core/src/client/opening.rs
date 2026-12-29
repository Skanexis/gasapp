// SPDX-License-Identifier: Apache-2.0

//! Внешний слой входящих: sealed sender снимается до записи в базу.
//!
//! Конверт запечатан на ключ получателя и несёт сертификат отправителя,
//! подписанный сервером (`client::sealed`). Здесь слой снимается, а
//! сертификат проверяется — для всей пачки сразу и **до** того, как приём
//! открывает транзакцию.
//!
//! # 🔴 Почему отдельно от приёма
//!
//! Прежде это делалось посреди приёма, внутри транзакции, и заодно
//! обновлялся собственный сертификат: он живёт сутки, так что почти каждое
//! утро первый приём шёл за ним в сеть. Отсюда три беды:
//!
//! 1. **Терялись сообщения.** Любая ошибка — и обрыв сети — значила
//!    «конверт не читается», а нечитаемое подтверждается, и сервер его
//!    удаляет. Оборвался Tor на запросе сертификата — пропадало всё, что
//!    пришло за ночь.
//! 2. **База стояла запертой на запись**, пока шёл запрос через Tor:
//!    «отправить» в эти секунды отвечало «база занята».
//! 3. **Телефон ходил в сеть по чужой команде**: конверт с поддельным
//!    сертификатом (его соберёт любой, кто знает открытые ключи) заставлял
//!    спросить ключ сервера заново — каждый.
//!
//! Теперь чужие сертификаты проверяются известным ключом сервера, свежесть
//! своего приёму безразлична. Не сошлась подпись — сервер, возможно, сменил
//! ключ: он спрашивается заново, но не чаще раза в минуту
//! ([`RECHECK_MILLIS`]). Спросить не вышло — конверт остаётся на сервере и
//! придёт снова.

use gasapp_net::api::EnvelopeResponse;
use gasapp_net::client::Transport;
use gasapp_protocol::keys::IdentityKeyPair;
use gasapp_protocol::mlkem::MlKem1024PrivateKey;
use gasapp_protocol::sealed_sender::{self, SenderCertificate};
use gasapp_protocol::x25519::X25519PrivateKey;
use gasapp_types::{GasAppError, PrivateKeyBytes, PublicKeyBytes, Result, Timestamp};

use super::sealed::validity_moment;
use super::{unhex, Client};

/// Сколько верить ответу «ключ сервера прежний»: пока он свеж, следующий
/// несошедшийся сертификат — подделка, а не смена ключа.
const RECHECK_MILLIS: i64 = 60 * 1000;

/// Сколько не спрашивать снова, если ключ спросить не вышло (нет сети).
const RETRY_MILLIS: i64 = 10 * 1000;

/// Конверт без внешнего слоя.
pub(super) enum Opened {
    /// Можно расшифровывать.
    Ready {
        /// Внутренний конверт — сообщение сессии или её начало.
        envelope: Vec<u8>,
        /// Проверенный сертификат отправителя; `None` — конверт не запечатан
        /// (такой приём не примет).
        certificate: Option<SenderCertificate>,
    },
    /// Уже обработан: подтвердить молча.
    Repeat,
    /// Не читается и не прочтётся: подтвердить, чтобы не заслонял очередь.
    Unreadable,
    /// Сертификат не сошёлся с известным ключом сервера, а спросить новый не
    /// вышло: не трогать — сервер пришлёт снова.
    Undecided,
}

/// Чем закончился последний вопрос о ключе сервера.
#[derive(Clone, Copy)]
pub(super) struct ServerKeyCheck {
    at: Timestamp,
    /// Сервер ответил; `false` — сети не было.
    answered: bool,
}

/// Чем снимается внешний слой — читается один раз на пачку.
struct OpeningKeys {
    identity: X25519PrivateKey,
    kem: MlKem1024PrivateKey,
    /// Выведенные ключи ML-KEM: читаются, только если действующий не подошёл.
    retired: Option<Vec<MlKem1024PrivateKey>>,
    server: PublicKeyBytes,
}

impl<T: Transport> Client<T> {
    /// Снимает внешний слой с пачки конвертов, по порядку.
    ///
    /// В сеть идёт в двух случаях: ключа сервера ещё нет (первый приём после
    /// регистрации) или сертификат с ним не сошёлся (не чаще раза в минуту).
    ///
    /// # Errors
    ///
    /// [`GasAppError::Network`] — ключа сервера нет, и спросить его не вышло:
    /// приём не начат, конверты не подтверждены;
    /// [`GasAppError::Storage`] — чтение не удалось.
    pub(super) fn open_envelopes(
        &self,
        identity: &IdentityKeyPair,
        envelopes: &[EnvelopeResponse],
        now: Timestamp,
    ) -> Result<Vec<Opened>> {
        let mut keys = OpeningKeys {
            identity: X25519PrivateKey::from_bytes(PrivateKeyBytes::new(
                *identity.private().expose_secret(),
            ))?,
            kem: self.own_sealed_kem_key()?,
            retired: None,
            server: match self.storage.sender_certificate()? {
                Some(stored) => PublicKeyBytes::new(stored.server_key),
                None => self.ensure_certificate(identity, now, false)?.1,
            },
        };
        envelopes
            .iter()
            .map(|envelope| {
                // Уже обработан (подтверждение тогда не дошло): сервер выдал
                // его снова. Сессия ушла вперёд, и расшифровка дала бы ложное
                // «нечитаемое» или «повтор» в журнале.
                if self.storage.envelope_processed(&envelope.envelope_id)? {
                    return Ok(Opened::Repeat);
                }
                let Ok(wire) = unhex(&envelope.ciphertext) else {
                    return Ok(Opened::Unreadable);
                };
                self.open_one(
                    identity,
                    &mut keys,
                    wire,
                    validity_moment(envelope.queued_at_bucketed, now),
                    now,
                )
            })
            .collect()
    }

    fn open_one(
        &self,
        identity: &IdentityKeyPair,
        keys: &mut OpeningKeys,
        wire: Vec<u8>,
        moment: i64,
        now: Timestamp,
    ) -> Result<Opened> {
        if !sealed_sender::is_sealed(&wire) {
            return Ok(Opened::Ready {
                envelope: wire,
                certificate: None,
            });
        }
        // 🔐 Действующий ключ, затем выведенные — от новых к старым:
        // конверт, запечатанный до смены, ещё может лежать в очереди.
        // Неверный ключ ML-KEM не ломает ничего: неявный отказ даёт
        // случайный секрет, и AES-GCM отвергает тег.
        let mut contents = sealed_sender::unseal(&keys.identity, &keys.kem, &wire).ok();
        if contents.is_none() {
            if keys.retired.is_none() {
                keys.retired = Some(
                    self.storage
                        .retired_sealed_kems()?
                        .into_iter()
                        .map(MlKem1024PrivateKey::from_seed)
                        .collect(),
                );
            }
            contents = keys
                .retired
                .iter()
                .flatten()
                .find_map(|kem| sealed_sender::unseal(&keys.identity, kem, &wire).ok());
        }
        let Some(contents) = contents else {
            return Ok(Opened::Unreadable);
        };

        match contents.certificate.verify(&keys.server, moment) {
            Ok(()) => {}
            // Подпись не та — возможно, сервер сменил ключ.
            Err(GasAppError::InvalidSignature) => match self.recheck_server_key(identity, now) {
                Ok(Some(fresh)) => {
                    keys.server = fresh;
                    if contents.certificate.verify(&keys.server, moment).is_err() {
                        return Ok(Opened::Unreadable);
                    }
                }
                Err(GasAppError::Network) => return Ok(Opened::Undecided),
                Ok(None) | Err(_) => return Ok(Opened::Unreadable),
            },
            // Подпись верна, но сертификат просрочен: ключ тут ни при чём.
            Err(_) => return Ok(Opened::Unreadable),
        }
        Ok(Opened::Ready {
            envelope: contents.envelope,
            certificate: Some(contents.certificate),
        })
    }

    /// Спрашивает ключ сервера заново — вместе со своим сертификатом, с теми
    /// же проверками. `None` — недавно спрашивали, ключ прежний.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Network`] — сервер недоступен (сейчас или только что).
    fn recheck_server_key(
        &self,
        identity: &IdentityKeyPair,
        now: Timestamp,
    ) -> Result<Option<PublicKeyBytes>> {
        let last = *self
            .server_key_check
            .lock()
            .map_err(|_| GasAppError::Storage)?;
        if let Some(last) = last {
            let passed = now.as_millis().saturating_sub(last.at.as_millis());
            if last.answered && (0..RECHECK_MILLIS).contains(&passed) {
                return Ok(None);
            }
            if !last.answered && (0..RETRY_MILLIS).contains(&passed) {
                return Err(GasAppError::Network);
            }
        }
        let asked = self
            .ensure_certificate(identity, now, true)
            .map(|(_, server_key)| server_key);
        *self
            .server_key_check
            .lock()
            .map_err(|_| GasAppError::Storage)? = Some(ServerKeyCheck {
            at: now,
            answered: !matches!(asked, Err(GasAppError::Network)),
        });
        asked.map(Some)
    }
}

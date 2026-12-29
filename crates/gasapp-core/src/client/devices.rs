// SPDX-License-Identifier: Apache-2.0

//! Доставка всем устройствам собеседника (`docs/protocol/MULTI-DEVICE.md`, §4).
//!
//! Список устройств собеседника приходит с discovery подписанным ключом его
//! аккаунта — тем, что уже сверен (код безопасности, KT). Сообщение
//! шифруется отдельно для каждого устройства из **проверенного** списка:
//! своя сессия Double Ratchet, свой ключ sealed sender, своя доставка.
//!
//! 🔐 Правило версий ([`check_succession`]): список старше запомненного —
//! сервер отдаёт прошлое (например, с отключённым устройством); тогда
//! берётся запомненный. Та же версия с другим содержимым — подделка:
//! отправка отменяется, событие — в журнал.
//!
//! Нет списка (одно устройство либо прежний сервер) — как раньше: одно,
//! первое устройство, ключ устройства — ключ аккаунта.

use gasapp_net::api::{DiscoveryResponse, SealedSendRequest};
use gasapp_net::client::Transport;
use gasapp_protocol::device_list::{self, check_succession, Membership, SignedDeviceList};
use gasapp_protocol::keys::IdentityKeyPair;
use gasapp_storage::devices::{KnownDevice, StoredDeviceList};
use gasapp_types::{ChatId, GasAppError, Plaintext, PublicKeyBytes, Result, Timestamp};
use rand_core::{CryptoRng, RngCore};

use gasapp_protocol::content::Content;
use gasapp_storage::requests::ChatRequest;
use gasapp_storage::MessageStatus;
use gasapp_types::MessageId;

use super::{derive_chat_id, parse_public_key, peer_account, unhex, verified_sealed_kem, Client};
use crate::session;

/// Есть ли у аккаунта другие устройства — копии отправленного идут только
/// тогда (иначе лишний запрос discovery на каждое сообщение).
pub(crate) const MULTI_DEVICE_SETTING: &str = "multi_device";

/// Список устройств старше этого — только основному устройству.
pub(crate) const MAX_LIST_AGE_MILLIS: i64 = 30 * 24 * 60 * 60 * 1000;

/// Сколько отправка верит своим устройствам из памяти.
const OWN_TARGETS_TTL_MILLIS: i64 = 6 * 60 * 60 * 1000;

/// Как часто приём обновляет свои устройства.
const OWN_TARGETS_REFRESH_MILLIS: i64 = 60 * 60 * 1000;

/// Устройство собеседника, которому доставляется сообщение.
#[derive(Debug, Clone)]
pub(crate) struct Target {
    /// Устройство (UUID строкой) — им адресуются bundle и доставка.
    pub device_id: String,
    /// Identity-ключ устройства.
    pub identity: PublicKeyBytes,
    /// Пост-квантовая половина его identity.
    pub pq: Vec<u8>,
    /// Проверенный ключ ML-KEM sealed sender устройства.
    pub kem: Vec<u8>,
    /// Отпечаток ответа discovery, из которого взято устройство
    /// (`gasapp_net::api::discovery_digest`): уходит с конвертом, и узел
    /// отвечает `409`, если с тех пор что-то изменилось. `None` — прежний
    /// узел, не сверяющий отпечаток.
    pub digest: Option<String>,
}

impl<T: Transport> Client<T> {
    /// Устройства собеседника для отправки.
    ///
    /// `account`, `account_pq`, `account_kem` — ключи аккаунта, уже
    /// проверенные вызывающим (`check_advertised_identity`,
    /// `verified_peer_pq`, `verified_sealed_kem`).
    ///
    /// # Errors
    ///
    /// * [`GasAppError::InvalidSignature`] — список не подписан ключом
    ///   аккаунта;
    /// * [`GasAppError::IdentityChanged`] — две разные версии списка под
    ///   одним номером;
    /// * [`GasAppError::SessionNotFound`] — устройств для доставки нет.
    pub(crate) fn peer_targets(
        &self,
        peer: &DiscoveryResponse,
        account: &PublicKeyBytes,
        account_pq: &[u8],
        account_kem: &[u8],
        now: Timestamp,
    ) -> Result<Vec<Target>> {
        let Some(list_hex) = peer.device_list.as_deref() else {
            // Одно устройство: его ключ — ключ аккаунта.
            let device_id = peer
                .device_ids
                .first()
                .cloned()
                .ok_or(GasAppError::SessionNotFound)?;
            return Ok(vec![Target {
                device_id,
                identity: *account,
                pq: account_pq.to_vec(),
                kem: account_kem.to_vec(),
                digest: peer.digest.clone(),
            }]);
        };

        let signed = SignedDeviceList::verify(&unhex(list_hex)?, account, account_pq)?;
        // 🔐 Список старше 30 дней — только основному устройству: свежий
        // основное переподписывает раз в неделю, а старый сервер мог
        // придержать — с давно отключённым телефоном в нём.
        if now.as_millis().saturating_sub(signed.list.issued_at_millis) > MAX_LIST_AGE_MILLIS {
            self.storage
                .log_security_event("device_list_stale", None, now)?;
            let device_id = signed
                .list
                .devices
                .iter()
                .find(|entry| entry.identity == *account)
                .map(|entry| uuid::Uuid::from_bytes(entry.device_id).to_string())
                .filter(|id| peer.device_ids.contains(id))
                .ok_or(GasAppError::SessionNotFound)?;
            return Ok(vec![Target {
                device_id,
                identity: *account,
                pq: account_pq.to_vec(),
                kem: account_kem.to_vec(),
                digest: peer.digest.clone(),
            }]);
        }
        let proofs = memberships(peer);
        let devices = self.accept_device_list(account, &signed, &proofs, now)?;

        let mut targets = Vec::with_capacity(devices.len());
        for device in devices {
            let device_id = uuid::Uuid::from_bytes(device.device_id).to_string();
            // Сервер не знает устройства — оно отключено либо ещё не
            // завершило связывание: доставлять некуда.
            if !peer.device_ids.contains(&device_id) {
                continue;
            }
            let kem = if device.identity == *account {
                Some(account_kem.to_vec())
            } else {
                device_kem(peer, &device_id, &device)
            };
            // Ключа sealed sender ещё нет — устройство только подключено и
            // не выложило ключи: ему — со следующим сообщением.
            if let Some(kem) = kem {
                targets.push(Target {
                    device_id,
                    identity: device.identity,
                    pq: device.pq_identity,
                    kem,
                    digest: peer.digest.clone(),
                });
            }
        }
        if targets.is_empty() {
            return Err(GasAppError::SessionNotFound);
        }
        Ok(targets)
    }

    /// Принимает проверенный список по правилу версий и запоминает его.
    /// Возвращает устройства, которым доставлять.
    fn accept_device_list(
        &self,
        account: &PublicKeyBytes,
        signed: &SignedDeviceList,
        proofs: &[Membership],
        now: Timestamp,
    ) -> Result<Vec<KnownDevice>> {
        let stored = self.storage.device_list(account)?;
        match check_succession(
            stored.as_ref().map(|list| (list.version, list.digest)),
            signed,
        ) {
            Ok(()) => {}
            // Сервер отдаёт прошлую версию — доставляем по запомненной.
            Err(GasAppError::InvalidSignature) => {
                self.storage
                    .log_security_event("device_list_rollback", None, now)?;
                return self.storage.known_devices(account);
            }
            Err(error) => {
                self.storage
                    .log_security_event("device_list_equivocation", None, now)?;
                return Err(error);
            }
        }

        // 🔐 Подключённое устройство — только с подписью членства: иначе
        // список назвал бы «своим» ключ чужого устройства, и его сообщения
        // попадали бы не в тот чат.
        let devices: Vec<KnownDevice> = device_list::proven_devices(&signed.list, proofs)
            .iter()
            .map(|entry| KnownDevice {
                device_id: entry.device_id,
                identity: entry.identity,
                pq_identity: entry.pq_identity.clone(),
            })
            .collect();

        let before = self.storage.known_devices(account)?;
        // Та же версия, но доверенных стало больше: подпись членства
        // подключённого устройства появляется в discovery, когда оно
        // выложит ключи, — позже, чем список.
        if stored.as_ref().map(|list| list.version) != Some(signed.list.version)
            || before.len() != devices.len()
            || devices.iter().any(|device| !before.contains(device))
        {
            if !before.is_empty() && devices.iter().any(|device| !before.contains(device)) {
                // Подключено новое устройство собеседника — в журнал; в чате
                // это покажет интерфейс (этап 5).
                self.storage
                    .log_security_event("contact_device_added", None, now)?;
            }
            self.storage.save_device_list(
                account,
                &StoredDeviceList {
                    version: signed.list.version,
                    digest: signed.digest(),
                    signed: signed.to_bytes(),
                },
                &devices,
                now,
            )?;
        }
        Ok(devices)
    }

    /// Шифрует и доставляет содержимое каждому устройству собеседника.
    ///
    /// С каждым устройством — своя сессия (`device_session_id`); новой
    /// сессии первым уходит ключ доступа, как прежде. Успех — если
    /// доставлено хотя бы одному устройству: недоступное устройство не
    /// должно лишать сообщения остальные.
    ///
    /// ⚡ Конверты всем устройствам запечатываются заранее и уходят
    /// одновременно (`send_sealed_all`): собеседнику с телефоном и
    /// компьютером сообщение уходит за один круг до сервера, а не за два.
    ///
    /// # Errors
    ///
    /// Первая ошибка, если не доставлено ни одному.
    ///
    /// `quiet` — служебное содержимое ([`Content::is_quiet`]): получателя
    /// будит сокет, но не пуш.
    ///
    /// Возвращает номера принятых конвертов, о которых можно спросить
    /// «дошло ли до телефона» (`client::reached`): ушедших с ключом
    /// доступа. О первом контакте по работе сервер не отвечает.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn send_to_devices<R: RngCore + CryptoRng>(
        &self,
        identity: &IdentityKeyPair,
        chat_id: &ChatId,
        account: &PublicKeyBytes,
        targets: &[Target],
        plaintext: &Plaintext,
        quiet: bool,
        now: Timestamp,
        rng: &mut R,
    ) -> Result<Vec<String>> {
        let (sealed, mut first_error) = self.seal_to_devices(
            identity, chat_id, account, targets, plaintext, quiet, now, rng,
        )?;
        let ready: Vec<SealedSendRequest> =
            sealed.into_iter().map(|(_, request)| request).collect();

        // Состояние сессий к этому моменту сохранено: на время запросов
        // платформа может уступить замок ядра (`client::yielding`).
        let outcomes = if ready.is_empty() {
            Vec::new()
        } else {
            let _delivering = super::yielding::Delivering::start();
            self.api.send_sealed_all(&ready)
        };

        let mut delivered = 0usize;
        let mut numbers = Vec::new();
        for (request, outcome) in ready.iter().zip(outcomes) {
            let number = outcome.as_ref().ok().cloned();
            match self.delivered(account, outcome, now) {
                Ok(()) => {
                    delivered = delivered.saturating_add(1);
                    if request.access_key.is_some() {
                        numbers.extend(number);
                    }
                }
                Err(error) => {
                    first_error.get_or_insert(error);
                }
            }
        }

        if delivered > 0 {
            Ok(numbers)
        } else {
            Err(first_error.unwrap_or(GasAppError::SessionNotFound))
        }
    }

    /// Шифрует содержимое каждому устройству и запечатывает конверты —
    /// без отправки. Возвращает конверты с номером устройства в `targets`
    /// и первую ошибку тех, кому запечатать не вышло.
    ///
    /// Сессии сохранены до возврата: см. порядок операций. Новой сессии
    /// первым уходит ключ доступа (`send_own_access_key`) — это сеть.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — ключи или состояние не прочитались.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn seal_to_devices<R: RngCore + CryptoRng>(
        &self,
        identity: &IdentityKeyPair,
        chat_id: &ChatId,
        account: &PublicKeyBytes,
        targets: &[Target],
        plaintext: &Plaintext,
        quiet: bool,
        now: Timestamp,
        rng: &mut R,
    ) -> Result<(Vec<(usize, SealedSendRequest)>, Option<GasAppError>)> {
        let mut first_error = None;
        let shared = self.knows_our_access_key(identity, account)?;

        let mut ready = Vec::with_capacity(targets.len());
        for (index, target) in targets.iter().enumerate() {
            let session_id = session::device_session_id(chat_id, account, &target.identity);
            let sealed = (|| {
                let existing = self.storage.load_session(&session_id)?;
                let state = match existing {
                    Some(state) if shared => state,
                    other => {
                        let state = self.send_own_access_key(
                            identity,
                            account,
                            &session_id,
                            other,
                            target,
                            now,
                            rng,
                        )?;
                        // Пока ключ доступа шёл, замок ядра мог быть уступлен
                        // приёму (`client::yielding`), и входящее от этого
                        // устройства продвинуло сессию: продолжать —
                        // сохранённую, а не копию в памяти.
                        self.storage.load_session(&session_id)?.unwrap_or(state)
                    }
                };
                let outgoing = session::continue_session(&state, plaintext)?;
                // Сессия сохраняется до отправки: см. порядок операций.
                self.storage
                    .save_session(&session_id, &outgoing.session, now)?;
                self.seal_for(identity, account, target, &outgoing.envelope, now, rng)
            })();
            match sealed {
                Ok(mut request) => {
                    request.quiet = quiet;
                    ready.push((index, request));
                }
                Err(error) => {
                    first_error.get_or_insert(error);
                }
            }
        }
        Ok((ready, first_error))
    }

    /// Знает ли аккаунт наш ключ доступа: свои устройства — всегда.
    fn knows_our_access_key(
        &self,
        identity: &IdentityKeyPair,
        account: &PublicKeyBytes,
    ) -> Result<bool> {
        Ok(*account == self.own_account(identity)?
            || self
                .storage
                .access_key_shared_with(&peer_account(account))?)
    }

    /// Серия сообщений одному устройству — без отправки. Итог по каждому на
    /// его месте; `None` — не пробовалось (сеть пропала раньше).
    ///
    /// ⚡ С устройством, у которого сессия уже есть, вся серия шифруется в
    /// памяти, и состояние сохраняется один раз: прежде каждое сообщение
    /// отдельно читало и записывало сессию, а запись состояния — это сброс
    /// на диск и точка журнала (двадцать сообщений — двести миллисекунд под
    /// замком ядра).
    ///
    /// 🔐 Сохранено до возврата, то есть до отправки: порядок операций тот
    /// же. Не записалось — серия не уходит. Сети между чтением и записью
    /// состояния нет, замок ядра здесь никому не уступается.
    #[allow(clippy::too_many_arguments)]
    fn seal_series<R: RngCore + CryptoRng>(
        &self,
        identity: &IdentityKeyPair,
        chat_id: &ChatId,
        account: &PublicKeyBytes,
        target: &Target,
        alone: bool,
        plaintexts: &[Plaintext],
        now: Timestamp,
        rng: &mut R,
    ) -> Result<Vec<Option<Result<SealedSendRequest>>>> {
        let session_id = session::device_session_id(chat_id, account, &target.identity);
        let mut outcomes: Vec<Option<Result<SealedSendRequest>>> =
            Vec::with_capacity(plaintexts.len());
        let mut rest = plaintexts;
        // Сколько раз можно споткнуться о сеть, начиная разговор. 🔴 Прежде
        // пробовало каждое сообщение серии: без сети двадцать сообщений
        // двадцать раз ждали ответа под замком ядра. Единственное
        // устройство останавливается сразу — следующее сообщение не обгонит
        // неушедшее; у нескольких — ещё одна попытка, чтобы это устройство
        // не лишилось всей серии из-за одного обрыва.
        let mut attempts = if alone { 1u8 } else { 2 };

        let mut state = loop {
            if self.knows_our_access_key(identity, account)? {
                if let Some(state) = self.storage.load_session(&session_id)? {
                    break state;
                }
            }
            // Сессии ещё нет либо собеседник не получил наш ключ доступа:
            // сообщение идёт обычным путём, он передаст и ключ.
            let Some((plaintext, tail)) = rest.split_first() else {
                return Ok(outcomes);
            };
            let (mut sealed, error) = self.seal_to_devices(
                identity,
                chat_id,
                account,
                std::slice::from_ref(target),
                plaintext,
                false,
                now,
                rng,
            )?;
            rest = tail;
            if let Some((_, request)) = sealed.pop() {
                outcomes.push(Some(Ok(request)));
                continue;
            }
            let error = error.unwrap_or(GasAppError::SessionNotFound);
            if matches!(error, GasAppError::Network) {
                attempts = attempts.saturating_sub(1);
            }
            outcomes.push(Some(Err(error)));
            if attempts == 0 {
                outcomes.resize_with(plaintexts.len(), || None);
                return Ok(outcomes);
            }
        };
        if rest.is_empty() {
            return Ok(outcomes);
        }

        let sealing = self.sealing_for(identity, account, now)?;
        for plaintext in rest {
            let sealed = session::continue_session(&state, plaintext).and_then(|outgoing| {
                state = outgoing.session;
                sealing.seal(target, &outgoing.envelope, rng)
            });
            outcomes.push(Some(sealed));
        }
        self.storage.save_session(&session_id, &state, now)?;
        Ok(outcomes)
    }

    /// Серия содержимого всем устройствам собеседника: каждое — по
    /// порядку, и каждому устройству вся серия — одним запросом
    /// (`send_sealed_series`), разным устройствам — одновременно.
    ///
    /// ⚡ Десять сообщений подряд прежде шли десятью кругами через Tor, по
    /// одному: порядок требовал дождаться каждого. Теперь — одним.
    ///
    /// Итог — по каждому содержимому на его месте: доставлено ли хотя бы
    /// одному устройству (как у одиночной отправки) и под какими номерами
    /// ([`Client::send_to_devices`]), иначе первая ошибка; `None` — не
    /// отправлялось (серия устройства остановилась раньше).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn send_series_to_devices<R: RngCore + CryptoRng>(
        &self,
        identity: &IdentityKeyPair,
        chat_id: &ChatId,
        account: &PublicKeyBytes,
        targets: &[Target],
        plaintexts: &[Plaintext],
        now: Timestamp,
        rng: &mut R,
    ) -> Vec<Option<Result<Vec<String>>>> {
        // Серия каждого устройства: номер содержимого и конверт.
        let mut series: Vec<Vec<(usize, SealedSendRequest)>> = Vec::with_capacity(targets.len());
        // Пока ни одному устройству не запечатано — первая ошибка.
        let mut results: Vec<Option<Result<Vec<String>>>> =
            plaintexts.iter().map(|_| None).collect();
        let mut sealed_any = vec![false; plaintexts.len()];
        for target in targets {
            let outcomes = self
                .seal_series(
                    identity,
                    chat_id,
                    account,
                    target,
                    targets.len() == 1,
                    plaintexts,
                    now,
                    rng,
                )
                // Сбой этого устройства не лишает сообщений остальные.
                .unwrap_or_else(|error| {
                    plaintexts
                        .iter()
                        .map(|_| Some(Err(copy_error(&error))))
                        .collect()
                });
            let mut device = Vec::with_capacity(outcomes.len());
            for (position, outcome) in outcomes.into_iter().enumerate() {
                match outcome {
                    Some(Ok(request)) => {
                        device.push((position, request));
                        if let Some(sealed) = sealed_any.get_mut(position) {
                            *sealed = true;
                        }
                    }
                    Some(Err(error)) => {
                        if let Some(slot) = results.get_mut(position) {
                            slot.get_or_insert(Err(error));
                        }
                    }
                    None => {}
                }
            }
            series.push(device);
        }
        if targets.is_empty() {
            for slot in &mut results {
                *slot = Some(Err(GasAppError::SessionNotFound));
            }
        }
        // Запечатанное хотя бы одному устройству ждёт ответа сервера.
        for (slot, sealed) in results.iter_mut().zip(&sealed_any) {
            if *sealed {
                *slot = None;
            }
        }

        let requests: Vec<Vec<SealedSendRequest>> = series
            .iter()
            .map(|device| device.iter().map(|(_, request)| request.clone()).collect())
            .collect();
        // Состояние сессий к этому моменту сохранено: на время запросов
        // платформа может уступить замок ядра (`client::yielding`).
        let outcomes = if requests.iter().all(Vec::is_empty) {
            Vec::new()
        } else {
            let _delivering = super::yielding::Delivering::start();
            self.api.send_sealed_series(&requests)
        };

        for (device, outcome) in series.iter().zip(outcomes) {
            for (sent, (position, request)) in device.iter().enumerate() {
                let Some(slot) = results.get_mut(*position) else {
                    continue;
                };
                if sent < outcome.accepted {
                    if !matches!(slot, Some(Ok(_))) {
                        *slot = Some(Ok(Vec::new()));
                    }
                    if let (Some(Ok(numbers)), Some(number), true) = (
                        slot.as_mut(),
                        outcome.ids.get(sent),
                        request.access_key.is_some(),
                    ) {
                        numbers.push(number.clone());
                    }
                } else if sent == outcome.accepted {
                    // Отказ этому конверту: отвергнутый ключ доступа
                    // забывается (`delivered`). Доставленное другому
                    // устройству остаётся доставленным.
                    let error = outcome
                        .error
                        .as_ref()
                        .map_or(GasAppError::Network, copy_error);
                    let refused = self.delivered(account, Err(error), now);
                    if !matches!(slot, Some(Ok(_))) {
                        *slot = Some(refused.map(|()| Vec::new()));
                    }
                }
            }
        }
        results
    }
}

/// Та же ошибка ещё раз: [`GasAppError`] не клонируется, а отказ серии
/// применяется к её первому непринятому конверту каждого устройства.
fn copy_error(error: &GasAppError) -> GasAppError {
    match error {
        // `409` — устарел ответ discovery (`Client::delivered`).
        GasAppError::UsernameTaken => GasAppError::UsernameTaken,
        GasAppError::InvalidSignature => GasAppError::InvalidSignature,
        GasAppError::Malformed => GasAppError::Malformed,
        GasAppError::SessionNotFound => GasAppError::SessionNotFound,
        GasAppError::Forbidden => GasAppError::Forbidden,
        GasAppError::AccountRestricted => GasAppError::AccountRestricted,
        GasAppError::UnsupportedProtocolVersion => GasAppError::UnsupportedProtocolVersion,
        _ => GasAppError::Network,
    }
}

impl<T: Transport> Client<T> {
    /// Копия отправленного — остальным своим устройствам.
    ///
    /// Свои устройства — по своему же подписанному списку из discovery:
    /// ключ аккаунта и его половина сверяются со своими. Сбой не мешает
    /// самому сообщению (вызывающий его не пробрасывает).
    ///
    /// # Errors
    ///
    /// [`GasAppError::IdentityChanged`] — discovery называет для своего
    /// имени чужой ключ; прочие — как у отправки.
    pub(crate) fn copy_to_own_devices<R: RngCore + CryptoRng>(
        &self,
        identity: &IdentityKeyPair,
        peer: &PublicKeyBytes,
        peer_username: &str,
        content: &Content,
        now: Timestamp,
        rng: &mut R,
    ) -> Result<()> {
        if !self.setting_bool(MULTI_DEVICE_SETTING, false)? {
            return Ok(());
        }
        let own = self.own_account(identity)?;
        let targets = self.own_targets(identity, now)?;
        if targets.is_empty() {
            return Ok(());
        }
        let plaintext = Plaintext::new(
            Content::Sent {
                peer: *peer.as_bytes(),
                peer_username: Some(peer_username.to_owned()),
                content: Box::new(content.clone()),
            }
            .to_bytes()?,
        );
        let self_chat = derive_chat_id(&own, &own);
        // Копия своего же — без пуша: на другом своём устройстве это не
        // новое входящее.
        self.send_to_devices(
            identity, &self_chat, &own, &targets, &plaintext, true, now, rng,
        )
        .map(|_| ())
    }

    /// Копии серии отправленного одному собеседнику — своим устройствам
    /// одной серией ([`Client::send_series_to_devices`]); одно — как
    /// [`Client::copy_to_own_devices`].
    ///
    /// # Errors
    ///
    /// Как у [`Client::copy_to_own_devices`].
    pub(crate) fn copy_series_to_own_devices<R: RngCore + CryptoRng>(
        &self,
        identity: &IdentityKeyPair,
        peer: &PublicKeyBytes,
        peer_username: &str,
        contents: &[Content],
        now: Timestamp,
        rng: &mut R,
    ) -> Result<()> {
        if let [content] = contents {
            return self.copy_to_own_devices(identity, peer, peer_username, content, now, rng);
        }
        if contents.is_empty() || !self.setting_bool(MULTI_DEVICE_SETTING, false)? {
            return Ok(());
        }
        let own = self.own_account(identity)?;
        let targets = self.own_targets(identity, now)?;
        if targets.is_empty() {
            return Ok(());
        }
        let plaintexts = contents
            .iter()
            .map(|content| {
                Ok(Plaintext::new(
                    Content::Sent {
                        peer: *peer.as_bytes(),
                        peer_username: Some(peer_username.to_owned()),
                        content: Box::new(content.clone()),
                    }
                    .to_bytes()?,
                ))
            })
            .collect::<Result<Vec<_>>>()?;
        let self_chat = derive_chat_id(&own, &own);
        self.send_series_to_devices(identity, &self_chat, &own, &targets, &plaintexts, now, rng);
        Ok(())
    }

    /// Свои другие устройства — из памяти, пока свежие.
    ///
    /// 🔐 Discovery своего имени сразу после sealed-отправки собеседнику
    /// назвал бы серверу отправителя: «кто сейчас спросил свои устройства,
    /// тот и отправил». Поэтому список обновляется с приёмом сообщений
    /// ([`Client::refresh_own_targets_if_old`]) и при подключении и
    /// отключении устройств, а отправка берёт его из памяти.
    ///
    /// # Errors
    ///
    /// Как у [`Client::refresh_own_targets`] — если в памяти списка нет.
    pub(crate) fn own_targets(
        &self,
        identity: &IdentityKeyPair,
        now: Timestamp,
    ) -> Result<Vec<Target>> {
        if let Some((at, targets)) = self
            .linking
            .own_targets
            .lock()
            .map_err(|_| GasAppError::Storage)?
            .as_ref()
        {
            if now.as_millis().saturating_sub(*at) < OWN_TARGETS_TTL_MILLIS {
                return Ok(targets.clone());
            }
        }
        self.refresh_own_targets(identity, now)
    }

    /// Обновляет свои устройства в памяти, если они старше часа. Зовётся
    /// с приёмом сообщений, а не с отправкой.
    pub(crate) fn refresh_own_targets_if_old(
        &self,
        identity: &IdentityKeyPair,
        now: Timestamp,
    ) -> Result<()> {
        let fresh = self
            .linking
            .own_targets
            .lock()
            .map_err(|_| GasAppError::Storage)?
            .as_ref()
            .is_some_and(|(at, _)| {
                now.as_millis().saturating_sub(*at) < OWN_TARGETS_REFRESH_MILLIS
            });
        if !fresh {
            self.refresh_own_targets(identity, now)?;
        }
        Ok(())
    }

    /// Свой список устройств сменился (подключение, отключение): из памяти
    /// — забыть.
    pub(crate) fn forget_own_targets(&self) {
        if let Ok(mut cache) = self.linking.own_targets.lock() {
            *cache = None;
        }
    }

    /// Свои другие устройства — по своему же подписанному списку из
    /// discovery: ключ аккаунта и его половина сверяются со своими.
    ///
    /// # Errors
    ///
    /// [`GasAppError::IdentityChanged`] — discovery называет для своего
    /// имени чужой ключ; [`GasAppError::Network`] — сервер недоступен.
    pub(crate) fn refresh_own_targets(
        &self,
        identity: &IdentityKeyPair,
        now: Timestamp,
    ) -> Result<Vec<Target>> {
        let targets = self.discover_own_targets(identity, now)?;
        *self
            .linking
            .own_targets
            .lock()
            .map_err(|_| GasAppError::Storage)? = Some((now.as_millis(), targets.clone()));
        Ok(targets)
    }

    fn discover_own_targets(
        &self,
        identity: &IdentityKeyPair,
        now: Timestamp,
    ) -> Result<Vec<Target>> {
        let own = self.own_account(identity)?;
        let username = self.own_username()?.ok_or(GasAppError::Uninitialized)?;
        let found = self.discover_for_send(&username, now)?;
        if parse_public_key(&found.identity_key)? != own {
            return Err(GasAppError::IdentityChanged);
        }
        let (Some(pq), Some(binding)) = (&found.pq_identity_key, &found.identity_binding) else {
            return Err(GasAppError::Uninitialized);
        };
        let pq = unhex(pq)?;
        gasapp_protocol::pq_identity::verify_binding(&own, &pq, &unhex(binding)?)?;
        if gasapp_protocol::pq_identity::pq_identity_hash(&pq) != self.own_pq_hash()? {
            return Err(GasAppError::IdentityChanged);
        }
        let kem = verified_sealed_kem(&found, &own, &pq)?;
        let me = self.own_device_id()?.unwrap_or_default();
        Ok(self
            .peer_targets(&found, &own, &pq, &kem, now)?
            .into_iter()
            .filter(|target| target.device_id != me)
            .collect())
    }

    /// Копия, пришедшая со своего устройства: сообщение — как отправленное
    /// отсюда, в чат с собеседником. Возвращает, появилось ли видимое.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — запись не удалась.
    pub(crate) fn apply_sent(
        &self,
        identity: &IdentityKeyPair,
        peer: &PublicKeyBytes,
        peer_username: Option<&str>,
        content: Content,
        now: Timestamp,
    ) -> Result<bool> {
        let chat_id = derive_chat_id(&self.own_account(identity)?, peer);
        // Мы пишем в этот чат с другого своего устройства — это не запрос
        // незнакомца: начали мы, а запрос — значит, мы его уже приняли.
        if matches!(content, Content::Text { .. } | Content::Attachments { .. }) {
            match self.storage.chat_request_state(&chat_id)? {
                None => self
                    .storage
                    .set_chat_request_state(&chat_id, ChatRequest::Outgoing)?,
                Some(ChatRequest::Incoming) => self
                    .storage
                    .set_chat_request_state(&chat_id, ChatRequest::Settled)?,
                Some(_) => {}
            }
        }
        // Чат с именем: имя — заявление, принимается, только если
        // discovery называет для него тот же ключ (`claimed_names`).
        if let Some(name) = peer_username {
            self.note_claimed_name(&chat_id, peer, name, now)?;
        }
        match content {
            Content::Text { body, id, .. } => {
                let message_id = MessageId::from_uuid(uuid::Uuid::from_bytes(id));
                let stored = self.store_message(
                    &chat_id,
                    message_id,
                    &body,
                    now,
                    true,
                    MessageStatus::Sent,
                )?;
                if stored {
                    self.storage.touch_chat(&chat_id, Some(&message_id), now)?;
                }
                Ok(stored)
            }
            Content::Attachments {
                body,
                descriptors,
                id,
                ..
            } => {
                let message_id = MessageId::from_uuid(uuid::Uuid::from_bytes(id));
                let stored = self.store_message(
                    &chat_id,
                    message_id,
                    &body,
                    now,
                    true,
                    MessageStatus::Sent,
                )?;
                if stored {
                    self.store_descriptors(&message_id, &descriptors, now)?;
                    self.storage.touch_chat(&chat_id, Some(&message_id), now)?;
                }
                Ok(stored)
            }
            // Правка и удаление — только своих сообщений этого чата.
            Content::Edit { target, body } => {
                let target = MessageId::from_uuid(uuid::Uuid::from_bytes(target));
                if self.written_by_us(&target, &chat_id)? {
                    self.storage.edit_message(&target, &body, now)?;
                }
                Ok(false)
            }
            Content::Delete { target } => {
                let target = MessageId::from_uuid(uuid::Uuid::from_bytes(target));
                if self.written_by_us(&target, &chat_id)? {
                    self.storage.delete_message(&target, now)?;
                }
                Ok(false)
            }
            // Таймер и блокировка — общие для всех своих устройств.
            Content::DisappearingTimer { seconds } => {
                self.storage.set_disappearing_timer(&chat_id, seconds)?;
                Ok(false)
            }
            Content::Block { blocked: true } => {
                self.storage.block_chat(&chat_id, peer_username, now)?;
                Ok(false)
            }
            Content::Block { blocked: false } => {
                self.storage.unblock_chat(&chat_id)?;
                Ok(false)
            }
            _ => Ok(false),
        }
    }
}

impl<T: Transport> Client<T> {
    /// Блокировка поставлена или снята здесь — своим устройствам тоже:
    /// иначе заблокированный продолжал бы писать на подключённые телефоны.
    /// Сбой не мешает самой блокировке (она уже записана).
    ///
    /// # Errors
    ///
    /// Как у отправки.
    pub fn sync_block<R: RngCore + CryptoRng>(
        &self,
        chat_id: &ChatId,
        blocked: bool,
        now: Timestamp,
        rng: &mut R,
    ) -> Result<()> {
        let Some((peer, username)) = self.chat_peer(chat_id)? else {
            return Ok(());
        };
        let identity = self.own_identity()?;
        self.copy_to_own_devices(
            &identity,
            &peer,
            username.as_deref().unwrap_or_default(),
            &Content::Block { blocked },
            now,
            rng,
        )
    }

    /// Собеседник чата: ключ его аккаунта и имя.
    pub(crate) fn chat_peer(
        &self,
        chat_id: &ChatId,
    ) -> Result<Option<(PublicKeyBytes, Option<String>)>> {
        Ok(self
            .storage
            .list_contacts(u32::MAX)?
            .into_iter()
            .find(|contact| contact.chat_id.as_ref() == Some(chat_id))
            .and_then(|contact| {
                let key = <[u8; 32]>::try_from(contact.identity_key.as_slice()).ok()?;
                Some((PublicKeyBytes::new(key), contact.username))
            }))
    }

    /// Таймеры и блокировки чатов — новому своему устройству вместе с
    /// историей (копиями, как с любого своего устройства).
    pub(crate) fn chat_state_copies(&self) -> Result<Vec<Content>> {
        let mut copies = Vec::new();
        for contact in self.storage.list_contacts(u32::MAX)? {
            let Some(chat_id) = contact.chat_id else {
                continue;
            };
            let Ok(peer) = <[u8; 32]>::try_from(contact.identity_key.as_slice()) else {
                continue;
            };
            let mut state = Vec::new();
            // Только своё у чата (и «выключено»): чат, что следует общему
            // таймеру, следует ему и на новом устройстве.
            if let Some(seconds) = self.storage.explicit_disappearing_timer(&chat_id)? {
                state.push(Content::DisappearingTimer { seconds });
            }
            if self.storage.is_chat_blocked(&chat_id)? {
                state.push(Content::Block { blocked: true });
            }
            for content in state {
                copies.push(Content::Sent {
                    peer,
                    peer_username: contact.username.clone(),
                    content: Box::new(content),
                });
            }
        }
        Ok(copies)
    }
}

/// Подписи членства устройств из discovery.
fn memberships(peer: &DiscoveryResponse) -> Vec<Membership> {
    peer.devices
        .iter()
        .filter_map(|device| {
            let id = *uuid::Uuid::parse_str(&device.device_id).ok()?.as_bytes();
            let signature: [u8; device_list::MEMBERSHIP_SIGNATURE_LEN] =
                unhex(device.membership.as_deref()?).ok()?.try_into().ok()?;
            Some((id, signature))
        })
        .collect()
}

/// Ключ sealed sender подключённого устройства из discovery — только
/// с проверенной подписью ключей этого устройства.
fn device_kem(peer: &DiscoveryResponse, device_id: &str, device: &KnownDevice) -> Option<Vec<u8>> {
    let found = peer
        .devices
        .iter()
        .find(|entry| entry.device_id == device_id)?;
    let public = unhex(&found.sealed_kem_public).ok()?;
    let signature = unhex(&found.sealed_kem_signature).ok()?;
    gasapp_protocol::sealed_sender::verify_sealed_kem_key(
        &device.identity,
        &device.pq_identity,
        &public,
        &signature,
    )
    .ok()?;
    Some(public)
}

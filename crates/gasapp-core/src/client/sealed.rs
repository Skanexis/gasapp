// SPDX-License-Identifier: Apache-2.0

//! Sealed sender на стороне клиента (раздел 15.2).
//!
//! # Как это складывается
//!
//! ```text
//!   Алиса                                     Боб
//!     │  Initial: AccessKey(Алисы) ────────▶  │  сохраняет ключ Алисы,
//!     │  (обычный конверт: сервер видит       │  снимает отметку «свой
//!     │   отправителя — ключа Боба ещё нет)    │  ключ Алисе передан»
//!     │  Message: «привет» ────────────────▶  │
//!     │                                        │
//!     │  ◀──── запечатанный: AccessKey(Боба)   │
//!     │  ◀──── запечатанный: «привет-привет»   │
//!     │                                        │
//!     │  дальше в обе стороны — запечатанное   │
//! ```
//!
//! # 🔐 Первое сообщение тоже запечатано
//!
//! Сервер пропускает анонимный конверт с ключом доступа получателя,
//! а ключ получатель раздаёт внутри переписки. Пока переписки нет,
//! ключа нет. Прежде первое сообщение поэтому уходило обычным путём,
//! **за подписью отправителя**, и сервер видел, кто начал переписку
//! с кем, — то есть строил социальный граф по первым контактам.
//!
//! Теперь право на анонимную отправку без ключа доказывается работой:
//! proof-of-work над челленджем из устройства получателя и хеша
//! самого конверта (`gasapp_net::pow::first_contact_challenge`).
//! Решение одноразово — для другого конверта нужна новая работа, —
//! и дорого для рассылки спама тысячам адресатов. Работа нужна только
//! до первого ответа: он приносит ключ доступа собеседника.
//!
//! Обычной отправки за подписью клиент больше не делает вовсе:
//! сервер не получает от него ни одного конверта с отправителем.
//!
//! # 🔐 Почему нет тихого отката на обычную отправку
//!
//! Если сервер отверг ключ доступа, отправка завершается ошибкой, а не
//! уходит незапечатанной. Против недобросовестного сервера откат
//! ничего не даёт: отказать в доставке он может и так. А вот узнать
//! отправителя он смог бы — достаточно отвечать отказом на каждый
//! запечатанный конверт, и клиент сам раскрывал бы себя повторной
//! отправкой. Отказ закрытым лишает сервер этого рычага.
//!
//! Устаревший ключ при этом забывается: собеседник мог переустановить
//! приложение. Следующая попытка уйдёт обычным путём, но это будет
//! видимое пользователю «не доставлено», а не молчаливая подмена.
//!
//! # Когда проверяется срок сертификата
//!
//! По времени постановки конверта в очередь, а не по «сейчас».
//! Сертификат живёт сутки, конверт — до тридцати дней. Проверка по
//! «сейчас» означала бы, что получатель, пробывший без сети дольше
//! суток, теряет все запечатанные сообщения. Время очереди приходит
//! от сервера, то есть подконтрольно ему, но это не ослабление:
//! сервер и так может выписать поддельный сертификат (см.
//! `gasapp-protocol::sealed_sender`).

use gasapp_net::api::{CertificateResponse, SealedAccessRequest, SealedSendRequest};
use gasapp_net::client::Transport;
use gasapp_net::pow;
use gasapp_protocol::content::{Content, ACCESS_KEY_LEN};
use gasapp_protocol::keys::{IdentityKeyPair, SessionState};
use gasapp_protocol::mlkem::MlKem1024PrivateKey;
use gasapp_protocol::prekeys::{MAX_RETIRED_SIGNED, RETIRED_SIGNED_KEEP_DAYS};
use gasapp_protocol::sealed_sender::{self, SenderCertificate};
use gasapp_protocol::x25519::X25519PrivateKey;
use gasapp_storage::sealed::StoredCertificate;
use gasapp_types::{
    ChatId, GasAppError, Plaintext, PrivateKeyBytes, PublicKeyBytes, Result, Timestamp,
};
use rand_core::{CryptoRng, RngCore};
use sha2::{Digest, Sha256};

use super::{
    derive_chat_id, hex, parse_bundle, parse_public_key, peer_account, unhex, Client, DeviceSigner,
};
use crate::session;

/// Сутки в миллисекундах.
const DAY_MILLIS: i64 = 24 * 60 * 60 * 1000;

/// За сколько до истечения сертификат обновляется заранее.
///
/// Час запаса: сертификат, истекающий через минуту, успел бы истечь
/// в пути, и получатель с отстающими часами отверг бы сообщение.
const CERTIFICATE_REFRESH_MARGIN_MILLIS: i64 = 60 * 60 * 1000;

/// За сколько до истечения сертификат обновляется заранее, в обслуживании
/// ([`Client::refresh_certificate_early`]), а не посреди отправки.
const CERTIFICATE_EARLY_MILLIS: i64 = 6 * 60 * 60 * 1000;

/// Собеседник заблокирован, а ключ доступа ещё прежний
/// ([`Client::want_new_access_key`]).
const ROTATE_ACCESS_SETTING: &str = "access_key.rotate";

impl<T: Transport> Client<T> {
    /// Обновить сертификат отправителя заранее — если ему осталось меньше
    /// шести часов. Прежде он обновлялся только при отправке, за час до
    /// истечения: раз в сутки сообщение ждало лишний запрос к серверу
    /// (через Tor — секунды). Возвращает, обновлён ли.
    ///
    /// 🔐 Тот же запрос и та же проверка, что при отправке
    /// (`ensure_certificate`); меняется только момент.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Network`] — сервер недоступен (отправка обновит сама).
    pub fn refresh_certificate_early(&self, now: Timestamp) -> Result<bool> {
        let due = self.storage.sender_certificate()?.is_none_or(|current| {
            current.expires_at.as_millis()
                <= now.as_millis().saturating_add(CERTIFICATE_EARLY_MILLIS)
        });
        if !due || self.own_device_id()?.is_none() {
            return Ok(false);
        }
        let identity = self.own_identity()?;
        let device_id = self.own_device_id()?.ok_or(GasAppError::SessionNotFound)?;
        // Запрос — в окне обслуживания: платформа отпускает замок ядра на
        // круг через Tor, и написанное в это время уходит, не дожидаясь.
        // Проверка и запись — после, под замком, со свежим чтением базы.
        let response = {
            let _window = super::yielding::maintenance_window();
            self.api
                .fetch_certificate(&device_id, &DeviceSigner::new(&identity, now))?
        };
        self.accept_certificate(&identity, &device_id, &response, now)?;
        Ok(true)
    }

    /// Включён ли sealed sender: ключ доступа опубликован на сервере.
    ///
    /// Нужен центру безопасности: «сообщения скрывают отправителя» —
    /// утверждение, которое показывается только тогда, когда оно верно.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — чтение не удалось.
    pub fn sealed_sender_enabled(&self) -> Result<bool> {
        Ok(self
            .storage
            .own_access_key()?
            .is_some_and(|own| own.published_at.is_some()))
    }

    /// Собственный ключ ML-KEM sealed sender; заводится при первом обращении.
    ///
    /// 🔐 Seed — в зашифрованной базе. Им разворачивается пост-квантовая
    /// половина внешнего слоя каждого входящего конверта.
    pub(super) fn own_sealed_kem_key(&self) -> Result<MlKem1024PrivateKey> {
        if let Some((seed, _)) = self.storage.own_sealed_kem()? {
            return Ok(MlKem1024PrivateKey::from_seed(seed));
        }

        let mut seed = zeroize::Zeroizing::new([0u8; gasapp_storage::sealed::SEALED_KEM_SEED_LEN]);
        rand_core::OsRng.fill_bytes(seed.as_mut());
        self.storage.init_own_sealed_kem(&seed)?;

        // Перечитывается, а не возвращается сгенерированный: при гонке
        // двух потоков в базе останется первый, и ключ обязан быть им.
        let (stored, _) = self.storage.own_sealed_kem()?.ok_or(GasAppError::Storage)?;

        Ok(MlKem1024PrivateKey::from_seed(stored))
    }

    /// Сменяет ключ ML-KEM sealed sender, если он опубликован давно,
    /// и стирает выведенные ключи сверх срока.
    ///
    /// # 🔐 Зачем
    ///
    /// Ключ, не меняющийся никогда, раскрыл бы при изъятии устройства
    /// отправителя каждого конверта, записанного с сервера или с провода
    /// за всё время. Смена раз в [`gasapp_protocol::SIGNED_PRE_KEY_ROTATION_DAYS`]
    /// дней и стирание прежних через [`RETIRED_SIGNED_KEEP_DAYS`] суток —
    /// столько живёт конверт в очереди — ограничивают это окно месяцем.
    ///
    /// Срок считается от публикации, а не от создания: неопубликованный
    /// ключ ещё никому не выдан, и менять его незачем. Возвращает `true`,
    /// если ключ сменён — его надо опубликовать.
    pub(super) fn rotate_sealed_kem_if_due<R: RngCore + CryptoRng>(
        &self,
        now: Timestamp,
        rng: &mut R,
    ) -> Result<bool> {
        let keep = RETIRED_SIGNED_KEEP_DAYS.saturating_mul(DAY_MILLIS);
        self.storage.prune_retired_sealed_kems(
            Timestamp::from_millis(now.as_millis().saturating_sub(keep)),
            MAX_RETIRED_SIGNED,
        )?;

        let Some((_, Some(published))) = self.storage.own_sealed_kem()? else {
            return Ok(false);
        };

        let period =
            i64::from(gasapp_protocol::SIGNED_PRE_KEY_ROTATION_DAYS).saturating_mul(DAY_MILLIS);

        if now.as_millis().saturating_sub(published.as_millis()) < period {
            return Ok(false);
        }

        let mut seed = zeroize::Zeroizing::new([0u8; gasapp_storage::sealed::SEALED_KEM_SEED_LEN]);
        rng.fill_bytes(seed.as_mut());
        self.storage.rotate_own_sealed_kem(&seed, now)?;

        Ok(true)
    }

    /// Открытая часть ключа ML-KEM sealed sender и её подпись, hex.
    pub(super) fn sealed_kem_publication<R: RngCore + CryptoRng>(
        &self,
        identity: &IdentityKeyPair,
        _rng: &mut R,
    ) -> Result<(String, String)> {
        let public = self.own_sealed_kem_key()?.public_key().as_bytes();
        let signature =
            sealed_sender::sign_sealed_kem_key(identity, &self.own_pq_identity()?, &public)?;

        Ok((hex(&public), hex(&signature)))
    }

    /// Заводит и публикует собственный ключ доступа, если это ещё не сделано.
    ///
    /// 🔐 На сервер уходит только SHA-256 ключа. Сам ключ сервер увидит
    /// лишь в запросе отправителя, когда будет сверять его с хешем, —
    /// хранить его ему незачем, и утечка базы сервера не позволяет
    /// писать пользователю анонимно.
    pub(super) fn ensure_access_key<R: RngCore + CryptoRng>(
        &self,
        identity: &IdentityKeyPair,
        now: Timestamp,
        rng: &mut R,
    ) -> Result<[u8; ACCESS_KEY_LEN]> {
        if self.storage.own_access_key()?.is_none() {
            let mut fresh = [0u8; ACCESS_KEY_LEN];
            rng.fill_bytes(&mut fresh);
            self.storage.init_own_access_key(&fresh)?;
        }

        let own = self.storage.own_access_key()?.ok_or(GasAppError::Storage)?;

        if own.published_at.is_some() {
            return Ok(own.key);
        }

        let device_id = self.own_device_id()?.ok_or(GasAppError::SessionNotFound)?;
        let hash = Sha256::digest(own.key);

        self.api.publish_sealed_access(
            &device_id,
            &SealedAccessRequest {
                access_key_hash: hex(hash.as_slice()),
                allow_from_anyone: false,
            },
            &DeviceSigner::new(identity, now),
        )?;

        // Отметка ставится после ответа сервера: ключ, отмеченный
        // опубликованным, но не дошедший до сервера, раздавался бы
        // собеседникам, и их запечатанные сообщения отвергались бы.
        // Пока шёл запрос, ключ мог смениться (`refresh_access_key`) — тогда
        // опубликован прежний, и отметка новому не ставится.
        self.storage.mark_own_access_key_published(&own.key, now)?;

        Ok(own.key)
    }

    /// Собеседник заблокирован: собственный ключ доступа пора сменить.
    /// Без сети; меняет и публикует [`Client::refresh_access_key`].
    ///
    /// 🔐 Заблокированный знает прежний ключ. По нему сервер сообщил бы ему
    /// «дошло до телефона» (`client::reached`) — то есть что телефон в сети.
    /// Со сменённым ключом его конверты принимаются как прежде (о
    /// блокировке он не узнаёт), но отметки по ним нет. Остальным новый
    /// ключ уходит перед следующим конвертом, а до того они пишут по
    /// прежнему без сбоя.
    ///
    /// С подключёнными устройствами не меняется: ключ у них общий, и смена
    /// на одном сломала бы доставку на другие.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — запись не удалась.
    pub fn want_new_access_key(&self) -> Result<()> {
        self.set_setting_bool(ROTATE_ACCESS_SETTING, true)
    }

    /// Публикует ключ доступа, если он не опубликован, и меняет его, если
    /// пора ([`Client::want_new_access_key`]). Нечего делать — без сети.
    ///
    /// ⚠️ Смена — только когда узел уже отвечал на вопрос «дошло ли»: такой
    /// узел помнит прежние ключи. Прежняя версия узла отвергла бы всех, кто
    /// нового ещё не получил, — а «дошло» она и не сообщает, и менять ключ
    /// рано.
    ///
    /// Ключ записан до запроса, а отметка — после ответа и только тому же
    /// ключу: замок ядра на круг уступается (`client::yielding`).
    ///
    /// # Errors
    ///
    /// * [`GasAppError::SessionNotFound`] — аккаунт не зарегистрирован;
    /// * [`GasAppError::Network`] — сервер недоступен.
    pub fn refresh_access_key<R: RngCore + CryptoRng>(
        &self,
        now: Timestamp,
        rng: &mut R,
    ) -> Result<()> {
        if self.setting_bool(ROTATE_ACCESS_SETTING, false)?
            && self.setting_bool(super::reached::SERVER_KNOWS_REACH, false)?
            && !self.setting_bool(super::devices::MULTI_DEVICE_SETTING, false)?
        {
            let mut fresh = [0u8; ACCESS_KEY_LEN];
            rng.fill_bytes(&mut fresh);
            self.storage.rotate_own_access_key(&fresh)?;
            self.set_setting_bool(ROTATE_ACCESS_SETTING, false)?;
        }
        if !self.sealed_sender_enabled()? {
            let identity = self.own_identity()?;
            let _window = super::yielding::maintenance_window();
            self.ensure_access_key(&identity, now, rng)?;
        }
        Ok(())
    }

    /// Возвращает действующий сертификат и ключ сервера, обновляя при нужде.
    ///
    /// `force` — забрать новый сертификат, даже если сохранённый ещё
    /// действует: так клиент узнаёт о смене ключа сервера, когда
    /// входящий сертификат не проверяется прежним ключом.
    ///
    /// # 🔐 Что проверяется у выданного сертификата
    ///
    /// Подпись, срок, и то, что сертификат выдан **нам**: нашему
    /// identity-ключу и нашему устройству. Сертификат на чужой ключ,
    /// вложенный в наши конверты, получатели отвергли бы, и отправка
    /// ломалась бы необъяснимо.
    pub(super) fn ensure_certificate(
        &self,
        identity: &IdentityKeyPair,
        now: Timestamp,
        force: bool,
    ) -> Result<(SenderCertificate, PublicKeyBytes)> {
        let stored = self.storage.sender_certificate()?;

        if !force {
            if let Some(current) = &stored {
                let fresh_enough = current.expires_at.as_millis()
                    > now
                        .as_millis()
                        .saturating_add(CERTIFICATE_REFRESH_MARGIN_MILLIS);

                if fresh_enough {
                    let certificate = SenderCertificate::from_bytes(&current.certificate)?;

                    return Ok((certificate, PublicKeyBytes::new(current.server_key)));
                }
            }
        }

        let device_id = self.own_device_id()?.ok_or(GasAppError::SessionNotFound)?;

        let response = self
            .api
            .fetch_certificate(&device_id, &DeviceSigner::new(identity, now))?;

        self.accept_certificate(identity, &device_id, &response, now)
    }

    /// Проверяет выданный сертификат и сохраняет его (см.
    /// [`Client::ensure_certificate`] — что именно проверяется).
    ///
    /// Сохранённый читается здесь, после ответа, а не до запроса: запрос
    /// обслуживания идёт без замка ядра, и за это время отправка могла
    /// записать свой.
    fn accept_certificate(
        &self,
        identity: &IdentityKeyPair,
        device_id: &str,
        response: &CertificateResponse,
        now: Timestamp,
    ) -> Result<(SenderCertificate, PublicKeyBytes)> {
        let stored = self.storage.sender_certificate()?;
        let certificate = SenderCertificate::from_bytes(&unhex(&response.certificate)?)?;
        let server_key = parse_public_key(&response.server_key)?;

        certificate.verify(&server_key, now.as_millis())?;

        if certificate.identity_key != *identity.public().public() {
            return Err(GasAppError::InvalidSignature);
        }

        let own_device = uuid::Uuid::parse_str(device_id).map_err(|_| GasAppError::Storage)?;
        if certificate.device_id != *own_device.as_bytes() {
            return Err(GasAppError::InvalidSignature);
        }

        // 🔐 Смена ключа сервера записывается в журнал. Она бывает
        // законной — ротация, — но и подмена сервера выглядит так же,
        // и человек должен иметь возможность увидеть, когда она случилась.
        if let Some(previous) = &stored {
            if previous.server_key != *server_key.as_bytes() {
                self.storage
                    .log_security_event("sealed_sender_server_key_changed", None, now)?;
            }
        }

        self.storage.save_sender_certificate(&StoredCertificate {
            certificate: certificate.to_bytes(),
            expires_at: Timestamp::from_millis(certificate.expires_at_millis),
            server_key: *server_key.as_bytes(),
        })?;

        Ok((certificate, server_key))
    }

    /// Доставляет конверт: запечатанным, если собеседник дал ключ доступа.
    ///
    /// # Errors
    ///
    /// [`GasAppError::InvalidSignature`] — сервер отверг ключ доступа;
    /// ключ забыт, отправка **не** повторена обычным путём (см. модуль);
    /// [`GasAppError::Network`] — сервер недоступен.
    #[allow(clippy::too_many_arguments)]
    ///
    /// `account` — ключ аккаунта получателя (ключ доступа — его), `target` —
    /// устройство, которому запечатывается конверт (`docs/protocol/MULTI-DEVICE.md`).
    pub(super) fn deliver<R: RngCore + CryptoRng>(
        &self,
        identity: &IdentityKeyPair,
        account: &PublicKeyBytes,
        target: &super::devices::Target,
        envelope: &[u8],
        now: Timestamp,
        rng: &mut R,
    ) -> Result<()> {
        let request = self.seal_for(identity, account, target, envelope, now, rng)?;

        // Состояние сессии к этому моменту сохранено: на время запроса
        // платформа может уступить замок ядра (`client::yielding`) — приём
        // не ждёт, пока конверт идёт через Tor.
        let outcome = {
            let _delivering = super::yielding::Delivering::start();
            self.api.send_sealed(&request)
        };

        self.delivered(account, outcome, now)
    }

    /// Запечатывает конверт устройству `target` — запрос, готовый уйти
    /// ([`Client::deliver`], [`Client::send_to_devices`]).
    ///
    /// # Errors
    ///
    /// [`GasAppError::Crypto`] — запечатать или решить proof-of-work не вышло.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn seal_for<R: RngCore + CryptoRng>(
        &self,
        identity: &IdentityKeyPair,
        account: &PublicKeyBytes,
        target: &super::devices::Target,
        envelope: &[u8],
        now: Timestamp,
        rng: &mut R,
    ) -> Result<SealedSendRequest> {
        self.sealing_for(identity, account, now)?
            .seal(target, envelope, rng)
    }

    /// Чем запечатываются конверты аккаунту `account` — читается один раз
    /// на серию, а не на каждый её конверт.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — чтение не удалось; прочие — как у запроса
    /// сертификата, если прежний кончается.
    pub(super) fn sealing_for(
        &self,
        identity: &IdentityKeyPair,
        account: &PublicKeyBytes,
        now: Timestamp,
    ) -> Result<Sealing> {
        // Своим устройствам — свой ключ доступа: он общий для аккаунта.
        let access_key = if *account == self.own_account(identity)? {
            self.storage.own_access_key()?.map(|own| own.key)
        } else {
            self.storage.contact_access_key(&peer_account(account))?
        };
        let (certificate, _) = self.ensure_certificate(identity, now, false)?;

        Ok(Sealing {
            access_key,
            certificate,
        })
    }

    /// Итог отправки конверта аккаунту `account`: отвергнутый ключ
    /// доступа забывается — следующая отправка пойдёт с proof-of-work.
    ///
    /// # Errors
    ///
    /// [`GasAppError::InvalidSignature`] — сервер отверг ключ доступа;
    /// прочие — как у отправки.
    pub(super) fn delivered(
        &self,
        account: &PublicKeyBytes,
        outcome: Result<String>,
        now: Timestamp,
    ) -> Result<()> {
        match outcome {
            Ok(_) => Ok(()),
            // ⚡ `409`: ответ discovery, по которому выбраны устройства и
            // ключи, устарел (новое устройство, переустановка, смена ключа).
            // Забыть его — отправка повторится со свежим и со всеми
            // проверками ключа (`Client::deliver_text`).
            Err(GasAppError::UsernameTaken) => {
                self.forget_discovery_of(account);
                Err(GasAppError::Network)
            }
            // Отказ ключу доступа после отправки по запомненному ответу —
            // скорее всего, устройства, на которое он вёл, больше нет
            // (собеседник переустановил приложение). Ключ доступа не
            // забывается: сначала — свежий discovery и повтор; отказ и
            // тогда — уже настоящий, ниже.
            Err(GasAppError::InvalidSignature) if self.took_cached_discovery(account) => {
                self.forget_discovery_of(account);
                Err(GasAppError::Network)
            }
            Err(GasAppError::InvalidSignature) => {
                self.storage
                    .forget_contact_access_key(&peer_account(account))?;
                self.storage
                    .log_security_event("sealed_sender_access_rejected", None, now)?;

                Err(GasAppError::InvalidSignature)
            }
            Err(other) => Err(other),
        }
    }

    /// Передаёт собеседнику собственный ключ доступа и возвращает сессию.
    ///
    /// `existing` — `None`, если сессии ещё нет: тогда ключ доступа
    /// становится первым сообщением новой сессии. Так получатель узнаёт
    /// identity отправителя из самого конверта инициации и может
    /// сохранить ключ за правильным собеседником.
    #[allow(clippy::too_many_arguments)]
    ///
    /// `session_id` — сессия с устройством `target` аккаунта `account`.
    pub(super) fn send_own_access_key<R: RngCore + CryptoRng>(
        &self,
        identity: &IdentityKeyPair,
        account: &PublicKeyBytes,
        session_id: &ChatId,
        existing: Option<SessionState>,
        target: &super::devices::Target,
        now: Timestamp,
        rng: &mut R,
    ) -> Result<SessionState> {
        let own_key = self.ensure_access_key(identity, now, rng)?;
        // Своё имя — чтобы собеседник, которому мы пишем первыми, мог
        // ответить: начальный конверт имени не несёт.
        let share = Plaintext::new(
            Content::AccessKey {
                key: own_key,
                sender_username: self.own_username()?,
                // Подключённое устройство называет свой аккаунт списком
                // устройств (`docs/protocol/MULTI-DEVICE.md`).
                device_list: self.own_device_list_for_peers()?,
            }
            .to_bytes()?,
        );

        let initial = existing.is_none();

        let outgoing = if let Some(state) = existing {
            session::continue_session(&state, &share)?
        } else {
            // ⚡ Взятый заранее, вне замка ядра (`prefetch_for_send`), —
            // без круга через Tor под замком. Нет такого — свой запрос.
            let response = match self.take_bundle(&target.device_id, now) {
                Some(ready) => ready,
                None => self.api.fetch_bundle(&target.device_id)?,
            };
            let bundle = parse_bundle(&response)?;

            // 🔐 Bundle обязан принадлежать тому, кому пишем: и
            // классическая, и пост-квантовая половины — те же, что
            // проверены и запомнены по discovery. У подключённого
            // устройства обе — из проверенного списка устройств.
            if bundle.identity_key.public() != &target.identity {
                return Err(GasAppError::IdentityChanged);
            }
            if target.identity == *account {
                self.remember_peer_pq(&peer_account(account), &bundle.pq_identity, now)?;
            } else if bundle.pq_identity != target.pq {
                return Err(GasAppError::IdentityChanged);
            }

            let started = session::start_session(identity, &bundle, &share, rng)?;

            // 🔐 Начало без одноразового ключа собеседника — в журнал.
            //
            // Такая сессия теряет вклад одноразового ключа в прямую
            // секретность первого сообщения. Бывает от исчерпания пула,
            // но так же выглядит и сервер, намеренно не выдающий
            // одноразовые ключи. Прежде флаг `degraded` вычислялся
            // и выбрасывался: заметить систематическое исчерпание было
            // нечем, хотя комментарий обещал показ в центре безопасности.
            if started.degraded {
                self.storage.log_security_event(
                    "session_started_without_one_time_key",
                    None,
                    now,
                )?;
            }

            started
        };

        if initial {
            // 🔐 Конверт инициации — сессия сохраняется только после
            // доставки. Сохранённая до неё и не доставленная (сбой Tor
            // на первом сообщении — самое вероятное место) она
            // продолжалась бы следующими сообщениями, а у собеседника её
            // нет: он не прочёл бы ни одного, и переписка ломалась
            // навсегда. Повтор здесь безопасен: он начнёт новую сессию
            // с новыми ключами — ни один ключ не используется дважды.
            //
            // До сохранения новая сессия живёт только в памяти — замок ядра
            // на время этой доставки не уступается (`client::yielding`).
            {
                let _forbid = super::yielding::Forbid::start();
                self.deliver(identity, account, target, &outgoing.envelope, now, rng)?;
                self.storage
                    .save_session(session_id, &outgoing.session, now)?;
            }
        } else {
            // Сессия сохраняется до отправки — тот же порядок, что у любого
            // сообщения: потерянное состояние храповика хуже повторной попытки.
            self.storage
                .save_session(session_id, &outgoing.session, now)?;
            self.deliver(identity, account, target, &outgoing.envelope, now, rng)?;
        }
        self.storage
            .mark_access_key_shared(&peer_account(account), now)?;

        Ok(outgoing.session)
    }

    /// Снимает внешний слой sealed sender, если он есть.
    ///
    /// Возвращает внутренний конверт и сертификат отправителя; обычный
    /// конверт возвращается как есть, без сертификата. `None` —
    /// запечатанный конверт не разворачивается либо его сертификат
    /// не проверяется: такой конверт пропускается так же, как
    /// нерасшифровываемый обычный.
    pub(super) fn unwrap_wire(
        &self,
        identity: &IdentityKeyPair,
        wire: Vec<u8>,
        queued_at_seconds: i64,
        now: Timestamp,
    ) -> Option<(Vec<u8>, Option<SenderCertificate>)> {
        if !sealed_sender::is_sealed(&wire) {
            return Some((wire, None));
        }

        let (certificate, inner) = self
            .open_sealed(identity, &wire, queued_at_seconds, now)
            .ok()?;

        Some((inner, Some(certificate)))
    }

    /// Проверяет, что сертификат привязан к сессии, и записывает несовпадение.
    ///
    /// Обычный конверт сертификата не несёт и привязки не требует.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — запись в журнал безопасности не удалась.
    pub(super) fn certificate_bound(
        &self,
        identity: &IdentityKeyPair,
        certificate: Option<&SenderCertificate>,
        sender_identity: Option<&PublicKeyBytes>,
        known_chat: Option<&ChatId>,
        now: Timestamp,
    ) -> Result<bool> {
        let Some(certificate) = certificate else {
            return Ok(true);
        };

        let own = self.own_account(identity)?;
        let account = self.account_of(&certificate.identity_key)?;
        if certificate_matches(&own, certificate, &account, sender_identity, known_chat) {
            return Ok(true);
        }

        // 🔐 Несовпадение — не сбой, а признак попытки выдать своё
        // сообщение за чужое. Оно записывается, чтобы его можно было
        // увидеть в журнале, а не только пропустить.
        self.storage
            .log_security_event("sealed_sender_certificate_mismatch", None, now)?;

        Ok(false)
    }

    /// Разворачивает запечатанный конверт и проверяет сертификат.
    ///
    /// Возвращает сертификат и внутренний конверт. Привязка сертификата
    /// к сессии проверяется вызывающим после расшифровки — см.
    /// [`certificate_matches`].
    pub(super) fn open_sealed(
        &self,
        identity: &IdentityKeyPair,
        raw: &[u8],
        queued_at_seconds: i64,
        now: Timestamp,
    ) -> Result<(SenderCertificate, Vec<u8>)> {
        let private = X25519PrivateKey::from_bytes(PrivateKeyBytes::new(
            *identity.private().expose_secret(),
        ))?;
        // 🔐 Действующий ключ, затем выведенные — от новых к старым:
        // конверт, запечатанный до смены, ещё может лежать в очереди.
        // Неверный ключ ML-KEM не ломает ничего: неявный отказ даёт
        // случайный секрет, и AES-GCM отвергает тег.
        let current = self.own_sealed_kem_key()?;
        let contents = match sealed_sender::unseal(&private, &current, raw) {
            Ok(contents) => contents,
            Err(first) => self
                .storage
                .retired_sealed_kems()?
                .into_iter()
                .find_map(|seed| {
                    sealed_sender::unseal(&private, &MlKem1024PrivateKey::from_seed(seed), raw).ok()
                })
                .ok_or(first)?,
        };
        let moment = validity_moment(queued_at_seconds, now);

        let (_, server_key) = self.ensure_certificate(identity, now, false)?;

        // Не проверился прежним ключом — возможно, сервер сменил ключ.
        // Один повторный запрос за свежим, и только затем отказ.
        if contents.certificate.verify(&server_key, moment).is_err() {
            let (_, fresh_key) = self.ensure_certificate(identity, now, true)?;
            contents.certificate.verify(&fresh_key, moment)?;
        }

        Ok((contents.certificate, contents.envelope))
    }
}

/// Чем запечатываются конверты одному аккаунту ([`Client::sealing_for`]).
pub(super) struct Sealing {
    access_key: Option<[u8; ACCESS_KEY_LEN]>,
    certificate: SenderCertificate,
}

impl Sealing {
    /// Запечатывает конверт устройству `target`.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Crypto`] — запечатать или решить proof-of-work не вышло.
    pub(super) fn seal<R: RngCore + CryptoRng>(
        &self,
        target: &super::devices::Target,
        envelope: &[u8],
        rng: &mut R,
    ) -> Result<SealedSendRequest> {
        let peer_device = target.device_id.as_str();
        // 🔐 Гибрид X25519 + ML-KEM-1024: имя отправителя не раскроет
        // и тот, кто записал трафик сейчас и получит квантовый компьютер потом.
        let sealed = sealed_sender::seal(
            &target.identity,
            &target.kem,
            &self.certificate,
            envelope,
            rng,
        )?;

        // 🔐 Без ключа доступа — тоже запечатано, но с proof-of-work
        // (см. описание модуля). Отправки за подписью здесь нет:
        // она раскрыла бы серверу отправителя первого сообщения.
        let pow_nonce = match self.access_key {
            Some(_) => None,
            None => Some(
                pow::solve(
                    &pow::first_contact_challenge(peer_device, &sealed),
                    pow::FIRST_CONTACT_DIFFICULTY,
                )
                .ok_or(GasAppError::Crypto)?,
            ),
        };

        Ok(SealedSendRequest {
            destination_device_id: peer_device.to_owned(),
            sealed: hex(&sealed),
            // Отпечаток discovery — только с ключом доступа: незнакомцу
            // (proof-of-work) узел его не сверяет.
            discovery: self.access_key.as_ref().and(target.digest.clone()),
            access_key: self.access_key.map(|key| hex(&key)),
            pow_nonce,
            // Служебное помечает отправка (`seal_to_devices`).
            quiet: false,
        })
    }
}

/// Привязан ли сертификат к той сессии, которой расшифровался конверт.
///
/// # 🔐 Зачем
///
/// Сертификат, снятый с полученного конверта, действует сутки. Без
/// привязки получатель мог бы вложить чужой сертификат в свой конверт
/// и выдать своё сообщение за сообщение того, чей сертификат снял.
/// Привязка требует, чтобы identity в сертификате совпала с identity
/// сессии:
///
/// * у конверта инициации — с identity отправителя из самого PQXDH;
/// * у сообщения в сессии — с собеседником этого чата.
///
/// `own_account` — ключ своего аккаунта, `certificate_account` — аккаунт
/// устройства из сертификата (`docs/protocol/MULTI-DEVICE.md`): чат живёт
/// по ключам аккаунтов, сертификат называет устройство.
pub(super) fn certificate_matches(
    own_account: &PublicKeyBytes,
    certificate: &SenderCertificate,
    certificate_account: &PublicKeyBytes,
    sender_identity: Option<&PublicKeyBytes>,
    known_chat: Option<&ChatId>,
) -> bool {
    match (sender_identity, known_chat) {
        (Some(sender), _) => *sender == certificate.identity_key,
        (None, Some(chat)) => derive_chat_id(own_account, certificate_account) == *chat,
        (None, None) => false,
    }
}

/// Момент, на который проверяется срок сертификата, в миллисекундах.
///
/// Время очереди приходит в секундах, округлёнными до часа вниз
/// (раздел 15.4). Округление вниз не мешает: сертификат, действовавший
/// в момент отправки, действовал и в начале того же часа, если выдан
/// раньше. Будущее время очереди не принимается — берётся «сейчас».
fn validity_moment(queued_at_seconds: i64, now: Timestamp) -> i64 {
    if queued_at_seconds <= 0 {
        return now.as_millis();
    }

    queued_at_seconds.saturating_mul(1000).min(now.as_millis())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn certificate_for(identity: PublicKeyBytes) -> SenderCertificate {
        SenderCertificate {
            account_id: [1u8; 16],
            device_id: [2u8; 16],
            identity_key: identity,
            expires_at_millis: 0,
            signature: [0u8; 64],
        }
    }

    fn own() -> PublicKeyBytes {
        PublicKeyBytes::new([1u8; 32])
    }

    fn peer() -> PublicKeyBytes {
        PublicKeyBytes::new([2u8; 32])
    }

    fn stranger() -> PublicKeyBytes {
        PublicKeyBytes::new([3u8; 32])
    }

    /// Конверт инициации привязывается по identity отправителя.
    #[test]
    fn initial_envelope_binds_by_sender_identity() {
        let certificate = certificate_for(peer());

        assert!(certificate_matches(
            &own(),
            &certificate,
            &peer(),
            Some(&peer()),
            None
        ));
        assert!(
            !certificate_matches(&own(), &certificate, &peer(), Some(&stranger()), None),
            "чужой сертификат принят для конверта инициации"
        );
    }

    /// 🔐 Сообщение в сессии привязывается по чату.
    #[test]
    fn session_message_binds_by_chat() {
        let certificate = certificate_for(peer());
        let peer_chat = derive_chat_id(&own(), &peer());
        let stranger_chat = derive_chat_id(&own(), &stranger());

        assert!(certificate_matches(
            &own(),
            &certificate,
            &peer(),
            None,
            Some(&peer_chat)
        ));
        assert!(
            !certificate_matches(&own(), &certificate, &peer(), None, Some(&stranger_chat)),
            "сертификат собеседника принят в чужой сессии"
        );
    }

    /// Сертификат подключённого устройства привязывается к чату его
    /// аккаунта (`docs/protocol/MULTI-DEVICE.md`).
    #[test]
    fn a_linked_device_binds_to_its_account_chat() {
        let device = PublicKeyBytes::new([0x44; 32]);
        let certificate = certificate_for(device);
        let account_chat = derive_chat_id(&own(), &peer());

        assert!(certificate_matches(
            &own(),
            &certificate,
            &peer(),
            None,
            Some(&account_chat)
        ));
        assert!(!certificate_matches(
            &own(),
            &certificate,
            &device,
            None,
            Some(&account_chat)
        ));
    }

    /// Без контекста привязать нельзя — и сертификат не принимается.
    #[test]
    fn unknown_context_never_binds() {
        assert!(!certificate_matches(
            &own(),
            &certificate_for(peer()),
            &peer(),
            None,
            None
        ));
    }

    /// Срок проверяется по времени очереди, если оно есть.
    #[test]
    fn validity_is_checked_at_queue_time() {
        let now = Timestamp::from_millis(10_000_000);

        assert_eq!(validity_moment(0, now), 10_000_000);
        assert_eq!(validity_moment(3600, now), 3_600_000);
        // Время очереди из будущего не принимается.
        assert_eq!(validity_moment(1_000_000_000, now), 10_000_000);
    }
}

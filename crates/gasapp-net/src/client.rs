// SPDX-License-Identifier: Apache-2.0

//! Клиент серверного API.
//!
//! # Почему транспорт абстрактный
//!
//! Клиент не открывает TCP-соединений сам. Он формирует запрос, отдаёт
//! его [`Transport`] и разбирает ответ. Причина не в чистоте
//! архитектуры, а в пиннинге: на Android и iOS TLS ведёт платформенный
//! стек (`network_security_config.xml`, ATS), и проверка пина
//! включается именно там. Клиент со своим TLS-стеком обошёл бы
//! платформенные настройки — то есть отключил бы пиннинг, который
//! раздел 14.3 требует включить.
//!
//! Побочная выгода: логика запросов проверяется тестами без сети.
//!
//! # Что клиент не делает
//!
//! Не шифрует и не расшифровывает. В `SendRequest` уходит уже готовый
//! шифротекст, а из `EnvelopeResponse` приходит непрозрачный блоб.
//! Криптография живёт в `gasapp-protocol`, и смешивать её с сетевым
//! кодом нельзя (правило 1 раздела 4.1).

use gasapp_types::{GasAppError, Result};

use crate::api::{
    AccountDeletedResponse, AccountStatusResponse, AddChannelAdminRequest,
    AnswerChannelJoinRequest, BotNameRequest, BotResponse, BotTokenResponse, BundleResponse,
    CertificateResponse, ChannelEpochResponse, ChannelInviteRequest, ChannelJoinRequestResponse,
    ChannelJoinStatusResponse, ChannelMediaResponse, ChannelMemberKeyRequest,
    ChannelMemberKeyResponse, ChannelMemberRequest, ChannelMemberResponse, ChannelPostResponse,
    ChannelReactRequest, ChannelResponse, ChannelSeenRequest, CreateChannelRequest,
    DeleteChannelMediaRequest, DiscoveryResponse, EmailChallengeResponse, EmailCodeRequest,
    EnvelopeResponse, JoinChannelRequest, KtHeadsResponse, KtProofsRequest, KtProofsResponse,
    NotifyTokenRequest, PublishKeysRequest, PublishPostRequest, PublishPostResponse,
    PushTokenRequest, RecoverAccountRequest, RegisterBotRequest, RegisterRequest, RegisterResponse,
    RekeyChannelRequest, RemoveChannelAdminRequest, ReplacePostRequest, ReportChannelRequest,
    SealedAccessRequest, SealedBatchRequest, SealedBatchResponse, SealedReportRequest,
    SealedReportResponse, SealedSendRequest, UpdateChannelRequest,
};

/// Метод HTTP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    /// Чтение.
    Get,
    /// Создание.
    Post,
    /// Замена.
    Put,
    /// Удаление.
    Delete,
}

impl Method {
    /// Имя метода для протокола.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Delete => "DELETE",
        }
    }
}

/// Подготовленный запрос.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequest {
    /// Метод.
    pub method: Method,
    /// Путь относительно базового URL, начиная со слэша.
    pub path: String,
    /// Тело в формате JSON. `None` для запросов без тела.
    pub body: Option<String>,
    /// Тело из сырых байтов — для вложений.
    ///
    /// Отдельное поле, а не hex в [`body`](Self::body): hex удваивает
    /// объём, и стомегабайтный файл занял бы двести мегабайт трафика
    /// и памяти на разбор с обеих сторон.
    ///
    /// Заполнено не более одного из двух полей. Оба сразу означали бы
    /// вопрос «какое отправлять», на который у транспорта нет ответа.
    pub binary_body: Option<Vec<u8>>,
    /// Дополнительные заголовки: имя и значение.
    ///
    /// Нужны для подписи запроса. Список, а не карта: заголовков
    /// два, и порядок их отправки значения не имеет — карта здесь
    /// была бы структурой ради структуры.
    pub headers: Vec<(String, String)>,
    /// Анонимный запрос — без подписи устройства.
    ///
    /// 🔐 Транспорт обязан отправить его **отдельной цепочкой Tor**
    /// (свой порт встроенного Tor, без переиспользования соединения):
    /// иначе он шёл бы той же цепочкой, что запросы за подписью, и
    /// сервер связал бы, например, запечатанное сообщение с отправителем
    /// по выходному узлу и времени — и sealed sender потерял бы смысл.
    pub anonymous: bool,
    /// Группа изоляции: запросы с одним номером транспорт ведёт одной
    /// цепочкой Tor, `0` — каждый своей, как было всегда.
    ///
    /// Номер ставит `dispatch` из [`Grouping`];
    /// заполнять его в запросе руками не нужно.
    ///
    /// 🔐 Зачем: своя цепочка каждому анонимному запросу стоила 2,4 с
    /// против 0,55 с по открытому соединению (замеры 2026-12-12), а одно
    /// сообщение — это discovery собеседника и конверт каждому его
    /// устройству. В группу попадает лишь то, что сервер и так связывает:
    /// ключи **одного** собеседника и конверты **его** устройствам.
    /// Отправки разным людям — разные группы и разные цепочки, имя
    /// отправителя сервер по-прежнему не узнаёт, а через минуту
    /// (`gasapp-tor`) группа получает новую цепочку.
    pub group: u32,
}

/// Группа изоляции для запросов одного разговора, пока жива.
///
/// Ставится вокруг действия («отправить сообщение этому человеку»), а
/// `Client::dispatch` проставляет её номер каждому анонимному запросу
/// внутри. Вложенные группы возвращают прежнюю при выходе.
///
/// 🔐 Номер — только для своего моста Tor: наружу он не уходит, в запросе
/// его нет. Подписанные запросы не группируются: они и так идут общим
/// соединением за подписью устройства.
#[derive(Debug)]
pub struct Grouping(u32);

thread_local! {
    /// Группа текущего действия этого потока.
    static GROUP: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// Номера ядра занимают старшую половину: `1` оставлен сокету
/// уведомлений, малые номера — другим слоям.
const GROUP_CORE_BIT: u32 = 0x8000_0000;

impl Grouping {
    /// Группа по метке разговора — например, по имени собеседника.
    #[must_use]
    pub fn peer(label: &str) -> Self {
        Self::numbered(Self::number(label))
    }

    /// Группа с готовым номером; `0` — без группировки.
    #[must_use]
    pub fn numbered(group: u32) -> Self {
        Self(GROUP.replace(group))
    }

    /// Номер группы по метке: хеш метки в старшей половине диапазона.
    ///
    /// 🔐 Хеш нужен лишь затем, чтобы номер не был самим именем: он не
    /// покидает устройство и в запросе его нет.
    #[must_use]
    pub fn number(label: &str) -> u32 {
        use sha2::Digest as _;
        let digest = sha2::Sha256::digest(label.as_bytes());
        let mut head = [0u8; 4];
        if let Some(found) = digest.get(..4) {
            head.copy_from_slice(found);
        }

        u32::from_be_bytes(head) | GROUP_CORE_BIT
    }
}

impl Drop for Grouping {
    fn drop(&mut self) {
        GROUP.set(self.0);
    }
}

/// Группа текущего действия.
#[must_use]
pub fn current_group() -> u32 {
    GROUP.get()
}

/// Проставить запросу группу текущего действия.
///
/// 🔐 Только анонимным: подписанные идут общим соединением за подписью
/// устройства, и группа им ничего не ускорит, зато свела бы в одну нить
/// подписанное с анонимным.
fn stamp_group(request: &mut HttpRequest) {
    if request.anonymous && request.group == 0 {
        request.group = current_group();
    }
}

/// Ответ сервера.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    /// Код состояния.
    pub status: u16,
    /// Тело ответа.
    pub body: String,
    /// Тело ответа в сырых байтах — для скачанных вложений.
    ///
    /// Пусто для обычных ответов: они текстовые, и заводить копию
    /// каждого JSON в байтах значило бы удваивать память на ровном
    /// месте.
    pub binary_body: Vec<u8>,
}

/// Транспорт, выполняющий запрос.
///
/// Реализуется платформенным слоем: на Android поверх `OkHttp`
/// с пиннингом, на iOS — поверх `URLSession` с ATS.
pub trait Transport {
    /// Выполняет запрос.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Network`] при сбое соединения. Ошибки уровня
    /// приложения (4xx, 5xx) возвращаются как успешный [`HttpResponse`]
    /// с соответствующим кодом: сбой сети и отказ сервера — разные
    /// события, и клиент реагирует на них по-разному.
    fn execute(&self, request: &HttpRequest) -> Result<HttpResponse>;

    /// Выполняет независимые запросы: ответ на каждый — на его месте.
    ///
    /// Платформенный транспорт ведёт их одновременно. Через Tor каждый
    /// анонимный запрос идёт своей цепочкой, и N запросов занимают один
    /// круг до сервера вместо N. По умолчанию — по очереди.
    fn execute_all(&self, requests: &[HttpRequest]) -> Vec<Result<HttpResponse>> {
        requests
            .iter()
            .map(|request| self.execute(request))
            .collect()
    }
}

/// Заголовок с решением proof-of-work анонимной загрузки.
pub const UPLOAD_POW_HEADER: &str = "x-gasapp-upload-pow";

/// Сколько конвертов подтверждается одним запросом (предел сервера).
const ACK_BATCH: usize = 200;

/// Клиент серверного API.
pub struct ApiClient<T: Transport> {
    transport: T,
    /// Сервер ответил, что серий не принимает (прежняя версия): когда.
    /// До [`SERIES_RETRY_AFTER`] после этого конверты идут по одному.
    series_refused_at: std::sync::Mutex<Option<std::time::Instant>>,
}

/// Заголовок с версией протокола клиента (`x-gasapp-protocol`).
pub const PROTOCOL_HEADER: &str = "x-gasapp-protocol";

/// Версия протокола этого клиента: постквантовый храповик в сессиях,
/// конверт версии 3. Узел, требующий большей, отвечает `426`.
pub const CLIENT_PROTOCOL: u8 = 3;

/// Сервер ответил `426 Upgrade Required`: приложение устарело.
static UPDATE_REQUIRED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Требует ли сервер обновить приложение (был ответ `426`).
#[must_use]
pub fn update_required() -> bool {
    UPDATE_REQUIRED.load(std::sync::atomic::Ordering::Relaxed)
}

impl<T: Transport> ApiClient<T> {
    /// Отправляет запрос с версией протокола клиента и запоминает
    /// требование обновиться (`426`).
    fn dispatch(&self, mut request: HttpRequest) -> Result<HttpResponse> {
        request
            .headers
            .push((PROTOCOL_HEADER.to_owned(), CLIENT_PROTOCOL.to_string()));
        stamp_group(&mut request);
        let response = self.transport.execute(&request)?;
        if response.status == 426 {
            UPDATE_REQUIRED.store(true, std::sync::atomic::Ordering::Relaxed);
        }
        Ok(response)
    }

    /// [`Self::dispatch`] для нескольких независимых запросов разом
    /// ([`Transport::execute_all`]).
    fn dispatch_all(&self, mut requests: Vec<HttpRequest>) -> Vec<Result<HttpResponse>> {
        for request in &mut requests {
            request
                .headers
                .push((PROTOCOL_HEADER.to_owned(), CLIENT_PROTOCOL.to_string()));
            stamp_group(request);
        }
        let responses = self.transport.execute_all(&requests);
        if responses
            .iter()
            .any(|response| matches!(response, Ok(HttpResponse { status: 426, .. })))
        {
            UPDATE_REQUIRED.store(true, std::sync::atomic::Ordering::Relaxed);
        }
        responses
    }

    /// Создаёт клиент поверх транспорта.
    pub const fn new(transport: T) -> Self {
        Self {
            transport,
            series_refused_at: std::sync::Mutex::new(None),
        }
    }

    /// Регистрирует аккаунт.
    ///
    /// # Errors
    ///
    /// * [`GasAppError::InvalidSignature`] — proof-of-work не принят.
    /// * [`GasAppError::UsernameTaken`] — имя занято.
    /// * [`GasAppError::EmailCodeRejected`] — код из письма не принят.
    /// * [`GasAppError::EmailTaken`] — на этот адрес уже есть аккаунт.
    /// * [`GasAppError::Malformed`] — запрос отвергнут.
    /// * [`GasAppError::Network`] — сбой соединения.
    pub fn register(&self, request: &RegisterRequest) -> Result<RegisterResponse> {
        let response = self
            .send(
                Method::Post,
                "/v1/accounts/register".to_owned(),
                Some(to_json(request)?),
            )
            // `403` при регистрации — только про код из письма.
            .map_err(|error| match error {
                GasAppError::Forbidden => GasAppError::EmailCodeRejected,
                other => other,
            })?;

        parse(&response)
    }

    /// Условия запроса письма: окно времени и цена, которая сейчас
    /// действует на узле. Без подписи — аккаунта ещё нет.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Network`] — сбой соединения.
    pub fn email_challenge(&self) -> Result<EmailChallengeResponse> {
        let response = self.send(Method::Get, "/v1/accounts/email/challenge".to_owned(), None)?;

        parse(&response)
    }

    /// Просит сервер отправить письмо с кодом подтверждения.
    ///
    /// # Errors
    ///
    /// * [`GasAppError::InvalidEmail`] — сервер не принял адрес.
    /// * [`GasAppError::InvalidSignature`] — proof-of-work не принят.
    /// * [`GasAppError::Network`] — сбой соединения, слишком частые
    ///   запросы (письмо на адрес — не чаще раза в минуту) либо сервер
    ///   не смог отправить письмо.
    pub fn request_email_code(&self, request: &EmailCodeRequest) -> Result<()> {
        self.send(
            Method::Post,
            "/v1/accounts/email/code".to_owned(),
            Some(to_json(request)?),
        )
        .map_err(|error| match error {
            GasAppError::Malformed => GasAppError::InvalidEmail,
            other => other,
        })?;

        Ok(())
    }

    /// Состояние своего аккаунта: есть ли премиум.
    ///
    /// # Errors
    ///
    /// * [`GasAppError::InvalidSignature`] — подпись не принята.
    /// * [`GasAppError::Network`] — сбой соединения.
    pub fn account_status(
        &self,
        device_id: &str,
        signer: &dyn crate::auth::RequestSigner,
    ) -> Result<AccountStatusResponse> {
        let response = self.send_signed(
            Method::Get,
            format!("/v1/accounts/{device_id}/status"),
            None,
            signer,
        )?;

        parse(&response)
    }

    /// Создаёт канал.
    ///
    /// # Errors
    ///
    /// * [`GasAppError::Forbidden`] — у аккаунта нет премиума.
    /// * [`GasAppError::InvalidSignature`] — подпись не принята.
    /// * [`GasAppError::Network`] — сбой соединения.
    pub fn create_channel(
        &self,
        device_id: &str,
        request: &CreateChannelRequest,
        signer: &dyn crate::auth::RequestSigner,
    ) -> Result<()> {
        self.send_signed(
            Method::Post,
            format!("/v1/channels/own/{device_id}"),
            Some(to_json(request)?),
            signer,
        )?;

        Ok(())
    }

    /// Меняет свой канал: описание и/или публичность.
    ///
    /// # Errors
    ///
    /// * [`GasAppError::SessionNotFound`] — канала нет или он чужой.
    /// * [`GasAppError::UsernameTaken`] — публичное имя занято.
    /// * [`GasAppError::Malformed`] — сервер не принял имя.
    /// * [`GasAppError::Network`] — сбой соединения.
    pub fn update_channel(
        &self,
        device_id: &str,
        channel_id: &str,
        request: &UpdateChannelRequest,
        signer: &dyn crate::auth::RequestSigner,
    ) -> Result<()> {
        let channel_id = canonical_uuid(channel_id)?;

        self.send_signed(
            Method::Put,
            format!("/v1/channels/own/{device_id}/{channel_id}"),
            Some(to_json(request)?),
            signer,
        )?;

        Ok(())
    }

    /// Удаляет свой канал вместе с записями.
    ///
    /// # Errors
    ///
    /// * [`GasAppError::SessionNotFound`] — канала нет или он чужой.
    /// * [`GasAppError::Network`] — сбой соединения.
    pub fn delete_channel(
        &self,
        device_id: &str,
        channel_id: &str,
        signer: &dyn crate::auth::RequestSigner,
    ) -> Result<()> {
        let channel_id = canonical_uuid(channel_id)?;

        self.send_signed(
            Method::Delete,
            format!("/v1/channels/own/{device_id}/{channel_id}"),
            None,
            signer,
        )?;

        Ok(())
    }

    /// Назначает администратора своего канала: сервер начнёт
    /// принимать записи от аккаунта этого устройства.
    ///
    /// # Errors
    ///
    /// * [`GasAppError::SessionNotFound`] — канала нет, он чужой либо
    ///   такого устройства нет.
    /// * [`GasAppError::Malformed`] — это устройство самого владельца
    ///   либо у канала предел администраторов.
    /// * [`GasAppError::Network`] — сбой соединения.
    pub fn add_channel_admin(
        &self,
        device_id: &str,
        channel_id: &str,
        request: &AddChannelAdminRequest,
        signer: &dyn crate::auth::RequestSigner,
    ) -> Result<()> {
        let channel_id = canonical_uuid(channel_id)?;
        // Устройство из заявки приходит извне — только UUID.
        let request = AddChannelAdminRequest {
            device_id: canonical_uuid(&request.device_id)?,
            verify_key: request.verify_key.clone(),
        };

        self.send_signed(
            Method::Post,
            format!("/v1/channels/own/{device_id}/{channel_id}/admins"),
            Some(to_json(&request)?),
            signer,
        )?;

        Ok(())
    }

    /// Снимает администратора своего канала.
    ///
    /// # Errors
    ///
    /// * [`GasAppError::SessionNotFound`] — канала нет или он чужой.
    /// * [`GasAppError::Network`] — сбой соединения.
    pub fn remove_channel_admin(
        &self,
        device_id: &str,
        channel_id: &str,
        request: &RemoveChannelAdminRequest,
        signer: &dyn crate::auth::RequestSigner,
    ) -> Result<()> {
        let channel_id = canonical_uuid(channel_id)?;

        self.send_signed(
            Method::Delete,
            format!("/v1/channels/own/{device_id}/{channel_id}/admins"),
            Some(to_json(request)?),
            signer,
        )?;

        Ok(())
    }

    /// Публикует запись в канале; возвращает её номер.
    ///
    /// # Errors
    ///
    /// * [`GasAppError::SessionNotFound`] — канала нет либо аккаунт
    ///   в него не пишет.
    /// * [`GasAppError::UsernameTaken`] — номер записи занят: в канал
    ///   только что написал кто-то ещё (`409`). Запись не сохранена.
    /// * [`GasAppError::Network`] — сбой соединения либо слишком частые
    ///   публикации.
    pub fn publish_channel_post(
        &self,
        device_id: &str,
        channel_id: &str,
        request: &PublishPostRequest,
        signer: &dyn crate::auth::RequestSigner,
    ) -> Result<PublishPostResponse> {
        let channel_id = canonical_uuid(channel_id)?;

        let response = self.send_signed(
            Method::Post,
            format!("/v1/channels/own/{device_id}/{channel_id}/posts"),
            Some(to_json(request)?),
            signer,
        )?;

        parse(&response)
    }

    /// Заменяет запись своего канала: правка либо отметка об удалении.
    ///
    /// # Errors
    ///
    /// * [`GasAppError::SessionNotFound`] — канала или записи нет.
    /// * [`GasAppError::Network`] — сбой соединения либо слишком частые
    ///   правки.
    pub fn replace_channel_post(
        &self,
        device_id: &str,
        channel_id: &str,
        request: &ReplacePostRequest,
        signer: &dyn crate::auth::RequestSigner,
    ) -> Result<PublishPostResponse> {
        let channel_id = canonical_uuid(channel_id)?;

        let response = self.send_signed(
            Method::Put,
            format!("/v1/channels/own/{device_id}/{channel_id}/posts"),
            Some(to_json(request)?),
            signer,
        )?;

        parse(&response)
    }

    /// Загружает зашифрованный медиаблоб своего канала; возвращает его
    /// адрес.
    ///
    /// За подписью устройства: место в канале — только владельцу.
    /// Блоб уходит сырыми байтами, и подпись покрывает его хеш.
    ///
    /// # Errors
    ///
    /// * [`GasAppError::SessionNotFound`] — канала нет или он чужой.
    /// * [`GasAppError::Malformed`] — блоб больше предела либо в канале
    ///   кончилось место.
    /// * [`GasAppError::Network`] — сбой соединения.
    pub fn upload_channel_media(
        &self,
        device_id: &str,
        channel_id: &str,
        payload: Vec<u8>,
        signer: &dyn crate::auth::RequestSigner,
    ) -> Result<String> {
        let channel_id = canonical_uuid(channel_id)?;
        let path = format!("/v1/channels/own/{device_id}/{channel_id}/media");
        let headers =
            crate::auth::signature_headers(signer, Method::Post.as_str(), &path, &payload)?;

        let response = self.dispatch(HttpRequest {
            method: Method::Post,
            path,
            body: None,
            binary_body: Some(payload),
            headers,
            anonymous: false,
            group: 0,
        })?;

        check_status(&response)?;

        let media: ChannelMediaResponse = parse(&response)?;

        canonical_uuid(&media.media_id)
    }

    /// Удаляет медиаблоб своего канала.
    ///
    /// # Errors
    ///
    /// * [`GasAppError::SessionNotFound`] — канала или блоба нет.
    /// * [`GasAppError::Network`] — сбой соединения.
    pub fn delete_channel_media(
        &self,
        device_id: &str,
        channel_id: &str,
        media_id: &str,
        signer: &dyn crate::auth::RequestSigner,
    ) -> Result<()> {
        let channel_id = canonical_uuid(channel_id)?;
        let request = DeleteChannelMediaRequest {
            media_id: canonical_uuid(media_id)?,
        };

        self.send_signed(
            Method::Delete,
            format!("/v1/channels/own/{device_id}/{channel_id}/media"),
            Some(to_json(&request)?),
            signer,
        )?;

        Ok(())
    }

    /// Канал по идентификатору — **без подписи**: сервер не должен
    /// знать, кто читает канал.
    ///
    /// # Errors
    ///
    /// * [`GasAppError::SessionNotFound`] — канала нет (удалён).
    /// * [`GasAppError::Network`] — сбой соединения.
    pub fn channel_info(&self, channel_id: &str) -> Result<ChannelResponse> {
        let channel_id = canonical_uuid(channel_id)?;

        let response = self.send(Method::Get, format!("/v1/channels/feed/{channel_id}"), None)?;

        parse(&response)
    }

    /// Изменения канала после ревизии `after_rev`, по возрастанию
    /// ревизии — новые записи, правки и удаления. **Без подписи.**
    ///
    /// # Errors
    ///
    /// [`GasAppError::Network`] — сбой соединения.
    pub fn channel_changes(
        &self,
        channel_id: &str,
        after_rev: u64,
        limit: u32,
    ) -> Result<Vec<ChannelPostResponse>> {
        let channel_id = canonical_uuid(channel_id)?;

        let response = self.send(
            Method::Get,
            format!("/v1/channels/feed/{channel_id}/posts?after_rev={after_rev}&limit={limit}"),
            None,
        )?;

        parse(&response)
    }

    /// Страница ленты от новых к старым: записи с номером меньше
    /// `before_seq`, а без него — самые свежие. **Без подписи.**
    ///
    /// # Errors
    ///
    /// [`GasAppError::Network`] — сбой соединения.
    pub fn channel_page(
        &self,
        channel_id: &str,
        before_seq: Option<u64>,
        limit: u32,
    ) -> Result<Vec<ChannelPostResponse>> {
        let channel_id = canonical_uuid(channel_id)?;

        let path = match before_seq {
            Some(before) => {
                format!("/v1/channels/feed/{channel_id}/posts?before_seq={before}&limit={limit}")
            }
            None => format!("/v1/channels/feed/{channel_id}/posts?limit={limit}"),
        };

        parse(&self.send(Method::Get, path, None)?)
    }

    /// Скачивает медиаблоб канала — **без подписи**.
    ///
    /// # Errors
    ///
    /// * [`GasAppError::SessionNotFound`] — блоба нет (запись удалена).
    /// * [`GasAppError::Network`] — сбой соединения.
    pub fn download_channel_media(&self, channel_id: &str, media_id: &str) -> Result<Vec<u8>> {
        // 🔐 Адрес блоба приходит из записи канала, то есть от автора:
        // в путь попадает только UUID (см. `download_attachment`).
        let channel_id = canonical_uuid(channel_id)?;
        let media_id = canonical_uuid(media_id)?;

        let response = self.send(
            Method::Get,
            format!("/v1/channels/feed/{channel_id}/media/{media_id}"),
            None,
        )?;

        Ok(response.binary_body)
    }

    /// Публичный канал по точному `@имени` — **без подписи**.
    ///
    /// # Errors
    ///
    /// * [`GasAppError::SessionNotFound`] — такого канала нет.
    /// * [`GasAppError::Malformed`] — это не имя канала.
    /// * [`GasAppError::Network`] — сбой соединения.
    pub fn channel_by_handle(&self, handle: &str) -> Result<ChannelResponse> {
        let handle = canonical_handle(handle)?;

        let response = self.send(Method::Get, format!("/v1/channels/handle/{handle}"), None)?;

        parse(&response)
    }

    /// Публичные каналы, чьё `@имя` начинается с `prefix`. **Без
    /// подписи.** Негодный запрос даёт пустой список, как и на сервере.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Network`] — сбой соединения.
    pub fn search_channels(&self, prefix: &str) -> Result<Vec<ChannelResponse>> {
        // 🔐 В строку запроса попадают только знаки имени: всё прочее
        // было бы способом дописать серверу свои параметры.
        let Ok(prefix) = canonical_handle_prefix(prefix) else {
            return Ok(Vec::new());
        };

        let response = self.send(Method::Get, format!("/v1/channels/search?q={prefix}"), None)?;

        parse(&response)
    }

    /// Подписывает аккаунт на канал — за подписью устройства.
    ///
    /// 🔐 Один аккаунт — один подписчик: анонимную подписку нечем было
    /// ограничить, и счётчик накручивался. Сервер знает, на какие
    /// каналы подписан аккаунт; читать канал по ссылке можно и без
    /// подписки — анонимно.
    ///
    /// # Errors
    ///
    /// * [`GasAppError::SessionNotFound`] — канала нет.
    /// * [`GasAppError::Network`] — сбой соединения.
    pub fn subscribe_channel(
        &self,
        device_id: &str,
        channel_id: &str,
        signer: &dyn crate::auth::RequestSigner,
    ) -> Result<()> {
        self.reader_action(device_id, channel_id, "subscribe", None, signer)
    }

    /// Отписывает аккаунт от канала вместе с его реакциями.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Network`] — сбой соединения.
    pub fn unsubscribe_channel(
        &self,
        device_id: &str,
        channel_id: &str,
        signer: &dyn crate::auth::RequestSigner,
    ) -> Result<()> {
        self.reader_action(device_id, channel_id, "unsubscribe", None, signer)
    }

    /// Отмечает, что подписчик дочитал до записи.
    ///
    /// # Errors
    ///
    /// * [`GasAppError::SessionNotFound`] — аккаунт не подписан.
    /// * [`GasAppError::Network`] — сбой соединения либо слишком частые
    ///   запросы.
    pub fn mark_channel_seen(
        &self,
        device_id: &str,
        channel_id: &str,
        request: &ChannelSeenRequest,
        signer: &dyn crate::auth::RequestSigner,
    ) -> Result<()> {
        self.reader_action(
            device_id,
            channel_id,
            "seen",
            Some(to_json(request)?),
            signer,
        )
    }

    /// Ставит, меняет или снимает реакцию подписчика на запись.
    ///
    /// # Errors
    ///
    /// * [`GasAppError::Malformed`] — эмодзи не из набора сервера.
    /// * [`GasAppError::SessionNotFound`] — аккаунт не подписан либо
    ///   записи нет.
    /// * [`GasAppError::Network`] — сбой соединения.
    pub fn react_to_channel_post(
        &self,
        device_id: &str,
        channel_id: &str,
        request: &ChannelReactRequest,
        signer: &dyn crate::auth::RequestSigner,
    ) -> Result<()> {
        self.reader_action(
            device_id,
            channel_id,
            "react",
            Some(to_json(request)?),
            signer,
        )
    }

    /// Действие подписчика канала — `POST` за подписью устройства.
    fn reader_action(
        &self,
        device_id: &str,
        channel_id: &str,
        action: &str,
        body: Option<String>,
        signer: &dyn crate::auth::RequestSigner,
    ) -> Result<()> {
        let channel_id = canonical_uuid(channel_id)?;

        self.send_signed(
            Method::Post,
            format!("/v1/channels/reader/{device_id}/{channel_id}/{action}"),
            body,
            signer,
        )?;

        Ok(())
    }

    /// Заводит (`revoke == false`) либо отзывает ссылку-приглашение
    /// закрытого канала. Серверу уходит хеш метки, не сама ссылка.
    ///
    /// # Errors
    ///
    /// * [`GasAppError::SessionNotFound`] — аккаунт в канал не пишет.
    /// * [`GasAppError::Network`] — сбой соединения либо у канала предел
    ///   действующих ссылок.
    pub fn set_channel_invite(
        &self,
        device_id: &str,
        channel_id: &str,
        request: &ChannelInviteRequest,
        revoke: bool,
        signer: &dyn crate::auth::RequestSigner,
    ) -> Result<()> {
        let channel_id = canonical_uuid(channel_id)?;

        self.send_signed(
            if revoke { Method::Delete } else { Method::Post },
            format!("/v1/channels/own/{device_id}/{channel_id}/invites"),
            Some(to_json(request)?),
            signer,
        )?;

        Ok(())
    }

    /// Подаёт заявку на вход в закрытый канал.
    ///
    /// # Errors
    ///
    /// * [`GasAppError::SessionNotFound`] — канала нет, он открытый либо
    ///   ссылка не действует.
    /// * [`GasAppError::Forbidden`] — аккаунт удалён из этого канала.
    /// * [`GasAppError::Network`] — сбой соединения.
    pub fn request_channel_join(
        &self,
        device_id: &str,
        channel_id: &str,
        request: &JoinChannelRequest,
        signer: &dyn crate::auth::RequestSigner,
    ) -> Result<()> {
        self.reader_action(
            device_id,
            channel_id,
            "join",
            Some(to_json(request)?),
            signer,
        )
    }

    /// Что с заявкой: ждёт, одобрена (тогда — с ответом) либо её нет.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Network`] — сбой соединения.
    pub fn channel_join_status(
        &self,
        device_id: &str,
        channel_id: &str,
        signer: &dyn crate::auth::RequestSigner,
    ) -> Result<ChannelJoinStatusResponse> {
        parse(&self.member_get(device_id, channel_id, "join", signer)?)
    }

    /// Заявки, ждущие ответа, — для того, кто ведёт канал.
    ///
    /// # Errors
    ///
    /// * [`GasAppError::SessionNotFound`] — аккаунт в канал не пишет.
    /// * [`GasAppError::Network`] — сбой соединения.
    pub fn channel_join_requests(
        &self,
        device_id: &str,
        channel_id: &str,
        signer: &dyn crate::auth::RequestSigner,
    ) -> Result<Vec<ChannelJoinRequestResponse>> {
        let channel_id = canonical_uuid(channel_id)?;

        parse(&self.send_signed(
            Method::Get,
            format!("/v1/channels/own/{device_id}/{channel_id}/requests"),
            None,
            signer,
        )?)
    }

    /// Одобряет (с ответом) либо отклоняет заявку.
    ///
    /// # Errors
    ///
    /// * [`GasAppError::SessionNotFound`] — аккаунт в канал не пишет либо
    ///   заявки уже нет.
    /// * [`GasAppError::Network`] — сбой соединения.
    pub fn answer_channel_join(
        &self,
        device_id: &str,
        channel_id: &str,
        request: &AnswerChannelJoinRequest,
        signer: &dyn crate::auth::RequestSigner,
    ) -> Result<()> {
        let channel_id = canonical_uuid(channel_id)?;
        // Аккаунт приходит от сервера — в запрос уходит только UUID.
        let request = AnswerChannelJoinRequest {
            account_id: canonical_uuid(&request.account_id)?,
            grant: request.grant.clone(),
            approval: request.approval.clone(),
        };

        self.send_signed(
            Method::Post,
            format!("/v1/channels/own/{device_id}/{channel_id}/requests"),
            Some(to_json(&request)?),
            signer,
        )?;

        Ok(())
    }

    /// Подписчики канала, страницей после аккаунта `after`.
    ///
    /// # Errors
    ///
    /// * [`GasAppError::SessionNotFound`] — аккаунт в канал не пишет.
    /// * [`GasAppError::Network`] — сбой соединения.
    pub fn channel_subscribers(
        &self,
        device_id: &str,
        channel_id: &str,
        after: Option<&str>,
        signer: &dyn crate::auth::RequestSigner,
    ) -> Result<Vec<ChannelMemberResponse>> {
        let channel_id = canonical_uuid(channel_id)?;
        let path = match after {
            Some(after) => format!(
                "/v1/channels/own/{device_id}/{channel_id}/subscribers?after={}",
                canonical_uuid(after)?
            ),
            None => format!("/v1/channels/own/{device_id}/{channel_id}/subscribers"),
        };

        parse(&self.send_signed(Method::Get, path, None, signer)?)
    }

    /// Удалённые из канала — кому можно вернуть право подать заявку.
    ///
    /// # Errors
    ///
    /// * [`GasAppError::SessionNotFound`] — аккаунт в канал не пишет.
    /// * [`GasAppError::Network`] — сбой соединения.
    pub fn channel_bans(
        &self,
        device_id: &str,
        channel_id: &str,
        signer: &dyn crate::auth::RequestSigner,
    ) -> Result<Vec<ChannelMemberResponse>> {
        let channel_id = canonical_uuid(channel_id)?;

        parse(&self.send_signed(
            Method::Get,
            format!("/v1/channels/own/{device_id}/{channel_id}/bans"),
            None,
            signer,
        )?)
    }

    /// Удаляет подписчика из канала (`unban == false`) либо снимает с
    /// удалённого запрет на новую заявку.
    ///
    /// # Errors
    ///
    /// * [`GasAppError::SessionNotFound`] — аккаунт в канал не пишет.
    /// * [`GasAppError::Malformed`] — удаляют того, кто сам ведёт канал.
    /// * [`GasAppError::Network`] — сбой соединения.
    pub fn remove_channel_subscriber(
        &self,
        device_id: &str,
        channel_id: &str,
        account_id: &str,
        unban: bool,
        signer: &dyn crate::auth::RequestSigner,
    ) -> Result<()> {
        let channel_id = canonical_uuid(channel_id)?;
        let request = ChannelMemberRequest {
            account_id: canonical_uuid(account_id)?,
        };
        let what = if unban { "bans" } else { "subscribers" };

        self.send_signed(
            Method::Delete,
            format!("/v1/channels/own/{device_id}/{channel_id}/{what}"),
            Some(to_json(&request)?),
            signer,
        )?;

        Ok(())
    }

    /// Закрытый канал — участнику, **за подписью**: сервер отдаёт его
    /// только тем, кого одобрили.
    ///
    /// # Errors
    ///
    /// * [`GasAppError::SessionNotFound`] — канала нет либо аккаунт не
    ///   участник (удалён).
    /// * [`GasAppError::Network`] — сбой соединения.
    pub fn member_channel_info(
        &self,
        device_id: &str,
        channel_id: &str,
        signer: &dyn crate::auth::RequestSigner,
    ) -> Result<ChannelResponse> {
        parse(&self.member_get(device_id, channel_id, "info", signer)?)
    }

    /// Изменения закрытого канала после ревизии — участнику.
    ///
    /// # Errors
    ///
    /// * [`GasAppError::SessionNotFound`] — аккаунт не участник.
    /// * [`GasAppError::Network`] — сбой соединения.
    pub fn member_channel_changes(
        &self,
        device_id: &str,
        channel_id: &str,
        after_rev: u64,
        limit: u32,
        signer: &dyn crate::auth::RequestSigner,
    ) -> Result<Vec<ChannelPostResponse>> {
        parse(&self.member_get(
            device_id,
            channel_id,
            &format!("posts?after_rev={after_rev}&limit={limit}"),
            signer,
        )?)
    }

    /// Страница ленты закрытого канала — участнику.
    ///
    /// # Errors
    ///
    /// * [`GasAppError::SessionNotFound`] — аккаунт не участник.
    /// * [`GasAppError::Network`] — сбой соединения.
    pub fn member_channel_page(
        &self,
        device_id: &str,
        channel_id: &str,
        before_seq: Option<u64>,
        limit: u32,
        signer: &dyn crate::auth::RequestSigner,
    ) -> Result<Vec<ChannelPostResponse>> {
        let what = match before_seq {
            Some(before) => format!("posts?before_seq={before}&limit={limit}"),
            None => format!("posts?limit={limit}"),
        };

        parse(&self.member_get(device_id, channel_id, &what, signer)?)
    }

    /// Медиаблоб закрытого канала — участнику.
    ///
    /// # Errors
    ///
    /// * [`GasAppError::SessionNotFound`] — блоба нет либо аккаунт не
    ///   участник.
    /// * [`GasAppError::Network`] — сбой соединения.
    pub fn member_download_channel_media(
        &self,
        device_id: &str,
        channel_id: &str,
        media_id: &str,
        signer: &dyn crate::auth::RequestSigner,
    ) -> Result<Vec<u8>> {
        let media_id = canonical_uuid(media_id)?;

        Ok(self
            .member_get(device_id, channel_id, &format!("media/{media_id}"), signer)?
            .binary_body)
    }

    /// Чтение от имени участника канала — `GET` за подписью устройства.
    fn member_get(
        &self,
        device_id: &str,
        channel_id: &str,
        what: &str,
        signer: &dyn crate::auth::RequestSigner,
    ) -> Result<HttpResponse> {
        let channel_id = canonical_uuid(channel_id)?;

        self.send_signed(
            Method::Get,
            format!("/v1/channels/reader/{device_id}/{channel_id}/{what}"),
            None,
            signer,
        )
    }

    /// Просит токен под имя будущего бота. Только с премиумом.
    ///
    /// # Errors
    ///
    /// * [`GasAppError::Forbidden`] — у аккаунта нет премиума.
    /// * [`GasAppError::UsernameTaken`] — имя занято.
    /// * [`GasAppError::Malformed`] — имя не годится боту.
    /// * [`GasAppError::Network`] — сбой соединения либо у владельца
    ///   предел ботов.
    pub fn create_bot(
        &self,
        device_id: &str,
        request: &BotNameRequest,
        signer: &dyn crate::auth::RequestSigner,
    ) -> Result<BotTokenResponse> {
        parse(&self.send_signed(
            Method::Post,
            format!("/v1/bots/own/{device_id}"),
            Some(to_json(request)?),
            signer,
        )?)
    }

    /// Боты аккаунта.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Network`] — сбой соединения.
    pub fn bots(
        &self,
        device_id: &str,
        signer: &dyn crate::auth::RequestSigner,
    ) -> Result<Vec<BotResponse>> {
        parse(&self.send_signed(
            Method::Get,
            format!("/v1/bots/own/{device_id}"),
            None,
            signer,
        )?)
    }

    /// Удаляет бота аккаунта вместе с его аккаунтом.
    ///
    /// # Errors
    ///
    /// * [`GasAppError::SessionNotFound`] — такого бота у аккаунта нет.
    /// * [`GasAppError::Network`] — сбой соединения.
    pub fn delete_bot(
        &self,
        device_id: &str,
        request: &BotNameRequest,
        signer: &dyn crate::auth::RequestSigner,
    ) -> Result<()> {
        self.send_signed(
            Method::Delete,
            format!("/v1/bots/own/{device_id}"),
            Some(to_json(request)?),
            signer,
        )?;

        Ok(())
    }

    /// Называет серверу хеш токена уведомлений устройства (ADR-040).
    ///
    /// # Errors
    ///
    /// [`GasAppError::Network`] — сбой соединения.
    pub fn set_notify_token(
        &self,
        device_id: &str,
        request: &NotifyTokenRequest,
        signer: &dyn crate::auth::RequestSigner,
    ) -> Result<()> {
        let device_id = canonical_uuid(device_id)?;

        self.send_signed(
            Method::Put,
            format!("/v1/notify/{device_id}"),
            Some(to_json(request)?),
            signer,
        )?;

        Ok(())
    }

    /// Забывает токен уведомлений устройства на сервере.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Network`] — сбой соединения.
    pub fn delete_notify_token(
        &self,
        device_id: &str,
        signer: &dyn crate::auth::RequestSigner,
    ) -> Result<()> {
        let device_id = canonical_uuid(device_id)?;

        self.send_signed(
            Method::Delete,
            format!("/v1/notify/{device_id}"),
            None,
            signer,
        )?;

        Ok(())
    }

    /// Забирает конверты очереди по токену уведомлений — без подписи
    /// устройства и без базы: приложение заперто PIN, и подписывать нечем.
    ///
    /// ⚡ Общей цепочкой подписанных запросов, а не отдельной анонимной:
    /// её и строит заранее пуш, а токен и так называет устройство — скрывать
    /// здесь нечего.
    ///
    /// # Errors
    ///
    /// * [`GasAppError::Malformed`] — устройство не UUID;
    /// * [`GasAppError::InvalidSignature`] — токен серверу не известен;
    /// * [`GasAppError::Network`] — сбой соединения.
    pub fn notify_fetch(
        &self,
        request: &crate::api::NotifyFetchRequest,
    ) -> Result<crate::api::NotifyFetchResponse> {
        canonical_uuid(&request.device_id)?;
        let response = self.execute(
            Method::Post,
            "/v1/notify/fetch".to_owned(),
            Some(to_json(request)?),
            Vec::new(),
            false,
        )?;

        parse(&response)
    }

    /// Какие из своих конвертов уже у телефона получателя. Узел держит
    /// вопрос до `wait_secs` секунд, пока не дошёл ни один.
    ///
    /// 🔐 Анонимно и одним разговором за раз: вопрос идёт той же цепочкой,
    /// что и сами конверты ([`Grouping`]), и сервер не узнаёт ничего, чего
    /// не знал по отправке. Номера разных разговоров в одном вопросе
    /// связали бы их одним отправителем — вызывающий их не смешивает.
    ///
    /// # Errors
    ///
    /// * [`GasAppError::SessionNotFound`] — узел такого вопроса не знает
    ///   (прежняя версия);
    /// * [`GasAppError::Network`] — сбой соединения.
    pub fn sealed_status(&self, ids: &[String], wait_secs: u32) -> Result<Vec<String>> {
        let ids = ids.get(..ids.len().min(MAX_STATUS_IDS)).unwrap_or_default();
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let response = self.send(
            Method::Post,
            if wait_secs == 0 {
                STATUS_PATH.to_owned()
            } else {
                format!("{STATUS_PATH}?wait={wait_secs}")
            },
            Some(to_json(&crate::api::SealedStatusRequest {
                ids: ids.to_vec(),
            })?),
        )?;

        parse::<crate::api::SealedStatusResponse>(&response).map(|answer| answer.reached)
    }

    /// Называет серверу токен пуш-уведомлений устройства (APNs или FCM).
    ///
    /// # Errors
    ///
    /// [`GasAppError::Network`] — сбой соединения.
    pub fn set_push_token(
        &self,
        device_id: &str,
        request: &PushTokenRequest,
        signer: &dyn crate::auth::RequestSigner,
    ) -> Result<()> {
        let device_id = canonical_uuid(device_id)?;

        self.send_signed(
            Method::Put,
            format!("/v1/push/{device_id}"),
            Some(to_json(request)?),
            signer,
        )?;

        Ok(())
    }

    /// Забывает токен пуш-уведомлений устройства на сервере.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Network`] — сбой соединения.
    pub fn delete_push_token(
        &self,
        device_id: &str,
        signer: &dyn crate::auth::RequestSigner,
    ) -> Result<()> {
        let device_id = canonical_uuid(device_id)?;

        self.send_signed(
            Method::Delete,
            format!("/v1/push/{device_id}"),
            None,
            signer,
        )?;

        Ok(())
    }

    /// Регистрирует бота по токену владельца. Без подписи: аккаунта у
    /// программы бота ещё нет.
    ///
    /// # Errors
    ///
    /// * [`GasAppError::Forbidden`] — токен не принят.
    /// * [`GasAppError::InvalidSignature`] — proof-of-work не принят.
    /// * [`GasAppError::UsernameTaken`] — имя успели занять.
    /// * [`GasAppError::Network`] — сбой соединения.
    pub fn register_bot(&self, request: &RegisterBotRequest) -> Result<RegisterResponse> {
        parse(&self.send(
            Method::Post,
            "/v1/bots/register".to_owned(),
            Some(to_json(request)?),
        )?)
    }

    /// Жалуется оператору на канал — за подписью устройства.
    ///
    /// # Errors
    ///
    /// * [`GasAppError::SessionNotFound`] — канала нет.
    /// * [`GasAppError::Malformed`] — причина не из списка.
    /// * [`GasAppError::Network`] — сбой соединения.
    pub fn report_channel(
        &self,
        device_id: &str,
        channel_id: &str,
        request: &ReportChannelRequest,
        signer: &dyn crate::auth::RequestSigner,
    ) -> Result<()> {
        self.reader_action(
            device_id,
            channel_id,
            "report",
            Some(to_json(request)?),
            signer,
        )
    }

    /// Называет серверу ключ доставки участника закрытого канала: под
    /// него тот, кто ведёт канал, зашифрует ключ следующей эпохи.
    ///
    /// # Errors
    ///
    /// * [`GasAppError::SessionNotFound`] — канал открытый либо аккаунт
    ///   не участник.
    /// * [`GasAppError::Network`] — сбой соединения.
    pub fn set_channel_member_key(
        &self,
        device_id: &str,
        channel_id: &str,
        request: &ChannelMemberKeyRequest,
        signer: &dyn crate::auth::RequestSigner,
    ) -> Result<()> {
        self.reader_action(
            device_id,
            channel_id,
            "key",
            Some(to_json(request)?),
            signer,
        )
    }

    /// Ключи доставки участников — страницей после аккаунта `after`;
    /// с `missing` — только тех, у кого нет ключа действующей эпохи.
    ///
    /// # Errors
    ///
    /// * [`GasAppError::SessionNotFound`] — аккаунт в канал не пишет.
    /// * [`GasAppError::Network`] — сбой соединения.
    pub fn channel_member_keys(
        &self,
        device_id: &str,
        channel_id: &str,
        missing: bool,
        after: Option<&str>,
        signer: &dyn crate::auth::RequestSigner,
    ) -> Result<Vec<ChannelMemberKeyResponse>> {
        let channel_id = canonical_uuid(channel_id)?;
        let mut path = format!("/v1/channels/own/{device_id}/{channel_id}/keys?missing={missing}");

        if let Some(after) = after {
            path.push_str("&after=");
            path.push_str(&canonical_uuid(after)?);
        }

        parse(&self.send_signed(Method::Get, path, None, signer)?)
    }

    /// Меняет ключ канала (в запросе есть звено) либо досылает ключи
    /// действующей эпохи.
    ///
    /// # Errors
    ///
    /// * [`GasAppError::SessionNotFound`] — аккаунт в канал не пишет либо
    ///   канал открытый.
    /// * [`GasAppError::UsernameTaken`] — эпоха не та (`409`): ключ успел
    ///   сменить кто-то ещё.
    /// * [`GasAppError::Network`] — сбой соединения.
    pub fn rekey_channel(
        &self,
        device_id: &str,
        channel_id: &str,
        request: &RekeyChannelRequest,
        signer: &dyn crate::auth::RequestSigner,
    ) -> Result<()> {
        let channel_id = canonical_uuid(channel_id)?;

        self.send_signed(
            Method::Post,
            format!("/v1/channels/own/{device_id}/{channel_id}/keys"),
            Some(to_json(request)?),
            signer,
        )?;

        Ok(())
    }

    /// Звенья цепочки ключей с номером больше `after` — участнику.
    ///
    /// # Errors
    ///
    /// * [`GasAppError::SessionNotFound`] — аккаунт не участник.
    /// * [`GasAppError::Network`] — сбой соединения.
    pub fn channel_epochs(
        &self,
        device_id: &str,
        channel_id: &str,
        after: u32,
        signer: &dyn crate::auth::RequestSigner,
    ) -> Result<Vec<ChannelEpochResponse>> {
        parse(&self.member_get(
            device_id,
            channel_id,
            &format!("epochs?after={after}"),
            signer,
        )?)
    }

    /// Перепривязывает аккаунт к новой identity (восстановление
    /// на новом устройстве). Без подписи устройства: право доказывает
    /// подпись ключа восстановления внутри запроса.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Network`] — сбой соединения либо отказ сервера
    /// (не тот ключ, нет такого имени, повтор запроса — одинаково).
    pub fn recover_account(&self, request: &RecoverAccountRequest) -> Result<RegisterResponse> {
        let response = self.send(
            Method::Post,
            "/v1/accounts/recover".to_owned(),
            Some(to_json(request)?),
        )?;

        parse(&response)
    }

    /// Ищет аккаунт по имени.
    ///
    /// # Errors
    ///
    /// * [`GasAppError::SessionNotFound`] — имени нет.
    /// * [`GasAppError::Network`] — сбой соединения либо превышен лимит
    ///   частоты: повторить запрос имеет смысл позже, поэтому вариант
    ///   тот же, что у сетевого сбоя.
    pub fn discover(&self, username: &str) -> Result<DiscoveryResponse> {
        // 🔐 Неканоничное имя на сервер не уходит: такого аккаунта
        // нет и быть не может, а запрос выдал бы, кого искали.
        if !gasapp_types::is_canonical_username(username) {
            return Err(GasAppError::InvalidUsername);
        }

        let response = self.send(
            Method::Get,
            format!("/v1/discovery/username/{username}"),
            None,
        )?;

        let mut found: DiscoveryResponse = parse(&response)?;
        if found.send_check {
            found.digest = Some(crate::api::discovery_digest(username, &found));
        }
        Ok(found)
    }

    /// Публикует предключи устройства.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Network`] при сбое, [`GasAppError::Malformed`]
    /// при отказе сервера.
    pub fn publish_keys(
        &self,
        device_id: &str,
        request: &PublishKeysRequest,
        signer: &dyn crate::auth::RequestSigner,
    ) -> Result<()> {
        let response = self.send_signed(
            Method::Put,
            format!("/v1/keys/{device_id}"),
            Some(to_json(request)?),
            signer,
        )?;

        check_status(&response)
    }

    /// Забирает prekey bundle, расходуя одноразовый ключ получателя.
    ///
    /// # Errors
    ///
    /// * [`GasAppError::SessionNotFound`] — устройства нет либо ключи
    ///   не опубликованы.
    /// * [`GasAppError::Network`] — сбой соединения.
    pub fn fetch_bundle(&self, device_id: &str) -> Result<BundleResponse> {
        let response = self.send(Method::Get, format!("/v1/keys/{device_id}/bundle"), None)?;

        parse(&response)
    }

    /// Сколько одноразовых предключей осталось.
    ///
    /// Клиент опрашивает это, чтобы вовремя пополнить пул: ждать полного
    /// исчерпания значило бы оставить собеседников без forward secrecy
    /// первого сообщения.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Network`] при сбое соединения.
    pub fn prekey_count(&self, device_id: &str) -> Result<i64> {
        let response = self.send(Method::Get, format!("/v1/keys/{device_id}/count"), None)?;

        parse(&response)
    }

    /// Отправляет запечатанный конверт, не называя отправителя.
    ///
    /// # 🔐 Единственный путь отправки
    ///
    /// Запрос не подписывается: сервер не узнаёт, кто отправитель.
    /// Право на отправку доказывается ключом доступа получателя,
    /// который тот раздал своим собеседникам внутри переписки, а для
    /// первого сообщения — proof-of-work над конвертом. Подписанной
    /// отправки у сервера нет.
    ///
    /// Что сервер всё равно видит: IP отправителя и время. От этого
    /// защищает Tor или прокси (ADR-024), а не sealed sender.
    ///
    /// # Errors
    ///
    /// * [`GasAppError::Malformed`] — конверт превышает лимит;
    /// * [`GasAppError::Network`] — сбой соединения, лимит частоты
    ///   либо получатель не принимает анонимные сообщения.
    pub fn send_sealed(&self, request: &SealedSendRequest) -> Result<String> {
        let response = self.send(
            Method::Post,
            "/v1/sealed/messages".to_owned(),
            Some(to_json(request)?),
        )?;

        parse(&response)
    }

    /// [`Self::send_sealed`] для нескольких устройств одного получателя
    /// разом: запросы идут одновременно, каждый своей цепочкой, и
    /// сообщение собеседнику с телефоном и компьютером уходит за один
    /// круг, а не за два. Итог — по каждому запросу на его месте.
    ///
    /// 🔐 Только устройствам одного аккаунта: что они получают конверты
    /// одновременно, сервер знает и так — это один адресат. Свои копии
    /// сюда не попадают — одновременность связала бы их с отправкой.
    pub fn send_sealed_all(&self, requests: &[SealedSendRequest]) -> Vec<Result<String>> {
        let prepared: Vec<Result<HttpRequest>> = requests
            .iter()
            .map(|request| {
                Ok(HttpRequest {
                    method: Method::Post,
                    path: "/v1/sealed/messages".to_owned(),
                    body: Some(to_json(request)?),
                    binary_body: None,
                    headers: Vec::new(),
                    // Без подписи — значит, анонимно (см. `HttpRequest::anonymous`).
                    anonymous: true,
                    group: 0,
                })
            })
            .collect();
        let ready: Vec<HttpRequest> = prepared
            .iter()
            .filter_map(|r| r.as_ref().ok().cloned())
            .collect();
        let mut responses = self.dispatch_all(ready).into_iter();
        prepared
            .into_iter()
            .map(|request| {
                request?;
                let response = responses.next().ok_or(GasAppError::Network)??;
                check_status(&response)?;
                parse(&response)
            })
            .collect()
    }

    /// Серии конвертов: каждая — устройству собеседника (или своему), по
    /// порядку написания. Итог — по каждой серии на её месте.
    ///
    /// ⚡ Серия уходит одним запросом (`/v1/sealed/messages/batch`), разные
    /// устройства — одновременно, каждое своей цепочкой: десять сообщений
    /// подряд — один круг через Tor вместо десяти. Серия из одного
    /// конверта — прежним путём.
    ///
    /// Прежний сервер серий не знает (404): тогда конверты идут по одному,
    /// кругами — в каждом круге следующий конверт каждой серии, все серии
    /// одновременно, — и следующие [`SERIES_RETRY_AFTER`] сразу так.
    ///
    /// Порядок держится в любом случае: конверт после непринятого не
    /// уходит (сервер серию тоже останавливает на первом отказе).
    ///
    /// 🔐 Серия — только одному устройству: что конверты от одного
    /// отправителя, сервер узнаёт, кому ещё он пишет — нет.
    pub fn send_sealed_series(&self, series: &[Vec<SealedSendRequest>]) -> Vec<SeriesOutcome> {
        let mut outcomes: Vec<SeriesOutcome> = series
            .iter()
            .map(|_| SeriesOutcome {
                accepted: 0,
                ids: Vec::new(),
                error: None,
            })
            .collect();
        let batching = self.series_allowed();
        // Следующий конверт серии, идущей по одному; `None` — серия
        // закончена или идёт одним запросом.
        let mut next: Vec<Option<usize>> = series
            .iter()
            .map(|entries| {
                let whole = batching && entries.len() >= 2 && entries.len() <= MAX_SERIES;
                (!whole && !entries.is_empty()).then_some(0)
            })
            .collect();
        let mut whole: Vec<usize> = series
            .iter()
            .enumerate()
            .filter(|(index, entries)| {
                !entries.is_empty() && next.get(*index).is_some_and(Option::is_none)
            })
            .map(|(index, _)| index)
            .collect();

        loop {
            // Круг: серии целиком (только в первом) и следующий конверт
            // каждой серии, идущей по одному, — всё одновременно.
            let mut requests = Vec::new();
            let mut owners: Vec<(usize, Option<usize>)> = Vec::new();
            for index in whole.drain(..) {
                let Some(entries) = series.get(index) else {
                    continue;
                };
                match to_json(&SealedBatchRequest {
                    messages: entries.clone(),
                }) {
                    Ok(body) => {
                        requests.push(sealed_request(SERIES_PATH, body));
                        owners.push((index, None));
                    }
                    Err(error) => {
                        if let Some(outcome) = outcomes.get_mut(index) {
                            outcome.error = Some(error);
                        }
                    }
                }
            }
            for (index, cursor) in next.iter_mut().enumerate() {
                let Some(position) = *cursor else {
                    continue;
                };
                let Some(entry) = series.get(index).and_then(|entries| entries.get(position))
                else {
                    *cursor = None;
                    continue;
                };
                match to_json(entry) {
                    Ok(body) => {
                        requests.push(sealed_request(SEALED_PATH, body));
                        owners.push((index, Some(position)));
                    }
                    Err(error) => {
                        if let Some(outcome) = outcomes.get_mut(index) {
                            outcome.error = Some(error);
                        }
                        *cursor = None;
                    }
                }
            }
            if requests.is_empty() {
                break;
            }

            let mut responses = self.dispatch_all(requests).into_iter();
            for (index, position) in owners {
                let response = responses.next().unwrap_or(Err(GasAppError::Network));
                let total = series.get(index).map_or(0, Vec::len);
                let (Some(outcome), Some(cursor)) = (outcomes.get_mut(index), next.get_mut(index))
                else {
                    continue;
                };
                self.settle_series(outcome, cursor, position, total, response);
            }
        }
        outcomes
    }

    /// Итог одного запроса серии ([`Self::send_sealed_series`]): серии
    /// целиком (`position` — `None`) либо её конверта номер `position`.
    /// `cursor` — следующий конверт серии, идущей по одному.
    fn settle_series(
        &self,
        outcome: &mut SeriesOutcome,
        cursor: &mut Option<usize>,
        position: Option<usize>,
        total: usize,
        response: Result<HttpResponse>,
    ) {
        match position {
            // Серия одним запросом.
            None => match response {
                // Прежний сервер: маршрута нет — по одному.
                Ok(HttpResponse {
                    status: 404 | 405, ..
                }) => {
                    self.refuse_series();
                    *cursor = Some(0);
                }
                Ok(response) => match check_status(&response)
                    .and_then(|()| parse::<SealedBatchResponse>(&response))
                {
                    Ok(batch) => {
                        outcome.accepted = batch.ids.len().min(total);
                        outcome.ids = batch.ids;
                        outcome.ids.truncate(total);
                        if outcome.accepted < total {
                            outcome.error =
                                Some(batch.refused.map_or(GasAppError::Malformed, status_error));
                        }
                    }
                    Err(error) => outcome.error = Some(error),
                },
                Err(error) => outcome.error = Some(error),
            },
            // Конверт по одному.
            Some(position) => {
                let sent = response.and_then(|response| {
                    check_status(&response)?;
                    parse::<String>(&response)
                });
                match sent {
                    Ok(id) => {
                        outcome.accepted = outcome.accepted.saturating_add(1);
                        outcome.ids.push(id);
                        let following = position.saturating_add(1);
                        *cursor = (following < total).then_some(following);
                    }
                    Err(error) => {
                        outcome.error = Some(error);
                        *cursor = None;
                    }
                }
            }
        }
    }

    /// Можно ли слать серии: сервер не отвечал «маршрута нет» последние
    /// [`SERIES_RETRY_AFTER`].
    fn series_allowed(&self) -> bool {
        self.series_refused_at.lock().map_or(true, |refused| {
            refused.is_none_or(|at| at.elapsed() >= SERIES_RETRY_AFTER)
        })
    }

    /// Сервер серий не знает — пока слать по одному.
    fn refuse_series(&self) {
        if let Ok(mut refused) = self.series_refused_at.lock() {
            *refused = Some(std::time::Instant::now());
        }
    }

    /// Публикует ключ доступа sealed sender.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Network`] при сбое соединения.
    pub fn publish_sealed_access(
        &self,
        device_id: &str,
        request: &SealedAccessRequest,
        signer: &dyn crate::auth::RequestSigner,
    ) -> Result<()> {
        self.send_signed(
            Method::Put,
            format!("/v1/sealed/access/{device_id}"),
            Some(to_json(request)?),
            signer,
        )?;

        Ok(())
    }

    /// Забирает свежий сертификат отправителя.
    ///
    /// Вызывается раз в сутки: сертификат живёт 24 часа (раздел 15.2).
    ///
    /// # Errors
    ///
    /// [`GasAppError::Network`] при сбое соединения.
    pub fn fetch_certificate(
        &self,
        device_id: &str,
        signer: &dyn crate::auth::RequestSigner,
    ) -> Result<CertificateResponse> {
        let response = self.send_signed(
            Method::Get,
            format!("/v1/sealed/certificate/{device_id}"),
            None,
            signer,
        )?;

        parse(&response)
    }

    /// Жалуется на отправителя, раскрытого из запечатанного конверта.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Network`] при сбое соединения.
    pub fn report_sealed_sender(
        &self,
        device_id: &str,
        request: &SealedReportRequest,
        signer: &dyn crate::auth::RequestSigner,
    ) -> Result<SealedReportResponse> {
        let response = self.send_signed(
            Method::Post,
            format!("/v1/sealed/report/{device_id}"),
            Some(to_json(request)?),
            signer,
        )?;

        parse(&response)
    }

    /// Сводка замеров скорости — на сервер мониторинга, **без подписи**
    /// ([`crate::api::PerfReport`]).
    ///
    /// # Errors
    ///
    /// [`GasAppError::Network`] — сбой соединения; иное — сервер сводки не
    /// принимает (сбор выключен).
    pub fn send_perf_report(&self, report: &crate::api::PerfReport) -> Result<()> {
        let body = serde_json::to_string(report).map_err(|_| GasAppError::Malformed)?;
        self.send(Method::Post, "/v1/perf".to_owned(), Some(body))?;
        Ok(())
    }

    /// Ключ оператора для улик к жалобам.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Network`] при сбое соединения.
    pub fn report_evidence_key(&self) -> Result<crate::api::ReportKeyResponse> {
        parse(&self.send(Method::Get, "/v1/sealed/report-key".to_owned(), None)?)
    }

    /// Подписанный список устройств аккаунта по его идентификатору
    /// (из сертификата отправителя). Без подписи запроса.
    ///
    /// # Errors
    ///
    /// [`GasAppError::SessionNotFound`] — списка нет (одно устройство);
    /// [`GasAppError::Network`] — сбой соединения.
    pub fn device_list_of(&self, account_id: &str) -> Result<crate::api::DeviceListResponse> {
        parse(&self.send(
            Method::Get,
            format!("/v1/accounts/by-id/{account_id}/device-list"),
            None,
        )?)
    }

    /// Цена ящика связывания сейчас. Без подписи — устройства ещё нет.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Network`] — сбой соединения.
    pub fn link_challenge(&self) -> Result<crate::api::LinkChallengeResponse> {
        let response = self.send(Method::Get, "/v1/linking/challenge".to_owned(), None)?;

        parse(&response)
    }

    /// Новое устройство открывает ящик связывания со своим запросом.
    ///
    /// # Errors
    ///
    /// [`GasAppError::UsernameTaken`] — ящик с таким nonce уже есть;
    /// [`GasAppError::Network`] — сбой соединения.
    pub fn link_open(&self, nonce: &str, request: &crate::api::LinkRequestBody) -> Result<()> {
        self.send(
            Method::Post,
            format!("/v1/link/{nonce}"),
            Some(to_json(request)?),
        )?;
        Ok(())
    }

    /// Основное устройство берёт запрос по nonce из QR.
    ///
    /// # Errors
    ///
    /// [`GasAppError::SessionNotFound`] — ящика нет или срок вышел.
    pub fn link_request(&self, nonce: &str) -> Result<crate::api::LinkRequestBody> {
        parse(&self.send(Method::Get, format!("/v1/link/{nonce}/request"), None)?)
    }

    /// Основное устройство выдаёт грант.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Forbidden`] — устройство не основное или список не
    /// принят; [`GasAppError::SessionNotFound`] — ящика нет.
    pub fn link_grant(
        &self,
        device_id: &str,
        nonce: &str,
        body: &crate::api::LinkGrantBody,
        signer: &dyn crate::auth::RequestSigner,
    ) -> Result<()> {
        self.send_signed(
            Method::Put,
            format!("/v1/devices/{device_id}/link/{nonce}"),
            Some(to_json(body)?),
            signer,
        )?;
        Ok(())
    }

    /// Новое устройство забирает грант.
    ///
    /// # Errors
    ///
    /// [`GasAppError::SessionNotFound`] — гранта ещё нет.
    pub fn link_take_grant(&self, nonce: &str) -> Result<crate::api::LinkGrantResponse> {
        parse(&self.send(Method::Get, format!("/v1/link/{nonce}/grant"), None)?)
    }

    /// Новое устройство завершает связывание.
    ///
    /// # Errors
    ///
    /// [`GasAppError::InvalidSignature`] — подпись не принята;
    /// [`GasAppError::UsernameTaken`] — список сменился, пока ждали.
    pub fn link_complete(
        &self,
        nonce: &str,
        body: &crate::api::LinkCompleteBody,
    ) -> Result<RegisterResponse> {
        parse(&self.send(
            Method::Post,
            format!("/v1/link/{nonce}/complete"),
            Some(to_json(body)?),
        )?)
    }

    /// Основное устройство отключает другое.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Forbidden`] — устройство не основное или список не
    /// принят.
    pub fn unlink_device(
        &self,
        device_id: &str,
        target: &str,
        body: &crate::api::UnlinkBody,
        signer: &dyn crate::auth::RequestSigner,
    ) -> Result<()> {
        self.send_signed(
            Method::Delete,
            format!("/v1/devices/{device_id}/linked/{target}"),
            Some(to_json(body)?),
            signer,
        )?;
        Ok(())
    }

    /// Основное устройство переподписывает свой список (тот же состав).
    ///
    /// # Errors
    ///
    /// [`GasAppError::Network`] при сбое соединения; отказ сервера.
    pub fn refresh_device_list(
        &self,
        device_id: &str,
        body: &crate::api::UnlinkBody,
        signer: &dyn crate::auth::RequestSigner,
    ) -> Result<()> {
        self.send_signed(
            Method::Put,
            format!("/v1/devices/{device_id}/device-list"),
            Some(to_json(body)?),
            signer,
        )?;
        Ok(())
    }

    /// Забирает ожидающие конверты.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Network`] при сбое соединения.
    pub fn fetch_envelopes(
        &self,
        device_id: &str,
        signer: &dyn crate::auth::RequestSigner,
    ) -> Result<Vec<EnvelopeResponse>> {
        self.fetch_envelopes_waiting(device_id, 0, signer)
    }

    /// Очередь с ожиданием: пустую узел держит до `wait` секунд, пока не
    /// появится конверт (долгий опрос). `0` — ответить сразу
    /// (`Api::fetch_envelopes`).
    ///
    /// Нужно тому, у кого нет сокета уведомлений: движок бота опрашивал
    /// очередь кругом в пять секунд, и столько же ждал ответа тот, кто
    /// боту написал. Ожидание на стороне узла убирает и задержку, и
    /// лишние запросы — вместо двенадцати запросов в минуту один.
    ///
    /// Прежние узлы параметр не знают и отвечают сразу: клиент снова
    /// спросит через свой круг опроса, то есть вернётся к прежнему
    /// поведению сам.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Network`] при сбое соединения.
    pub fn fetch_envelopes_waiting(
        &self,
        device_id: &str,
        wait_secs: u32,
        signer: &dyn crate::auth::RequestSigner,
    ) -> Result<Vec<EnvelopeResponse>> {
        // 🔐 Подписывается путь вместе со строкой запроса (`send_signed`):
        // параметр ожидания подменить по дороге нельзя.
        let path = if wait_secs == 0 {
            format!("/v1/messages/{device_id}")
        } else {
            format!("/v1/messages/{device_id}?wait={wait_secs}")
        };
        let response = self.send_signed(Method::Get, path, None, signer)?;

        parse(&response)
    }

    /// Подтверждает доставку: сервер удаляет конверт немедленно.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Network`] при сбое соединения.
    pub fn acknowledge(
        &self,
        device_id: &str,
        envelope_id: &str,
        signer: &dyn crate::auth::RequestSigner,
    ) -> Result<()> {
        let response = self.send_signed(
            Method::Delete,
            format!("/v1/messages/{device_id}/{envelope_id}"),
            None,
            signer,
        )?;

        check_status(&response)
    }

    /// Подтверждает доставку пачкой — одним запросом на сотню конвертов.
    /// Прежний сервер пачек не знает (404/405) — тогда по одному.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Network`] при сбое соединения.
    pub fn acknowledge_batch(
        &self,
        device_id: &str,
        envelope_ids: &[String],
        signer: &dyn crate::auth::RequestSigner,
    ) -> Result<()> {
        for chunk in envelope_ids.chunks(ACK_BATCH) {
            let body = to_json(&crate::api::AckBatchBody {
                envelope_ids: chunk.to_vec(),
            })?;
            match self.send_signed(
                Method::Post,
                format!("/v1/messages/{device_id}/ack"),
                Some(body),
                signer,
            ) {
                Ok(_) => {}
                // Прежний сервер пачек не знает: 404 или 405 (`check_status`
                // даёт `SessionNotFound` и `Malformed`) — по одному.
                Err(GasAppError::SessionNotFound | GasAppError::Malformed) => {
                    for envelope_id in chunk {
                        self.acknowledge(device_id, envelope_id, signer)?;
                    }
                }
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    /// Сколько одноразовых предключей осталось у устройства на сервере.
    ///
    /// # 🔐 Зачем спрашивать сервер, а не считать у себя
    ///
    /// Одноразовый ключ вычёркивается, когда его **забирает
    /// отправитель**. Владелец об этом не узнаёт: его локальный
    /// список не меняется. Значит единственный, кто знает настоящий
    /// остаток, — сервер.
    ///
    /// Без этого запроса вычерпанный чужими пул выглядит полным,
    /// и пополнение не срабатывает никогда.
    ///
    /// Маршрут требует подписи: остаток говорит о том, насколько
    /// активно с устройством начинают переписку.
    ///
    /// # Errors
    ///
    /// * [`GasAppError::InvalidSignature`] — подпись не принята.
    /// * [`GasAppError::Network`] — сбой соединения.
    pub fn count_one_time_prekeys(
        &self,
        device_id: &str,
        signer: &dyn crate::auth::RequestSigner,
    ) -> Result<i64> {
        let response = self.send_signed(
            Method::Get,
            format!("/v1/keys/{device_id}/count"),
            None,
            signer,
        )?;

        parse(&response)
    }

    /// 🔐 Удаляет аккаунт целиком (MASVS PRIVACY-3.2).
    ///
    /// Адресуется устройством: право доказывается подписью, а
    /// подписывает устройство. Аккаунт сервер находит сам — иначе
    /// клиент назвал бы чужой.
    ///
    /// ⚠️ Уносит **все** устройства аккаунта, а не только это.
    /// Это и есть удаление аккаунта, а не выход с одного телефона.
    ///
    /// # Errors
    ///
    /// * [`GasAppError::InvalidSignature`] — подпись не принята либо
    ///   аккаунт уже удалён: сервер не различает эти случаи, чтобы
    ///   не отвечать на вопрос «существовал ли такой аккаунт».
    /// * [`GasAppError::Network`] — сбой соединения.
    pub fn delete_account(
        &self,
        device_id: &str,
        signer: &dyn crate::auth::RequestSigner,
    ) -> Result<AccountDeletedResponse> {
        let response = self.send_signed(
            Method::Delete,
            format!("/v1/accounts/{device_id}"),
            None,
            signer,
        )?;

        parse(&response)
    }

    /// Выполняет запрос и переводит код ответа в ошибку домена.
    fn send(&self, method: Method, path: String, body: Option<String>) -> Result<HttpResponse> {
        // Без подписи — значит, анонимно (см. `HttpRequest::anonymous`).
        self.execute(method, path, body, Vec::new(), true)
    }

    /// Выполняет запрос за подписью устройства.
    ///
    /// Подписываются ровно метод, путь и тело, которые уходят в сеть
    /// (см. [`crate::auth::RequestSigner`]). Приватного ключа здесь нет:
    /// подпись делает ядро.
    fn send_signed(
        &self,
        method: Method,
        path: String,
        body: Option<String>,
        signer: &dyn crate::auth::RequestSigner,
    ) -> Result<HttpResponse> {
        // 🔐 Подписан путь вместе со строкой запроса: параметры после
        // `?` подменить нельзя.
        let headers = crate::auth::signature_headers(
            signer,
            method.as_str(),
            &path,
            body.as_deref().unwrap_or("").as_bytes(),
        )?;

        self.execute(method, path, body, headers, false)
    }

    /// Выполняет запрос с готовыми заголовками.
    fn execute(
        &self,
        method: Method,
        path: String,
        body: Option<String>,
        headers: Vec<(String, String)>,
        anonymous: bool,
    ) -> Result<HttpResponse> {
        let response = self.dispatch(HttpRequest {
            method,
            path,
            body,
            binary_body: None,
            headers,
            anonymous,
            group: 0,
        })?;

        check_status(&response)?;

        Ok(response)
    }

    /// Загружает зашифрованное вложение — **без подписи**.
    ///
    /// Возвращает адрес блоба: он уходит получателю внутри сообщения.
    ///
    /// # 🔐 Почему анонимно
    ///
    /// Прежде загрузка была подписана устройством, и сервер помнил,
    /// кто и в какой час прислал каждый файл. Теперь право на место
    /// доказывается proof-of-work над самим блобом
    /// (`pow::upload_challenge`), и загрузчик серверу неизвестен.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Network`] при сбое соединения;
    /// [`GasAppError::Malformed`] — сервер вернул не адрес.
    pub fn upload_attachment(&self, payload: Vec<u8>, pow_nonce: u64) -> Result<String> {
        let response = self.dispatch(HttpRequest {
            method: Method::Post,
            path: "/v1/attachments/blob".to_owned(),
            body: None,
            binary_body: Some(payload),
            headers: vec![(UPLOAD_POW_HEADER.to_owned(), pow_nonce.to_string())],
            anonymous: true,
            group: 0,
        })?;

        check_status(&response)?;

        parse(&response)
    }

    /// Загружает несколько зашифрованных вложений разом: блоб и решение
    /// его proof-of-work. Ответ на каждый — на его месте.
    ///
    /// 🔐 Анонимно и каждый своей цепочкой, как [`Self::upload_attachment`].
    pub fn upload_attachments(&self, uploads: Vec<(Vec<u8>, u64)>) -> Vec<Result<String>> {
        let requests = uploads
            .into_iter()
            .map(|(payload, pow_nonce)| HttpRequest {
                method: Method::Post,
                path: "/v1/attachments/blob".to_owned(),
                body: None,
                binary_body: Some(payload),
                headers: vec![(UPLOAD_POW_HEADER.to_owned(), pow_nonce.to_string())],
                anonymous: true,
                group: 0,
            })
            .collect();

        self.dispatch_all(requests)
            .into_iter()
            .map(|response| {
                let response = response?;
                check_status(&response)?;
                parse(&response)
            })
            .collect()
    }

    /// Звенья резервной копии в ячейке на сервере, по порядку; ячейки
    /// нет — пустой список.
    ///
    /// # 🔐 Почему анонимно
    ///
    /// Ячейку открывает секрет из recovery key
    /// (`gasapp_backup::server::slot_secret_hex`), а не подпись: подпись
    /// сказала бы серверу, чья это копия. Секрет — в заголовке, не в
    /// пути: путь попадает в журнал балансировщика.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Network`] — сервер недоступен;
    /// [`GasAppError::Malformed`] — ответ не разбирается.
    pub fn server_backup_links(&self, secret_hex: &str) -> Result<Vec<ServerBackupLink>> {
        let response = self.dispatch(backup_request(Method::Get, "/v1/backups", secret_hex))?;
        check_status(&response)?;
        parse(&response)
    }

    /// Кладёт звено резервной копии в ячейку.
    ///
    /// Право на место — proof-of-work над звеном, как у вложений
    /// (`pow::upload_challenge`).
    ///
    /// # Errors
    ///
    /// [`GasAppError::Network`] — сервер недоступен либо его место для
    /// копий исчерпано (повторить позже);
    /// [`GasAppError::Malformed`] — звено больше предела сервера.
    pub fn put_server_backup(
        &self,
        secret_hex: &str,
        generation: u32,
        payload: Vec<u8>,
        pow_nonce: u64,
    ) -> Result<BackupPut> {
        let mut request = backup_request(
            Method::Put,
            &format!("/v1/backups/{generation}"),
            secret_hex,
        );
        request.binary_body = Some(payload);
        request
            .headers
            .push((UPLOAD_POW_HEADER.to_owned(), pow_nonce.to_string()));

        let response = self.dispatch(request)?;
        match response.status {
            // Цепочки на сервере нет, она другая либо переполнена.
            404 | 409 => Ok(BackupPut::Restart),
            // Общее место копий на сервере кончилось — это пройдёт.
            507 => Err(GasAppError::Network),
            _ => {
                check_status(&response)?;
                Ok(BackupPut::Stored)
            }
        }
    }

    /// Скачивает звено резервной копии.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Network`] — сервер недоступен;
    /// [`GasAppError::SessionNotFound`] — звена нет.
    pub fn server_backup_link(&self, secret_hex: &str, generation: u32) -> Result<Vec<u8>> {
        let response = self.dispatch(backup_request(
            Method::Get,
            &format!("/v1/backups/{generation}"),
            secret_hex,
        ))?;
        check_status(&response)?;
        Ok(response.binary_body)
    }

    /// Удаляет ячейку резервной копии со всеми звеньями.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Network`] — сервер недоступен.
    pub fn delete_server_backup(&self, secret_hex: &str) -> Result<()> {
        let response = self.dispatch(backup_request(Method::Delete, "/v1/backups", secret_hex))?;
        check_status(&response)
    }

    /// Скачивает шифроблоб вложения — **без подписи**.
    ///
    /// # 🔐 Почему анонимно
    ///
    /// Загружает вложение отправитель за своей подписью. Прежде и
    /// скачивал получатель за своей — по тому же идентификатору, и
    /// сервер видел пару «кто загрузил → кто скачал», то есть кто кому
    /// прислал файл. Sealed sender прятал отправителя сообщения,
    /// а вложение выдавало обоих.
    ///
    /// Идентификатор — случайные 128 бит, которые знает только тот,
    /// кому их передали внутри E2EE-сообщения, а содержимое зашифровано
    /// ключом из того же сообщения. Подпись скачивающего ничего не
    /// защищала, кроме этой связи.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Network`] — вложения нет или оно истекло.
    pub fn download_attachment(&self, attachment_id: &str) -> Result<Vec<u8>> {
        // 🔐 Адрес приходит от собеседника (описание вложения) и иначе
        // попадал бы в путь как есть: `../../v1/keys/…/bundle?x=` — и
        // устройство жертвы, открыв вложение, ходило бы туда, куда велел
        // собеседник (аудит 2026-10-02, N-1). Сервер выдаёт адреса UUID —
        // только их и принимаем.
        let attachment_id = canonical_attachment_id(attachment_id)?;

        let response = self.send(
            Method::Get,
            format!("/v1/attachments/blob/{attachment_id}"),
            None,
        )?;

        Ok(response.binary_body)
    }

    /// Скачивает не больше `limit` байт вложения — для превью, длину
    /// которого называет собеседник, а не мы. Блоб длиннее приходит
    /// обрезанным, и расшифровка его отвергает.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Network`] — вложения нет или оно истекло;
    /// [`GasAppError::Malformed`] — сервер отдал больше, чем просили.
    pub fn download_attachment_limited(
        &self,
        attachment_id: &str,
        limit: usize,
    ) -> Result<Vec<u8>> {
        let attachment_id = canonical_attachment_id(attachment_id)?;
        let response = self.dispatch(HttpRequest {
            method: Method::Get,
            path: format!("/v1/attachments/blob/{attachment_id}"),
            body: None,
            binary_body: None,
            headers: vec![(
                "range".to_owned(),
                format!("bytes=0-{}", limit.saturating_sub(1)),
            )],
            anonymous: true,
            group: 0,
        })?;

        check_status(&response)?;

        if response.binary_body.len() > limit {
            return Err(GasAppError::Malformed);
        }
        Ok(response.binary_body)
    }

    /// Скачивает вложение известной длины: большое — частями (`Range`),
    /// одновременно, каждая часть своей цепочкой Tor.
    ///
    /// Через Tor одна цепочка упирается в свой самый медленный узел;
    /// четыре части по четырём цепочкам идут каждая со своей скоростью,
    /// и стомегабайтный файл приходит в разы быстрее. Сервер без `Range`
    /// отвечает блобом целиком (`200`) — он и принимается. Часть, не
    /// дошедшая из-за сети, повторяется один раз.
    ///
    /// 🔐 Части — анонимные запросы, как и целый блоб: без подписи и
    /// каждая на своей цепочке. Подменённую или переставленную часть
    /// выдаст проверка тегов (`open_file`): номер чанка — в его nonce.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Network`] — вложения нет, оно истекло, либо часть
    /// не дошла и со второго раза; [`GasAppError::Malformed`] — сервер
    /// отдал часть не той длины.
    pub fn download_attachment_sized(
        &self,
        attachment_id: &str,
        expected_len: usize,
    ) -> Result<Vec<u8>> {
        let parts = download_parts(expected_len);
        if parts.len() < 2 {
            return self.download_attachment(attachment_id);
        }
        let attachment_id = canonical_attachment_id(attachment_id)?;
        let path = format!("/v1/attachments/blob/{attachment_id}");

        let mut received: Vec<Option<Vec<u8>>> = vec![None; parts.len()];
        for _attempt in 0..2 {
            let missing: Vec<usize> = (0..parts.len())
                .filter(|&index| received.get(index).is_some_and(Option::is_none))
                .collect();
            if missing.is_empty() {
                break;
            }
            // Волнами по PARALLEL_PARTS: больше одновременных цепочек
            // не ускоряет — упирается в канал телефона, — а запас
            // прогретых цепочек тратит.
            for wave in missing.chunks(PARALLEL_PARTS) {
                let requests = wave
                    .iter()
                    .filter_map(|&index| parts.get(index))
                    .map(|&(start, length)| HttpRequest {
                        method: Method::Get,
                        path: path.clone(),
                        body: None,
                        binary_body: None,
                        headers: vec![(
                            "range".to_owned(),
                            format!(
                                "bytes={start}-{}",
                                start.saturating_add(length).saturating_sub(1)
                            ),
                        )],
                        anonymous: true,
                        group: 0,
                    })
                    .collect();
                for (&index, response) in wave.iter().zip(self.dispatch_all(requests)) {
                    let length = parts.get(index).map_or(0, |&(_, length)| length);
                    match response {
                        Ok(response) if response.status == 206 => {
                            if response.binary_body.len() != length {
                                return Err(GasAppError::Malformed);
                            }
                            if let Some(slot) = received.get_mut(index) {
                                *slot = Some(response.binary_body);
                            }
                        }
                        // Сервер без `Range` — блоб целиком: он и есть ответ.
                        Ok(response) if response.status == 200 => return Ok(response.binary_body),
                        Ok(response) => {
                            check_status(&response)?;
                            return Err(GasAppError::Malformed);
                        }
                        // Не дошла — повторится во втором проходе.
                        Err(GasAppError::Network) => {}
                        Err(other) => return Err(other),
                    }
                }
            }
        }

        let mut blob = Vec::with_capacity(expected_len);
        for part in received {
            blob.extend_from_slice(&part.ok_or(GasAppError::Network)?);
        }
        Ok(blob)
    }

    /// Вершины журнала ключей начиная с эпохи `from` (без неё — окно
    /// истории). Анонимно: сервер не должен знать, кто сверяет журнал.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Network`] — сбой соединения или отказ сервера.
    pub fn kt_heads(&self, from: Option<u64>) -> Result<KtHeadsResponse> {
        let path = match from {
            Some(from) => format!("/v1/kt/heads/{from}"),
            None => "/v1/kt/heads".to_owned(),
        };
        let response = self.send(Method::Get, path, None)?;

        parse(&response)
    }

    /// Доказательства журнала ключей для индекса в эпохах. Анонимно.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Network`] — сбой соединения или отказ сервера.
    pub fn kt_proofs(&self, request: &KtProofsRequest) -> Result<KtProofsResponse> {
        let response = self.send(
            Method::Post,
            "/v1/kt/proofs".to_owned(),
            Some(to_json(request)?),
        )?;

        parse(&response)
    }
}

/// Переводит код ответа в ошибку домена.
///
/// # Про выбор вариантов
///
/// `401` — это отказ аутентификации, а не сетевой сбой: повторять
/// запрос бессмысленно, нужно заново подписать челлендж. `429`
/// наоборот попадает в [`GasAppError::Network`], потому что лечится
/// именно повтором — очередь возьмётся за него по backoff.
fn check_status(response: &HttpResponse) -> Result<()> {
    match response.status {
        200..=299 => Ok(()),
        401 => Err(GasAppError::InvalidSignature),
        // 403 — права нет: код из письма не принят либо нет премиума.
        // Что именно, уточняет вызывающий метод.
        403 => Err(GasAppError::Forbidden),
        404 => Err(GasAppError::SessionNotFound),
        // 409 сервер отдаёт только на занятое имя при регистрации.
        409 => Err(GasAppError::UsernameTaken),
        // 422 сервер отдаёт только на занятый адрес почты.
        422 => Err(GasAppError::EmailTaken),
        // 423 — аккаунт заморожен либо заблокирован оператором.
        423 => Err(GasAppError::AccountRestricted),
        // 426 — приложение устарело: сервер требует новую версию протокола.
        426 => Err(GasAppError::UnsupportedProtocolVersion),
        // 429 и 5xx лечатся повтором, поэтому попадают в очередь.
        429 | 500..=599 => Err(GasAppError::Network),
        _ => Err(GasAppError::Malformed),
    }
}

/// Заголовок с секретом ячейки резервной копии (сервер: `backups`).
pub const BACKUP_KEY_HEADER: &str = "x-gasapp-backup-key";

/// Звено резервной копии в ячейке на сервере.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
pub struct ServerBackupLink {
    /// Номер звена: 0 — полный снимок.
    pub generation: u32,
    /// Размер шифроблоба в байтах.
    pub size: u64,
}

/// Итог загрузки звена резервной копии.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackupPut {
    /// Звено принято.
    Stored,
    /// Звено не продолжает цепочку на сервере — её нет, она другая либо
    /// переросла предел ячейки. Начинать заново полным снимком.
    Restart,
}

/// Анонимный запрос к ячейке резервной копии.
fn backup_request(method: Method, path: &str, secret_hex: &str) -> HttpRequest {
    HttpRequest {
        method,
        path: path.to_owned(),
        body: None,
        binary_body: None,
        headers: vec![(BACKUP_KEY_HEADER.to_owned(), secret_hex.to_owned())],
        anonymous: true,
        group: 0,
    }
}

/// Путь одиночной анонимной отправки.
const SEALED_PATH: &str = "/v1/sealed/messages";

/// Путь серии конвертов одному устройству.
const SERIES_PATH: &str = "/v1/sealed/messages/batch";

/// Путь вопроса «дошло ли до телефона».
const STATUS_PATH: &str = "/v1/sealed/status";

/// Сколько номеров принимает один вопрос «дошло ли» (предел сервера).
pub const MAX_STATUS_IDS: usize = 64;

/// Сколько конвертов уходит одной серией (предел сервера — 32).
pub const MAX_SERIES: usize = 16;

/// Сколько после ответа «серий не знаю» слать по одному, прежде чем
/// спросить снова: сервер могли обновить.
pub const SERIES_RETRY_AFTER: std::time::Duration = std::time::Duration::from_mins(10);

/// Итог серии конвертов одному устройству ([`ApiClient::send_sealed_series`]).
#[derive(Debug)]
pub struct SeriesOutcome {
    /// Сколько первых конвертов серии принято.
    pub accepted: usize,
    /// Номера принятых на сервере, по порядку.
    pub ids: Vec<String>,
    /// Отказ первому непринятому; `None` — приняты все.
    pub error: Option<GasAppError>,
}

/// Анонимный `POST` запечатанного (см. `HttpRequest::anonymous`).
fn sealed_request(path: &str, body: String) -> HttpRequest {
    HttpRequest {
        method: Method::Post,
        path: path.to_owned(),
        body: Some(body),
        binary_body: None,
        headers: Vec::new(),
        anonymous: true,
        group: 0,
    }
}

/// Ошибка по коду ответа — как у [`check_status`].
fn status_error(status: u16) -> GasAppError {
    check_status(&HttpResponse {
        status,
        body: String::new(),
        binary_body: Vec::new(),
    })
    .err()
    .unwrap_or(GasAppError::Malformed)
}

/// С какой длины вложение качается частями ([`ApiClient::download_attachment_sized`]):
/// меньше — один запрос быстрее, чем постройка лишних цепочек.
pub const PARALLEL_DOWNLOAD_FROM: usize = 2 << 20;

/// Сколько частей качается одновременно.
const PARALLEL_PARTS: usize = 4;

/// Часть не меньше мегабайта: меньше — круги до сервера съедают выигрыш.
const MIN_PART: usize = 1 << 20;

/// Часть не больше предела сервера (`MAX_RANGE_BYTES`).
const MAX_PART: usize = 16 << 20;

/// Части блоба длины `len`: начало и длина, подряд и без пропусков.
/// Пусто или одна — качать целиком. Число частей кратно
/// [`PARALLEL_PARTS`], если их больше: волны выходят полными.
fn download_parts(len: usize) -> Vec<(usize, usize)> {
    if len < PARALLEL_DOWNLOAD_FROM {
        return Vec::new();
    }
    let by_size = len
        .checked_div(MIN_PART)
        .unwrap_or(0)
        .clamp(2, PARALLEL_PARTS);
    let by_limit = len.div_ceil(MAX_PART);
    let count = if by_limit > by_size {
        by_limit
            .div_ceil(PARALLEL_PARTS)
            .saturating_mul(PARALLEL_PARTS)
    } else {
        by_size
    };
    let size = len.div_ceil(count);
    (0..count)
        .map(|index| index.saturating_mul(size))
        .take_while(|&start| start < len)
        .map(|start| (start, size.min(len.saturating_sub(start))))
        .collect()
}

/// Сериализует запрос.
fn to_json<T: serde::Serialize>(value: &T) -> Result<String> {
    serde_json::to_string(value).map_err(|_| GasAppError::Malformed)
}

/// Разбирает тело ответа.
///
/// Ошибка разбора — [`GasAppError::Malformed`]: сервер прислал не то,
/// что обещает контракт, и продолжать на таком ответе нельзя.
fn parse<T: serde::de::DeserializeOwned>(response: &HttpResponse) -> Result<T> {
    serde_json::from_str(&response.body).map_err(|_| GasAppError::Malformed)
}

/// Адрес вложения — UUID в каноническом виде (`8-4-4-4-12`, строчные), иначе отказ.
///
/// Так сервер и выдаёт адреса (`Json<Uuid>`). Всё прочее — не адрес,
/// а попытка собеседника вписать в путь что-то своё.
///
/// # Errors
///
/// [`GasAppError::Malformed`] — не UUID.
fn canonical_attachment_id(raw: &str) -> Result<String> {
    canonical_uuid(raw)
}

/// UUID в каноничном виде (`8-4-4-4-12`, строчные), иначе отказ.
///
/// Идентификатор канала приходит из ссылки, то есть извне: в путь
/// запроса попадает только то, что выглядит как UUID.
///
/// # Errors
///
/// [`GasAppError::Malformed`] — не UUID.
fn canonical_uuid(raw: &str) -> Result<String> {
    let bytes = raw.as_bytes();
    let well_formed = bytes.len() == 36
        && bytes.iter().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => *byte == b'-',
            _ => byte.is_ascii_hexdigit(),
        });

    if well_formed {
        Ok(raw.to_ascii_lowercase())
    } else {
        Err(GasAppError::Malformed)
    }
}

/// Публичное имя канала в каноничном виде: без `@`, строчные латинские
/// буквы, цифры и `_`, с буквы, 3–32 знака.
///
/// # Errors
///
/// [`GasAppError::Malformed`] — это не имя канала.
pub fn canonical_handle(raw: &str) -> Result<String> {
    let handle = canonical_handle_prefix(raw)?;

    if handle.len() >= 3
        && handle
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_lowercase())
    {
        Ok(handle)
    } else {
        Err(GasAppError::Malformed)
    }
}

/// Начало публичного имени — для поиска: те же знаки, от двух.
fn canonical_handle_prefix(raw: &str) -> Result<String> {
    let handle = raw.trim().trim_start_matches('@').to_ascii_lowercase();

    let well_formed = (2..=32).contains(&handle.len())
        && handle
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_');

    if well_formed {
        Ok(handle)
    } else {
        Err(GasAppError::Malformed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    /// 🔐 Адрес вложения от собеседника не попадает в путь как есть.
    #[test]
    fn attachment_id_must_be_a_uuid() {
        let api = ApiClient::new(FakeTransport::with(200, ""));

        for hostile in [
            "../../v1/keys/00000000-0000-0000-0000-000000000000/bundle",
            "00000000-0000-0000-0000-000000000000/../../health",
            "00000000-0000-0000-0000-000000000000?x=1",
            "00000000-0000-0000-0000-00000000000%",
            "",
            "blob-1",
        ] {
            assert!(
                matches!(
                    api.download_attachment(hostile),
                    Err(GasAppError::Malformed)
                ),
                "принят адрес {hostile:?}"
            );
        }
        assert!(api.transport.seen.borrow().is_empty(), "запрос ушёл");

        api.download_attachment("3F2504E0-4F89-11D3-9A0C-0305E82C3301")
            .expect("канонический UUID");
        assert_eq!(
            api.transport.last_request().path,
            "/v1/attachments/blob/3f2504e0-4f89-11d3-9a0c-0305e82c3301"
        );
    }

    /// Части покрывают блоб подряд, без пропусков, не больше предела
    /// сервера; волны полные; маленькое качается целиком.
    #[test]
    fn download_parts_cover_the_blob() {
        assert!(download_parts(PARALLEL_DOWNLOAD_FROM.saturating_sub(1)).is_empty());
        for len in [
            PARALLEL_DOWNLOAD_FROM,
            3_145_745,
            10 << 20,
            64 << 20,
            105_906_181,
        ] {
            let parts = download_parts(len);
            assert!(parts.len() >= 2, "{len}: {parts:?}");
            assert!(parts.len() <= PARALLEL_PARTS || parts.len().is_multiple_of(PARALLEL_PARTS));
            let mut next = 0;
            for &(start, length) in &parts {
                assert_eq!(start, next, "{len}: {parts:?}");
                assert!(length > 0 && length <= MAX_PART, "{len}: {parts:?}");
                next = start.saturating_add(length);
            }
            assert_eq!(next, len);
        }
    }

    /// Сервер для серий: принимает их (или, прежний, отвечает 404) и
    /// отвергает конверт с заданным содержимым — 429, как при лимите.
    struct SeriesServer {
        batches: bool,
        refuse: Option<String>,
        seen: RefCell<Vec<(String, String)>>,
    }

    impl SeriesServer {
        fn new(batches: bool, refuse: Option<&str>) -> Self {
            Self {
                batches,
                refuse: refuse.map(str::to_owned),
                seen: RefCell::new(Vec::new()),
            }
        }

        /// Пути пришедших запросов.
        fn paths(&self) -> Vec<String> {
            self.seen
                .borrow()
                .iter()
                .map(|(path, _)| path.clone())
                .collect()
        }

        /// Конверты, отправленные по одному, по порядку прихода.
        fn singles(&self) -> Vec<String> {
            self.seen
                .borrow()
                .iter()
                .filter(|(path, _)| path == SEALED_PATH)
                .filter_map(|(_, body)| serde_json::from_str::<SealedSendRequest>(body).ok())
                .map(|request| request.sealed)
                .collect()
        }
    }

    impl Transport for SeriesServer {
        fn execute(&self, request: &HttpRequest) -> Result<HttpResponse> {
            assert!(request.anonymous, "конверт — анонимный запрос");
            let body = request.body.clone().unwrap_or_default();
            self.seen
                .borrow_mut()
                .push((request.path.clone(), body.clone()));
            let reply = |status: u16, body: String| {
                Ok(HttpResponse {
                    status,
                    body,
                    binary_body: Vec::new(),
                })
            };
            if request.path == SERIES_PATH {
                if !self.batches {
                    return reply(404, String::new());
                }
                let batch: SealedBatchRequest = serde_json::from_str(&body).expect("серия");
                let destination = batch
                    .messages
                    .first()
                    .map(|first| first.destination_device_id.clone());
                assert!(
                    batch
                        .messages
                        .iter()
                        .all(|entry| Some(&entry.destination_device_id) == destination.as_ref()),
                    "серия — одному устройству"
                );
                let mut ids = Vec::new();
                let mut refused = None;
                for entry in &batch.messages {
                    if Some(&entry.sealed) == self.refuse.as_ref() {
                        refused = Some(429);
                        break;
                    }
                    ids.push(format!("id-{}", entry.sealed));
                }
                return reply(
                    200,
                    serde_json::to_string(&SealedBatchResponse { ids, refused }).expect("json"),
                );
            }
            let one: SealedSendRequest = serde_json::from_str(&body).expect("конверт");
            if Some(&one.sealed) == self.refuse.as_ref() {
                return reply(429, String::new());
            }
            reply(200, "\"3f2504e0-4f89-11d3-9a0c-0305e82c3301\"".to_owned())
        }
    }

    /// Серия конвертов `device` с содержимым `sealed`.
    fn series_of(device: &str, sealed: &[&str]) -> Vec<SealedSendRequest> {
        sealed
            .iter()
            .map(|sealed| SealedSendRequest {
                destination_device_id: device.to_owned(),
                sealed: (*sealed).to_owned(),
                access_key: Some("00".to_owned()),
                pow_nonce: None,
                discovery: None,
                quiet: false,
            })
            .collect()
    }

    /// ⚡ Серия — один запрос на устройство; из одного конверта — прежним
    /// путём. Отказ посреди серии: принятые — первые, остальные — нет.
    #[test]
    fn sealed_series_go_one_request_per_device() {
        let api = ApiClient::new(SeriesServer::new(true, None));
        let outcomes = api.send_sealed_series(&[
            series_of("phone", &["a0", "a1", "a2"]),
            series_of("laptop", &["b0"]),
        ]);
        assert_eq!(api.transport.paths(), vec![SERIES_PATH, SEALED_PATH]);
        assert_eq!(
            outcomes
                .iter()
                .map(|outcome| (outcome.accepted, outcome.error.is_none()))
                .collect::<Vec<_>>(),
            vec![(3, true), (1, true)]
        );

        let api = ApiClient::new(SeriesServer::new(true, Some("a1")));
        let outcomes = api.send_sealed_series(&[series_of("phone", &["a0", "a1", "a2"])]);
        let outcome = outcomes.first().expect("итог");
        assert_eq!(outcome.accepted, 1);
        assert!(matches!(outcome.error, Some(GasAppError::Network)));
    }

    /// Прежний сервер серий не знает: конверты — по одному, кругами, по
    /// порядку; отказ останавливает серию; следующие серии — сразу по
    /// одному, без нового вопроса серверу.
    #[test]
    fn sealed_series_fall_back_to_singles_in_order() {
        let api = ApiClient::new(SeriesServer::new(false, None));
        let outcomes = api.send_sealed_series(&[
            series_of("phone", &["a0", "a1", "a2"]),
            series_of("laptop", &["b0", "b1"]),
        ]);
        assert_eq!(
            outcomes
                .iter()
                .map(|outcome| (outcome.accepted, outcome.error.is_none()))
                .collect::<Vec<_>>(),
            vec![(3, true), (2, true)]
        );
        assert_eq!(api.transport.singles(), vec!["a0", "b0", "a1", "b1", "a2"]);
        assert_eq!(
            api.transport
                .paths()
                .iter()
                .filter(|path| *path == SERIES_PATH)
                .count(),
            2
        );

        api.transport.seen.borrow_mut().clear();
        api.send_sealed_series(&[series_of("phone", &["c0", "c1"])]);
        assert_eq!(api.transport.paths(), vec![SEALED_PATH, SEALED_PATH]);

        let api = ApiClient::new(SeriesServer::new(false, Some("a1")));
        let outcomes = api.send_sealed_series(&[series_of("phone", &["a0", "a1", "a2"])]);
        let outcome = outcomes.first().expect("итог");
        assert_eq!(outcome.accepted, 1);
        assert!(matches!(outcome.error, Some(GasAppError::Network)));
        assert_eq!(
            api.transport.singles(),
            vec!["a0", "a1"],
            "после отказа — ни одного"
        );
    }

    /// Блоб из `Range`-ответов: каждая часть — своим запросом, один
    /// сбой сети повторяется, сервер без `Range` отдаёт блоб целиком.
    #[test]
    fn sized_download_assembles_ranges() {
        struct Ranges {
            blob: Vec<u8>,
            honour_range: bool,
            fail_first: std::cell::Cell<bool>,
            seen: RefCell<Vec<String>>,
        }
        impl Transport for Ranges {
            fn execute(&self, request: &HttpRequest) -> Result<HttpResponse> {
                assert!(request.anonymous, "часть — анонимный запрос");
                let range = request
                    .headers
                    .iter()
                    .find(|(name, _)| name == "range")
                    .map(|(_, value)| value.clone())
                    .expect("заголовок Range");
                self.seen.borrow_mut().push(range.clone());
                if self.fail_first.replace(false) {
                    return Err(GasAppError::Network);
                }
                if !self.honour_range {
                    return Ok(HttpResponse {
                        status: 200,
                        body: String::new(),
                        binary_body: self.blob.clone(),
                    });
                }
                let (start, end) = range
                    .strip_prefix("bytes=")
                    .and_then(|bounds| bounds.split_once('-'))
                    .map(|(a, b)| {
                        (
                            a.parse::<usize>().expect("начало"),
                            b.parse::<usize>().expect("конец"),
                        )
                    })
                    .expect("bytes=a-b");
                Ok(HttpResponse {
                    status: 206,
                    body: String::new(),
                    binary_body: self.blob.get(start..=end).expect("в пределах").to_vec(),
                })
            }
        }
        let id = "3f2504e0-4f89-11d3-9a0c-0305e82c3301";
        let blob: Vec<u8> = (0..5_242_883_usize)
            .map(|i| u8::try_from(i.rem_euclid(251)).unwrap_or(0))
            .collect();

        let api = ApiClient::new(Ranges {
            blob: blob.clone(),
            honour_range: true,
            fail_first: std::cell::Cell::new(true),
            seen: RefCell::new(Vec::new()),
        });
        assert_eq!(
            api.download_attachment_sized(id, blob.len())
                .expect("собран"),
            blob
        );
        let parts = download_parts(blob.len()).len();
        assert_eq!(
            api.transport.seen.borrow().len(),
            parts.saturating_add(1),
            "сбой повторён один раз"
        );

        let api = ApiClient::new(Ranges {
            blob: blob.clone(),
            honour_range: false,
            fail_first: std::cell::Cell::new(false),
            seen: RefCell::new(Vec::new()),
        });
        assert_eq!(
            api.download_attachment_sized(id, blob.len())
                .expect("целиком"),
            blob
        );
    }

    /// Транспорт-двойник: записывает запросы и отдаёт заданные ответы.
    ///
    /// Существует, потому что клиент проверяется **без сети**: важно,
    /// какой запрос он формирует и как разбирает ответ, а не то, умеет
    /// ли платформа открывать сокеты.
    struct FakeTransport {
        responses: RefCell<Vec<HttpResponse>>,
        seen: RefCell<Vec<HttpRequest>>,
    }

    impl FakeTransport {
        fn with(status: u16, body: &str) -> Self {
            Self {
                responses: RefCell::new(vec![HttpResponse {
                    binary_body: Vec::new(),
                    status,
                    body: body.to_owned(),
                }]),
                seen: RefCell::new(Vec::new()),
            }
        }

        fn last_request(&self) -> HttpRequest {
            self.seen.borrow().last().cloned().expect("запрос выполнен")
        }
    }

    impl Transport for FakeTransport {
        fn execute(&self, request: &HttpRequest) -> Result<HttpResponse> {
            self.seen.borrow_mut().push(request.clone());

            self.responses
                .borrow_mut()
                .pop()
                .ok_or(GasAppError::Network)
        }
    }

    /// Подписывающая сторона для тестов: подпись — само сообщение.
    ///
    /// По ней видно, что именно подписано: метод, путь, время и хеш тела.
    struct TestSigner;

    impl crate::auth::RequestSigner for TestSigner {
        fn issued_at(&self) -> i64 {
            1_700_000_000_000
        }

        fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
            Ok(message.to_vec())
        }
    }

    fn header<'a>(request: &'a HttpRequest, name: &str) -> &'a str {
        request
            .headers
            .iter()
            .find(|(key, _)| key == name)
            .map_or_else(
                || panic!("нет заголовка {name}"),
                |(_, value)| value.as_str(),
            )
    }

    fn register_request() -> RegisterRequest {
        RegisterRequest {
            username: "alice".to_owned(),
            identity_key: "aa".to_owned(),
            device_identity_key: "bb".to_owned(),
            pq_identity_key: "dd".to_owned(),
            identity_binding: "ee".to_owned(),
            recovery_key: None,
            recovery_pq_key: None,
            email: "alice@example.org".to_owned(),
            email_code: "123456".to_owned(),
            pow_challenge: "cc".to_owned(),
            pow_nonce: 7,
        }
    }

    /// Токен уведомлений уходит хешем, за подписью и только на путь
    /// своего устройства.
    #[test]
    fn notify_token_is_registered_by_hash() {
        let client = ApiClient::new(FakeTransport::with(204, ""));

        client
            .set_notify_token(
                "3f2504e0-4f89-11d3-9a0c-0305e82c3301",
                &NotifyTokenRequest {
                    token_hash: "ab".repeat(32),
                },
                &TestSigner,
            )
            .expect("регистрация");

        let sent = client.transport.last_request();
        assert_eq!(sent.method, Method::Put);
        assert_eq!(sent.path, "/v1/notify/3f2504e0-4f89-11d3-9a0c-0305e82c3301");
        assert!(sent
            .body
            .as_deref()
            .unwrap_or_default()
            .contains(&"ab".repeat(32)));
        assert!(!header(&sent, "x-gasapp-signature").is_empty());

        assert!(client
            .delete_notify_token("../keys/x", &TestSigner)
            .is_err());
    }

    #[test]
    fn register_builds_expected_request() {
        let transport = FakeTransport::with(200, r#"{"account_id":"acc-1","device_id":"dev-1"}"#);
        let client = ApiClient::new(transport);

        let response = client.register(&register_request()).unwrap();

        assert_eq!(response.account_id, "acc-1");
        assert_eq!(response.device_id, "dev-1");

        let sent = client.transport.last_request();
        assert_eq!(sent.method, Method::Post);
        assert_eq!(sent.path, "/v1/accounts/register");
        assert!(sent.body.unwrap_or_default().contains("alice"));
    }

    #[test]
    fn discovery_encodes_username_in_path() {
        let transport = FakeTransport::with(200, r#"{"account_id":"acc-1","identity_key":"aa"}"#);
        let client = ApiClient::new(transport);

        client.discover("bob").unwrap();

        assert_eq!(
            client.transport.last_request().path,
            "/v1/discovery/username/bob"
        );
    }

    /// ⚡ Группа разговора достаётся анонимным запросам внутри неё: мост
    /// ведёт их одной цепочкой Tor вместо постройки на каждый.
    ///
    /// 🔐 Подписанным запросам группа не достаётся: они и так идут общим
    /// соединением за подписью устройства, а один номер на подписанном
    /// и анонимном связал бы их между собой.
    #[test]
    fn a_group_reaches_only_the_anonymous_requests_inside_it() {
        let found = r#"{"account_id":"acc-1","identity_key":"aa"}"#;
        let transport = FakeTransport::with(200, found);
        // Три ответа: до группы, в группе и после неё.
        for _ in 0..2 {
            transport.responses.borrow_mut().push(HttpResponse {
                binary_body: Vec::new(),
                status: 200,
                body: found.to_owned(),
            });
        }
        let client = ApiClient::new(transport);

        client.discover("bob").unwrap();
        assert_eq!(
            client.transport.last_request().group,
            0,
            "без группы — как было"
        );

        let number = {
            let _group = Grouping::peer("bob");
            client.discover("bob").unwrap();
            let request = client.transport.last_request();
            assert!(request.anonymous, "discovery анонимен");
            assert_ne!(request.group, 0, "запрос внутри группы несёт её номер");
            request.group
        };
        // Номер группы — от имени собеседника: тот же разговор, тот же
        // номер; другой собеседник — другой.
        assert_eq!(Grouping::number("bob"), number);
        assert_ne!(Grouping::number("carol"), number);
        // Старшая половина диапазона: малые номера оставлены другим слоям.
        assert!(number >= GROUP_CORE_BIT);

        // Группа кончилась — следующий запрос снова сам по себе.
        client.discover("bob").unwrap();
        assert_eq!(client.transport.last_request().group, 0);
    }

    /// Занятое имя — своей ошибкой, а не «запрос отвергнут»: интерфейс
    /// показывал его как сбой сети, и человек регистрировался снова
    /// с тем же именем.
    #[test]
    fn a_taken_username_is_not_a_generic_refusal() {
        let client = ApiClient::new(FakeTransport::with(409, ""));

        assert!(matches!(
            client.register(&register_request()),
            Err(GasAppError::UsernameTaken)
        ));
    }

    /// 🔐 Неизвестное имя — не сетевой сбой.
    ///
    /// Разница важна для очереди: отсутствующий контакт повторным
    /// запросом не появится, а сетевой сбой лечится именно повтором.
    #[test]
    fn missing_account_is_not_a_network_error() {
        let client = ApiClient::new(FakeTransport::with(404, ""));

        assert!(matches!(
            client.discover("ghost"),
            Err(GasAppError::SessionNotFound)
        ));
    }

    /// 🔐 Отказ аутентификации не отправляется в очередь на повтор.
    #[test]
    fn unauthorized_is_reported_as_signature_failure() {
        let client = ApiClient::new(FakeTransport::with(401, ""));

        assert!(matches!(
            client.discover("bob"),
            Err(GasAppError::InvalidSignature)
        ));
    }

    /// Лимит частоты лечится повтором, поэтому это сетевая ошибка.
    #[test]
    fn rate_limit_is_retryable() {
        let client = ApiClient::new(FakeTransport::with(429, ""));

        assert!(matches!(client.discover("bob"), Err(GasAppError::Network)));
    }

    /// Сбой сервера тоже лечится повтором.
    #[test]
    fn server_error_is_retryable() {
        let client = ApiClient::new(FakeTransport::with(503, ""));

        assert!(matches!(client.discover("bob"), Err(GasAppError::Network)));
    }

    /// Ответ не по контракту отвергается, а не разбирается частично.
    #[test]
    fn malformed_response_is_rejected() {
        let client = ApiClient::new(FakeTransport::with(200, "не json"));

        assert!(matches!(
            client.discover("bob"),
            Err(GasAppError::Malformed)
        ));
    }

    #[test]
    fn bundle_is_parsed_with_degraded_flag() {
        let body = r#"{
            "device_id":"dev-1","identity_key":"aa",
            "signed_key_id":1,"signed_public":"bb","signed_signature":"cc",
            "kem_key_id":2,"kem_public":"dd","kem_signature":"ee",
            "one_time":null,"one_time_kem":null,"degraded":true
        }"#;
        let client = ApiClient::new(FakeTransport::with(200, body));

        let bundle = client.fetch_bundle("dev-1").unwrap();

        assert!(bundle.degraded, "исчерпание пула должно быть видно клиенту");
        assert!(bundle.one_time.is_none());
    }

    #[test]
    fn envelopes_are_fetched_as_list() {
        let body =
            r#"[{"envelope_id":"env-1","ciphertext":"aabb","queued_at_bucketed":1700000000}]"#;
        let client = ApiClient::new(FakeTransport::with(200, body));

        let envelopes = client.fetch_envelopes("dev-1", &TestSigner).unwrap();

        assert_eq!(envelopes.len(), 1);
        assert_eq!(
            envelopes.first().map(|e| e.ciphertext.as_str()),
            Some("aabb")
        );
    }

    /// Метка времени приходит округлённой — клиент её не уточняет.
    #[test]
    fn queued_time_stays_bucketed() {
        let body = r#"[{"envelope_id":"e","ciphertext":"aa","queued_at_bucketed":1699999200}]"#;
        let client = ApiClient::new(FakeTransport::with(200, body));

        let envelopes = client.fetch_envelopes("dev-1", &TestSigner).unwrap();
        let bucketed = envelopes.first().map_or(1, |e| e.queued_at_bucketed);

        assert_eq!(bucketed % 3600, 0);
    }

    #[test]
    fn acknowledge_uses_delete_with_both_ids() {
        let client = ApiClient::new(FakeTransport::with(204, ""));

        client.acknowledge("dev-1", "env-1", &TestSigner).unwrap();

        let sent = client.transport.last_request();
        assert_eq!(sent.method, Method::Delete);
        assert_eq!(sent.path, "/v1/messages/dev-1/env-1");
        assert!(sent.body.is_none());
    }

    #[test]
    fn publish_keys_sends_put_with_body() {
        let client = ApiClient::new(FakeTransport::with(204, ""));
        let request = PublishKeysRequest {
            signed_key_id: 1,
            signed_public: "aa".to_owned(),
            signed_signature: "bb".to_owned(),
            kem_key_id: 2,
            kem_public: "cc".to_owned(),
            kem_signature: "dd".to_owned(),
            one_time: vec![(10, "ee".to_owned())],
            one_time_kem: Vec::new(),
            sealed_kem_public: None,
            sealed_kem_signature: None,
            pq_identity_key: None,
            identity_binding: None,
        };

        client.publish_keys("dev-1", &request, &TestSigner).unwrap();

        let sent = client.transport.last_request();
        assert_eq!(sent.method, Method::Put);
        assert_eq!(sent.path, "/v1/keys/dev-1");
        assert!(sent.body.is_some());
    }

    /// 🔐 Подписано ровно отправленное тело: хеш в заголовке и в подписи —
    /// от тех байтов, что ушли в сеть. В v1 тела в подписи не было,
    /// и подпись `PUT` предключей подходила к любым предключам.
    #[test]
    fn a_signed_request_covers_the_body_it_sends() {
        let client = ApiClient::new(FakeTransport::with(204, ""));
        let request = PublishKeysRequest {
            signed_key_id: 1,
            signed_public: "aa".to_owned(),
            signed_signature: "bb".to_owned(),
            kem_key_id: 2,
            kem_public: "cc".to_owned(),
            kem_signature: "dd".to_owned(),
            one_time: Vec::new(),
            one_time_kem: Vec::new(),
            sealed_kem_public: None,
            sealed_kem_signature: None,
            pq_identity_key: None,
            identity_binding: None,
        };

        client.publish_keys("dev-1", &request, &TestSigner).unwrap();

        let sent = client.transport.last_request();
        let body = sent.body.clone().expect("тело");
        let digest = crate::auth::body_sha256(body.as_bytes());
        let expected =
            crate::auth::signed_message("PUT", "/v1/keys/dev-1", 1_700_000_000_000, &digest);

        let hex = crate::auth::to_hex;

        assert_eq!(header(&sent, crate::auth::BODY_SHA256_HEADER), hex(&digest));
        assert_eq!(header(&sent, crate::auth::SIGNATURE_HEADER), hex(&expected));
        assert_eq!(
            header(&sent, crate::auth::ISSUED_AT_HEADER),
            "1700000000000"
        );
    }

    /// Сбой транспорта доходит до вызывающего как сетевая ошибка.
    #[test]
    fn transport_failure_propagates() {
        struct Failing;

        impl Transport for Failing {
            fn execute(&self, _: &HttpRequest) -> Result<HttpResponse> {
                Err(GasAppError::Network)
            }
        }

        let client = ApiClient::new(Failing);

        assert!(matches!(client.discover("bob"), Err(GasAppError::Network)));
    }

    #[test]
    fn method_names_match_protocol() {
        assert_eq!(Method::Get.as_str(), "GET");
        assert_eq!(Method::Post.as_str(), "POST");
        assert_eq!(Method::Put.as_str(), "PUT");
        assert_eq!(Method::Delete.as_str(), "DELETE");
    }

    /// Загрузка медиа канала подписана и покрывает сырое тело.
    #[test]
    fn channel_media_upload_is_signed_over_the_blob() {
        let transport = FakeTransport::with(
            200,
            r#"{"media_id":"6F9619FF-8B86-D011-B42D-00C04FC964FF"}"#,
        );
        let client = ApiClient::new(transport);

        let media_id = client
            .upload_channel_media(
                "dev",
                "6f9619ff-8b86-d011-b42d-00c04fc964ff",
                vec![1, 2, 3],
                &TestSigner,
            )
            .expect("upload");

        assert_eq!(media_id, "6f9619ff-8b86-d011-b42d-00c04fc964ff");

        let request = client.transport.last_request();
        assert!(!request.anonymous);
        assert_eq!(request.binary_body.as_deref(), Some(&[1u8, 2, 3][..]));
        assert_eq!(
            header(&request, crate::auth::BODY_SHA256_HEADER),
            crate::auth::to_hex(&crate::auth::body_sha256(&[1, 2, 3]))
        );
    }

    /// 🔐 Имя канала и адрес блоба приходят извне: в путь попадает
    /// только каноничный вид.
    #[test]
    fn channel_paths_take_only_canonical_parts() {
        let client = ApiClient::new(FakeTransport::with(200, "[]"));

        assert!(client.channel_by_handle("../v1/keys").is_err());
        assert!(client.channel_by_handle("ab").is_err());
        assert!(client.channel_by_handle("1news").is_err());
        assert!(client
            .download_channel_media("6f9619ff-8b86-d011-b42d-00c04fc964ff", "../x")
            .is_err());

        // Негодный поиск до сети не доходит.
        assert!(client
            .search_channels("a&limit=9")
            .expect("empty")
            .is_empty());
        assert!(client.transport.seen.borrow().is_empty());

        client.search_channels(" @Gas_News ").expect("search");
        assert_eq!(
            client.transport.last_request().path,
            "/v1/channels/search?q=gas_news"
        );
    }

    /// 🔐 Подписчик — аккаунт: его действия подписаны устройством.
    #[test]
    fn reader_actions_are_signed() {
        let client = ApiClient::new(FakeTransport::with(204, ""));

        client
            .mark_channel_seen(
                "dev",
                "6f9619ff-8b86-d011-b42d-00c04fc964ff",
                &ChannelSeenRequest { seq: 7 },
                &TestSigner,
            )
            .expect("seen");

        let request = client.transport.last_request();
        assert!(!request.anonymous);
        assert!(!header(&request, crate::auth::SIGNATURE_HEADER).is_empty());
        assert_eq!(
            request.path,
            "/v1/channels/reader/dev/6f9619ff-8b86-d011-b42d-00c04fc964ff/seen"
        );
    }

    /// 🔐 Ячейка копии открывается секретом в заголовке — без подписи,
    /// анонимно и не в пути (путь пишется в журнал балансировщика).
    #[test]
    fn server_backup_requests_carry_the_slot_secret_only_in_a_header() {
        let secret = "ab".repeat(32);
        let api = ApiClient::new(FakeTransport::with(
            200,
            r#"[{"generation":0,"size":10},{"generation":1,"size":3}]"#,
        ));
        let links = api.server_backup_links(&secret).unwrap();
        assert_eq!(
            links,
            vec![
                ServerBackupLink {
                    generation: 0,
                    size: 10
                },
                ServerBackupLink {
                    generation: 1,
                    size: 3
                },
            ]
        );
        let request = api.transport.last_request();
        assert_eq!(request.path, "/v1/backups");
        assert!(request.anonymous);
        assert_eq!(header(&request, BACKUP_KEY_HEADER), secret);
        assert!(!request.path.contains(&secret));
        assert!(!request
            .headers
            .iter()
            .any(|(name, _)| name.starts_with("x-gasapp-signature")));
    }

    /// Звено уходит сырыми байтами с решением работы; ответы «нет
    /// цепочки» и «не продолжает» — сигнал начать заново, а не ошибка.
    #[test]
    fn server_backup_put_maps_chain_conflicts_to_a_restart() {
        let secret = "cd".repeat(32);

        let api = ApiClient::new(FakeTransport::with(204, ""));
        assert_eq!(
            api.put_server_backup(&secret, 3, vec![1, 2, 3], 42)
                .unwrap(),
            BackupPut::Stored
        );
        let request = api.transport.last_request();
        assert_eq!(request.method, Method::Put);
        assert_eq!(request.path, "/v1/backups/3");
        assert_eq!(request.binary_body.as_deref(), Some([1u8, 2, 3].as_slice()));
        assert_eq!(header(&request, UPLOAD_POW_HEADER), "42");
        assert!(request.anonymous);

        for status in [404, 409] {
            let api = ApiClient::new(FakeTransport::with(status, ""));
            assert_eq!(
                api.put_server_backup(&secret, 1, vec![1], 0).unwrap(),
                BackupPut::Restart,
                "{status}"
            );
        }

        let api = ApiClient::new(FakeTransport::with(507, ""));
        assert!(matches!(
            api.put_server_backup(&secret, 0, vec![1], 0),
            Err(GasAppError::Network)
        ));
        let api = ApiClient::new(FakeTransport::with(413, ""));
        assert!(matches!(
            api.put_server_backup(&secret, 0, vec![1], 0),
            Err(GasAppError::Malformed)
        ));
    }
}

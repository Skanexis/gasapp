// SPDX-License-Identifier: Apache-2.0

//! Граница FFI мессенджера: регистрация, отправка, приём.
//!
//! # Почему HTTP делает платформа, а не Rust
//!
//! Транспорт объявлен колбэком ([`HttpTransport`]), который реализует
//! Kotlin или Swift. Свой TLS-стек внутри Rust обошёл бы платформенные
//! настройки — то есть отключил бы и пиннинг из
//! `network_security_config.xml`, и системные отзывы сертификатов,
//! и корпоративные политики. Пиннинг, который можно обойти изнутри
//! приложения, не защищает ни от чего.
//!
//! # Что пересекает границу
//!
//! Только публичные данные и открытый текст сообщений, который UI
//! обязан показать. Приватные ключи не пересекают её **никогда**:
//! они рождаются в ядре, живут в зашифрованном хранилище и там же
//! используются.

use crate::core_lock::{CoreGuard, CoreLock};
use std::sync::Mutex;

use gasapp_core::client::{ChatRequest, Client};
use gasapp_net::client::{HttpRequest, HttpResponse, Transport};
use gasapp_storage::Storage;
use gasapp_types::{AccountId, ChatId, GasAppError, MessageId, Timestamp};

use crate::{guard, FfiError};

/// Транспорт HTTP, реализуемый платформой.
///
/// # Что обязана делать реализация
///
/// Выполнить запрос по базовому URL, вернуть код и тело. Сбой сети —
/// это ошибка; ответ 4xx/5xx — **не** ошибка, а успешный результат
/// с соответствующим кодом: клиент различает недоступность сервера
/// и его отказ, и реагирует на них по-разному.
#[uniffi::export(with_foreign)]
pub trait HttpTransport: Send + Sync {
    /// Выполняет запрос.
    ///
    /// `group` — группа изоляции (`gasapp_net::client::HttpRequest::group`).
    /// Анонимные запросы с одним номером платформа обязана вести одной
    /// цепочкой Tor: имя хоста моста `g<номер>.<фронт>` и одна общая
    /// сессия. Номер `0` — каждый запрос своей цепочкой, как прежде.
    ///
    /// # Errors
    ///
    /// [`FfiTransportError::Network`] при сбое соединения.
    fn execute(
        &self,
        method: String,
        path: String,
        body: Option<String>,
        binary_body: Option<Vec<u8>>,
        headers: Vec<FfiHeader>,
        anonymous: bool,
        group: u32,
    ) -> Result<FfiHttpResponse, FfiTransportError>;
}

/// Сбой транспорта платформы.
///
/// Свой тип, а не [`FfiError`]: тот объявлен «плоским» (`flat_error`),
/// а плоские ошибки UniFFI умеет только отдавать наружу, но не принимать
/// обратно — ошибка, брошенная платформой из [`HttpTransport::execute`],
/// поднимала панику внутри ядра («Can't lift flat errors»). Любой сбой
/// сети — таймаут Tor, обрыв — превращался в «внутреннюю ошибку»
/// посреди операции вместо [`GasAppError::Network`], которого ждут
/// повторы и очередь отправки.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum FfiTransportError {
    /// Сеть недоступна: соединение не открылось или оборвалось.
    #[error("network unavailable")]
    Network,
}

/// Исключение платформы, которого транспорт не объявлял (например,
/// `RuntimeException` в Kotlin), — тоже сбой сети, а не паника ядра.
impl From<uniffi::UnexpectedUniFFICallbackError> for FfiTransportError {
    fn from(_: uniffi::UnexpectedUniFFICallbackError) -> Self {
        Self::Network
    }
}

/// Заголовок HTTP.
///
/// Отдельная запись, а не карта: UniFFI не переносит `HashMap`
/// с произвольными ключами так же дёшево, а заголовков здесь два —
/// подпись и время выпуска.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiHeader {
    /// Имя заголовка.
    pub name: String,
    /// Значение.
    pub value: String,
}
/// Что исчезло вместе с аккаунтом.
///
/// 🔐 Показывается человеку после удаления. «Готово» без чисел ничем
/// не отличается от «готово» при запросе, который ничего не удалил,
/// а здесь проверить самому уже нечем: аккаунта, которым можно было бы
/// спросить, больше нет.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiAccountDeletion {
    /// Сколько устройств было у аккаунта.
    pub devices: u64,
    /// Сколько недоставленных конвертов удалено.
    pub envelopes: u64,
    /// Сколько загруженных вложений удалено.
    ///
    /// ⚠️ Только загруженных этим аккаунтом. Присланные ему остаются:
    /// сервер не знает, кому они предназначались.
    pub attachments: u64,
}

/// Сообщение обидчика, приложенное к жалобе.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiReportQuote {
    /// Время сообщения, миллисекунды Unix.
    pub sent_at_millis: i64,
    /// Текст.
    pub text: String,
}

/// Итог жалобы с уликами.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiReportOutcome {
    /// Учтена ли жалоба (повторная — нет).
    pub recorded: bool,
    /// Приняты ли улики.
    pub evidence_stored: bool,
}

/// Что сделало обслуживание предключей.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiPreKeyMaintenance {
    /// Подписанный предключ заменён новым.
    pub rotated_signed: bool,
    /// Сколько одноразовых предключей добавлено.
    pub added_one_time: u32,
    /// Сколько их у сервера после обслуживания.
    pub remaining_one_time: u32,
}

/// Ответ HTTP, пришедший от платформы.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiHttpResponse {
    /// Код состояния.
    pub status: u16,
    /// Тело ответа.
    pub body: String,
    /// Тело ответа в сырых байтах — для скачанных вложений.
    ///
    /// Пусто для обычных ответов: они текстовые, и держать копию
    /// каждого JSON в байтах значило бы удваивать память на ровном
    /// месте.
    ///
    /// 🔐 Для вложений передаётся именно так, а не в hex: hex удваивает
    /// объём, и стомегабайтный файл занял бы двести мегабайт памяти
    /// на границе FFI.
    pub binary_body: Vec<u8>,
}

/// Мост между колбэком платформы и внутренним трейтом транспорта.
pub(crate) struct ForeignTransport {
    inner: std::sync::Arc<dyn HttpTransport>,
    /// Замок ядра: на время доставки уже сохранённого конверта он
    /// уступается (`crate::core_lock`), и приём не ждёт сеть отправки.
    lock: std::sync::Arc<CoreLock>,
}

impl Transport for ForeignTransport {
    fn execute(&self, request: &HttpRequest) -> gasapp_types::Result<HttpResponse> {
        if gasapp_core::client::network_may_yield() {
            return self.lock.yield_during(|| self.execute_now(request));
        }
        self.execute_now(request)
    }

    /// Одновременно, каждый запрос — в своём потоке: платформенный HTTP
    /// (`HttpURLConnection`, `URLSession`) блокирует поток на время
    /// запроса, а через Tor анонимные запросы идут разными цепочками,
    /// и N запросов занимают один круг до сервера вместо N.
    fn execute_all(&self, requests: &[HttpRequest]) -> Vec<gasapp_types::Result<HttpResponse>> {
        if requests.len() < 2 {
            return requests
                .iter()
                .map(|request| self.execute(request))
                .collect();
        }
        // Последний — в вызвавшем потоке: ему всё равно ждать остальных, а
        // платформа узнаёт по потоку, чья это загрузка, и показывает её ход
        // (iOS: `TransferSink`).
        let run = || {
            let Some((last, others)) = requests.split_last() else {
                return Vec::new();
            };
            std::thread::scope(|scope| {
                let running: Vec<_> = others
                    .iter()
                    .map(|request| scope.spawn(move || self.execute_now(request)))
                    .collect();
                let own = self.execute_now(last);
                running
                    .into_iter()
                    .map(|handle| handle.join().unwrap_or(Err(GasAppError::Network)))
                    .chain(std::iter::once(own))
                    .collect()
            })
        };
        if gasapp_core::client::network_may_yield() {
            return self.lock.yield_during(run);
        }
        run()
    }

    /// Дорожки большого файла — одновременно; нулевая в вызвавшем потоке, и
    /// платформа узнаёт по нему, чья это загрузка (см. [`Self::execute_all`]).
    fn lanes(&self, count: usize, lane: &(dyn Fn(usize, &gasapp_net::client::Wire<'_>) + Sync)) {
        let run = || {
            gasapp_net::client::threaded_lanes(
                count,
                lane,
                &|request| self.execute_now(request),
                // Платформа свой запрос не обрывает — обрывает мост, через
                // который он идёт.
                &gasapp_tor::drop_group,
            );
        };
        if gasapp_core::client::network_may_yield() {
            return self.lock.yield_during(run);
        }
        run();
    }
}

impl ForeignTransport {
    /// Транспорт платформы под замком `lock`.
    pub(crate) fn new(
        inner: std::sync::Arc<dyn HttpTransport>,
        lock: std::sync::Arc<CoreLock>,
    ) -> Self {
        Self { inner, lock }
    }

    fn execute_now(&self, request: &HttpRequest) -> gasapp_types::Result<HttpResponse> {
        let started = std::time::Instant::now();
        let result = self.execute_platform(request);
        // Состояние связи — по фактам запросов, а не по последней ошибке
        // (см. `crate::connection`). Ответ сервера с любым кодом — связь
        // есть: отказ 4xx означает, что сервер нас слышит.
        crate::connection::note_request(result.is_ok());
        // Долгий опрос (`?wait=`) ждёт на узле нарочно: его длительность —
        // тишина в переписке, а не скорость сети, и среди `net GET
        // /v1/messages/*` он выдавал бы медленным каждый приём. Его замер —
        // этап `receive wait` (`Messenger::receive_messages_waiting`).
        if !crate::perf::is_waiting(&request.path) {
            crate::perf::record(
                &format!(
                    "net {}{}",
                    crate::perf::path_template(request.method.as_str(), &request.path),
                    if result.is_err() { " (failed)" } else { "" }
                ),
                started.elapsed(),
            );
        }
        result
    }

    fn execute_platform(&self, request: &HttpRequest) -> gasapp_types::Result<HttpResponse> {
        let response = self
            .inner
            .execute(
                request.method.as_str().to_owned(),
                request.path.clone(),
                request.body.clone(),
                request.binary_body.clone(),
                request
                    .headers
                    .iter()
                    .map(|(name, value)| FfiHeader {
                        name: name.clone(),
                        value: value.clone(),
                    })
                    .collect(),
                request.anonymous,
                request.group,
            )
            // Ошибка платформы означает недоступность сети. Различать
            // её причины здесь нельзя: текст исключения Kotlin в лог
            // ядра не пойдёт.
            .map_err(|_| GasAppError::Network)?;

        Ok(HttpResponse {
            status: response.status,
            body: response.body,
            binary_body: response.binary_body,
        })
    }
}

/// Сведения о зарегистрированном аккаунте.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiAccount {
    /// Идентификатор аккаунта.
    pub account_id: String,
    /// Идентификатор устройства: по нему адресуется доставка.
    pub device_id: String,
    /// Занятое имя пользователя.
    pub username: String,
}

/// Сообщение для показа в интерфейсе.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiMessage {
    /// Идентификатор сообщения.
    pub message_id: String,
    /// Расшифрованный текст.
    pub text: String,
    /// Время в миллисекундах.
    pub timestamp: i64,
    /// Наше сообщение или входящее.
    pub outgoing: bool,
    /// Статус доставки.
    pub status: FfiDeliveryStatus,
    /// На какое сообщение отвечает (цитата), UUID.
    pub reply_to: Option<String>,
    /// Реакции: своя и собеседника.
    pub reactions: Vec<FfiReaction>,
}

/// Чат в списке (`chat_previews`).
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiChatPreview {
    /// Идентификатор чата.
    pub chat_id: String,
    /// Последнее сообщение (без ответов и реакций); пусто — переписки нет.
    pub last: Option<FfiMessage>,
    /// Что приложено к последнему сообщению без текста.
    pub attachment: Option<FfiAttachmentKind>,
    /// Состояние запроса на переписку.
    pub request: FfiChatRequest,
}

/// Реакция на сообщение.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiReaction {
    /// Эмодзи.
    pub emoji: String,
    /// Своя ли.
    pub mine: bool,
}

impl From<gasapp_core::client::ChatMessage> for FfiMessage {
    fn from(message: gasapp_core::client::ChatMessage) -> Self {
        Self {
            message_id: message.message_id.to_string(),
            text: message.text,
            timestamp: message.timestamp.as_millis(),
            outgoing: message.outgoing,
            status: message.status.into(),
            reply_to: message.reply_to.map(|id| id.to_string()),
            reactions: message
                .reactions
                .into_iter()
                .map(|reaction| FfiReaction {
                    emoji: reaction.emoji,
                    mine: reaction.mine,
                })
                .collect(),
        }
    }
}

/// Контакт для показа в интерфейсе.
#[derive(Debug, Clone, uniffi::Record)]
// Четыре независимых признака для показа — не состояние, которое
// следовало бы свести в перечисление: контакт бывает сверен и заменён,
// подтверждён ссылкой и с неоднозначным именем одновременно.
#[allow(clippy::struct_excessive_bools)]
pub struct FfiContact {
    /// Идентификатор аккаунта.
    pub account_id: String,
    /// Identity-ключ, 32 байта.
    ///
    /// 🔐 Единственное, что определяет собеседника. Имя ниже —
    /// подсказка: его выбирает сам контакт.
    pub identity: Vec<u8>,
    /// Имя, если известно.
    pub username: Option<String>,
    /// Чат с контактом, если он заведён.
    pub chat_id: Option<String>,
    /// Подтверждён ли контакт сверкой safety number.
    pub verified: bool,
    /// 🔐 Это имя уже известно под **другим** ключом.
    ///
    /// Либо собеседник переустановил приложение или восстановился
    /// из копии, либо кто-то занял его имя, либо подсунутая ссылка
    /// выдаёт чужой ключ за его. Отличить может только сверка
    /// safety number вживую.
    ///
    /// ⚠️ Приложение обязано это показать. Добавление не отменяется
    /// и прежний контакт остаётся на месте: смена ключа заводит
    /// новую запись, а верификация старой на неё не переносится.
    pub key_changed: bool,
    /// 🔐 Ключ контакта заменён другим под тем же именем.
    ///
    /// Переписка остаётся для чтения, отправлять в неё нельзя: имя
    /// ведёт теперь к другому ключу.
    pub replaced: bool,
    /// 🔐 Ключ подтверждён вне сервера — сверкой safety number или
    /// ссылкой/QR самого контакта. Без этого писать нельзя.
    pub key_confirmed: bool,
    /// Подтверждён только журналом ключей — без личной сверки.
    pub kt_confirmed: bool,
    /// Это бот — программа, а не человек (имя на `bot`).
    ///
    /// ⚠️ Сверить код безопасности с ботом не с кем. Экран сверки
    /// обязан сказать это, а не предлагать сверку, которой не бывает.
    pub is_bot: bool,
}

/// Найденное сообщение вместе с его чатом.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiSearchHit {
    /// Чат, в котором найдено сообщение.
    pub chat_id: String,
    /// Само сообщение.
    pub message: FfiMessage,
}

/// Разбирает идентификатор чата с границы FFI.
fn parse_chat(chat_id: &str) -> Result<ChatId, FfiError> {
    uuid::Uuid::parse_str(chat_id)
        .map(ChatId::from_uuid)
        .map_err(|_| FfiError::InvalidArgument)
}

/// Заблокированный собеседник — для списка «Заблокированные».
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiBlockedChat {
    /// Чат.
    pub chat_id: String,
    /// Имя собеседника на момент блокировки, если было известно.
    pub username: Option<String>,
    /// Когда заблокирован.
    pub blocked_at_millis: i64,
}

/// Состояние запроса на переписку (см. `gasapp_core::client::ChatRequest`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiChatRequest {
    /// Обычная переписка.
    Settled,
    /// 🔐 Запрос от незнакомца: читать можно, отвечать — после принятия.
    Incoming,
    /// Мы начали переписку, собеседник ещё не ответил.
    Outgoing,
}

impl From<ChatRequest> for FfiChatRequest {
    fn from(state: ChatRequest) -> Self {
        match state {
            ChatRequest::Settled => Self::Settled,
            ChatRequest::Incoming => Self::Incoming,
            ChatRequest::Outgoing => Self::Outgoing,
        }
    }
}

/// Статус доставки сообщения.
#[derive(Debug, Clone, Copy, uniffi::Enum)]
pub enum FfiDeliveryStatus {
    /// Ждёт отправки.
    Pending,
    /// Отправлено на сервер.
    Sent,
    /// Доставлено получателю.
    Delivered,
    /// Прочитано.
    Read,
    /// Отправка не удалась.
    Failed,
}

impl From<gasapp_storage::MessageStatus> for FfiDeliveryStatus {
    fn from(status: gasapp_storage::MessageStatus) -> Self {
        match status {
            gasapp_storage::MessageStatus::Pending => Self::Pending,
            gasapp_storage::MessageStatus::Sent => Self::Sent,
            gasapp_storage::MessageStatus::Delivered => Self::Delivered,
            gasapp_storage::MessageStatus::Read => Self::Read,
            gasapp_storage::MessageStatus::Failed => Self::Failed,
        }
    }
}

/// Мессенджер: то, чем пользуется приложение.
///
/// Владеет открытым хранилищем и транспортом. Создаётся после ввода
/// PIN — до него хранилище зашифровано и открыть его нечем.
#[derive(uniffi::Object)]
pub struct Messenger {
    /// Клиент. Работа с ним — под замком [`Messenger::core`]
    /// ([`Messenger::client`]); без замка — только то, что состояния
    /// сессий не касается: сетевые шаги (очередь сервера, discovery) и
    /// хранилище файлов (у него свой замок внутри клиента).
    pub(crate) client: Client<ForeignTransport>,
    /// Замок ядра. Исключающий, а не на чтение и запись: операции клиента
    /// изменяют состояние сессий, и параллельная отправка двух сообщений
    /// в один чат провернула бы храповик дважды из одного состояния,
    /// потеряв одно из них. На время доставки сохранённого конверта его
    /// уступает транспорт (`crate::core_lock`).
    core: std::sync::Arc<CoreLock>,
    /// Замок операций каналов ([`Messenger::channel_client`]). Каналы
    /// не касаются сессий переписки — у них свои ключи и свои таблицы, —
    /// и синхронизация ленты или загрузка картинки через Tor (секунды)
    /// больше не держит приём и отправку сообщений. Между собой операции
    /// каналов по-прежнему идут по одной.
    channels: Mutex<()>,

    /// Клиент для локальных чтений — своё соединение с той же базой.
    ///
    /// Основной клиент держит замок всё время сетевого запроса, а через
    /// Tor (встреча с onion-сервисом, медленные цепочки) это десятки
    /// секунд. Интерфейс читает настройки и списки из главного потока —
    /// и ждал весь запрос: «GasApp не отвечает». Этот клиент сети не
    /// имеет вовсе ([`Offline`]) и отвечает сразу; база в режиме WAL,
    /// чтения не мешают записи основного.
    reader: Mutex<Client<Offline>>,
    /// Клиент для локальных записей без сети (без звука, прочитано,
    /// настройки) — третье соединение. Отдельно от читающего: запись ждёт
    /// замок записи SQLite, пока основной фиксирует пачку приёма, и чтения
    /// экрана (списки, настройки) не должны ждать вместе с ней.
    writer: Mutex<Client<Offline>>,
    /// Путь базы — чтобы переоткрыть читающее соединение после смены ключа.
    database_path: String,
    /// Копии собираются по одной (`backup`): ручная и автоматическая,
    /// начавшиеся вместе, продолжили бы одно и то же звено цепочки.
    pub(crate) backup_running: Mutex<()>,
    /// Когда своё имя последний раз сверялось с журналом ключей
    /// (`maintain_prekeys`), мс.
    kt_self_checked_at: Mutex<Option<i64>>,
    /// Растёт с каждым новым сообщением в очереди отправки: идущая
    /// доставка ([`Messenger::flush_outbox`]) замечает новую переписку и
    /// начинает доставлять в неё сразу, не дожидаясь остальных.
    outbox_version: std::sync::atomic::AtomicU64,
}

/// Сколько переписок доставляются одновременно.
const OUTBOX_PARALLEL: usize = 4;

/// Дольше этого приложение ожидания на узле не просит
/// ([`Messenger::receive_messages_waiting`]): узел держит не дольше 25 с,
/// а платформа ждёт ответа через Tor 45 с — с запасом на круг по цепочке.
const MAX_RECEIVE_WAIT_SECS: u32 = 25;

/// Как часто идущая доставка смотрит, не появилась ли новая переписка.
const OUTBOX_WATCH: std::time::Duration = std::time::Duration::from_millis(100);

/// Время для очереди отправки: не раньше переданного платформой и не
/// раньше часов сейчас (доставка идёт секундами).
fn outbox_now(now_millis: i64) -> Timestamp {
    Timestamp::from_millis(
        now_millis.max(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |since| {
                    i64::try_from(since.as_millis()).unwrap_or(i64::MAX)
                }),
        ),
    )
}

/// Сколько фоновая работа ждёт, пока отправки возьмут замок: дольше —
/// значит, отправки идут одна за другой, и фону тоже нужно пройти.
const YIELD_TO_SENDS: std::time::Duration = std::time::Duration::from_secs(20);

/// Сколько кругов доставки в переписку за один зов [`Messenger::flush_outbox`]
/// (круг — серия до 16 сообщений): больше уйдёт следующим зовом.
const OUTBOX_ROUNDS: usize = 32;

/// Скольким контактам за один проход обслуживания добирается
/// пост-квантовая половина ключа (каждая — запрос через Tor).
const PQ_FILL_PER_MAINTENANCE: usize = 4;

/// Как часто обслуживание сверяет своё имя с журналом ключей: не на
/// каждый вход в приложение — проверка ходит в сеть под замком ядра, и
/// первое сообщение после входа ждало её через Tor.
const KT_SELF_CHECK_INTERVAL_MILLIS: i64 = 30 * 60 * 1000;

/// Паузы перед повторными запросами остатка предключей
/// ([`Messenger::maintain_prekeys`]): при входе сеть часто ещё не готова, а
/// вызов и так идёт в фоновом потоке. Всего до ~14 с, дальше — в следующий
/// раз.
const PREKEY_COUNT_RETRIES: [std::time::Duration; 3] = [
    std::time::Duration::from_secs(2),
    std::time::Duration::from_secs(4),
    std::time::Duration::from_secs(8),
];

/// Кому сказать, что часть очереди уже ушла
/// ([`Messenger::flush_outbox_reporting`]).
#[uniffi::export(with_foreign)]
pub trait OutboxListener: Send + Sync {
    /// В одной из переписок что-то ушло или отказано, другие ещё в пути:
    /// экрану пора перечитать. Зовётся не из главного потока.
    fn delivered(&self);
}

/// Итог прохода по очереди отправки ([`Messenger::flush_outbox`]).
#[derive(Debug, Clone, Default, uniffi::Record)]
pub struct FfiOutboxReport {
    /// Доставлено.
    pub sent: u32,
    /// Стало «не отправлено».
    pub failed: u32,
    /// Осталось в очереди.
    pub remaining: u32,
    /// Остановились из-за сети: повторить, когда она появится.
    pub offline: bool,
}

/// Итог приёма запросом ([`Messenger::receive_messages_report`]).
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiReceived {
    /// Сколько сообщений принято.
    pub accepted: u32,
    /// Конвертов в очереди, со служебными (квитанции, кнопки бота): не
    /// ноль — экрану есть что перечитать, даже если сообщений нет.
    pub envelopes: u32,
}

/// Итог вопроса «дошло ли до телефона» ([`Messenger::await_reached`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct FfiReach {
    /// Сколько сообщений стало «доставлено»: экрану есть что перечитать.
    pub delivered: u32,
    /// Сколько конвертов переписки ещё ждёт; `0` — спрашивать нечего.
    pub waiting: u32,
}

/// Итог приёма конвертов из сокета ([`Messenger::receive_pushed`]).
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiPushed {
    /// Сколько сообщений принято.
    pub accepted: u32,
    /// Конвертов в присланном, со служебными (квитанции, кнопки бота).
    pub envelopes: u32,
    /// На сервере ждёт ещё — забрать очередь запросом.
    pub more: bool,
    /// Узел принимает подтверждения кадром сокета: отправить их по сокету
    /// ([`Messenger::take_socket_acks`]), а не запросом.
    pub socket_acks: bool,
}

/// Подтверждения приёма для кадра сокета ([`Messenger::take_socket_acks`]).
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiSocketAcks {
    /// Текст кадра: `{"ack":[…]}`.
    pub frame: String,
    /// Конверты в кадре — вернуть ([`Messenger::return_socket_acks`]), если
    /// кадр не ушёл.
    pub ids: Vec<String>,
}

/// Клиент под замком каналов ([`Messenger::channel_client`]).
pub(crate) struct ChannelLocked<'a> {
    _guard: std::sync::MutexGuard<'a, ()>,
    client: &'a Client<ForeignTransport>,
}

impl std::ops::Deref for ChannelLocked<'_> {
    type Target = Client<ForeignTransport>;

    fn deref(&self) -> &Self::Target {
        self.client
    }
}

/// Клиент под замком ядра ([`Messenger::client`]).
pub(crate) struct Locked<'a> {
    _guard: CoreGuard<'a>,
    client: &'a Client<ForeignTransport>,
    /// После `_guard`: поля сбрасываются по порядку, и удержание
    /// записывается, когда замок уже отпущен.
    _timer: crate::perf::LockTimer,
}

impl std::ops::Deref for Locked<'_> {
    type Target = Client<ForeignTransport>;

    fn deref(&self) -> &Self::Target {
        self.client
    }
}

/// Транспорт без сети — у клиента локальных чтений.
pub(crate) struct Offline;

impl Transport for Offline {
    fn execute(&self, _request: &HttpRequest) -> gasapp_types::Result<HttpResponse> {
        Err(GasAppError::Network)
    }
}

impl Messenger {
    /// Берёт клиент под замком.
    ///
    /// Вынесено отдельным методом, потому что модуль `backup`
    /// обращается к клиенту так же часто, как этот: повторять
    /// `lock().map_err(...)` в каждой точке входа значит однажды
    /// написать иначе и получить панику через границу FFI.
    #[track_caller]
    pub(crate) fn client(&self) -> Result<Locked<'_>, FfiError> {
        let at = std::panic::Location::caller();
        let asked = crate::perf::LockTimer::before();
        let lock = self.core.lock();
        // Где приложение сейчас — в базу: если его тут убьют (сторож
        // главного потока, нехватка памяти), следующий запуск это
        // назовёт (`crate::health`).
        crate::health::note_place(&self.client, &crate::health::place(at, "plain"));
        Ok(Locked {
            _guard: lock,
            client: &self.client,
            _timer: crate::perf::LockTimer::taken(at, "plain", asked),
        })
    }

    /// Клиент для операций каналов — под своим замком, не под замком ядра.
    pub(crate) fn channel_client(&self) -> Result<ChannelLocked<'_>, FfiError> {
        Ok(ChannelLocked {
            _guard: self.channels.lock().map_err(|_| FfiError::Panic)?,
            client: &self.client,
        })
    }

    /// Доставка в одну переписку, пока в ней есть что слать (не больше
    /// [`OUTBOX_ROUNDS`] кругов): каждый круг — серия всего накопленного
    /// одним запросом на устройство собеседника.
    fn flush_peer(&self, peer: &str, now_millis: i64) -> FfiOutboxReport {
        crate::perf::flush_began(peer);
        let mut total = FfiOutboxReport::default();
        // Сколько ждёт, включая отправляемое сейчас.
        let mut waiting = self
            .reader()
            .ok()
            .and_then(|reader| guard(|| reader.outbox_count_for(peer)).ok())
            .unwrap_or(1);
        for _ in 0..OUTBOX_ROUNDS {
            let now = outbox_now(now_millis);
            // Discovery — вне замка ядра: под замком серия — один круг
            // через Tor на всё накопленное (`flush_outbox_peer`). Пока она
            // в пути, написанное следом копится и уходит следующим кругом.
            // Запрошенный заранее ещё в пути (начали печатать, отправили
            // раньше ответа) — дождаться его, а не спрашивать с нуля.
            crate::perf::time("send discovery", || {
                guard(|| self.client.prefetch_for_send(peer, now))
            })
            .ok();
            // Очередь длиннее серии: discovery следующей — пока эта в пути,
            // а не после неё. 🔐 Каждый ответ — одной серии (`prefetched`).
            let next_needs_discovery = usize::try_from(waiting)
                .is_ok_and(|waiting| waiting > gasapp_net::client::MAX_SERIES)
                && self.client.prefetched_count(peer, now) < 2;
            let report = std::thread::scope(|scope| {
                if next_needs_discovery {
                    scope.spawn(|| {
                        let _ =
                            guard(|| self.client.prefetch_discovery(peer, outbox_now(now_millis)));
                    });
                }
                let client = self.client_for_send().ok()?;
                let _yield = gasapp_core::client::YieldAllowed::start();
                crate::perf::time("send series", || {
                    guard(|| client.flush_outbox_peer(peer, now, &mut rand_core::OsRng)).ok()
                })
            });
            let Some(report) = report else {
                total.remaining = total.remaining.max(1);
                break;
            };
            waiting = report.remaining;
            if report.sent > 0 {
                crate::perf::sent(peer);
            }
            total.sent = total.sent.saturating_add(report.sent);
            total.failed = total.failed.saturating_add(report.failed);
            total.remaining = report.remaining;
            total.offline |= report.offline;
            // Сети нет, переписка занята другим или пуста — конец.
            if report.offline || (report.sent == 0 && report.failed == 0) || report.remaining == 0 {
                break;
            }
        }
        total
    }

    /// Замок раньше фоновой работы ([`Messenger::client_background`]):
    /// отправка человека и обработка входящего — то, что видно на экране.
    #[track_caller]
    pub(crate) fn client_for_send(&self) -> Result<Locked<'_>, FfiError> {
        let at = std::panic::Location::caller();
        let asked = crate::perf::LockTimer::before();
        let lock = self.core.lock_priority();
        // Где приложение сейчас — в базу: если его тут убьют (сторож
        // главного потока, нехватка памяти), следующий запуск это
        // назовёт (`crate::health`).
        crate::health::note_place(&self.client, &crate::health::place(at, "send"));
        Ok(Locked {
            _guard: lock,
            client: &self.client,
            _timer: crate::perf::LockTimer::taken(at, "send", asked),
        })
    }

    /// Замок для фоновой работы: сначала пропускает ждущие отправки и приём.
    #[track_caller]
    pub(crate) fn client_background(&self) -> Result<Locked<'_>, FfiError> {
        let at = std::panic::Location::caller();
        let asked = crate::perf::LockTimer::before();
        while self.core.priority_waiting() && asked.elapsed() < YIELD_TO_SENDS {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let lock = self.core.lock();
        // Где приложение сейчас — в базу: если его тут убьют (сторож
        // главного потока, нехватка памяти), следующий запуск это
        // назовёт (`crate::health`).
        crate::health::note_place(&self.client, &crate::health::place(at, "background"));
        Ok(Locked {
            _guard: lock,
            client: &self.client,
            _timer: crate::perf::LockTimer::taken(at, "background", asked),
        })
    }

    /// Блокировка — своим устройствам (`docs/protocol/MULTI-DEVICE.md`):
    /// иначе заблокированный писал бы на подключённые телефоны. Сбой не
    /// мешает самой блокировке — она уже записана здесь.
    fn sync_block(&self, chat: &gasapp_types::ChatId, blocked: bool, now: Timestamp) {
        if let Ok(client) = self.client() {
            let _ = guard(|| client.sync_block(chat, blocked, now, &mut rand_core::OsRng));
        }
    }

    /// Сетевое первого контакта — вне замка ядра, перед отправкой
    /// видимого (сообщение, реакция, правка, удаление, закреп): свежий
    /// discovery собеседника и prekey-бандл устройства, с которым сессии
    /// ещё нет. Сетевые запросы не держат ядро; отправка возьмёт
    /// discovery один раз (`discover_for_message`), а бандл — из памяти
    /// (`take_bundle`).
    fn prefetch_unlocked(&self, peer_username: &str, now: Timestamp) {
        let _ = guard(|| self.client.prefetch_for_send(peer_username, now));
    }

    pub(crate) fn reader(&self) -> Result<std::sync::MutexGuard<'_, Client<Offline>>, FfiError> {
        self.reader.lock().map_err(|_| FfiError::Panic)
    }

    /// Клиент локальных записей без сети: не ждёт ни сетевых запросов
    /// основного, ни чтений экрана.
    pub(crate) fn writer(&self) -> Result<std::sync::MutexGuard<'_, Client<Offline>>, FfiError> {
        self.writer.lock().map_err(|_| FfiError::Panic)
    }

    /// Перед показом переписки или списка чатов: истёкшие сообщения —
    /// удалить, если срок хоть одного наступил (`purge_expired_if_due`).
    /// Сбой не мешает показу.
    pub(crate) fn purge_due(&self) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|elapsed| i64::try_from(elapsed.as_millis()).ok())
            .unwrap_or(0);
        if let Ok(writer) = self.writer() {
            let _ = guard(|| writer.purge_expired_if_due(Timestamp::from_millis(now)));
        }
    }
}

#[uniffi::export]
impl Messenger {
    /// Открывает мессенджер поверх зашифрованного хранилища.
    ///
    /// `database_key` — 32 байта, полученные растягиванием PIN через
    /// Argon2id. Ключ приходит готовым: растягивание живёт в
    /// `gasapp-keystore`, где к нему привязано аппаратное хранилище.
    ///
    /// # Errors
    ///
    /// [`FfiError::InvalidArgument`] — ключ не той длины;
    /// [`FfiError::Core`] — хранилище не открылось (неверный ключ
    /// или повреждение).
    #[uniffi::constructor]
    pub fn open(
        database_path: String,
        database_key: Vec<u8>,
        transport: std::sync::Arc<dyn HttpTransport>,
    ) -> Result<Self, FfiError> {
        let key: [u8; 32] = database_key
            .as_slice()
            .try_into()
            .map_err(|_| FfiError::InvalidArgument)?;

        let storage = guard(|| Storage::new(&database_path, &key))?;
        // Второе соединение — после первого: схему уже довёл до текущей
        // версии основной.
        let reading = guard(|| Storage::new(&database_path, &key))?;
        let writing = guard(|| Storage::new(&database_path, &key))?;

        let core = std::sync::Arc::new(CoreLock::default());
        let messenger = Self {
            client: Client::new(
                ForeignTransport::new(transport, std::sync::Arc::clone(&core)),
                storage,
            ),
            core,
            channels: Mutex::new(()),
            reader: Mutex::new(Client::new(Offline, reading)),
            writer: Mutex::new(Client::new(Offline, writing)),
            database_path,
            backup_running: Mutex::new(()),
            kt_self_checked_at: Mutex::new(None),
            outbox_version: std::sync::atomic::AtomicU64::new(0),
        };
        // Пережило ли приложение прошлый прогон: убитый остаётся
        // в замерах вместе с местом, на котором его сняли.
        crate::health::opened(&messenger.client);

        Ok(messenger)
    }

    /// Приложение на экране (`true`) или свёрнуто (`false`) — для
    /// мониторинга (`crate::health`).
    ///
    /// Свёрнутое приложение система вправе снять когда угодно, и это не
    /// сбой; снятое с экрана — сбой, и его надо видеть. Звать из
    /// фонового потока: пишет в базу.
    ///
    /// # Errors
    ///
    /// Не возвращает ошибок: сбой записи мониторинга работе не мешает.
    pub fn note_app_active(&self, active: bool) -> Result<(), FfiError> {
        crate::health::active(&self.client, active);

        Ok(())
    }

    /// Просит сервер прислать на почту код подтверждения — первый шаг
    /// регистрации.
    ///
    /// Операция долгая: включает подбор proof-of-work. Вызывать её
    /// следует в фоновом потоке. Повторное письмо на тот же адрес
    /// сервер отправит не раньше чем через минуту.
    ///
    /// ⚡ Без замка ядра — как discovery: запрос кода не трогает ни
    /// сессий, ни очереди, ни хранилища, он только считает
    /// proof-of-work и ходит на сервер. Прежде замок держался всё это
    /// время: по замерам — до 32 секунд, в которые в приложении не шло
    /// ничего, ни приём, ни отправка.
    ///
    /// # Errors
    ///
    /// [`FfiError::InvalidEmail`] — строка не похожа на адрес;
    /// [`FfiError::Core`] — сервер недоступен, письмо запрошено слишком
    /// рано либо сервер не смог его отправить.
    pub fn request_email_code(&self, email: String) -> Result<(), FfiError> {
        guard(|| self.client.request_email_code(&email))
    }

    /// Регистрирует новый аккаунт.
    ///
    /// `email` и `email_code` — адрес почты и код из письма
    /// (см. [`Messenger::request_email_code`]).
    ///
    /// Операция долгая: включает подбор proof-of-work. Вызывать её
    /// следует в фоновом потоке.
    ///
    /// # Errors
    ///
    /// [`FfiError::UsernameTaken`] — имя занято (код остаётся в силе);
    /// [`FfiError::EmailCodeRejected`] — код из письма не принят;
    /// [`FfiError::EmailTaken`] — на этот адрес уже есть аккаунт;
    /// [`FfiError::InvalidEmail`] — строка не похожа на адрес;
    /// [`FfiError::Core`] — сервер недоступен.
    pub fn register(
        &self,
        username: String,
        email: String,
        email_code: String,
        now_millis: i64,
    ) -> Result<FfiAccount, FfiError> {
        let client = self.client()?;

        let account = guard(|| {
            client.register(
                &username,
                &email,
                &email_code,
                Timestamp::from_millis(now_millis),
                &mut rand_core::OsRng,
            )
        })?;

        Ok(FfiAccount {
            account_id: account.account_id.to_string(),
            device_id: account.device_id.to_string(),
            username: account.username,
        })
    }

    /// Ответ на сообщение (цитата) — как `send_message`.
    ///
    /// # Errors
    ///
    /// Как у `send_message`; [`FfiError::InvalidArgument`] — идентификатор
    /// не разобран.
    pub fn send_reply(
        &self,
        peer_username: String,
        text: String,
        reply_to: String,
        now_millis: i64,
    ) -> Result<String, FfiError> {
        let target = parse_message_id(&reply_to)?;
        let now = Timestamp::from_millis(now_millis);
        let _ = guard(|| self.client.prefetch_for_send(&peer_username, now));
        let client = self.client_for_send()?;
        let _yield = gasapp_core::client::YieldAllowed::start();
        let message_id = guard(|| {
            client.send_reply_deferred(&peer_username, &text, &target, now, &mut rand_core::OsRng)
        })?;
        Ok(message_id.to_string())
    }

    /// Отправляет сообщение контакту по имени.
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — контакт не найден, сервер недоступен либо
    /// подписи в prekey bundle не сходятся с identity-ключом владельца.
    pub fn send_message(
        &self,
        peer_username: String,
        text: String,
        now_millis: i64,
    ) -> Result<String, FfiError> {
        let now = Timestamp::from_millis(now_millis);
        // Discovery и prekey-бандл нового собеседника — вне замка ядра
        // (сетевые запросы, состояния сессий не касаются): если приём
        // держит ядро, отправка не ждёт за ним ещё и их. Сбой не страшен —
        // отправка спросит сама (`prefetch_for_send`).
        let _ = guard(|| self.client.prefetch_for_send(&peer_username, now));
        let client = self.client_for_send()?;
        let _yield = gasapp_core::client::YieldAllowed::start();

        // Копии своим устройствам и сверка журнала — после ответа
        // (`run_post_send`): часики у сообщения их не ждут.
        let message_id = guard(|| {
            client.send_message_deferred(&peer_username, &text, now, &mut rand_core::OsRng)
        })?;

        Ok(message_id.to_string())
    }

    /// Отложенное после отправки: копии своим устройствам, сверка журнала
    /// ключей. Платформа зовёт в фоне после `send_message`.
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — ключи не прочитались.
    pub fn run_post_send(&self, now_millis: i64) -> Result<(), FfiError> {
        // По одному, отпуская замок между ними: каждое ходит в сеть, и
        // следующая отправка человека проходит между ними.
        loop {
            let client = self.client_background()?;
            let _yield = gasapp_core::client::YieldAllowed::start();
            let more = guard(|| {
                client.run_post_send_next(Timestamp::from_millis(now_millis), &mut rand_core::OsRng)
            })?;
            if !more {
                return Ok(());
            }
        }
    }

    /// Ставит текст в очередь отправки: в переписке сразу, «отправляется»,
    /// без сети и без замка ядра. Доставка — [`Messenger::flush_outbox`].
    ///
    /// `None` — чат с собеседником ещё не заведён (первое сообщение):
    /// тогда отправлять прямо, `send_message`.
    ///
    /// # Errors
    ///
    /// [`FfiError::InvalidArgument`] — идентификатор ответа не разобран;
    /// [`FfiError::Core`] — запись не удалась.
    pub fn queue_message(
        &self,
        peer_username: String,
        text: String,
        reply_to: Option<String>,
        now_millis: i64,
    ) -> Result<Option<String>, FfiError> {
        let reply_to = reply_to.as_deref().map(parse_message_id).transpose()?;
        // Конверт уйдёт через мгновение: потоки Tor — открыть заранее.
        crate::tor::prepare_send();
        let writer = self.writer()?;
        let queued = guard(|| {
            writer.queue_message(
                &peer_username,
                &text,
                reply_to,
                Timestamp::from_millis(now_millis),
            )
        })?;
        crate::perf::queued(&peer_username);
        self.outbox_version
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        Ok(queued.map(|id| id.to_string()))
    }

    /// Доставляет очередь отправки по порядку написания. Отправка
    /// человека: фоновая работа уступает ей замок ядра.
    ///
    /// Нет сети — `offline`, сообщения остаются «отправляется» и уходят
    /// при следующем вызове. Не ушедший за сутки текст — «не отправлено».
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — очередь не прочиталась.
    pub fn flush_outbox(&self, now_millis: i64) -> Result<FfiOutboxReport, FfiError> {
        self.flush_outbox_with(now_millis, None)
    }

    /// То же, но о каждой переписке, где что-то ушло, слушатель узнаёт
    /// сразу ([`OutboxListener::delivered`]), а не когда закончат все.
    ///
    /// ⚡ Пишут в несколько чатов подряд — переписки доставляются
    /// одновременно, и галочка в быстрой ждала самой медленной цепочки Tor.
    ///
    /// # Errors
    ///
    /// Как у [`Self::flush_outbox`].
    pub fn flush_outbox_reporting(
        &self,
        now_millis: i64,
        listener: std::sync::Arc<dyn OutboxListener>,
    ) -> Result<FfiOutboxReport, FfiError> {
        self.flush_outbox_with(now_millis, Some(listener.as_ref()))
    }
}

impl Messenger {
    fn flush_outbox_with(
        &self,
        now_millis: i64,
        listener: Option<&dyn OutboxListener>,
    ) -> Result<FfiOutboxReport, FfiError> {
        // Пока идёт discovery, потоки для конвертов уже открываются.
        crate::tor::prepare_send();
        let mut total = FfiOutboxReport::default();
        {
            let client = self.client_for_send()?;
            total.failed = guard(|| client.fail_stale_outbox(outbox_now(now_millis)))?;
        }

        // Каждая переписка — свой поток: discovery вне замка ядра, затем
        // конверт; доставка уступает замок на время запроса через Tor
        // (`client::yielding`), и сообщения разным собеседникам идут
        // одновременно, а не одно за другим. В одну переписку — по одному и
        // по порядку (`flush_outbox_peer`).
        // 🔐 Discovery — свой у каждой отправки (серии).
        let (done_tx, done_rx) = std::sync::mpsc::channel::<(String, FfiOutboxReport)>();
        let mut active: std::collections::HashSet<String> = std::collections::HashSet::new();
        // Переписки, которые в этот зов больше не трогать: нет сети, отказ
        // либо в них уже доставляет другой зов.
        let mut settled: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut seen_version = None;
        let mut reread = true;
        std::thread::scope(|scope| -> Result<(), FfiError> {
            loop {
                let version = self
                    .outbox_version
                    .load(std::sync::atomic::Ordering::Acquire);
                if reread || seen_version != Some(version) {
                    seen_version = Some(version);
                    reread = false;
                    let peers = {
                        let reader = self.reader()?;
                        guard(|| reader.outbox_peers())?
                    };
                    for peer in peers {
                        if active.len() >= OUTBOX_PARALLEL {
                            break;
                        }
                        if active.contains(&peer) || settled.contains(&peer) {
                            continue;
                        }
                        active.insert(peer.clone());
                        let done = done_tx.clone();
                        scope.spawn(move || {
                            let report = self.flush_peer(&peer, now_millis);
                            let _ = done.send((peer, report));
                        });
                    }
                }
                if active.is_empty() {
                    break;
                }
                match done_rx.recv_timeout(OUTBOX_WATCH) {
                    Ok((peer, report)) => {
                        active.remove(&peer);
                        total.sent = total.sent.saturating_add(report.sent);
                        total.failed = total.failed.saturating_add(report.failed);
                        total.offline |= report.offline;
                        if report.remaining > 0 {
                            total.remaining = total.remaining.saturating_add(report.remaining);
                            settled.insert(peer);
                        }
                        // Остались другие — об этой сказать сейчас; о
                        // последней скажет сам ответ.
                        if (report.sent > 0 || report.failed > 0) && !active.is_empty() {
                            if let Some(listener) = listener {
                                listener.delivered();
                            }
                        }
                        // Освободился поток — взять следующую переписку.
                        reread = true;
                    }
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                }
            }
            Ok(())
        })?;
        Ok(total)
    }
}

#[uniffi::export]
impl Messenger {
    /// «Повторить» у не ушедшего текста: снова в очередь тем же
    /// сообщением. Затем — [`Messenger::flush_outbox`].
    ///
    /// # Errors
    ///
    /// [`FfiError::InvalidArgument`] — идентификатор не разобран;
    /// [`FfiError::Core`] — запись не удалась.
    pub fn retry_message(&self, message_id: String, now_millis: i64) -> Result<bool, FfiError> {
        let id = parse_message_id(&message_id)?;
        let writer = self.writer()?;
        let requeued = guard(|| writer.retry_message(&id, Timestamp::from_millis(now_millis)))?;
        self.outbox_version
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        Ok(requeued)
    }

    /// Забирает входящие сообщения и возвращает их число.
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — сервер недоступен либо аккаунт не
    /// зарегистрирован.
    pub fn receive_messages(&self, device_id: String, now_millis: i64) -> Result<u32, FfiError> {
        Ok(self
            .receive_messages_report(device_id, now_millis)?
            .accepted)
    }

    /// То же, что [`Messenger::receive_messages`], но с числом всех
    /// конвертов: кнопки бота приходят отдельным конвертом и в число
    /// сообщений не входят. Пришли следом за текстом, отдельным приёмом, —
    /// экран без этого числа не перечитывался, и сообщение бота висело без
    /// кнопки до повторного входа в чат (2026-12-13).
    ///
    /// # Errors
    ///
    /// Как у [`Messenger::receive_messages`].
    pub fn receive_messages_report(
        &self,
        device_id: String,
        now_millis: i64,
    ) -> Result<FfiReceived, FfiError> {
        let now = Timestamp::from_millis(now_millis);
        // Следом — квитанции о доставке и, скорее всего, ответ.
        crate::tor::prepare_send();
        // Очередь сервера — вне замка ядра: через Tor это секунды, и
        // отправка всё это время ждала бы за приёмом.
        let envelopes = crate::perf::time("receive fetch", || {
            guard(|| self.client.fetch_incoming(&device_id, now))
        })?;
        let fetched = envelopes.len();
        // Сообщения — сразу, подтверждение сервера — следом
        // (`flush_acknowledgements`): показ не ждёт сетевого запроса.
        // Обработка входящего — миллисекунды, без сети: раньше фоновой
        // работы, как отправка человека. Пришедшее — сразу на экране.
        let count = {
            let client = self.client_for_send()?;
            crate::perf::time("receive process", || {
                guard(|| client.process_incoming(&device_id, envelopes, now))
            })?
        };
        // Дальше — сетевое и служебное, каждое под замком отдельно: ждущая
        // отправка человека проходит между ними, а не после всех.
        //
        // Отложенное приёмом: имя собеседника и вершина его журнала ключей
        // (сверка — сеть, в окне обслуживания).
        if let Ok(client) = self.client_background() {
            let _yield = gasapp_core::client::YieldAllowed::start();
            let _ = guard(|| client.run_after_receive(now));
        }
        // Основное устройство: история новому своему устройству, если оно
        // уже вошло (этап 4б). Сбой не мешает приёму — повтор в следующий раз.
        if let Ok(client) = self.client_background() {
            let _yield = gasapp_core::client::YieldAllowed::start();
            let _ = guard(|| {
                client
                    .send_pending_history(Timestamp::from_millis(now_millis), &mut rand_core::OsRng)
            });
        }
        // Назначения администратором канала — канал добавляется сам, уже с
        // правом писать. Сеть; только когда назначение пришло.
        if let Ok(client) = self.client_background() {
            let _ = guard(|| client.apply_admin_grants(now));
        }
        // Отложенное после отправки, если платформа не позвала его сама
        // (`run_post_send`): копии своим устройствам не теряются.
        let _ = self.run_post_send(now_millis);

        Ok(FfiReceived {
            accepted: u32::try_from(count).map_err(|_| FfiError::InvalidArgument)?,
            envelopes: u32::try_from(fetched).unwrap_or(u32::MAX),
        })
    }

    /// Приём без доделок — забрать очередь и сохранить пришедшее, с
    /// ожиданием на узле: пустую очередь узел держит до `wait_secs` секунд
    /// (не дольше `MAX_RECEIVE_WAIT_SECS`), пока не придёт конверт.
    ///
    /// ⚡ Зачем. Пока сокета уведомлений нет (через Tor на iOS он не
    /// открылся ни разу за сутки замеров 2026-12-15), новое приходило
    /// только опросом — в списке чатов раз в 30–45 с, пачкой. Ожидание на
    /// узле отдаёт конверт сразу, как он пришёл, одним запросом вместо
    /// многих. И доделки приёма — сверка журнала ключей, история своим
    /// устройствам, назначения в каналах, копии своим — здесь не идут: в
    /// [`Messenger::receive_messages_report`] показ нового ждал их все
    /// (через Tor — секунды, когда сообщение уже лежало в базе).
    /// Вызывающий зовёт [`Messenger::after_receive`] следом, в фоне.
    ///
    /// `wait_secs == 0` — ответить сразу. Прежний узел параметр не знает и
    /// отвечает сразу: вызывающий узнаёт это по быстрому пустому ответу и
    /// не повторяет запрос подряд.
    ///
    /// # Errors
    ///
    /// Как у [`Messenger::receive_messages`].
    pub fn receive_messages_waiting(
        &self,
        device_id: String,
        wait_secs: u32,
        now_millis: i64,
    ) -> Result<FfiReceived, FfiError> {
        let wait = wait_secs.min(MAX_RECEIVE_WAIT_SECS);
        let started = std::time::Instant::now();
        let now = Timestamp::from_millis(now_millis);
        if wait == 0 {
            crate::tor::prepare_send();
        }
        // Вне замка ядра, как и обычный приём: отправка не ждёт ожидания.
        let stage = if wait == 0 {
            "receive fetch"
        } else {
            "receive wait"
        };
        let envelopes = crate::perf::time(stage, || {
            guard(|| self.client.fetch_incoming_waiting(&device_id, wait, now))
        })?;
        let fetched = envelopes.len();
        // Ожидание шло секунды: пришедшее принято сейчас, а не когда ушёл
        // запрос (от этого времени считаются, например, сроки исчезающих).
        let waited = i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX);
        let received_at = Timestamp::from_millis(now_millis.saturating_add(waited));
        let count = {
            let client = self.client_for_send()?;
            crate::perf::time("receive process", || {
                guard(|| client.process_incoming(&device_id, envelopes, received_at))
            })?
        };

        Ok(FfiReceived {
            accepted: u32::try_from(count).map_err(|_| FfiError::InvalidArgument)?,
            envelopes: u32::try_from(fetched).unwrap_or(u32::MAX),
        })
    }

    /// Перечисляет чаты в порядке последней активности.
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — чтение хранилища не удалось.
    pub fn chats(&self) -> Result<Vec<String>, FfiError> {
        let client = self.reader()?;

        let chats = guard(|| client.chats())?;

        Ok(chats.iter().map(ToString::to_string).collect())
    }

    /// Список чатов для экрана одним вызовом: последнее сообщение и
    /// состояние запроса каждого, в порядке `chats`. Без сети.
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — чтение хранилища не удалось.
    pub fn chat_previews(&self) -> Result<Vec<FfiChatPreview>, FfiError> {
        // Истёкшее не попадает ни в превью, ни в порядок чатов.
        self.purge_due();
        let client = self.reader()?;
        let previews = guard(|| client.chat_previews())?;
        Ok(previews
            .into_iter()
            .map(|preview| FfiChatPreview {
                chat_id: preview.chat_id.to_string(),
                last: preview.last.map(FfiMessage::from),
                attachment: preview.attachment.map(FfiAttachmentKind::from),
                request: preview
                    .request
                    .map_or(FfiChatRequest::Settled, FfiChatRequest::from),
            })
            .collect())
    }

    /// Состояние запроса на переписку. Чата ещё нет — обычная переписка.
    ///
    /// # Errors
    ///
    /// [`FfiError::InvalidArgument`] — идентификатор чата не разобран.
    pub fn chat_request(&self, chat_id: String) -> Result<FfiChatRequest, FfiError> {
        let parsed = uuid::Uuid::parse_str(&chat_id).map_err(|_| FfiError::InvalidArgument)?;
        let client = self.reader()?;

        let state = guard(|| client.chat_request(&ChatId::from_uuid(parsed)))?;

        Ok(state.map_or(FfiChatRequest::Settled, FfiChatRequest::from))
    }

    /// Закрепляет сообщение у обоих (`None` — открепить). Сеть.
    ///
    /// # Errors
    ///
    /// [`FfiError::InvalidArgument`] — идентификатор не разобран;
    /// [`FfiError::Core`] — сообщение из другого чата либо нет связи.
    pub fn pin_message(
        &self,
        peer_username: String,
        message_id: Option<String>,
        now_millis: i64,
    ) -> Result<(), FfiError> {
        let target = message_id.as_deref().map(parse_message_id).transpose()?;
        self.prefetch_unlocked(&peer_username, Timestamp::from_millis(now_millis));
        let client = self.client_for_send()?;
        let _yield = gasapp_core::client::YieldAllowed::start();
        guard(|| {
            client.pin_message(
                &peer_username,
                target.as_ref(),
                Timestamp::from_millis(now_millis),
                &mut rand_core::OsRng,
            )
        })
    }

    /// Закреплённое сообщение чата, UUID. Без сети.
    ///
    /// # Errors
    ///
    /// [`FfiError::InvalidArgument`] — чат не разобран.
    pub fn pinned_message(&self, chat_id: String) -> Result<Option<String>, FfiError> {
        let chat = parse_chat(&chat_id)?;
        let client = self.reader()?;
        Ok(guard(|| client.pinned_message(&chat))?.map(|id| id.to_string()))
    }

    /// Чат открыт — его входящие прочитаны. Без сети.
    ///
    /// # Errors
    ///
    /// [`FfiError::InvalidArgument`] — чат не разобран.
    pub fn mark_chat_read(&self, chat_id: String, now_millis: i64) -> Result<(), FfiError> {
        let chat = parse_chat(&chat_id)?;
        let client = self.writer()?;
        guard(|| client.mark_chat_read(&chat, Timestamp::from_millis(now_millis)))
    }

    /// Закрепить чат наверху списка или открепить. Без сети.
    ///
    /// # Errors
    ///
    /// [`FfiError::InvalidArgument`] — чат не разобран.
    pub fn set_chat_pinned(
        &self,
        chat_id: String,
        pinned: bool,
        now_millis: i64,
    ) -> Result<(), FfiError> {
        let chat = parse_chat(&chat_id)?;
        let client = self.writer()?;
        guard(|| client.set_chat_pinned(&chat, pinned, Timestamp::from_millis(now_millis)))
    }

    /// Чат «без звука» — новое в нём не зовёт значком вкладки. Без сети.
    ///
    /// # Errors
    ///
    /// [`FfiError::InvalidArgument`] — чат не разобран.
    pub fn set_chat_muted(&self, chat_id: String, muted: bool) -> Result<(), FfiError> {
        let chat = parse_chat(&chat_id)?;
        let client = self.writer()?;
        guard(|| client.set_chat_muted(&chat, muted))
    }

    /// Закреплённые и «без звука» чаты. Без сети.
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — чтение не удалось.
    pub fn chat_prefs(&self) -> Result<Vec<FfiChatPrefs>, FfiError> {
        let client = self.reader()?;
        Ok(guard(|| client.chat_prefs())?
            .into_iter()
            .map(|prefs| FfiChatPrefs {
                chat_id: prefs.chat_id.to_string(),
                pinned_at: prefs.pinned_at,
                muted: prefs.muted,
            })
            .collect())
    }

    /// Удаляет переписку у себя: собеседник ничего не узнаёт, писать можно
    /// сразу. Без сети.
    ///
    /// # Errors
    ///
    /// [`FfiError::InvalidArgument`] — чат не разобран.
    pub fn clear_chat(&self, chat_id: String, now_millis: i64) -> Result<(), FfiError> {
        let chat = parse_chat(&chat_id)?;
        // Основным клиентом: удаление не должно разойтись с идущим приёмом.
        let client = self.client()?;
        guard(|| client.clear_chat(&chat, Timestamp::from_millis(now_millis)))
    }

    /// Убирает своё неотправленное сообщение — перед повтором отправки
    /// (повтор — новое сообщение того же текста). Без сети.
    ///
    /// # Errors
    ///
    /// [`FfiError::InvalidArgument`] — идентификатор не разобран.
    pub fn discard_failed_message(
        &self,
        message_id: String,
        now_millis: i64,
    ) -> Result<bool, FfiError> {
        let id = parse_message_id(&message_id)?;
        let client = self.writer()?;
        guard(|| client.discard_failed_message(&id, Timestamp::from_millis(now_millis)))
    }

    /// Застрявшие «отправляется» дольше пяти минут — «не отправлено»
    /// (приложение выгрузили посреди отправки). Без сети; при запуске.
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — запись не удалась.
    pub fn fail_stale_sends(&self, now_millis: i64) -> Result<u32, FfiError> {
        let client = self.reader()?;
        let count = guard(|| client.fail_stale_sends(Timestamp::from_millis(now_millis)))?;
        Ok(u32::try_from(count).unwrap_or(u32::MAX))
    }

    /// Непрочитанные входящие по чатам — для значков списка и вкладки.
    /// Без сети.
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — чтение не удалось.
    pub fn chat_unread_counts(&self) -> Result<Vec<FfiChatUnread>, FfiError> {
        let client = self.reader()?;
        Ok(guard(|| client.unread_counts())?
            .into_iter()
            .map(|(chat, count)| FfiChatUnread {
                chat_id: chat.as_uuid().to_string(),
                count,
            })
            .collect())
    }

    /// Принимает запрос на переписку (см. `Client::accept_chat`).
    ///
    /// # Errors
    ///
    /// [`FfiError::InvalidArgument`] — идентификатор чата не разобран.
    pub fn accept_chat(&self, chat_id: String, now_millis: i64) -> Result<(), FfiError> {
        let parsed = uuid::Uuid::parse_str(&chat_id).map_err(|_| FfiError::InvalidArgument)?;
        let client = self.client_for_send()?;
        let _yield = gasapp_core::client::YieldAllowed::start();
        guard(|| {
            client.accept_chat(
                &ChatId::from_uuid(parsed),
                Timestamp::from_millis(now_millis),
                &mut rand_core::OsRng,
            )
        })
    }

    /// 🔐 Отклоняет запрос: переписка удаляется, в ответ не уходит ничего.
    ///
    /// # Errors
    ///
    /// [`FfiError::InvalidArgument`] — идентификатор чата не разобран.
    pub fn decline_chat(&self, chat_id: String, now_millis: i64) -> Result<(), FfiError> {
        let parsed = uuid::Uuid::parse_str(&chat_id).map_err(|_| FfiError::InvalidArgument)?;
        let client = self.client()?;

        guard(|| {
            client.decline_chat(
                &ChatId::from_uuid(parsed),
                Timestamp::from_millis(now_millis),
            )
        })
    }

    /// Блокирует собеседника чата — только на этом устройстве: сервер
    /// о блокировке не знает. Его конверты принимаются и отбрасываются.
    ///
    /// # Errors
    ///
    /// [`FfiError::InvalidArgument`] — идентификатор чата не разобран.
    pub fn block_chat(
        &self,
        chat_id: String,
        username: Option<String>,
        now_millis: i64,
    ) -> Result<(), FfiError> {
        let chat = parse_chat(&chat_id)?;
        let now = Timestamp::from_millis(now_millis);
        {
            let client = self.writer()?;
            guard(|| client.block_chat(&chat, username.as_deref(), now))?;
            // 🔐 «Дошло до телефона» — не заблокированному: свой ключ
            // доступа меняется (`Client::refresh_access_key`).
            let _ = guard(|| client.want_new_access_key());
        }
        self.sync_block(&chat, true, now);
        if let Ok(client) = self.client_background() {
            let _yield = gasapp_core::client::YieldAllowed::start();
            // Не вышло сейчас — выйдет при следующем обслуживании.
            let _ = guard(|| client.refresh_access_key(now, &mut rand_core::OsRng));
        }
        Ok(())
    }

    /// Снимает блокировку.
    ///
    /// # Errors
    ///
    /// [`FfiError::InvalidArgument`] — идентификатор чата не разобран.
    pub fn unblock_chat(&self, chat_id: String) -> Result<(), FfiError> {
        let chat = parse_chat(&chat_id)?;
        {
            let client = self.writer()?;
            guard(|| client.unblock_chat(&chat))?;
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|elapsed| i64::try_from(elapsed.as_millis()).ok())
            .unwrap_or_default();
        self.sync_block(&chat, false, Timestamp::from_millis(now));
        Ok(())
    }

    /// Заблокирован ли собеседник чата.
    ///
    /// # Errors
    ///
    /// [`FfiError::InvalidArgument`] — идентификатор чата не разобран.
    pub fn is_chat_blocked(&self, chat_id: String) -> Result<bool, FfiError> {
        let chat = parse_chat(&chat_id)?;
        let client = self.reader()?;

        guard(|| client.is_chat_blocked(&chat))
    }

    /// Заблокированные — свежие первыми.
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — чтение хранилища не удалось.
    pub fn blocked_chats(&self) -> Result<Vec<FfiBlockedChat>, FfiError> {
        let client = self.reader()?;

        let blocked = guard(|| client.blocked_chats())?;

        Ok(blocked
            .into_iter()
            .map(|entry| FfiBlockedChat {
                chat_id: entry.chat_id.as_uuid().to_string(),
                username: entry.username,
                blocked_at_millis: entry.blocked_at.as_millis(),
            })
            .collect())
    }

    /// Можно ли пожаловаться на собеседника: пришёл ли от него конверт,
    /// сертификат которого докажет жалобу.
    ///
    /// # Errors
    ///
    /// [`FfiError::InvalidArgument`] — идентификатор чата не разобран.
    pub fn can_report_chat(&self, chat_id: String) -> Result<bool, FfiError> {
        let chat = parse_chat(&chat_id)?;
        let client = self.reader()?;

        guard(|| client.can_report_chat(&chat))
    }

    /// 🔐 Жалуется оператору на собеседника чата. Серверу уходит
    /// сертификат отправителя с его конверта — не переписка.
    ///
    /// Возвращает, учтена ли жалоба (повторная — нет).
    ///
    /// # Errors
    ///
    /// * [`FfiError::InvalidArgument`] — идентификатор чата не разобран;
    /// * [`FfiError::Core`] — доказать жалобу нечем
    ///   ([`GasAppError::Uninitialized`]) либо сеть недоступна.
    pub fn report_chat(&self, chat_id: String, now_millis: i64) -> Result<bool, FfiError> {
        let chat = parse_chat(&chat_id)?;
        let client = self.client()?;

        let outcome = guard(|| client.report_chat(&chat, Timestamp::from_millis(now_millis)))?;

        Ok(outcome.recorded)
    }

    /// 🔐 Открытый ключ улик к жалобам, вшитый сборкой (`EVIDENCE_KEY`
    /// в `tools/release.conf`, 64 знака hex). Вызывается сразу после
    /// открытия базы; пусто или `None` — сборка ключа не знает: тогда
    /// телефон верит первому ключу от узла и не принимает подмену.
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — не 32 байта hex.
    pub fn pin_report_evidence_key(&self, key_hex: Option<String>) -> Result<(), FfiError> {
        let client = self.client()?;
        guard(|| client.pin_report_evidence_key(key_hex.as_deref()))
    }

    /// 🔐 Жалоба с причиной и уликами. Улики — сообщения обидчика и
    /// скриншоты (JPEG без метаданных), которые жалобщик решил показать;
    /// они запечатываются здесь ключом оператора, сервер хранит шифр.
    ///
    /// `reason`: 1 спам или мошенничество, 2 незаконное, 3 безопасность
    /// детей, 4 травля или угрозы, 5 другое, 6 выдаёт себя за другого.
    ///
    /// # Errors
    ///
    /// Как у [`Self::report_chat`]; [`FfiError::Core`] — причина вне
    /// 1–6, сообщений больше 10, скриншотов больше 5 или они велики.
    pub fn report_chat_with_evidence(
        &self,
        chat_id: String,
        reason: u8,
        quotes: Vec<FfiReportQuote>,
        images: Vec<Vec<u8>>,
        now_millis: i64,
    ) -> Result<FfiReportOutcome, FfiError> {
        let chat = parse_chat(&chat_id)?;
        let client = self.client()?;
        let evidence = gasapp_protocol::report_evidence::Evidence {
            quotes: quotes
                .into_iter()
                .map(|quote| gasapp_protocol::report_evidence::Quote {
                    sent_at_millis: quote.sent_at_millis,
                    text: quote.text,
                })
                .collect(),
            images,
        };

        let outcome = guard(|| {
            client.report_chat_with_evidence(
                &chat,
                Some(reason),
                &evidence,
                Timestamp::from_millis(now_millis),
                &mut rand_core::OsRng,
            )
        })?;

        Ok(FfiReportOutcome {
            recorded: outcome.recorded,
            evidence_stored: outcome.evidence_stored,
        })
    }

    /// Возвращает сообщения чата.
    ///
    /// # Errors
    ///
    /// [`FfiError::InvalidArgument`] — идентификатор чата не разбирается;
    /// [`FfiError::Core`] — чтение хранилища не удалось.
    pub fn messages(&self, chat_id: String, limit: u32) -> Result<Vec<FfiMessage>, FfiError> {
        let parsed = uuid::Uuid::parse_str(&chat_id).map_err(|_| FfiError::InvalidArgument)?;
        self.purge_due();
        let client = self.reader()?;

        let messages = guard(|| client.messages(&ChatId::from_uuid(parsed), limit))?;

        Ok(messages.into_iter().map(FfiMessage::from).collect())
    }
}

/// Дополнительные операции хранилища.
#[uniffi::export]
impl Messenger {
    /// Когда исчезнет ближайшее сообщение (мс Unix) — чтобы экран
    /// перечитал переписку ровно тогда, а не при следующем событии.
    /// `None` — исчезающих нет. Без сети.
    ///
    /// 🔐 Сама чистка — в базе (`purge_due` перед каждым показом и при
    /// открытии): сообщение с часовым сроком, полученное перед тем, как
    /// телефон убрали на неделю, не переживёт свой срок.
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — чтение не удалось.
    pub fn next_message_expiry(&self) -> Result<Option<i64>, FfiError> {
        let client = self.reader()?;
        Ok(guard(|| client.next_message_expiry())?.map(|at| at.as_millis()))
    }

    /// Чаты, где сообщения исчезают, и срок — для значка таймера в списке
    /// чатов: свой таймер чата либо общий из настроек. Без сети.
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — чтение не удалось.
    pub fn chat_timers(&self) -> Result<Vec<FfiChatTimerEntry>, FfiError> {
        let client = self.reader()?;
        let chats = guard(|| client.chats())?;
        Ok(guard(|| client.chat_timers(&chats))?
            .into_iter()
            .map(|(chat_id, seconds)| FfiChatTimerEntry {
                chat_id: chat_id.to_string(),
                seconds,
            })
            .collect())
    }

    /// Удаляет истёкшие сообщения.
    ///
    /// Перед показом переписки и списка чатов это делается и само
    /// (`purge_due`); здесь — при открытии базы и по просьбе человека.
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — удаление не удалось.
    pub fn purge_expired(&self, now_millis: i64) -> Result<u32, FfiError> {
        let client = self.client_background()?;

        let removed = guard(|| client.purge_expired(Timestamp::from_millis(now_millis)))?;

        u32::try_from(removed).map_err(|_| FfiError::InvalidArgument)
    }

    /// Задаёт таймер исчезающих сообщений чата с собеседником —
    /// у обоих.
    ///
    /// 🔐 Таймер уходит собеседнику под шифрованием, и его телефон
    /// ставит тот же: сообщения исчезают на обоих телефонах. Сначала
    /// отправка, потом своя запись — без сети таймер не меняется ни у
    /// кого. `seconds` равное нулю выключает таймер.
    ///
    /// Возвращает идентификатор чата.
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — отправка или запись не удалась, срок больше года.
    pub fn set_disappearing_timer(
        &self,
        peer_username: String,
        seconds: u32,
        now_millis: i64,
    ) -> Result<String, FfiError> {
        self.prefetch_unlocked(&peer_username, Timestamp::from_millis(now_millis));
        let client = self.client_for_send()?;
        let _yield = gasapp_core::client::YieldAllowed::start();
        guard(|| {
            client.set_shared_disappearing_timer(
                &peer_username,
                // Ноль означает «выключить»: отдельный флаг здесь был бы
                // лишним состоянием, которое можно рассогласовать.
                if seconds == 0 { None } else { Some(seconds) },
                Timestamp::from_millis(now_millis),
                &mut rand_core::OsRng,
            )
        })
        .map(|chat| chat.as_uuid().to_string())
    }

    /// Общий таймер исчезающих сообщений для всех чатов, секунды; 0 —
    /// выключен. Без сети.
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — чтение не удалось.
    pub fn default_disappearing_timer(&self) -> Result<u32, FfiError> {
        let client = self.reader()?;
        guard(|| client.default_disappearing_timer()).map(|seconds| seconds.unwrap_or(0))
    }

    /// Меняет общий таймер (0 — выключить). Чаты со своей настройкой не
    /// меняются; собеседники остальных узнают срок с ближайшим сообщением.
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — срок больше года либо запись не удалась.
    pub fn set_default_disappearing_timer(&self, seconds: u32) -> Result<(), FfiError> {
        let client = self.writer()?;
        guard(|| client.set_default_disappearing_timer((seconds > 0).then_some(seconds)))
    }

    /// Таймер чата: действующий срок (0 — не исчезают) и следует ли чат
    /// общему таймеру. Без сети.
    ///
    /// # Errors
    ///
    /// [`FfiError::InvalidArgument`] — чат не разобран.
    pub fn chat_disappearing_timer(&self, chat_id: String) -> Result<FfiChatTimer, FfiError> {
        let chat = parse_chat(&chat_id)?;
        let client = self.reader()?;
        guard(|| client.chat_disappearing_timer(&chat)).map(|timer| FfiChatTimer {
            seconds: timer.seconds.unwrap_or(0),
            follows_default: timer.follows_default,
        })
    }

    /// Чат снова следует общему таймеру. Сетевой вызов: собеседник узнаёт
    /// срок сразу.
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — отправка не удалась.
    pub fn follow_default_disappearing_timer(
        &self,
        peer_username: String,
        now_millis: i64,
    ) -> Result<String, FfiError> {
        let client = self.client()?;
        guard(|| {
            client.follow_default_disappearing_timer(
                &peer_username,
                Timestamp::from_millis(now_millis),
                &mut rand_core::OsRng,
            )
        })
        .map(|chat| chat.as_uuid().to_string())
    }
}

/// Контакты и поиск.
#[uniffi::export]
impl Messenger {
    /// Нажали `@имя` в приложении или нашли по @имени на экране «Новый
    /// чат» (человека или бота): контакт, чат и отправка — сразу (см.
    /// `Client::add_contact_by_mention`). Сетевой вызов.
    ///
    /// # Errors
    ///
    /// [`FfiError::InvalidArgument`] — не имя; [`FfiError::Core`] — имени
    /// нет или нет связи; [`FfiError::IdentityChanged`] — сервер называет
    /// другой ключ.
    pub fn add_contact_by_mention(
        &self,
        username: String,
        now_millis: i64,
    ) -> Result<FfiContact, FfiError> {
        let client = self.client()?;
        let contact =
            guard(|| client.add_contact_by_mention(&username, Timestamp::from_millis(now_millis)))?;
        Ok(contact_to_ffi(&contact))
    }

    /// Добавляет контакт по ссылке или QR без сети — чат открывается
    /// сразу; затем — [`Messenger::add_contact_from_link`] в фоне: сверка
    /// имени с сервером. Без сетевого замка: не ждёт идущего приёма.
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — ссылка не разбирается или своя.
    pub fn add_contact_from_link_local(
        &self,
        uri: String,
        now_millis: i64,
    ) -> Result<FfiContact, FfiError> {
        let client = self.writer()?;
        let contact =
            guard(|| client.add_contact_from_link_local(&uri, Timestamp::from_millis(now_millis)))?;
        Ok(contact_to_ffi(&contact))
    }

    /// Добавляет контакт по ссылке `gasapp://contact/...`.
    ///
    /// # 🔐 Про доверие к ссылке
    ///
    /// Ссылка не подписана и подписана быть не может — ключ как раз
    /// и передаётся. Если в ней есть имя, ядро сверяет его с тем,
    /// что зарегистрировано на сервере, и отказывает при расхождении.
    /// Это не делает сервер доверенным: ключ пришёл со ссылки, то есть
    /// из канала, которого сервер не видел.
    ///
    /// Приложение обязано показать пользователю, кого добавляет,
    /// **до** добавления.
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — ссылка не разбирается, имя принадлежит
    /// другому ключу, контакт уже известен с другим ключом либо
    /// проверка через сервер не удалась.
    pub fn add_contact_from_link(
        &self,
        uri: String,
        now_millis: i64,
    ) -> Result<FfiContact, FfiError> {
        let client = self.client()?;

        let contact =
            guard(|| client.add_contact_from_link(&uri, Timestamp::from_millis(now_millis)))?;

        Ok(contact_to_ffi(&contact))
    }

    /// Safety number с контактом.
    ///
    /// 🔴 Прежде экран сверки считал цифры по двум **случайным** ключам
    /// (`generate_identity_public_key` дважды). Настоящих ключей
    /// в расчёте не было, и совпасть у собеседников цифры не могли.
    ///
    /// ⚠️ Контакт задаётся счётом, а не именем. Имя неоднозначно:
    /// после смены ключа под одним именем живут две записи, и поиск
    /// по имени мог бы показать цифры **прежнего** ключа — ровно
    /// в тот момент, когда сверка нужнее всего.
    ///
    /// # Errors
    ///
    /// [`FfiError::InvalidArgument`] — счёт не разбирается;
    /// [`FfiError::Core`] — такого контакта нет либо свои ключи
    /// не прочитались.
    pub fn safety_number_with(&self, account_id: String) -> Result<String, FfiError> {
        let account = parse_account_id(&account_id)?;
        let local = {
            let client = self.reader()?;
            guard(|| client.safety_number(&account))
        };
        // Половина ключа собеседника ещё не известна — спросить сервер
        // (иначе экран сверки был пустым).
        if matches!(local, Err(FfiError::Core(GasAppError::Uninitialized))) {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .ok()
                .and_then(|elapsed| i64::try_from(elapsed.as_millis()).ok())
                .unwrap_or_default();
            // Вне замка ядра: discovery и запись половины ключа собеседника
            // сессий не касаются, а через Tor запрос не ждёт за приёмом.
            return match guard(|| {
                self.client
                    .safety_number_fetching(&account, Timestamp::from_millis(now))
            }) {
                // 🔴 Прежде и то, и другое приходило экрану одним
                // `Core`, и он говорил про «перебой сети Tor»: человеку
                // предлагали повторить там, где повтор не помогал
                // никогда (у собеседника приложение старше
                // пост-квантовой половины).
                Err(FfiError::Core(GasAppError::Uninitialized)) => Err(FfiError::PeerOutdated),
                Err(FfiError::Core(GasAppError::Network)) => Err(FfiError::Network),
                other => other,
            };
        }
        local
    }

    /// Отмечает контакт сверенным или снимает отметку.
    ///
    /// 🔴 Прежде кнопка «Отметить сверенным» закрывала экран, и только.
    /// Отметку в продукте не ставил никто.
    ///
    /// # Errors
    ///
    /// [`FfiError::InvalidArgument`] — счёт не разбирается;
    /// [`FfiError::Core`] — такого контакта нет либо запись не удалась.
    pub fn set_contact_verified(
        &self,
        account_id: String,
        verified: bool,
        now_millis: i64,
    ) -> Result<(), FfiError> {
        let account = parse_account_id(&account_id)?;
        let client = self.client()?;

        guard(|| {
            client.set_contact_verified(&account, verified, Timestamp::from_millis(now_millis))
        })
    }

    /// Находит собеседника по имени и записывает контактом — без отправки.
    ///
    /// Контакт, найденный так, **не подтверждён**: его ключ назвал сервер.
    /// Интерфейс сразу ведёт к сверке safety number.
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — имя не найдено или сеть недоступна;
    /// [`FfiError::IdentityChanged`] — сервер называет для имени другой ключ.
    pub fn discover_contact(
        &self,
        username: String,
        now_millis: i64,
    ) -> Result<FfiContact, FfiError> {
        let client = self.client()?;

        guard(|| client.discover_contact(&username, Timestamp::from_millis(now_millis)))
            .map(|contact| contact_to_ffi(&contact))
    }

    /// Возвращает ссылку на собственный профиль.
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — свои ключи не читаются либо имя не подходит
    /// для ссылки.
    pub fn own_contact_link(&self) -> Result<String, FfiError> {
        let client = self.reader()?;

        guard(|| client.own_contact_link())
    }

    /// Читает булеву настройку приложения.
    ///
    /// 🔐 Умолчание указывает приложение: оно разное у разных
    /// настроек, и общий ответ означал бы, что какая-то из них
    /// защищает не так, как задумано.
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — чтение хранилища не удалось.
    ///
    /// ⚠️ Параметр — `fallback`, а не `default`: имя переходит в
    /// заголовок C для Swift, а `default` в C — ключевое слово, и модуль
    /// gasappFFI не собирался (найдено сборкой слоя iOS на Linux).
    pub fn setting_bool(&self, key: String, fallback: bool) -> Result<bool, FfiError> {
        let client = self.reader()?;

        guard(|| client.setting_bool(&key, fallback))
    }

    /// Записывает булеву настройку приложения.
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — запись не удалась.
    pub fn set_setting_bool(&self, key: String, enabled: bool) -> Result<(), FfiError> {
        let client = self.writer()?;

        guard(|| client.set_setting_bool(&key, enabled))
    }

    /// Читает числовую настройку приложения.
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — чтение хранилища не удалось.
    pub fn setting_int(&self, key: String, fallback: i64) -> Result<i64, FfiError> {
        let client = self.reader()?;

        guard(|| client.setting_int(&key, fallback))
    }

    /// Записывает числовую настройку приложения.
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — запись не удалась.
    pub fn set_setting_int(&self, key: String, value: i64) -> Result<(), FfiError> {
        let client = self.writer()?;

        guard(|| client.set_setting_int(&key, value))
    }

    /// Возвращает идентификатор этого устройства.
    ///
    /// [`None`] означает, что регистрация ещё не проходила.
    ///
    /// Нужен приложению для приёма сообщений и работы с вложениями:
    /// обе ручки адресуются по устройству. Читается из хранилища,
    /// а не держится в памяти приложения: после перезапуска память
    /// пуста, и очередь сообщений осталась бы незабранной.
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — чтение хранилища не удалось.
    pub fn own_device_id(&self) -> Result<Option<String>, FfiError> {
        let client = self.reader()?;

        guard(|| client.own_device_id())
    }

    /// Перешифровывает базу новым ключом.
    ///
    /// Нужен ровно для одного: перевести базу, созданную схемой
    /// «ключ из одного PIN», на ключ, связанный с аппаратным
    /// хранилищем ([`crate::derive_storage_key_bound`], находка P-5 раздела
    /// 23.6). Выбросить старую базу значило бы стереть переписку при
    /// обновлении приложения.
    ///
    /// 🔐 Вызывается на **открытой** базе: перешифровать можно только
    /// то, что удалось расшифровать. Отсюда и порядок на платформе —
    /// открыть старым ключом, затем сменить.
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — ключ не 32 байта либо смена не удалась.
    pub fn rekey_storage(&self, new_key: Vec<u8>) -> Result<(), FfiError> {
        let key: [u8; 32] = new_key
            .as_slice()
            .try_into()
            .map_err(|_| FfiError::InvalidArgument)?;
        let client = self.client()?;
        // Чтения ждут, пока идёт перешифровка: на полпути страницы базы
        // уже под новым ключом, и читающее соединение со старым ключом
        // видело бы мусор.
        let mut reader = self.reader.lock().map_err(|_| FfiError::Panic)?;
        let mut writer = self.writer.lock().map_err(|_| FfiError::Panic)?;

        guard(|| client.rekey_storage(&new_key))?;

        // 🔐 Читающее соединение открыто прежним ключом и после смены
        // не читает ничего: до перезапуска приложения списки чатов и
        // контактов были пусты, будто переписка пропала (найдено при
        // переходе на схему ключа v3, 2026-09-30).
        // Оба соединения — до подмены: не открылось одно — прежние
        // остаются вместе, а не наполовину.
        let reading = guard(|| Storage::new(&self.database_path, &key))?;
        let writing = guard(|| Storage::new(&self.database_path, &key))?;
        *reader = Client::new(Offline, reading);
        *writer = Client::new(Offline, writing);

        Ok(())
    }

    /// 🔐 Пополняет одноразовые предключи и ротирует подписанный.
    ///
    /// Одноразовый предключ расходуется при каждом первом контакте:
    /// сервер отдаёт его тому, кто начинает переписку, и вычёркивает.
    /// Без пополнения пул кончается, и каждая новая переписка
    /// заводится **без** одноразового ключа — теряя и классическую,
    /// и пост-квантовую половину вклада в forward secrecy. Сервер
    /// при этом отвечает успехом, и никто ничего не замечает.
    ///
    /// ⚠️ Вызывать после открытия хранилища и после приёма
    /// сообщений. Когда делать нечего, вызов ограничивается одним
    /// запросом остатка и в сеть за публикацией не ходит.
    ///
    /// Возвращает, сколько ключей добавлено и сколько осталось
    /// на сервере, — это показывает центр безопасности.
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — аккаунт не зарегистрирован либо
    /// публикация не удалась. Секреты в последнем случае
    /// не сохраняются: иначе клиент считал бы опубликованным то,
    /// чего сервер не видел.
    pub fn maintain_prekeys(&self, now_millis: i64) -> Result<FfiPreKeyMaintenance, FfiError> {
        // Остаток на сервере — вне замка ядра: только чтение, а через Tor
        // это секунды, которые иначе ждало бы первое сообщение после входа.
        //
        // При входе сеть часто ещё не готова (Tor строит цепочки, первое
        // соединение после фона): тогда — подождать и спросить снова, тоже
        // вне замка. Прежде сбой передавался ядру как «не знаю», и ядро
        // спрашивало само — уже под замком, а с ответом «0» выпускало весь
        // пул заново: замок держался по 4 с, и отправки после входа ждали.
        let started = std::time::Instant::now();
        let mut attempt = 0_usize;
        let (now, on_server) = loop {
            let elapsed = i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX);
            let now = gasapp_types::Timestamp::from_millis(now_millis.saturating_add(elapsed));
            match guard(|| self.client.one_time_prekeys_on_server_throttled(now)) {
                Ok(count) => break (now, count),
                Err(FfiError::Core(gasapp_types::GasAppError::Network))
                    if attempt < PREKEY_COUNT_RETRIES.len() =>
                {
                    if let Some(pause) = PREKEY_COUNT_RETRIES.get(attempt) {
                        std::thread::sleep(*pause);
                    }
                    attempt = attempt.saturating_add(1);
                }
                // Сети так и нет — обслуживание в следующий раз, а не под
                // замком вслепую.
                Err(error) => return Err(error),
            }
        };
        let client = self.client_background()?;

        // Все запросы здесь — в окне обслуживания (предключи, сертификат,
        // журнал ключей): на их круг замок ядра отпускается, и сообщение,
        // написанное в эти секунды, уходит сразу, а не ждёт их. 🔴 Публикация
        // предключей прежде держала замок весь запрос: в замерах 2026-12-29 —
        // до 1,9 с сразу после входа, и столько же ждала отправка.
        let _allowed = gasapp_core::client::YieldAllowed::start();
        let report =
            guard(|| client.maintain_prekeys_with(now, Some(on_server), &mut rand_core::OsRng))?;
        // Сертификат отправителя — заранее, а не посреди отправки. Сбой не
        // страшен: отправка обновит сама.
        let _ = guard(|| client.refresh_certificate_early(now));

        // 🔐 Журнал ключей: своё имя проверяется тем же проходом
        // обслуживания — не чаще раза в полчаса. Сбой проверки не мешает
        // обслуживанию: журнал может быть недоступен, а найденная подмена
        // уже записана событием безопасности внутри проверки.
        let due = self
            .kt_self_checked_at
            .lock()
            .map(|at| {
                at.is_none_or(|at| now_millis.saturating_sub(at) >= KT_SELF_CHECK_INTERVAL_MILLIS)
            })
            .unwrap_or(true);
        if due && guard(|| client.kt_check_self(now)).is_ok() {
            if let Ok(mut at) = self.kt_self_checked_at.lock() {
                *at = Some(now_millis);
            }
        }

        // Пост-квантовые половины контактов, у которых её ещё нет, —
        // заранее: экран сверки показывает код без сети (прежде он
        // спрашивал сервер при открытии и при сбое Tor не показывал
        // ничего). Несколько за проход: каждая — круг через Tor.
        let _ = guard(|| {
            client
                .fill_missing_contact_pq(now, PQ_FILL_PER_MAINTENANCE)
                .map(|_| ())
        });

        Ok(FfiPreKeyMaintenance {
            rotated_signed: report.rotated_signed,
            added_one_time: report.added_one_time,
            remaining_one_time: report.remaining_one_time,
        })
    }

    /// 🔐 Собирает выгрузку данных пользователя (MASVS PRIVACY-3.1).
    ///
    /// Возвращает JSON: имя аккаунта, контакты, переписка и настройки.
    ///
    /// # ⚠️ Ключей в выгрузке нет
    ///
    /// Ни приватного identity-ключа, ни состояния ратчета, ни ключа
    /// восстановления. Выгрузка — файл, который человек кладёт
    /// в облако и забывает в загрузках; ключ в нём означал бы, что
    /// всю защиту переписки обходит один этот файл.
    ///
    /// Восстановиться из выгрузки поэтому нельзя: для этого есть
    /// [`Messenger::create_backup`], и она зашифрована.
    ///
    /// # ⚠️ Файл не зашифрован
    ///
    /// Иначе он не переносим. Интерфейс обязан сказать это **до**
    /// того, как человек выберет, куда сохранять: получивший файл
    /// получил всю переписку.
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — аккаунта нет либо чтение не удалось.
    pub fn export_data(&self, now_millis: i64) -> Result<String, FfiError> {
        let client = self.client()?;

        guard(|| client.export_data(gasapp_types::Timestamp::from_millis(now_millis)))
    }

    /// 🔐 Удаляет аккаунт на сервере (MASVS PRIVACY-3.2).
    ///
    /// # Что делает и чего не делает
    ///
    /// Делает один подписанный запрос и возвращает то, что сервер
    /// сообщил об удалённом. **Локальные данные остаются**: файл базы,
    /// аппаратный секрет и настройки убирает платформа — ядро не знает
    /// ни пути к файлу, ни имени ключа в хранилище устройства.
    ///
    /// ⚠️ Порядок на платформе обязателен именно такой: сначала этот
    /// вызов, и только по его успеху — стирание локального. Наоборот —
    /// и при обрыве сети человек остался бы без переписки, но с живым
    /// аккаунтом на сервере, а повторить удаление стало бы нечем:
    /// подпись требует ключа, который только что стёрли.
    ///
    /// ⚠️ Уносит все устройства аккаунта. Это удаление аккаунта,
    /// а не выход с одного телефона.
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — аккаунт не зарегистрирован, сервер не принял
    /// подпись (в том числе если аккаунт уже удалён) либо не удалось
    /// соединиться. В последнем случае аккаунт цел и попытку можно
    /// повторить.
    pub fn delete_account(&self, now_millis: i64) -> Result<FfiAccountDeletion, FfiError> {
        let client = self.client()?;

        let report =
            guard(|| client.delete_account(gasapp_types::Timestamp::from_millis(now_millis)))?;

        Ok(FfiAccountDeletion {
            devices: report.devices,
            envelopes: report.envelopes,
            attachments: report.attachments,
        })
    }

    /// Конверты, присланные сервером по сокету (доставка без запроса за
    /// очередью). `more` — на сервере ждёт ещё: забрать `receive_messages`.
    /// Подтверждение — `flush_acknowledgements`, следом.
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — формат не тот либо сбой обработки.
    pub fn receive_pushed(
        &self,
        device_id: String,
        json: String,
        now_millis: i64,
    ) -> Result<FfiPushed, FfiError> {
        // Следом — квитанции о доставке и, скорее всего, ответ.
        crate::tor::prepare_send();
        // Как обработка очереди (`receive_messages`): раньше фоновой работы.
        let client = self.client_for_send()?;
        let pushed =
            guard(|| client.process_pushed(&device_id, &json, Timestamp::from_millis(now_millis)))?;
        Ok(FfiPushed {
            accepted: u32::try_from(pushed.accepted).unwrap_or(u32::MAX),
            envelopes: u32::try_from(pushed.envelopes).unwrap_or(u32::MAX),
            more: pushed.more,
            socket_acks: pushed.socket_acks,
        })
    }

    /// Отложенные подтверждения приёма — кадром для сокета, если узел их так
    /// принимает ([`FfiPushed::socket_acks`]): по открытому сокету, без
    /// запроса — через Tor это круг, и две галочки собеседнику уходят на
    /// него раньше. `None` — подтверждать нечего. Без сети, вне замка ядра.
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — замок отравлен.
    pub fn take_socket_acks(&self) -> Result<Option<FfiSocketAcks>, FfiError> {
        let ids = guard(|| self.client.take_acknowledgements())?;
        if ids.is_empty() {
            return Ok(None);
        }
        let frame = gasapp_core::client::socket_ack_frame(&ids);
        Ok(Some(FfiSocketAcks { frame, ids }))
    }

    /// Возвращает подтверждения, кадр с которыми не ушёл: уйдут запросом
    /// ([`Messenger::flush_acknowledgements`]). Без сети.
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — замок отравлен.
    pub fn return_socket_acks(&self, ids: Vec<String>) -> Result<(), FfiError> {
        guard(|| self.client.return_acknowledgements(ids))
    }

    /// Сетевые доделки после приёма по сокету — то, что
    /// [`Messenger::receive_messages`] делает сам: история новому своему
    /// устройству, назначения администратором канала, отложенное после
    /// отправки. Платформа зовёт в фоне, когда новое уже показано. Каждый
    /// шаг идёт в сеть, только если ему есть что делать.
    ///
    /// `true` — сверено имя нового собеседника: экраны перечитать.
    ///
    /// # Errors
    ///
    /// [`FfiError::Panic`] — замок ядра отравлен.
    pub fn after_receive(&self, now_millis: i64) -> Result<bool, FfiError> {
        let now = Timestamp::from_millis(now_millis);
        let client = self.client_background()?;
        let _yield = gasapp_core::client::YieldAllowed::start();
        let named = guard(|| client.run_after_receive(now)).unwrap_or(false);
        let _ = guard(|| client.send_pending_history(now, &mut rand_core::OsRng));
        let _ = guard(|| client.apply_admin_grants(now));
        let _ = guard(|| client.run_post_send(now, &mut rand_core::OsRng));
        Ok(named)
    }

    /// Отправляет отложенные подтверждения приёма (после
    /// [`Messenger::receive_messages`], когда новое уже показано). Сбой не
    /// страшен: они уйдут со следующим приёмом.
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — сервер недоступен.
    pub fn flush_acknowledgements(
        &self,
        device_id: String,
        now_millis: i64,
    ) -> Result<(), FfiError> {
        // Вне замка ядра: сетевой запрос над своим списком подтверждений.
        guard(|| {
            self.client
                .flush_acknowledgements(&device_id, Timestamp::from_millis(now_millis))
        })
    }

    /// Своё фото профиля. Без сети.
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — чтение не удалось.
    pub fn own_profile_photo(&self) -> Result<Option<Vec<u8>>, FfiError> {
        let client = self.reader()?;
        guard(|| client.own_profile_photo())
    }

    /// Ставит своё фото профиля (`None` — снимает). Без сети: собеседники
    /// получат его перед следующим сообщением, а сразу — через
    /// `profile_photo_targets` и `share_profile_photo_with`.
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — картинка больше 96 КБ либо запись не удалась.
    pub fn set_profile_photo(
        &self,
        image: Option<Vec<u8>>,
        now_millis: i64,
    ) -> Result<(), FfiError> {
        let client = self.client()?;
        guard(|| client.set_profile_photo(image.as_deref(), Timestamp::from_millis(now_millis)))
    }

    /// Версии фото собеседников по чатам, без самих фото. Без сети.
    ///
    /// ⚡ Экран спрашивает их на каждое новое сообщение и берёт
    /// ([`Self::chat_photo`]) только сменившееся. Прежде читались все фото
    /// подряд — мегабайты расшифровки, чтобы узнать, что ничего не
    /// изменилось, — под тем же замком, что и показ самого сообщения.
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — чтение не удалось.
    pub fn chat_photo_versions(&self) -> Result<Vec<FfiChatPhotoVersion>, FfiError> {
        let client = self.reader()?;
        Ok(guard(|| client.profile_photo_versions())?
            .into_iter()
            .map(|(chat, version)| FfiChatPhotoVersion {
                chat_id: chat.to_string(),
                version,
            })
            .collect())
    }

    /// Фото одного собеседника; `None` — его нет. Без сети.
    ///
    /// # Errors
    ///
    /// [`FfiError::InvalidArgument`] — идентификатор чата не разобран;
    /// [`FfiError::Core`] — чтение не удалось.
    pub fn chat_photo(&self, chat_id: String) -> Result<Option<Vec<u8>>, FfiError> {
        let chat = uuid::Uuid::parse_str(&chat_id).map_err(|_| FfiError::InvalidArgument)?;
        let client = self.reader()?;
        guard(|| client.profile_photo(&ChatId::from_uuid(chat)))
    }

    /// Собеседники, которым своё фото ещё не ушло. Без сети.
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — чтение не удалось.
    pub fn profile_photo_targets(&self) -> Result<Vec<String>, FfiError> {
        let client = self.reader()?;
        guard(|| client.profile_photo_targets())
    }

    /// Своё фото — одному собеседнику. Сеть; платформа зовёт по одному
    /// на каждого из `profile_photo_targets`, в фоне.
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — такого собеседника нет.
    pub fn share_profile_photo_with(
        &self,
        peer_username: String,
        now_millis: i64,
    ) -> Result<(), FfiError> {
        let client = self.client_background()?;
        let _yield = gasapp_core::client::YieldAllowed::start();
        guard(|| {
            client.share_profile_photo_with(
                &peer_username,
                Timestamp::from_millis(now_millis),
                &mut rand_core::OsRng,
            )
        })
    }

    /// Собеседники, чьи телефоны ещё не подтвердили наши сообщения (одна
    /// галочка), — где сообщение свежее, тот первым. Без сети: платформа
    /// зовёт после отправки и при возврате на экран, а по каждому —
    /// [`Messenger::await_reached`].
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — чтение не удалось.
    pub fn reach_peers(&self, now_millis: i64) -> Result<Vec<String>, FfiError> {
        let client = self.reader()?;
        guard(|| client.reach_peers(Timestamp::from_millis(now_millis)))
    }

    /// Дошли ли сообщения до телефона собеседника: он мог забрать их по
    /// пушу, не открывая приложения, — тогда вторая галочка ставится
    /// сейчас, а не когда он войдёт. Узел держит вопрос до `wait_secs`
    /// секунд, пока не дошло ни одно. Сеть, без замка ядра.
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — сервер недоступен либо такого вопроса ещё не
    /// знает: спросить позже.
    pub fn await_reached(
        &self,
        peer_username: String,
        wait_secs: u32,
        now_millis: i64,
    ) -> Result<FfiReach, FfiError> {
        let wait = wait_secs.min(MAX_RECEIVE_WAIT_SECS);
        let reach = guard(|| {
            self.client
                .await_reached(&peer_username, wait, Timestamp::from_millis(now_millis))
        })?;
        // ⚡ То, что чувствует человек: сколько прошло от сервера до телефона
        // собеседника. Только свежие — телефон, лежавший выключенным,
        // скорости не говорит.
        let clock = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|elapsed| i64::try_from(elapsed.as_millis()).ok())
            .unwrap_or(now_millis);
        for sent in &reach.sent_at {
            let took = clock.saturating_sub(sent.as_millis());
            if let Ok(took) = u64::try_from(took) {
                if took < 10 * 60 * 1000 {
                    crate::perf::record(
                        "send sent → on their phone",
                        std::time::Duration::from_millis(took),
                    );
                }
            }
        }
        Ok(FfiReach {
            delivered: u32::try_from(reach.delivered).unwrap_or(u32::MAX),
            waiting: u32::try_from(reach.waiting).unwrap_or(u32::MAX),
        })
    }

    /// Квитанции доставки за принятое (две галочки у собеседника). Сеть;
    /// платформа зовёт в фоне после приёма.
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — чтение не удалось.
    pub fn send_delivery_receipts(&self, now_millis: i64) -> Result<u32, FfiError> {
        // Discovery — вне замка ядра: сообщение, которое человек сейчас
        // отправляет, не ждёт за сетевыми запросами квитанций.
        let now = Timestamp::from_millis(now_millis);
        // Сначала — отложенное приёмом: имя нового собеседника, без
        // которого квитанцию ему не отправить. Его discovery квитанция
        // берёт из кеша, второго круга нет.
        if let Ok(client) = self.client_background() {
            let _yield = gasapp_core::client::YieldAllowed::start();
            let _ = guard(|| client.run_after_receive(now));
        }
        if let Ok(peers) = self.client.delivery_receipt_peers() {
            for peer in peers {
                let _ = guard(|| self.client.warm_receipt_discovery(&peer, now));
            }
        }
        let client = self.client_background()?;
        let _yield = gasapp_core::client::YieldAllowed::start();
        guard(|| {
            client.send_delivery_receipts(Timestamp::from_millis(now_millis), &mut rand_core::OsRng)
        })
    }

    /// Заранее — discovery собеседника для следующей отправки (чат открыт,
    /// человек печатает): отправка — один сетевой запрос вместо двух.
    /// Сетевой вызов; сбой не страшен — отправка спросит сама.
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — сервер недоступен.
    pub fn prefetch_discovery(
        &self,
        peer_username: String,
        now_millis: i64,
    ) -> Result<(), FfiError> {
        // Человек набирает текст: к отправке потоки Tor будут открыты.
        crate::tor::prepare_send();
        // Такой же уже в пути (печатают, пришло сообщение, открыли чат —
        // всё сразу): второй не нужен, отправка дождётся этого
        // (`ensure_discovery`).
        if self.client.prefetch_in_flight(&peer_username) {
            return Ok(());
        }
        // Вне замка ядра: сетевой запрос, состояния сессий не касается.
        guard(|| {
            self.client
                .prefetch_discovery(&peer_username, Timestamp::from_millis(now_millis))
        })
    }

    /// Заголовки подписи для рукопожатия сокета уведомлений.
    ///
    /// Возвращает пары «имя заголовка — значение», которые платформа
    /// обязана добавить в запрос апгрейда `GET /v1/ws/{device_id}`.
    ///
    /// 🔐 Подпись привязана к пути и к времени: воспользоваться ею
    /// для другого запроса нельзя. Приватный ключ остаётся в ядре.
    ///
    /// Понадобилось потому, что сокет ведёт платформа: рукопожатие
    /// WebSocket на Android собрано руками поверх сырого сокета,
    /// и поставить заголовок изнутри ядра неоткуда.
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — аккаунт не зарегистрирован либо подпись
    /// не построилась.
    pub fn socket_auth_headers(
        &self,
        device_id: String,
        now_millis: i64,
    ) -> Result<Vec<FfiHeader>, FfiError> {
        // Только чтение ключа и подпись: читающим соединением, не дожидаясь
        // замка ядра — переподключение сокета не ждёт отправку через Tor.
        let client = self.reader()?;

        let headers = guard(|| {
            client.socket_auth_headers(&device_id, gasapp_types::Timestamp::from_millis(now_millis))
        })?;

        Ok(headers
            .into_iter()
            .map(|(name, value)| FfiHeader { name, value })
            .collect())
    }

    /// Возвращает собственное имя пользователя.
    ///
    /// [`None`] означает, что регистрация ещё не прошла.
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — чтение хранилища не удалось.
    pub fn own_username(&self) -> Result<Option<String>, FfiError> {
        let client = self.reader()?;

        guard(|| client.own_username())
    }

    /// Перечисляет контакты, недавно добавленные первыми.
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — чтение хранилища не удалось.
    pub fn contacts(&self) -> Result<Vec<FfiContact>, FfiError> {
        let client = self.reader()?;

        let contacts = guard(|| client.contacts())?;

        Ok(contacts.iter().map(contact_to_ffi).collect())
    }

    /// Ищет по расшифрованной переписке.
    ///
    /// 🔐 Поиск идёт по самим сообщениям, а не по отдельному индексу:
    /// индекс был бы второй копией переписки, которую тоже пришлось бы
    /// стирать при удалении, — и о которой легко забыть.
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — чтение хранилища не удалось.
    pub fn search(&self, query: String, limit: u32) -> Result<Vec<FfiSearchHit>, FfiError> {
        let client = self.reader()?;

        let hits = guard(|| client.search(&query, limit))?;

        Ok(hits
            .into_iter()
            .map(|hit| FfiSearchHit {
                chat_id: hit.chat_id.to_string(),
                message: FfiMessage::from(hit.message),
            })
            .collect())
    }
}

/// Действия над сообщениями.
#[uniffi::export]
impl Messenger {
    /// Отправляет реакцию на сообщение.
    ///
    /// # Errors
    ///
    /// [`FfiError::InvalidArgument`] — идентификатор сообщения
    /// не разбирается;
    /// [`FfiError::Core`] — отправка не удалась.
    pub fn send_reaction(
        &self,
        peer_username: String,
        target_message_id: String,
        emoji: String,
        now_millis: i64,
    ) -> Result<(), FfiError> {
        let target = parse_message_id(&target_message_id)?;
        self.prefetch_unlocked(&peer_username, Timestamp::from_millis(now_millis));
        let client = self.client_for_send()?;
        let _yield = gasapp_core::client::YieldAllowed::start();

        guard(|| {
            client.send_reaction(
                &peer_username,
                &target,
                &emoji,
                Timestamp::from_millis(now_millis),
                &mut rand_core::OsRng,
            )
        })
    }

    /// Правит ранее отправленное сообщение.
    ///
    /// 🔐 Правка не скрывает исходный текст: получатель уже видел его.
    /// Интерфейс обязан помечать правленые сообщения, иначе отправитель
    /// мог бы переписать разговор задним числом.
    ///
    /// # Errors
    ///
    /// [`FfiError::InvalidArgument`] — идентификатор сообщения
    /// не разбирается;
    /// [`FfiError::Core`] — отправка не удалась.
    pub fn edit_message(
        &self,
        peer_username: String,
        target_message_id: String,
        text: String,
        now_millis: i64,
    ) -> Result<(), FfiError> {
        let target = parse_message_id(&target_message_id)?;
        self.prefetch_unlocked(&peer_username, Timestamp::from_millis(now_millis));
        let client = self.client_for_send()?;
        let _yield = gasapp_core::client::YieldAllowed::start();

        guard(|| {
            client.edit_message(
                &peer_username,
                &target,
                &text,
                Timestamp::from_millis(now_millis),
                &mut rand_core::OsRng,
            )
        })
    }

    /// Удаляет сообщение у обеих сторон.
    ///
    /// 🔐 Своё удаляется сразу, не дожидаясь сети: если связи нет,
    /// пользователь всё равно должен перестать видеть сообщение
    /// у себя. Удаление у собеседника — просьба, а не гарантия: он уже
    /// видел текст и мог его запомнить.
    ///
    /// # Errors
    ///
    /// [`FfiError::InvalidArgument`] — идентификатор сообщения
    /// не разбирается;
    /// [`FfiError::Core`] — отправка не удалась.
    pub fn delete_for_everyone(
        &self,
        peer_username: String,
        target_message_id: String,
        now_millis: i64,
    ) -> Result<(), FfiError> {
        let target = parse_message_id(&target_message_id)?;
        self.prefetch_unlocked(&peer_username, Timestamp::from_millis(now_millis));
        let client = self.client_for_send()?;
        let _yield = gasapp_core::client::YieldAllowed::start();
        guard(|| {
            client.delete_for_everyone(
                &peer_username,
                &target,
                Timestamp::from_millis(now_millis),
                &mut rand_core::OsRng,
            )
        })
    }

    /// Сообщает, что пользователь печатает.
    ///
    /// 🔐 Молча ничего не делает, если передача присутствия выключена:
    /// иначе пользователь получал бы ошибку за то, что сознательно
    /// оставил функцию выключенной.
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — отправка не удалась.
    pub fn send_typing(
        &self,
        peer_username: String,
        active: bool,
        now_millis: i64,
    ) -> Result<(), FfiError> {
        // ⚡ Discovery — вне замка ядра, как у квитанции о прочтении.
        //
        // 🔴 Прежде «печатает» спрашивало его под замком
        // (`discover_for_receipt`): запомненный ответ живёт 20 с, а у узла
        // без сверки отпечатков (`send_check`) только столько, — и пока
        // человек печатал, каждые 20 с круг через Tor шёл с замком в
        // руках. Пришедшее по сокету в это время ждало за ним: «он пишет —
        // и мои сообщения к нему не доходят».
        //
        // Только при включённой передаче присутствия: выключена — ядро
        // и так ничего не отправит, и запрос был бы лишним.
        if self.presence_sharing_enabled().unwrap_or(false) {
            let _ = guard(|| {
                self.client
                    .warm_receipt_discovery(&peer_username, Timestamp::from_millis(now_millis))
            });
        }
        let client = self.client_background()?;
        let _yield = gasapp_core::client::YieldAllowed::start();

        guard(|| {
            client.send_typing(
                &peer_username,
                active,
                Timestamp::from_millis(now_millis),
                &mut rand_core::OsRng,
            )
        })
    }

    /// Отправляет квитанцию о прочтении.
    ///
    /// Квитанция указывает последнее прочитанное сообщение, а не
    /// каждое: открытие чата с сотней непрочитанных иначе породило бы
    /// сто сообщений, и по их числу собеседник узнал бы, сколько
    /// накопилось.
    ///
    /// # Errors
    ///
    /// [`FfiError::InvalidArgument`] — идентификатор сообщения
    /// не разбирается;
    /// [`FfiError::Core`] — отправка не удалась.
    pub fn send_read_receipt(
        &self,
        peer_username: String,
        until_message_id: String,
        now_millis: i64,
    ) -> Result<(), FfiError> {
        let until = parse_message_id(&until_message_id)?;
        // Переписка на экране: квитанция и, скорее всего, ответ.
        crate::tor::prepare_send();
        // Discovery — вне замка ядра (см. `send_delivery_receipts`).
        let _ = guard(|| {
            self.client
                .warm_receipt_discovery(&peer_username, Timestamp::from_millis(now_millis))
        });
        let client = self.client_background()?;
        let _yield = gasapp_core::client::YieldAllowed::start();

        guard(|| {
            client.send_read_receipt(
                &peer_username,
                &until,
                Timestamp::from_millis(now_millis),
                &mut rand_core::OsRng,
            )
        })
    }

    /// Включает или выключает передачу присутствия.
    ///
    /// 🔐 Выключено по умолчанию. Индикатор набора и квитанции
    /// о прочтении сообщают собеседнику, когда пользователь у телефона:
    /// это данные о распорядке дня, и включать их за пользователя
    /// нельзя.
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — запись не удалась.
    pub fn set_presence_sharing(&self, enabled: bool) -> Result<(), FfiError> {
        // Только запись в базу, без сети: своим соединением, не дожидаясь
        // замка ядра (его держит отправка через Tor секундами).
        let client = self.writer()?;

        guard(|| client.set_presence_sharing(enabled))
    }

    /// Сообщает, включена ли передача присутствия.
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — чтение не удалось.
    pub fn presence_sharing_enabled(&self) -> Result<bool, FfiError> {
        let client = self.reader()?;

        guard(|| client.presence_sharing_enabled())
    }
}

/// Переводит контакт через границу.
fn contact_to_ffi(contact: &gasapp_core::client::Contact) -> FfiContact {
    FfiContact {
        account_id: contact.account_id.to_string(),
        identity: contact.identity.as_bytes().to_vec(),
        username: contact.username.clone(),
        chat_id: contact.chat_id.map(|id| id.to_string()),
        verified: contact.verified,
        key_changed: contact.key_changed,
        replaced: contact.replaced,
        key_confirmed: contact.key_confirmed,
        kt_confirmed: contact.kt_confirmed,
        is_bot: contact.is_bot,
    }
}

/// Разбирает идентификатор аккаунта, пришедший с платформы.
fn parse_account_id(raw: &str) -> Result<AccountId, FfiError> {
    let uuid = uuid::Uuid::parse_str(raw).map_err(|_| FfiError::InvalidArgument)?;

    Ok(AccountId::from_uuid(uuid))
}

/// Разбирает идентификатор сообщения, пришедший с платформы.
///
/// За границей FFI это строка: разбор здесь, а не в ядре, потому что
/// битый идентификатор — ошибка вызывающего кода, и отличать её
/// от ошибок хранилища полезно.
fn parse_message_id(raw: &str) -> Result<MessageId, FfiError> {
    let uuid = uuid::Uuid::parse_str(raw).map_err(|_| FfiError::InvalidArgument)?;

    Ok(MessageId::from_uuid(uuid))
}

/// Вложения: голосовые, фото, видео, документы.
#[derive(Debug, Clone, uniffi::Enum)]
pub enum FfiAttachmentKind {
    /// Изображение.
    Image,
    /// Видео.
    Video,
    /// Голосовое сообщение.
    Voice,
    /// Произвольный файл.
    Document,
}

impl From<gasapp_media::descriptor::AttachmentKind> for FfiAttachmentKind {
    fn from(kind: gasapp_media::descriptor::AttachmentKind) -> Self {
        match kind {
            gasapp_media::descriptor::AttachmentKind::Image => Self::Image,
            gasapp_media::descriptor::AttachmentKind::Video => Self::Video,
            gasapp_media::descriptor::AttachmentKind::Voice => Self::Voice,
            gasapp_media::descriptor::AttachmentKind::Document => Self::Document,
        }
    }
}

impl From<FfiAttachmentKind> for gasapp_media::descriptor::AttachmentKind {
    fn from(kind: FfiAttachmentKind) -> Self {
        match kind {
            FfiAttachmentKind::Image => Self::Image,
            FfiAttachmentKind::Video => Self::Video,
            FfiAttachmentKind::Voice => Self::Voice,
            FfiAttachmentKind::Document => Self::Document,
        }
    }
}

/// Файл, который пользователь отправляет вложением.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiAttachmentFile {
    /// Тип: от него зависит поведение получателя.
    ///
    /// Определяется приложением, а не расширением имени: имя выбирает
    /// отправитель, и «отчёт.jpg», который на деле исполняемый файл,
    /// не должен открываться как картинка.
    pub kind: FfiAttachmentKind,
    /// Содержимое файла в открытом виде.
    pub bytes: Vec<u8>,
    /// Имя файла.
    ///
    /// 🔐 Уходит зашифрованным вместе с описанием: «результаты
    /// анализов.jpg» говорит о человеке больше, чем сам факт отправки.
    pub name: Option<String>,
    /// Описание для незрячих пользователей.
    pub description: Option<String>,
    /// Длительность — для голосовых и видео.
    pub duration_millis: Option<u32>,
    /// Огибающая громкости — для голосовых.
    pub waveform: Option<Vec<u8>>,
    /// Картинка превью видео: JPEG до 16 КБ ([`attachment_preview_limit`]).
    /// Получатель видит кадр сразу, а видео качает по нажатию.
    #[uniffi(default = None)]
    pub preview: Option<Vec<u8>>,
}

/// Сколько байт может занимать картинка превью ([`FfiAttachmentFile::preview`]).
#[uniffi::export]
pub fn attachment_preview_limit() -> u32 {
    u32::try_from(gasapp_media::preview::MAX_PREVIEW_BYTES).unwrap_or(u32::MAX)
}

impl From<FfiAttachmentFile> for gasapp_core::client::AttachmentFile {
    fn from(file: FfiAttachmentFile) -> Self {
        Self {
            kind: file.kind.into(),
            bytes: file.bytes,
            name: file.name,
            description: file.description,
            duration_millis: file.duration_millis,
            waveform: file.waveform,
            preview: file.preview,
        }
    }
}

/// Разобранное описание вложения.
///
/// 🔐 Всё здесь пришло от собеседника внутри сообщения. Ядро уже
/// проверило границы каждого поля при разборе, но имя остаётся тем,
/// что назвал отправитель: показывать его можно, доверять — нет.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiAttachmentInfo {
    /// Тип вложения.
    pub kind: FfiAttachmentKind,
    /// Имя файла, если отправитель его передал.
    pub name: Option<String>,
    /// Размер открытого файла в байтах.
    pub size: u64,
    /// Описание для незрячих пользователей.
    pub description: Option<String>,
    /// Длительность в миллисекундах — у голосовых и видео.
    pub duration_millis: Option<u32>,
    /// Огибающая громкости голосового (до 256 точек, 0–255).
    pub waveform: Option<Vec<u8>>,
    /// Есть ли превью ([`Messenger::fetch_attachment_preview`]).
    pub has_preview: bool,
    /// Адрес шифроблоба на сервере: по нему транспорт платформы узнаёт
    /// запросы этого вложения и показывает ход скачивания.
    pub location: String,
}

/// Разбирает описание вложения для показа.
///
/// Принимает те же байты, что отдаёт [`Messenger::attachments_of`].
///
/// # Errors
///
/// [`FfiError::Core`] — описание не разбирается либо какое-то поле
/// вне допустимых границ.
#[uniffi::export]
pub fn parse_attachment_descriptor(descriptor: Vec<u8>) -> Result<FfiAttachmentInfo, FfiError> {
    let parsed = guard(|| gasapp_media::descriptor::AttachmentDescriptor::from_bytes(&descriptor))?;

    Ok(FfiAttachmentInfo {
        kind: parsed.kind.into(),
        name: parsed.name,
        size: parsed.size,
        description: parsed.description,
        duration_millis: parsed.duration_millis,
        waveform: parsed.waveform,
        has_preview: parsed.preview.is_some(),
        location: parsed.location,
    })
}

impl Messenger {
    /// Сообщение с загруженным файлом — как у текста: раньше фоновой
    /// работы, замок на круг доставки отпускается.
    fn send_descriptor(
        &self,
        peer_username: &str,
        descriptor: &gasapp_media::descriptor::AttachmentDescriptor,
        body: &str,
        now: Timestamp,
    ) -> Result<(), FfiError> {
        let _ = guard(|| self.client.prefetch_for_send(peer_username, now));
        let client = self.client_for_send()?;
        let _yield = gasapp_core::client::YieldAllowed::start();
        guard(|| client.send_uploaded(peer_username, descriptor, body, now, &mut rand_core::OsRng))
    }
}

#[uniffi::export]
impl Messenger {
    /// Отправляет файл вложением.
    ///
    /// # Что происходит внутри
    ///
    /// Файл шифруется случайным ключом, режется на чанки по 64 КБ
    /// и уходит на сервер. Описание — адрес, ключ, имя, тип —
    /// отправляется **внутри сообщения**, под сквозным шифрованием.
    ///
    /// 🔐 Сервер получает только байты и их длину. Ни имени файла,
    /// ни получателя, ни ключа он не видит.
    ///
    /// # Про поток
    ///
    /// Вызывать в фоне: шифрование стомегабайтного файла и его
    /// загрузка занимают секунды, и держать на них главный поток
    /// нельзя.
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — файл больше предела, описание не проходит
    /// проверку либо отправка не удалась.
    pub fn send_attachment(
        &self,
        peer_username: String,
        device_id: String,
        file: FfiAttachmentFile,
        body: String,
        now_millis: i64,
    ) -> Result<(), FfiError> {
        let file = gasapp_core::client::AttachmentFile::from(file);
        let now = Timestamp::from_millis(now_millis);

        // Шифрование и загрузка — вне замка ядра: сессий не касаются, а
        // через Tor идут минутами; сообщения всё это время ходят.
        let descriptor = guard(|| {
            self.client
                .upload_attachment(&device_id, &file, now, &mut rand_core::OsRng)
        })?;
        self.send_descriptor(&peer_username, &descriptor, &body, now)
    }

    /// Шифрует и загружает файл, ничего не отправляя; возвращает описание
    /// для [`Self::queue_attachment`].
    ///
    /// ⚡ Вне замка ядра: несколько файлов загружаются одновременно, а
    /// сообщения всё это время ходят.
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — файл больше предела, описание не проходит
    /// проверку либо загрузка не удалась.
    pub fn upload_attachment(
        &self,
        device_id: String,
        file: FfiAttachmentFile,
        now_millis: i64,
    ) -> Result<Vec<u8>, FfiError> {
        let file = gasapp_core::client::AttachmentFile::from(file);
        let now = Timestamp::from_millis(now_millis);
        guard(|| {
            self.client
                .upload_attachment(&device_id, &file, now, &mut rand_core::OsRng)?
                .to_bytes()
        })
    }

    /// Ставит загруженное вложение в очередь отправки, как текст
    /// ([`Self::queue_message`]): в переписке сразу, доставка —
    /// [`Self::flush_outbox`]. Обрыв связи и блокировка загрузки уже не
    /// стоят.
    ///
    /// `None` — чат с собеседником ещё не заведён: тогда
    /// [`Self::send_uploaded_attachment`].
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — описание не разбирается либо запись не удалась.
    pub fn queue_attachment(
        &self,
        peer_username: String,
        descriptor: Vec<u8>,
        body: String,
        now_millis: i64,
    ) -> Result<Option<String>, FfiError> {
        crate::tor::prepare_send();
        let writer = self.writer()?;
        let queued = guard(|| {
            writer.queue_uploaded(
                &peer_username,
                &[descriptor],
                &body,
                Timestamp::from_millis(now_millis),
            )
        })?;
        crate::perf::queued(&peer_username);
        self.outbox_version
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        Ok(queued.map(|id| id.to_string()))
    }

    /// Отправляет загруженное вложение прямо — первым сообщением новому
    /// собеседнику.
    ///
    /// # Errors
    ///
    /// Как у [`Self::send_message`].
    pub fn send_uploaded_attachment(
        &self,
        peer_username: String,
        descriptor: Vec<u8>,
        body: String,
        now_millis: i64,
    ) -> Result<(), FfiError> {
        let now = Timestamp::from_millis(now_millis);
        let descriptor =
            guard(|| gasapp_media::descriptor::AttachmentDescriptor::from_bytes(&descriptor))?;
        self.send_descriptor(&peer_username, &descriptor, &body, now)
    }

    /// Пересылает сообщение с вложениями другому собеседнику — без
    /// повторной загрузки (файл на сервере тридцать дней с первой).
    ///
    /// # Errors
    ///
    /// [`FfiError::InvalidArgument`] — идентификатор не разобран;
    /// [`FfiError::Core`] — вложений нет либо отправка не удалась.
    pub fn forward_message(
        &self,
        peer_username: String,
        message_id: String,
        now_millis: i64,
    ) -> Result<(), FfiError> {
        let id = parse_message_id(&message_id)?;
        let now = Timestamp::from_millis(now_millis);
        let _ = guard(|| self.client.prefetch_for_send(&peer_username, now));
        let client = self.client_for_send()?;
        let _yield = gasapp_core::client::YieldAllowed::start();
        guard(|| client.forward_message(&peer_username, &id, now, &mut rand_core::OsRng))
    }

    /// Возвращает описания вложений сообщения.
    ///
    /// Каждое — те самые байты, что принимает [`Self::fetch_attachment`].
    /// Пусто, если вложений нет.
    ///
    /// # Errors
    ///
    /// [`FfiError::InvalidArgument`] — идентификатор сообщения
    /// не разбирается;
    /// [`FfiError::Core`] — чтение хранилища не удалось.
    pub fn attachments_of(&self, message_id: String) -> Result<Vec<Vec<u8>>, FfiError> {
        let parsed = parse_message_id(&message_id)?;
        let client = self.reader()?;

        let descriptors = guard(|| client.attachments_of(&parsed))?;

        descriptors
            .iter()
            .map(|descriptor| descriptor.to_bytes().map_err(FfiError::from))
            .collect()
    }

    /// Скачивает и расшифровывает вложение по его описанию.
    ///
    /// `descriptor` — те самые байты, что пришли внутри сообщения.
    ///
    /// 🔐 Расшифровка проверяет тег каждого чанка: подменённый сервером
    /// файл вернёт ошибку, а не покажется пользователю содержимым.
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — описание не разбирается, скачивание
    /// не удалось либо блоб подменён.
    pub fn fetch_attachment(
        &self,
        device_id: String,
        descriptor: Vec<u8>,
        now_millis: i64,
    ) -> Result<Vec<u8>, FfiError> {
        // Вне замка ядра: скачивание и расшифровка по ключу из описания
        // базы и сессий не касаются. Прежде каждое фото открытого чата
        // держало замок свой круг через Tor, и сообщения ждали.
        guard(|| {
            let descriptor =
                gasapp_media::descriptor::AttachmentDescriptor::from_bytes(&descriptor)?;

            self.client.fetch_attachment(
                &device_id,
                &descriptor,
                Timestamp::from_millis(now_millis),
            )
        })
    }

    /// Скачивает превью вложения — картинку до 16 КБ; `None` — её нет.
    ///
    /// Вне замка ядра, как [`Self::fetch_attachment`].
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — описание не разбирается, скачивание не удалось
    /// либо блоб подменён.
    pub fn fetch_attachment_preview(
        &self,
        descriptor: Vec<u8>,
    ) -> Result<Option<Vec<u8>>, FfiError> {
        guard(|| {
            let descriptor =
                gasapp_media::descriptor::AttachmentDescriptor::from_bytes(&descriptor)?;

            self.client.fetch_attachment_preview(&descriptor)
        })
    }
}

#[cfg(test)]
mod reader_tests {
    use super::*;

    /// Транспорт без сети: тесту нужна только база.
    struct NoNetwork;

    impl HttpTransport for NoNetwork {
        fn execute(
            &self,
            _method: String,
            _path: String,
            _body: Option<String>,
            _binary_body: Option<Vec<u8>>,
            _headers: Vec<FfiHeader>,
            _anonymous: bool,
            _group: u32,
        ) -> Result<FfiHttpResponse, FfiTransportError> {
            Err(FfiTransportError::Network)
        }
    }

    /// Локальные чтения не ждут сетевого запроса основного клиента.
    ///
    /// Прежде настройка «блокировать снимки», которую каждый экран
    /// читает при открытии, стояла в очереди за запросом через Tor —
    /// десятки секунд, и Android показывал «GasApp не отвечает».
    #[test]
    fn local_reads_do_not_wait_for_the_network_lock() {
        let dir = tempfile::tempdir().expect("каталог");
        let path = dir.path().join("gasapp.db").to_string_lossy().into_owned();
        let messenger = Messenger::open(path, vec![7; 32], std::sync::Arc::new(NoNetwork))
            .expect("база открывается");

        messenger
            .set_setting_bool("block_screenshots".to_owned(), false)
            .expect("запись");

        // Основной клиент занят — как во время долгого запроса через Tor.
        let busy = messenger.client().expect("замок");

        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let _ = sender.send(messenger.setting_bool("block_screenshots".to_owned(), true));
            });

            let answer = receiver
                .recv_timeout(std::time::Duration::from_secs(2))
                .expect("чтение настройки ждало сетевой запрос");
            assert!(!answer.expect("чтение"), "прочитано не то, что записано");

            drop(busy);
        });
    }

    /// После смены ключа базы чтения идут новым ключом — сразу, без
    /// перезапуска. Прежде читающее соединение оставалось на старом, и
    /// списки чатов и контактов были пусты до перезапуска приложения.
    #[test]
    fn reads_follow_the_new_key_after_rekey() {
        let dir = tempfile::tempdir().expect("каталог");
        let path = dir.path().join("gasapp.db").to_string_lossy().into_owned();
        let messenger = Messenger::open(path.clone(), vec![7; 32], std::sync::Arc::new(NoNetwork))
            .expect("база открывается");

        messenger
            .set_setting_bool("block_screenshots".to_owned(), false)
            .expect("запись");
        messenger.rekey_storage(vec![9; 32]).expect("смена ключа");

        assert!(
            !messenger
                .setting_bool("block_screenshots".to_owned(), true)
                .expect("чтение после смены ключа"),
            "читающее соединение не видит базу после смены ключа"
        );
        drop(messenger);

        assert!(
            Messenger::open(path, vec![9; 32], std::sync::Arc::new(NoNetwork)).is_ok(),
            "база открывается новым ключом"
        );
    }
}

#[cfg(test)]
mod transport_error_tests {
    use super::*;

    /// Ошибка платформы доходит до ядра как ошибка, а не как паника:
    /// путь тот же, что у исключения Kotlin из `execute`.
    #[test]
    fn a_platform_network_error_crosses_back_into_the_core() {
        let lowered =
            <FfiTransportError as uniffi::Lower<crate::UniFfiTag>>::lower_into_rust_buffer(
                FfiTransportError::Network,
            );
        let lifted =
            <FfiTransportError as uniffi::Lift<crate::UniFfiTag>>::try_lift_from_rust_buffer(
                lowered,
            );

        assert!(matches!(lifted, Ok(FfiTransportError::Network)));
    }

    /// Почему не `FfiError`: плоскую ошибку UniFFI обратно не поднимает.
    #[test]
    fn a_flat_error_cannot_be_lifted() {
        let lowered = <FfiError as uniffi::Lower<crate::UniFfiTag>>::lower_into_rust_buffer(
            FfiError::Core(GasAppError::Network),
        );
        let lifted = std::panic::catch_unwind(|| {
            <FfiError as uniffi::Lift<crate::UniFfiTag>>::try_lift_from_rust_buffer(lowered).is_ok()
        });

        assert!(lifted.is_err(), "UniFFI научился поднимать плоские ошибки");
    }
}

/// Таймер исчезающих сообщений чата.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiChatTimer {
    /// Действующий срок в секундах; 0 — сообщения не исчезают.
    pub seconds: u32,
    /// Чат следует общему таймеру из настроек.
    pub follows_default: bool,
}

/// Таймер исчезающих сообщений чата в списке ([`Messenger::chat_timers`]).
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiChatTimerEntry {
    /// Чат, UUID.
    pub chat_id: String,
    /// Действующий срок в секундах (больше нуля).
    pub seconds: u32,
}

/// Настройки чата в списке.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiChatPrefs {
    /// Чат, UUID.
    pub chat_id: String,
    /// Когда закреплён, миллисекунды (0 — не закреплён).
    pub pinned_at: i64,
    /// Без звука.
    pub muted: bool,
}

/// Какое фото у собеседника сейчас ([`Messenger::chat_photo_versions`]).
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiChatPhotoVersion {
    /// Чат, UUID.
    pub chat_id: String,
    /// Меняется с каждым новым фото.
    pub version: i64,
}

/// Непрочитанные в чате.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiChatUnread {
    /// Чат, UUID.
    pub chat_id: String,
    /// Сколько входящих не прочитано.
    pub count: u32,
}

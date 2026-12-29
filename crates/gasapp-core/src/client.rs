// SPDX-License-Identifier: Apache-2.0

//! Клиент: соединяет оркестрацию, сеть и хранилище.
//!
//! # Что здесь происходит
//!
//! Модуль [`crate::session`] умеет превращать bundle в конверт, но не
//! знает, откуда взять bundle и куда деть результат. Хранилище умеет
//! писать и читать, но не знает, что писать. Здесь они соединяются
//! в операции, которыми пользуется приложение: зарегистрироваться,
//! отправить, получить.
//!
//! # Порядок операций
//!
//! Он не произволен. Сессия сохраняется **до** отправки в сеть: при
//! обратном порядке обрыв связи после успешной отправки оставил бы
//! получателя с провёрнутым храповиком, а отправителя — со старым
//! состоянием, и переписка встала бы навсегда.
//!
//! Одноразовый предключ вычёркивается **после** успешной расшифровки:
//! вычеркнуть раньше значит потерять его при сбое и не прочитать
//! сообщение никогда.
//!
//! # Чего здесь нет
//!
//! Криптографии. Ни одного вызова примитивов — только последовательность
//! обращений к `gasapp-protocol`. Это граница, за которой начинается
//! проверяемый фаззингом код.

use std::collections::{BTreeMap, BTreeSet};
use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

use gasapp_backup::RecoveryKey;
use gasapp_media::attachment::{self, AttachmentKey};
use gasapp_media::descriptor::{AttachmentDescriptor, AttachmentKind, PreviewRef};
use gasapp_media::preview::{open_preview, seal_preview, SealedPreview, MAX_PREVIEW_BYTES};
use gasapp_media::scrub;
use gasapp_net::api::{
    BundleResponse, DiscoveryResponse, EmailCodeRequest, EnvelopeResponse, PublishKeysRequest,
    RecoverAccountRequest, RegisterRequest, RegisterResponse,
};
use gasapp_net::client::{ApiClient, Transport};
use gasapp_net::pow;
use gasapp_protocol::contact_link::ContactLink;
use gasapp_protocol::content::Content;
use gasapp_protocol::keys::{
    IdentityKey, IdentityKeyPair, KemPublicKey, PreKeyBundle, PreKeyId, SignedKemPreKey,
    SignedPreKey,
};
use gasapp_protocol::prekeys::{self, PreKeySecrets};
use gasapp_protocol::{Fingerprint, SafetyNumber};
use gasapp_storage::{MessageStatus, Storage, StoredMessage, VaultFileRow};

use crate::backup::{BackupOutcome, BackupPlan, BackupService, PreparedBackup, RestoreOutcome};
use crate::vault::{SealedVaultFile, Vault, VaultGuard};

mod admin_grants;
mod blocks;
mod bots;
mod channel_closed;
mod channels;
mod devices;
mod history;
mod keyboards;
mod kt;
mod linking;
mod network;
mod notify;
mod outbox;
mod pq;
mod profile;
mod reached;
mod requests;
mod sealed;
mod signup;
mod timers;
mod web_app;
mod yielding;

pub use blocks::ReportOutcome;
pub use bots::{bot_username, is_bot_name, BotInfo, BOT_SUFFIX, BOT_TOKEN_PREFIX};
pub use channel_closed::{ChannelJoinRequestInfo, ChannelMember, PendingChannelJoin};
pub use channels::{
    AccountRestriction, Channel, ChannelAdminInfo, ChannelAttachment, ChannelEntry, ChannelPreview,
    ChannelReaction, ChannelRole, CHANNEL_REACTIONS, MAX_CHANNEL_MEDIA_BYTES,
};
use gasapp_protocol::account_recovery::AccountRecoveryKey;
use gasapp_protocol::pq_identity::PqIdentityKeyPair;
pub use gasapp_storage::requests::ChatRequest;
use gasapp_types::{
    canonical_username, AccountId, ChatId, DeviceId, GasAppError, MessageId, Plaintext,
    PublicKeyBytes, Result, Timestamp,
};
pub use keyboards::{ButtonCallback, ChatItem};
pub use kt::{KtSelfCheck, KtVerdict};
pub use linking::{LinkOffer, OwnDevice};
pub use network::{SecurityReport, BACKUP_MAX_AGE_MILLIS, PROXY_SETTING};
pub use notify::{new_notify_token, PushProvider, NOTIFY_TOKEN_LEN};
pub use outbox::OutboxReport;
use rand_core::{CryptoRng, RngCore};
pub use reached::Reach;
pub use signup::PendingRegistration;
pub use timers::ChatTimer;
pub use web_app::{WebAppLaunch, WebAppUser, WEB_APP_DATA_TTL_SECS};
pub use yielding::{allow_network_yield, network_may_yield, YieldAllowed};

use crate::session::{self, derive_chat_id};

/// Сложность proof-of-work по умолчанию.
///
/// Должна совпадать с серверной. Расхождение проявится как отказ
/// всех регистраций, поэтому значение продублировано осознанно и
/// проверяется тестом на совместимость.
const POW_DIFFICULTY: u32 = 20;

/// Зарегистрированный аккаунт устройства.
#[derive(Debug, Clone)]
pub struct Account {
    /// Идентификатор аккаунта, выданный сервером.
    pub account_id: AccountId,
    /// Идентификатор устройства.
    pub device_id: DeviceId,
    /// Занятое имя пользователя.
    pub username: String,
}

/// Сообщение в том виде, в каком его показывает приложение.
#[derive(Debug, Clone)]
pub struct ChatMessage {
    /// Идентификатор сообщения.
    pub message_id: MessageId,
    /// Расшифрованный текст.
    pub text: String,
    /// Время отправки.
    pub timestamp: Timestamp,
    /// Наше это сообщение или входящее.
    pub outgoing: bool,
    /// Статус доставки.
    pub status: MessageStatus,
    /// На какое сообщение это отвечает (цитата).
    pub reply_to: Option<MessageId>,
    /// Реакции: своя и собеседника.
    pub reactions: Vec<Reaction>,
}

/// Чат в списке: последнее сообщение без ответов и реакций
/// ([`Client::chat_previews`]).
#[derive(Debug, Clone)]
pub struct ChatPreview {
    /// Чат.
    pub chat_id: ChatId,
    /// Последнее сообщение; `None` — переписка пуста.
    pub last: Option<ChatMessage>,
    /// Что приложено к последнему сообщению без текста: «Фото», «Видео» —
    /// понятнее, чем «вложение».
    pub attachment: Option<AttachmentKind>,
    /// Состояние запроса на переписку; `None` — обычная переписка.
    pub request: Option<ChatRequest>,
}

/// Реакция на сообщение.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reaction {
    /// Эмодзи.
    pub emoji: String,
    /// Своя ли.
    pub mine: bool,
}

/// Контакт в том виде, в каком его показывает приложение.
#[derive(Debug, Clone)]
// Четыре независимых признака для показа — не состояние, которое
// следовало бы свести в перечисление: контакт бывает сверен и заменён,
// подтверждён ссылкой и с неоднозначным именем одновременно.
#[allow(clippy::struct_excessive_bools)]
pub struct Contact {
    /// Идентификатор аккаунта.
    pub account_id: AccountId,
    /// Identity-ключ — единственное, что определяет собеседника.
    pub identity: PublicKeyBytes,
    /// Имя, если известно.
    pub username: Option<String>,
    /// Чат с контактом, если он заведён.
    pub chat_id: Option<ChatId>,
    /// Подтверждён ли контакт сверкой safety number.
    pub verified: bool,
    /// 🔐 Это имя уже известно под **другим** ключом.
    ///
    /// То есть либо собеседник переустановил приложение или
    /// восстановился из копии, либо кто-то занял его имя, либо
    /// подсунутая ссылка выдаёт чужой ключ за его.
    ///
    /// Отличить эти случаи не может ни сервер, ни приложение —
    /// только сверка safety number вживую. Поэтому здесь не отказ
    /// и не молчание, а признак: показать человеку, что ключ
    /// не тот, которым он пользовался раньше.
    ///
    /// ⚠️ Прежний контакт при этом **остаётся на месте**: счёт
    /// выводится из ключа, так что новый ключ заводит новую запись,
    /// а не переписывает старую. Верификация старой записи не
    /// переносится на новую никогда.
    pub key_changed: bool,
    /// 🔐 Ключ этого контакта заменён другим под тем же именем —
    /// сверкой нового вживую или явным его принятием
    /// ([`Client::accept_contact_identity`]).
    ///
    /// Переписка остаётся для чтения; отправлять в неё нельзя: имя
    /// ведёт теперь к другому ключу.
    pub replaced: bool,
    /// 🔐 Ключ подтверждён: сверкой safety number, ссылкой/QR самого
    /// контакта или журналом ключей (см. [`Contact::kt_confirmed`]).
    /// Без этого отправка запрещена ([`GasAppError::PeerUnconfirmed`]).
    pub key_confirmed: bool,
    /// Ключ подтверждён только журналом ключей (§9.7) — без личной
    /// сверки. Интерфейс показывает это отдельно: личная сверка сильнее.
    pub kt_confirmed: bool,
    /// Это бот — программа, а не человек (имя кончается на `bot`,
    /// см. [`bots::bot_username`]).
    ///
    /// ⚠️ Сверить код безопасности с ботом не с кем: у него нет экрана
    /// и нет человека, который прочитал бы цифры вслух. Ключ бота
    /// закрепляется при первом обращении и дальше сторожится журналом
    /// ключей — интерфейс обязан говорить это прямо, а не предлагать
    /// сверку, которой не бывает.
    pub is_bot: bool,
}

/// Найденное сообщение вместе с чатом, которому оно принадлежит.
///
/// Чат нужен, чтобы по нажатию открыть переписку на этом сообщении:
/// поиск без перехода к результату бесполезен.
#[derive(Debug, Clone)]
pub struct SearchHit {
    /// Чат, в котором найдено сообщение.
    pub chat_id: ChatId,
    /// Само сообщение.
    pub message: ChatMessage,
}

/// Файл, который пользователь отправляет вложением.
///
/// Байты целиком в памяти: телефон всё равно читает файл перед
/// отправкой, а потоковая загрузка потребовала бы держать соединение
/// открытым через границу FFI — то есть отдать управление сетью
/// платформе, которая её и так предоставляет одним вызовом.
#[derive(Debug, Clone)]
pub struct AttachmentFile {
    /// Тип: от него зависит поведение получателя.
    pub kind: AttachmentKind,
    /// Содержимое файла в открытом виде.
    pub bytes: Vec<u8>,
    /// Имя файла.
    ///
    /// 🔐 Уходит зашифрованным: «результаты анализов.jpg» говорит
    /// о человеке больше, чем сам факт отправки.
    pub name: Option<String>,
    /// Описание для незрячих пользователей.
    pub description: Option<String>,
    /// Длительность — для голосовых и видео.
    pub duration_millis: Option<u32>,
    /// Огибающая громкости — для голосовых.
    pub waveform: Option<Vec<u8>>,
    /// Готовая картинка превью — до 16 КБ (`gasapp_media::preview`).
    ///
    /// Для видео: кадр виден в переписке сразу, а само оно качается по
    /// нажатию. Уменьшает и сжимает платформа — ядро картинок не
    /// разбирает.
    pub preview: Option<Vec<u8>>,
}

/// Что исчезло вместе с аккаунтом.
///
/// 🔐 Числа показываются человеку. «Готово» без них ничем не
/// отличается от «готово» при запросе, который ничего не удалил,
/// а удаление аккаунта — именно тот случай, где верить на слово
/// не за чем: проверить самому уже нечем.
///
/// Всё перечисленное — данные самого запрашивающего, и ни о ком,
/// кроме него, эти числа не говорят.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccountDeletionReport {
    /// Сколько устройств было у аккаунта.
    pub devices: u64,
    /// Сколько недоставленных конвертов лежало в очередях.
    pub envelopes: u64,
    /// Сколько загруженных вложений удалено.
    ///
    /// ⚠️ Только загруженных **этим** аккаунтом. Присланные ему
    /// остаются: сервер не знает, кому они предназначались, — связь
    /// лежит внутри шифротекста. Они исчезают по общему сроку
    /// в тридцать суток.
    pub attachments: u64,
}

/// Версия формата выгрузки.
///
/// Читающая программа обязана уметь отличить этот формат от
/// следующего: выгрузка переживает и приложение, и его версию.
const EXPORT_FORMAT: &str = "gasapp-export-v1";

/// Сколько сообщений на чат попадает в выгрузку.
///
/// Предел есть, потому что выгрузка целиком строится в памяти
/// и уходит через границу FFI одной строкой: переписка без предела
/// уронила бы приложение по памяти ровно у того, кому выгрузка
/// нужнее всего — у человека с длинной историей.
const MAX_EXPORTED_MESSAGES: u32 = 10_000;

/// Полный размер пула одноразовых предключей.
const fn prekeys_pool_size() -> u32 {
    gasapp_protocol::ONE_TIME_PRE_KEY_POOL_SIZE
}

/// Запомненный остаток одноразовых предключей на сервере.
const PREKEY_COUNT_SETTING: &str = "prekeys.on_server";

/// Набор предключей на устройстве новее, чем на сервере: публикация
/// начата, а ответа ещё не было (`Client::maintain_prekeys_with`).
const PREKEY_PENDING_SETTING: &str = "prekeys.publish_pending";

/// Когда сервер его назвал, мс Unix.
const PREKEY_COUNT_AT_SETTING: &str = "prekeys.on_server.at";

/// Сколько живёт запомненный остаток, пока пул заведомо полон
/// ([`Client::one_time_prekeys_on_server_throttled`]).
const PREKEY_COUNT_TTL_MILLIS: i64 = 6 * 60 * 60 * 1000;

/// Что сделало обслуживание предключей.
///
/// Показывается в центре безопасности: исчерпанный пул одноразовых
/// предключей — это состояние, которое человек обязан иметь
/// возможность увидеть.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PreKeyMaintenance {
    /// Подписанный предключ был заменён новым.
    pub rotated_signed: bool,
    /// Сколько одноразовых предключей добавлено в пул.
    pub added_one_time: u32,
    /// Сколько осталось в пуле после обслуживания.
    pub remaining_one_time: u32,
}

/// Сколько живёт заранее запрошенный discovery
/// ([`Client::prefetch_discovery`]).
const PREFETCH_TTL_MILLIS: i64 = 20_000;

/// Сколько заранее запрошенных ответов держать на собеседника: серия
/// сообщений берёт их по одному, следующий запрашивается, пока предыдущее
/// сообщение в пути.
const PREFETCH_QUEUE: usize = 3;

/// Сколько отправка ждёт discovery, уже запрошенного заранее и ещё не
/// пришедшего ([`Client::ensure_discovery`]), — считая от начала того
/// запроса. Здоровый круг через Tor — секунда-две; дольше — цепочка,
/// скорее всего, встала, и отправка спрашивает сама.
const PREFETCH_JOIN: std::time::Duration = std::time::Duration::from_secs(5);

/// Сколько держать заранее взятый prekey-бандл
/// ([`Client::prefetch_for_send`]).
///
/// 🔐 Срок длинный намеренно. Одноразовый предключ **расходуется**
/// самим запросом: сервер вычёркивает его из пула собеседника, отдавая
/// нам. Выбросить взятый бандл значит потерять ключ из чужого пула
/// (сотня на всю жизнь установки) и взять следующий — то есть короткий
/// срок вредит, а не защищает. Пролежавший час бандл не слабее
/// свежего: подписанный предключ живёт
/// [`gasapp_protocol::SIGNED_PRE_KEY_ROTATION_DAYS`] дней, а подмену
/// identity отправка всё равно ловит сверкой с проверенным ключом
/// (`send_own_access_key`).
const BUNDLE_HOLD_MILLIS: i64 = 60 * 60 * 1000;

/// Сколько заранее взятых бандлов держать: столько устройств бывает
/// у собеседника с запасом.
const BUNDLE_HOLD: usize = 8;

/// Годен ли заранее запрошенный ответ ([`PREFETCH_TTL_MILLIS`]).
fn prefetch_fresh(at: Timestamp, now: Timestamp) -> bool {
    (0..=PREFETCH_TTL_MILLIS).contains(&now.as_millis().saturating_sub(at.as_millis()))
}

/// Годен ли заранее взятый бандл ([`BUNDLE_HOLD_MILLIS`]).
fn bundle_fresh(at: Timestamp, now: Timestamp) -> bool {
    (0..=BUNDLE_HOLD_MILLIS).contains(&now.as_millis().saturating_sub(at.as_millis()))
}

/// Сколько ответ discovery годен для квитанций и «печатает» тому же
/// собеседнику без нового запроса ([`Client::discover_for_receipt`]):
/// квитанции на серию сообщений — один запрос, а не по одному на каждое.
const RECENT_DISCOVERY_MILLIS: i64 = 20_000;

/// Клиент GasApp.
pub struct Client<T: Transport> {
    api: ApiClient<T>,
    storage: Storage,

    /// Состояние File Vault.
    ///
    /// 🔐 Живёт рядом с хранилищем, но независимо от него: ключ базы
    /// держится всё время работы приложения, ключ vault — только
    /// пока vault открыт (раздел 11.4). `Mutex` здесь по той же
    /// причине, что и у клиента: операции меняют состояние.
    vault: Mutex<VaultGuard>,

    /// Последний ответ discovery по имени — только в памяти.
    ///
    /// 🔐 Отправка спрашивает discovery на каждое сообщение. Если
    /// discovery отказывает (429 — чужой перебор по имени собеседника —
    /// или сбой), отправка берёт последний известный ответ, не старше
    /// [`DISCOVERY_FALLBACK_MILLIS`]: ключи в нём проверяются так же,
    /// как в свежем, и подписаны владельцем. Иначе посторонний отрезал
    /// бы человека от собеседников, выбирая бюджет его имени.
    discovered: Mutex<HashMap<String, (DiscoveryResponse, Timestamp)>>,
    /// Discovery, запрошенные заранее для следующих отправок
    /// ([`Client::prefetch_discovery`]): каждый берётся одним сообщением,
    /// по порядку, и не старше [`PREFETCH_TTL_MILLIS`].
    prefetched: Mutex<HashMap<String, std::collections::VecDeque<(DiscoveryResponse, Timestamp)>>>,
    /// Prekey-бандлы устройств, взятые заранее ([`Client::prefetch_for_send`]):
    /// идентификатор устройства → бандл и когда взят. Только в памяти.
    bundles: Mutex<HashMap<String, (BundleResponse, Timestamp)>>,
    /// Заранее запрошенные discovery, ещё не вернувшиеся: имя → когда
    /// начаты. Отправка дожидается идущего, а не спрашивает второй раз
    /// ([`Client::ensure_discovery`]).
    prefetching: Mutex<HashMap<String, Vec<std::time::Instant>>>,
    /// Будит ждущих идущий discovery (`prefetching`): запрос вернулся.
    prefetch_done: std::sync::Condvar,
    /// Идёт синхронизация журнала ключей (`kt_sync`). Её запросы
    /// отпускают замок ядра (окно обслуживания), и вторая, начатая в это
    /// время, не пишет ту же цепочку наперегонки, а берёт сохранённую.
    kt_syncing: Mutex<()>,
    /// Сетевое, отложенное при приёме ([`Client::run_after_receive`]).
    after_receive: Mutex<Vec<AfterReceive>>,
    /// Идёт проверка своего имени в журнале (`kt_check_self`).
    kt_self_checking: Mutex<()>,
    /// Идёт публикация предключей ([`Client::maintain_prekeys_with`]).
    prekeys_running: Mutex<()>,
    /// Подтверждения приёма, отложенные до показа сообщений
    /// ([`Client::receive_messages_deferred`]).
    deferred_acks: Mutex<Vec<String>>,
    /// Отложенное после отправки: собеседник, его имя, содержимое
    /// ([`Client::send_message_deferred`]).
    post_send: Mutex<Vec<(PublicKeyBytes, String, Content)>>,
    /// Квитанции доставки, ждущие отправки: чат → последнее принятое
    /// ([`Client::send_delivery_receipts`]).
    pending_deliveries: Mutex<HashMap<ChatId, MessageId>>,
    /// Идёт отправка истории своему новому устройству
    /// ([`Client::send_pending_history`]): пока её доставки уступают замок
    /// ядра (`client::yielding`), вторая такая же не начинается.
    history_running: std::sync::atomic::AtomicBool,
    /// Идёт проход очереди отправки ([`Client::flush_outbox_round`]): два
    /// прохода сразу (доставка уступает замок ядра) отправили бы одно
    /// сообщение дважды.
    outbox_running: std::sync::atomic::AtomicBool,
    /// Сколько серий сейчас в пути в каждую переписку: не больше
    /// [`outbox::CHAT_SERIES_PARALLEL`] ([`Client::flush_outbox_peer`]).
    ///
    /// ⚡ Прежде здесь было «занято/свободно»: в переписку шла одна серия
    /// за раз, и написанное, пока она в пути, ждало её конца — через Tor
    /// это секунды, и сообщения приходили собеседнику пачками. Теперь
    /// вторая серия уходит, не дожидаясь первой; какие сообщения в ней,
    /// решает [`Client::outbox_inflight`], так что дважды не уходит
    /// ничего.
    outbox_busy: Mutex<HashMap<ChatId, usize>>,
    /// Сообщения, уже отданные серии, что сейчас в пути: следующая серия
    /// их не берёт. Только в памяти — приложение закрылось, и всё
    /// неотправленное снова просто стоит в очереди.
    outbox_inflight: Mutex<HashSet<MessageId>>,
    /// Открытый ключ улик к жалобам, вшитый сборкой
    /// ([`Client::pin_report_evidence_key`]); `None` — сборка его не знает.
    evidence_pin: Mutex<Option<[u8; 32]>>,

    /// Связывание устройств — только в памяти (`client::linking`).
    linking: linking::LinkState,

    /// Аккаунты (ключ), последняя отправка которым шла по запомненному
    /// ответу discovery ([`Client::checked_discovery`]): их отказ ключу
    /// доступа — сначала повод спросить discovery заново, а не забыть ключ.
    cached_sends: Mutex<HashSet<[u8; 32]>>,
    /// Имена, чей запомненный ответ discovery забыт после `409` либо отказа
    /// по нему: отправку им — повторить со свежим ([`Client::deliver_text`]).
    /// По имени, а не одной отметкой на клиент: на круг доставки замок ядра
    /// отпускается, и параллельные отправки разным людям забирали бы
    /// отметку друг у друга.
    discovery_stale: Mutex<HashSet<String>>,
}

/// Сколько отправка верит запомненному ответу discovery, когда узел сверяет
/// его отпечаток (`send_check`): изменившееся узел и так вернёт `409`, а
/// предел — страховка на случай расхождения в расчёте.
const CHECKED_DISCOVERY_MILLIS: i64 = 6 * 60 * 60 * 1000;

/// Сколько годен последний ответ discovery для отправки при отказе
/// discovery: сутки.
const DISCOVERY_FALLBACK_MILLIS: i64 = 24 * 60 * 60 * 1000;

/// Запомненный ответ discovery годен для отправки без сети
/// ([`Client::checked_discovery`]).
fn checked_fresh(found: &DiscoveryResponse, at: Timestamp, now: Timestamp) -> bool {
    found.send_check
        && found.digest.is_some()
        && (0..=CHECKED_DISCOVERY_MILLIS).contains(&now.as_millis().saturating_sub(at.as_millis()))
}

/// Сколько конвертов в одной транзакции приёма (`Client::process`).
const RECEIVE_BATCH: usize = 16;

/// Предел сообщения сокета с конвертами (`Client::process_pushed`).
const MAX_PUSHED_BYTES: usize = 4 * 1024 * 1024;

/// Предел конвертов в одном сообщении сокета.
const MAX_PUSHED_ENVELOPES: usize = 100;

/// Итог приёма конвертов, присланных по сокету ([`Client::process_pushed`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pushed {
    /// Принято сообщений (служебные не считаются).
    pub accepted: usize,
    /// Конвертов в присланном — и служебных: квитанции, кнопки бота.
    pub envelopes: usize,
    /// На сервере ждёт ещё — забрать очередь запросом.
    pub more: bool,
    /// Узел принимает подтверждения кадром сокета (`{"ack":[…]}`): их можно
    /// отправить по сокету ([`Client::take_acknowledgements`]) вместо
    /// запроса. Прежний узел кадр проигнорировал бы — тогда только запросом.
    pub socket_acks: bool,
}

/// Сколько подтверждений в одном кадре сокета (предел узла).
pub const MAX_SOCKET_ACKS: usize = 100;

/// Кадр сокета с подтверждениями приёма: `{"ack":[…]}`.
#[must_use]
pub fn socket_ack_frame(ids: &[String]) -> String {
    serde_json::json!({ "ack": ids }).to_string()
}

impl<T: Transport> Client<T> {
    /// Создаёт клиент поверх транспорта и открытого хранилища.
    pub fn new(transport: T, storage: Storage) -> Self {
        Self {
            api: ApiClient::new(transport),
            storage,
            // Vault всегда начинается закрытым: открыть его может
            // только повторная аутентификация.
            vault: Mutex::new(VaultGuard::new(Timestamp::from_millis(0))),
            discovered: Mutex::new(HashMap::new()),
            prefetched: Mutex::new(HashMap::new()),
            bundles: Mutex::new(HashMap::new()),
            prefetching: Mutex::new(HashMap::new()),
            prefetch_done: std::sync::Condvar::new(),
            kt_syncing: Mutex::new(()),
            after_receive: Mutex::new(Vec::new()),
            kt_self_checking: Mutex::new(()),
            prekeys_running: Mutex::new(()),
            deferred_acks: Mutex::new(Vec::new()),
            post_send: Mutex::new(Vec::new()),
            pending_deliveries: Mutex::new(HashMap::new()),
            history_running: std::sync::atomic::AtomicBool::new(false),
            outbox_running: std::sync::atomic::AtomicBool::new(false),
            outbox_busy: Mutex::new(HashMap::new()),
            outbox_inflight: Mutex::new(HashSet::new()),
            evidence_pin: Mutex::new(None),
            linking: linking::LinkState::default(),
            cached_sends: Mutex::new(HashSet::new()),
            discovery_stale: Mutex::new(HashSet::new()),
        }
    }

    /// Запомненный ответ discovery, который узел сверяет при отправке
    /// (`send_check`, отпечаток при нём), — не старше
    /// [`CHECKED_DISCOVERY_MILLIS`]; без сети.
    ///
    /// ⚡ Как у Signal: отправитель помнит устройства собеседника и шлёт
    /// сразу. Прежде — discovery перед каждым сообщением: лишний круг до
    /// сервера на каждое, а в живой переписке с несколькими людьми ещё и
    /// упор в лимит discovery.
    ///
    /// 🔐 Проверки ключа те же: ответ из памяти проверяется так же, как
    /// свежий (ключ, половина, список устройств). А изменившийся у сервера
    /// ответ — новое устройство, переустановка, подменённый ключ — узел
    /// вернёт `409`, и отправка повторится со свежим
    /// ([`Client::deliver_text`]): подмену замечает та же отправка.
    ///
    /// 🔐 Только собеседнику, чей ключ доступа у нас есть: узел сверяет
    /// отпечаток лишь у отправки по ключу. Без ключа (первый контакт,
    /// proof-of-work) сверять некому — такая отправка спрашивает discovery,
    /// как прежде.
    fn checked_discovery(&self, name: &str, now: Timestamp) -> Option<DiscoveryResponse> {
        let (found, account) = self.checked_cached(name, now)?;
        if let Ok(mut cached) = self.cached_sends.lock() {
            cached.insert(*account.as_bytes());
        }
        Some(found)
    }

    /// Есть ли запомненный проверяемый ответ (как [`Client::checked_discovery`],
    /// без отметки об отправке).
    fn has_checked_discovery(&self, name: &str, now: Timestamp) -> bool {
        self.checked_cached(name, now).is_some()
    }

    /// Запомненный ответ discovery, годный для отправки без сети, и аккаунт
    /// из него ([`Client::checked_discovery`]).
    fn checked_cached(
        &self,
        name: &str,
        now: Timestamp,
    ) -> Option<(DiscoveryResponse, PublicKeyBytes)> {
        let found = self
            .discovered
            .lock()
            .ok()
            .and_then(|cache| cache.get(name).cloned())
            .filter(|(found, at)| checked_fresh(found, *at, now))
            .map(|(found, _)| found)?;
        let account = parse_public_key(&found.identity_key).ok()?;
        // Тот же выбор ключа, что у отправки (`seal_for`): свой аккаунт —
        // свой ключ, собеседник — его.
        let own = self
            .own_identity()
            .ok()
            .and_then(|identity| self.own_account(&identity).ok())
            .is_some_and(|own| own == account);
        let by_key = if own {
            self.storage.own_access_key().ok().flatten().is_some()
        } else {
            self.storage
                .contact_access_key(&peer_account(&account))
                .ok()
                .flatten()
                .is_some()
        };
        by_key.then_some((found, account))
    }

    /// Последняя отправка аккаунту шла по запомненному ответу discovery.
    pub(crate) fn took_cached_discovery(&self, account: &PublicKeyBytes) -> bool {
        self.cached_sends
            .lock()
            .is_ok_and(|cached| cached.contains(account.as_bytes()))
    }

    /// Свежий ответ discovery аккаунта получен: отправки ему — не по памяти.
    fn fresh_discovery(&self, found: &DiscoveryResponse) {
        if let (Ok(account), Ok(mut cached)) = (
            parse_public_key(&found.identity_key),
            self.cached_sends.lock(),
        ) {
            cached.remove(account.as_bytes());
        }
    }

    /// Забывает запомненные ответы discovery аккаунта (`409`, отказ по
    /// запомненному): следующая отправка спросит свежий. Свои устройства —
    /// тоже, если аккаунт свой.
    pub(crate) fn forget_discovery_of(&self, account: &PublicKeyBytes) {
        let same = |found: &DiscoveryResponse| {
            parse_public_key(&found.identity_key).is_ok_and(|key| key == *account)
        };
        let mut stale = Vec::new();
        if let Ok(mut cache) = self.discovered.lock() {
            cache.retain(|name, (found, _)| {
                let keep = !same(found);
                if !keep {
                    stale.push(name.clone());
                }
                keep
            });
        }
        if let Ok(mut cache) = self.prefetched.lock() {
            for (name, queue) in cache.iter_mut() {
                let before = queue.len();
                queue.retain(|(found, _)| !same(found));
                if queue.len() != before {
                    stale.push(name.clone());
                }
            }
            cache.retain(|_, queue| !queue.is_empty());
        }
        if let Ok(mut cached) = self.cached_sends.lock() {
            cached.remove(account.as_bytes());
        }
        if let Ok(identity) = self.own_identity() {
            if self.own_account(&identity).is_ok_and(|own| own == *account) {
                if let Ok(mut own) = self.linking.own_targets.lock() {
                    *own = None;
                }
            }
        }
        if let Ok(mut marked) = self.discovery_stale.lock() {
            marked.extend(stale);
        }
    }

    /// Сбросить отметку «ответ discovery устарел» для имени; вернуть, была
    /// ли она поставлена ([`Client::forget_discovery_of`]).
    pub(crate) fn take_discovery_stale(&self, peer_username: &str) -> bool {
        let Ok(name) = canonical_username(peer_username) else {
            return false;
        };
        self.discovery_stale
            .lock()
            .is_ok_and(|mut marked| marked.remove(&name))
    }

    /// Discovery для отправки: свежий ответ, а при отказе сети
    /// или сервера — последний известный (см. `Client::discovered`).
    /// Discovery для отправки сообщения (текст, вложение) или серии из
    /// очереди (`flush_outbox_peer` — одна отправка на всю серию):
    /// запрошенный заранее (открыт чат, человек печатает) — один раз и
    /// свежий, и отправка — один сетевой запрос вместо двух. Проверяется он дальше
    /// ровно так же, как свежий. Квитанции, «печатает» и прочее служебное
    /// его не берут: он для сообщения, ради которого его и спросили.
    fn discover_for_message(&self, name: &str, now: Timestamp) -> Result<DiscoveryResponse> {
        // Самый старый из ещё свежих: каждый ответ — одному сообщению, и
        // следующий в очереди достаётся следующему (`flush_outbox` просит
        // его, пока это сообщение в пути).
        let prefetched = self.prefetched.lock().ok().and_then(|mut cache| {
            let queue = cache.get_mut(name)?;
            let mut found = None;
            while let Some((response, at)) = queue.pop_front() {
                if prefetch_fresh(at, now) {
                    found = Some(response);
                    break;
                }
            }
            if queue.is_empty() {
                cache.remove(name);
            }
            found
        });
        if let Some(found) = prefetched {
            return Ok(found);
        }
        if let Some(found) = self.checked_discovery(name, now) {
            return Ok(found);
        }
        self.discover_for_send(name, now)
    }

    /// Discovery для квитанций и «печатает»: ответ не старше
    /// [`RECENT_DISCOVERY_MILLIS`] берётся из памяти. Прежде каждая
    /// квитанция спрашивала сервер заново — через Tor это лишний круг в
    /// секунды на каждое прочитанное сообщение. Ключи из памяти
    /// проверяются так же, как свежие.
    ///
    /// 🔐 Только для служебного, которое человек не пишет: сообщение,
    /// реакция, правка спрашивают свежий ответ ([`Client::discover_for_send`]),
    /// и подменённый ключ замечается на первом же из них.
    fn discover_for_receipt(&self, name: &str, now: Timestamp) -> Result<DiscoveryResponse> {
        if let Some(found) = self.checked_discovery(name, now) {
            return Ok(found);
        }
        if let Some(found) = self.recent_discovery(name, now) {
            return Ok(found);
        }
        self.discover_for_send(name, now)
    }

    /// Заранее — discovery для квитанции или «печатает» этому собеседнику
    /// (`Client::discover_for_receipt`). Платформа зовёт вне замка ядра:
    /// сетевой запрос не держит ядро, и сообщение человека не ждёт за
    /// квитанцией. Есть недавний ответ — сети нет.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Network`] — сервер недоступен (квитанция спросит сама).
    pub fn warm_receipt_discovery(&self, peer_username: &str, now: Timestamp) -> Result<()> {
        let name = canonical_username(peer_username)?;
        self.discover_for_receipt(&name, now).map(|_| ())
    }

    fn discover_for_send(&self, name: &str, now: Timestamp) -> Result<DiscoveryResponse> {
        // Та же группа, что у отправки этому человеку: спрошенный заранее
        // discovery греет ровно ту цепочку, которой пойдёт конверт.
        let _group = gasapp_net::client::Grouping::peer(name);
        match self.api.discover(name) {
            Ok(found) => {
                self.fresh_discovery(&found);
                if let Ok(mut cache) = self.discovered.lock() {
                    cache.insert(name.to_owned(), (found.clone(), now));
                }

                Ok(found)
            }
            Err(GasAppError::Network) => self
                .discovered
                .lock()
                .ok()
                .and_then(|cache| cache.get(name).cloned())
                .filter(|(_, at)| {
                    now.as_millis().saturating_sub(at.as_millis()) <= DISCOVERY_FALLBACK_MILLIS
                })
                .map(|(found, _)| found)
                .ok_or(GasAppError::Network),
            Err(error) => Err(error),
        }
    }

    /// Есть ли свежий заранее запрошенный discovery для отправки этому
    /// собеседнику ([`Client::prefetch_discovery`]).
    #[must_use]
    pub fn has_prefetched(&self, peer_username: &str, now: Timestamp) -> bool {
        let Ok(name) = canonical_username(peer_username) else {
            return false;
        };
        self.prefetched_count(&name, now) > 0
    }

    /// Сколько свежих заранее запрошенных ответов ждёт отправок этому
    /// собеседнику.
    #[must_use]
    pub fn prefetched_count(&self, peer_username: &str, now: Timestamp) -> usize {
        let Ok(name) = canonical_username(peer_username) else {
            return 0;
        };
        self.prefetched.lock().ok().map_or(0, |cache| {
            cache.get(&name).map_or(0, |queue| {
                queue
                    .iter()
                    .filter(|(_, at)| prefetch_fresh(*at, now))
                    .count()
            })
        })
    }

    /// Ответ discovery не старше [`RECENT_DISCOVERY_MILLIS`].
    fn recent_discovery(&self, name: &str, now: Timestamp) -> Option<DiscoveryResponse> {
        self.discovered
            .lock()
            .ok()
            .and_then(|cache| cache.get(name).cloned())
            .filter(|(_, at)| {
                (0..=RECENT_DISCOVERY_MILLIS)
                    .contains(&now.as_millis().saturating_sub(at.as_millis()))
            })
            .map(|(found, _)| found)
    }

    /// Заранее — discovery собеседника для следующей отправки: чат открыт
    /// или человек печатает. Отправка возьмёт его один раз, если он не
    /// старше 20 секунд, и проверит так же, как свежий (ключ, половина,
    /// список устройств): дыр это не открывает — только экономит запрос.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Network`] — сервер недоступен (не страшно: отправка
    /// спросит сама).
    pub fn prefetch_discovery(&self, peer_username: &str, now: Timestamp) -> Result<()> {
        let name = canonical_username(peer_username)?;
        // Отправка возьмёт запомненный ответ, который узел сверяет
        // (`checked_discovery`): запрос заранее был бы лишним.
        if self.has_checked_discovery(&name, now) {
            return Ok(());
        }
        let started = std::time::Instant::now();
        if let Ok(mut flying) = self.prefetching.lock() {
            flying.entry(name.clone()).or_default().push(started);
        }
        let found = self.api.discover(&name);
        if let Ok(found) = &found {
            self.fresh_discovery(found);
            if let Ok(mut cache) = self.discovered.lock() {
                cache.insert(name.clone(), (found.clone(), now));
            }
            if let Ok(mut cache) = self.prefetched.lock() {
                let queue = cache.entry(name.clone()).or_default();
                queue.retain(|(_, at)| prefetch_fresh(*at, now));
                while queue.len() >= PREFETCH_QUEUE {
                    queue.pop_front();
                }
                queue.push_back((found.clone(), now));
            }
        }
        // Вернулся — и с ответом, и без: ждущие решают сами
        // ([`Client::ensure_discovery`]).
        if let Ok(mut flying) = self.prefetching.lock() {
            if let Some(list) = flying.get_mut(&name) {
                if let Some(at) = list.iter().position(|at| *at == started) {
                    list.swap_remove(at);
                }
                if list.is_empty() {
                    flying.remove(&name);
                }
            }
        }
        self.prefetch_done.notify_all();
        found.map(|_| ())
    }

    /// Идёт ли сейчас заранее запрошенный discovery этого собеседника:
    /// второй такой же не нужен — отправка возьмёт этот.
    #[must_use]
    pub fn prefetch_in_flight(&self, peer_username: &str) -> bool {
        let Ok(name) = canonical_username(peer_username) else {
            return false;
        };
        self.prefetching
            .lock()
            .is_ok_and(|flying| flying.contains_key(&name))
    }

    /// Discovery для ближайшей отправки этому собеседнику — вне замка
    /// ядра, перед ней. Готовый заранее есть — ничего. Запрошенный заранее
    /// ещё в пути (человек начал печатать и отправил раньше, чем пришёл
    /// ответ) — дождаться его, не дольше `PREFETCH_JOIN` от его начала:
    /// свой запрос через Tor с нуля пришёл бы позже. Иначе — свой.
    ///
    /// 🔐 Ничего не ослабляет: дождавшийся ответ — тот же одноразовый
    /// заранее запрошенный, и отправка проверяет его как свежий.
    ///
    /// # Errors
    ///
    /// Как у [`Client::prefetch_discovery`] (не страшно: отправка спросит
    /// сама).
    pub fn ensure_discovery(&self, peer_username: &str, now: Timestamp) -> Result<()> {
        let name = canonical_username(peer_username)?;
        if self.prefetched_count(&name, now) > 0 || self.join_prefetch(&name, now) {
            return Ok(());
        }
        self.prefetch_discovery(&name, now)
    }

    /// Всё сетевое первого контакта — вне замка ядра, перед отправкой:
    /// discovery собеседника ([`Client::ensure_discovery`]) и prekey-бандлы
    /// тех его устройств, с которыми сессии ещё нет.
    ///
    /// ⚡ Бандл нужен только новой сессии, и прежде отправка брала его
    /// **внутри** замка ядра: первое сообщение новому собеседнику ждало
    /// два круга через Tor подряд (discovery, потом бандл) — замеры
    /// показывали удержание ядра до четырёх секунд, и всё это время
    /// не шло ни чтение переписки, ни приём.
    ///
    /// 🔐 Бандл берётся **только** когда сессии с устройством нет,
    /// то есть ровно тогда, когда его возьмёт сама отправка: иначе
    /// каждое касание чата вычёркивало бы одноразовый предключ из пула
    /// собеседника (`maintain_prekeys` объясняет цену). Проверки ключей
    /// от этого не меняются: бандл сверяется с проверенным identity уже
    /// при отправке (`send_own_access_key`).
    ///
    /// # Errors
    ///
    /// Как у [`Client::ensure_discovery`]. Отказ бандла не ошибка:
    /// отправка возьмёт его сама.
    pub fn prefetch_for_send(&self, peer_username: &str, now: Timestamp) -> Result<()> {
        let name = canonical_username(peer_username)?;
        self.ensure_discovery(&name, now)?;
        // Сбой тут ничего не ломает: бандл возьмёт отправка.
        let _ = self.prefetch_bundles(&name, now);

        Ok(())
    }

    /// Prekey-бандлы устройств собеседника, с которыми сессии ещё нет
    /// ([`Client::prefetch_for_send`]).
    fn prefetch_bundles(&self, name: &str, now: Timestamp) -> Result<()> {
        // Та же группа, что у отправки: бандл идёт цепочкой, которой
        // пойдёт конверт (`gasapp_net::client::Grouping`).
        let _group = gasapp_net::client::Grouping::peer(name);
        let Some(peer) = self.peeked_discovery(name, now) else {
            return Ok(());
        };
        let peer_identity = parse_public_key(&peer.identity_key)?;
        // 🔐 Только проверки без записи: заранее, вне замка ядра, ничего
        // не запоминается — запомнит отправка (`verified_peer_pq`).
        let (Some(public), Some(binding)) = (&peer.pq_identity_key, &peer.identity_binding) else {
            return Ok(());
        };
        let peer_pq = unhex(public)?;
        gasapp_protocol::pq_identity::verify_binding(&peer_identity, &peer_pq, &unhex(binding)?)?;
        let peer_kem = verified_sealed_kem(&peer, &peer_identity, &peer_pq)?;

        let identity = self.own_identity()?;
        let chat_id = derive_chat_id(&self.own_account(&identity)?, &peer_identity);

        for target in self.peer_targets(&peer, &peer_identity, &peer_pq, &peer_kem, now)? {
            let session_id = session::device_session_id(&chat_id, &peer_identity, &target.identity);
            if self.storage.load_session(&session_id)?.is_some()
                || self.bundle_ready(&target.device_id, now)
            {
                continue;
            }
            let response = self.api.fetch_bundle(&target.device_id)?;
            self.remember_bundle(&target.device_id, response, now);
        }

        Ok(())
    }

    /// Последний свежий discovery, взятый заранее, — **не** забирая его
    /// из очереди: он достанется сообщению (`discover_for_message`).
    fn peeked_discovery(&self, name: &str, now: Timestamp) -> Option<DiscoveryResponse> {
        self.prefetched.lock().ok().and_then(|cache| {
            cache
                .get(name)?
                .iter()
                .rev()
                .find(|(_, at)| prefetch_fresh(*at, now))
                .map(|(response, _)| response.clone())
        })
    }

    /// Лежит ли заранее взятый бандл этого устройства ([`BUNDLE_HOLD_MILLIS`]).
    fn bundle_ready(&self, device_id: &str, now: Timestamp) -> bool {
        self.bundles
            .lock()
            .ok()
            .and_then(|cache| cache.get(device_id).map(|(_, at)| bundle_fresh(*at, now)))
            .unwrap_or(false)
    }

    fn remember_bundle(&self, device_id: &str, response: BundleResponse, now: Timestamp) {
        let Ok(mut cache) = self.bundles.lock() else {
            return;
        };
        cache.retain(|_, (_, at)| bundle_fresh(*at, now));
        if cache.len() >= BUNDLE_HOLD {
            // Самый старый уступает место: пул помнит немного.
            if let Some(oldest) = cache
                .iter()
                .min_by_key(|(_, (_, at))| at.as_millis())
                .map(|(device, _)| device.clone())
            {
                cache.remove(&oldest);
            }
        }
        cache.insert(device_id.to_owned(), (response, now));
    }

    /// Забирает заранее взятый бандл этого устройства, если он свеж:
    /// каждый бандл — одной новой сессии.
    pub(crate) fn take_bundle(&self, device_id: &str, now: Timestamp) -> Option<BundleResponse> {
        let mut cache = self.bundles.lock().ok()?;
        let (response, at) = cache.remove(device_id)?;

        bundle_fresh(at, now).then_some(response)
    }

    /// Ждёт идущий discovery собеседника ([`Client::ensure_discovery`]):
    /// `true` — готовый ответ есть; `false` — в пути ничего, все вернулись
    /// без ответа или ждать дольше [`PREFETCH_JOIN`] от начала самого
    /// свежего запроса.
    fn join_prefetch(&self, name: &str, now: Timestamp) -> bool {
        let Ok(mut flying) = self.prefetching.lock() else {
            return false;
        };
        loop {
            if self.prefetched_count(name, now) > 0 {
                return true;
            }
            let Some(deadline) = flying
                .get(name)
                .and_then(|started| started.iter().max())
                .and_then(|started| started.checked_add(PREFETCH_JOIN))
            else {
                return false;
            };
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                return false;
            }
            match self.prefetch_done.wait_timeout(flying, left) {
                Ok((guard, _)) => flying = guard,
                Err(_) => return false,
            }
        }
    }

    /// Просит сервер прислать на почту код подтверждения — первый шаг
    /// регистрации.
    ///
    /// Письмо стоит работы (proof-of-work над адресом): операция
    /// занимает около секунды, вызывать её следует в фоне. Повторное
    /// письмо на тот же адрес сервер отправит не раньше чем через минуту.
    ///
    /// # 🔐 Что узнаёт сервер
    ///
    /// Адрес почты — в момент запроса. Хранит он только хеш адреса;
    /// почтовая служба, через которую уходит письмо, адрес видит
    /// (см. политику конфиденциальности).
    ///
    /// # Errors
    ///
    /// * [`GasAppError::InvalidEmail`] — строка не похожа на адрес;
    /// * [`GasAppError::Network`] — сервер недоступен, письмо запрошено
    ///   слишком рано либо сервер не смог его отправить;
    /// * [`GasAppError::Crypto`] — не удалось подобрать proof-of-work.
    pub fn request_email_code(&self, email: &str) -> Result<()> {
        let email = gasapp_net::email::normalize(email).ok_or(GasAppError::InvalidEmail)?;

        // Цена письма растёт с нагрузкой узла, и между «спросил цену»
        // и «прислал решение» она могла подняться: тогда сервер отвечает
        // отказом, и цена спрашивается ещё раз.
        let mut outcome = Err(GasAppError::Network);

        for _ in 0..EMAIL_CODE_ATTEMPTS {
            let terms = self.api.email_challenge()?;

            // 🔐 Сервер, требующий работы на часы, — не нагрузка, а отказ
            // под видом задачи: клиент её не берёт.
            if terms.difficulty > pow::MAX_EMAIL_DIFFICULTY {
                return Err(GasAppError::Network);
            }

            let challenge = pow::email_code_challenge(&email, terms.window);
            let pow_nonce = pow::solve(&challenge, terms.difficulty).ok_or(GasAppError::Crypto)?;

            outcome = self.api.request_email_code(&EmailCodeRequest {
                email: email.clone(),
                pow_nonce,
                window: terms.window,
            });

            if !matches!(outcome, Err(GasAppError::InvalidSignature)) {
                break;
            }
        }

        outcome
    }

    /// Регистрирует новый аккаунт и публикует предключи.
    ///
    /// `email` и `email_code` — адрес почты и код из письма, которое
    /// прислал сервер по [`Client::request_email_code`].
    ///
    /// # Что происходит
    ///
    /// 1. Генерируется identity-пара и пулы предключей.
    /// 2. Решается proof-of-work.
    /// 3. Сервер выдаёт идентификаторы аккаунта и устройства.
    /// 4. Ключи сохраняются локально **до** публикации.
    /// 5. Публичные части предключей уходят на сервер.
    ///
    /// Порядок важен: ключи, опубликованные, но не сохранённые,
    /// означали бы, что нам пишут сообщения, которые мы не можем
    /// расшифровать.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Network`] — сервер недоступен;
    /// [`GasAppError::UsernameTaken`] — имя занято (код из письма при
    /// этом остаётся действительным — можно пробовать другое имя);
    /// [`GasAppError::EmailCodeRejected`] — код из письма не принят;
    /// [`GasAppError::EmailTaken`] — на этот адрес уже есть аккаунт;
    /// [`GasAppError::InvalidEmail`] — строка не похожа на адрес;
    /// [`GasAppError::Storage`] — не удалось сохранить ключи;
    /// [`GasAppError::Crypto`] — не удалось подобрать proof-of-work.
    pub fn register<R: RngCore + CryptoRng>(
        &self,
        username: &str,
        email: &str,
        email_code: &str,
        now: Timestamp,
        rng: &mut R,
    ) -> Result<Account> {
        // 🔐 Только каноничное имя: двойник «аlice» с кириллической «а»
        // сервером отвергается, но и уходить туда ему незачем.
        let username = &canonical_username(username)?;
        let email = gasapp_net::email::normalize(email).ok_or(GasAppError::InvalidEmail)?;
        let identity = prekeys::generate_identity(rng)?;
        // 🔐 Пост-квантовая половина identity — со своим seed
        // (см. `gasapp_protocol::pq_identity`).
        let pq = PqIdentityKeyPair::generate(rng);
        // 🔐 Ключ восстановления аккаунта: им новая установка вернёт
        // себе это имя (см. `gasapp_protocol::account_recovery`).
        let recovery = AccountRecoveryKey::generate(rng)?;
        let device_id = DeviceId::generate();
        let (bundle, secrets) = prekeys::generate(&identity, &pq, device_id, now, rng)?;

        // 🔐 Челлендж выводится из самой регистрации — имени и ключей.
        //
        // Сервер вычисляет его сам и отвергает любой другой: так одно
        // решение годится ровно для одного аккаунта. Прежде челлендж был
        // случайным, и одно решение регистрировало сколько угодно.
        let identity_bytes = identity.public().public().as_bytes();
        let challenge = pow::registration_challenge(username, identity_bytes, identity_bytes);

        let nonce = pow::solve(&challenge, POW_DIFFICULTY).ok_or(GasAppError::Crypto)?;

        let identity_hex = hex(identity_bytes);
        let response = self.api.register(&RegisterRequest {
            username: username.to_owned(),
            identity_key: identity_hex.clone(),
            device_identity_key: identity_hex,
            pq_identity_key: hex(&pq.public()),
            identity_binding: hex(&gasapp_protocol::pq_identity::bind(&identity, &pq)?),
            recovery_key: Some(hex(recovery.public().as_bytes())),
            recovery_pq_key: Some(hex(&recovery.pq_public())),
            // Адрес на устройстве не сохраняется: он нужен серверу
            // один раз, при регистрации.
            email,
            email_code: email_code.trim().to_owned(),
            pow_challenge: hex(&challenge),
            pow_nonce: nonce,
        })?;

        self.storage.set_own_account_recovery(&recovery.secret())?;

        let account = self.finish_enrollment(
            &identity, &pq, &bundle, &secrets, &response, username, now, rng,
        )?;

        // Регистрация состоялась: адрес почты на устройстве больше не
        // нужен (см. `signup`).
        self.clear_pending_registration()?;

        Ok(account)
    }

    /// Возвращает аккаунт на новое устройство по резервной копии —
    /// **с прежним именем**.
    ///
    /// # Как
    ///
    /// 1. Копия восстанавливается в эту (пустую) базу: переписка,
    ///    контакты и секрет ключа восстановления аккаунта.
    /// 2. Создаётся **новая** identity: приватный identity-ключ между
    ///    устройствами не копируется (раздел 13.1).
    /// 3. Ключ восстановления подписывает запрос «перепривяжи аккаунт
    ///    с этим именем к новой identity»; сервер, проверив подпись,
    ///    удаляет прежние устройства и заводит новое.
    ///
    /// Собеседники увидят смену ключа — так и задумано (12.5).
    ///
    /// # Errors
    ///
    /// * [`GasAppError::Crypto`] — не тот ключ копии;
    /// * [`GasAppError::Malformed`] — цепочка копии разорвана;
    /// * [`GasAppError::Uninitialized`] — в копии нет ключа восстановления
    ///   аккаунта или имени (копия сделана до их появления);
    /// * [`GasAppError::Network`] — сервер отказал либо недоступен.
    pub fn recover_account<R: RngCore + CryptoRng>(
        &self,
        backup_key: &RecoveryKey,
        links: &[Vec<u8>],
        now: Timestamp,
        rng: &mut R,
    ) -> Result<(Account, RestoreOutcome)> {
        let outcome = BackupService::new(&self.storage).restore(backup_key, links, now)?;

        let username = outcome.username.clone().ok_or(GasAppError::Uninitialized)?;
        let username = &canonical_username(&username)?;
        let secret = self
            .storage
            .own_account_recovery()?
            .ok_or(GasAppError::Uninitialized)?;
        let recovery = AccountRecoveryKey::from_secret(&secret)?;

        let identity = prekeys::generate_identity(rng)?;
        let pq = PqIdentityKeyPair::generate(rng);
        let device_id = DeviceId::generate();
        let (bundle, secrets) = prekeys::generate(&identity, &pq, device_id, now, rng)?;

        let identity_bytes = identity.public().public().as_bytes();
        let pq_public = pq.public();
        let binding = gasapp_protocol::pq_identity::bind(&identity, &pq)?;
        let request = gasapp_protocol::account_recovery::RecoverRequest {
            username,
            identity_key: identity_bytes,
            device_identity_key: identity_bytes,
            pq_identity_key: &pq_public,
            identity_binding: &binding,
            issued_at_millis: now.as_millis(),
        };

        let response = self.api.recover_account(&RecoverAccountRequest {
            username: username.clone(),
            identity_key: hex(identity_bytes),
            device_identity_key: hex(identity_bytes),
            pq_identity_key: hex(&pq_public),
            identity_binding: hex(&binding),
            issued_at: now.as_millis(),
            signature: hex(&recovery.sign(&request)?),
        })?;

        let account = self.finish_enrollment(
            &identity, &pq, &bundle, &secrets, &response, username, now, rng,
        )?;

        Ok((account, outcome))
    }

    /// Завершает регистрацию или возвращение аккаунта: ключи
    /// в хранилище, предключи и ключ sealed sender — на сервер.
    #[allow(clippy::too_many_arguments)]
    fn finish_enrollment<R: RngCore + CryptoRng>(
        &self,
        identity: &IdentityKeyPair,
        pq: &PqIdentityKeyPair,
        bundle: &PreKeyBundle,
        secrets: &prekeys::PreKeySecrets,
        response: &RegisterResponse,
        username: &str,
        now: Timestamp,
        rng: &mut R,
    ) -> Result<Account> {
        let account_id = parse_uuid(&response.account_id).map(AccountId::from_uuid)?;
        let server_device_id = parse_uuid(&response.device_id).map(DeviceId::from_uuid)?;

        // Сохранение до публикации: см. порядок операций выше.
        self.storage.save_own_keys(
            identity.private().expose_secret(),
            identity.public().public().as_bytes(),
            &secrets.to_bytes()?,
            // Идентификатор, выданный сервером. Прежде здесь стоял
            // литеральный ноль, из-за чего после перезапуска
            // приложение не знало своего устройства и не могло забрать
            // очередь сообщений.
            Some(&server_device_id.to_string()),
            Some(username),
            now,
        )?;
        self.storage.set_account_id(&account_id, now)?;
        // Устройство на сервере новое: отметки о названных токенах — от
        // прежнего, и пуш ушёл бы не туда.
        self.forget_notify_memo()?;
        self.storage.init_own_pq_identity(pq.seed())?;
        // Сервер записал половину вместе с аккаунтом.
        self.storage.mark_own_pq_identity_published(now)?;

        let mut request = publish_request(bundle);
        let (kem_public, kem_signature) = self.sealed_kem_publication(identity, rng)?;
        request.sealed_kem_public = Some(kem_public);
        request.sealed_kem_signature = Some(kem_signature);

        self.api.publish_keys(
            &server_device_id.to_string(),
            &request,
            &DeviceSigner::new(identity, now),
        )?;
        self.storage.mark_own_sealed_kem_published(now)?;

        // Журнал ключей: своё имя проверяется с этой эпохи — раньше
        // под ним стоял прежний ключ (или ничего), и чужим он не был.
        self.kt_start_self_check(now)?;

        // Аккаунт вернули из копии: ключ новый, и переписка переезжает
        // в чаты, выведенные из него. У нового аккаунта контактов нет.
        self.rehome_chats(identity.public().public())?;

        Ok(Account {
            account_id,
            device_id: server_device_id,
            username: username.to_owned(),
        })
    }

    /// Отправляет сообщение контакту, найденному по имени.
    ///
    /// # Errors
    ///
    /// [`GasAppError::SessionNotFound`] — аккаунт не зарегистрирован;
    /// [`GasAppError::Network`] — сервер недоступен;
    /// [`GasAppError::InvalidSignature`] — подписи в bundle не сходятся.
    pub fn send_message<R: RngCore + CryptoRng>(
        &self,
        peer_username: &str,
        text: &str,
        now: Timestamp,
        rng: &mut R,
    ) -> Result<MessageId> {
        self.send_message_with(peer_username, text, None, false, now, rng)
    }

    /// Отправка для интерфейса: возвращается, как только сообщение
    /// доставлено, а копии своим устройствам и сверка журнала ключей —
    /// следом ([`Client::run_post_send`]): часики у сообщения не ждут того,
    /// от чего оно не зависит.
    ///
    /// # Errors
    ///
    /// Как у [`Client::send_message`].
    pub fn send_message_deferred<R: RngCore + CryptoRng>(
        &self,
        peer_username: &str,
        text: &str,
        now: Timestamp,
        rng: &mut R,
    ) -> Result<MessageId> {
        self.send_message_with(peer_username, text, None, true, now, rng)
    }

    /// Ответ на сообщение (цитата) — как [`Client::send_message_deferred`].
    ///
    /// # Errors
    ///
    /// Как у [`Client::send_message`].
    pub fn send_reply_deferred<R: RngCore + CryptoRng>(
        &self,
        peer_username: &str,
        text: &str,
        reply_to: &MessageId,
        now: Timestamp,
        rng: &mut R,
    ) -> Result<MessageId> {
        self.send_message_with(peer_username, text, Some(*reply_to), true, now, rng)
    }

    /// Отложенное после отправки ([`Client::send_message_deferred`]):
    /// копии своим устройствам и сверка журнала ключей.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — ключи не прочитались.
    pub fn run_post_send<R: RngCore + CryptoRng>(&self, now: Timestamp, rng: &mut R) -> Result<()> {
        while self.run_post_send_next(now, rng)? {}
        Ok(())
    }

    /// Отложенное после отправки одному собеседнику — подряд идущее,
    /// одним заходом: замок ядра отпускается между собеседниками, и
    /// следующая отправка не ждёт все сразу (они ходят в сеть). Возвращает,
    /// осталось ли ещё.
    ///
    /// ⚡ Серия сообщений одному собеседнику — копии своим устройствам
    /// одной серией (`copy_series_to_own_devices`), фото и сверка журнала —
    /// один раз, а не по разу на сообщение.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — ключи не прочитались.
    pub fn run_post_send_next<R: RngCore + CryptoRng>(
        &self,
        now: Timestamp,
        rng: &mut R,
    ) -> Result<bool> {
        let (jobs, more) = {
            let mut jobs = self.post_send.lock().map_err(|_| GasAppError::Storage)?;
            let Some((peer, _, _)) = jobs.first() else {
                return Ok(false);
            };
            let peer = *peer;
            let take = jobs
                .iter()
                .take(gasapp_net::client::MAX_SERIES)
                .take_while(|(next, _, _)| *next == peer)
                .count();
            let taken: Vec<_> = jobs.drain(..take).collect();
            (taken, !jobs.is_empty())
        };
        self.run_post_send_jobs(jobs, now, rng)?;
        Ok(more)
    }

    /// Отложенное после отправок одному собеседнику (`jobs` — его).
    fn run_post_send_jobs<R: RngCore + CryptoRng>(
        &self,
        jobs: Vec<(PublicKeyBytes, String, Content)>,
        now: Timestamp,
        rng: &mut R,
    ) -> Result<()> {
        let Some((peer_identity, peer_username, _)) = jobs.first() else {
            return Ok(());
        };
        let (peer_identity, peer_username) = (*peer_identity, peer_username.clone());
        let identity = self.own_identity()?;
        let own = self.own_account(&identity)?;
        // Своё фото собеседнику — после сообщения, а не перед ним.
        let chat_id = derive_chat_id(&own, &peer_identity);
        self.announce_profile_photo(&peer_username, &chat_id, now, rng);
        let contents: Vec<Content> = jobs.into_iter().map(|(_, _, content)| content).collect();
        let _ = self.copy_series_to_own_devices(
            &identity,
            &peer_identity,
            &peer_username,
            &contents,
            now,
            rng,
        );
        let _ = self.kt_gossip_head(&peer_username, now, rng);
        Ok(())
    }

    fn send_message_with<R: RngCore + CryptoRng>(
        &self,
        peer_username: &str,
        text: &str,
        reply_to: Option<MessageId>,
        defer_post_send: bool,
        now: Timestamp,
        rng: &mut R,
    ) -> Result<MessageId> {
        let peer_username = &canonical_username(peer_username)?;
        // 🔐 Одна цепочка Tor на этот разговор (`gasapp_net::client::Grouping`):
        // discovery собеседника и конверты его устройствам идут вместе —
        // то, что сервер и так связывает, — вместо трёх-четырёх построек
        // по 5–15 с. Разным людям — разные цепочки.
        let _group = gasapp_net::client::Grouping::peer(peer_username);

        // Секреты предключей при отправке не нужны: они участвуют
        // только в приёме, когда нам присылают конверт инициации.
        let identity = self.own_identity()?;

        // Идентификатор выбирается до шифрования и уезжает внутри
        // содержимого: по нему собеседник найдёт сообщение, когда придёт
        // правка, удаление или квитанция (см. `Content::Text::id`).
        let message_id = MessageId::generate();

        // Чат с этим именем уже известен — сообщение в переписке сразу,
        // «отправляется», ещё до сети: discovery через Tor — секунды, и
        // прежде вышедший из чата за это время не находил сообщения вовсе,
        // а сбой discovery терял его бесследно.
        let early_chat = self.known_chat_of(peer_username, &identity)?;
        if let Some(chat_id) = &early_chat {
            // Переписку начинаем мы — отметка до записи: запись заводит
            // состояние чата, и `note_outgoing` после неё уже не узнал бы,
            // что чат новый. Принятие чужого запроса — только после
            // проверок ключа (`deliver_text`).
            if self.storage.chat_request_state(chat_id)?.is_none()
                && self.storage.load_session(chat_id)?.is_none()
            {
                self.storage
                    .set_chat_request_state(chat_id, ChatRequest::Outgoing)?;
            }
            self.store_message(chat_id, message_id, text, now, true, MessageStatus::Pending)?;
            if let Some(target) = &reply_to {
                self.storage.set_reply(&message_id, target)?;
            }
            self.storage.touch_chat(chat_id, Some(&message_id), now)?;
        }
        let sent = self.deliver_text(
            peer_username,
            text,
            reply_to,
            message_id,
            &identity,
            early_chat.as_ref(),
            defer_post_send,
            now,
            rng,
        );
        if early_chat.is_some() {
            match &sent {
                Ok(_) => {}
                // 🔐 Ключ не сверен или сменился: этому ключу сообщение не
                // уйдёт и повтором — текст возвращается в поле ввода, а не
                // висит «не отправлено» с предложением повторить.
                Err(GasAppError::IdentityChanged | GasAppError::PeerUnconfirmed) => {
                    let _ = self.storage.delete_message(&message_id, now);
                }
                Err(_) => {
                    let _ =
                        self.storage
                            .set_message_status(&message_id, MessageStatus::Failed, now);
                }
            }
        }
        sent
    }

    /// Чат с известным по имени собеседником — без сети.
    fn known_chat_of(
        &self,
        peer_username: &str,
        identity: &IdentityKeyPair,
    ) -> Result<Option<ChatId>> {
        let Some(peer) = self.storage.contact_identity_by_username(peer_username)? else {
            return Ok(None);
        };
        let Ok(peer) = <[u8; 32]>::try_from(peer.as_slice()).map(PublicKeyBytes::new) else {
            return Ok(None);
        };
        Ok(Some(derive_chat_id(&self.own_account(identity)?, &peer)))
    }

    #[allow(clippy::too_many_arguments)]
    fn deliver_text<R: RngCore + CryptoRng>(
        &self,
        peer_username: &str,
        text: &str,
        reply_to: Option<MessageId>,
        message_id: MessageId,
        identity: &IdentityKeyPair,
        early_chat: Option<&ChatId>,
        defer_post_send: bool,
        now: Timestamp,
        rng: &mut R,
    ) -> Result<MessageId> {
        self.take_discovery_stale(peer_username);
        let sent = self.deliver_text_once(
            peer_username,
            text,
            reply_to,
            message_id,
            identity,
            early_chat,
            defer_post_send,
            now,
            rng,
        );
        // ⚡ Отправка шла по запомненному ответу discovery, а он устарел
        // (`409` либо отказ ключу доступа): ещё раз — со свежим ответом и
        // всеми проверками ключа. Тем же сообщением: доставленное до этого
        // какому-то устройству получатель узнает по номеру и не задвоит.
        if sent.is_err() && self.take_discovery_stale(peer_username) {
            return self.deliver_text_once(
                peer_username,
                text,
                reply_to,
                message_id,
                identity,
                early_chat,
                defer_post_send,
                now,
                rng,
            );
        }
        sent
    }

    #[allow(clippy::too_many_arguments)]
    fn deliver_text_once<R: RngCore + CryptoRng>(
        &self,
        peer_username: &str,
        text: &str,
        reply_to: Option<MessageId>,
        message_id: MessageId,
        identity: &IdentityKeyPair,
        early_chat: Option<&ChatId>,
        defer_post_send: bool,
        now: Timestamp,
        rng: &mut R,
    ) -> Result<MessageId> {
        let peer = self.discover_for_message(peer_username, now)?;
        let peer_identity = parse_public_key(&peer.identity_key)?;

        // 🔐 До шифрования: ключ, названный сервером, обязан быть тем,
        // что известен для этого имени (см. `check_advertised_identity`).
        self.check_advertised_identity(
            peer_username,
            &peer_identity,
            peer.pq_identity_key.as_deref(),
            now,
        )?;

        // 🔐 Пост-квантовая половина identity получателя — привязанная
        // и сверенная с запомненной (см. `client::pq`).
        let peer_pq = self.verified_peer_pq(&peer, &peer_identity, now)?;

        // 🔐 Ключ ML-KEM sealed sender получателя — с проверенной
        // гибридной подписью (см. `verified_sealed_kem`).
        let peer_kem = verified_sealed_kem(&peer, &peer_identity, &peer_pq)?;

        let chat_id = derive_chat_id(&self.own_account(identity)?, &peer_identity);

        // Записанное заранее лежит в другом чате (ключ под этим именем
        // сменился и был принят) — переносится сюда.
        if early_chat.is_some_and(|early| *early != chat_id) {
            self.storage.delete_message(&message_id, now)?;
        }

        // Чат без своего таймера следует общему: собеседник узнаёт срок
        // до сообщения, чтобы оно исчезло и у него (`client::timers`).
        self.announce_default_timer(peer_username, &chat_id, now, rng);
        // Своё фото — после сообщения (ниже и в `run_post_send`): прежде
        // сообщение ждало, пока через Tor уйдёт снимок.

        // Тело сообщения — структурированное содержимое, а не голый
        // текст: получатель обязан отличить текст от реакции и правки,
        // и это различие лежит под шифрованием.
        let content = Content::Text {
            body: text.to_owned(),
            reply_to: reply_to.map(|target| *target.as_uuid().as_bytes()),
            id: *message_id.as_uuid().as_bytes(),
        };
        let plaintext = Plaintext::new(content.to_bytes()?);

        // Существующая сессия продолжается; иначе устанавливается новая.
        // Проверка идёт по хранилищу, а не по наличию контакта: сессия
        // может отсутствовать и у знакомого контакта — например, после
        // восстановления из резервной копии.
        let existing = self.storage.load_session(&chat_id)?;

        self.note_outgoing(&chat_id, existing.is_none())?;

        // Сообщение записывается до сети: дальше — обмен ключом доступа
        // с proof-of-work и доставка через Tor, и сбой любого из них
        // прежде терял текст бесследно (он был только в поле ввода).
        // Теперь неудача оставляет его в переписке «не отправленным».
        //
        // Уже записанное в этот чат (очередь отправки, `client::outbox`,
        // либо известный чат в `send_message_with`) не трогается: иначе
        // повтор из очереди поднимал бы переписку наверх списка временем
        // доставки и закрывал бы её превью более новым входящим.
        if early_chat != Some(&chat_id) {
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
        }

        let delivered = self
            .peer_targets(&peer, &peer_identity, &peer_pq, &peer_kem, now)
            .and_then(|targets| {
                self.send_to_devices(
                    identity,
                    &chat_id,
                    &peer_identity,
                    &targets,
                    &plaintext,
                    false,
                    now,
                    rng,
                )
            });
        let numbers = match delivered {
            Ok(numbers) => numbers,
            Err(error) => {
                let _ = self
                    .storage
                    .set_message_status(&message_id, MessageStatus::Failed, now);
                return Err(error);
            }
        };

        self.storage
            .set_message_status(&message_id, MessageStatus::Sent, now)?;
        self.note_envelopes(&chat_id, &message_id, &numbers, now);

        if defer_post_send {
            // Сообщение ушло — остальное следом (`run_post_send`).
            self.post_send
                .lock()
                .map_err(|_| GasAppError::Storage)?
                .push((peer_identity, peer_username.to_owned(), content));
            return Ok(message_id);
        }

        // Своё фото — если собеседник ещё не получил последнее.
        self.announce_profile_photo(peer_username, &chat_id, now, rng);

        // Копия — своим устройствам (`client::devices`). Сбой не мешает
        // сообщению: оно уже ушло собеседнику.
        let _ =
            self.copy_to_own_devices(identity, &peer_identity, peer_username, &content, now, rng);

        // Сверка журнала ключей с собеседником (§9.7) — не чаще раза
        // в сутки. Сбой не мешает сообщению: оно уже ушло.
        let _ = self.kt_gossip_head(peer_username, now, rng);

        Ok(message_id)
    }

    /// Отправляет реакцию на сообщение.
    ///
    /// Пустая строка снимает реакцию: отдельная операция «снять»
    /// означала бы два пути к одному состоянию, которые легко
    /// рассогласовать.
    ///
    /// # Errors
    ///
    /// Те же, что у [`Client::send_message`].
    pub fn send_reaction<R: RngCore + CryptoRng>(
        &self,
        peer_username: &str,
        target: &MessageId,
        emoji: &str,
        now: Timestamp,
        rng: &mut R,
    ) -> Result<()> {
        self.send_content(
            peer_username,
            &Content::Reaction {
                target: *target.as_uuid().as_bytes(),
                emoji: emoji.to_owned(),
            },
            now,
            rng,
        )?;

        // Своя реакция — у себя, под сообщением.
        let emoji = (!emoji.is_empty()).then_some(emoji);
        self.storage.set_reaction(target, true, emoji, now)?;

        Ok(())
    }

    /// Правит ранее отправленное сообщение.
    ///
    /// 🔐 Правка не скрывает исходный текст: получатель уже видел его
    /// и мог запомнить. Интерфейс обязан помечать правленые сообщения,
    /// иначе отправитель мог бы переписать разговор задним числом.
    ///
    /// # Errors
    ///
    /// Те же, что у [`Client::send_message`].
    pub fn edit_message<R: RngCore + CryptoRng>(
        &self,
        peer_username: &str,
        target: &MessageId,
        text: &str,
        now: Timestamp,
        rng: &mut R,
    ) -> Result<()> {
        self.storage.edit_message(target, text, now)?;

        // Чат здесь не нужен: своя копия таких сообщений не хранится.
        self.send_content(
            peer_username,
            &Content::Edit {
                target: *target.as_uuid().as_bytes(),
                body: text.to_owned(),
            },
            now,
            rng,
        )?;

        Ok(())
    }

    /// Просит собеседника удалить сообщение.
    ///
    /// 🔐 Это просьба, а не гарантия: получатель уже видел сообщение
    /// и мог снять экран. Интерфейс обязан говорить «запрошено
    /// удаление», а не «удалено у собеседника».
    ///
    /// # Errors
    ///
    /// Те же, что у [`Client::send_message`].
    pub fn delete_for_everyone<R: RngCore + CryptoRng>(
        &self,
        peer_username: &str,
        target: &MessageId,
        now: Timestamp,
        rng: &mut R,
    ) -> Result<()> {
        // Своё удаляется сразу, не дожидаясь отправки: если сеть
        // недоступна, пользователь всё равно должен перестать видеть
        // сообщение у себя.
        self.storage.delete_message(target, now)?;

        // Чат здесь не нужен: своя копия таких сообщений не хранится.
        self.send_content(
            peer_username,
            &Content::Delete {
                target: *target.as_uuid().as_bytes(),
            },
            now,
            rng,
        )?;

        Ok(())
    }

    /// Сообщает, что пользователь печатает.
    ///
    /// 🔐 Молча ничего не делает, если передача присутствия выключена.
    /// Отказ с ошибкой был бы хуже: вызывающий код стал бы её
    /// показывать, и пользователь получал бы предупреждение за то,
    /// что не включил функцию, которую сознательно оставил выключенной.
    ///
    /// # Errors
    ///
    /// Те же, что у [`Client::send_message`], если отправка состоялась.
    pub fn send_typing<R: RngCore + CryptoRng>(
        &self,
        peer_username: &str,
        active: bool,
        now: Timestamp,
        rng: &mut R,
    ) -> Result<()> {
        if !self.storage.presence_sharing_enabled()? || self.request_pending_with(peer_username)? {
            return Ok(());
        }

        self.send_content(peer_username, &Content::Typing { active }, now, rng)?;

        Ok(())
    }

    /// Отправляет квитанцию о прочтении.
    ///
    /// 🔐 Как и индикатор набора, требует включённой настройки.
    ///
    /// Квитанция указывает последнее прочитанное сообщение, а не
    /// каждое: открытие чата с сотней непрочитанных иначе породило бы
    /// сто сообщений, и по их числу собеседник узнал бы, сколько
    /// накопилось.
    ///
    /// # Errors
    ///
    /// Те же, что у [`Client::send_message`], если отправка состоялась.
    pub fn send_read_receipt<R: RngCore + CryptoRng>(
        &self,
        peer_username: &str,
        until: &MessageId,
        now: Timestamp,
        rng: &mut R,
    ) -> Result<()> {
        // 🔐 Непринятому запросу квитанций нет: они подтвердили бы
        // незнакомцу, что человек в сети и прочёл, до его согласия.
        if !self.storage.presence_sharing_enabled()? || self.request_pending_with(peer_username)? {
            return Ok(());
        }

        // Чат здесь не нужен: своя копия таких сообщений не хранится.
        self.send_content(
            peer_username,
            &Content::ReadReceipt {
                until: *until.as_uuid().as_bytes(),
            },
            now,
            rng,
        )?;

        Ok(())
    }

    /// Включает или выключает передачу присутствия.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — запись не удалась.
    pub fn set_presence_sharing(&self, enabled: bool) -> Result<()> {
        self.storage.set_presence_sharing(enabled)
    }

    /// Включена ли передача присутствия.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — чтение не удалось.
    pub fn presence_sharing_enabled(&self) -> Result<bool> {
        self.storage.presence_sharing_enabled()
    }
    /// Отправляет произвольное содержимое.
    ///
    /// Общий путь для текста, реакций, правок и удалений: разница
    /// только в теле, и дублировать вокруг него установку сессии
    /// значило бы завести несколько мест, где её можно сделать
    /// по-разному.
    ///
    /// Возвращает чат, в который ушло содержимое: вызывающему он нужен,
    /// чтобы сохранить свою копию сообщения, а выводить его второй раз
    /// значило бы повторить discovery.
    fn send_content<R: RngCore + CryptoRng>(
        &self,
        peer_username: &str,
        content: &Content,
        now: Timestamp,
        rng: &mut R,
    ) -> Result<ChatId> {
        self.send_content_with(peer_username, content, true, now, rng)
    }

    /// [`Client::send_content`]; `copy_to_own` — копировать ли своим
    /// устройствам (объявление общего таймера — нет: на них свой общий).
    ///
    /// ⚡ Отправка шла по запомненному ответу discovery, а он устарел
    /// (`409` либо отказ ключу доступа): ещё раз — со свежим ответом и
    /// всеми проверками ключа, как у текста (`Client::deliver_text`).
    /// Прежде вложение, удаление, правка, реакция и закреп не повторялись:
    /// `409` доходил до человека как «нет сети», хотя текст в ту же
    /// переписку уходил. Повтор — тем же содержимым: вложение получатель
    /// узнает по номеру, а правка, реакция, удаление и закреп задают
    /// состояние — повторно они ничего не меняют.
    fn send_content_with<R: RngCore + CryptoRng>(
        &self,
        peer_username: &str,
        content: &Content,
        copy_to_own: bool,
        now: Timestamp,
        rng: &mut R,
    ) -> Result<ChatId> {
        let peer_username = &canonical_username(peer_username)?;
        self.take_discovery_stale(peer_username);
        let sent = self.send_content_once(peer_username, content, copy_to_own, now, rng);
        if sent.is_err() && self.take_discovery_stale(peer_username) {
            return self.send_content_once(peer_username, content, copy_to_own, now, rng);
        }
        sent
    }

    fn send_content_once<R: RngCore + CryptoRng>(
        &self,
        peer_username: &str,
        content: &Content,
        copy_to_own: bool,
        now: Timestamp,
        rng: &mut R,
    ) -> Result<ChatId> {
        // 🔐 Одна цепочка Tor на этот разговор (`gasapp_net::client::Grouping`):
        // discovery собеседника и конверты его устройствам идут вместе —
        // то, что сервер и так связывает, — вместо трёх-четырёх построек
        // по 5–15 с. Разным людям — разные цепочки.
        let _group = gasapp_net::client::Grouping::peer(peer_username);
        let identity = self.own_identity()?;
        let visible = matches!(content, Content::Attachments { .. });

        // Вложение — как текст: discovery, запрошенный заранее, годится.
        let peer = match content {
            // Видимое человеку — свежий ответ, запрошенный платформой
            // заранее вне замка ядра (один раз и не старше 20 с), иначе
            // спросить здесь: тот же свежий discovery, что и прежде.
            Content::Attachments { .. }
            | Content::Reaction { .. }
            | Content::Edit { .. }
            | Content::Delete { .. }
            | Content::Pin { .. } => self.discover_for_message(peer_username, now)?,
            // Служебное, которое человек не пишет, — и то, что уходит следом
            // за сообщением (`run_post_send`): своё фото и вершина журнала
            // ключей. Сообщение только что ушло со свежим ответом, и тот
            // годится. Прежде они спрашивали discovery сами, держа замок
            // ядра круг через Tor, и написанное в это время ждало его
            // (секунды; раз в сутки — вершина, при новом фото — фото).
            Content::ReadReceipt { .. }
            | Content::DeliveryReceipt { .. }
            | Content::Typing { .. }
            | Content::ProfilePhoto { .. }
            | Content::KtHead { .. } => self.discover_for_receipt(peer_username, now)?,
            _ => self.discover_for_send(peer_username, now)?,
        };
        let peer_identity = parse_public_key(&peer.identity_key)?;

        // 🔐 Та же проверка, что в `send_message`: реакция, правка
        // и вложение уходят тем же ключом, что и текст.
        self.check_advertised_identity(
            peer_username,
            &peer_identity,
            peer.pq_identity_key.as_deref(),
            now,
        )?;

        let peer_pq = self.verified_peer_pq(&peer, &peer_identity, now)?;
        let peer_kem = verified_sealed_kem(&peer, &peer_identity, &peer_pq)?;

        let chat_id = derive_chat_id(&self.own_account(&identity)?, &peer_identity);

        // Вложение в чате без своего таймера — общий срок собеседнику до
        // него, как перед текстом (`client::timers`).
        if visible {
            self.announce_default_timer(peer_username, &chat_id, now, rng);
        }

        let plaintext = Plaintext::new(content.to_bytes()?);

        // 🔐 Ключ доступа sealed sender уходит собеседнику раньше
        // содержимого (см. модуль `sealed`): новой сессии — первым
        // сообщением, существующей — если собеседник начинал сессию
        // заново и нашего ключа у него, возможно, нет. Иначе его ответы
        // так и шли бы незапечатанными, раскрывая серверу отправителя.
        let existing = self.storage.load_session(&chat_id)?;

        self.note_outgoing(&chat_id, existing.is_none())?;

        // Каждому устройству собеседника — своя сессия и доставка
        // (`client::devices`).
        let targets = self.peer_targets(&peer, &peer_identity, &peer_pq, &peer_kem, now)?;
        let numbers = self.send_to_devices(
            &identity,
            &chat_id,
            &peer_identity,
            &targets,
            &plaintext,
            content.is_quiet(),
            now,
            rng,
        )?;
        // Галочки есть только у показанного в переписке: вложение.
        if let Content::Attachments { id, .. } = content {
            let id = MessageId::from_uuid(uuid::Uuid::from_bytes(*id));
            self.note_envelopes(&chat_id, &id, &numbers, now);
        }

        // Своё фото — после вложения, а не перед ним.
        if visible {
            self.announce_profile_photo(peer_username, &chat_id, now, rng);
        }

        // Видимое в переписке и таймер исчезающих — копией своим
        // устройствам: иначе на них сообщения жили бы вечно.
        if copy_to_own
            && matches!(
                content,
                Content::Attachments { .. }
                    | Content::Edit { .. }
                    | Content::Delete { .. }
                    | Content::DisappearingTimer { .. }
            )
        {
            let _ = self.copy_to_own_devices(
                &identity,
                &peer_identity,
                peer_username,
                content,
                now,
                rng,
            );
        }

        Ok(chat_id)
    }

    /// Забирает и расшифровывает входящие сообщения.
    ///
    /// Возвращает число принятых сообщений. Служебные — ключ доступа
    /// sealed sender — не считаются: их число ушло бы в интерфейс
    /// как новые сообщения, которых пользователь не увидит.
    ///
    /// Конверты, которые не
    /// удалось расшифровать, пропускаются, а не прерывают приём:
    /// одно повреждённое сообщение не должно блокировать остальные.
    ///
    /// # Errors
    ///
    /// [`GasAppError::SessionNotFound`] — аккаунт не зарегистрирован;
    /// [`GasAppError::Network`] — сервер недоступен.
    // Длина — прямое следствие конвейера на один конверт: разворачивание,
    // расшифровка, привязка, разбор, применение, подтверждение. Шаги идут
    // строго подряд и делят состояние цикла; дробление на функции
    // протаскивало бы через каждую половину этого состояния.
    pub fn receive_messages(&self, device_id: &str, now: Timestamp) -> Result<usize> {
        self.receive(device_id, now, false)
    }

    /// Приём для интерфейса: сообщения сохраняются и показываются сразу, а
    /// подтверждение сервера — следом ([`Client::flush_acknowledgements`]),
    /// не задерживая показ на сетевой запрос.
    ///
    /// Неотправленные подтверждения прошлого приёма уходят до запроса
    /// очереди: иначе сервер выдал бы те же конверты снова.
    ///
    /// # Errors
    ///
    /// Как у [`Client::receive_messages`].
    pub fn receive_messages_deferred(&self, device_id: &str, now: Timestamp) -> Result<usize> {
        // Не ушли — не беда: повторно выданное узнаётся по отметке
        // «обработан» и подтверждается молча; приём не останавливается.
        let _ = self.flush_acknowledgements(device_id, now);
        self.receive(device_id, now, true)
    }

    /// Сетевая половина приёма для интерфейса: отложенные подтверждения
    /// и очередь сервера. Состояния сессий не касается — платформа зовёт
    /// её вне общего замка ядра, и отправка не ждёт за медленным Tor.
    /// Вторая половина — [`Client::process_incoming`].
    ///
    /// # Errors
    ///
    /// Как у [`Client::receive_messages`].
    pub fn fetch_incoming(&self, device_id: &str, now: Timestamp) -> Result<Vec<EnvelopeResponse>> {
        self.fetch_incoming_waiting(device_id, 0, now)
    }

    /// [`Client::fetch_incoming`] с ожиданием на стороне узла: пустую
    /// очередь он держит до `wait_secs` секунд, пока не придёт конверт.
    ///
    /// Для тех, у кого нет сокета уведомлений, — движка бота. Приложение
    /// получает конверты прямо в сокет и ожидания не просит: держать
    /// открытый поток через Tor дороже, чем слушать уже открытый сокет.
    ///
    /// # Errors
    ///
    /// Как у [`Client::receive_messages`].
    pub fn fetch_incoming_waiting(
        &self,
        device_id: &str,
        wait_secs: u32,
        now: Timestamp,
    ) -> Result<Vec<EnvelopeResponse>> {
        // Не ушли — не беда: повторно выданное узнаётся по отметке
        // «обработан» и подтверждается молча; приём не останавливается.
        let _ = self.flush_acknowledgements(device_id, now);
        let identity = self.own_identity()?;
        self.api
            .fetch_envelopes_waiting(device_id, wait_secs, &DeviceSigner::new(&identity, now))
    }

    /// Вторая половина приёма ([`Client::fetch_incoming`]): расшифровка и
    /// сохранение — под замком ядра; подтверждения — отложенные
    /// ([`Client::flush_acknowledgements`]).
    ///
    /// Два приёма, забравшие одни и те же конверты, не дублируют
    /// сообщений: второй узнаёт их по отметке «обработан».
    ///
    /// # Errors
    ///
    /// Как у [`Client::receive_messages`].
    pub fn process_incoming(
        &self,
        device_id: &str,
        envelopes: Vec<EnvelopeResponse>,
        now: Timestamp,
    ) -> Result<usize> {
        self.process(device_id, envelopes, now, true)
    }

    /// Конверты, присланные сервером прямо по сокету (`{"envelopes":[…],
    /// "more":bool}`): та же обработка, что у очереди, без запроса за ней.
    /// Подтверждение — отложенное ([`Client::flush_acknowledgements`]).
    /// Возвращает [`Pushed`]: сколько принято, сколько конвертов пришло и
    /// ждёт ли на сервере ещё (`more` — забрать очередь запросом).
    ///
    /// 🔐 Сокет подписан устройством, конверты — тот же шифр, что в
    /// очереди; повторно присланное узнаётся по отметке «обработан».
    ///
    /// # Errors
    ///
    /// [`GasAppError::Malformed`] — не тот формат или больше предела;
    /// прочие — как у приёма очереди.
    pub fn process_pushed(&self, device_id: &str, json: &str, now: Timestamp) -> Result<Pushed> {
        if json.len() > MAX_PUSHED_BYTES {
            return Err(GasAppError::Malformed);
        }
        let mut value: serde_json::Value =
            serde_json::from_str(json).map_err(|_| GasAppError::Malformed)?;
        let more = value
            .get("more")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        let socket_acks = value
            .get("ack")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        let envelopes: Vec<EnvelopeResponse> = serde_json::from_value(
            value
                .get_mut("envelopes")
                .map(serde_json::Value::take)
                .ok_or(GasAppError::Malformed)?,
        )
        .map_err(|_| GasAppError::Malformed)?;
        let count = envelopes.len();
        if count > MAX_PUSHED_ENVELOPES {
            return Err(GasAppError::Malformed);
        }
        let accepted = self.process(device_id, envelopes, now, true)?;
        Ok(Pushed {
            accepted,
            envelopes: count,
            more,
            socket_acks,
        })
    }

    /// Забирает отложенные подтверждения — до [`MAX_SOCKET_ACKS`] — для
    /// отправки кадром сокета `{"ack":[…]}` (узел умеет, см.
    /// [`Pushed::socket_acks`]). Кадр не ушёл — вернуть
    /// ([`Client::return_acknowledgements`]): иначе сервер прислал бы
    /// конверты снова.
    ///
    /// 🔐 Только сохранённое: отложенные подтверждения появляются после
    /// фиксации пачки (`Client::process`).
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — замок отравлен.
    pub fn take_acknowledgements(&self) -> Result<Vec<String>> {
        let mut pending = self
            .deferred_acks
            .lock()
            .map_err(|_| GasAppError::Storage)?;
        let take = pending.len().min(MAX_SOCKET_ACKS);
        Ok(pending.drain(..take).collect())
    }

    /// Возвращает подтверждения, не ушедшие кадром сокета: уйдут
    /// запросом ([`Client::flush_acknowledgements`]).
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — замок отравлен.
    pub fn return_acknowledgements(&self, ids: Vec<String>) -> Result<()> {
        self.deferred_acks
            .lock()
            .map_err(|_| GasAppError::Storage)?
            .extend(ids);
        Ok(())
    }

    /// Отправляет отложенные подтверждения приёма одним запросом.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Network`] — сервер недоступен (подтверждения
    /// остаются и уйдут со следующим приёмом).
    pub fn flush_acknowledgements(&self, device_id: &str, now: Timestamp) -> Result<()> {
        let pending = std::mem::take(
            &mut *self
                .deferred_acks
                .lock()
                .map_err(|_| GasAppError::Storage)?,
        );
        if pending.is_empty() {
            return Ok(());
        }
        let identity = self.own_identity()?;
        if let Err(error) =
            self.api
                .acknowledge_batch(device_id, &pending, &DeviceSigner::new(&identity, now))
        {
            // Сеть — вернуть и попробовать со следующим приёмом. Иное (сервер
            // отказал) — не копить: повторно выданное узнается по отметке
            // «обработан» и подтвердится молча.
            if matches!(error, GasAppError::Network) {
                if let Ok(mut deferred) = self.deferred_acks.lock() {
                    deferred.extend(pending);
                }
            }
            return Err(error);
        }
        Ok(())
    }

    fn receive(&self, device_id: &str, now: Timestamp, defer_acks: bool) -> Result<usize> {
        let identity = self.own_identity()?;
        let envelopes = self
            .api
            .fetch_envelopes(device_id, &DeviceSigner::new(&identity, now))?;
        let accepted = self.process(device_id, envelopes, now, defer_acks)?;
        self.run_after_receive(now)?;
        Ok(accepted)
    }

    /// Отложить сетевое дело приёма до [`Client::run_after_receive`].
    fn defer_after_receive(&self, work: AfterReceive) {
        if let Ok(mut pending) = self.after_receive.lock() {
            if pending.len() < MAX_AFTER_RECEIVE {
                pending.push(work);
            }
        }
    }

    /// Сетевое, отложенное при приёме: сверка имени, которым назвался
    /// собеседник, с discovery и сверка его вершины журнала ключей с
    /// догнанной своей. Платформа зовёт сразу после обработки входящих,
    /// фоновым замком ([`Client::process_incoming`] держит приоритетный):
    /// сообщения уже на экране, отправка человека не ждёт этих кругов
    /// через Tor. Запросы идут в окне обслуживания.
    ///
    /// 🔐 Проверки те же, меняется только момент. Процесс убит раньше —
    /// имя примется со следующим сообщением, несущим ключ доступа, а
    /// вершину собеседник пришлёт снова (раз в сутки).
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — сбой базы; сетевые сбои не ошибка.
    pub fn run_after_receive(&self, now: Timestamp) -> Result<()> {
        let pending = std::mem::take(
            &mut *self
                .after_receive
                .lock()
                .map_err(|_| GasAppError::Storage)?,
        );
        let _window = yielding::maintenance_window();
        for work in pending {
            match work {
                AfterReceive::ClaimedName {
                    peer,
                    name,
                    chat_id,
                } => self.accept_claimed_username(&peer, &name, &chat_id, now)?,
                AfterReceive::PeerHead { epoch, head } => {
                    self.kt_compare_peer_head(epoch, &head, now)?;
                }
            }
        }
        Ok(())
    }

    /// Обрабатывает конверты пачками по [`RECEIVE_BATCH`] — каждая одной
    /// транзакцией хранилища ([`Storage::batch`]): одна фиксация и одна точка
    /// журнала на пачку, а не по своей на каждое сохранение сессии и
    /// сообщения. Пачки небольшие: пока транзакция открыта, запись с экрана
    /// (прочитано, настройки) ждёт её.
    ///
    /// 🔐 Подтверждение серверу (после него конверты удаляются) уходит
    /// **только после фиксации** пачки. Фиксация не удалась или процесс убит
    /// раньше — конверты не подтверждены и придут снова, к прежнему
    /// состоянию сессий; ни одно сообщение не теряется.
    fn process(
        &self,
        device_id: &str,
        envelopes: Vec<EnvelopeResponse>,
        now: Timestamp,
        defer_acks: bool,
    ) -> Result<usize> {
        let mut accepted = 0usize;
        let mut rest = envelopes;
        loop {
            let tail = rest.split_off(rest.len().min(RECEIVE_BATCH));
            let chunk = std::mem::replace(&mut rest, tail);
            if chunk.is_empty() {
                break;
            }
            let mut acked = Vec::new();
            let outcome = self
                .storage
                .batch(|| self.process_batch(chunk, now, &mut acked));
            // Пачка зафиксирована (и при ошибке посреди неё — то, что успело,
            // сохранено): подтверждается ровно сохранённое.
            if !acked.is_empty() {
                if defer_acks {
                    self.deferred_acks
                        .lock()
                        .map_err(|_| GasAppError::Storage)?
                        .extend(acked);
                } else {
                    let identity = self.own_identity()?;
                    self.api.acknowledge_batch(
                        device_id,
                        &acked,
                        &DeviceSigner::new(&identity, now),
                    )?;
                }
            }
            accepted = accepted.saturating_add(outcome?);
        }
        Ok(accepted)
    }

    #[allow(clippy::too_many_lines)]
    fn process_batch(
        &self,
        envelopes: Vec<EnvelopeResponse>,
        now: Timestamp,
        saved: &mut Vec<String>,
    ) -> Result<usize> {
        let (identity, mut secrets) = self.load_identity()?;

        let mut accepted = 0usize;

        // 🔐 Конверты, которые прочитать нельзя, подтверждаются (то есть
        // удаляются с сервера), а не оставляются в очереди. Сервер отдаёт
        // очередь с самых старых, по сотне: неподтверждённый мусор
        // возвращался бы каждым приёмом, и сотня таких конвертов —
        // повторы старых, чужие, испорченные — заслоняла бы настоящие
        // сообщения до истечения срока хранения, тридцать дней. Собрать
        // запечатанный конверт на открытый ключ получателя может любой.
        let mut dropped: Vec<String> = Vec::new();
        // Конверты заблокированных собеседников: тоже подтверждаются, но
        // в журнал безопасности не идут — это не «нечитаемые», а
        // отброшенные по решению человека.
        let mut silenced: Vec<String> = Vec::new();
        // Принятые конверты подтверждаются одним запросом в конце приёма:
        // по одному — секунда-две через Tor на каждое сообщение, и всё это
        // время приём держал ядро (отправка ждала за ним).
        let mut acked: Vec<String> = Vec::new();

        for envelope in envelopes {
            // Уже обработан (подтверждение тогда не дошло): сервер выдал его
            // снова — подтвердить молча. Сессия ушла вперёд, и расшифровка
            // дала бы ложное «нечитаемое» или «повтор» в журнале.
            if self.storage.envelope_processed(&envelope.envelope_id)? {
                acked.push(envelope.envelope_id.clone());
                continue;
            }
            let Ok(wire) = unhex(&envelope.ciphertext) else {
                dropped.push(envelope.envelope_id.clone());
                continue;
            };

            // 🔐 Запечатанный конверт сначала разворачивается (см. модуль
            // `sealed`); неразворачиваемый пропускается так же, как
            // нерасшифровываемый обычный.
            let Some((raw, certificate)) =
                self.unwrap_wire(&identity, wire, envelope.queued_at_bucketed, now)
            else {
                dropped.push(envelope.envelope_id.clone());
                continue;
            };

            // Сессию ищем по всем известным чатам: конверт сообщения
            // не несёт идентификатора отправителя — это и есть защита
            // метаданных, за которую платится перебором сессий.
            let Some((incoming, known_chat)) = self.try_decrypt(
                &identity,
                &secrets,
                certificate
                    .as_ref()
                    .map(|certificate| &certificate.identity_key),
                &raw,
                now,
            ) else {
                dropped.push(envelope.envelope_id.clone());
                continue;
            };

            // Подключённое устройство собеседника называет свой аккаунт
            // подписанным списком устройств в первом сообщении сессии
            // (`client::linking`): до расчёта чата — он считается по
            // ключу аккаунта.
            if let Some(device) = incoming.sender_identity {
                if let Ok(Content::AccessKey {
                    device_list: Some(list),
                    ..
                }) = Content::from_bytes(incoming.plaintext.expose())
                {
                    self.learn_device_list(&device, &list, now);
                }
            }

            // 🔐 Повтор принятого конверта инициации не трогает сессию.
            //
            // Конверт инициации самодостаточен: расшифровывается им
            // одним, пока жив наш подписанный предключ. Без одноразового
            // предключа — сервер волен его не выдать — ничто не мешало
            // оператору положить в очередь копию давно принятого конверта,
            // и она устанавливала сессию заново поверх действующей:
            // переписка молча вставала. Повтор подтверждается (иначе
            // приходил бы снова и снова) и пишется в журнал; сессия,
            // контакт и переписка не меняются.
            if let Some(initial) = incoming.initial {
                if self.storage.initial_accepted(initial.base_key.as_bytes())? {
                    self.storage
                        .log_security_event("initial_envelope_replayed", None, now)?;
                    self.storage
                        .mark_envelope_processed(&envelope.envelope_id, now)?;
                    acked.push(envelope.envelope_id.clone());
                    continue;
                }
            }

            // 🔐 Сертификат обязан принадлежать собеседнику этой сессии,
            // иначе чужой сертификат, снятый с полученного конверта,
            // позволял бы выдать своё сообщение за чужое.
            if !self.certificate_bound(
                &identity,
                certificate.as_ref(),
                incoming.sender_identity.as_ref(),
                known_chat.as_ref().map(|(chat, _)| chat),
                now,
            )? {
                dropped.push(envelope.envelope_id.clone());
                continue;
            }

            // Чат берётся оттуда, где он известен: для инициации — из
            // identity отправителя, для сообщения в сессии — из самой
            // подошедшей сессии. Раньше сообщения второго вида молча
            // отбрасывались, потому что identity в них нет по замыслу,
            // и ответная переписка не работала вовсе.
            //
            // Чат — по ключам аккаунтов, сессия — с устройством отправителя
            // (`docs/protocol/MULTI-DEVICE.md`).
            let (chat_id, session_id) = match (known_chat, incoming.sender_identity) {
                (Some(known), _) => known,
                (None, Some(peer)) => {
                    let account = self.account_of(&peer)?;
                    let chat_id = derive_chat_id(&self.own_account(&identity)?, &account);
                    (
                        chat_id,
                        session::device_session_id(&chat_id, &account, &peer),
                    )
                }
                (None, None) => {
                    dropped.push(envelope.envelope_id.clone());
                    continue;
                }
            };

            // 🔐 Заблокированный собеседник. Сессия продвигается и
            // сохраняется — иначе после разблокировки переписка встала бы,
            // — но содержимое не сохраняется, запроса на переписку и
            // записи в контактах не возникает, в ответ не уходит ничего.
            // Конверт подтверждается: в очереди он приходил бы снова.
            if self.storage.is_chat_blocked(&chat_id)? {
                self.storage
                    .save_session(&session_id, &incoming.session, now)?;
                if let Some(initial) = incoming.initial {
                    self.storage.remember_initial(
                        initial.base_key.as_bytes(),
                        initial.signed_pre_key.as_bytes(),
                        now,
                    )?;
                }
                silenced.push(envelope.envelope_id.clone());
                continue;
            }

            // Своё устройство (`client::devices`): копии отправленного. Ни
            // запроса на переписку, ни контакта с самим собой.
            let from_device = incoming.sender_identity.or_else(|| {
                certificate
                    .as_ref()
                    .map(|certificate| certificate.identity_key)
            });
            if let Some(device) = from_device {
                if self.account_of(&device)? == self.own_account(&identity)? {
                    self.storage
                        .save_session(&session_id, &incoming.session, now)?;
                    if let Some(initial) = incoming.initial {
                        self.storage.remember_initial(
                            initial.base_key.as_bytes(),
                            initial.signed_pre_key.as_bytes(),
                            now,
                        )?;
                    }
                    let shown = match Content::from_bytes(incoming.plaintext.expose()) {
                        Ok(Content::Sent {
                            peer,
                            peer_username,
                            content,
                        }) => self.apply_sent(
                            &identity,
                            &PublicKeyBytes::new(peer),
                            peer_username.as_deref(),
                            *content,
                            now,
                        )?,
                        Ok(Content::History { items }) => {
                            self.apply_history(&identity, &device, items, now)?
                        }
                        _ => false,
                    };
                    if let Some(consumed) = incoming.consumed_one_time {
                        secrets.one_time.retain(|(id, _)| *id != consumed);
                    }
                    if let Some(consumed) = incoming.consumed_one_time_kem {
                        secrets.one_time_kem.retain(|(id, _)| *id != consumed);
                    }
                    if incoming.consumed_one_time.is_some()
                        || incoming.consumed_one_time_kem.is_some()
                    {
                        self.persist_secrets(&secrets, now)?;
                    }
                    self.storage
                        .mark_envelope_processed(&envelope.envelope_id, now)?;
                    acked.push(envelope.envelope_id.clone());
                    if shown {
                        accepted = accepted.saturating_add(1);
                    }
                    continue;
                }
            }

            // Доказательство для жалобы: сертификат уже проверен (подпись
            // сервера) и привязан к сессии этого чата — см. выше.
            if let Some(certificate) = certificate.as_ref() {
                self.storage
                    .save_report_certificate(&chat_id, &certificate.to_bytes(), now)?;
            }

            // Собеседник этого конверта: из конверта инициации либо
            // из проверенного и привязанного сертификата — ключ его
            // аккаунта, а не устройства.
            let sender = incoming
                .sender_identity
                .or_else(|| {
                    certificate
                        .as_ref()
                        .map(|certificate| certificate.identity_key)
                })
                .map(|device| self.account_of(&device))
                .transpose()?;

            // 🔐 Запрос на переписку. Новый чат, начатый собеседником, —
            // запрос: отвечать (квитанциями, «печатает…») нельзя, пока
            // человек его не примет. Любое содержимое в чате, который
            // начали мы, значит, что собеседник откликнулся.
            match self.storage.chat_request_state(&chat_id)? {
                None if incoming.sender_identity.is_some() => {
                    self.storage
                        .set_chat_request_state(&chat_id, ChatRequest::Incoming)?;
                }
                Some(ChatRequest::Outgoing) => {
                    self.storage
                        .set_chat_request_state(&chat_id, ChatRequest::Settled)?;
                }
                _ => {}
            }

            if let Some(device) = incoming.sender_identity {
                let peer = self.account_of(&device)?;
                self.storage
                    .save_contact_identity(&peer_account(&peer), peer.as_bytes())?;

                // Собеседник начал новую сессию: у него, возможно, новое
                // устройство или восстановленная копия, и нашего ключа
                // доступа там нет. Следующая отправка передаст его заново.
                self.storage.forget_access_key_share(&peer_account(&peer))?;
            }

            self.storage
                .save_session(&session_id, &incoming.session, now)?;

            // Запоминается вместе с сессией, которую конверт установил.
            if let Some(initial) = incoming.initial {
                self.storage.remember_initial(
                    initial.base_key.as_bytes(),
                    initial.signed_pre_key.as_bytes(),
                    now,
                )?;
            }

            // Разбор содержимого. Сообщение от собеседника с новой
            // версией клиента отвергается целиком, а не сохраняется
            // пустым: пользователь должен видеть, что что-то пришло
            // и не прочиталось, а не считать, что ему прислали пустоту.
            let Ok(content) = Content::from_bytes(incoming.plaintext.expose()) else {
                // Сессия уже продвинута и сохранена: повторно этот конверт
                // не расшифруется никогда, и держать его в очереди незачем.
                dropped.push(envelope.envelope_id.clone());
                continue;
            };

            // Служебное содержимое не считается принятым сообщением:
            // число уходит в интерфейс, и «1 новое сообщение» без
            // сообщения выглядело бы как потерянное.
            let counts = !matches!(
                content,
                Content::AccessKey { .. }
                    | Content::KtHead { .. }
                    | Content::Keyboard { .. }
                    | Content::Callback { .. }
                    | Content::WebAppData { .. }
                    | Content::DisappearingTimer { .. }
                    | Content::Sent { .. }
                    | Content::History { .. }
                    | Content::Block { .. }
                    | Content::ChannelAdmin { .. }
            );
            // Квитанции (прочтения, доставки) и фото профиля считаются:
            // интерфейс по счёту перечитывает чат — галочки и фото меняются.

            match content {
                Content::Text { body, id, reply_to } => {
                    // Под идентификатором отправителя: иначе его правки
                    // и удаления здесь не нашли бы сообщения.
                    let message_id = MessageId::from_uuid(uuid::Uuid::from_bytes(id));

                    // 🔐 Занятый идентификатор — повтор или подделка:
                    // прежнее сообщение не заменяется (см.
                    // `Storage::insert_message`), новое не сохраняется.
                    if self.store_message(
                        &chat_id,
                        message_id,
                        &body,
                        now,
                        false,
                        MessageStatus::Delivered,
                    )? {
                        self.storage.touch_chat(&chat_id, Some(&message_id), now)?;
                        self.queue_delivery(&chat_id, message_id);
                        if let Some(target) = reply_to {
                            self.storage.set_reply(
                                &message_id,
                                &MessageId::from_uuid(uuid::Uuid::from_bytes(target)),
                            )?;
                        }
                    }
                }

                Content::Attachments {
                    body,
                    descriptors,
                    id,
                    ..
                } => {
                    let message_id = MessageId::from_uuid(uuid::Uuid::from_bytes(id));

                    // Описания — только к новому сообщению: к чужому,
                    // уже сохранённому, собеседник не приставит своих
                    // вложений.
                    if self.store_message(
                        &chat_id,
                        message_id,
                        &body,
                        now,
                        false,
                        MessageStatus::Delivered,
                    )? {
                        // 🔐 Описания сохраняются вместе с сообщением.
                        // Без них вложение недоступно: адрес файла
                        // на сервере и ключ к нему есть только здесь,
                        // а второй раз сообщение не придёт.
                        self.store_descriptors(&message_id, &descriptors, now)?;

                        self.storage.touch_chat(&chat_id, Some(&message_id), now)?;
                        self.queue_delivery(&chat_id, message_id);
                    }
                }

                Content::Edit { target, body } => {
                    // Правка применяется к существующему сообщению.
                    // Если его нет — собеседник правит то, чего мы
                    // не получали; создавать сообщение задним числом
                    // нельзя, оно появилось бы без контекста.
                    let target = MessageId::from_uuid(uuid::Uuid::from_bytes(target));

                    if self.written_by_peer(&target, &chat_id)? {
                        self.storage.edit_message(&target, &body, now)?;
                    }
                }

                Content::Keyboard { target, keyboard } => {
                    // Кнопки — только к сообщению самого собеседника.
                    let target = MessageId::from_uuid(uuid::Uuid::from_bytes(target));

                    if self.written_by_peer(&target, &chat_id)? {
                        self.accept_keyboard(&chat_id, &target, &keyboard)?;
                    }
                }

                Content::Callback { target, data } => {
                    let target = MessageId::from_uuid(uuid::Uuid::from_bytes(target));

                    self.accept_callback(&chat_id, &target, data, now)?;
                }

                Content::WebAppData { target, data } => {
                    let target = MessageId::from_uuid(uuid::Uuid::from_bytes(target));

                    self.accept_web_app_data(&chat_id, &target, data, now)?;
                }

                Content::Delete { target } => {
                    // Удаление выполняется без подтверждения:
                    // отправитель просит убрать своё сообщение,
                    // и отказ означал бы, что «удалить у всех»
                    // не работает. Но только своё — см. `written_by_peer`.
                    let target = MessageId::from_uuid(uuid::Uuid::from_bytes(target));

                    if self.written_by_peer(&target, &chat_id)? {
                        self.storage.delete_message(&target, now)?;
                    }
                }

                Content::ReadReceipt { until } => {
                    // Квитанция отмечает прочитанными наши сообщения
                    // этого чата до названного включительно. Уходят
                    // квитанции, только если передачу присутствия
                    // включил собеседник, — решение за ним.
                    if let Some(own) = self.storage.get_account_id()? {
                        self.storage.mark_read_until(
                            &chat_id,
                            &own,
                            &MessageId::from_uuid(uuid::Uuid::from_bytes(until)),
                            now,
                        )?;
                    }
                }

                Content::AccessKey {
                    key,
                    sender_username,
                    ..
                } => {
                    // 🔐 Ключ сохраняется только за собеседником,
                    // установленным криптографически: identity из PQXDH
                    // либо из привязанного сертификата. Сообщение
                    // в сессии без сертификата собеседника не называет,
                    // и сохранить ключ «за кем-то» значило бы угадывать.
                    if let Some(peer) = sender {
                        self.storage
                            .save_contact_access_key(&peer_account(&peer), &key, now)?;

                        // Имя, которым собеседнику можно ответить. Сверка
                        // с discovery — сеть, и она идёт после приёма
                        // (`run_after_receive`): приём держит замок ядра
                        // раньше отправки, и круг через Tor здесь задержал
                        // бы всё, что человек пишет в это время.
                        if let Some(name) = sender_username {
                            self.defer_after_receive(AfterReceive::ClaimedName {
                                peer,
                                name,
                                chat_id,
                            });
                        }
                    }
                }

                Content::DisappearingTimer { seconds } => {
                    // Таймер собеседника становится таймером чата и здесь:
                    // исчезающие сообщения исчезают у обоих. Уже полученные
                    // сообщения сохраняют свой срок (`set_disappearing_timer`).
                    self.storage.set_disappearing_timer(&chat_id, seconds)?;
                }

                Content::KtHead { epoch, head } => {
                    // 🔐 Своя вершина той же эпохи обязана совпасть:
                    // иначе сервер показывает одному из двоих свою ветку.
                    // Нужна синхронизация журнала (сеть) — после приёма.
                    if self.kt_peer_head_needs_sync(epoch, now)? {
                        self.defer_after_receive(AfterReceive::PeerHead { epoch, head });
                    } else {
                        self.kt_compare_peer_head(epoch, &head, now)?;
                    }
                }

                // Назначение администратором канала — применится после
                // приёма (сеть), см. `client::admin_grants`. Негодное —
                // просто не запоминается.
                Content::ChannelAdmin { link, signing_key } => {
                    let _ = self.note_admin_grant(&chat_id, &link, &signing_key, now);
                }

                // Фото собеседника (`client::profile`). Негодное — мимо.
                Content::ProfilePhoto { image, version } => {
                    let _ = self.note_profile_photo(&chat_id, &image, version);
                }

                // Закреп у обоих — только сообщение этого чата.
                Content::Pin { target } => {
                    let target = target.map(|id| MessageId::from_uuid(uuid::Uuid::from_bytes(id)));
                    self.note_pin(&chat_id, target.as_ref())?;
                }

                // Две галочки: наши сообщения дошли до его телефона.
                Content::DeliveryReceipt { until } => {
                    if let Some(own) = self.storage.get_account_id()? {
                        self.storage.mark_delivered_until(
                            &chat_id,
                            &own,
                            &MessageId::from_uuid(uuid::Uuid::from_bytes(until)),
                            now,
                        )?;
                    }
                }

                // 🔐 Копия отправленного — только от своего устройства (ветка
                // выше); от собеседника она ничего не значит.
                // Реакция — только на сообщение этого чата; пустая снимает.
                Content::Reaction { target, emoji } => {
                    let target = MessageId::from_uuid(uuid::Uuid::from_bytes(target));
                    if self.storage.message_origin(&target)?.map(|(chat, _)| chat) == Some(chat_id)
                        && !emoji.chars().any(|c| c.is_control() || is_bidi_control(c))
                    {
                        let emoji = (!emoji.is_empty()).then_some(emoji.as_str());
                        self.storage.set_reaction(&target, false, emoji, now)?;
                    }
                }

                Content::Sent { .. }
                | Content::History { .. }
                | Content::Block { .. }
                | Content::Typing { .. } => {
                    // Ничего не сохраняется, но по разным причинам.
                    //
                    // Реакции приходят и снимаются многократно: держать
                    // их в теле сообщения означало бы переписывать его
                    // при каждом нажатии. Им нужна отдельная таблица,
                    // которая появится вместе с показом в интерфейсе.
                    //
                    // 🔐 Индикаторы присутствия устаревают за секунды,
                    // и запись каждого нажатия клавиши собеседника
                    // создала бы на диске журнал его активности — ровно
                    // те метаданные, от хранения которых защищает весь
                    // остальной код. Они живут в памяти экрана.
                }
            }

            // Одноразовый предключ вычёркивается только теперь, после
            // успешной расшифровки: раньше — потеряли бы его при сбое.
            if let Some(consumed) = incoming.consumed_one_time {
                secrets.one_time.retain(|(id, _)| *id != consumed);
            }
            if let Some(consumed) = incoming.consumed_one_time_kem {
                secrets.one_time_kem.retain(|(id, _)| *id != consumed);
            }

            // 🔐 На диск — сразу, до подтверждения конверта.
            //
            // Прежде секреты сохранялись одним разом в конце пачки. Сбой
            // подтверждения на одном из следующих конвертов прерывал приём
            // ошибкой, и сохранение не наступало: конверт, уже подтверждённый
            // и удалённый с сервера, повторно не придёт, а приватная часть
            // его одноразового предключа оставалась на диске навсегда —
            // та самая, стирание которой и даёт первому сообщению прямую
            // секретность.
            if incoming.consumed_one_time.is_some() || incoming.consumed_one_time_kem.is_some() {
                self.persist_secrets(&secrets, now)?;
            }

            self.storage
                .mark_envelope_processed(&envelope.envelope_id, now)?;
            acked.push(envelope.envelope_id.clone());
            if counts {
                accepted = accepted.saturating_add(1);
            }
        }

        self.persist_secrets(&secrets, now)?;

        acked.extend(silenced);
        acked.extend(dropped.iter().cloned());
        // Подтверждение — после фиксации пачки (`process`).
        saved.extend(acked);

        if !dropped.is_empty() {
            // Одно событие на приём, а не на конверт: сотня мусорных
            // конвертов не должна вытеснить из журнала остальные события.
            self.storage.log_security_event(
                "undecryptable_envelopes_dropped",
                Some(&dropped.len().to_string()),
                now,
            )?;
        }

        Ok(accepted)
    }

    /// Перечисляет чаты в порядке последней активности.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — чтение не удалось.
    pub fn chats(&self) -> Result<Vec<ChatId>> {
        Ok(self
            .storage
            .list_chats(MAX_CHATS_TO_PROBE)?
            .into_iter()
            .map(|row| row.chat_id)
            .collect())
    }

    /// Отметки активности чатов, в порядке последней активности: время и
    /// последнее сообщение. Меняются с каждым новым сообщением в чате.
    ///
    /// ⚡ Для бота: перечитывать сообщения только тех чатов, где отметка
    /// сменилась, а не до 50 сообщений (с ответами и реакциями) каждого из
    /// сотен чатов на каждом обходе.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — чтение не удалось.
    pub fn chat_activity(&self) -> Result<Vec<(ChatId, i64, Option<MessageId>)>> {
        Ok(self
            .storage
            .list_chats(MAX_CHATS_TO_PROBE)?
            .into_iter()
            .map(|row| (row.chat_id, row.last_activity, row.last_message_id))
            .collect())
    }

    /// Список чатов для экрана: последнее сообщение и состояние запроса
    /// каждого — одним вызовом. Прежде список звал [`Client::messages`]
    /// на каждый чат, а тот ради одного сообщения перебирал все ответы и
    /// реакции чата. Превью ни то ни другое не нужно.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — чтение не удалось.
    pub fn chat_previews(&self) -> Result<Vec<ChatPreview>> {
        let own = self.storage.get_account_id()?;
        let mut previews = Vec::new();
        for chat_id in self.chats()? {
            let last = self
                .storage
                .load_messages(&chat_id, 1)?
                .pop()
                .map(|message| ChatMessage {
                    message_id: message.id,
                    text: String::from_utf8_lossy(message.content.as_bytes()).into_owned(),
                    timestamp: message.timestamp,
                    outgoing: own.as_ref() == Some(&message.sender_id),
                    status: message.status,
                    reply_to: None,
                    reactions: Vec::new(),
                });
            let attachment = match &last {
                Some(message) if message.text.is_empty() => self
                    .storage
                    .load_attachments(&message.message_id)?
                    .first()
                    .and_then(|stored| AttachmentKind::from_u8(stored.attachment_type).ok()),
                _ => None,
            };
            let request = self.storage.chat_request_state(&chat_id)?;
            previews.push(ChatPreview {
                chat_id,
                last,
                attachment,
                request,
            });
        }
        Ok(previews)
    }

    /// Возвращает сообщения чата в порядке от старых к новым.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — чтение не удалось.
    pub fn messages(&self, chat_id: &ChatId, limit: u32) -> Result<Vec<ChatMessage>> {
        let stored = self.storage.load_messages(chat_id, limit)?;
        let Some(since) = stored.first().map(|message| message.timestamp) else {
            return Ok(Vec::new());
        };
        let own = self.storage.get_account_id()?;
        // Ответы и реакции — одним запросом на окно, а не на сообщение.
        let replies: HashMap<MessageId, MessageId> = self
            .storage
            .replies_in_chat(chat_id, since)?
            .into_iter()
            .collect();
        let mut reactions: HashMap<MessageId, Vec<Reaction>> = HashMap::new();
        for reaction in self.storage.reactions_in_chat(chat_id, since)? {
            reactions
                .entry(reaction.message_id)
                .or_default()
                .push(Reaction {
                    emoji: reaction.emoji,
                    mine: reaction.mine,
                });
        }

        stored
            .into_iter()
            .map(|message| {
                let text = String::from_utf8_lossy(message.content.as_bytes()).into_owned();

                Ok(ChatMessage {
                    message_id: message.id,
                    text,
                    timestamp: message.timestamp,
                    outgoing: own.as_ref() == Some(&message.sender_id),
                    status: message.status,
                    reply_to: replies.get(&message.id).copied(),
                    reactions: reactions.remove(&message.id).unwrap_or_default(),
                })
            })
            .collect()
    }

    /// Добавляет контакт по ссылке или QR **без сети** — чат открывается
    /// сразу, а сверка имени с сервером ([`Client::add_contact_from_link`])
    /// идёт следом, в фоне.
    ///
    /// Прежде чат открывался только после discovery — через Tor это
    /// секунды, а пока шёл чужой сетевой запрос, и того дольше: «QR
    /// добавляет очень долго».
    ///
    /// 🔐 Ключ — из ссылки, ему здесь и доверие (как в полной версии).
    /// Имя из ссылки в базу **не** пишется: его подтвердит только сервер.
    /// В ответе оно — подсказка для заголовка чата; отправить по нему на
    /// другой ключ ядро не даст (ключ собеседника должен быть подтверждён).
    ///
    /// # Errors
    ///
    /// [`GasAppError::Malformed`] — ссылка не разбирается или своя.
    pub fn add_contact_from_link_local(&self, uri: &str, now: Timestamp) -> Result<Contact> {
        let link = ContactLink::parse(uri)?;
        if self.is_own_identity(&link.identity)? {
            return Err(GasAppError::Malformed);
        }
        let hint = match &link.display_name {
            Some(name) => Some(canonical_username(name)?),
            None => None,
        };
        let account_id = peer_account(&link.identity);
        let identity = self.own_identity()?;
        let chat_id = derive_chat_id(&self.own_account(&identity)?, &link.identity);

        self.storage.save_contact(
            &account_id,
            link.identity.as_bytes(),
            None,
            Some(&chat_id),
            now,
        )?;
        self.storage.mark_contact_confirmed_by_link(&account_id)?;
        if self
            .storage
            .contact_pq_hash(&account_id)?
            .is_some_and(|known| known != link.pq_identity_hash)
        {
            self.storage
                .log_security_event("pq_identity_changed", None, now)?;
        }
        self.storage
            .set_contact_pq_hash(&account_id, &link.pq_identity_hash)?;
        if !self
            .storage
            .list_chats(MAX_CHATS_TO_PROBE)?
            .iter()
            .any(|row| row.chat_id == chat_id)
        {
            self.storage.touch_chat(&chat_id, None, now)?;
        }

        Ok(Contact {
            account_id,
            identity: link.identity,
            username: hint.clone(),
            chat_id: Some(chat_id),
            verified: false,
            key_changed: false,
            replaced: false,
            key_confirmed: true,
            kt_confirmed: false,
            is_bot: hint.as_deref().is_some_and(bots::is_bot_name),
        })
    }

    /// Добавляет контакт по ссылке `gasapp://contact/...`.
    ///
    /// # 🔐 Что здесь проверяется
    ///
    /// Ссылка приносит имя и ключ, но не доказывает их связь: сделать
    /// ссылку с чужим именем и своим ключом может кто угодно. Поэтому
    /// имя из ссылки не используется как есть — оно проверяется через
    /// сервер: если по этому имени зарегистрирован **другой** ключ,
    /// добавление отклоняется.
    ///
    /// Это не делает сервер доверенным. Сервер может соврать про имя,
    /// но не может подменить ключ: ключ пришёл со ссылки, то есть
    /// из канала, которого сервер не видел. Единственное, что даёт
    /// проверка, — не дать чужому имени приклеиться к ключу.
    ///
    /// Ссылка без имени добавляется как есть: проверять нечего, и
    /// пользователь увидит контакт без имени, что честно отражает
    /// то, что о нём известно.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Malformed`] — ссылка не разбирается, либо имя
    /// в ней принадлежит другому ключу, либо контакт уже известен
    /// с другим ключом, либо ссылка — своя собственная;
    /// [`GasAppError::Network`] — проверка имени не удалась;
    /// [`GasAppError::Storage`] — запись не удалась.
    pub fn add_contact_from_link(&self, uri: &str, now: Timestamp) -> Result<Contact> {
        let link = ContactLink::parse(uri)?;

        // Своя же ссылка — не собеседник: «контакт» с собственным
        // ключом завёл бы чат с самим собой и safety number с собой.
        if self.is_own_identity(&link.identity)? {
            return Err(GasAppError::Malformed);
        }

        let (account_id, username) = match &link.display_name {
            // Без имени спрашивать сервер не о чем: идентификатор
            // выводится из самого ключа тем же способом, что и для
            // входящих сообщений, — иначе один контакт получил бы
            // две записи в базе.
            None => (peer_account(&link.identity), None),

            Some(name) => {
                let name = &canonical_username(name)?;
                let peer = self.api.discover(name)?;
                let advertised = parse_public_key(&peer.identity_key)?;

                // 🔐 Ключ со ссылки — единственное, чему здесь есть
                // доверие. Расхождение означает, что либо ссылку
                // подделали, либо сервер называет чужой ключ; в обоих
                // случаях добавлять нечего.
                if advertised.as_bytes() != link.identity.as_bytes() {
                    // Отдельной ошибкой: интерфейс предупреждает о подмене
                    // (контакт мог уже открыться по быстрому пути).
                    return Err(GasAppError::IdentityChanged);
                }

                // 🔐 То же — для пост-квантовой половины: хеш в ссылке
                // пришёл от собеседника, ключ — от сервера.
                if let (Some(pq_public), Some(binding)) =
                    (&peer.pq_identity_key, &peer.identity_binding)
                {
                    let pq_public = unhex(pq_public)?;
                    gasapp_protocol::pq_identity::verify_binding(
                        &advertised,
                        &pq_public,
                        &unhex(binding)?,
                    )?;

                    if gasapp_protocol::pq_identity::pq_identity_hash(&pq_public)
                        != link.pq_identity_hash
                    {
                        return Err(GasAppError::IdentityChanged);
                    }
                }

                // Счёт — из ключа, как у всех прочих путей (входящее
                // сообщение, поиск по имени). Прежде здесь брался счёт
                // сервера, и один человек с одним ключом заводил две
                // записи: по ссылке и по первому сообщению.
                (peer_account(&link.identity), Some(name.clone()))
            }
        };

        let identity = self.own_identity()?;
        let chat_id = derive_chat_id(&self.own_account(&identity)?, &link.identity);

        // 🔐 Смена ключа ищется по имени, а не по счёту.
        //
        // Счёт контакта выводится из первых шестнадцати байт
        // identity-ключа, поэтому сменившийся ключ даёт другой счёт:
        // тихо переписать прежнюю запись он не может — но и на неё
        // не попадает, так что по счёту смена не видна никогда.
        //
        // Видна она по имени. «То же имя при другом ключе» — это
        // и есть смена ключа, как её наблюдает получатель.
        //
        // ⚠️ Добавление не отменяется. Смена бывает законной —
        // переустановка, восстановление из копии, — и отказ
        // означал бы, что после переустановки с человеком нельзя
        // связаться вовсе. Отличить законную смену от подмены может
        // только сверка safety number вживую, поэтому здесь признак
        // для показа, а не решение.
        let key_changed = match username.as_deref() {
            None => false,
            Some(name) => {
                let known = self.storage.contact_identity_by_username(name)?;

                match known {
                    Some(previous) if previous != link.identity.as_bytes() => {
                        // Журнал безопасности: законная смена и подмена
                        // выглядят одинаково, и человек должен иметь
                        // возможность увидеть, когда она случилась.
                        self.storage
                            .log_security_event("contact_identity_changed", None, now)?;

                        true
                    }
                    _ => false,
                }
            }
        };

        self.storage.save_contact(
            &account_id,
            link.identity.as_bytes(),
            username.as_deref(),
            Some(&chat_id),
            now,
        )?;

        // 🔐 Ключ пришёл из ссылки или QR самого собеседника, а не от
        // сервера: сервер его только сверил (выше) и подменить не мог.
        self.storage.mark_contact_confirmed_by_link(&account_id)?;

        // Хеш пост-квантовой половины — тоже со ссылки: он главнее
        // запомненного с сервера. Расхождение — повод для журнала.
        if self
            .storage
            .contact_pq_hash(&account_id)?
            .is_some_and(|known| known != link.pq_identity_hash)
        {
            self.storage
                .log_security_event("pq_identity_changed", None, now)?;
        }
        self.storage
            .set_contact_pq_hash(&account_id, &link.pq_identity_hash)?;

        // Добавили по ссылке или QR — значит, сейчас будут писать: чат —
        // сразу в списке чатов, а не только в контактах. Уже известный
        // чат не трогается (его место в списке — по переписке).
        if !self
            .storage
            .list_chats(MAX_CHATS_TO_PROBE)?
            .iter()
            .any(|row| row.chat_id == chat_id)
        {
            self.storage.touch_chat(&chat_id, None, now)?;
        }

        Ok(Contact {
            account_id,
            identity: link.identity,
            username: username.clone(),
            chat_id: Some(chat_id),
            verified: false,
            key_changed,
            replaced: false,
            key_confirmed: true,
            kt_confirmed: false,
            is_bot: username.as_deref().is_some_and(bots::is_bot_name),
        })
    }

    /// Человек нажал `@имя` в приложении (в записи канала, в сообщении) или
    /// нашёл собеседника по @имени на экране «Новый чат»: контакт
    /// заводится и годится для отправки сразу — как по ссылке.
    ///
    /// Решение владельца продукта: с 2026-11-26 так работало только
    /// нажатое упоминание, с 2026-12-13 — и поиск по имени (как в
    /// Telegram; бот находится так же). 🔐 Ключ при этом называет сервер
    /// (доверие при первом использовании), поэтому событие пишется в
    /// журнал; если под именем уже был другой ключ — подтверждения нет,
    /// нужна сверка.
    ///
    /// # Errors
    ///
    /// Как у [`Client::discover_contact`].
    pub fn add_contact_by_mention(&self, name: &str, now: Timestamp) -> Result<Contact> {
        // Имя бота — тот же путь, но в журнале безопасности это другое
        // событие: ключ программы закрепляется не так, как ключ
        // человека, которого можно переспросить (`add_bot_by_name`).
        let event = if bots::is_bot_name(name) {
            "bot_added_by_name"
        } else {
            "contact_confirmed_by_mention"
        };

        self.add_contact_trusting_server(name, event, now)
    }

    /// Заводит бота по имени и разрешает писать ему сразу.
    ///
    /// # Почему по имени, когда людей так добавлять нельзя
    ///
    /// 🔴 Прежде написать боту было **нечем**: контакт заводился только
    /// по QR или ссылке собеседника, а у бота нет ни телефона, чтобы
    /// показать QR, ни человека, который прислал бы ссылку. Имя бота
    /// приходило из объявления его владельца — и упиралось в экран, где
    /// предлагалось «сверить код безопасности» с программой.
    ///
    /// # 🔐 Чем это держится
    ///
    /// Ключ бота называет сервер — доверие при первом использовании, как
    /// у нажатого `@имя` ([`Client::add_contact_by_mention`]). Дальше его
    /// сторожит журнал ключей: подменить ключ бота одному человеку, не
    /// показав подмену всем, сервер не может, а смена ключа известного
    /// имени — по-прежнему [`GasAppError::IdentityChanged`] и запрет
    /// отправки до решения человека. Событие пишется в журнал
    /// безопасности.
    ///
    /// ⚠️ Это слабее личной сверки, и иначе с ботом быть не может:
    /// сверять цифры не с кем. Интерфейс обязан сказать это прямо.
    ///
    /// # Errors
    ///
    /// [`GasAppError::InvalidUsername`] — имя не на `bot`;
    /// прочее — как у [`Client::discover_contact`].
    pub fn add_bot_by_name(&self, raw: &str, now: Timestamp) -> Result<Contact> {
        let name = bots::bot_username(raw)?;

        self.add_contact_trusting_server(&name, "bot_added_by_name", now)
    }

    /// Общее для [`Client::add_contact_by_mention`] и
    /// [`Client::add_bot_by_name`]: найти по имени, закрепить названный
    /// сервером ключ и записать в журнал безопасности, чем именно.
    fn add_contact_trusting_server(
        &self,
        name: &str,
        event: &str,
        now: Timestamp,
    ) -> Result<Contact> {
        let mut contact = self.discover_contact(name, now)?;
        if contact.key_changed || contact.replaced {
            return Ok(contact);
        }
        if !contact.key_confirmed && !contact.verified {
            self.storage
                .mark_contact_confirmed_by_link(&contact.account_id)?;
            self.storage.log_security_event(event, None, now)?;
            contact.key_confirmed = true;
        }
        if let Some(chat_id) = contact.chat_id {
            if !self
                .storage
                .list_chats(MAX_CHATS_TO_PROBE)?
                .iter()
                .any(|row| row.chat_id == chat_id)
            {
                self.storage.touch_chat(&chat_id, None, now)?;
            }
        }
        Ok(contact)
    }

    /// Находит собеседника по имени и записывает контактом — без отправки.
    ///
    /// Ключ, названный сервером, проходит те же проверки, что и при
    /// отправке: смена ключа известного имени — [`GasAppError::IdentityChanged`].
    /// Незнакомое имя записывается **неподтверждённым**: интерфейс сразу
    /// показывает safety number для сверки, а не ждёт отказа отправки.
    ///
    /// # Errors
    ///
    /// [`GasAppError::InvalidUsername`] — имя не по правилам либо своё;
    /// [`GasAppError::Malformed`] — сервер назвал наш собственный ключ;
    /// [`GasAppError::Network`] — имя не найдено или сеть недоступна;
    /// [`GasAppError::IdentityChanged`] — сервер называет другой ключ.
    pub fn discover_contact(&self, name: &str, now: Timestamp) -> Result<Contact> {
        let name = &canonical_username(name)?;

        // Своё имя — не собеседник. Прежде поиск по нему заводил
        // контакт с собственным ключом: чат с самим собой, закрытый
        // для записи, и safety number с собой. Найдено на эмуляторе.
        if self.own_username()?.as_deref() == Some(name.as_str()) {
            return Err(GasAppError::InvalidUsername);
        }

        let peer = self.api.discover(name)?;
        let advertised = parse_public_key(&peer.identity_key)?;

        // То же по ключу: сервер вправе назвать под чужим именем наш
        // собственный ключ, и контакт с ним был бы тем же чатом с собой.
        if self.is_own_identity(&advertised)? {
            return Err(GasAppError::Malformed);
        }

        let confirmed = self.bind_advertised_identity(name, &advertised, now)?;

        // Пост-квантовая половина — запоминается сразу: safety number
        // считается по обеим, а сверять человек будет до первой отправки.
        self.verified_peer_pq(&peer, &advertised, now)?;

        let account = peer_account(&advertised);

        // Журнал ключей — сразу, чтобы интерфейс мог дать писать без
        // личной сверки, если ключ стоит в журнале дольше суток (§9.7).
        if !confirmed {
            if let Some(pq) = peer.pq_identity_key.as_deref() {
                if self.kt_verify_contact(name, &advertised, pq, now)? == KtVerdict::Verified {
                    self.storage.mark_contact_confirmed_by_kt(&account)?;
                }
            }
            // Бот моложе суток журналом ещё не подтверждается, а сверить
            // код безопасности с программой не с кем: ключ закрепляется
            // при первом обращении — здесь, чтобы экран чата сразу дал
            // писать, а не требовал сверки, которой не бывает (то же
            // решение, что в `check_advertised_identity`).
            if bots::is_bot_name(name) {
                self.storage.mark_contact_confirmed_by_link(&account)?;
                self.storage
                    .log_security_event("bot_key_pinned_on_first_contact", None, now)?;
            }
        }

        self.contacts()?
            .into_iter()
            .find(|contact| contact.account_id == account)
            .ok_or(GasAppError::Storage)
    }

    /// Возвращает ссылку на собственный профиль.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — свои ключи не читаются;
    /// [`GasAppError::Malformed`] — имя не подходит для ссылки.
    pub fn own_contact_link(&self) -> Result<String> {
        let identity = self.own_identity()?;
        let username = self.storage.load_own_keys()?.and_then(|keys| keys.username);

        ContactLink {
            identity: self.own_account(&identity)?,
            pq_identity_hash: self.own_pq_hash()?,
            display_name: username,
        }
        .to_uri()
    }

    /// Отправляет файл вложением.
    ///
    /// # Что происходит по шагам
    ///
    /// 1. Файл шифруется случайным ключом и режется на чанки по 64 КБ.
    /// 2. Шифроблоб уходит на сервер и получает адрес.
    /// 3. Описание — адрес, ключ, имя, тип — уходит **внутри
    ///    сообщения**, то есть под сквозным шифрованием.
    ///
    /// 🔐 Ключ вложения не покидает сообщения. Сервер, хранящий блоб,
    /// расшифровать его не может: у него есть только байты и их длина.
    ///
    /// # Про порядок
    ///
    /// Сначала загрузка, потом сообщение. При обратном порядке
    /// получатель увидел бы описание файла, которого на сервере ещё
    /// нет, и открыл бы его ошибкой.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Malformed`] — файл больше предела либо описание
    /// не проходит проверку;
    /// [`GasAppError::Network`] — загрузка или отправка не удалась;
    /// прочие — те же, что у [`Client::send_message`].
    pub fn send_attachment<R: RngCore + CryptoRng>(
        &self,
        peer_username: &str,
        device_id: &str,
        file: &AttachmentFile,
        body: &str,
        now: Timestamp,
        rng: &mut R,
    ) -> Result<()> {
        let descriptor = self.upload_attachment(device_id, file, now, rng)?;

        self.send_descriptors(peer_username, &[descriptor.to_bytes()?], body, now, rng)
    }

    /// Пересылает сообщение с вложениями другому собеседнику — теми же
    /// описаниями: зашифрованный файл уже лежит на сервере и качается
    /// анонимно по адресу, повторная загрузка не нужна. Файл живёт там
    /// тридцать дней с первой загрузки.
    ///
    /// 🔐 Сервер не узнаёт о пересылке ничего: новый конверт выглядит как
    /// любое сообщение, ключ файла едет внутри сквозного шифрования.
    ///
    /// # Errors
    ///
    /// [`GasAppError::SessionNotFound`] — сообщения нет либо в нём нет
    /// вложений; остальное — как у [`Client::send_message`].
    pub fn forward_message<R: RngCore + CryptoRng>(
        &self,
        peer_username: &str,
        message_id: &MessageId,
        now: Timestamp,
        rng: &mut R,
    ) -> Result<()> {
        let descriptors: Vec<Vec<u8>> = self
            .storage
            .load_attachments(message_id)?
            .into_iter()
            .filter_map(|row| row.descriptor)
            .filter(|encoded| AttachmentDescriptor::from_bytes(encoded).is_ok())
            .collect();
        if descriptors.is_empty() {
            return Err(GasAppError::SessionNotFound);
        }
        let body = self.storage.message_text(message_id)?.unwrap_or_default();
        self.send_descriptors(peer_username, &descriptors, &body, now, rng)
    }

    /// Отправляет уже загруженное вложение ([`Client::upload_attachment`]):
    /// платформа грузит файл вне замка ядра — через Tor это минуты, и всё
    /// это время не уходили бы и не приходили сообщения.
    ///
    /// # Errors
    ///
    /// Как у [`Client::send_message`].
    pub fn send_uploaded<R: RngCore + CryptoRng>(
        &self,
        peer_username: &str,
        descriptor: &AttachmentDescriptor,
        body: &str,
        now: Timestamp,
        rng: &mut R,
    ) -> Result<()> {
        self.send_descriptors(peer_username, &[descriptor.to_bytes()?], body, now, rng)
    }

    fn send_descriptors<R: RngCore + CryptoRng>(
        &self,
        peer_username: &str,
        descriptors: &[Vec<u8>],
        body: &str,
        now: Timestamp,
        rng: &mut R,
    ) -> Result<()> {
        // Общий с получателем идентификатор — как у текста.
        let message_id = MessageId::generate();

        let chat_id = self.send_content(
            peer_username,
            &Content::Attachments {
                body: body.to_owned(),
                descriptors: descriptors.to_vec(),
                reply_to: None,
                id: *message_id.as_uuid().as_bytes(),
            },
            now,
            rng,
        )?;

        // Своя копия сообщения и описания: отправитель должен видеть
        // отправленный файл так же, как получатель, — и уметь открыть
        // его снова, не держа исходник на диске.
        //
        // Сохраняется после отправки: запись о неушедшем сообщении
        // показала бы в переписке то, чего собеседник не получал.
        self.store_message(&chat_id, message_id, body, now, true, MessageStatus::Sent)?;
        self.store_descriptors(&message_id, descriptors, now)?;
        self.storage.touch_chat(&chat_id, Some(&message_id), now)?;

        Ok(())
    }

    /// Сохраняет описания вложений сообщения.
    ///
    /// Битые описания пропускаются, а не роняют приём: одно негодное
    /// вложение не должно отменять сообщение целиком — текст при нём
    /// пользователю всё равно нужен.
    fn store_descriptors(
        &self,
        message_id: &MessageId,
        descriptors: &[Vec<u8>],
        now: Timestamp,
    ) -> Result<()> {
        for encoded in descriptors {
            let Ok(descriptor) = AttachmentDescriptor::from_bytes(encoded) else {
                continue;
            };

            self.storage
                .save_attachment(&gasapp_storage::StoredAttachment {
                    message_id: *message_id,
                    attachment_type: descriptor.kind.as_u8(),
                    description: descriptor.name.clone(),
                    size: i64::try_from(descriptor.size).unwrap_or(i64::MAX),
                    created_at: now,
                    descriptor: Some(encoded.clone()),
                })?;
        }

        Ok(())
    }

    /// Возвращает описания вложений сообщения.
    ///
    /// Пусто, если вложений нет либо они пришли до версии схемы 4,
    /// когда описания не сохранялись.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — чтение не удалось.
    pub fn attachments_of(&self, message_id: &MessageId) -> Result<Vec<AttachmentDescriptor>> {
        Ok(self
            .storage
            .load_attachments(message_id)?
            .into_iter()
            .filter_map(|row| row.descriptor)
            .filter_map(|encoded| AttachmentDescriptor::from_bytes(&encoded).ok())
            .collect())
    }

    /// Шифрует файл и кладёт его на сервер.
    ///
    /// Возвращает описание, готовое уехать внутри сообщения.
    ///
    /// Публичный, а не внутренний шаг [`Client::send_attachment`]:
    /// вложение к нескольким получателям загружается один раз,
    /// а описание рассылается всем — иначе один файл занимал бы
    /// на сервере столько места, сколько у него адресатов.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Malformed`] — файл больше предела;
    /// [`GasAppError::Network`] — загрузка не удалась.
    pub fn upload_attachment<R: RngCore + CryptoRng>(
        &self,
        device_id: &str,
        file: &AttachmentFile,
        now: Timestamp,
        rng: &mut R,
    ) -> Result<AttachmentDescriptor> {
        let sealed = seal_file(file, MAX_ATTACHMENT_BYTES, rng)?;
        let SealedFile {
            payload,
            key,
            size,
            is_media,
        } = sealed;

        // 🔐 Загрузка анонимна: право на место — работа над этим блобом,
        // а не подпись устройства (см. `ApiClient::upload_attachment`).
        // Устройство и время больше не нужны; параметры оставлены ради
        // интерфейса FFI.
        let _ = (device_id, now);

        // Превью — отдельным блобом со своим ключом (`gasapp_media::preview`),
        // вместе с файлом: лишнего круга через Tor оно не стоит. Файл —
        // последним: он идёт в вызвавшем потоке, и платформа считает по
        // этому потоку, сколько уже ушло (`ForeignTransport::execute_all`).
        let sealed_preview = match &file.preview {
            Some(image) => Some(seal_preview_image(image, rng)?),
            None => None,
        };
        let mut uploads = Vec::with_capacity(2);
        if let Some(preview) = &sealed_preview {
            uploads.push(worked_upload(preview.ciphertext.clone())?);
        }
        uploads.push(worked_upload(payload)?);

        let mut answers = self.api.upload_attachments(uploads);
        let location = answers.pop().ok_or(GasAppError::Network)??;
        // Превью не дошло — файл всё равно уходит: без кадра видео видно
        // как прежде, а терять из-за картинки само видео нельзя.
        let preview = match (sealed_preview, answers.pop()) {
            (Some(sealed), Some(Ok(location))) => Some(PreviewRef {
                location,
                key: *sealed.key.expose(),
            }),
            _ => None,
        };

        let descriptor = AttachmentDescriptor {
            kind: file.kind,
            location,
            key,
            size,
            // 🔐 У фото, видео и звука имя не передаётся: «IMG_20260924_
            // 183005.jpg» — это дата и секунда съёмки, «PXL_…» — модель
            // телефона. Имя документа выбирает человек, и оно остаётся.
            name: if is_media { None } else { file.name.clone() },
            description: file.description.clone(),
            duration_millis: file.duration_millis,
            waveform: file.waveform.clone(),
            preview,
        };

        descriptor.validate()?;

        Ok(descriptor)
    }

    /// Скачивает и расшифровывает вложение по описанию.
    ///
    /// # 🔐 Почему размер проверяется до расшифровки
    ///
    /// Блоб приходит с сервера, а его длину называет описание,
    /// пришедшее от собеседника. Расхождение означает, что одно
    /// из двух подменили; продолжать расшифровку значило бы выделять
    /// память по числу, которому нет доверия.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Network`] — скачивание не удалось;
    /// [`GasAppError::Crypto`] — блоб не расшифровывается: подменён
    /// либо ключ не тот;
    /// [`GasAppError::Malformed`] — длина блоба не сходится с описанием.
    pub fn fetch_attachment(
        &self,
        device_id: &str,
        descriptor: &AttachmentDescriptor,
        now: Timestamp,
    ) -> Result<Vec<u8>> {
        descriptor.validate()?;

        // 🔐 Без подписи: скачивание не должно связывать получателя
        // с отправителем (см. `gasapp_net::client::download_attachment`).
        // Устройство и время больше не нужны; параметры оставлены,
        // чтобы не ломать интерфейс FFI.
        let _ = (device_id, now);

        // Длина блоба следует из размера файла: большой качается частями,
        // одновременно, каждая часть своей цепочкой Tor.
        let payload = self.api.download_attachment_sized(
            &descriptor.location,
            expected_payload_len(descriptor.size)?,
        )?;

        open_file(descriptor, &payload)
    }

    /// Скачивает превью вложения; `None` — отправитель его не приложил.
    ///
    /// 🔐 Превью качается само, без нажатия, — поэтому не больше своего
    /// предела: описание с адресом стомегабайтного файла на месте превью
    /// иначе тратило бы трафик одним появлением сообщения на экране.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Network`] — скачивание не удалось;
    /// [`GasAppError::Crypto`] — блоб подменён либо больше предела.
    pub fn fetch_attachment_preview(
        &self,
        descriptor: &AttachmentDescriptor,
    ) -> Result<Option<Vec<u8>>> {
        descriptor.validate()?;
        let Some(preview) = &descriptor.preview else {
            return Ok(None);
        };

        let limit = MAX_PREVIEW_BYTES.saturating_add(attachment::TAG_LEN);
        let sealed = self
            .api
            .download_attachment_limited(&preview.location, limit)?;

        open_preview(&AttachmentKey::from_bytes(preview.key), &sealed).map(Some)
    }

    /// Читает булеву настройку приложения.
    ///
    /// 🔐 Умолчание задаёт вызывающий и всегда указывает явно: оно
    /// разное у разных настроек. Блокировка снимков экрана включена
    /// по умолчанию, передача присутствия выключена — общий ответ
    /// означал бы, что одна из них защищает не так, как задумано.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — чтение не удалось.
    pub fn setting_bool(&self, key: &str, default: bool) -> Result<bool> {
        self.storage.setting_bool(key, default)
    }

    /// Записывает булеву настройку приложения.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — запись не удалась.
    pub fn set_setting_bool(&self, key: &str, enabled: bool) -> Result<()> {
        self.storage.set_setting_bool(key, enabled)
    }

    /// Читает числовую настройку приложения.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — чтение не удалось.
    pub fn setting_int(&self, key: &str, default: i64) -> Result<i64> {
        self.storage.setting_int(key, default)
    }

    /// Записывает числовую настройку приложения.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — запись не удалась.
    pub fn set_setting_int(&self, key: &str, value: i64) -> Result<()> {
        self.storage.set_setting_int(key, value)
    }

    /// Читает текстовую настройку приложения; `None` — не записана.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — чтение не удалось.
    pub fn setting_text(&self, key: &str) -> Result<Option<String>> {
        self.storage.setting_text(key)
    }

    /// Записывает текстовую настройку приложения.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — запись не удалась.
    pub fn set_setting_text(&self, key: &str, value: &str) -> Result<()> {
        self.storage.set_setting_text(key, value)
    }

    /// Состояние очереди отправки для мониторинга: сколько сообщений
    /// ждёт и сколько миллисекунд ждёт самое старое.
    ///
    /// 🔐 Только числа: ни текста, ни собеседников.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — очередь не прочиталась.
    pub fn outbox_health(&self, now: Timestamp) -> Result<(u32, i64)> {
        let queue = self.storage.queued_outgoing(outbox::OUTBOX_BATCH)?;
        let depth = u32::try_from(queue.len()).unwrap_or(u32::MAX);
        let oldest = queue
            .iter()
            .map(|message| {
                now.as_millis()
                    .saturating_sub(message.timestamp.as_millis())
            })
            .max()
            .unwrap_or(0);

        Ok((depth, oldest.max(0)))
    }

    /// Возвращает идентификатор этого устройства.
    ///
    /// [`None`] означает, что регистрация ещё не проходила: устройство
    /// заводит сервер, и до регистрации его нет.
    ///
    /// Нужен вызывающему для приёма сообщений и работы с вложениями:
    /// обе ручки адресуются по устройству.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — чтение не удалось.
    pub fn own_device_id(&self) -> Result<Option<String>> {
        Ok(self
            .storage
            .load_own_keys()?
            .and_then(|keys| keys.device_id))
    }

    /// Возвращает собственное имя пользователя, если оно занято.
    ///
    /// [`None`] означает, что регистрация ещё не прошла: имя выдаёт
    /// сервер при регистрации, а до неё занимать нечего.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — чтение не удалось.
    pub fn own_username(&self) -> Result<Option<String>> {
        Ok(self.storage.load_own_keys()?.and_then(|keys| keys.username))
    }

    /// Safety number с контактом.
    ///
    /// # Что здесь было
    ///
    /// 🔴 Экран сверки считал safety number **двух случайных ключей**:
    /// `generateIdentityPublicKey()` дважды, то есть две свежие пары
    /// на каждое открытие. Цифры были разными при каждом показе,
    /// не совпадали у собеседников никогда и не имели отношения
    /// ни к одному из них.
    ///
    /// Единственная защита сквозного шифрования от подмены ключей
    /// сервером — сверка этих цифр человеком. Её не было, а экран,
    /// который выглядел как она, был.
    ///
    /// # Почему идентификатор выводится из ключа
    ///
    /// Отпечаток привязывается к владельцу идентификатором, и обе
    /// стороны обязаны взять для каждого участника **один и тот же**.
    /// Счёт собеседника для этого не годится: добавленный по имени,
    /// он серверный, а узнанный из входящего сообщения — выведенный
    /// из ключа. Возьми одна сторона первый, другая второй, и цифры
    /// разошлись бы на честном канале — ложная тревога о подмене.
    ///
    /// Одинаково обе стороны знают только сам ключ. Поэтому
    /// идентификатор каждого участника выводится из его ключа.
    ///
    /// # Почему одинаково у обоих
    ///
    /// [`SafetyNumber::new`] упорядочивает отпечатки, так что Алиса
    /// и Боб получают одну последовательность, хотя «свой» и «чужой»
    /// у них противоположны.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Malformed`] — такого контакта нет;
    /// [`GasAppError::Uninitialized`] — свои ключи не созданы;
    /// [`GasAppError::Storage`] — чтение не удалось.
    pub fn safety_number(&self, contact: &AccountId) -> Result<String> {
        let identity = self.own_identity()?;
        let own = self.own_account(&identity)?;

        let peer_bytes = self
            .storage
            .get_contact_identity(contact)?
            .ok_or(GasAppError::Malformed)?;

        let peer = PublicKeyBytes::new(
            peer_bytes
                .as_slice()
                .try_into()
                .map_err(|_| GasAppError::Malformed)?,
        );

        // 🔐 Гибридные отпечатки: сверка покрывает и пост-квантовую
        // половину (см. `client::pq`).
        Ok(self.hybrid_safety_number(&own, &peer)?.to_display_block())
    }

    /// Код безопасности — и когда пост-квантовая половина собеседника ещё
    /// не известна (он только найден или только написал): тогда она
    /// берётся у сервера, проверяется привязкой к известному ключу и
    /// запоминается. Прежде экран сверки в этом случае был пустым — «моего
    /// кода, чтобы сверить, вообще нет».
    ///
    /// # Errors
    ///
    /// * [`GasAppError::IdentityChanged`] — сервер называет для имени другой
    ///   ключ или другую половину;
    /// * [`GasAppError::Uninitialized`] — у собеседника нет имени или
    ///   половины (старый клиент);
    /// * [`GasAppError::Network`] — сервер недоступен.
    pub fn safety_number_fetching(&self, contact: &AccountId, now: Timestamp) -> Result<String> {
        match self.safety_number(contact) {
            Err(GasAppError::Uninitialized) => {}
            other => return other,
        }
        let known = self
            .storage
            .list_contacts(u32::MAX)?
            .into_iter()
            .find(|row| row.account_id == *contact)
            .ok_or(GasAppError::Malformed)?;
        // Без имени спросить сервер не о чем — своей ошибкой, чтобы
        // интерфейс не говорил «нет связи».
        let name = known.username.ok_or(GasAppError::PeerUnconfirmed)?;
        let identity = PublicKeyBytes::new(
            known
                .identity_key
                .as_slice()
                .try_into()
                .map_err(|_| GasAppError::Malformed)?,
        );
        // Свежий ответ, полученный для отправки, годится и здесь — круга
        // через Tor нет; сбой сети — недавний ответ, как при отправке.
        // 🔐 Проверки те же, откуда бы ответ ни взялся: ключ сверяется
        // с известным, половина — подписью привязки к нему.
        let found = self.discover_for_receipt(&name, now)?;
        if parse_public_key(&found.identity_key)? != identity {
            return Err(GasAppError::IdentityChanged);
        }
        self.verified_peer_pq(&found, &identity, now)?;
        self.safety_number(contact)
    }

    /// Отмечает контакт сверенным или снимает отметку.
    ///
    /// # Что здесь было
    ///
    /// 🔴 Ничего. Кнопка «Отметить сверенным» закрывала экран, и только.
    /// `Storage::set_contact_verified` вызывался из тестов и больше
    /// ниоткуда, а комментарий в хранилище обещал, что время сверки
    /// живёт в журнале безопасности, — туда не писал никто.
    ///
    /// # Про журнал
    ///
    /// 🔐 И отметка, и её снятие записываются. Отметка — решение
    /// человека «я лично сверил»; когда оно было принято и когда
    /// отозвано, должно быть видно потом, а не только сейчас.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Malformed`] — такого контакта нет;
    /// [`GasAppError::Storage`] — запись не удалась.
    pub fn set_contact_verified(
        &self,
        contact: &AccountId,
        verified: bool,
        now: Timestamp,
    ) -> Result<()> {
        // Отметить можно только известный контакт: иначе в таблице
        // сверенных завелась бы запись без ключа, и сверка
        // относилась бы неизвестно к чему.
        if self.storage.get_contact_identity(contact)?.is_none() {
            return Err(GasAppError::Malformed);
        }

        self.storage.set_contact_verified(contact, verified, now)?;

        self.storage.log_security_event(
            if verified {
                "contact_verified"
            } else {
                "contact_verification_revoked"
            },
            None,
            now,
        )?;

        // 🔐 Сверка вживую и есть выбор между ключами одного имени:
        // сверенный ключ остаётся за именем, остальные заменяются.
        if verified {
            self.keep_only_for_name(contact, now)?;
        }

        Ok(())
    }

    /// 🔐 Принимает ключ контакта без сверки: имя остаётся за ним.
    ///
    /// Путь для законной смены ключа — переустановки или
    /// восстановления у собеседника, — когда встретиться и сверить
    /// safety number нельзя. Прочие записи того же имени заменяются,
    /// и отправка по имени снова разрешена — этому ключу.
    ///
    /// ⚠️ Это решение человека, а не приложения: ядро не может
    /// отличить переустановку от подмены. Интерфейс обязан сказать
    /// об этом до нажатия. Решение пишется в журнал безопасности.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Malformed`] — такого контакта нет или у него нет имени;
    /// [`GasAppError::Storage`] — запись не удалась.
    pub fn accept_contact_identity(&self, contact: &AccountId, now: Timestamp) -> Result<()> {
        self.keep_only_for_name(contact, now)?;

        self.storage
            .log_security_event("contact_identity_accepted", None, now)
    }

    /// Оставляет за именем контакта только его запись.
    fn keep_only_for_name(&self, contact: &AccountId, now: Timestamp) -> Result<()> {
        let row = self
            .storage
            .list_contacts(MAX_CONTACTS_TO_LIST)?
            .into_iter()
            .find(|row| &row.account_id == contact)
            .ok_or(GasAppError::Malformed)?;

        let Some(name) = row.username else {
            // Без имени отправка по имени невозможна, и делить нечего.
            return Ok(());
        };

        // Прежние записи этого имени — тот же человек под прежним ключом:
        // его переписка переезжает в чат нового ключа. Иначе история
        // осталась бы в чате без контакта, а новое шло бы отдельно.
        // Чата с новым ключом может ещё не быть — тогда берётся тот, что
        // появится с первым сообщением: он выводится из тех же ключей.
        let target = match (
            row.chat_id,
            <[u8; 32]>::try_from(row.identity_key.as_slice()),
        ) {
            (Some(chat), _) => Some(chat),
            (None, Ok(identity)) => self
                .own_identity()
                .ok()
                .and_then(|own| self.own_account(&own).ok())
                .map(|own| derive_chat_id(&own, &PublicKeyBytes::new(identity))),
            (None, Err(_)) => None,
        };

        if let Some(target) = target {
            for other in self.storage.list_contacts(MAX_CONTACTS_TO_LIST)? {
                if other.account_id != *contact && other.username.as_deref() == Some(name.as_str())
                {
                    if let Some(old) = other.chat_id {
                        self.storage.move_chat(&old, &target)?;
                    }
                }
            }
        }

        self.storage.restore_contact(contact)?;
        self.storage.replace_other_contacts(&name, contact, now)?;

        Ok(())
    }

    /// Переносит переписку в чаты, выведенные из своего ключа `own`.
    ///
    /// Идентификатор чата зависит от ключей обоих собеседников (см.
    /// [`derive_chat_id`]). После восстановления из копии свой ключ
    /// новый, и чаты из копии остались бы под прежними идентификаторами:
    /// история — в безымянных чатах, новые сообщения тех же людей —
    /// в других.
    fn rehome_chats(&self, own: &PublicKeyBytes) -> Result<()> {
        for contact in self.storage.list_contacts(MAX_CONTACTS_TO_LIST)? {
            let (Some(old), Ok(identity)) = (
                contact.chat_id,
                <[u8; 32]>::try_from(contact.identity_key.as_slice()),
            ) else {
                continue;
            };

            let new = derive_chat_id(own, &PublicKeyBytes::new(identity));

            if new != old {
                self.storage.move_chat(&old, &new)?;
            }
        }

        Ok(())
    }

    /// 🔐 Ключ, который сервер назвал для имени, сверяется с известным.
    ///
    /// # Что здесь чинится
    ///
    /// Отправка адресуется по имени: ядро спрашивает сервер, какой
    /// ключ у `alice`, и шифрует ему. Прежде ответ сервера **не
    /// сверялся ни с чем**. Сервер — злонамеренный, взломанный или
    /// принуждённый — мог назвать свой ключ, и следующее же сообщение
    /// уходило ему. Сверка safety number этому не мешала: её отметка
    /// лежала в базе, а путь отправки её не читал. То есть сквозное
    /// шифрование держалось на честности сервера — ровно на том,
    /// от чего оно должно защищать (раздел 3, противник A1).
    ///
    /// # Правило
    ///
    /// Разрешено, только если:
    ///
    ///  * имя не известно ни под каким ключом — первый контакт; иного
    ///    источника ключа, кроме сервера, тут нет (доверие при первом
    ///    использовании, как у Signal); или
    ///  * за именем ровно одна действующая запись, и её ключ совпадает
    ///    с названным.
    ///
    /// Во всех остальных случаях — [`GasAppError::IdentityChanged`], до
    /// шифрования. Если названный ключ новый, он записывается контактом
    /// под тем же именем: человек увидит два контакта с одним именем
    /// (`key_changed`) и выберет — сверкой вживую
    /// ([`Client::set_contact_verified`]) или явным принятием
    /// ([`Client::accept_contact_identity`]).
    ///
    /// Два действующих ключа под одним именем запрещают отправку
    /// **обоим**: иначе сообщение из одного чата молча уходило бы
    /// в другой — туда, куда указывает сервер, а не туда, где человек
    /// печатал.
    fn check_advertised_identity(
        &self,
        name: &str,
        advertised: &PublicKeyBytes,
        pq_identity_key: Option<&str>,
        now: Timestamp,
    ) -> Result<()> {
        let confirmed = self.bind_advertised_identity(name, advertised, now)?;

        // 🔐 Ключ, который назвал только сервер, не годится для отправки:
        // сервер мог подставить свой, и первое же сообщение ушло бы ему.
        // Годится ключ, подтверждённый вне сервера, — сверкой safety
        // number или ссылкой/QR самого собеседника.
        if confirmed {
            return Ok(());
        }

        // …или журналом ключей (§9.7): тот же ключ под этим именем
        // стоит в журнале сейчас и стоял сутки назад, а владелец имени
        // проверяет свою запись сам. Сервер не может показать его
        // одному человеку, не показав всем, включая владельца.
        if let Some(pq) = pq_identity_key {
            if self.kt_verify_contact(name, advertised, pq, now)? == KtVerdict::Verified {
                self.storage
                    .mark_contact_confirmed_by_kt(&peer_account(advertised))?;

                return Ok(());
            }
        }

        // …или это бот, и ключ у имени один — названный сейчас.
        //
        // 🔴 Прежде боту нельзя было ни написать, ни ответить: сверить
        // код безопасности не с кем (у программы нет ни экрана, ни
        // голоса), ссылки и QR она не присылает, а журнал ключей
        // подтверждает ключ лишь через сутки после появления. Только
        // что созданный бот был недостижим, и экран чата требовал
        // сверки, которой не бывает.
        //
        // 🔐 Ключ закрепляется при первом обращении (как у нажатого
        // `@имя`) и дальше сторожится журналом: показать одному
        // человеку другой ключ бота, не показав подмену всем — и
        // владельцу бота, который следит за своим именем, — сервер не
        // может. Смена ключа известного имени сюда уже не доходит:
        // выше `bind_advertised_identity` вернул бы `IdentityChanged`.
        if bots::is_bot_name(name) {
            self.storage
                .mark_contact_confirmed_by_link(&peer_account(advertised))?;
            self.storage
                .log_security_event("bot_key_pinned_on_first_contact", None, now)?;

            return Ok(());
        }

        Err(GasAppError::PeerUnconfirmed)
    }

    /// Сверяет ключ, названный сервером, с известными для имени.
    ///
    /// Возвращает, подтверждён ли он вне сервера. Незнакомое имя
    /// записывается контактом — неподтверждённым: так интерфейс может
    /// показать safety number для сверки ещё до первого сообщения.
    fn bind_advertised_identity(
        &self,
        name: &str,
        advertised: &PublicKeyBytes,
        now: Timestamp,
    ) -> Result<bool> {
        let known = self.storage.active_contacts_by_username(name)?;

        // Заменённая запись под именем всегда соседствует с действующей
        // (той, что её заменила), поэтому «нет действующих» означает,
        // что имя не известно вовсе.
        if known.is_empty() {
            let own = self.own_identity()?;
            let chat_id = derive_chat_id(&self.own_account(&own)?, advertised);

            self.storage.save_contact(
                &peer_account(advertised),
                advertised.as_bytes(),
                Some(name),
                Some(&chat_id),
                now,
            )?;

            // Ключ уже подтверждён вне сервера (добавлен по QR или ссылке
            // без сети, имя тогда не записывалось): имя теперь при нём, и
            // подтверждение — его. Сервер назвал ровно этот ключ, иначе
            // запись была бы другой.
            return Ok(self.storage.active_contacts_by_username(name)?.iter().any(
                |(_, identity, confirmed)| {
                    *confirmed && identity.as_slice() == advertised.as_bytes()
                },
            ));
        }

        // Все действующие записи — один и тот же ключ: имя однозначно.
        // Подтверждение любой из них подтверждает ключ.
        if known
            .iter()
            .all(|(_, identity, _)| identity.as_slice() == advertised.as_bytes())
        {
            return Ok(known.iter().any(|(_, _, confirmed)| *confirmed));
        }

        let advertised_known = known
            .iter()
            .any(|(_, identity, _)| identity.as_slice() == advertised.as_bytes());

        if !advertised_known {
            // Новый (или вернувшийся) ключ записывается, чтобы смена
            // была видна, а не только отказ.
            let own = self.own_identity()?;
            let account = peer_account(advertised);
            let chat_id = derive_chat_id(&self.own_account(&own)?, advertised);

            self.storage.save_contact(
                &account,
                advertised.as_bytes(),
                Some(name),
                Some(&chat_id),
                now,
            )?;
            self.storage.restore_contact(&account)?;

            self.storage
                .log_security_event("contact_identity_changed", None, now)?;
        }

        Err(GasAppError::IdentityChanged)
    }

    /// Принимает имя, которым назвался собеседник, — если оно его.
    ///
    /// 🔐 Заявленное имя сверяется с discovery: сервер обязан отдать
    /// по нему тот же identity-ключ, что у отправителя. Иначе
    /// назвавшийся чужим именем получил бы наш ответ — точнее, ответ
    /// ушёл бы настоящему владельцу имени, в другой чат, и человек
    /// не понял бы, кому написал.
    ///
    /// Сбой сети — не повод падать: имя примется со следующим
    /// сообщением, несущим ключ доступа.
    fn accept_claimed_username(
        &self,
        peer: &PublicKeyBytes,
        name: &str,
        chat_id: &ChatId,
        now: Timestamp,
    ) -> Result<()> {
        // Имя прислал собеседник — неканоничное не ищется вовсе.
        let Ok(name) = canonical_username(name) else {
            return Ok(());
        };
        let name = name.as_str();

        // Через кеш: квитанция этому собеседнику, которая уходит следом,
        // возьмёт тот же ответ, а не спросит сервер второй раз.
        let Ok(found) = self.discover_for_send(name, now) else {
            return Ok(());
        };

        let Ok(advertised) = parse_public_key(&found.identity_key) else {
            return Ok(());
        };

        if advertised.as_bytes() != peer.as_bytes() {
            return Ok(());
        }

        self.storage.save_contact(
            &peer_account(peer),
            peer.as_bytes(),
            Some(name),
            Some(chat_id),
            now,
        )?;

        // Пост-квантовая половина собеседника, начавшего переписку:
        // без неё safety number не посчитать. Подмена здесь — запись
        // в журнал и отказ при отправке, но не повод потерять имя.
        let _ = self.verified_peer_pq(&found, &advertised, now);

        Ok(())
    }

    /// Перечисляет контакты, недавно добавленные первыми.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — чтение не удалось.
    pub fn contacts(&self) -> Result<Vec<Contact>> {
        let rows = self.storage.list_contacts(MAX_CONTACTS_TO_LIST)?;

        // 🔐 Имя, встречающееся больше одного раза, — это имя,
        // известное под разными ключами.
        //
        // Счёт контакта выводится из его identity-ключа, поэтому
        // сменившийся ключ не переписывает прежнюю запись, а заводит
        // новую. В списке это выглядит как два контакта с одним
        // именем — и ровно так смену ключа и видно.
        //
        // ⚠️ Который из двух настоящий, отсюда не определить.
        // Помечаются оба: выбор между ними — это сверка safety
        // number, а не догадка приложения.
        let mut seen: BTreeMap<&str, usize> = BTreeMap::new();

        // Заменённые записи имени не делят: выбор между ключами
        // уже сделан человеком.
        for row in rows.iter().filter(|row| !row.replaced) {
            if let Some(name) = row.username.as_deref() {
                let count = seen.entry(name).or_insert(0);
                *count = count.saturating_add(1);
            }
        }

        let ambiguous: BTreeSet<String> = seen
            .into_iter()
            .filter(|(_, count)| *count > 1)
            .map(|(name, _)| name.to_owned())
            .collect();

        // Свой ключ аккаунта — только если он понадобится (ниже), и один
        // раз на список.
        let mut own: Option<Option<PublicKeyBytes>> = None;

        rows.into_iter()
            .map(|row| {
                let key_changed = !row.replaced
                    && row
                        .username
                        .as_deref()
                        .is_some_and(|name| ambiguous.contains(name));
                let identity = PublicKeyBytes::new(
                    row.identity_key
                        .as_slice()
                        .try_into()
                        .map_err(|_| GasAppError::Malformed)?,
                );

                // 🔴 Собеседник, который написал первым, записан ключом без
                // чата (`save_contact_identity`), а чат его выводится из
                // ключей обоих (`derive_chat_id`, как при приёме). Без чата
                // экран переписки его не находил: «сверьте код» открывало
                // пустое окно, а поле ввода оставалось запертым — тупик
                // (запись экрана 2026-12-18).
                let chat_id = match row.chat_id {
                    Some(chat) => Some(chat),
                    None => own
                        .get_or_insert_with(|| {
                            self.own_identity()
                                .ok()
                                .and_then(|keys| self.own_account(&keys).ok())
                        })
                        .as_ref()
                        .map(|own| derive_chat_id(own, &identity)),
                };

                Ok(Contact {
                    account_id: row.account_id,
                    identity,
                    is_bot: row.username.as_deref().is_some_and(bots::is_bot_name),
                    username: row.username,
                    chat_id,
                    verified: row.verified,
                    key_changed,
                    replaced: row.replaced,
                    key_confirmed: row.verified || row.confirmed_by_link || row.confirmed_by_kt,
                    kt_confirmed: row.confirmed_by_kt && !row.verified && !row.confirmed_by_link,
                })
            })
            .collect()
    }

    /// Ищет по расшифрованной переписке.
    ///
    /// 🔐 Поиск идёт по той же таблице сообщений, а не по отдельному
    /// индексу: индекс был бы второй копией переписки, которую тоже
    /// пришлось бы стирать при удалении и при истечении срока, —
    /// и о которой при этом легко забыть.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — чтение не удалось.
    pub fn search(&self, query: &str, limit: u32) -> Result<Vec<SearchHit>> {
        let own = self.storage.get_account_id()?;

        self.storage
            .search_messages(query, limit)?
            .into_iter()
            .map(|message| {
                Ok(SearchHit {
                    chat_id: message.chat_id,
                    message: ChatMessage {
                        message_id: message.id,
                        text: String::from_utf8_lossy(message.content.as_bytes()).into_owned(),
                        timestamp: message.timestamp,
                        outgoing: own.as_ref() == Some(&message.sender_id),
                        status: message.status,
                        reply_to: None,
                        reactions: Vec::new(),
                    },
                })
            })
            .collect()
    }

    /// Перешифровывает хранилище новым ключом.
    ///
    /// 🔐 Только перевод на ключ, связанный с аппаратным хранилищем
    /// (P-5, раздел 23.6). Содержимое не меняется — меняется ключ,
    /// которым зашифрован файл.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Malformed`] — ключ не 32 байта;
    /// [`GasAppError::Storage`] — смена не удалась.
    pub fn rekey_storage(&self, new_key: &[u8]) -> Result<()> {
        self.storage.rekey(new_key)
    }

    /// 🔐 Пополняет одноразовые предключи и ротирует подписанный.
    ///
    /// # Почему это обязательно вызывать
    ///
    /// Одноразовый предключ **расходуется** при каждом первом контакте:
    /// сервер выдаёт его тому, кто начинает переписку, и вычёркивает.
    /// Пул конечен ([`gasapp_protocol::ONE_TIME_PRE_KEY_POOL_SIZE`] = 100), публикуется
    /// при регистрации и без пополнения не восстанавливается никогда.
    ///
    /// Когда пул пуст, `take_prekey_bundle` отдаёт bundle с
    /// `degraded = true`, и каждая новая переписка заводится **без**
    /// одноразового предключа — теряя и классическую, и
    /// пост-квантовую половину того вклада в forward secrecy, ради
    /// которого он существует. Сервер при этом отвечает успехом,
    /// и ни отправитель, ни получатель ничего не замечают.
    ///
    /// ⚠️ `GET /v1/keys/{device}/bundle` **не требует подписи** —
    /// иначе первый контакт был бы возможен только со знакомыми.
    /// Значит вычерпать чужой пул может кто угодно: ограничитель
    /// даёт 10 запросов в минуту, то есть сто ключей за десять минут.
    /// Без пополнения это ухудшение **навсегда**.
    ///
    /// # Почему ротация здесь же
    ///
    /// Подписанный предключ живёт [`gasapp_protocol::SIGNED_PRE_KEY_ROTATION_DAYS`]
    /// дней по замыслу: срок ограничивает, сколько будущих
    /// рукопожатий раскроет его компрометация. Ключ, не меняющийся
    /// никогда, делает это окно бесконечным.
    ///
    /// Обе задачи решаются одним запросом `PUT /v1/keys/{device}`,
    /// и разделять их значило бы ходить на сервер дважды.
    ///
    /// # Когда вызывать
    ///
    /// После открытия хранилища и после приёма сообщений: первое
    /// покрывает редкий запуск, второе — активную переписку.
    /// Вызов дёшев, когда делать нечего: без нужды в пополнении
    /// и ротации он не обращается к сети вовсе.
    ///
    /// # Errors
    ///
    /// * [`GasAppError::SessionNotFound`] — аккаунт не зарегистрирован.
    /// * [`GasAppError::Network`] — публикация не удалась; следующее
    ///   обслуживание публикует снова ([`Client::maintain_prekeys_with`]).
    pub fn maintain_prekeys<R: RngCore + CryptoRng>(
        &self,
        now: Timestamp,
        rng: &mut R,
    ) -> Result<PreKeyMaintenance> {
        self.maintain_prekeys_with(now, None, rng)
    }

    /// Сколько одноразовых предключей этого устройства осталось на
    /// сервере. Только чтение: платформа спрашивает его вне замка ядра и
    /// передаёт в [`Client::maintain_prekeys_with`] — сетевой запрос при
    /// каждом входе больше не держит ядро (и первое сообщение после входа
    /// не ждёт его через Tor).
    ///
    /// # Errors
    ///
    /// [`GasAppError::SessionNotFound`] — аккаунт не зарегистрирован;
    /// [`GasAppError::Network`] — сервер недоступен.
    pub fn one_time_prekeys_on_server(&self, now: Timestamp) -> Result<i64> {
        let device_id = self
            .storage
            .load_own_keys()?
            .and_then(|keys| keys.device_id)
            .ok_or(GasAppError::SessionNotFound)?;
        let identity = self.own_identity()?;
        let count = self
            .api
            .count_one_time_prekeys(&device_id, &DeviceSigner::new(&identity, now))?;
        self.remember_prekey_count(count, now)?;

        Ok(count)
    }

    /// То же, но без запроса, пока запомненный остаток заведомо велик.
    ///
    /// ⚡ Обслуживание идёт при каждом открытии хранилища, и первым его
    /// шагом был запрос остатка: в замерах `/v1/keys/*/count` — десять
    /// вызовов за сутки по 2,9 с, почти тридцать секунд Tor на вопрос,
    /// ответ на который почти всегда «пул полон». Одноразовый ключ
    /// расходует **новый** собеседник, а не каждое сообщение: чтобы
    /// проесть пятую часть пула из `prekeys_pool_size`, нужно
    /// двадцать новых первых контактов. За `PREKEY_COUNT_TTL_MILLIS`
    /// столько не набирается — а если набралось, следующий вопрос
    /// придёт по сроку, и пул пополнится.
    ///
    /// ⚠️ Запас не трогает публикацию: `maintain_prekeys_with` всё
    /// равно получает число и пополняет пул, когда его мало.
    ///
    /// # Errors
    ///
    /// Как у [`Client::one_time_prekeys_on_server`].
    pub fn one_time_prekeys_on_server_throttled(&self, now: Timestamp) -> Result<i64> {
        let known = self.setting_int(PREKEY_COUNT_SETTING, -1)?;
        let at = self.setting_int(PREKEY_COUNT_AT_SETTING, 0)?;
        let age = now.as_millis().saturating_sub(at);
        let target = i64::from(prekeys_pool_size());
        // Четыре пятых пула: до порога пополнения отсюда далеко.
        let plenty = target.saturating_mul(4).checked_div(5).unwrap_or(target);
        if at > 0 && (0..PREKEY_COUNT_TTL_MILLIS).contains(&age) && known >= plenty {
            return Ok(known);
        }

        self.one_time_prekeys_on_server(now)
    }

    /// Запоминает остаток предключей на сервере и время ответа.
    fn remember_prekey_count(&self, count: i64, now: Timestamp) -> Result<()> {
        self.set_setting_int(PREKEY_COUNT_SETTING, count.max(0))?;
        self.set_setting_int(PREKEY_COUNT_AT_SETTING, now.as_millis())
    }

    /// Сводка замеров скорости — на сервер мониторинга, анонимно. Без
    /// хранилища: только запрос.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Network`] — сбой соединения; иное — сбор выключен.
    pub fn send_perf_report(&self, report: &gasapp_net::api::PerfReport) -> Result<()> {
        self.api.send_perf_report(report)
    }

    /// [`Client::maintain_prekeys`] с остатком, уже спрошенным у сервера
    /// ([`Client::one_time_prekeys_on_server`]); `None` — спросить здесь.
    ///
    /// # Errors
    ///
    /// Как у [`Client::maintain_prekeys`].
    pub fn maintain_prekeys_with<R: RngCore + CryptoRng>(
        &self,
        now: Timestamp,
        on_server: Option<i64>,
        rng: &mut R,
    ) -> Result<PreKeyMaintenance> {
        let device_id = self
            .storage
            .load_own_keys()?
            .and_then(|keys| keys.device_id)
            .ok_or(GasAppError::SessionNotFound)?;
        // Публикация уступает замок ядра: вторая, начатая в это время,
        // выпустила бы тот же недостаток ещё раз.
        let Ok(_running) = self.prekeys_running.try_lock() else {
            return Ok(PreKeyMaintenance {
                rotated_signed: false,
                added_one_time: 0,
                remaining_one_time: on_server
                    .and_then(|count| u32::try_from(count).ok())
                    .unwrap_or(0),
            });
        };

        // 🔐 Ключ доступа sealed sender — сразу, а не с первым
        // отправленным сообщением. Прежде аккаунт, ещё никому
        // не писавший, ключа не публиковал: запечатанными ему писали
        // и так (proof-of-work первого контакта), но центр безопасности
        // честно показывал «sealed sender: нет» — у каждого нового
        // пользователя.
        //
        // ⚠️ До чтения секретов: публикация ключа уступает замок ядра, и
        // приём в это время мог бы израсходовать одноразовый предключ —
        // копия секретов в памяти вернула бы его назад.
        self.refresh_access_key(now, rng)?;

        let (identity, mut secrets) = self.load_identity()?;
        let pq = self.own_pq_identity()?;

        // Прошлая публикация не получила ответа: подписанный ключ мог
        // смениться здесь, но не на сервере.
        let pending = self.setting_int(PREKEY_PENDING_SETTING, 0)? != 0;
        let rotated = secrets.needs_rotation(now);

        if rotated {
            prekeys::rotate_signed(&identity, &pq, &mut secrets, now, rng)?;
        }

        // 🔐 Остаток спрашивается у сервера, а не считается у себя.
        //
        // Одноразовый ключ вычёркивается, когда его **забирает
        // отправитель**, — владелец об этом не узнаёт, его локальный
        // список не меняется. Поэтому вычерпанный чужими пул
        // выглядит изнутри полным, и проверка по своим секретам
        // (`needs_refill`) не срабатывает никогда.
        //
        // Ровно так оно и было: `needs_refill` существовала, была
        // покрыта тестами и не вызывалась ниоткуда, а даже вызванная
        // ничего бы не исправила.
        //
        // ⚠️ Остаток не узнан — обслуживание не идёт, а не считает его нулём.
        // Прежде сбой запроса (сеть при входе ещё не готова) давал «на
        // сервере 0»: под замком ядра выпускался весь пул заново и уходил
        // на сервер — секунды, которые ждало первое сообщение после входа.
        let on_server = match on_server {
            Some(count) => count,
            None => self
                .api
                .count_one_time_prekeys(&device_id, &DeviceSigner::new(&identity, now))?,
        }
        .max(0);

        let target = i64::from(prekeys_pool_size());
        let deficit = usize::try_from(target.saturating_sub(on_server)).unwrap_or(0);

        let (added_one_time, added_kem) = if deficit > 0 {
            // ⚠️ Прежние приватные ключи не выбрасываются, даже те,
            // чьи публичные половины сервер уже отдал и удалил:
            // отправитель, успевший забрать ключ, пришлёт по нему
            // начальное сообщение, и без приватной половины оно
            // не расшифруется.
            prekeys::mint_one_time(&identity, &pq, &mut secrets, deficit, rng)?
        } else {
            (Vec::new(), Vec::new())
        };

        let added = u32::try_from(added_one_time.len()).unwrap_or(u32::MAX);

        // 🔐 Смена ключа ML-KEM sealed sender по сроку. Сменённый ключ
        // не опубликован и уходит на сервер тем же запросом ниже.
        self.rotate_sealed_kem_if_due(now, rng)?;

        // 🔐 Ключ ML-KEM sealed sender, ещё не бывший на сервере: у аккаунтов,
        // заведённых до гибридного sealed sender, его нет, и писать им
        // запечатанным невозможно, пока он не опубликован.
        let kem_unpublished = self
            .storage
            .own_sealed_kem()?
            .is_none_or(|(_, published)| published.is_none());

        // 🔐 Пост-квантовая половина identity, ещё не бывшая на сервере:
        // у аккаунтов, заведённых до гибридной identity.
        let pq_pending = self.pending_pq_publication(&identity)?;

        // Делать нечего — и сети это знать незачем.
        if !rotated && !pending && added == 0 && !kem_unpublished && pq_pending.is_none() {
            self.remember_prekey_count(on_server, now)?;
            return Ok(PreKeyMaintenance {
                rotated_signed: false,
                added_one_time: 0,
                remaining_one_time: u32::try_from(on_server).unwrap_or(u32::MAX),
            });
        }

        let request = self.publish_keys_request(
            &identity,
            &pq,
            &secrets,
            (&added_one_time, &added_kem),
            pq_pending.as_ref(),
            rng,
        )?;

        // ⚠️ Секреты — до публикации, и отметка «не подтверждено» — с ними.
        //
        // 🔴 Прежде было наоборот: сначала сервер, потом база. Ответ
        // терялся (обрыв сети, приложение выгрузили) — и сервер раздавал
        // предключи, приватных половин которых нет ни у кого: первое
        // сообщение по такому ключу не расшифровалось бы никогда. А
        // замок ядра держался весь запрос — до двух секунд напрямую, и
        // сообщение, написанное сразу после входа, ждало его.
        //
        // Считать пул пополненным раньше времени это не даёт: остаток
        // спрашивается у сервера, а неподтверждённая публикация
        // повторяется следующим обслуживанием. Не дошедшие до сервера
        // одноразовые ключи остаются здесь лишними и ничему не мешают.
        self.persist_secrets(&secrets, now)?;
        self.set_setting_int(PREKEY_PENDING_SETTING, 1)?;
        // В памяти через запрос не переносится ничего — на его время
        // замок ядра уступается отправке и приёму (`client::yielding`).
        drop(secrets);
        {
            let _window = yielding::maintenance_window();
            self.api
                .publish_keys(&device_id, &request, &DeviceSigner::new(&identity, now))?;
        }
        self.set_setting_int(PREKEY_PENDING_SETTING, 0)?;

        // Ключ ML-KEM sealed sender ушёл на сервер этим запросом.
        //
        // ⚠️ Прежде отметка не ставилась: после смены ключа он
        // переотправлялся при каждом обслуживании, а срок следующей
        // смены (он считается от публикации) не наступал никогда.
        self.storage.mark_own_sealed_kem_published(now)?;
        if pq_pending.is_some() {
            self.storage.mark_own_pq_identity_published(now)?;
        }

        let remaining = on_server.saturating_add(i64::from(added));
        self.remember_prekey_count(remaining, now)?;

        Ok(PreKeyMaintenance {
            rotated_signed: rotated,
            added_one_time: added,
            remaining_one_time: u32::try_from(remaining).unwrap_or(u32::MAX),
        })
    }

    /// Запрос публикации: действующий подписанный предключ, новые
    /// одноразовые (`added`: классические и пост-квантовые) и ключ ML-KEM
    /// sealed sender ([`Client::maintain_prekeys_with`]).
    fn publish_keys_request<R: RngCore + CryptoRng>(
        &self,
        identity: &IdentityKeyPair,
        pq: &PqIdentityKeyPair,
        secrets: &PreKeySecrets,
        added: (&[(PreKeyId, PublicKeyBytes)], &[SignedKemPreKey]),
        pq_pending: Option<&(String, String)>,
        rng: &mut R,
    ) -> Result<PublishKeysRequest> {
        let (added_one_time, added_kem) = added;
        let (signed_pre_key, signed_kem_pre_key) =
            prekeys::signed_published(identity, pq, secrets)?;

        let mut request = PublishKeysRequest {
            signed_key_id: i32::try_from(signed_pre_key.id.as_u32()).unwrap_or(i32::MAX),
            signed_public: hex(signed_pre_key.public.as_bytes()),
            signed_signature: hex(&signed_pre_key.signature),
            kem_key_id: i32::try_from(signed_kem_pre_key.id.as_u32()).unwrap_or(i32::MAX),
            kem_public: hex(signed_kem_pre_key.public.as_bytes()),
            kem_signature: hex(&signed_kem_pre_key.signature),
            one_time: added_one_time
                .iter()
                .map(|(id, key)| {
                    (
                        i32::try_from(id.as_u32()).unwrap_or(i32::MAX),
                        hex(key.as_bytes()),
                    )
                })
                .collect(),
            // 🔐 Пост-квантовые одноразовые предключи уходят **с
            // подписью**: подмена такого ключа даёт атакующему
            // пост-квантовую половину общего секрета, и схема
            // держится только на том, что его подлинность
            // проверяема (раздел 6.2).
            one_time_kem: added_kem
                .iter()
                .map(|key| {
                    (
                        i32::try_from(key.id.as_u32()).unwrap_or(i32::MAX),
                        hex(key.public.as_bytes()),
                        hex(&key.signature),
                    )
                })
                .collect(),
            sealed_kem_public: None,
            sealed_kem_signature: None,
            pq_identity_key: pq_pending.map(|(public, _)| public.clone()),
            identity_binding: pq_pending.map(|(_, binding)| binding.clone()),
        };

        let (kem_public, kem_signature) = self.sealed_kem_publication(identity, rng)?;
        request.sealed_kem_public = Some(kem_public);
        request.sealed_kem_signature = Some(kem_signature);

        Ok(request)
    }

    /// 🔐 Собирает выгрузку данных пользователя (MASVS PRIVACY-3.1).
    ///
    /// # Что попадает в выгрузку
    ///
    /// То, что человек в приложение **положил**: имя аккаунта,
    /// контакты, переписка и настройки. Формат — JSON: его читает
    /// и человек, и чужая программа, а «право забрать свои данные»
    /// в закрытом формате правом не является.
    ///
    /// # ⚠️ Чего в выгрузке нет и не будет
    ///
    /// **Ключей.** Ни приватного identity-ключа, ни секретов
    /// предключей, ни состояния ратчета, ни ключа восстановления.
    /// Выгрузка — файл, который человек кладёт в облако, шлёт себе
    /// почтой и забывает в загрузках; ключ в нём означал бы, что
    /// всю защиту переписки можно обойти, взяв один этот файл.
    ///
    /// Восстановиться из выгрузки поэтому нельзя — для этого есть
    /// резервная копия (`create_backup`), и она зашифрована.
    /// Это разные задачи, и смешивать их нельзя: портируемость
    /// требует читаемости, восстановление требует секретности.
    ///
    /// **Содержимого хранилища файлов.** Оно и на диске лежит
    /// зашифрованным отдельным ключом; выгружать его открытым текстом
    /// значило бы отменить смысл хранилища.
    ///
    /// # ⚠️ Файл не зашифрован
    ///
    /// Это осознанно: зашифрованная выгрузка не переносима. Но тот,
    /// кто её получил, получил всю переписку — и интерфейс обязан
    /// сказать это до того, как человек выберет, куда сохранять.
    ///
    /// # Errors
    ///
    /// * [`GasAppError::SessionNotFound`] — аккаунта нет, выгружать нечего.
    /// * [`GasAppError::Storage`] — чтение не удалось.
    pub fn export_data(&self, now: Timestamp) -> Result<String> {
        let keys = self
            .storage
            .load_own_keys()?
            .ok_or(GasAppError::SessionNotFound)?;

        let mut contacts = Vec::new();

        for contact in self.contacts()? {
            contacts.push(serde_json::json!({
                "username": contact.username,
                // Публичный ключ — тот самый, который человек сверял
                // с собеседником. Без него список контактов
                // не перенести: имя контакт называет себе сам.
                "identity_key": hex(contact.identity.as_bytes()),
                "verified": contact.verified,
                "chat_id": contact.chat_id.as_ref().map(ToString::to_string),
            }));
        }

        let mut chats = Vec::new();

        for chat_id in self.chats()? {
            let mut messages = Vec::new();

            for message in self.messages(&chat_id, MAX_EXPORTED_MESSAGES)? {
                messages.push(serde_json::json!({
                    "text": message.text,
                    "timestamp": message.timestamp.as_millis(),
                    "outgoing": message.outgoing,
                }));
            }

            chats.push(serde_json::json!({
                "chat_id": chat_id.to_string(),
                "messages": messages,
            }));
        }

        let settings: serde_json::Map<String, serde_json::Value> = self
            .storage
            .list_settings()?
            .into_iter()
            .map(|(key, value)| (key, serde_json::json!(value)))
            .collect();

        let document = serde_json::json!({
            // Версия формата первым полем: читающая программа обязана
            // знать, что делать, раньше, чем начнёт разбирать остальное.
            "format": EXPORT_FORMAT,
            "exported_at": now.as_millis(),
            "account": {
                "username": keys.username,
                "device_id": keys.device_id,
            },
            "contacts": contacts,
            "chats": chats,
            "settings": settings,
            // Сказано прямо в самом файле, а не только в интерфейсе:
            // файл переживёт тот экран, на котором его сделали.
            "not_included": [
                "private keys of any kind",
                "double ratchet state",
                "recovery key",
                "encrypted vault contents",
            ],
        });

        serde_json::to_string_pretty(&document).map_err(|_| GasAppError::Storage)
    }

    /// 🔐 Удаляет аккаунт на сервере (MASVS PRIVACY-3.2).
    ///
    /// # Что делает и чего не делает
    ///
    /// Делает один подписанный запрос и возвращает то, что сервер
    /// сообщил об удалённом. **Локальные данные не трогает**: файл
    /// базы, аппаратный секрет и настройки принадлежат платформе,
    /// она их и убирает — ядро не знает ни пути к файлу, ни имени
    /// ключа в хранилище устройства.
    ///
    /// Порядок обязателен именно такой: сначала сервер, потом
    /// локальное. Наоборот — и при сбое сети человек остался бы
    /// без переписки, но с живым аккаунтом на сервере, а повторить
    /// удаление стало бы нечем: подпись требует ключа, который
    /// только что стёрли.
    ///
    /// # ⚠️ Уносит все устройства аккаунта
    ///
    /// Это удаление аккаунта, а не выход с одного телефона.
    ///
    /// # Errors
    ///
    /// * [`GasAppError::SessionNotFound`] — аккаунт не зарегистрирован,
    ///   удалять нечего.
    /// * [`GasAppError::InvalidSignature`] — сервер не принял подпись
    ///   либо аккаунт уже удалён: он не различает эти случаи, чтобы
    ///   не отвечать на вопрос «существовал ли такой аккаунт».
    /// * [`GasAppError::Network`] — сбой соединения. Аккаунт при этом
    ///   цел, и попытку можно повторить.
    pub fn delete_account(&self, now: Timestamp) -> Result<AccountDeletionReport> {
        let device_id = self
            .storage
            .load_own_keys()?
            .and_then(|keys| keys.device_id)
            .ok_or(GasAppError::SessionNotFound)?;

        let identity = self.own_identity()?;

        let response = self
            .api
            .delete_account(&device_id, &DeviceSigner::new(&identity, now))?;

        Ok(AccountDeletionReport {
            devices: response.devices,
            envelopes: response.envelopes,
            attachments: response.attachments,
        })
    }

    /// Заголовки подписи для рукопожатия сокета уведомлений.
    ///
    /// # Зачем отдельный метод
    ///
    /// Остальные запросы уходят из ядра, и подпись ставится по дороге.
    /// Сокет уведомлений ведёт платформа — на Android это сырой
    /// `Socket` с рукопожатием, собранным руками, — поэтому заголовки
    /// приходится отдавать наружу.
    ///
    /// 🔐 Наружу уходит подпись **одного конкретного запроса**: метода,
    /// пути и времени. Приватный ключ не покидает ядро, а подписью
    /// нельзя воспользоваться для другого пути — домен-разделитель
    /// и путь входят в подписываемое сообщение.
    ///
    /// # Почему это понадобилось
    ///
    /// До внутреннего пентеста (раздел 23.6) маршрут `/v1/ws/{device}`
    /// не требовал подписи, и это давало посторонним поток уведомлений
    /// о каждом входящем сообщении любого устройства — то есть точное
    /// время каждого входящего у выбранного человека.
    ///
    /// # Errors
    ///
    /// [`GasAppError::SessionNotFound`] — аккаунт не зарегистрирован;
    /// [`GasAppError::Crypto`] — подпись не построилась.
    pub fn socket_auth_headers(
        &self,
        device_id: &str,
        now: Timestamp,
    ) -> Result<Vec<(String, String)>> {
        let identity = self.own_identity()?;

        // Путь обязан совпадать с тем, что клиент поставит в строку
        // запроса, байт в байт: сервер подписывает `parts.uri.path()`.
        // Тела у рукопожатия нет: подписывается хеш пустого тела.
        let mut headers = gasapp_net::auth::signature_headers(
            &DeviceSigner::new(&identity, now),
            "GET",
            &format!("/v1/ws/{device_id}"),
            b"",
        )?;
        // Версия протокола: конверты прямо по сокету сервер отдаёт только
        // клиенту, который не старше требуемого (как запрос очереди).
        headers.push((
            gasapp_net::client::PROTOCOL_HEADER.to_owned(),
            gasapp_net::client::CLIENT_PROTOCOL.to_string(),
        ));
        Ok(headers)
    }

    /// Удаляет истёкшие сообщения.
    ///
    /// 🔐 Вызывается сразу после открытия хранилища: таймер в
    /// приложении работает, только пока оно запущено, и сообщение,
    /// полученное перед долгим перерывом, пережило бы свой срок.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — удаление не удалось.
    pub fn purge_expired(&self, now: Timestamp) -> Result<usize> {
        self.storage.purge_expired(now)
    }

    /// Удаляет истёкшие сообщения, если срок хоть одного уже наступил:
    /// перед показом переписки и списка чатов. Прежде чистка шла только
    /// при открытии базы, а приложение держит её открытой днями — и
    /// исчезающие сообщения не исчезали, пока его не перезапустят.
    /// Наступившего срока нет — одно чтение по индексу, без записи.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — чтение или удаление не удалось.
    pub fn purge_expired_if_due(&self, now: Timestamp) -> Result<usize> {
        match self.storage.next_expiry()? {
            Some(next) if next.as_millis() <= now.as_millis() => self.storage.purge_expired(now),
            _ => Ok(0),
        }
    }

    /// Когда исчезнет ближайшее сообщение — чтобы экран перечитал переписку
    /// ровно тогда. `None` — исчезающих нет.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — чтение не удалось.
    pub fn next_message_expiry(&self) -> Result<Option<Timestamp>> {
        self.storage.next_expiry()
    }

    /// Действующие таймеры чатов из `chats` — для значка в списке: только
    /// чаты, где сообщения исчезают (свой срок либо общий из настроек).
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — чтение не удалось.
    pub fn chat_timers(&self, chats: &[ChatId]) -> Result<Vec<(ChatId, u32)>> {
        let explicit: HashMap<ChatId, u32> = self
            .storage
            .explicit_disappearing_timers()?
            .into_iter()
            .collect();
        let default = self.storage.default_disappearing_timer()?.unwrap_or(0);
        Ok(chats
            .iter()
            .filter_map(|chat| {
                let seconds = explicit.get(chat).copied().unwrap_or(default);
                (seconds > 0).then_some((*chat, seconds))
            })
            .collect())
    }

    /// Задаёт таймер исчезающих сообщений для чата.
    ///
    /// `None` выключает таймер. Уже сохранённые сообщения сохраняют
    /// свой срок: смена таймера не должна задним числом продлевать
    /// или сокращать жизнь тому, что уже получено.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — запись не удалась.
    pub fn set_disappearing_timer(&self, chat_id: &ChatId, seconds: Option<u32>) -> Result<()> {
        self.storage.set_disappearing_timer(chat_id, seconds)
    }

    /// Задаёт таймер исчезающих сообщений для обоих собеседников.
    ///
    /// 🔐 Таймер общий: собеседник получает его под шифрованием
    /// ([`Content::DisappearingTimer`]) и ставит у себя тот же, и
    /// сообщения чата исчезают на обоих телефонах. Сначала отправка,
    /// потом своя запись: без сети таймер не меняется ни у кого, и
    /// телефоны не расходятся — у одного «исчезают», у другого нет.
    ///
    /// Возвращает чат, в котором сменился таймер.
    ///
    /// # Errors
    ///
    /// Те же, что у [`Client::send_message`];
    /// [`GasAppError::Malformed`] — срок больше года.
    pub fn set_shared_disappearing_timer<R: RngCore + CryptoRng>(
        &self,
        peer_username: &str,
        seconds: Option<u32>,
        now: Timestamp,
        rng: &mut R,
    ) -> Result<ChatId> {
        let chat_id = self.send_content(
            peer_username,
            &Content::DisappearingTimer { seconds },
            now,
            rng,
        )?;
        self.storage.set_disappearing_timer(&chat_id, seconds)?;
        Ok(chat_id)
    }
    /// Пробует расшифровать конверт всеми известными сессиями.
    ///
    /// Возвращает результат вместе с чатом, если он уже известен.
    /// Для конверта инициации чат выводится из identity отправителя,
    /// для сообщения в установленной сессии — это тот чат, чья сессия
    /// подошла: сам конверт отправителя не называет, и это намеренно —
    /// иначе сервер узнавал бы, кто кому пишет.
    ///
    /// `sender` — identity-ключ из проверенного сертификата запечатанного
    /// конверта; `None` — конверт не запечатан.
    fn try_decrypt(
        &self,
        identity: &IdentityKeyPair,
        secrets: &PreKeySecrets,
        sender: Option<&PublicKeyBytes>,
        raw: &[u8],
        now: Timestamp,
    ) -> Option<(session::IncomingMessage, Option<(ChatId, ChatId)>)> {
        // 🔐 Незапечатанный конверт не принимается вовсе. Сервер такие
        // не берёт (`/v1/sealed/messages` — единственный путь отправки),
        // значит положить его в очередь мог только тот, кто держит
        // сервер. Прежде он перебирался по всем сессиям.
        let sender = sender?;

        // Сначала как конверт инициации: он самодостаточен и не требует
        // угадывать сессию.
        if let Ok(incoming) = session::receive(identity, secrets, None, raw, now) {
            return Some((incoming, None));
        }

        // 🔐 Иначе — только сессия того, кто назван в сертификате.
        //
        // Прежде конверт перебирался по всем сессиям (до 256), и в
        // каждой поддельный заголовок заставлял досчитать до 2000 ключей
        // цепочки и сделать два DH: мусорный конверт от любого
        // зарегистрированного занимал процессор получателя на секунды,
        // сотня в очереди — на минуты. А подойти могла только одна
        // сессия: сертификат обязан быть привязан к чату
        // (`certificate_matches`), остальные отбрасывались бы всё равно.
        //
        // Чат — по ключам аккаунтов, сессия — с устройством из сертификата.
        let account = self.account_of(sender).ok()?;
        let chat_id = derive_chat_id(&self.own_account(identity).ok()?, &account);
        let session_id = session::device_session_id(&chat_id, &account, sender);
        let state = self.storage.load_session(&session_id).ok()??;

        session::receive(identity, secrets, Some(&state), raw, now)
            .ok()
            .map(|incoming| (incoming, Some((chat_id, session_id))))
    }

    /// Загружает identity-пару и секреты предключей.
    /// Ключ — наш собственный: ключ этого устройства или своего аккаунта.
    fn is_own_identity(&self, key: &PublicKeyBytes) -> Result<bool> {
        let identity = self.own_identity()?;

        Ok(identity.public().public() == key || self.own_account(&identity)? == *key)
    }

    /// Ключ своего аккаунта (`docs/protocol/MULTI-DEVICE.md`): на основном
    /// устройстве — ключ устройства, на подключённом — записанный при
    /// связывании. Из него, а не из ключа устройства, считаются чаты и
    /// код безопасности.
    pub(crate) fn own_account(&self, identity: &IdentityKeyPair) -> Result<PublicKeyBytes> {
        Ok(self
            .storage
            .own_account_identity()?
            .map_or(*identity.public().public(), |(key, _)| key))
    }

    /// Аккаунт, которому принадлежит ключ устройства, — по проверенным
    /// спискам устройств. Нет в списках — ключ устройства и есть ключ
    /// аккаунта (аккаунт с одним устройством).
    pub(crate) fn account_of(&self, device: &PublicKeyBytes) -> Result<PublicKeyBytes> {
        Ok(self.storage.account_of_device(device)?.unwrap_or(*device))
    }

    /// ⚡ Нужен только ключ — [`Client::own_identity`]: склад предключей —
    /// десятки килобайт секретов, и читать его ради ключа незачем.
    fn load_identity(&self) -> Result<(IdentityKeyPair, PreKeySecrets)> {
        let keys = self
            .storage
            .load_own_keys()?
            // Отсутствие ключей означает, что регистрация не проходила.
            // Это не сбой, но и продолжать нечем.
            .ok_or(GasAppError::SessionNotFound)?;
        let identity = identity_from(&keys.identity_private)?;
        let secrets = PreKeySecrets::from_bytes(&keys.prekey_secrets)?;

        Ok((identity, secrets))
    }

    /// Identity-пара этого устройства — без склада предключей.
    ///
    /// # Errors
    ///
    /// [`GasAppError::SessionNotFound`] — регистрация не проходила.
    pub(crate) fn own_identity(&self) -> Result<IdentityKeyPair> {
        let private = self
            .storage
            .load_identity_private()?
            .ok_or(GasAppError::SessionNotFound)?;
        identity_from(&private)
    }

    /// Перезаписывает секреты предключей после расходования.
    fn persist_secrets(&self, secrets: &PreKeySecrets, now: Timestamp) -> Result<()> {
        let keys = self
            .storage
            .load_own_keys()?
            .ok_or(GasAppError::SessionNotFound)?;

        self.storage.save_own_keys(
            &keys.identity_private,
            &keys.identity_public,
            &secrets.to_bytes()?,
            keys.device_id.as_deref(),
            keys.username.as_deref(),
            now,
        )?;

        // Записи о принятых конвертах живут, пока жив принявший их
        // подписанный предключ (см. `Storage::forget_initials_except`).
        // Здесь — единственное место, где набор предключей меняется
        // на диске, поэтому и чистка здесь.
        let live: Vec<Vec<u8>> = core::iter::once(&secrets.signed_pre_key)
            .chain(
                secrets
                    .retired_signed
                    .iter()
                    .map(|retired| &retired.signed_pre_key),
            )
            .map(|key| key.public_key().as_bytes().as_bytes().to_vec())
            .collect();

        self.storage.forget_initials_except(&live)?;

        Ok(())
    }

    /// Написано ли сообщение собеседником этого чата.
    ///
    /// # 🔐 Зачем
    ///
    /// Правка и удаление приходят от собеседника и называют сообщение
    /// идентификатором. Прежде они применялись к любому найденному:
    /// пока идентификаторы у сторон не совпадали, это было незаметно,
    /// но с общими идентификаторами собеседник правил бы и удалял
    /// **наши** сообщения у нас — он знает их идентификаторы, потому что
    /// их получал, — а зная идентификатор из другого чата, трогал бы
    /// и чужую переписку. Здесь допускается только его собственное
    /// сообщение и только в чате с ним.
    ///
    /// Входящие сообщения помечены идентификатором чата вместо
    /// отправителя (см. `store_message`), поэтому «его» — это «в этом
    /// чате и не наше».
    fn written_by_peer(&self, message: &MessageId, chat_id: &ChatId) -> Result<bool> {
        let Some((chat, sender)) = self.storage.message_origin(message)? else {
            return Ok(false);
        };

        let own = self.storage.get_account_id()?;

        Ok(chat == *chat_id && own.as_ref() != Some(&sender))
    }

    /// Своё ли сообщение этого чата — для копий правки и удаления со
    /// своего устройства.
    fn written_by_us(&self, message: &MessageId, chat_id: &ChatId) -> Result<bool> {
        let Some((chat, sender)) = self.storage.message_origin(message)? else {
            return Ok(false);
        };

        let own = self.storage.get_account_id()?;

        Ok(chat == *chat_id && own.as_ref() == Some(&sender))
    }

    /// Сохраняет новое сообщение в хранилище.
    ///
    /// Возвращает `false`, если идентификатор уже занят: существующее
    /// сообщение не заменяется (см. [`Storage::insert_message`]). Для
    /// своих сообщений это невозможно на практике — идентификатор
    /// только что создан случайно; для входящих — повтор или подделка.
    fn store_message(
        &self,
        chat_id: &ChatId,
        message_id: MessageId,
        text: &str,
        now: Timestamp,
        outgoing: bool,
        status: MessageStatus,
    ) -> Result<bool> {
        let sender = if outgoing {
            self.storage
                .get_account_id()?
                .ok_or(GasAppError::SessionNotFound)?
        } else {
            // Входящие помечаются идентификатором чата: аккаунт
            // отправителя из конверта не выводится, а выдумывать его
            // означало бы записать в базу неправду.
            AccountId::from_uuid(*chat_id.as_uuid())
        };

        self.storage.insert_message(&StoredMessage {
            id: message_id,
            chat_id: *chat_id,
            sender_id: sender,
            timestamp: now,
            content: gasapp_types::Ciphertext::new(text.as_bytes().to_vec()),
            status,
            message_type: 0,

            // 🔐 Срок берётся из таймера чата в момент сохранения.
            //
            // Не при чтении: смена таймера не должна задним числом
            // продлевать жизнь уже полученным сообщениям — иначе
            // выключение таймера воскресило бы то, что пользователь
            // считал обречённым на исчезновение.
            expires_at: self.storage.expiry_for_chat(chat_id, now)?,
        })
    }

    // --- Резервное копирование и File Vault (M6) ---

    /// Делает резервную копию.
    ///
    /// 🔐 `recovery_key` используется и забывается: клиент его
    /// не сохраняет (раздел 12.3).
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — чтение или запись базы не удались;
    /// [`GasAppError::Crypto`] — сбой вывода ключей или шифрования.
    pub fn create_backup<R: RngCore + CryptoRng>(
        &self,
        recovery_key: &RecoveryKey,
        device_label: Option<&str>,
        now: Timestamp,
        rng: &mut R,
    ) -> Result<BackupOutcome> {
        BackupService::new(&self.storage).create(recovery_key, device_label, now, rng)
    }

    /// Шаг 1 копии — то, что нужно прочитать из базы до Argon2id
    /// ([`BackupService::plan`]). Шаг 2 ([`BackupPlan::prepare`]) идёт
    /// без базы, а значит, и без замка ядра.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — чтение не удалось.
    pub fn backup_plan(&self) -> Result<BackupPlan> {
        BackupService::new(&self.storage).plan()
    }

    /// Шаг 3 копии: выгрузка, шифрование звена и запись состояния
    /// цепочки ([`BackupService::seal`]).
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — база либо цепочку сдвинули между шагами;
    /// [`GasAppError::Crypto`] — сбой шифрования;
    /// [`GasAppError::Malformed`] — данные вне пределов формата копии.
    pub fn seal_backup<R: RngCore + CryptoRng>(
        &self,
        prepared: PreparedBackup,
        device_label: Option<&str>,
        now: Timestamp,
        rng: &mut R,
    ) -> Result<BackupOutcome> {
        BackupService::new(&self.storage).seal(prepared, device_label, now, rng)
    }

    /// Звенья копии в ячейке на сервере (`gasapp_backup::server`).
    /// Сетевой шаг: состояния клиента не касается.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Network`] — сервер недоступен;
    /// [`GasAppError::Malformed`] — ответ не разбирается.
    pub fn server_backup_links(
        &self,
        secret_hex: &str,
    ) -> Result<Vec<gasapp_net::ServerBackupLink>> {
        self.api.server_backup_links(secret_hex)
    }

    /// Кладёт звено копии в ячейку на сервере — с решением
    /// proof-of-work над ним, как у вложений.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Network`] — сервер недоступен либо место копий
    /// на нём исчерпано;
    /// [`GasAppError::Malformed`] — звено больше предела сервера;
    /// [`GasAppError::Crypto`] — решение не нашлось.
    pub fn put_server_backup(
        &self,
        secret_hex: &str,
        generation: u32,
        archive: Vec<u8>,
    ) -> Result<gasapp_net::BackupPut> {
        let nonce = gasapp_net::pow::solve(
            &gasapp_net::pow::upload_challenge(&archive),
            gasapp_net::pow::upload_difficulty(archive.len()),
        )
        .ok_or(GasAppError::Crypto)?;
        self.api
            .put_server_backup(secret_hex, generation, archive, nonce)
    }

    /// Скачивает звено копии из ячейки на сервере.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Network`] — сервер недоступен;
    /// [`GasAppError::SessionNotFound`] — звена нет.
    pub fn server_backup_link(&self, secret_hex: &str, generation: u32) -> Result<Vec<u8>> {
        self.api.server_backup_link(secret_hex, generation)
    }

    /// Удаляет ячейку копии на сервере.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Network`] — сервер недоступен.
    pub fn delete_server_backup(&self, secret_hex: &str) -> Result<()> {
        self.api.delete_server_backup(secret_hex)
    }

    /// Восстанавливает данные из цепочки копий.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Malformed`] — цепочка разорвана либо собрана
    /// не в том порядке;
    /// [`GasAppError::Crypto`] — не тот recovery key;
    /// [`GasAppError::Storage`] — запись не удалась.
    pub fn restore_backup(
        &self,
        recovery_key: &RecoveryKey,
        links: &[Vec<u8>],
        now: Timestamp,
    ) -> Result<RestoreOutcome> {
        BackupService::new(&self.storage).restore(recovery_key, links, now)
    }

    /// Читает метаданные копии, не расшифровывая тело.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Malformed`] — файл не разбирается;
    /// [`GasAppError::Crypto`] — не тот recovery key.
    pub fn inspect_backup(
        recovery_key: &RecoveryKey,
        archive: &[u8],
    ) -> Result<gasapp_backup::ArchiveMeta> {
        BackupService::inspect(recovery_key, archive)
    }

    /// Когда делалась последняя копия.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — чтение не удалось.
    pub fn last_backup_at(&self) -> Result<Option<Timestamp>> {
        BackupService::new(&self.storage).last_backup_at()
    }

    /// Настроено ли резервное копирование.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — чтение не удалось.
    pub fn backup_configured(&self) -> Result<bool> {
        BackupService::new(&self.storage).is_configured()
    }

    /// Забывает цепочку копий — при смене recovery key.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — запись не удалась.
    pub fn forget_backup_chain(&self) -> Result<()> {
        BackupService::new(&self.storage).forget_chain()
    }

    /// Уплотняет базу, если пришёл срок.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — уплотнение не удалось.
    pub fn maintain_storage(&self, now: Timestamp) -> Result<bool> {
        BackupService::new(&self.storage).maintain(now)
    }

    /// Читает последние события журнала безопасности.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — чтение не удалось.
    pub fn security_events(&self, limit: u32) -> Result<Vec<(String, String, Timestamp)>> {
        self.storage.recent_security_events(limit)
    }

    /// Открывает File Vault после повторной аутентификации.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Malformed`] — PIN или соль не той формы;
    /// [`GasAppError::Crypto`] — сбой вывода ключей.
    pub fn unlock_vault(&self, pin: &str, salt: &[u8], now: Timestamp) -> Result<()> {
        let mut keeper = self.vault.lock().map_err(|_| GasAppError::Storage)?;

        Vault::new(&self.storage, &mut keeper).unlock(pin, salt, now)
    }

    /// Заводит проверочное значение vault по заведомо верному PIN —
    /// тому, которым только что открылась база (см.
    /// [`Vault::establish_verifier`]).
    ///
    /// # Errors
    ///
    /// [`GasAppError::Crypto`] — сбой вывода ключа;
    /// [`GasAppError::Storage`] — запись не удалась.
    pub fn establish_vault_verifier<R: RngCore + CryptoRng>(
        &self,
        pin: &str,
        salt: &[u8],
        rng: &mut R,
    ) -> Result<()> {
        let mut keeper = self.vault.lock().map_err(|_| GasAppError::Storage)?;

        Vault::new(&self.storage, &mut keeper).establish_verifier(pin, salt, rng)
    }

    /// Закрывает vault и обнуляет его ключ.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — состояние vault недоступно.
    pub fn seal_vault(&self) -> Result<()> {
        let mut keeper = self.vault.lock().map_err(|_| GasAppError::Storage)?;
        keeper.seal();

        Ok(())
    }

    /// 🔐 Реакция на уход приложения в фон: vault закрывается.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — состояние vault недоступно.
    pub fn on_background(&self) -> Result<()> {
        let mut keeper = self.vault.lock().map_err(|_| GasAppError::Storage)?;
        keeper.on_background();

        Ok(())
    }

    /// Открыт ли vault.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — состояние vault недоступно.
    pub fn vault_is_open(&self, now: Timestamp) -> Result<bool> {
        let keeper = self.vault.lock().map_err(|_| GasAppError::Storage)?;

        Ok(keeper.is_open(now))
    }

    /// Сколько файлов лежит в vault.
    ///
    /// Доступно и при закрытом vault: число файлов не выдаёт, какие
    /// они (см. `Vault::file_count`).
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — чтение не удалось.
    pub fn vault_file_count(&self) -> Result<u32> {
        self.storage.vault_file_count()
    }

    /// Перечисляет файлы vault.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Locked`] — vault закрыт;
    /// [`GasAppError::Storage`] — чтение не удалось.
    pub fn vault_files(&self, limit: u32, now: Timestamp) -> Result<Vec<VaultFileRow>> {
        let mut keeper = self.vault.lock().map_err(|_| GasAppError::Storage)?;

        Vault::new(&self.storage, &mut keeper).files(limit, now)
    }

    /// Кладёт файл в vault.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Locked`] — vault закрыт;
    /// [`GasAppError::Crypto`] — сбой шифрования;
    /// [`GasAppError::Storage`] — запись не удалась.
    pub fn add_vault_file<R: RngCore + CryptoRng>(
        &self,
        name: &str,
        plaintext: &[u8],
        location: &str,
        now: Timestamp,
        rng: &mut R,
    ) -> Result<SealedVaultFile> {
        let mut keeper = self.vault.lock().map_err(|_| GasAppError::Storage)?;

        Vault::new(&self.storage, &mut keeper).add_file(name, plaintext, location, now, rng)
    }

    /// Достаёт файл из vault.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Locked`] — vault закрыт;
    /// [`GasAppError::SessionNotFound`] — записи о файле нет;
    /// [`GasAppError::Crypto`] — блоб подменён либо ключ не подходит.
    pub fn open_vault_file(
        &self,
        file_id: &MessageId,
        ciphertext: &[u8],
        now: Timestamp,
    ) -> Result<Vec<u8>> {
        let mut keeper = self.vault.lock().map_err(|_| GasAppError::Storage)?;

        Vault::new(&self.storage, &mut keeper).open_file(file_id, ciphertext, now)
    }

    /// Убирает файл из vault, возвращая путь к его блобу.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Locked`] — vault закрыт;
    /// [`GasAppError::Storage`] — удаление не удалось.
    pub fn delete_vault_file(&self, file_id: &MessageId, now: Timestamp) -> Result<Option<String>> {
        let mut keeper = self.vault.lock().map_err(|_| GasAppError::Storage)?;

        Vault::new(&self.storage, &mut keeper).delete_file(file_id, now)
    }
}

/// Сколько чатов перебирается при поиске подходящей сессии.
const MAX_CHATS_TO_PROBE: u32 = 256;

/// Сколько раз запрос письма переспрашивает цену, если она успела
/// вырасти, пока решалась задача.
const EMAIL_CODE_ATTEMPTS: u32 = 3;

/// Предел размера вложения в байтах.
///
/// Совпадает с пределом `gasapp-media` и с ограничением серверной
/// схемы: расхождение означало бы отказ уже после того, как
/// стомегабайтный файл ушёл по сети.
const MAX_ATTACHMENT_BYTES: u64 = 100 * 1024 * 1024;

/// Identity-пара из приватного ключа.
///
/// Публичная часть выводится из приватной, а не читается из базы: так
/// расхождение между ними невозможно в принципе. Пара, где публичный ключ
/// не соответствует приватному, давала бы необъяснимые отказы расшифровки.
fn identity_from(private: &[u8]) -> Result<IdentityKeyPair> {
    let private: [u8; 32] = private.try_into().map_err(|_| GasAppError::Storage)?;
    let private_key = gasapp_protocol::x25519::X25519PrivateKey::from_bytes(
        gasapp_types::PrivateKeyBytes::new(private),
    )?;
    Ok(IdentityKeyPair::new(
        IdentityKey::new(private_key.public_key().as_bytes()),
        gasapp_types::Secret::new(private),
    ))
}

/// Зашифрованный файл, готовый к загрузке.
pub(crate) struct SealedFile {
    /// Шифроблоб: чанки подряд.
    pub(crate) payload: Vec<u8>,
    /// Ключ расшифровки — уходит в описании вложения.
    pub(crate) key: [u8; attachment::KEY_LEN],
    /// Размер открытого файла после очистки метаданных.
    pub(crate) size: u64,
    /// Фото, видео или звук: имя такого файла не передаётся.
    pub(crate) is_media: bool,
}

/// Очищает файл от метаданных, дополняет и шифрует чанками.
///
/// # Errors
///
/// [`GasAppError::Malformed`] — файл больше `max_bytes` либо известного
/// формата, но не разбирается; [`GasAppError::Crypto`] — сбой шифрования.
pub(crate) fn seal_file<R: RngCore + CryptoRng>(
    file: &AttachmentFile,
    max_bytes: u64,
    rng: &mut R,
) -> Result<SealedFile> {
    // 🔐 Метаданные удаляются до шифрования: GPS, модель камеры,
    // время съёмки, миниатюры, геометка видео (`gasapp_media::scrub`).
    // Файл известного формата, который не разбирается, не уходит
    // вовсе — иначе ушёл бы со всеми метаданными.
    let scrubbed = scrub::scrub(&file.bytes)?;

    let size = u64::try_from(scrubbed.bytes.len()).map_err(|_| GasAppError::Malformed)?;

    if size > max_bytes {
        return Err(GasAppError::Malformed);
    }

    // 🔐 Длина дополняется до сетки Padmé: сервер видит длину блоба,
    // а точная длина узнаваема — по ней видно, что один и тот же
    // файл получили разные люди. Настоящая длина — в описании.
    let mut plaintext = scrubbed.bytes;
    plaintext.resize(attachment::padded_len(plaintext.len())?, 0);

    let key = AttachmentKey::generate(rng);

    // Чанки склеиваются в один блоб: сервер хранит его целиком,
    // а получатель режет обратно по известному размеру чанка.
    // Отдельная загрузка каждого чанка означала бы тысячу запросов
    // на стомегабайтный файл.
    let mut payload = Vec::new();

    for (index, chunk) in plaintext.chunks(attachment::CHUNK_SIZE).enumerate() {
        let index = u32::try_from(index).map_err(|_| GasAppError::Malformed)?;

        payload.extend_from_slice(&attachment::seal_chunk(&key, index, chunk)?);
    }

    Ok(SealedFile {
        payload,
        key: *key.expose(),
        size,
        is_media: scrubbed.format.is_media(),
    })
}

/// Шифрует картинку превью: без метаданных и всегда одной длины.
///
/// 🔐 Дополняется нулями до предела: длина превью была бы отпечатком
/// кадра, а у всех одинаковая не говорит серверу ничего. Нули после конца
/// картинки декодеры не читают.
///
/// # Errors
///
/// [`GasAppError::Malformed`] — не картинка либо больше предела;
/// [`GasAppError::Crypto`] — сбой шифрования.
fn seal_preview_image<R: RngCore + CryptoRng>(image: &[u8], rng: &mut R) -> Result<SealedPreview> {
    let scrubbed = scrub::scrub(image)?;
    if !matches!(
        scrubbed.format,
        scrub::Format::Jpeg | scrub::Format::Png | scrub::Format::WebP
    ) || scrubbed.bytes.len() > MAX_PREVIEW_BYTES
    {
        return Err(GasAppError::Malformed);
    }

    let mut padded = scrubbed.bytes;
    padded.resize(MAX_PREVIEW_BYTES, 0);
    seal_preview(&padded, rng)
}

/// Блоб с решённой за него работой — готов к анонимной загрузке.
fn worked_upload(payload: Vec<u8>) -> Result<(Vec<u8>, u64)> {
    let nonce = gasapp_net::pow::solve(
        &gasapp_net::pow::upload_challenge(&payload),
        gasapp_net::pow::upload_difficulty(payload.len()),
    )
    .ok_or(GasAppError::Crypto)?;

    Ok((payload, nonce))
}

/// Расшифровывает шифроблоб по описанию вложения.
///
/// # Errors
///
/// [`GasAppError::Malformed`] — длина блоба не сходится с описанием;
/// [`GasAppError::Crypto`] — блоб подменён либо ключ не тот.
pub(crate) fn open_file(descriptor: &AttachmentDescriptor, payload: &[u8]) -> Result<Vec<u8>> {
    // Длина блоба однозначно следует из размера файла: столько-то
    // полных чанков плюс остаток, и на каждый — свой тег.
    if payload.len() != expected_payload_len(descriptor.size)? {
        return Err(GasAppError::Malformed);
    }

    let key = AttachmentKey::from_bytes(descriptor.key);
    let mut plaintext = Vec::new();

    for (index, chunk) in payload.chunks(attachment::ENCRYPTED_CHUNK_SIZE).enumerate() {
        let index = u32::try_from(index).map_err(|_| GasAppError::Malformed)?;

        plaintext.extend_from_slice(&attachment::open_chunk(&key, index, chunk)?);
    }

    // Дополнение Padmé отбрасывается: настоящая длина — в описании,
    // пришедшем внутри зашифрованного сообщения.
    plaintext.truncate(usize::try_from(descriptor.size).map_err(|_| GasAppError::Malformed)?);

    Ok(plaintext)
}

/// Сколько байт занимает зашифрованный файл заданного размера.
///
/// Каждый полный чанк даёт `CHUNK_SIZE + TAG_LEN`; остаток — свою
/// длину плюс тег. Пустой файл вложением не отправляется, поэтому
/// нулевой размер сюда не приходит.
fn expected_payload_len(size: u64) -> Result<usize> {
    // Шифруется дополненный до сетки Padmé файл (см. `upload_attachment`).
    let size = attachment::padded_len(usize::try_from(size).map_err(|_| GasAppError::Malformed)?)?;
    let chunks = attachment::chunk_count(size)?;
    let chunks = usize::try_from(chunks).map_err(|_| GasAppError::Malformed)?;

    let tags = chunks
        .checked_mul(attachment::TAG_LEN)
        .ok_or(GasAppError::Malformed)?;

    size.checked_add(tags).ok_or(GasAppError::Malformed)
}

/// Сколько контактов отдаётся списку.
///
/// Тот же предел, что и у чатов: список на экране пролистывают, а не
/// читают целиком, и выгружать в память больше нечего.
const MAX_CONTACTS_TO_LIST: u32 = 256;

/// Выводит идентификатор аккаунта из identity-ключа контакта.
/// Safety number двух identity-ключей.
///
/// Вынесено отдельно, чтобы тест мог сравнить результат обеих
/// сторон, не поднимая двух клиентов.
///
/// 🔐 Идентификатор каждого участника выводится из **его** ключа
/// (см. [`Client::safety_number`]): только так обе стороны берут
/// для него одно и то же.
#[must_use]
pub fn safety_number_of(own: &PublicKeyBytes, peer: &PublicKeyBytes) -> String {
    let own_print = Fingerprint::compute(own, peer_account(own).as_bytes());
    let peer_print = Fingerprint::compute(peer, peer_account(peer).as_bytes());

    SafetyNumber::new(&own_print, &peer_print).to_display_block()
}

/// Невидимые знаки направления текста (U+202E и родня): в реакции они
/// переворачивали бы соседний текст в интерфейсе (аудит 2026-11-28).
/// Соединитель U+200D не здесь: из него собраны составные эмодзи.
const fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

/// Сетевое дело приёма, отложенное до [`Client::run_after_receive`].
enum AfterReceive {
    /// Имя, которым назвался собеседник, — сверить с discovery.
    ClaimedName {
        peer: PublicKeyBytes,
        name: String,
        chat_id: ChatId,
    },
    /// Вершина журнала собеседника — сверить, догнав свою цепочку.
    PeerHead { epoch: u64, head: [u8; 32] },
}

/// Больше отложенных дел за приём не копится: каждое — круг через Tor, а
/// их число задают собеседники.
const MAX_AFTER_RECEIVE: usize = 64;

fn peer_account(identity: &PublicKeyBytes) -> AccountId {
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(identity.as_bytes().get(..16).unwrap_or(&[0u8; 16]));

    AccountId::from_uuid(uuid::Uuid::from_bytes(bytes))
}

/// Собирает запрос на публикацию предключей.
fn publish_request(bundle: &PreKeyBundle) -> PublishKeysRequest {
    PublishKeysRequest {
        pq_identity_key: None,
        identity_binding: None,
        signed_key_id: i32::try_from(bundle.signed_pre_key.id.as_u32()).unwrap_or(i32::MAX),
        signed_public: hex(bundle.signed_pre_key.public.as_bytes()),
        signed_signature: hex(&bundle.signed_pre_key.signature),
        kem_key_id: i32::try_from(bundle.signed_kem_pre_key.id.as_u32()).unwrap_or(i32::MAX),
        kem_public: hex(bundle.signed_kem_pre_key.public.as_bytes()),
        kem_signature: hex(&bundle.signed_kem_pre_key.signature),
        one_time: bundle
            .one_time_pre_key
            .iter()
            .map(|(id, key)| {
                (
                    i32::try_from(id.as_u32()).unwrap_or(i32::MAX),
                    hex(key.as_bytes()),
                )
            })
            .collect(),
        // 🔐 Подпись уходит настоящая, а не пустая строка.
        //
        // Прежде здесь стояло `String::new()`: сервер сохранял
        // одноразовый пост-квантовый предключ без подписи, и
        // проверить его подлинность было нечем в принципе.
        one_time_kem: bundle
            .one_time_kem_pre_key
            .iter()
            .map(|key| {
                (
                    i32::try_from(key.id.as_u32()).unwrap_or(i32::MAX),
                    hex(key.public.as_bytes()),
                    hex(&key.signature),
                )
            })
            .collect(),
        // Ключ sealed sender дописывает вызывающий: для него нужен
        // identity-ключ, а не только набор предключей.
        sealed_kem_public: None,
        sealed_kem_signature: None,
    }
}

/// 🔐 Ключ ML-KEM sealed sender получателя из ответа discovery — только
/// с верной подписью его identity-ключа.
///
/// Ключ раздаёт сервер. Без проверки подписи он подставил бы свой,
/// и пост-квантовая половина внешнего слоя была бы у него.
///
/// Ключа нет — отказ, а не запечатывание одной кривой: откат на X25519
/// вернул бы уязвимость «записать сейчас, раскрыть отправителя потом»,
/// и навязать его мог бы сервер, просто не отдав ключ.
///
/// # Errors
///
/// [`GasAppError::Uninitialized`] — получатель ещё не опубликовал ключ
/// (его приложение не обновилось); [`GasAppError::Crypto`] — подпись
/// не сходится или ключ не разбирается.
fn verified_sealed_kem(
    peer: &gasapp_net::api::DiscoveryResponse,
    peer_identity: &PublicKeyBytes,
    peer_pq: &[u8],
) -> Result<Vec<u8>> {
    let (Some(public), Some(signature)) = (&peer.sealed_kem_public, &peer.sealed_kem_signature)
    else {
        return Err(GasAppError::Uninitialized);
    };

    let public = unhex(public)?;
    let signature = unhex(signature)?;

    gasapp_protocol::sealed_sender::verify_sealed_kem_key(
        peer_identity,
        peer_pq,
        &public,
        &signature,
    )?;

    Ok(public)
}

/// Разбирает bundle, пришедший с сервера.
fn parse_bundle(response: &BundleResponse) -> Result<PreKeyBundle> {
    let device_id = parse_uuid(&response.device_id).map(DeviceId::from_uuid)?;

    Ok(PreKeyBundle {
        device_id,
        identity_key: IdentityKey::new(parse_public_key(&response.identity_key)?),
        // 🔐 Без пост-квантовой половины bundle не принимается:
        // гибридные подписи проверить нечем, а откат на одну
        // классическую мог бы навязать сервер.
        pq_identity: unhex(
            response
                .pq_identity_key
                .as_ref()
                .ok_or(GasAppError::Uninitialized)?,
        )?,
        identity_binding: unhex(
            response
                .identity_binding
                .as_ref()
                .ok_or(GasAppError::Uninitialized)?,
        )?,
        signed_pre_key: SignedPreKey {
            id: PreKeyId::new(response.signed_key_id.unsigned_abs()),
            public: parse_public_key(&response.signed_public)?,
            signature: unhex(&response.signed_signature)?,
        },
        one_time_pre_key: response
            .one_time
            .as_ref()
            .map(|(id, key)| {
                Ok::<_, GasAppError>((PreKeyId::new(id.unsigned_abs()), parse_public_key(key)?))
            })
            .transpose()?,
        signed_kem_pre_key: SignedKemPreKey {
            id: PreKeyId::new(response.kem_key_id.unsigned_abs()),
            public: KemPublicKey::new(unhex(&response.kem_public)?),
            signature: unhex(&response.kem_signature)?,
        },
        // 🔐 Подпись одноразового пост-квантового предключа больше
        // не отбрасывается. Прежде здесь стояло `|(id, key, _)|`,
        // и третий элемент — подпись — исчезал ровно тут: сервер
        // её присылал, сетевой слой разбирал, а дальше её не было.
        one_time_kem_pre_key: response
            .one_time_kem
            .as_ref()
            .map(|(id, key, signature)| {
                Ok::<_, GasAppError>(SignedKemPreKey {
                    id: PreKeyId::new(id.unsigned_abs()),
                    public: KemPublicKey::new(unhex(key)?),
                    signature: unhex(signature)?,
                })
            })
            .transpose()?,
    })
}

/// Кодирует байты в hex.
pub(crate) fn hex(bytes: &[u8]) -> String {
    use core::fmt::Write as _;

    bytes.iter().fold(String::new(), |mut out, byte| {
        // Запись в String не может дать ошибку, но результат
        // игнорируется явно: `unwrap` запрещён линтами.
        let _ = write!(out, "{byte:02x}");

        out
    })
}

/// Разбирает hex-строку.
pub(crate) fn unhex(text: &str) -> Result<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return Err(GasAppError::Malformed);
    }

    (0..text.len())
        .step_by(2)
        .map(|index| {
            let end = index.checked_add(2).ok_or(GasAppError::Malformed)?;
            let pair = text.get(index..end).ok_or(GasAppError::Malformed)?;

            u8::from_str_radix(pair, 16).map_err(|_| GasAppError::Malformed)
        })
        .collect()
}

/// Разбирает публичный ключ из hex.
fn parse_public_key(text: &str) -> Result<PublicKeyBytes> {
    let bytes: [u8; 32] = unhex(text)?
        .as_slice()
        .try_into()
        .map_err(|_| GasAppError::Malformed)?;

    Ok(PublicKeyBytes::new(bytes))
}

/// Разбирает UUID из строки.
fn parse_uuid(text: &str) -> Result<uuid::Uuid> {
    uuid::Uuid::parse_str(text).map_err(|_| GasAppError::Malformed)
}

/// Подписывает запросы ключом устройства.
///
/// Что подписывается — метод, путь, время выпуска и SHA-256 тела —
/// собирает сетевой слой из того, что уходит в сеть
/// (`gasapp_net::auth::RequestSigner`); здесь только подпись.
///
/// 🔐 Прежде ядро собирало подписываемое сообщение само: без тела —
/// подпись `PUT` предключей подходила к любым предключам, — и с путём,
/// который отдельно собирал ещё и сетевой клиент. Теперь подписано
/// ровно отправленное.
pub(crate) struct DeviceSigner<'a> {
    identity: &'a IdentityKeyPair,
    now: Timestamp,
}

impl<'a> DeviceSigner<'a> {
    pub(crate) const fn new(identity: &'a IdentityKeyPair, now: Timestamp) -> Self {
        Self { identity, now }
    }
}

impl gasapp_net::auth::RequestSigner for DeviceSigner<'_> {
    fn issued_at(&self) -> i64 {
        self.now.as_millis()
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        let private = gasapp_types::PrivateKeyBytes::new(*self.identity.private().expose_secret());

        Ok(gasapp_protocol::xeddsa::montgomery::sign(&private, message)?.to_vec())
    }
}

#[cfg(test)]
mod prefetch_tests {
    use super::*;
    use gasapp_net::client::{HttpRequest, HttpResponse};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Condvar;

    /// Discovery, который отвечает, только когда его отпустят: первый
    /// ответ — `first`, остальные — сразу и успешно.
    struct Gate {
        open: Mutex<bool>,
        opened: Condvar,
        calls: AtomicUsize,
        first_fails: bool,
    }

    impl Gate {
        fn new(first_fails: bool) -> Self {
            Self {
                open: Mutex::new(false),
                opened: Condvar::new(),
                calls: AtomicUsize::new(0),
                first_fails,
            }
        }

        fn release(&self) {
            *self.open.lock().expect("замок") = true;
            self.opened.notify_all();
        }
    }

    impl Transport for &Gate {
        fn execute(&self, request: &HttpRequest) -> Result<HttpResponse> {
            assert!(request.path.starts_with("/v1/discovery/username/"));
            let call = self.calls.fetch_add(1, Ordering::SeqCst);
            if call == 0 {
                let mut open = self.open.lock().expect("замок");
                while !*open {
                    open = self.opened.wait(open).expect("замок");
                }
                if self.first_fails {
                    return Err(GasAppError::Network);
                }
            }
            Ok(HttpResponse {
                status: 200,
                body: r#"{"account_id":"a","identity_key":"00"}"#.to_owned(),
                binary_body: Vec::new(),
            })
        }
    }

    fn storage() -> (Storage, tempfile::TempDir) {
        let directory = tempfile::tempdir().expect("каталог");
        let path = directory
            .path()
            .join("gasapp.db")
            .to_string_lossy()
            .into_owned();
        (Storage::new(&path, &[0x5Au8; 32]).expect("база"), directory)
    }

    fn now() -> Timestamp {
        Timestamp::from_millis(1_760_000_000_000)
    }

    /// Отправка, начатая, пока заранее запрошенный discovery в пути, ждёт
    /// его и не спрашивает второй раз.
    #[test]
    fn a_send_joins_the_discovery_already_in_flight() {
        let gate = Gate::new(false);
        let (storage, _dir) = storage();
        let client = Client::new(&gate, storage);
        std::thread::scope(|scope| {
            let early = scope.spawn(|| client.prefetch_discovery("bob", now()));
            while !client.prefetch_in_flight("bob") {
                std::thread::yield_now();
            }
            let send = scope.spawn(|| client.ensure_discovery("bob", now()));
            std::thread::sleep(std::time::Duration::from_millis(50));
            gate.release();
            early.join().expect("поток").expect("заранее");
            send.join().expect("поток").expect("дождался");
        });
        assert_eq!(gate.calls.load(Ordering::SeqCst), 1, "второго запроса нет");
        assert_eq!(client.prefetched_count("bob", now()), 1);
        assert!(!client.prefetch_in_flight("bob"));
    }

    /// Запрошенный заранее вернулся без ответа — отправка спрашивает сама.
    #[test]
    fn a_failed_discovery_in_flight_leaves_the_send_its_own() {
        let gate = Gate::new(true);
        let (storage, _dir) = storage();
        let client = Client::new(&gate, storage);
        std::thread::scope(|scope| {
            let early = scope.spawn(|| client.prefetch_discovery("bob", now()));
            while !client.prefetch_in_flight("bob") {
                std::thread::yield_now();
            }
            let send = scope.spawn(|| client.ensure_discovery("bob", now()));
            std::thread::sleep(std::time::Duration::from_millis(50));
            gate.release();
            assert!(early.join().expect("поток").is_err());
            send.join().expect("поток").expect("свой");
        });
        assert_eq!(gate.calls.load(Ordering::SeqCst), 2);
        assert_eq!(client.prefetched_count("bob", now()), 1);
    }

    /// Готовый заранее — без запроса; в пути ничего — свой.
    #[test]
    fn ensure_discovery_asks_only_when_nothing_is_ready() {
        let gate = Gate::new(false);
        gate.release();
        let (storage, _dir) = storage();
        let client = Client::new(&gate, storage);
        client.ensure_discovery("bob", now()).expect("свой");
        client.ensure_discovery("@Bob", now()).expect("готовый");
        assert_eq!(gate.calls.load(Ordering::SeqCst), 1);
    }

    /// Журнал ключей, отвечающий, только когда отпустят.
    struct SlowLog {
        open: Mutex<bool>,
        opened: Condvar,
        calls: AtomicUsize,
    }

    impl Transport for &SlowLog {
        fn execute(&self, _request: &HttpRequest) -> Result<HttpResponse> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let mut open = self.open.lock().expect("замок");
            while !*open {
                open = self.opened.wait(open).expect("замок");
            }
            Err(GasAppError::Network)
        }
    }

    /// Синхронизация журнала, начатая, пока другая в пути (её запрос
    /// отпустил замок ядра), не ждёт её и не спрашивает второй раз: та
    /// ждёт замка, который держит эта, — ожидание было бы взаимным.
    #[test]
    fn a_second_kt_sync_does_not_wait_for_the_one_in_flight() {
        let log = SlowLog {
            open: Mutex::new(false),
            opened: Condvar::new(),
            calls: AtomicUsize::new(0),
        };
        let (storage, _dir) = storage();
        let client = Client::new(&log, storage);
        std::thread::scope(|scope| {
            let first = scope.spawn(|| client.kt_sync(now()));
            while log.calls.load(Ordering::SeqCst) == 0 {
                std::thread::yield_now();
            }
            // Сохранённой цепочки нет — честное «журнал недоступен», сразу.
            assert!(matches!(client.kt_sync(now()), Err(GasAppError::Network)));
            *log.open.lock().expect("замок") = true;
            log.opened.notify_all();
            assert!(first.join().expect("поток").is_err());
        });
        assert_eq!(log.calls.load(Ordering::SeqCst), 1, "второго запроса нет");
    }
}

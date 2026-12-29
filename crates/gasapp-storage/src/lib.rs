// SPDX-License-Identifier: Apache-2.0

//! Зашифрованное локальное хранилище на SQLCipher.
//!
//! Реализация использует SQLCipher через rusqlite с фичей `bundled-sqlcipher`.
//! Ключ шифрования предоставляется иерархией из `gasapp-keystore`
//! (раздел 7.1 плана) — этот крейт ключи не выводит и не хранит.
//!
//! Хранилище содержит таблицы для сессий, предключей, известных устройств,
//! контактов, чатов, сообщений и append-only журнал безопасности.
//!
//! # Сборка требует OpenSSL
//!
//! `bundled-sqlcipher` компилирует SQLCipher из исходников, а тому нужен
//! OpenSSL. Путь задаётся переменной окружения `OPENSSL_DIR` (на Windows
//! дополнительно `OPENSSL_LIB_DIR` и `OPENSSL_INCLUDE_DIR`) — см. раздел
//! про сборку в `CONTRIBUTING.md`. Без неё сборка падает на build-скрипте
//! `libsqlite3-sys`, ещё до компиляции этого крейта.
//!
//! # Что здесь проверяется тестами
//!
//! Главное свойство — файл базы действительно зашифрован: тесты
//! `wrong_key_is_rejected` и `database_file_contains_no_plaintext`
//! проверяют, что чужой ключ не открывает базу, а в сыром файле нет ни
//! опознаваемых строк, ни заголовка `SQLite format 3`.

pub mod backup;
pub mod blocks;
pub mod channels;
pub mod chat_prefs;
pub mod devices;
pub mod keyboards;
pub mod kt;
pub mod outbox;
pub mod pq;
pub mod profile;
pub mod reached;
pub mod reactions;
pub mod requests;
mod scope;
pub mod sealed;

pub use backup::{BackupChainState, BackupExport, ChatBackupRow, VaultFileRow};
pub use sealed::{OwnAccessKey, StoredCertificate};

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, RwLock};

use gasapp_protocol::keys::SessionState;
use gasapp_types::{
    AccountId, ChatId, Ciphertext, GasAppError, MessageId, Result, Secret, Timestamp,
};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use zeroize::Zeroizing;

/// Сводит ошибку `SQLite` к [`GasAppError::Storage`], не раскрывая деталей.
///
/// Текст ошибки `SQLite` может содержать фрагменты запроса и имена таблиц,
/// а он попадает в логи и в UI — правило раздела 4.1 это запрещает. Причина
/// поэтому теряется намеренно, но перед этим пишется в `tracing` на уровне
/// `warn`: журнал разработчика и сообщение пользователю — разные каналы.
///
/// Отдельная функция, а не `impl From<rusqlite::Error> for GasAppError`:
/// [`GasAppError`] живёт в `gasapp-types`, который про `SQLite` ничего не знает
/// и знать не должен (раздел 8.2 — границы между слоями).
// Ошибка принимается по значению, потому что функция ставится в `map_err`,
// который отдаёт владение. Ссылка вынудила бы каждый вызов писать `|e| ...`.
#[allow(clippy::needless_pass_by_value)]
fn storage_error(error: rusqlite::Error) -> GasAppError {
    tracing::warn!("storage operation failed: {error}");
    GasAppError::Storage
}

// Размер ключа для SQLCipher в байтах (256 бит).
const SQLCIPHER_KEY_SIZE: usize = 32;

/// PRAGMA, настраивающие сам шифр (раздел 11.1 плана).
///
/// # Порядок обязателен
///
/// Эти PRAGMA применяются **после** `PRAGMA key` и **до** первого обращения
/// к данным. SQLCipher связывает параметры шифра с ключом в момент его
/// установки: заданные раньше ключа они не действуют, заданные позже первого
/// чтения — приводят к ошибке или к чтению базы с параметрами по умолчанию.
/// Прежняя реализация применяла их до `PRAGMA key`, то есть настройки шифра
/// молча не применялись.
const SQLCIPHER_CIPHER_PRAGMAS: &[&str] = &[
    "PRAGMA cipher_page_size = 4096;",
    "PRAGMA cipher_hmac_algorithm = HMAC_SHA512;",
    "PRAGMA cipher_kdf_algorithm = PBKDF2_HMAC_SHA512;",
    // Обнуление буферов страниц в памяти после использования. Сборка для
    // iPhone при этом не запирает страницы (`mlock`): tools/build-rust-ios.sh.
    "PRAGMA cipher_memory_security = ON;",
];

/// Сколько разобранных запросов держит соединение (см. `Storage::open`).
const STATEMENT_CACHE_SIZE: usize = 96;

/// PRAGMA уровня `SQLite`, не связанные с ключом.
///
/// Применяются после установки ключа и параметров шифра.
const SQLITE_PRAGMAS: &[&str] = &[
    // Перезапись освобождённых страниц вместо простой пометки «свободна»:
    // без этого удалённое сообщение остаётся в файле (раздел 11.3 плана).
    "PRAGMA secure_delete = ON;",
    "PRAGMA journal_mode = WAL;",
    // Два соединения с одной базой (у мессенджера — основное и для
    // чтений из интерфейса): запись одного ждёт другое, а не падает
    // с «база занята».
    "PRAGMA busy_timeout = 5000;",
    "PRAGMA auto_vacuum = FULL;",
    // Временные таблицы не попадают на диск в открытом виде.
    "PRAGMA temp_store = MEMORY;",
];

/// 🔐 Переносит журнал WAL в основной файл и обнуляет журнал.
///
/// # Зачем это после каждого удаления переписки
///
/// База работает в режиме WAL. Удаление пишет новую страницу
/// в журнал `-wal`, а **старая** — с удалённым текстом — остаётся
/// в основном файле до контрольной точки. Автоматическая точка
/// срабатывает примерно на тысячу страниц записи: в тихой переписке
/// это дни и недели.
///
/// Всё это время сообщение, которое человек удалил или считает
/// исчезнувшим, читается из файла базы тем, кто знает ключ.
/// `secure_delete` этого не закрывает: он затирает страницу, которую
/// пишет, а не ту, что в основном файле ещё не заменена.
///
/// `TRUNCATE` вдобавок укорачивает журнал до нуля: прежние кадры
/// с удалённым текстом не доживают в нём до перезаписи.
///
/// # Почему ошибка, а не молчание
///
/// Точка, которая не смогла завершиться (`busy`), оставляет текст
/// в файле. Удаление при этом состоялось, но обещание «не остаётся
/// в файле» — нет, и молча считать его выполненным нельзя.
///
/// ⚠️ Физических ячеек флеш-памяти это не касается: перезапись
/// страницы файла их не затирает. Закрывается чтение из самого файла.
fn truncate_journal(connection: &Connection) -> Result<()> {
    let busy: i64 = connection
        .query_row("PRAGMA wal_checkpoint(TRUNCATE);", [], |row| row.get(0))
        .map_err(storage_error)?;

    if busy != 0 {
        return Err(GasAppError::Storage);
    }

    Ok(())
}

impl Storage {
    /// 🔐 Контрольная точка после записи, заменившей секрет, — по возможности.
    ///
    /// Состояние храповика и секреты предключей переписываются на каждом
    /// сообщении, и прежняя версия страницы оставалась кадром журнала WAL до
    /// автоматической точки. Тот, у кого есть ключ базы и снимок файлов,
    /// обрезал журнал по более ранней фиксации — и `SQLite` сам отдавал
    /// прежнее состояние, то есть уже израсходованные ключи цепочки
    /// (находка W-1 аудита, спецификация §10.1: ключ уничтожается сразу).
    ///
    /// Почему «по возможности», а не ошибка, как при удалении: запись уже
    /// состоялась, и отказ здесь выглядел бы для вызывающего как несохранённое
    /// состояние — сообщение, уже расшифрованное и израсходовавшее ключ,
    /// посчиталось бы необработанным. Занятый читатель (второе соединение
    /// с базой) бывает лишь мгновение, `busy_timeout` ждёт его; если и так
    /// не вышло — точка повторится при следующей такой записи.
    pub(crate) fn checkpoint_after_secret_write(&self, connection: &Connection) {
        let _ = self.checkpoint_truncate(connection);
    }

    /// Контрольная точка ([`truncate_journal`]); внутри пачки
    /// ([`Storage::batch`]) она невозможна — пачка запоминает, что точка
    /// нужна, и ставит её сама после фиксации.
    pub(crate) fn checkpoint_truncate(&self, connection: &Connection) -> Result<()> {
        if !connection.is_autocommit() {
            self.checkpoint_due.store(true, Ordering::Release);
            return Ok(());
        }
        truncate_journal(connection)
    }
}

/// Триггеры, запрещающие изменение и удаление записей журнала безопасности.
///
/// Журнал должен быть append-only: добавлять записи можно, менять
/// и удалять — нельзя. Ограничение живёт в схеме, а не в коде, поэтому
/// действует для любого кода, обращающегося к базе.
const SECURITY_LOG_TRIGGERS: &[&str] = &[
    "CREATE TRIGGER IF NOT EXISTS security_log_no_update
     BEFORE UPDATE ON security_log
     BEGIN
         SELECT RAISE(ABORT, 'security_log is append-only');
     END;",
    "CREATE TRIGGER IF NOT EXISTS security_log_no_delete
     BEFORE DELETE ON security_log
     BEGIN
         SELECT RAISE(ABORT, 'security_log is append-only');
     END;",
];

/// Статус доставки сообщения.
///
/// Числовые значения попадают в базу, поэтому менять их нельзя без
/// миграции: существующие записи получили бы другой смысл.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MessageStatus {
    /// Поставлено в очередь, но ещё не отправлено.
    Pending,
    /// Отправлено на сервер.
    Sent,
    /// Доставлено на устройство получателя.
    Delivered,
    /// Прочитано получателем.
    Read,
    /// Отправка не удалась.
    Failed,
}

/// Числа статусов, вписанные прямо в SQL (см. `Storage::create_indexes`).
const _: () = assert!(
    MessageStatus::Pending.as_u8() == 0
        && MessageStatus::Sent.as_u8() == 1
        && MessageStatus::Delivered.as_u8() == 2
        && MessageStatus::Read.as_u8() == 3
        && MessageStatus::Failed.as_u8() == 4
);

impl MessageStatus {
    /// Числовое представление для записи в базу.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Pending => 0,
            Self::Sent => 1,
            Self::Delivered => 2,
            Self::Read => 3,
            Self::Failed => 4,
        }
    }

    /// Разбирает статус из базы.
    ///
    /// Неизвестное значение трактуется как [`MessageStatus::Pending`]:
    /// база своя, но повреждение файла не должно ронять приложение,
    /// а «ещё не отправлено» — самая безопасная трактовка (сообщение
    /// будет отправлено повторно, а не потеряно молча).
    #[must_use]
    pub const fn from_u8(value: u8) -> Self {
        match value {
            1 => Self::Sent,
            2 => Self::Delivered,
            3 => Self::Read,
            4 => Self::Failed,
            _ => Self::Pending,
        }
    }
}

/// Собственные ключи устройства, прочитанные из хранилища.
///
/// 🔐 `Debug` написан вручную и приватных частей не печатает, а при
/// уничтожении они обнуляются. Прежде `Debug` был выведен и отдавал
/// приватный identity-ключ и секреты предключей байт за байтом —
/// любой `{:?}` в журнале или сообщении об ошибке выдал бы их целиком.
#[derive(Clone)]
pub struct OwnKeys {
    /// Приватная часть identity-пары — обнуляется при уничтожении.
    pub identity_private: Zeroizing<Vec<u8>>,
    /// Публичная часть identity-пары.
    pub identity_public: Vec<u8>,
    /// Сериализованные секреты предключей — обнуляются при уничтожении.
    pub prekey_secrets: Zeroizing<Vec<u8>>,
    /// Идентификатор устройства, выданный сервером при регистрации.
    ///
    /// Строка, потому что сервер выдаёт UUID. Прежде поле было `u32`
    /// и при регистрации в него писался литеральный ноль — то есть
    /// идентификатор не сохранялся вовсе, и после перезапуска
    /// приложение не могло ни забрать очередь, ни работать
    /// с вложениями: обе ручки адресуются по устройству.
    pub device_id: Option<String>,
    /// Занятое имя пользователя, если оно уже зарегистрировано.
    pub username: Option<String>,
}

// Неполнота `Debug` — намеренная: приватные части не печатаются.
#[allow(clippy::missing_fields_in_debug)]
impl core::fmt::Debug for OwnKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OwnKeys")
            .field("identity_public", &self.identity_public)
            .field("device_id", &self.device_id)
            .field("username", &self.username)
            .finish()
    }
}

/// Настройка: общий таймер исчезающих сообщений для всех чатов, секунды
/// (0 — выключен). Чат с явным таймером (в том числе «выключено») ему не
/// следует.
pub const DEFAULT_DISAPPEARING_SETTING: &str = "default_disappearing_seconds";

/// Строка списка чатов.
#[derive(Debug, Clone)]
pub struct ChatSummaryRow {
    /// Идентификатор чата.
    pub chat_id: ChatId,
    /// Время последней активности в миллисекундах.
    pub last_activity: i64,
    /// Последнее сообщение; `None` — не записано (событие без сообщения).
    pub last_message_id: Option<MessageId>,
}

/// Строка списка контактов.
///
/// 🔐 Всё, кроме ключа, — подсказки для интерфейса. Единственное,
/// что определяет, с кем идёт переписка, — это
/// [`identity_key`](ContactRow::identity_key): имя контакт называет
/// сам, и «Банк» в имени не делает его банком.
// Булевы поля — независимые признаки контакта (сверен, заменён,
// подтверждён ссылкой, журналом), а не флаги одного состояния.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone)]
pub struct ContactRow {
    /// Идентификатор аккаунта.
    pub account_id: AccountId,
    /// Identity-ключ.
    pub identity_key: Vec<u8>,
    /// Имя пользователя, если известно.
    pub username: Option<String>,
    /// Чат с контактом, если он заведён.
    pub chat_id: Option<ChatId>,
    /// Отметка верификации.
    pub verified: bool,
    /// Когда контакт добавлен, в миллисекундах.
    pub added_at: Option<i64>,
    /// 🔐 Ключ контакта заменён другим под тем же именем.
    ///
    /// Переписка с ним остаётся, отправка в неё — нет: имя теперь
    /// ведёт к другому ключу, и сообщение ушло бы не в этот чат.
    pub replaced: bool,
    /// Ключ получен из ссылки или QR-кода самого контакта, а не от сервера.
    pub confirmed_by_link: bool,
    /// Ключ подтверждён журналом ключей (§9.7): простоял в журнале
    /// сутки без изменений. Слабее личной сверки, сильнее доверия
    /// при первом использовании.
    pub confirmed_by_kt: bool,
}

/// Сообщение в том виде, в каком оно лежит в базе.
///
/// Содержимое — [`Ciphertext`]: открытый текст на диск не попадает
/// ни при каких условиях (раздел 8.2 плана).
#[derive(Clone, Debug)]
pub struct StoredMessage {
    /// Идентификатор сообщения.
    pub id: MessageId,
    /// Чат, которому принадлежит сообщение.
    pub chat_id: ChatId,
    /// Отправитель.
    pub sender_id: AccountId,
    /// Время отправки по данным отправителя.
    pub timestamp: Timestamp,
    /// Содержимое — **открытый текст** внутри базы SQLCipher.
    ///
    /// ⚠️ Тип называется `Ciphertext`, но шифрует его база целиком,
    /// а не это поле (см. `save_message`).
    pub content: Ciphertext,
    /// Статус доставки.
    pub status: MessageStatus,
    /// Тип сообщения: текст, вложение, системное.
    pub message_type: u8,

    /// Момент истечения в миллисекундах.
    ///
    /// `None` — сообщение не исчезает. Заполняется из таймера чата
    /// при сохранении: хранить срок в самом сообщении надёжнее, чем
    /// вычислять его при чтении, — смена таймера чата не должна
    /// задним числом продлевать или сокращать жизнь уже полученных
    /// сообщений.
    pub expires_at: Option<Timestamp>,
}

/// Метаданные вложения.
///
/// Сам файл лежит в файловой системе в зашифрованном виде; здесь только
/// то, что нужно для отображения списка и очистки.
///
/// 🔐 `Debug` написан вручную и описания не печатает: в нём ключ
/// расшифровки файла. Прежде `Debug` был выведен и отдавал описание
/// байт за байтом — то, от чего `AttachmentDescriptor` уже был закрыт
/// ручным `Debug`, здесь лежало в сериализованном виде.
#[derive(Clone)]
pub struct StoredAttachment {
    /// Сообщение, к которому относится вложение.
    pub message_id: MessageId,
    /// Тип вложения.
    pub attachment_type: u8,
    /// Подпись или имя файла.
    pub description: Option<String>,
    /// Размер в байтах.
    pub size: i64,
    /// Когда вложение появилось.
    pub created_at: Timestamp,
    /// Сериализованное описание вложения.
    ///
    /// 🔐 Здесь лежит ключ расшифровки файла, поэтому строка живёт
    /// в той же зашифрованной базе, что и переписка. Без описания
    /// вложение недоступно: адрес на сервере известен только отсюда,
    /// а блоб без ключа — набор случайных байт.
    ///
    /// `None` у записей, созданных до версии схемы 4: тогда описание
    /// не сохранялось, и скачать те вложения уже нельзя.
    pub descriptor: Option<Vec<u8>>,
}

impl core::fmt::Debug for StoredAttachment {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("StoredAttachment")
            .field("message_id", &self.message_id)
            .field("attachment_type", &self.attachment_type)
            .field("description", &self.description)
            .field("size", &self.size)
            .field("created_at", &self.created_at)
            // Только есть ли описание: его байты — ключ файла.
            .field("descriptor", &self.descriptor.as_ref().map(|_| "<скрыто>"))
            .finish()
    }
}

/// Структура для хранения состояния хранилища.
pub struct Storage {
    /// Подключение к зашифрованной базе данных.
    connection: Mutex<Connection>,
    /// Флаг готовности хранилища.
    ///
    /// Читается через [`Storage::is_initialized`]: конструктор — единственный
    /// путь создания `Storage`, поэтому значение всегда `true`, но поле
    /// остаётся точкой расширения для будущего закрытия/переоткрытия базы.
    initialized: RwLock<bool>,
    /// 🔐 В открытой пачке писался секрет или удалялась переписка: после
    /// фиксации пачка обязана обнулить журнал ([`Storage::batch`]).
    checkpoint_due: AtomicBool,
}

impl Storage {
    /// Текущая версия схемы базы данных.
    const SCHEMA_VERSION: i32 = 30;
    /// Создает новое хранилище и инициализирует базу данных.
    ///
    /// # Arguments
    /// * `path` - путь к файлу базы данных.
    /// * `encryption_key` - 32-байтовый ключ для `SQLCipher` из иерархии ключей.
    ///
    /// # Errors
    ///
    /// * [`GasAppError::Crypto`] — ключ не расшифровывает базу.
    /// * [`GasAppError::Storage`] — файл недоступен, повреждён либо создан
    ///   более новой версией приложения.
    pub fn new(path: &str, encryption_key: &[u8; SQLCIPHER_KEY_SIZE]) -> Result<Self> {
        // Открываем соединение с базой данных.
        let connection = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(storage_error)?;

        // 1. Ключ — первым делом, до любых других PRAGMA и до обращения
        //    к данным. Передаётся как raw-ключ (`x'...'`), поэтому KDF
        //    не применяется: ключ уже выведен иерархией из gasapp-keystore,
        //    и прогонять его через PBKDF2 второй раз незачем.
        //
        //    `execute_batch`, а не `execute`: `execute` ожидает выражение,
        //    возвращающее число изменённых строк, а PRAGMA возвращает набор
        //    строк либо ничего.
        //
        //    🔐 Строки с ключом затираются: прежде обе оставались в куче
        //    после открытия базы.
        let key_hex = Zeroizing::new(hex::encode(encryption_key));
        let set_key = Zeroizing::new(format!("PRAGMA key = \"x'{}'\";", key_hex.as_str()));
        connection.execute_batch(&set_key).map_err(storage_error)?;

        // 2. Параметры шифра — сразу после ключа.
        for pragma in SQLCIPHER_CIPHER_PRAGMAS {
            connection.execute_batch(pragma).map_err(storage_error)?;
        }

        // 3. Проверяем, что ключ верный, до создания таблиц.
        //
        //    Без этой проверки неверный ключ обнаружился бы только при первом
        //    чтении — а `CREATE TABLE IF NOT EXISTS` к тому моменту уже
        //    испортил бы файл, к которому просто подобрали не тот ключ.
        Self::verify_key(&connection)?;

        // 4. Остальные настройки SQLite.
        for pragma in SQLITE_PRAGMAS {
            connection.execute_batch(pragma).map_err(storage_error)?;
        }

        // Разобранные запросы запоминаются (`prepare_cached`): интерфейс
        // повторяет одни и те же чтения сотнями — вложения каждого
        // сообщения, настройки, состояние чата, — и разбор текста SQL
        // на каждый вызов стоил больше самого чтения. Запросов в ядре
        // больше шестнадцати (умолчание кеша), отсюда запас.
        connection.set_prepared_statement_cache_capacity(STATEMENT_CACHE_SIZE);

        // ⚡ Новая база и база прежней версии — одной транзакцией: шесть
        // десятков таблиц и миграций — это столько же сбросов на диск, если
        // фиксировать каждую. Заодно обновление схемы — целиком или никак.
        //
        // Действующая база открывается без транзакции: писать ей нечего, а
        // брать замок записи значило бы ждать того, кто пишет.
        if Self::is_current(&connection) {
            Self::prepare_schema(&connection)?;
        } else {
            connection
                .execute_batch("BEGIN IMMEDIATE")
                .map_err(storage_error)?;
            let prepared = Self::prepare_schema(&connection)
                .and_then(|()| connection.execute_batch("COMMIT").map_err(storage_error));
            if let Err(error) = prepared {
                let _ = connection.execute_batch("ROLLBACK");
                return Err(error);
            }
        }

        // 🔐 Истёкшие сообщения удаляются вызывающей стороной сразу
        // после открытия — см. `purge_expired`.
        //
        // Не здесь, потому что крейт не обращается к системным часам:
        // это условие воспроизводимости тестов (раздел 9.2 плана).
        // Время приходит снаружи, поэтому и чистку запускает тот, кто
        // им располагает. Пропустить этот вызов — значит оставить
        // на диске переписку, которую пользователь считает исчезнувшей.
        Ok(Storage {
            connection: Mutex::new(connection),
            initialized: RwLock::new(true),
            checkpoint_due: AtomicBool::new(false),
        })
    }

    /// Таблицы, миграции и индексы. Повторный вызов безвреден.
    fn prepare_schema(connection: &Connection) -> Result<()> {
        Self::create_tables(connection)?;
        Self::migrate_schema(connection, Self::SCHEMA_VERSION)?;
        Self::create_late_indexes(connection)
    }

    /// База уже заведена и текущей версии.
    fn is_current(connection: &Connection) -> bool {
        // Новая база: таблицы версий ещё нет.
        Self::get_schema_version(connection).is_ok_and(|version| version == Self::SCHEMA_VERSION)
    }

    /// Проверяет, что установленный ключ расшифровывает базу.
    ///
    /// Чтение `sqlite_schema` — первое обращение к зашифрованным страницам.
    /// На неверном ключе SQLCipher не может расшифровать заголовок и
    /// возвращает ошибку «file is not a database»; на пустом новом файле
    /// чтение проходит успешно и база связывается с этим ключом.
    fn verify_key(connection: &Connection) -> Result<()> {
        connection
            .query_row("SELECT count(*) FROM sqlite_schema", [], |row| {
                row.get::<_, i64>(0)
            })
            // Причина не детализируется: отличать «неверный ключ» от «файл
            // повреждён» значит давать оракул тому, кто подбирает ключ.
            .map_err(|_| GasAppError::Crypto)?;

        Ok(())
    }

    /// Читает текущую версию схемы.
    ///
    /// Строка всегда одна — таблица объявлена с `CHECK (id = 1)`.
    fn get_schema_version(connection: &Connection) -> Result<i32> {
        connection
            .query_row(
                "SELECT version FROM schema_version WHERE id = 1",
                [],
                |row| row.get::<_, i32>(0),
            )
            .map_err(storage_error)
    }

    /// Записывает версию схемы.
    fn set_schema_version(connection: &Connection, version: i32) -> Result<()> {
        connection
            .execute(
                "UPDATE schema_version SET version = ? WHERE id = 1",
                params![version],
            )
            .map_err(storage_error)?;

        Ok(())
    }

    /// Приводит схему к целевой версии, применяя миграции по одной.
    ///
    /// Вызывается после [`Storage::create_tables`], поэтому набор таблиц
    /// текущей версии уже существует. Задача этой функции — доводить до
    /// целевой версии базы, созданные **прежними** версиями приложения.
    ///
    /// # Транзакционность
    ///
    /// Каждый шаг и сопровождающее его обновление `schema_version` выполняются
    /// в одной транзакции: прерывание посреди миграции (падение процесса,
    /// убийство приложения системой) не оставляет базу в состоянии, где
    /// изменения применены, а версия не обновлена, — такая база при следующем
    /// открытии получила бы ту же миграцию повторно.
    ///
    /// # Откат вниз
    ///
    /// База новее приложения — ошибка: старый код не знает структуры новых
    /// таблиц и, продолжив работу, повредил бы их. Downgrade не поддерживается
    /// сознательно.
    ///
    /// # Arguments
    /// * `connection` — соединение с базой.
    /// * `target_version` — целевая версия схемы.
    // Длина — прямое следствие числа версий схемы: линейный список
    // миграций без ветвлений, как и `create_tables`. Дробить его значило бы
    // разнести историю схемы по нескольким местам.
    #[allow(clippy::too_many_lines)]
    fn migrate_schema(connection: &Connection, target_version: i32) -> Result<()> {
        let current_version = Self::get_schema_version(connection)?;

        if current_version > target_version {
            // База создана более новой версией приложения.
            return Err(GasAppError::Storage);
        }

        // `saturating_add`: значение читается из базы, то есть это
        // недоверенный вход. При `i32::MAX` обычное сложение переполнилось бы,
        // а насыщение даёт пустой диапазон — миграций не будет, и это верно:
        // такая версия заведомо больше целевой и отсеяна проверкой выше.
        for version in current_version.saturating_add(1)..=target_version {
            let transaction = crate::scope::Scope::begin(connection).map_err(storage_error)?;

            match version {
                // 0 → 1: базовый набор таблиц. Отдельных действий не требует —
                // `create_tables` уже создал их перед вызовом миграций.
                1 => {}
                // 1 → 2: имя и чат контакта.
                //
                // До этой версии контакт хранился одним лишь
                // identity-ключом: этого хватало, чтобы обнаружить
                // смену ключа, но не чтобы показать список контактов —
                // строка «7f3a…» вместо имени не даёт пользователю
                // ничего.
                //
                // Столбцы добавляются пустыми, а не заполняются: имя
                // известно только оттуда, откуда контакт пришёл, и
                // выдумывать его из ключа значило бы показать
                // пользователю имя, которого никто не называл.
                2 => {
                    for statement in [
                        "ALTER TABLE known_contacts ADD COLUMN username TEXT",
                        "ALTER TABLE known_contacts ADD COLUMN chat_id BLOB",
                        "ALTER TABLE known_contacts ADD COLUMN added_at INTEGER",
                    ] {
                        transaction.execute(statement, []).map_err(storage_error)?;
                    }
                }
                // 2 → 3: идентификатор устройства становится строкой.
                //
                // 🔐 Сервер выдаёт UUID, а столбец был INTEGER, и при
                // регистрации в него писался литеральный ноль. То есть
                // идентификатор не сохранялся вовсе: после перезапуска
                // приложение не могло забрать очередь сообщений —
                // ручка адресуется по устройству.
                //
                // SQLite не умеет менять тип столбца, поэтому таблица
                // пересоздаётся. Значение переносится как NULL, а не
                // как «0»: нуля-устройства не существует, и строка
                // «0» выглядела бы настоящим идентификатором,
                // с которым все запросы получали бы 404 вместо
                // внятного «устройство неизвестно».
                3 => {
                    for statement in [
                        "ALTER TABLE own_keys RENAME TO own_keys_v2",
                        "
                        CREATE TABLE own_keys (
                            id INTEGER PRIMARY KEY CHECK (id = 1),
                            identity_private BLOB NOT NULL,
                            identity_public BLOB NOT NULL,
                            prekey_secrets BLOB NOT NULL,
                            device_id TEXT,
                            username TEXT,
                            updated_at INTEGER NOT NULL
                        )
                        ",
                        "
                        INSERT INTO own_keys
                            (id, identity_private, identity_public,
                             prekey_secrets, device_id, username, updated_at)
                        SELECT id, identity_private, identity_public,
                               prekey_secrets, NULL, username, updated_at
                        FROM own_keys_v2
                        ",
                        "DROP TABLE own_keys_v2",
                    ] {
                        transaction.execute(statement, []).map_err(storage_error)?;
                    }
                }
                // 3 → 4: описание вложения рядом с записью о нём.
                //
                // 🔐 Прежде хранились только тип, размер и подпись —
                // то есть всё, кроме единственного, что позволяет
                // получить файл: адреса на сервере и ключа. Вложение
                // приходило и было недоступно.
                //
                // Столбец добавляется пустым: описания уже полученных
                // вложений не восстановить, они были только в самом
                // сообщении и там не сохранялись.
                4 => {
                    transaction
                        .execute("ALTER TABLE attachments ADD COLUMN descriptor BLOB", [])
                        .map_err(storage_error)?;
                }
                // 4 → 5: всё, что нужно резервному копированию (M6).
                //
                // Столбец `updated_at` у сообщений — то, по чему
                // инкрементальная копия понимает, что изменилось.
                // Без него в инкремент попадали бы только новые
                // сообщения, а смена статуса на старом (отправлено →
                // доставлено) терялась бы навсегда: `created_at`
                // при ней не меняется.
                //
                // Существующие строки засеваются временем создания:
                // это худшее приближение из верных — оно не моложе
                // настоящего момента изменения, поэтому очередная
                // копия заберёт такую строку, а не пропустит её.
                5 => {
                    transaction
                        .execute("ALTER TABLE messages ADD COLUMN updated_at INTEGER", [])
                        .map_err(storage_error)?;
                    transaction
                        .execute(
                            "UPDATE messages SET updated_at = created_at
                             WHERE updated_at IS NULL",
                            [],
                        )
                        .map_err(storage_error)?;

                    // Таблицы копии и хранилища создаёт `create_tables`
                    // с `IF NOT EXISTS`; здесь тот же вызов — для баз,
                    // созданных прежними версиями приложения.
                    Self::create_backup_tables(&transaction)?;
                }
                // 5 → 6: sealed sender и текстовые настройки (M7).
                //
                // Таблицы создают `create_sealed_sender_tables`
                // и `create_text_settings_table` с `IF NOT EXISTS`;
                // здесь те же вызовы — для баз, созданных прежними
                // версиями приложения.
                6 => {
                    Self::create_sealed_sender_tables(&transaction)?;
                    Self::create_text_settings_table(&transaction)?;
                }
                // 6 → 7: замена ключа контакта.
                //
                // 🔐 Когда сервер начинает называть для имени другой ключ,
                // у имени оказывается две записи, и отправка по нему
                // запрещается, пока человек не выберет одну — сверкой
                // вживую или явным принятием нового ключа. Выбор
                // запоминается здесь: прежняя запись получает время
                // замены и перестаёт участвовать в отправке.
                //
                // Пусто у всех существующих строк: до этой версии замены
                // не было, и выдумывать её нельзя.
                7 => {
                    transaction
                        .execute(
                            "ALTER TABLE known_contacts ADD COLUMN replaced_at INTEGER",
                            [],
                        )
                        .map_err(storage_error)?;
                }
                // 7 → 8: ключ ML-KEM sealed sender.
                //
                // 🔐 Внешний слой sealed sender стал гибридным (X25519 +
                // ML-KEM-1024): имя отправителя больше не держится на одной
                // классической кривой. Seed ключа — одна строка; публикация
                // на сервере отмечается отдельно, как у ключа доступа.
                8 => {
                    transaction
                        .execute(
                            "
                            CREATE TABLE IF NOT EXISTS own_sealed_kem (
                                id           INTEGER PRIMARY KEY CHECK (id = 1),
                                seed         BLOB NOT NULL,
                                published_at INTEGER
                            )
                            ",
                            [],
                        )
                        .map_err(storage_error)?;
                }
                // 8 → 9: ключ контакта получен из его ссылки или QR-кода.
                //
                // 🔐 Писать можно только собеседнику, чей ключ подтверждён
                // вне сервера: сверкой safety number или ссылкой/QR самого
                // собеседника. Сверка живёт в `verified_contacts`; здесь —
                // второй путь. Ноль у существующих строк: откуда пришёл их
                // ключ, неизвестно, и считать его подтверждённым нельзя.
                9 => {
                    transaction
                        .execute(
                            "ALTER TABLE known_contacts
                             ADD COLUMN confirmed_by_link INTEGER NOT NULL DEFAULT 0",
                            [],
                        )
                        .map_err(storage_error)?;
                }
                // 9 → 10: выведенные ключи ML-KEM sealed sender.
                //
                // 🔐 Ключ, не меняющийся никогда, раскрыл бы при изъятии
                // устройства отправителя каждого записанного конверта
                // за всё время. Теперь он сменяется, а прежний хранится,
                // пока может прийти конверт, запечатанный на него.
                10 => {
                    transaction
                        .execute(
                            "
                            CREATE TABLE IF NOT EXISTS retired_sealed_kem (
                                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                                seed       BLOB NOT NULL,
                                retired_at INTEGER NOT NULL
                            )
                            ",
                            [],
                        )
                        .map_err(storage_error)?;
                }
                // 10 → 11: запросы на переписку (модуль `requests`).
                //
                // Ноль у существующих чатов: переписка, которая уже идёт,
                // запросом задним числом не становится.
                11 => {
                    transaction
                        .execute(
                            "ALTER TABLE chat_states
                             ADD COLUMN request_state INTEGER NOT NULL DEFAULT 0",
                            [],
                        )
                        .map_err(storage_error)?;
                }
                // 11 → 12: пост-квантовая половина identity (модуль `pq`).
                //
                // Своя — seed ML-DSA-65; у контактов — хеш их половины:
                // сверка и обнаружение подмены покрывают обе.
                12 => {
                    transaction
                        .execute(
                            "
                            CREATE TABLE IF NOT EXISTS own_pq_identity (
                                id           INTEGER PRIMARY KEY CHECK (id = 1),
                                seed         BLOB NOT NULL,
                                published_at INTEGER
                            )
                            ",
                            [],
                        )
                        .map_err(storage_error)?;
                    transaction
                        .execute(
                            "ALTER TABLE known_contacts ADD COLUMN pq_identity_hash BLOB",
                            [],
                        )
                        .map_err(storage_error)?;
                }
                // 12 → 13: секрет ключа восстановления аккаунта
                // (`gasapp_protocol::account_recovery`): им новая установка
                // возвращает себе имя. Уходит в резервную копию.
                13 => {
                    transaction
                        .execute(
                            "
                            CREATE TABLE IF NOT EXISTS own_account_recovery (
                                id     INTEGER PRIMARY KEY CHECK (id = 1),
                                secret BLOB NOT NULL
                            )
                            ",
                            [],
                        )
                        .map_err(storage_error)?;
                }
                // 13 → 14: журнал ключей (спецификация §9.7) — проверенная
                // цепочка вершин, самопроверка имени и отметка контакта,
                // подтверждённого журналом.
                14 => {
                    for statement in [
                        "CREATE TABLE IF NOT EXISTS kt_heads (
                             epoch INTEGER PRIMARY KEY,
                             root  BLOB NOT NULL,
                             head  BLOB NOT NULL
                         )",
                        "CREATE TABLE IF NOT EXISTS kt_self (
                             id            INTEGER PRIMARY KEY CHECK (id = 1),
                             checked_epoch INTEGER NOT NULL,
                             version       INTEGER NOT NULL
                         )",
                        "ALTER TABLE known_contacts ADD COLUMN confirmed_by_kt INTEGER NOT NULL DEFAULT 0",
                    ] {
                        transaction.execute(statement, []).map_err(storage_error)?;
                    }
                }
                // 14 → 15: блокировка собеседника и доказательство для
                // жалобы на него (`blocks`).
                15 => {
                    for statement in [
                        "CREATE TABLE IF NOT EXISTS blocked_chats (
                             chat_id    BLOB PRIMARY KEY,
                             username   TEXT,
                             blocked_at INTEGER NOT NULL
                         )",
                        "CREATE TABLE IF NOT EXISTS report_certificates (
                             chat_id     BLOB PRIMARY KEY,
                             certificate BLOB NOT NULL,
                             received_at INTEGER NOT NULL
                         )",
                    ] {
                        transaction.execute(statement, []).map_err(storage_error)?;
                    }
                }
                // 15 → 16: каналы — подписки и записи (`channels`).
                16 => {
                    for statement in [
                        "CREATE TABLE IF NOT EXISTS channels (
                             channel_id      BLOB PRIMARY KEY,
                             secret          BLOB NOT NULL,
                             verify_key      BLOB NOT NULL,
                             signing_key     BLOB,
                             title           TEXT NOT NULL,
                             description     TEXT NOT NULL,
                             meta_updated_at INTEGER NOT NULL,
                             last_seq        INTEGER NOT NULL DEFAULT 0,
                             last_read_seq   INTEGER NOT NULL DEFAULT 0,
                             joined_at       INTEGER NOT NULL
                         )",
                        "CREATE TABLE IF NOT EXISTS channel_posts (
                             channel_id BLOB NOT NULL,
                             seq        INTEGER NOT NULL,
                             text       TEXT NOT NULL,
                             created_at INTEGER NOT NULL,
                             PRIMARY KEY (channel_id, seq)
                         )",
                    ] {
                        transaction.execute(statement, []).map_err(storage_error)?;
                    }
                }
                // 16 → 17: каналы уровня Telegram — правка и удаление записей,
                // вложения, закреп, аватар, публичное имя, жетон подписчика,
                // счётчики и реакции (`channels`).
                17 => {
                    // Столбец добавляется, только если его нет: повтор
                    // миграции на базе, где он уже есть, не должен её ронять.
                    for (table, column, definition) in [
                        ("channels", "pinned_seq", "INTEGER NOT NULL DEFAULT 0"),
                        ("channels", "avatar", "BLOB"),
                        ("channels", "handle", "TEXT"),
                        ("channels", "subscribers", "INTEGER NOT NULL DEFAULT 0"),
                        ("channels", "muted", "INTEGER NOT NULL DEFAULT 0"),
                        ("channels", "last_rev", "INTEGER NOT NULL DEFAULT 0"),
                        ("channels", "seen_sent_seq", "INTEGER NOT NULL DEFAULT 0"),
                        ("channels", "subscribed", "INTEGER NOT NULL DEFAULT 0"),
                        ("channel_posts", "revision", "INTEGER NOT NULL DEFAULT 0"),
                        ("channel_posts", "edited_at", "INTEGER NOT NULL DEFAULT 0"),
                        ("channel_posts", "deleted", "INTEGER NOT NULL DEFAULT 0"),
                        ("channel_posts", "views", "INTEGER NOT NULL DEFAULT 0"),
                        ("channel_posts", "reactions", "TEXT NOT NULL DEFAULT ''"),
                        ("channel_posts", "my_reaction", "TEXT NOT NULL DEFAULT ''"),
                        ("channel_posts", "attachments", "BLOB"),
                    ] {
                        let present: bool = transaction
                            .query_row(
                                "SELECT count(*) > 0 FROM pragma_table_info(?) WHERE name = ?",
                                params![table, column],
                                |row| row.get(0),
                            )
                            .map_err(storage_error)?;

                        if !present {
                            transaction
                                .execute(
                                    &format!("ALTER TABLE {table} ADD COLUMN {column} {definition}"),
                                    [],
                                )
                                .map_err(storage_error)?;
                        }
                    }
                }
                // 17 → 18: администраторы каналов — список из описания
                // канала и имена, которыми владелец их подписал.
                18 => {
                    let present: bool = transaction
                        .query_row(
                            "SELECT count(*) > 0 FROM pragma_table_info('channels')
                              WHERE name = 'admins'",
                            [],
                            |row| row.get(0),
                        )
                        .map_err(storage_error)?;

                    if !present {
                        transaction
                            .execute("ALTER TABLE channels ADD COLUMN admins BLOB", [])
                            .map_err(storage_error)?;
                    }

                    transaction
                        .execute(
                            "CREATE TABLE IF NOT EXISTS channel_admin_labels (
                                 channel_id BLOB NOT NULL,
                                 verify_key BLOB NOT NULL,
                                 label      TEXT NOT NULL,
                                 PRIMARY KEY (channel_id, verify_key)
                             )",
                            [],
                        )
                        .map_err(storage_error)?;
                }
                // 18 → 19: закрытые каналы — признак канала, свои
                // ссылки-приглашения и заявки, ждущие ответа.
                19 => {
                    let present: bool = transaction
                        .query_row(
                            "SELECT count(*) > 0 FROM pragma_table_info('channels')
                              WHERE name = 'closed'",
                            [],
                            |row| row.get(0),
                        )
                        .map_err(storage_error)?;

                    if !present {
                        transaction
                            .execute(
                                "ALTER TABLE channels ADD COLUMN closed INTEGER NOT NULL DEFAULT 0",
                                [],
                            )
                            .map_err(storage_error)?;
                    }

                    for statement in [
                        "CREATE TABLE IF NOT EXISTS channel_invites (
                             channel_id BLOB NOT NULL,
                             invite     BLOB NOT NULL,
                             created_at INTEGER NOT NULL,
                             PRIMARY KEY (channel_id, invite)
                         )",
                        "CREATE TABLE IF NOT EXISTS channel_pending_joins (
                             channel_id   BLOB PRIMARY KEY,
                             verify_key   BLOB NOT NULL,
                             invite       BLOB NOT NULL,
                             secret       BLOB NOT NULL,
                             requested_at INTEGER NOT NULL
                         )",
                    ] {
                        transaction.execute(statement, []).map_err(storage_error)?;
                    }
                }
                // 19 → 20: смена ключа закрытого канала — ключи эпох и
                // ключ доставки, под который приходит ключ новой эпохи.
                20 => {
                    for (column, definition) in [
                        ("delivery_secret", "BLOB"),
                        ("delivery_sent", "INTEGER NOT NULL DEFAULT 0"),
                    ] {
                        let present: bool = transaction
                            .query_row(
                                "SELECT count(*) > 0 FROM pragma_table_info('channels')
                                  WHERE name = ?",
                                params![column],
                                |row| row.get(0),
                            )
                            .map_err(storage_error)?;

                        if !present {
                            transaction
                                .execute(
                                    &format!("ALTER TABLE channels ADD COLUMN {column} {definition}"),
                                    [],
                                )
                                .map_err(storage_error)?;
                        }
                    }

                    transaction
                        .execute(
                            "CREATE TABLE IF NOT EXISTS channel_keys (
                                 channel_id BLOB NOT NULL,
                                 epoch      INTEGER NOT NULL,
                                 secret     BLOB NOT NULL,
                                 PRIMARY KEY (channel_id, epoch)
                             )",
                            [],
                        )
                        .map_err(storage_error)?;
                }
                // 20 → 21: кнопки под сообщениями и очередь нажатий
                // (`keyboards`).
                21 => {
                    for statement in [
                        "CREATE TABLE IF NOT EXISTS message_keyboards (
                             message_id BLOB PRIMARY KEY,
                             chat_id    BLOB NOT NULL,
                             outgoing   INTEGER NOT NULL,
                             keyboard   BLOB NOT NULL
                         )",
                        "CREATE TABLE IF NOT EXISTS button_callbacks (
                             id          INTEGER PRIMARY KEY AUTOINCREMENT,
                             chat_id     BLOB NOT NULL,
                             message_id  BLOB NOT NULL,
                             data        BLOB NOT NULL,
                             received_at INTEGER NOT NULL
                         )",
                    ] {
                        transaction.execute(statement, []).map_err(storage_error)?;
                    }
                }
                // 21 → 22: ключи аккаунтов участников закрытого канала,
                // запомненные тем, кто его ведёт (`channels`).
                22 => {
                    transaction
                        .execute(
                            "CREATE TABLE IF NOT EXISTS channel_member_identities (
                                 channel_id BLOB NOT NULL,
                                 account_id BLOB NOT NULL,
                                 identity   BLOB NOT NULL,
                                 PRIMARY KEY (channel_id, account_id)
                             )",
                            [],
                        )
                        .map_err(storage_error)?;
                }
                // 22 → 23: несколько устройств на аккаунте (`devices`,
                // docs/protocol/MULTI-DEVICE.md) — списки устройств
                // собеседников, справочник «устройство → аккаунт» и ключ
                // своего аккаунта на подключённом устройстве.
                23 => {
                    for statement in [
                        "CREATE TABLE IF NOT EXISTS device_lists (
                             account_identity BLOB PRIMARY KEY,
                             version          INTEGER NOT NULL,
                             digest           BLOB NOT NULL,
                             signed           BLOB NOT NULL,
                             updated_at       INTEGER NOT NULL
                         )",
                        "CREATE TABLE IF NOT EXISTS device_keys (
                             device_identity  BLOB PRIMARY KEY,
                             account_identity BLOB NOT NULL,
                             device_id        BLOB NOT NULL,
                             pq_identity      BLOB NOT NULL
                         )",
                        "CREATE INDEX IF NOT EXISTS device_keys_by_account
                             ON device_keys (account_identity)",
                        "CREATE TABLE IF NOT EXISTS own_account (
                             id          INTEGER PRIMARY KEY CHECK (id = 1),
                             identity    BLOB NOT NULL,
                             pq_identity BLOB NOT NULL
                         )",
                    ] {
                        transaction.execute(statement, []).map_err(storage_error)?;
                    }
                }
                24 => {
                    // Обработанные конверты: повторно выданный сервером
                    // (подтверждение не дошло — приложение выгрузили, сеть
                    // оборвалась) подтверждается молча, а не считается
                    // «нечитаемым» или повтором атаки.
                    transaction
                        .execute(
                            "CREATE TABLE IF NOT EXISTS processed_envelopes (
                                 envelope_id  TEXT PRIMARY KEY,
                                 processed_at INTEGER NOT NULL
                             )",
                            [],
                        )
                        .map_err(storage_error)?;
                }
                25 => {
                    // Непрочитанные — по статусу входящего (`mark_chat_read`):
                    // всё, что лежало до обновления, считается прочитанным,
                    // иначе после обновления весь архив стал бы «новым».
                    // Входящее помечено идентификатором чата (`store_message`).
                    transaction
                        .execute(
                            "UPDATE messages SET status = 3 WHERE sender_id = chat_id AND status != 3",
                            [],
                        )
                        .map_err(storage_error)?;
                }
                26 => {
                    // Картинки: расшифрованный аватар канала (в описании
                    // канала — лишь ссылка на зашифрованный файл) и фото
                    // профиля — своё и собеседников (`profile`).
                    transaction
                        .execute_batch(
                            "CREATE TABLE IF NOT EXISTS channel_avatars (
                                channel_id BLOB PRIMARY KEY,
                                descriptor BLOB NOT NULL,
                                image BLOB NOT NULL
                            );
                            CREATE TABLE IF NOT EXISTS profile_photos (
                                chat_id BLOB PRIMARY KEY,
                                image BLOB NOT NULL,
                                version INTEGER NOT NULL
                            );",
                        )
                        .map_err(storage_error)?;
                }
                27 => {
                    // Реакции (своя и собеседника на сообщение) и ответы —
                    // на какое сообщение отвечает это (`reactions`).
                    transaction
                        .execute_batch(
                            "CREATE TABLE IF NOT EXISTS message_reactions (
                                message_id BLOB NOT NULL,
                                mine INTEGER NOT NULL,
                                emoji TEXT NOT NULL,
                                updated_at INTEGER NOT NULL,
                                PRIMARY KEY (message_id, mine)
                            );
                            CREATE TABLE IF NOT EXISTS message_replies (
                                message_id BLOB PRIMARY KEY,
                                reply_to BLOB NOT NULL
                            );",
                        )
                        .map_err(storage_error)?;
                }
                28 => {
                    // Закреплённые и «без звука» чаты (`chat_prefs`).
                    transaction
                        .execute_batch(
                            "CREATE TABLE IF NOT EXISTS chat_prefs (
                                chat_id BLOB PRIMARY KEY,
                                pinned_at INTEGER NOT NULL DEFAULT 0,
                                muted INTEGER NOT NULL DEFAULT 0
                            );",
                        )
                        .map_err(storage_error)?;
                }
                29 => {
                    // Данные мини-приложений приходят в ту же очередь, что
                    // нажатия кнопок (`keyboards`): 0 — нажатие, 1 — данные
                    // мини-приложения.
                    transaction
                        .execute_batch(
                            "CREATE TABLE IF NOT EXISTS button_callbacks (
                                 id          INTEGER PRIMARY KEY AUTOINCREMENT,
                                 chat_id     BLOB NOT NULL,
                                 message_id  BLOB NOT NULL,
                                 data        BLOB NOT NULL,
                                 received_at INTEGER NOT NULL
                             );",
                        )
                        .map_err(storage_error)?;
                    let has_kind: bool = transaction
                        .query_row(
                            "SELECT count(*) > 0 FROM pragma_table_info('button_callbacks')
                              WHERE name = 'kind'",
                            [],
                            |row| row.get(0),
                        )
                        .map_err(storage_error)?;
                    if !has_kind {
                        transaction
                            .execute_batch(
                                "ALTER TABLE button_callbacks ADD COLUMN kind INTEGER NOT NULL DEFAULT 0;",
                            )
                            .map_err(storage_error)?;
                    }
                }
                30 => {
                    // Номера ушедших конвертов — для вопроса «дошло ли до
                    // телефона» (`reached`).
                    transaction
                        .execute_batch(
                            "CREATE TABLE IF NOT EXISTS sent_envelopes (
                                 envelope_id TEXT PRIMARY KEY,
                                 message_id  BLOB NOT NULL,
                                 chat_id     BLOB NOT NULL,
                                 sent_at     INTEGER NOT NULL
                             );
                             CREATE INDEX IF NOT EXISTS sent_envelopes_by_message
                                 ON sent_envelopes (message_id);
                             CREATE INDEX IF NOT EXISTS sent_envelopes_by_chat
                                 ON sent_envelopes (chat_id, sent_at);",
                        )
                        .map_err(storage_error)?;
                }
                // Будущие миграции добавляются сюда явными ветками.
                // Недостижимо: `target_version` — это `SCHEMA_VERSION`.
                _ => return Err(GasAppError::Storage),
            }

            Self::set_schema_version(&transaction, version)?;
            transaction.commit().map_err(storage_error)?;
        }

        Ok(())
    }

    /// Создает все необходимые таблицы в базе данных.
    ///
    /// Длина функции — прямое следствие числа таблиц: это линейный список
    /// DDL без ветвлений. Дробление его на подфункции по три таблицы
    /// усложнило бы чтение схемы, ради которого схему и держат в одном месте.
    #[allow(clippy::too_many_lines)]
    fn create_tables(connection: &Connection) -> Result<()> {
        // Таблица для хранения информации об аккаунте (один запись)
        connection
            .execute(
                "
            CREATE TABLE IF NOT EXISTS account (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                account_id BLOB NOT NULL UNIQUE,
                created_at INTEGER NOT NULL
            )
            ",
                [],
            )
            .map_err(storage_error)?;

        // Таблица для сессий (по chat_id)
        connection
            .execute(
                "
            CREATE TABLE IF NOT EXISTS sessions (
                chat_id BLOB PRIMARY KEY,
                state BLOB NOT NULL,
                updated_at INTEGER NOT NULL
            )
            ",
                [],
            )
            .map_err(storage_error)?;

        // Таблица для предварительных ключей bundles (по account_id, device_id)
        connection
            .execute(
                "
            CREATE TABLE IF NOT EXISTS prekey_bundles (
                account_id BLOB NOT NULL,
                device_id BLOB NOT NULL,
                bundle BLOB NOT NULL,
                updated_at INTEGER NOT NULL,
                PRIMARY KEY (account_id, device_id)
            )
            ",
                [],
            )
            .map_err(storage_error)?;

        // Таблица для использованных одноразовых предварительных ключей
        connection
            .execute(
                "
            CREATE TABLE IF NOT EXISTS used_op_ks (
                account_id BLOB NOT NULL,
                device_id BLOB NOT NULL,
                opk_id INTEGER NOT NULL,
                used_at INTEGER NOT NULL,
                PRIMARY KEY (account_id, device_id, opk_id)
            )
            ",
                [],
            )
            .map_err(storage_error)?;

        // Таблица для использованных одноразовых пост-квантовых предварительных ключей
        connection
            .execute(
                "
            CREATE TABLE IF NOT EXISTS used_pqop_ks (
                account_id BLOB NOT NULL,
                device_id BLOB NOT NULL,
                pqopk_id INTEGER NOT NULL,
                used_at INTEGER NOT NULL,
                PRIMARY KEY (account_id, device_id, pqopk_id)
            )
            ",
                [],
            )
            .map_err(storage_error)?;

        // Таблица для известных устройств (device_id -> device_name)
        connection
            .execute(
                "
            CREATE TABLE IF NOT EXISTS known_devices (
                device_id BLOB PRIMARY KEY,
                device_name TEXT NOT NULL
            )
            ",
                [],
            )
            .map_err(storage_error)?;

        // Настройки приложения.
        //
        // 🔐 Отдельная таблица, а не файл рядом с базой: настройки
        // приватности попадают под то же шифрование, что и переписка.
        // Файл «presence_sharing=1» рядом с зашифрованной базой сам
        // по себе говорит наблюдателю, что пользователь включил
        // передачу присутствия.
        connection
            .execute(
                "
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value INTEGER NOT NULL
            )
            ",
                [],
            )
            .map_err(storage_error)?;
        // Собственные долгоживущие ключи: identity-пара и секреты предключей.
        //
        // Лежат в той же зашифрованной базе, что и переписка: отдельное
        // хранилище потребовало бы второго ключа и второго места, где
        // можно ошибиться. Строка `id = 1` — весь смысл таблицы: у
        // устройства ровно одна identity-пара, и CHECK не даёт завести
        // вторую незаметно.
        connection
            .execute(
                "
            CREATE TABLE IF NOT EXISTS own_keys (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                identity_private BLOB NOT NULL,
                identity_public BLOB NOT NULL,
                prekey_secrets BLOB NOT NULL,
                device_id INTEGER NOT NULL,
                username TEXT,
                updated_at INTEGER NOT NULL
            )
            ",
                [],
            )
            .map_err(storage_error)?;
        // Таблица для известных контактов (account_id -> identity_key).
        //
        // Столбцы `username`, `chat_id` и `added_at` добавляет миграция
        // 1 → 2, а не этот DDL: свежая база засевается версией 0 и
        // проходит все миграции по порядку. Создай их здесь — и
        // `ALTER TABLE` в миграции упал бы на дубликате столбца,
        // то есть свежая база вообще не открылась бы.
        connection
            .execute(
                "
            CREATE TABLE IF NOT EXISTS known_contacts (
                account_id BLOB PRIMARY KEY,
                identity_key BLOB NOT NULL
            )
            ",
                [],
            )
            .map_err(storage_error)?;

        // Таблица для безопасных номеров (account_id -> safety_number)
        connection
            .execute(
                "
            CREATE TABLE IF NOT EXISTS safety_numbers (
                account_id BLOB PRIMARY KEY,
                safety_number BLOB NOT NULL
            )
            ",
                [],
            )
            .map_err(storage_error)?;

        // Таблица для отметок о верификации контактов
        connection
            .execute(
                "
            CREATE TABLE IF NOT EXISTS verified_contacts (
                account_id BLOB PRIMARY KEY
            )
            ",
                [],
            )
            .map_err(storage_error)?;

        // Таблица для состояний чатов
        connection
            .execute(
                "
            CREATE TABLE IF NOT EXISTS chat_states (
                chat_id BLOB PRIMARY KEY,
                last_message_id BLOB,
                last_activity INTEGER,
                disappearing_timer INTEGER,
                last_typing_notification INTEGER
            )
            ",
                [],
            )
            .map_err(storage_error)?;

        // Таблица для последней синхронизации с сервером
        connection
            .execute(
                "
            CREATE TABLE IF NOT EXISTS last_sync (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                timestamp INTEGER
            )
            ",
                [],
            )
            .map_err(storage_error)?;

        // Таблица для флага резервного копирования
        connection
            .execute(
                "
            CREATE TABLE IF NOT EXISTS backup_overdue (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                overdue BOOLEAN NOT NULL
            )
            ",
                [],
            )
            .map_err(storage_error)?;
        // Убедимся, что есть одна строка с надписью false по умолчанию
        connection
            .execute(
                "
            INSERT OR IGNORE INTO backup_overdue (id, overdue) VALUES (1, 0)
            ",
                [],
            )
            .map_err(storage_error)?;

        // Таблица версии схемы — ровно одна строка.
        //
        // `id INTEGER PRIMARY KEY CHECK (id = 1)` физически запрещает вторую
        // строку: без этого ограничения повторное открытие базы добавляло бы
        // ещё одну запись, и `SELECT ... LIMIT 1` начал бы возвращать
        // произвольную из них.
        connection
            .execute(
                "
            CREATE TABLE IF NOT EXISTS schema_version (
                id      INTEGER PRIMARY KEY CHECK (id = 1),
                version INTEGER NOT NULL
            )
            ",
                [],
            )
            .map_err(storage_error)?;

        // Таблица для сообщений
        connection
            .execute(
                "
            CREATE TABLE IF NOT EXISTS messages (
                message_id BLOB PRIMARY KEY,
                chat_id BLOB NOT NULL,
                sender_id BLOB NOT NULL,
                timestamp INTEGER NOT NULL,
                content BLOB NOT NULL,
                status INTEGER NOT NULL,
                message_type INTEGER NOT NULL,
                created_at INTEGER NOT NULL,

                -- 🔐 Момент, после которого сообщение подлежит удалению.
                --
                -- NULL означает «не истекает». Поле в самой таблице,
                -- а не в отдельной: удаление должно быть одним запросом,
                -- иначе часть сообщений переживёт сбой посреди чистки.
                expires_at INTEGER
            )
            ",
                [],
            )
            .map_err(storage_error)?;

        // Таблица для вложений (метаданные)
        connection
            .execute(
                "
            CREATE TABLE IF NOT EXISTS attachments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                message_id BLOB NOT NULL,
                attachment_type INTEGER NOT NULL,
                description TEXT,
                size INTEGER NOT NULL,
                created_at INTEGER NOT NULL,
                FOREIGN KEY (message_id) REFERENCES messages(message_id)
            )
            ",
                [],
            )
            .map_err(storage_error)?;

        Self::create_indexes(connection)?;

        // Append-only журнал безопасности
        connection
            .execute(
                "
            CREATE TABLE IF NOT EXISTS security_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp INTEGER NOT NULL,
                event_type TEXT NOT NULL,
                details TEXT
            )
            ",
                [],
            )
            .map_err(storage_error)?;

        // Таблицы резервного копирования и хранилища файлов (M6).
        Self::create_backup_tables(connection)?;

        // Таблицы sealed sender (M7).
        Self::create_sealed_sender_tables(connection)?;

        // Текстовые настройки: адрес прокси (M7, ADR-024).
        Self::create_text_settings_table(connection)?;

        // Триггеры, делающие журнал append-only на уровне базы.
        //
        // # Зачем триггеры, а не дисциплина вызовов
        //
        // Журнал безопасности фиксирует смену identity-ключа, сброс сессии
        // и прочие события, по которым пользователь потом судит, что
        // произошло с его перепиской. Если запись можно отредактировать
        // или удалить, журнал перестаёт быть свидетельством: атакующий,
        // получивший доступ к устройству, заметает следы.
        //
        // Ограничение на уровне схемы действует независимо от того, какой
        // код обращается к базе — включая код, написанный позже и не
        // знающий об этом правиле. Отсутствие такого триггера было
        // отмечено в M3 как открытый пункт: таблица называлась
        // append-only, но ничем это не подкрепляла.
        //
        // `RAISE(ABORT)` откатывает транзакцию целиком, поэтому попытка
        // подправить журнал не может пройти частично.
        for trigger in SECURITY_LOG_TRIGGERS {
            connection.execute_batch(trigger).map_err(storage_error)?;
        }

        // Засеваем версию схемы нулём, а не `SCHEMA_VERSION`.
        //
        // Ноль означает «таблицы созданы, ни одна миграция не выполнена».
        // Записать здесь сразу целевую версию значило бы сообщить
        // `migrate_schema`, что мигрировать нечего, — и любая будущая
        // миграция молча не выполнилась бы на свежей базе.
        //
        // `INSERT OR IGNORE` по первичному ключу `id = 1`: на уже
        // существующей базе строка сохраняется вместе с её версией.
        connection
            .execute(
                "
            INSERT OR IGNORE INTO schema_version (id, version) VALUES (1, 0)
            ",
                [],
            )
            .map_err(storage_error)?;

        Ok(())
    }

    /// Индексы под запросы интерфейса.
    ///
    /// До них индексов в базе не было вовсе, кроме первичных ключей:
    ///
    /// * окно переписки (`load_messages`) просматривало сообщения **всех**
    ///   чатов и сортировало найденное — а список чатов делает это для
    ///   каждого чата на каждое обновление;
    /// * вложения сообщения (`load_attachments`) искались перебором всей
    ///   таблицы, и экран переписки делает это для каждого сообщения —
    ///   квадратичная работа, растущая вместе с перепиской;
    /// * чистка исчезающих сообщений при каждом открытии базы читала
    ///   всю таблицу ради, как правило, нуля строк;
    /// * счёт непрочитанных (`unread_counts`) расшифровывал **все**
    ///   сообщения базы, а зовут его и список чатов, и значок вкладки — на
    ///   каждое новое сообщение. В индексе лежат только непрочитанные: их
    ///   единицы, сколько бы лет ни было переписке;
    /// * очередь отправки (`queued_outgoing`, `fail_stale_sends`) искала
    ///   «отправляется» так же, перебором, по три-четыре раза на каждое
    ///   отправленное сообщение и под замком записи;
    /// * квитанция «прочитано» (`mark_read_until`) перечитывала всю
    ///   переписку до названного сообщения ради нескольких последних.
    ///
    /// ⚠️ Частичный индекс берётся, только если его условие стоит в запросе
    /// слово в слово и числом, а не параметром: для `status = ?` `SQLite`
    /// не знает заранее, что там ноль. Числа сверены с [`MessageStatus`]
    /// при сборке, а план запросов — тестом.
    ///
    /// `IF NOT EXISTS`: функция выполняется при каждом открытии, а на
    /// базе прежней версии индексы строятся один раз — при первом.
    ///
    /// 🔐 Индекс повторяет столбцы таблицы (чат, время) внутри той же
    /// зашифрованной базы: нового открытого текста не появляется, а
    /// удаление строки убирает и её запись в индексе (`secure_delete`
    /// действует и на страницы индексов).
    fn create_indexes(connection: &Connection) -> Result<()> {
        connection
            .execute_batch(
                "
            CREATE INDEX IF NOT EXISTS messages_by_chat_time
                ON messages (chat_id, timestamp);
            CREATE INDEX IF NOT EXISTS attachments_by_message
                ON attachments (message_id);
            CREATE INDEX IF NOT EXISTS messages_by_expiry
                ON messages (expires_at) WHERE expires_at IS NOT NULL;
            CREATE INDEX IF NOT EXISTS messages_unread
                ON messages (chat_id) WHERE sender_id = chat_id AND status != 3;
            CREATE INDEX IF NOT EXISTS messages_pending
                ON messages (timestamp) WHERE status = 0;
            CREATE INDEX IF NOT EXISTS messages_unconfirmed
                ON messages (chat_id, timestamp) WHERE status IN (1, 2);
            ",
            )
            .map_err(storage_error)
    }

    /// Индексы таблиц, которые появляются только миграциями: у базы прежней
    /// версии до [`Storage::migrate_schema`] их ещё нет.
    fn create_late_indexes(connection: &Connection) -> Result<()> {
        connection
            .execute_batch(
                "
            CREATE INDEX IF NOT EXISTS profile_photos_versions
                ON profile_photos (chat_id, version) WHERE length(image) > 0;

            -- ⚡ Чистка старых отметок и номеров идёт на каждый конверт:
            -- без индексов по времени она перебирала их все (за две недели
            -- активной переписки — десятки тысяч).
            CREATE INDEX IF NOT EXISTS processed_envelopes_by_time
                ON processed_envelopes (processed_at);
            CREATE INDEX IF NOT EXISTS sent_envelopes_by_time
                ON sent_envelopes (sent_at);

            -- Ответы на удаляемое сообщение.
            CREATE INDEX IF NOT EXISTS message_replies_by_target
                ON message_replies (reply_to);
            ",
            )
            .map_err(storage_error)
    }

    /// Создаёт таблицы резервного копирования и File Vault (M6).
    ///
    /// Вынесены из [`Storage::create_tables`] отдельной функцией,
    /// потому что вызываются дважды: оттуда — для свежей базы,
    /// и из миграции 4 → 5 — для баз прежних версий. Везде
    /// `IF NOT EXISTS`, поэтому повторный вызов безвреден.
    fn create_backup_tables(connection: &Connection) -> Result<()> {
        // Надгробия удалённых сообщений.
        //
        // # 🔐 Зачем хранить факт удаления
        //
        // Резервная копия инкрементальна: цепочка только дописывается.
        // Без записи об удалении восстановление воскресило бы всё,
        // что когда-либо попадало в копию, — включая сообщения,
        // исчезнувшие по таймеру. Для мессенджера с исчезающими
        // сообщениями это отказ функции, а не мелкое неудобство:
        // пользователь видел, что сообщения нет, а оно вернулось.
        //
        // Хранится только идентификатор и время: ни текста, ни чата,
        // ни собеседника. Надгробие само по себе ничего не выдаёт.
        connection
            .execute(
                "
            CREATE TABLE IF NOT EXISTS backup_tombstones (
                message_id BLOB PRIMARY KEY,
                deleted_at INTEGER NOT NULL
            )
            ",
                [],
            )
            .map_err(storage_error)?;

        // Состояние цепочки резервных копий — ровно одна строка.
        //
        // 🔐 Здесь нет recovery key и нет BRK. Соль и параметры
        // растягивания секретами не являются: они лежат и в открытом
        // заголовке самого файла копии. Без ключа они не дают ничего.
        connection
            .execute(
                "
            CREATE TABLE IF NOT EXISTS backup_chain (
                id           INTEGER PRIMARY KEY CHECK (id = 1),
                salt         BLOB    NOT NULL,
                memory_kib   INTEGER NOT NULL,
                iterations   INTEGER NOT NULL,
                parallelism  INTEGER NOT NULL,
                generation   INTEGER NOT NULL,
                last_digest  BLOB    NOT NULL,
                watermark    INTEGER NOT NULL,
                last_backup_at INTEGER
            )
            ",
                [],
            )
            .map_err(storage_error)?;

        // Когда база последний раз уплотнялась.
        connection
            .execute(
                "
            CREATE TABLE IF NOT EXISTS maintenance (
                id            INTEGER PRIMARY KEY CHECK (id = 1),
                last_vacuum_at INTEGER
            )
            ",
                [],
            )
            .map_err(storage_error)?;

        // File Vault: файлы под вторым фактором.
        //
        // 🔐 Здесь только метаданные и завёрнутый ключ файла. Сам
        // файл лежит на диске шифроблобом, а ключ завёрнут `K_vault`,
        // который живёт в оперативной памяти лишь пока vault открыт
        // (раздел 11.4). Поэтому изъятая база, даже расшифрованная
        // ключом устройства, содержимого vault не выдаёт.
        connection
            .execute(
                "
            CREATE TABLE IF NOT EXISTS vault_files (
                file_id     BLOB PRIMARY KEY,
                name        TEXT NOT NULL,
                size        INTEGER NOT NULL,
                created_at  INTEGER NOT NULL,
                location    TEXT NOT NULL,
                wrapped_key BLOB NOT NULL
            )
            ",
                [],
            )
            .map_err(storage_error)?;

        Ok(())
    }

    /// Создаёт таблицы sealed sender (M7, раздел 15.2).
    ///
    /// Вынесены отдельной функцией по той же причине, что и таблицы
    /// резервного копирования: вызываются и для свежей базы, и из
    /// миграции для баз прежних версий.
    fn create_sealed_sender_tables(connection: &Connection) -> Result<()> {
        // Собственный ключ доступа — ровно одна строка.
        //
        // 🔐 Ключ не шифрует переписку: его утечка позволяет лишь писать
        // владельцу анонимно. Но его наличие рядом с базой открытым
        // текстом сообщало бы наблюдателю, что владелец пользуется
        // sealed sender, поэтому он живёт в зашифрованной базе.
        //
        // `published_at` — когда хеш ключа принят сервером. Ключ,
        // не дошедший до сервера, раздавать собеседникам нельзя:
        // их запечатанные сообщения отвергались бы.
        connection
            .execute(
                "
            CREATE TABLE IF NOT EXISTS own_access_key (
                id           INTEGER PRIMARY KEY CHECK (id = 1),
                access_key   BLOB NOT NULL,
                published_at INTEGER
            )
            ",
                [],
            )
            .map_err(storage_error)?;

        // Последний сертификат отправителя — ровно одна строка.
        //
        // Отдельно от ключа доступа: сертификат нужен и получателю,
        // который ещё ничего не отправлял, — им проверяются входящие.
        // В одной таблице с ключом доступа строка требовала бы ключа
        // раньше, чем он понадобился.
        connection
            .execute(
                "
            CREATE TABLE IF NOT EXISTS sender_certificate (
                id          INTEGER PRIMARY KEY CHECK (id = 1),
                certificate BLOB NOT NULL,
                expires_at  INTEGER NOT NULL,
                server_key  BLOB NOT NULL
            )
            ",
                [],
            )
            .map_err(storage_error)?;

        // Ключи доступа собеседников.
        //
        // 🔐 Приходят внутри переписки (`Content::AccessKey`), то есть
        // под сквозным шифрованием: сервер не видит, кто кому их дал,
        // и не может построить по ним список контактов.
        connection
            .execute(
                "
            CREATE TABLE IF NOT EXISTS contact_access_keys (
                account_id BLOB PRIMARY KEY,
                access_key BLOB NOT NULL,
                updated_at INTEGER NOT NULL
            )
            ",
                [],
            )
            .map_err(storage_error)?;

        // Кому собственный ключ доступа уже передан.
        //
        // Строка снимается, когда собеседник начинает новую сессию:
        // у него новое устройство или восстановленная копия, и нашего
        // ключа там нет.
        connection
            .execute(
                "
            CREATE TABLE IF NOT EXISTS access_key_shares (
                account_id BLOB PRIMARY KEY,
                shared_at  INTEGER NOT NULL
            )
            ",
                [],
            )
            .map_err(storage_error)?;

        // 🔐 Принятые конверты инициации — по их base key.
        //
        // Защита от повтора держалась только на одноразовых предключах:
        // израсходованный не находится, и повтор отвергается. Но сервер
        // волен их не выдать (исчерпанный пул выглядит так же), и тогда
        // копия старого конверта инициации принималась как новая сессия
        // и затирала действующую — переписка молча вставала. Запись
        // живёт, пока жив подписанный предключ, принявший конверт:
        // без него повтор не расшифруется и так.
        connection
            .execute(
                "
            CREATE TABLE IF NOT EXISTS accepted_initial (
                base_key       BLOB PRIMARY KEY,
                signed_pre_key BLOB NOT NULL,
                accepted_at    INTEGER NOT NULL
            )
            ",
                [],
            )
            .map_err(storage_error)?;

        Ok(())
    }

    /// Создаёт таблицу текстовых настроек.
    ///
    /// Прежняя таблица `settings` хранит только числа, а адрес прокси —
    /// строка. 🔐 Держать его рядом с базой открытым текстом нельзя:
    /// файл «socks5:127.0.0.1:9050» сам по себе говорит, что владелец
    /// ходит через Tor.
    fn create_text_settings_table(connection: &Connection) -> Result<()> {
        connection
            .execute(
                "
            CREATE TABLE IF NOT EXISTS settings_text (
                key   TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
            ",
                [],
            )
            .map_err(storage_error)?;

        Ok(())
    }

    // --- Account methods ---

    /// Сохраняет идентификатор аккаунта.
    ///
    /// Время передаётся аргументом, а не берётся из системных часов: этот
    /// крейт, как и `gasapp-protocol`, не обращается к глобальному источнику
    /// времени — иначе тесты перестают быть воспроизводимыми (раздел 9.2).
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — запись не удалась.
    pub fn set_account_id(&self, account_id: &AccountId, now: Timestamp) -> Result<()> {
        let conn = self.connection.lock().map_err(|_| GasAppError::Storage)?;
        let account_bytes = account_id.as_bytes();
        conn.execute(
            "
            INSERT OR REPLACE INTO account (id, account_id, created_at)
            VALUES (1, ?, ?)
            ",
            params![account_bytes, now.as_millis()],
        )
        .map_err(storage_error)?;
        Ok(())
    }

    /// Получает идентификатор аккаунта, если он существует.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — чтение не удалось либо записанные байты
    /// не разбираются как UUID (признак повреждения базы).
    pub fn get_account_id(&self) -> Result<Option<AccountId>> {
        let conn = self.connection.lock().map_err(|_| GasAppError::Storage)?;
        let mut stmt = conn
            .prepare_cached("SELECT account_id FROM account WHERE id = 1")
            .map_err(storage_error)?;
        let mut rows = stmt
            .query_map([], |row| row.get::<_, Vec<u8>>(0))
            .map_err(storage_error)?;

        let Some(bytes) = rows.next().transpose().map_err(storage_error)? else {
            return Ok(None);
        };

        // Битые байты в собственной БД — признак повреждения, а не сценарий
        // работы: отвечаем ошибкой, а не паникой.
        let uuid = uuid::Uuid::from_slice(&bytes).map_err(|_| GasAppError::Storage)?;

        Ok(Some(AccountId::from_uuid(uuid)))
    }

    // --- Own keys ---

    /// Сохраняет собственные долгоживущие ключи устройства.
    ///
    /// # Что сюда попадает
    ///
    /// Приватная часть identity-пары и сериализованные секреты предключей.
    /// Это самые ценные байты на устройстве: с ними читается вся переписка
    /// и подделывается личность владельца. Они защищены тем же ключом
    /// SQLCipher, что и остальная база, — то есть Argon2id над PIN.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — запись не удалась.
    pub fn save_own_keys(
        &self,
        identity_private: &[u8],
        identity_public: &[u8],
        prekey_secrets: &[u8],
        device_id: Option<&str>,
        username: Option<&str>,
        now: Timestamp,
    ) -> Result<()> {
        let conn = self.connection.lock().map_err(|_| GasAppError::Storage)?;
        conn.execute(
            "
            INSERT OR REPLACE INTO own_keys
                (id, identity_private, identity_public, prekey_secrets,
                 device_id, username, updated_at)
            VALUES (1, ?, ?, ?, ?, ?, ?)
            ",
            params![
                identity_private,
                identity_public,
                prekey_secrets,
                device_id,
                username,
                now.as_millis()
            ],
        )
        .map_err(storage_error)?;
        // Израсходованный одноразовый предключ и сменённый подписанный
        // живут в этой же записи — прежняя версия не должна пережить её
        // в журнале.
        self.checkpoint_after_secret_write(&conn);

        Ok(())
    }

    /// Загружает собственные ключи устройства.
    ///
    /// Возвращает `None`, когда регистрация ещё не проходила: это штатное
    /// состояние первого запуска, а не ошибка.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — чтение не удалось.
    pub fn load_own_keys(&self) -> Result<Option<OwnKeys>> {
        let conn = self.connection.lock().map_err(|_| GasAppError::Storage)?;
        let mut stmt = conn
            .prepare_cached(
                "
                SELECT identity_private, identity_public, prekey_secrets,
                       device_id, username
                FROM own_keys WHERE id = 1
                ",
            )
            .map_err(storage_error)?;

        let mut rows = stmt.query([]).map_err(storage_error)?;
        let Some(row) = rows.next().map_err(storage_error)? else {
            return Ok(None);
        };

        Ok(Some(OwnKeys {
            identity_private: Zeroizing::new(row.get(0).map_err(storage_error)?),
            identity_public: row.get(1).map_err(storage_error)?,
            prekey_secrets: Zeroizing::new(row.get(2).map_err(storage_error)?),
            device_id: row.get(3).map_err(storage_error)?,
            username: row.get(4).map_err(storage_error)?,
        }))
    }

    /// Приватный identity-ключ — без склада предключей ([`Storage::load_own_keys`]):
    /// тот — десятки килобайт секретов, а нужен почти всегда только ключ.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — чтение не удалось.
    pub fn load_identity_private(&self) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let conn = self.connection.lock().map_err(|_| GasAppError::Storage)?;
        let mut statement = conn
            .prepare_cached("SELECT identity_private FROM own_keys WHERE id = 1")
            .map_err(storage_error)?;
        let mut rows = statement.query([]).map_err(storage_error)?;
        rows.next()
            .map_err(storage_error)?
            .map(|row| row.get(0).map(Zeroizing::new))
            .transpose()
            .map_err(storage_error)
    }

    /// Перечисляет чаты в порядке последней активности.
    ///
    /// Возвращает только идентификаторы и время: превью подставляет
    /// вызывающая сторона из [`Storage::load_messages`]. Так список
    /// строится без расшифровки всей переписки разом.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — чтение не удалось.
    pub fn list_chats(&self, limit: u32) -> Result<Vec<ChatSummaryRow>> {
        let conn = self.connection.lock().map_err(|_| GasAppError::Storage)?;
        let mut stmt = conn
            .prepare_cached(
                "
                SELECT chat_id, last_activity, last_message_id
                FROM chat_states
                ORDER BY last_activity DESC
                LIMIT ?
                ",
            )
            .map_err(storage_error)?;

        let rows = stmt
            .query_map(params![limit], |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, Option<i64>>(1)?,
                    row.get::<_, Option<Vec<u8>>>(2)?,
                ))
            })
            .map_err(storage_error)?;

        let mut chats = Vec::new();
        for row in rows {
            let (raw_id, last_activity, last_message) = row.map_err(storage_error)?;

            // Повреждённый идентификатор пропускается, а не роняет весь
            // список: одна битая строка не должна лишать пользователя
            // доступа ко всем остальным чатам.
            let Ok(uuid) = uuid::Uuid::from_slice(&raw_id) else {
                continue;
            };

            chats.push(ChatSummaryRow {
                chat_id: ChatId::from_uuid(uuid),
                last_activity: last_activity.unwrap_or(0),
                last_message_id: last_message
                    .and_then(|raw| uuid::Uuid::from_slice(&raw).ok())
                    .map(MessageId::from_uuid),
            });
        }

        Ok(chats)
    }

    // --- Session methods ---

    /// Сохраняет состояние сессии для указанного чата.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — запись не удалась.
    pub fn save_session(
        &self,
        chat_id: &ChatId,
        state: &SessionState,
        now: Timestamp,
    ) -> Result<()> {
        let conn = self.connection.lock().map_err(|_| GasAppError::Storage)?;
        // 🔐 Состояние — прямо из защищённой памяти: прежде здесь была его
        // копия, которая уходила в кучу незатёртой.
        conn.prepare_cached(
            "
            INSERT OR REPLACE INTO sessions (chat_id, state, updated_at)
            VALUES (?, ?, ?)
            ",
        )
        .and_then(|mut statement| {
            statement.execute(params![
                chat_id.as_bytes(),
                state.serialized().expose_secret(),
                now.as_millis()
            ])
        })
        .map_err(storage_error)?;
        self.checkpoint_after_secret_write(&conn);

        Ok(())
    }

    /// Перечисляет чаты, для которых есть сессия, — свежие первыми.
    ///
    /// # Зачем отдельно от списка чатов
    ///
    /// Сессия появляется раньше чата в интерфейсе: первым сообщением
    /// новой сессии приходит ключ доступа sealed sender, а он текста
    /// не создаёт. Перебор входящих по списку чатов такую сессию
    /// не находил, и следующее за ключом сообщение молча терялось.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — чтение не удалось либо запись повреждена.
    pub fn session_chat_ids(&self, limit: u32) -> Result<Vec<ChatId>> {
        let connection = self.connection.lock().map_err(|_| GasAppError::Storage)?;

        let mut statement = connection
            .prepare_cached("SELECT chat_id FROM sessions ORDER BY updated_at DESC LIMIT ?")
            .map_err(storage_error)?;

        let rows = statement
            .query_map(params![limit], |row| row.get::<_, Vec<u8>>(0))
            .map_err(storage_error)?;

        let mut chats = Vec::new();
        for row in rows {
            let bytes = row.map_err(storage_error)?;
            chats.push(ChatId::from_uuid(uuid_from_slice(&bytes)?));
        }

        Ok(chats)
    }

    /// Получает состояние сессии для указанного чата, если оно существует.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — чтение не удалось.
    pub fn load_session(&self, chat_id: &ChatId) -> Result<Option<SessionState>> {
        let conn = self.connection.lock().map_err(|_| GasAppError::Storage)?;
        let mut stmt = conn
            .prepare_cached("SELECT state FROM sessions WHERE chat_id = ?")
            .map_err(storage_error)?;
        let mut rows = stmt
            .query_map(params![chat_id.as_bytes()], |row| row.get::<_, Vec<u8>>(0))
            .map_err(storage_error)?;

        Ok(rows
            .next()
            .transpose()
            .map_err(storage_error)?
            .map(|bytes| SessionState::from_serialized(Secret::new(bytes))))
    }

    // TODO: Implement other methods (prekey bundles, used OPKs, known devices, etc.)

    /// Переносит переписку из чата `old` в чат `new`.
    ///
    /// Идентификатор чата выводится из ключей обоих собеседников, поэтому
    /// меняется вместе с любым из них: после восстановления из копии
    /// (свой ключ новый) и после переустановки у собеседника (новый — его).
    /// Без переноса история оставалась в прежнем чате — безымянном, без
    /// контакта, — а новые сообщения того же человека шли в другой
    /// (проверка на устройстве 2026-10-10).
    ///
    /// Переезжают сообщения, кнопки под ними, блокировка и состояние
    /// чата; контакт указывает на новый чат. Сессия и сертификат для
    /// жалобы прежнего чата удаляются: они принадлежат ключу, которого
    /// больше нет. Что в новом чате уже есть (состояние, блокировка) —
    /// остаётся его собственным.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — запись не удалась; тогда не меняется
    /// ничего.
    pub fn move_chat(&self, old: &ChatId, new: &ChatId) -> Result<()> {
        if old == new {
            return Ok(());
        }

        let connection = self.connection.lock().map_err(|_| GasAppError::Storage)?;
        let transaction = crate::scope::Scope::begin(&connection).map_err(storage_error)?;
        let pair = params![new.as_bytes().as_slice(), old.as_bytes().as_slice()];

        for statement in [
            "UPDATE messages SET chat_id = ?1 WHERE chat_id = ?2",
            "UPDATE message_keyboards SET chat_id = ?1 WHERE chat_id = ?2",
            "UPDATE button_callbacks SET chat_id = ?1 WHERE chat_id = ?2",
            "UPDATE known_contacts SET chat_id = ?1 WHERE chat_id = ?2",
            // Строка нового чата, если она есть, главнее прежней.
            "UPDATE OR IGNORE chat_states SET chat_id = ?1 WHERE chat_id = ?2",
            "UPDATE OR IGNORE blocked_chats SET chat_id = ?1 WHERE chat_id = ?2",
        ] {
            transaction
                .execute(statement, pair)
                .map_err(storage_error)?;
        }

        for statement in [
            "DELETE FROM chat_states WHERE chat_id = ?",
            "DELETE FROM blocked_chats WHERE chat_id = ?",
            "DELETE FROM report_certificates WHERE chat_id = ?",
            "DELETE FROM sessions WHERE chat_id = ?",
        ] {
            transaction
                .execute(statement, params![old.as_bytes().as_slice()])
                .map_err(storage_error)?;
        }

        transaction.commit().map_err(storage_error)
    }

    /// Записывает событие в журнал безопасности.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — запись не удалась.
    pub fn log_security_event(
        &self,
        event_type: &str,
        details: Option<&str>,
        now: Timestamp,
    ) -> Result<()> {
        let timestamp = now.as_millis();
        let conn = self.connection.lock().map_err(|_| GasAppError::Storage)?;
        conn.execute(
            "INSERT INTO security_log (timestamp, event_type, details) VALUES (?, ?, ?)",
            params![timestamp, event_type, details.unwrap_or("")],
        )
        .map_err(storage_error)?;
        Ok(())
    }

    // --- Message repository ---

    /// Сохраняет сообщение.
    ///
    /// # Что попадает на диск
    ///
    /// ⚠️ **Текст сообщения — открытым текстом внутри базы.** Защищает
    /// его шифрование всей базы SQLCipher (ключ — PIN и аппаратный
    /// секрет), а не тип поля: клиент кладёт в [`Ciphertext`] байты
    /// открытого текста (`Ciphertext::new(text.as_bytes())`), и поиск
    /// идёт по ним через `LIKE`.
    ///
    /// Прежде здесь было написано, что на диск попадает «только
    /// шифротекст» и что сохранить открытый текст «невозможно на уровне
    /// компиляции». Имя типа это обещало, код — нет.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — запись не удалась.
    pub fn save_message(&self, message: &StoredMessage) -> Result<()> {
        let connection = self.connection.lock().map_err(|_| GasAppError::Storage)?;

        connection
            .execute(
                "
            INSERT OR REPLACE INTO messages
                (message_id, chat_id, sender_id, timestamp, content, status,
                 message_type, created_at, expires_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ",
                params![
                    message.id.as_bytes(),
                    message.chat_id.as_bytes(),
                    message.sender_id.as_bytes(),
                    message.timestamp.as_millis(),
                    message.content.as_bytes(),
                    i64::from(message.status.as_u8()),
                    i64::from(message.message_type),
                    message.timestamp.as_millis(),
                    message.expires_at.map(|expiry| expiry.as_millis()),
                    // 🔐 Момент изменения — то, по чему инкрементальная
                    // копия отбирает строки. Совпадает со временем
                    // сообщения при создании и обновляется при каждой
                    // правке статуса или текста.
                    message.timestamp.as_millis(),
                ],
            )
            .map_err(storage_error)?;

        Ok(())
    }

    /// Принимался ли уже конверт инициации с этим base key.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — чтение не удалось.
    pub fn initial_accepted(&self, base_key: &[u8]) -> Result<bool> {
        let connection = self.connection.lock().map_err(|_| GasAppError::Storage)?;

        let mut statement = connection
            .prepare_cached("SELECT 1 FROM accepted_initial WHERE base_key = ?")
            .map_err(storage_error)?;

        statement.exists(params![base_key]).map_err(storage_error)
    }

    /// Запоминает принятый конверт инициации.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — запись не удалась.
    pub fn remember_initial(
        &self,
        base_key: &[u8],
        signed_pre_key: &[u8],
        now: Timestamp,
    ) -> Result<()> {
        let connection = self.connection.lock().map_err(|_| GasAppError::Storage)?;

        connection
            .execute(
                "
            INSERT OR IGNORE INTO accepted_initial (base_key, signed_pre_key, accepted_at)
            VALUES (?, ?, ?)
            ",
                params![base_key, signed_pre_key, now.as_millis()],
            )
            .map_err(storage_error)?;

        Ok(())
    }

    /// Забывает принятые конверты, чьих подписанных предключей больше нет.
    ///
    /// `live` — публичные части подписанных предключей, которые ещё
    /// принимают конверты инициации (текущий и выведенные). Конверт,
    /// принятый ключом не из списка, повторить нельзя: расшифровать его
    /// уже нечем. Возвращает число забытых записей.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — удаление не удалось.
    pub fn forget_initials_except(&self, live: &[Vec<u8>]) -> Result<usize> {
        let connection = self.connection.lock().map_err(|_| GasAppError::Storage)?;
        let transaction = crate::scope::Scope::begin(&connection).map_err(storage_error)?;

        let stale: Vec<Vec<u8>> = {
            let mut statement = transaction
                .prepare_cached("SELECT base_key, signed_pre_key FROM accepted_initial")
                .map_err(storage_error)?;

            let rows = statement
                .query_map([], |row| {
                    Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
                })
                .map_err(storage_error)?;

            let mut stale = Vec::new();
            for row in rows {
                let (base_key, signed) = row.map_err(storage_error)?;
                if !live.contains(&signed) {
                    stale.push(base_key);
                }
            }
            stale
        };

        for base_key in &stale {
            transaction
                .execute(
                    "DELETE FROM accepted_initial WHERE base_key = ?",
                    params![base_key],
                )
                .map_err(storage_error)?;
        }

        transaction.commit().map_err(storage_error)?;

        Ok(stale.len())
    }

    /// Сохраняет **новое** сообщение; существующее не заменяется.
    ///
    /// Возвращает `false`, если сообщение с таким идентификатором уже
    /// есть — тогда в базе ничего не меняется.
    ///
    /// # 🔐 Зачем отдельно от [`Storage::save_message`]
    ///
    /// Идентификатор входящего сообщения выбирает собеседник
    /// (`Content::Text::id`). `save_message` пишет `INSERT OR REPLACE`,
    /// и сообщение с идентификатором уже сохранённого **заменило бы**
    /// его — собеседник, знающий идентификаторы наших сообщений ему
    /// (он их получал), переписал бы наш текст у нас же. Здесь
    /// совпадение означает повтор или подделку, и прежняя строка
    /// остаётся как была.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — запись не удалась.
    pub fn insert_message(&self, message: &StoredMessage) -> Result<bool> {
        let connection = self.connection.lock().map_err(|_| GasAppError::Storage)?;

        let inserted = connection
            .prepare_cached(
                "
            INSERT INTO messages
                (message_id, chat_id, sender_id, timestamp, content, status,
                 message_type, created_at, expires_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT (message_id) DO NOTHING
            ",
            )
            .map_err(storage_error)?
            .execute(params![
                message.id.as_bytes(),
                message.chat_id.as_bytes(),
                message.sender_id.as_bytes(),
                message.timestamp.as_millis(),
                message.content.as_bytes(),
                i64::from(message.status.as_u8()),
                i64::from(message.message_type),
                message.timestamp.as_millis(),
                message.expires_at.map(|expiry| expiry.as_millis()),
                message.timestamp.as_millis(),
            ])
            .map_err(storage_error)?;

        Ok(inserted == 1)
    }

    /// Чат и отправитель сообщения, если оно есть.
    ///
    /// 🔐 По ним получатель решает, вправе ли собеседник править или
    /// удалять сообщение: только своё и только в своём чате.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — чтение не удалось.
    pub fn message_origin(&self, id: &MessageId) -> Result<Option<(ChatId, AccountId)>> {
        let connection = self.connection.lock().map_err(|_| GasAppError::Storage)?;

        let mut statement = connection
            .prepare_cached("SELECT chat_id, sender_id FROM messages WHERE message_id = ?")
            .map_err(storage_error)?;

        let mut rows = statement
            .query_map(params![id.as_bytes()], |row| {
                Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
            })
            .map_err(storage_error)?;

        match rows.next().transpose().map_err(storage_error)? {
            Some((chat, sender)) => Ok(Some((
                ChatId::from_uuid(uuid_from_slice(&chat)?),
                AccountId::from_uuid(uuid_from_slice(&sender)?),
            ))),
            None => Ok(None),
        }
    }

    /// Отмечает прочитанными свои сообщения чата — до указанного
    /// включительно.
    ///
    /// Квитанция называет последнее прочитанное, а не каждое (см.
    /// `Content::ReadReceipt`), поэтому прочитанным считается всё своё,
    /// что в чате не позже него. Время сравнивается своё: и у названного
    /// сообщения, и у остальных оно записано этим же устройством.
    ///
    /// 🔐 Затрагиваются только **свои** сообщения **этого** чата:
    /// квитанция от собеседника не может отметить ни его собственные
    /// сообщения, ни переписку с кем-то другим. Отмечаются только
    /// отправленные и доставленные: неотправленное прочитанным быть
    /// не может, и отметка скрыла бы сбой отправки.
    ///
    /// Возвращает число отмеченных сообщений.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — запись не удалась.
    pub fn mark_read_until(
        &self,
        chat_id: &ChatId,
        own: &AccountId,
        until: &MessageId,
        now: Timestamp,
    ) -> Result<usize> {
        let connection = self.connection.lock().map_err(|_| GasAppError::Storage)?;

        connection
            .execute(
                "
            UPDATE messages SET status = ?, updated_at = ?
            WHERE chat_id = ? AND sender_id = ? AND status IN (1, 2)
              AND timestamp <= (
                  SELECT timestamp FROM messages
                  WHERE message_id = ? AND chat_id = ? AND sender_id = ?
              )
            ",
                params![
                    i64::from(MessageStatus::Read.as_u8()),
                    now.as_millis(),
                    chat_id.as_bytes(),
                    own.as_bytes(),
                    until.as_bytes(),
                    chat_id.as_bytes(),
                    own.as_bytes(),
                ],
            )
            .map_err(storage_error)
    }

    /// Загружает **последние** `limit` сообщений чата, новые в конце.
    ///
    /// `limit` ограничивает выборку: история чата не помещается в память
    /// целиком, а UI показывает окно — последнее.
    ///
    /// ⚠️ Прежде выбирались **первые** `limit` сообщений: сортировка по
    /// возрастанию с `LIMIT`. Экран переписки читает 200 — и в чате
    /// длиннее двухсот сообщений новые не показывались вовсе, а превью
    /// в списке чатов (`limit` = 1) показывало самое старое сообщение.
    /// Найдено на эмуляторе по превью.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — чтение не удалось либо запись повреждена.
    pub fn load_messages(&self, chat_id: &ChatId, limit: u32) -> Result<Vec<StoredMessage>> {
        let connection = self.connection.lock().map_err(|_| GasAppError::Storage)?;

        let mut statement = connection
            .prepare_cached(
                "
            SELECT message_id, chat_id, sender_id, timestamp, content,
                   status, message_type, expires_at
            FROM (
                SELECT message_id, chat_id, sender_id, timestamp, content,
                       status, message_type, expires_at, rowid AS row_order
                FROM messages
                WHERE chat_id = ?
                ORDER BY timestamp DESC, rowid DESC
                LIMIT ?
            )
            ORDER BY timestamp ASC, row_order ASC
            ",
            )
            .map_err(storage_error)?;

        let rows = statement
            .query_map(params![chat_id.as_bytes(), limit], |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, Vec<u8>>(4)?,
                    row.get::<_, i64>(5)?,
                    row.get::<_, i64>(6)?,
                    row.get::<_, Option<i64>>(7)?,
                ))
            })
            .map_err(storage_error)?;

        let mut messages = Vec::new();
        for row in rows {
            let (id, chat, sender, timestamp, content, status, kind, expires) =
                row.map_err(storage_error)?;

            messages.push(StoredMessage {
                id: MessageId::from_uuid(uuid_from_slice(&id)?),
                chat_id: ChatId::from_uuid(uuid_from_slice(&chat)?),
                sender_id: AccountId::from_uuid(uuid_from_slice(&sender)?),
                timestamp: Timestamp::from_millis(timestamp),
                content: Ciphertext::new(content),
                status: MessageStatus::from_u8(u8::try_from(status).unwrap_or(0)),
                message_type: u8::try_from(kind).unwrap_or(0),
                expires_at: expires.map(Timestamp::from_millis),
            });
        }

        Ok(messages)
    }

    /// Обновляет статус доставки сообщения.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — запись не удалась.
    /// Время нужно, чтобы отметить строку изменённой: без этого
    /// смена статуса не попала бы в инкрементальную копию, и
    /// восстановленная переписка показывала бы «отправляется»
    /// на давно доставленных сообщениях.
    pub fn set_message_status(
        &self,
        id: &MessageId,
        status: MessageStatus,
        now: Timestamp,
    ) -> Result<()> {
        let connection = self.connection.lock().map_err(|_| GasAppError::Storage)?;

        connection
            .prepare_cached("UPDATE messages SET status = ?, updated_at = ? WHERE message_id = ?")
            .and_then(|mut statement| {
                statement.execute(params![
                    i64::from(status.as_u8()),
                    now.as_millis(),
                    id.as_bytes()
                ])
            })
            .map_err(storage_error)?;

        Ok(())
    }

    /// Заменяет текст сообщения.
    ///
    /// Отсутствие сообщения не считается ошибкой: собеседник мог
    /// править то, чего мы не получали — например, если сообщение
    /// истекло по таймеру раньше правки. Создавать его задним числом
    /// нельзя, оно появилось бы без контекста разговора.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — запись не удалась.
    pub fn edit_message(&self, id: &MessageId, text: &str, now: Timestamp) -> Result<()> {
        let conn = self.connection.lock().map_err(|_| GasAppError::Storage)?;

        conn.execute(
            "UPDATE messages SET content = ?, updated_at = ? WHERE message_id = ?",
            params![text.as_bytes(), now.as_millis(), id.as_bytes()],
        )
        .map_err(storage_error)?;

        // 🔐 Прежний текст не остаётся в журнале.
        //
        // В режиме WAL страница с исходным текстом лежала кадром в `-wal`
        // до автоматической контрольной точки: правка, которую человек
        // сделал, чтобы убрать написанное, оставляла написанное на диске
        // (аудит, Н8). Удаление и чистка по сроку ставят точку сразу —
        // правка теперь тоже.
        self.checkpoint_truncate(&conn)
    }

    /// Ищет сообщения по подстроке.
    ///
    /// # 🔐 Почему поиск идёт по содержимому в базе
    ///
    /// Отдельный поисковый индекс — это вторая копия переписки. Даже
    /// в зашифрованной базе он удваивает объём данных, которые нужно
    /// затирать при удалении сообщения: забыть про индекс значит
    /// оставить текст «удалённого» сообщения читаемым.
    ///
    /// Здесь поиск идёт по той же таблице, что и хранение. Он медленнее
    /// полнотекстового индекса, но на переписке одного человека
    /// разница незаметна, а удалять нечего, кроме самого сообщения.
    ///
    /// # Про регистр
    ///
    /// Сравнение регистронезависимое только для латиницы: `LIKE`
    /// в `SQLite` не знает Unicode-регистра без расширения ICU. Для
    /// кириллицы поиск чувствителен к регистру — это ограничение,
    /// а не решение, и оно снимается подключением ICU.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — чтение не удалось.
    pub fn search_messages(&self, query: &str, limit: u32) -> Result<Vec<StoredMessage>> {
        // Пустой запрос вернул бы всю переписку: это не поиск,
        // а выгрузка, и вызывающий код почти наверняка не этого хочет.
        if query.is_empty() {
            return Ok(Vec::new());
        }

        let conn = self.connection.lock().map_err(|_| GasAppError::Storage)?;

        // Экранирование символов LIKE символом @, а не обратным
        // слэшем: последний пришлось бы удваивать и в Rust, и в SQL,
        // и одна пропущенная пара сломала бы поиск молча.
        //
        // Без экранирования запрос «%» вернул бы
        // всё, а «_» совпал бы с любым символом — пользователь ищет
        // текст, а не пишет шаблон.
        let escaped = query
            .replace('@', "@@")
            .replace('%', "@%")
            .replace('_', "@_");
        let pattern = format!("%{escaped}%");

        let mut statement = conn
            .prepare_cached(
                "
            SELECT message_id, chat_id, sender_id, timestamp, content,
                   status, message_type, expires_at
            FROM messages
            WHERE content LIKE ? ESCAPE '@'
            ORDER BY timestamp DESC
            LIMIT ?
            ",
            )
            .map_err(storage_error)?;

        let rows = statement
            .query_map(params![pattern, limit], |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, Vec<u8>>(4)?,
                    row.get::<_, i64>(5)?,
                    row.get::<_, i64>(6)?,
                    row.get::<_, Option<i64>>(7)?,
                ))
            })
            .map_err(storage_error)?;

        let mut messages = Vec::new();
        for row in rows {
            let (id, chat, sender, timestamp, content, status, kind, expires) =
                row.map_err(storage_error)?;

            messages.push(StoredMessage {
                id: MessageId::from_uuid(uuid_from_slice(&id)?),
                chat_id: ChatId::from_uuid(uuid_from_slice(&chat)?),
                sender_id: AccountId::from_uuid(uuid_from_slice(&sender)?),
                timestamp: Timestamp::from_millis(timestamp),
                content: Ciphertext::new(content),
                status: MessageStatus::from_u8(u8::try_from(status).unwrap_or(0)),
                message_type: u8::try_from(kind).unwrap_or(0),
                expires_at: expires.map(Timestamp::from_millis),
            });
        }

        Ok(messages)
    }
    /// Читает булеву настройку приложения.
    ///
    /// # Про значение по умолчанию
    ///
    /// 🔐 Задаётся вызывающим и всегда указывается явно. Настройка,
    /// которой в базе ещё нет, — обычное состояние первого запуска,
    /// и молчаливый `false` был бы верен не для всех: «блокировать
    /// снимки экрана» по умолчанию включено, а «передавать
    /// присутствие» — выключено. Общий умолчательный ответ означал бы,
    /// что одна из двух настроек защищает не так, как задумано.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — чтение не удалось.
    pub fn setting_bool(&self, key: &str, default: bool) -> Result<bool> {
        let conn = self.connection.lock().map_err(|_| GasAppError::Storage)?;

        let value: Option<i64> = conn
            .prepare_cached("SELECT value FROM settings WHERE key = ?")
            .and_then(|mut statement| statement.query_row(params![key], |row| row.get(0)))
            .ok();

        Ok(value.map_or(default, |raw| raw == 1))
    }

    /// Записывает булеву настройку приложения.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — запись не удалась.
    pub fn set_setting_bool(&self, key: &str, enabled: bool) -> Result<()> {
        let conn = self.connection.lock().map_err(|_| GasAppError::Storage)?;

        conn.execute(
            "INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)",
            params![key, i64::from(enabled)],
        )
        .map_err(storage_error)?;

        Ok(())
    }

    /// Читает числовую настройку приложения.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — чтение не удалось.
    pub fn setting_int(&self, key: &str, default: i64) -> Result<i64> {
        let conn = self.connection.lock().map_err(|_| GasAppError::Storage)?;

        let value: Option<i64> = conn
            .prepare_cached("SELECT value FROM settings WHERE key = ?")
            .and_then(|mut statement| statement.query_row(params![key], |row| row.get(0)))
            .ok();

        Ok(value.unwrap_or(default))
    }

    /// Перечисляет все сохранённые настройки.
    ///
    /// Нужна для экспорта данных (MASVS PRIVACY-3.1): человек имеет
    /// право забрать и то, как он настроил приложение, а не только
    /// переписку.
    ///
    /// Порядок по ключу: экспорт обязан быть одинаковым при двух
    /// запусках подряд, иначе два файла не сравнить между собой.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — чтение не удалось.
    pub fn list_settings(&self) -> Result<Vec<(String, i64)>> {
        let conn = self.connection.lock().map_err(|_| GasAppError::Storage)?;

        let mut statement = conn
            .prepare_cached("SELECT key, value FROM settings ORDER BY key")
            .map_err(storage_error)?;

        let rows = statement
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
            })
            .map_err(storage_error)?;

        let mut settings = Vec::new();

        for row in rows {
            settings.push(row.map_err(storage_error)?);
        }

        Ok(settings)
    }

    /// Записывает числовую настройку приложения.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — запись не удалась.
    pub fn set_setting_int(&self, key: &str, value: i64) -> Result<()> {
        let conn = self.connection.lock().map_err(|_| GasAppError::Storage)?;

        conn.execute(
            "INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)",
            params![key, value],
        )
        .map_err(storage_error)?;

        Ok(())
    }

    /// Включены ли индикаторы набора и квитанции о прочтении.
    ///
    /// 🔐 По умолчанию **выключены**. Обе функции сообщают собеседнику,
    /// что человек сейчас у телефона, — то есть выдают присутствие
    /// с точностью до секунд. Privacy-функция, требующая отключения,
    /// защищает только тех, кто нашёл настройку; функция, требующая
    /// включения, защищает всех остальных.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — чтение не удалось.
    pub fn presence_sharing_enabled(&self) -> Result<bool> {
        let conn = self.connection.lock().map_err(|_| GasAppError::Storage)?;

        let value: Option<i64> = conn
            .query_row(
                "SELECT value FROM settings WHERE key = 'presence_sharing'",
                [],
                |row| row.get(0),
            )
            .ok();

        Ok(value == Some(1))
    }

    /// Включает или выключает индикаторы присутствия.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — запись не удалась.
    pub fn set_presence_sharing(&self, enabled: bool) -> Result<()> {
        let conn = self.connection.lock().map_err(|_| GasAppError::Storage)?;

        conn.execute(
            "INSERT OR REPLACE INTO settings (key, value) VALUES ('presence_sharing', ?)",
            params![i64::from(enabled)],
        )
        .map_err(storage_error)?;

        Ok(())
    }
    /// Меняет ключ шифрования базы, не трогая её содержимое.
    ///
    /// # Зачем
    ///
    /// Переход на ключ, связанный с аппаратным хранилищем
    /// (`gasapp_keystore::pin::derive_key_bound`, находка P-5 раздела
    /// 23.6). База, созданная прежней схемой, зашифрована ключом
    /// из одного PIN; выбросить её значило бы стереть переписку
    /// пользователя при обновлении приложения.
    ///
    /// # 🔐 Почему это безопасно только целиком
    ///
    /// `PRAGMA rekey` переписывает **каждую страницу** файла новым
    /// ключом. Прерванная операция оставляет файл, часть страниц
    /// которого зашифрована старым ключом, а часть новым, — то есть
    /// нечитаемый ни тем, ни другим. SQLCipher выполняет её в
    /// транзакции, поэтому обрыв питания откатывает всё; но вызывать
    /// её на открытой базе из другого потока нельзя, и поэтому метод
    /// берёт `&self` под тем же мьютексом, что и остальные операции.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Malformed`] — ключ не 32 байта;
    /// [`GasAppError::Storage`] — смена не удалась.
    pub fn rekey(&self, new_key: &[u8]) -> Result<()> {
        if new_key.len() != SQLCIPHER_KEY_SIZE {
            return Err(GasAppError::Malformed);
        }

        let conn = self.connection.lock().map_err(|_| GasAppError::Storage)?;

        let key_hex = Zeroizing::new(hex::encode(new_key));

        // Тот же формат, что и у `PRAGMA key` при открытии: строка
        // `x'..'` означает «это сырые байты», а не «пароль, который
        // надо растянуть». Расхождение формата дало бы базу, ключ
        // которой SQLCipher выводит из нашего ключа как из пароля,
        // и открыть её тем же ключом больше не удалось бы.
        let set_key = Zeroizing::new(format!("PRAGMA rekey = \"x'{}'\";", key_hex.as_str()));
        conn.execute_batch(&set_key).map_err(storage_error)?;

        Ok(())
    }

    /// Удаляет истёкшие сообщения.
    ///
    /// # 🔐 Почему при открытии базы, а не по таймеру
    ///
    /// Таймер в памяти работает, только пока приложение запущено.
    /// Сообщение с часовым сроком, полученное перед тем, как телефон
    /// убрали в ящик на неделю, пережило бы этот срок в семь раз —
    /// и лежало бы на диске всё это время. Изъятие устройства
    /// показало бы переписку, которую пользователь считает исчезнувшей.
    ///
    /// Поэтому чистка происходит при каждом открытии хранилища,
    /// а таймер в приложении лишь дополняет её для уже открытой базы.
    ///
    /// # Про `VACUUM`
    ///
    /// Не вызывается: он перестраивает файл целиком и на большой базе
    /// занимает секунды, а `secure_delete = ON` (см. PRAGMA при
    /// открытии) уже затирает освобождённые страницы нулями.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — удаление не удалось.
    pub fn purge_expired(&self, now: Timestamp) -> Result<usize> {
        let conn = self.connection.lock().map_err(|_| GasAppError::Storage)?;

        // Всё в одной транзакции: надгробия и удаление обязаны
        // случиться вместе. Сбой между ними оставил бы либо
        // сообщение без надгробия (вернётся из копии), либо
        // надгробие без сообщения (безвредно, но лишнее).
        let transaction = crate::scope::Scope::begin(&conn).map_err(storage_error)?;

        // 🔐 Надгробия ставятся **до** удаления: после него узнать,
        // что именно исчезло, уже неоткуда.
        transaction
            .execute(
                "
            INSERT OR REPLACE INTO backup_tombstones (message_id, deleted_at)
            SELECT message_id, ?
            FROM messages
            WHERE expires_at IS NOT NULL AND expires_at <= ?
            ",
                params![now.as_millis(), now.as_millis()],
            )
            .map_err(storage_error)?;

        // 🔐 Сначала описания вложений истёкших сообщений (в них ключи
        // файлов): `attachments` ссылается на `messages` внешним ключом,
        // а собранный SQLite (и с SQLCipher) проверяет внешние ключи
        // по умолчанию. Прежде одно истёкшее сообщение с файлом роняло
        // весь запрос ниже — и с этого момента не исчезало уже ничего.
        // Приложение глотает ошибку чистки (`Core.kt`), так что сбой был
        // молчаливым: переписка, которую считали исчезнувшей, копилась
        // на диске.
        // Реакции (со временем) и связи «ответ на» исчезают вместе
        // с сообщением — иначе от исчезнувшей переписки оставался бы
        // след: кто, когда и на что отвечал (аудит 2026-11-28).
        for statement in [
            "DELETE FROM attachments
             WHERE message_id IN (
                 SELECT message_id FROM messages
                 WHERE expires_at IS NOT NULL AND expires_at <= ?1
             )",
            "DELETE FROM message_reactions
             WHERE message_id IN (
                 SELECT message_id FROM messages
                 WHERE expires_at IS NOT NULL AND expires_at <= ?1
             )",
            "DELETE FROM message_replies
             WHERE message_id IN (
                 SELECT message_id FROM messages
                 WHERE expires_at IS NOT NULL AND expires_at <= ?1
             )
                OR reply_to IN (
                 SELECT message_id FROM messages
                 WHERE expires_at IS NOT NULL AND expires_at <= ?1
             )",
            "DELETE FROM sent_envelopes
             WHERE message_id IN (
                 SELECT message_id FROM messages
                 WHERE expires_at IS NOT NULL AND expires_at <= ?1
             )",
        ] {
            transaction
                .execute(statement, params![now.as_millis()])
                .map_err(storage_error)?;
        }

        // Одним запросом: чистка по одному сообщению пережила бы сбой
        // посреди себя, оставив часть истёкших на диске.
        let removed = transaction
            .execute(
                "DELETE FROM messages WHERE expires_at IS NOT NULL AND expires_at <= ?",
                params![now.as_millis()],
            )
            .map_err(storage_error)?;

        transaction.commit().map_err(storage_error)?;

        // 🔐 Иначе исчезнувшее сообщение осталось бы в основном файле
        // до автоматической контрольной точки — на дни и недели.
        if removed > 0 {
            self.checkpoint_truncate(&conn)?;
        }

        Ok(removed)
    }

    /// Вычисляет момент истечения по таймеру чата.
    ///
    /// Возвращает `None`, если у чата нет таймера.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — чтение таймера не удалось.
    pub fn expiry_for_chat(&self, chat_id: &ChatId, now: Timestamp) -> Result<Option<Timestamp>> {
        let Some(seconds) = self.get_disappearing_timer(chat_id)? else {
            return Ok(None);
        };

        // Отсчёт от момента получения, а не от отправки: часы
        // отправителя могут отставать или спешить, и сообщение
        // исчезло бы у получателя раньше, чем тот успел его прочитать.
        let millis = i64::from(seconds).saturating_mul(1_000);

        Ok(Some(Timestamp::from_millis(
            now.as_millis().saturating_add(millis),
        )))
    }

    /// Удаляет сообщение так, чтобы его текст не остался в файле
    /// (раздел 11.3 плана).
    ///
    /// ⚠️ Прежде этот комментарий обещал то же самое — и начало его
    /// было потеряно, а обещание не выполнялось: в режиме WAL старая
    /// страница с текстом оставалась в основном файле до контрольной
    /// точки. Теперь точка ставится сразу (`checkpoint_truncate`).
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — удаление не удалось либо контрольная
    /// точка не завершилась.
    ///
    /// Время нужно для надгробия: без него удаление не доехало бы
    /// до резервной копии, и сообщение вернулось бы при восстановлении
    /// (см. `backup_tombstones`).
    pub fn delete_message(&self, id: &MessageId, now: Timestamp) -> Result<()> {
        let connection = self.connection.lock().map_err(|_| GasAppError::Storage)?;
        let transaction = crate::scope::Scope::begin(&connection).map_err(storage_error)?;

        transaction
            .execute(
                "
            INSERT OR REPLACE INTO backup_tombstones (message_id, deleted_at)
            VALUES (?, ?)
            ",
                params![id.as_bytes(), now.as_millis()],
            )
            .map_err(storage_error)?;

        // 🔐 Сначала описания вложений (в них ключи файлов): `attachments`
        // ссылается на `messages` внешним ключом, а собранный SQLite
        // (и с SQLCipher) проверяет внешние ключи по умолчанию. Прежде
        // описания здесь не удалялись вовсе, и для сообщения с файлом
        // запрос ниже отвергался: «удалить у меня» и «удалить у всех»
        // падали ошибкой хранилища.
        // Реакции и связи «ответ на» — вместе с сообщением (аудит
        // 2026-11-28): иначе удалённое оставляло след.
        for statement in [
            "DELETE FROM attachments WHERE message_id = ?1",
            "DELETE FROM message_reactions WHERE message_id = ?1",
            "DELETE FROM message_replies WHERE message_id = ?1 OR reply_to = ?1",
            "DELETE FROM sent_envelopes WHERE message_id = ?1",
            "DELETE FROM messages WHERE message_id = ?1",
        ] {
            transaction
                .execute(statement, params![id.as_bytes()])
                .map_err(storage_error)?;
        }

        transaction.commit().map_err(storage_error)?;

        self.checkpoint_truncate(&connection)
    }

    /// Своё неотправленное сообщение — убрать (перед повтором отправки:
    /// повтор — это новое сообщение того же текста). Чужие и ушедшие не
    /// трогаются: `false`.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — чтение или удаление не удалось.
    pub fn discard_failed_message(&self, id: &MessageId, now: Timestamp) -> Result<bool> {
        let failed = {
            let connection = self.connection.lock().map_err(|_| GasAppError::Storage)?;
            connection
                .query_row(
                    "SELECT 1 FROM messages
                      WHERE message_id = ? AND sender_id != chat_id AND status = ?",
                    params![id.as_bytes(), MessageStatus::Failed.as_u8()],
                    |_| Ok(()),
                )
                .optional()
                .map_err(storage_error)?
                .is_some()
        };
        if failed {
            self.delete_message(id, now)?;
        }
        Ok(failed)
    }

    /// Свои сообщения, застрявшие «отправляется», — «не отправлено»: их
    /// можно повторить.
    ///
    /// Старше `text_before`: сообщение стоит в очереди отправки (`outbox`)
    /// и уходит само, когда появится сеть, — «не отправлено» ему только
    /// если сети не было очень долго. Вложение без описания в очередь не
    /// входит, и ждать ему нечего — старше `before`.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — запись не удалась.
    pub fn fail_stale_sends(
        &self,
        before: Timestamp,
        text_before: Timestamp,
        now: Timestamp,
    ) -> Result<usize> {
        let connection = self.connection.lock().map_err(|_| GasAppError::Storage)?;
        connection
            .execute(
                "UPDATE messages SET status = ?, updated_at = ?
                  WHERE status = 0 AND sender_id != chat_id
                    AND (timestamp < ? OR (timestamp < ? AND EXISTS
                         (SELECT 1 FROM attachments AS a
                           WHERE a.message_id = messages.message_id AND a.descriptor IS NULL)))",
                params![
                    MessageStatus::Failed.as_u8(),
                    now.as_millis(),
                    text_before.as_millis(),
                    before.as_millis()
                ],
            )
            .map_err(storage_error)
    }

    // --- Contact repository ---

    /// Сохраняет identity-ключ контакта.
    ///
    /// # Про смену ключа
    ///
    /// Метод перезаписывает ключ молча. Обнаружение смены — задача
    /// вызывающего кода: он обязан сравнить новый ключ с прежним
    /// ([`Storage::get_contact_identity`]) и при расхождении записать
    /// событие в журнал безопасности. Хранилище не решает за него,
    /// потому что реакция зависит от того, верифицирован ли контакт.
    ///
    /// # Что остаётся у известного контакта
    ///
    /// 🔐 Имя, чат, отметка «заменён» и подтверждение ключа (ссылкой
    /// либо журналом ключей) сохраняются, пока ключ тот же. Прежде
    /// строка заменялась целиком (`INSERT OR REPLACE`), и каждое
    /// сообщение, открывавшее новую сессию, стирало подтверждение:
    /// человеку, добавленному по ссылке или QR, нельзя было ответить
    /// (`PeerUnconfirmed`), а контакт, помеченный заменённым, снова
    /// становился действующим. Со сменой ключа подтверждения снимаются:
    /// они относились к прежнему ключу.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — запись не удалась.
    ///
    /// `chat_id` — чат с этим собеседником: по нему отклонённая переписка
    /// стирает и контакт, чьё имя ещё не сверено ([`Storage::delete_chat`]).
    pub fn save_contact_identity(
        &self,
        account: &AccountId,
        identity: &[u8],
        chat_id: Option<&ChatId>,
    ) -> Result<()> {
        let connection = self.connection.lock().map_err(|_| GasAppError::Storage)?;

        connection
            .execute(
                "
            INSERT INTO known_contacts (account_id, identity_key, chat_id)
            VALUES (?, ?, ?)
            ON CONFLICT(account_id) DO UPDATE SET
                chat_id           = COALESCE(chat_id, excluded.chat_id),
                confirmed_by_link = CASE WHEN identity_key = excluded.identity_key
                                         THEN confirmed_by_link ELSE 0 END,
                confirmed_by_kt   = CASE WHEN identity_key = excluded.identity_key
                                         THEN confirmed_by_kt ELSE 0 END,
                pq_identity_hash  = CASE WHEN identity_key = excluded.identity_key
                                         THEN pq_identity_hash ELSE NULL END,
                identity_key      = excluded.identity_key
            ",
                params![
                    account.as_bytes(),
                    identity,
                    chat_id.map(|id| id.as_uuid().as_bytes().to_vec())
                ],
            )
            .map_err(storage_error)?;

        Ok(())
    }

    /// Сохраняет контакт вместе с именем и чатом.
    ///
    /// # Чем отличается от [`Storage::save_contact_identity`]
    ///
    /// Тот метод пишет только ключ и вызывается при каждом входящем
    /// сообщении. Этот вызывается, когда пользователь **добавляет**
    /// контакт: по QR, по ссылке или по имени.
    ///
    /// 🔐 Ключ не перезаписывается, если контакт уже известен
    /// с другим ключом. Добавление контакта — не то место, где ключ
    /// вправе смениться: ссылка приходит откуда угодно, и молчаливая
    /// перезапись позволила бы подменить ключ верифицированного
    /// собеседника пересылкой одной ссылки. Расхождение возвращается
    /// ошибкой, чтобы вызывающий код показал предупреждение о смене
    /// ключа, а не добавил контакт как ни в чём не бывало.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Malformed`] — контакт уже известен с другим
    /// ключом;
    /// [`GasAppError::Storage`] — запись не удалась.
    pub fn save_contact(
        &self,
        account: &AccountId,
        identity: &[u8],
        username: Option<&str>,
        chat_id: Option<&ChatId>,
        added_at: Timestamp,
    ) -> Result<()> {
        if let Some(known) = self.get_contact_identity(account)? {
            if known != identity {
                return Err(GasAppError::Malformed);
            }
        }

        let connection = self.connection.lock().map_err(|_| GasAppError::Storage)?;

        connection
            .execute(
                "
            INSERT INTO known_contacts
                (account_id, identity_key, username, chat_id, added_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(account_id) DO UPDATE SET
                username = COALESCE(excluded.username, username),
                chat_id  = COALESCE(excluded.chat_id, chat_id)
            ",
                params![
                    account.as_bytes(),
                    identity,
                    username,
                    chat_id.map(|id| id.as_uuid().as_bytes().to_vec()),
                    added_at.as_millis(),
                ],
            )
            .map_err(storage_error)?;

        Ok(())
    }

    /// Возвращает контакты, недавно добавленные первыми.
    ///
    /// Контакты без `added_at` — из базы, созданной до версии схемы 2, —
    /// оказываются в конце: время их добавления неизвестно, и ставить
    /// их первыми значило бы соврать о порядке.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — чтение не удалось.
    pub fn list_contacts(&self, limit: u32) -> Result<Vec<ContactRow>> {
        let connection = self.connection.lock().map_err(|_| GasAppError::Storage)?;

        let mut statement = connection
            .prepare_cached(
                "
                SELECT
                    c.account_id,
                    c.identity_key,
                    c.username,
                    c.chat_id,
                    c.added_at,
                    (v.account_id IS NOT NULL) AS verified,
                    (c.replaced_at IS NOT NULL) AS replaced,
                    c.confirmed_by_link,
                    c.confirmed_by_kt
                FROM known_contacts AS c
                LEFT JOIN verified_contacts AS v
                    ON v.account_id = c.account_id
                ORDER BY c.added_at IS NULL, c.added_at DESC
                LIMIT ?
                ",
            )
            .map_err(storage_error)?;

        let rows = statement
            .query_map(params![limit], |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, Option<Vec<u8>>>(3)?,
                    row.get::<_, Option<i64>>(4)?,
                    row.get::<_, bool>(5)?,
                    row.get::<_, bool>(6)?,
                    row.get::<_, bool>(7)?,
                    row.get::<_, bool>(8)?,
                ))
            })
            .map_err(storage_error)?;

        let mut contacts = Vec::new();

        for row in rows {
            let (
                raw_account,
                identity_key,
                username,
                raw_chat,
                added_at,
                verified,
                replaced,
                confirmed_by_link,
                confirmed_by_kt,
            ) = row.map_err(storage_error)?;

            contacts.push(ContactRow {
                account_id: AccountId::from_uuid(uuid_from_slice(&raw_account)?),
                identity_key,
                username,
                chat_id: match raw_chat {
                    None => None,
                    Some(bytes) => Some(ChatId::from_uuid(uuid_from_slice(&bytes)?)),
                },
                verified,
                added_at,
                replaced,
                confirmed_by_link,
                confirmed_by_kt,
            });
        }

        Ok(contacts)
    }

    /// Отмечает, что ключ контакта получен из его ссылки или QR-кода.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — запись не удалась.
    pub fn mark_contact_confirmed_by_link(&self, account: &AccountId) -> Result<()> {
        let connection = self.connection.lock().map_err(|_| GasAppError::Storage)?;

        connection
            .execute(
                "UPDATE known_contacts SET confirmed_by_link = 1 WHERE account_id = ?",
                params![account.as_bytes()],
            )
            .map_err(storage_error)?;

        Ok(())
    }

    /// Действующие записи контакта под этим именем: счёт, ключ, подтверждён ли.
    ///
    /// «Подтверждён» — ключ пришёл не от сервера: сверен (safety number)
    /// либо получен из ссылки или QR-кода самого контакта.
    ///
    /// Заменённые ([`ContactRow::replaced`]) не входят: они больше
    /// не отвечают за имя. Основа проверки ключа при отправке
    /// (`gasapp-core`, `check_advertised_identity`).
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — чтение не удалось.
    pub fn active_contacts_by_username(
        &self,
        username: &str,
    ) -> Result<Vec<(AccountId, Vec<u8>, bool)>> {
        let connection = self.connection.lock().map_err(|_| GasAppError::Storage)?;

        let mut statement = connection
            .prepare_cached(
                "
                SELECT c.account_id, c.identity_key,
                       (v.account_id IS NOT NULL OR c.confirmed_by_link = 1
                        OR c.confirmed_by_kt = 1)
                FROM known_contacts AS c
                LEFT JOIN verified_contacts AS v ON v.account_id = c.account_id
                WHERE c.username = ? AND c.replaced_at IS NULL
                ",
            )
            .map_err(storage_error)?;

        let rows = statement
            .query_map(params![username], |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, bool>(2)?,
                ))
            })
            .map_err(storage_error)?;

        let mut out = Vec::new();

        for row in rows {
            let (account, identity, verified) = row.map_err(storage_error)?;
            out.push((
                AccountId::from_uuid(uuid_from_slice(&account)?),
                identity,
                verified,
            ));
        }

        Ok(out)
    }

    /// Возвращает запись контакта в действие: сервер снова называет её ключ.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — запись не удалась.
    pub fn restore_contact(&self, account: &AccountId) -> Result<()> {
        let connection = self.connection.lock().map_err(|_| GasAppError::Storage)?;

        connection
            .execute(
                "UPDATE known_contacts SET replaced_at = NULL WHERE account_id = ?",
                params![account.as_bytes()],
            )
            .map_err(storage_error)?;

        Ok(())
    }

    /// 🔐 Оставляет за именем одну запись — `keep`, остальные помечает заменёнными.
    ///
    /// Вызывается только явным решением человека: сверкой ключа
    /// вживую или принятием нового ключа. Возвращает число
    /// заменённых записей.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — запись не удалась.
    pub fn replace_other_contacts(
        &self,
        username: &str,
        keep: &AccountId,
        now: Timestamp,
    ) -> Result<usize> {
        let connection = self.connection.lock().map_err(|_| GasAppError::Storage)?;

        connection
            .execute(
                "
                UPDATE known_contacts SET replaced_at = ?
                WHERE username = ? AND account_id != ? AND replaced_at IS NULL
                ",
                params![now.as_millis(), username, keep.as_bytes()],
            )
            .map_err(storage_error)
    }

    /// Возвращает известный identity-ключ контакта.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — чтение не удалось.
    pub fn get_contact_identity(&self, account: &AccountId) -> Result<Option<Vec<u8>>> {
        let connection = self.connection.lock().map_err(|_| GasAppError::Storage)?;

        let mut statement = connection
            .prepare_cached("SELECT identity_key FROM known_contacts WHERE account_id = ?")
            .map_err(storage_error)?;

        let mut rows = statement
            .query_map(params![account.as_bytes()], |row| row.get::<_, Vec<u8>>(0))
            .map_err(storage_error)?;

        rows.next().transpose().map_err(storage_error)
    }

    /// Возвращает identity-ключ контакта, известного под этим именем.
    ///
    /// # Зачем искать по имени, а не по счёту
    ///
    /// 🔐 Счёт контакта выводится из первых шестнадцати байт его
    /// identity-ключа. Поэтому сменившийся ключ даёт **другой счёт**:
    /// перезаписать чужую строку он не может, но и на прежнюю
    /// не попадает. Искать смену по счёту бесполезно — её там
    /// не видно никогда.
    ///
    /// Видно её по имени. Имя выбирает сам контакт, оно не выводится
    /// из ключа, и «то же имя при другом ключе» — это и есть смена
    /// ключа, как её наблюдает получатель.
    ///
    /// ⚠️ Имя — подсказка, а не удостоверение: занять освободившееся
    /// имя может кто угодно. Поэтому совпадение имени здесь только
    /// **повод предупредить**, а не основание доверять или отказывать.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — чтение не удалось.
    pub fn contact_identity_by_username(&self, username: &str) -> Result<Option<Vec<u8>>> {
        let connection = self.connection.lock().map_err(|_| GasAppError::Storage)?;

        let mut statement = connection
            .prepare_cached("SELECT identity_key FROM known_contacts WHERE username = ?")
            .map_err(storage_error)?;

        let mut rows = statement
            .query_map(params![username], |row| row.get::<_, Vec<u8>>(0))
            .map_err(storage_error)?;

        rows.next().transpose().map_err(storage_error)
    }

    /// Отмечает контакт как верифицированный или снимает отметку.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — запись не удалась.
    pub fn set_contact_verified(
        &self,
        account: &AccountId,
        verified: bool,
        now: Timestamp,
    ) -> Result<()> {
        let connection = self.connection.lock().map_err(|_| GasAppError::Storage)?;

        if verified {
            // Таблица хранит только факт верификации: время сверки живёт
            // в журнале безопасности, где его нельзя подправить.
            let _ = now;

            connection
                .execute(
                    "INSERT OR REPLACE INTO verified_contacts (account_id) VALUES (?)",
                    params![account.as_bytes()],
                )
                .map_err(storage_error)?;
        } else {
            connection
                .execute(
                    "DELETE FROM verified_contacts WHERE account_id = ?",
                    params![account.as_bytes()],
                )
                .map_err(storage_error)?;
        }

        Ok(())
    }

    /// Верифицирован ли контакт.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — чтение не удалось.
    pub fn is_contact_verified(&self, account: &AccountId) -> Result<bool> {
        let connection = self.connection.lock().map_err(|_| GasAppError::Storage)?;

        let count: i64 = connection
            .query_row(
                "SELECT COUNT(*) FROM verified_contacts WHERE account_id = ?",
                params![account.as_bytes()],
                |row| row.get(0),
            )
            .map_err(storage_error)?;

        Ok(count > 0)
    }

    // --- Chat repository ---

    /// Обновляет состояние чата после активности.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — запись не удалась.
    pub fn touch_chat(
        &self,
        chat_id: &ChatId,
        last_message: Option<&MessageId>,
        now: Timestamp,
    ) -> Result<()> {
        let connection = self.connection.lock().map_err(|_| GasAppError::Storage)?;

        connection
            .execute(
                "
            INSERT INTO chat_states (chat_id, last_message_id, last_activity)
            VALUES (?, ?, ?)
            ON CONFLICT(chat_id) DO UPDATE SET
                last_message_id = excluded.last_message_id,
                last_activity   = excluded.last_activity
            ",
                params![
                    chat_id.as_bytes(),
                    last_message.map(gasapp_types::MessageId::as_bytes),
                    now.as_millis(),
                ],
            )
            .map_err(storage_error)?;

        Ok(())
    }

    /// Устанавливает таймер исчезающих сообщений для чата.
    ///
    /// `None` выключает исчезновение.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — запись не удалась.
    pub fn set_disappearing_timer(&self, chat_id: &ChatId, seconds: Option<u32>) -> Result<()> {
        let connection = self.connection.lock().map_err(|_| GasAppError::Storage)?;

        connection
            .execute(
                "
            INSERT INTO chat_states (chat_id, disappearing_timer)
            VALUES (?, ?)
            ON CONFLICT(chat_id) DO UPDATE SET
                disappearing_timer = excluded.disappearing_timer
            ",
                // Явное значение чата — и «выключено» (0): оно сильнее общего
                // таймера из настроек. NULL — «как в настройках».
                params![chat_id.as_bytes(), seconds.unwrap_or(0)],
            )
            .map_err(storage_error)?;

        Ok(())
    }

    /// Входящие чата прочитаны (чат открыт): счётчик непрочитанных — ноль.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — запись не удалась.
    pub fn mark_chat_read(&self, chat_id: &ChatId, now: Timestamp) -> Result<usize> {
        let connection = self.connection.lock().map_err(|_| GasAppError::Storage)?;
        connection
            .execute(
                "UPDATE messages SET status = 3, updated_at = ?
                  WHERE chat_id = ? AND sender_id = chat_id AND status != 3",
                params![now.as_millis(), chat_id.as_bytes()],
            )
            .map_err(storage_error)
    }

    /// Непрочитанные входящие по чатам — одним запросом для списка чатов.
    ///
    /// ⚠️ Условие — слово в слово как у индекса `messages_unread`: иначе
    /// `SQLite` его не возьмёт и снова переберёт всю переписку.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — чтение не удалось.
    pub fn unread_counts(&self) -> Result<Vec<(ChatId, u32)>> {
        let connection = self.connection.lock().map_err(|_| GasAppError::Storage)?;
        let mut statement = connection
            .prepare_cached(
                "SELECT chat_id, COUNT(*) FROM messages
                  WHERE sender_id = chat_id AND status != 3
                  GROUP BY chat_id",
            )
            .map_err(storage_error)?;
        let rows = statement
            .query_map([], |row| {
                Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, i64>(1)?))
            })
            .map_err(storage_error)?;
        let mut counts = Vec::new();
        for row in rows {
            let (chat, count) = row.map_err(storage_error)?;
            counts.push((
                ChatId::from_uuid(uuid_from_slice(&chat)?),
                u32::try_from(count).unwrap_or(u32::MAX),
            ));
        }
        Ok(counts)
    }

    /// Обработан ли уже конверт с этим идентификатором сервера.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — чтение не удалось.
    pub fn envelope_processed(&self, envelope_id: &str) -> Result<bool> {
        let connection = self.connection.lock().map_err(|_| GasAppError::Storage)?;
        connection
            .query_row(
                "SELECT 1 FROM processed_envelopes WHERE envelope_id = ?",
                params![envelope_id],
                |_| Ok(()),
            )
            .optional()
            .map(|found| found.is_some())
            .map_err(storage_error)
    }

    /// Отмечает конверт обработанным; отметки старше двух недель стираются
    /// (сервер столько конверт не держит).
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — запись не удалась.
    pub fn mark_envelope_processed(&self, envelope_id: &str, now: Timestamp) -> Result<()> {
        const KEEP_MILLIS: i64 = 14 * 24 * 60 * 60 * 1000;
        let connection = self.connection.lock().map_err(|_| GasAppError::Storage)?;
        connection
            .execute(
                "INSERT OR IGNORE INTO processed_envelopes (envelope_id, processed_at) VALUES (?, ?)",
                params![envelope_id, now.as_millis()],
            )
            .map_err(storage_error)?;
        connection
            .execute(
                "DELETE FROM processed_envelopes WHERE processed_at < ?",
                params![now.as_millis().saturating_sub(KEEP_MILLIS)],
            )
            .map_err(storage_error)?;
        Ok(())
    }

    /// Чат снова следует общему таймеру из настроек
    /// ([`DEFAULT_DISAPPEARING_SETTING`]).
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — запись не удалась.
    pub fn follow_default_disappearing_timer(&self, chat_id: &ChatId) -> Result<()> {
        let connection = self.connection.lock().map_err(|_| GasAppError::Storage)?;
        connection
            .execute(
                "UPDATE chat_states SET disappearing_timer = NULL WHERE chat_id = ?",
                params![chat_id.as_bytes()],
            )
            .map_err(storage_error)?;
        Ok(())
    }

    /// Таймер, заданный в самом чате: `None` — чат следует общему таймеру,
    /// `Some(None)` — в чате выключено, `Some(Some(s))` — свой срок.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — чтение не удалось.
    pub fn explicit_disappearing_timer(&self, chat_id: &ChatId) -> Result<Option<Option<u32>>> {
        let connection = self.connection.lock().map_err(|_| GasAppError::Storage)?;
        let mut statement = connection
            .prepare_cached("SELECT disappearing_timer FROM chat_states WHERE chat_id = ?")
            .map_err(storage_error)?;
        let mut rows = statement
            .query_map(params![chat_id.as_bytes()], |row| {
                row.get::<_, Option<u32>>(0)
            })
            .map_err(storage_error)?;
        Ok(rows
            .next()
            .transpose()
            .map_err(storage_error)?
            .flatten()
            .map(|seconds| (seconds > 0).then_some(seconds)))
    }

    /// Чаты со своим таймером: срок в секундах, 0 — свой «выключено».
    /// Чаты без строки здесь следуют общему таймеру
    /// ([`Storage::default_disappearing_timer`]). Одним запросом — для
    /// значка таймера в списке чатов.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — чтение не удалось.
    pub fn explicit_disappearing_timers(&self) -> Result<Vec<(ChatId, u32)>> {
        let connection = self.connection.lock().map_err(|_| GasAppError::Storage)?;
        let mut statement = connection
            .prepare_cached(
                "SELECT chat_id, disappearing_timer FROM chat_states
                 WHERE disappearing_timer IS NOT NULL",
            )
            .map_err(storage_error)?;
        let rows = statement
            .query_map([], |row| {
                Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, u32>(1)?))
            })
            .map_err(storage_error)?;
        let mut timers = Vec::new();
        for row in rows {
            let (chat, seconds) = row.map_err(storage_error)?;
            timers.push((ChatId::from_uuid(uuid_from_slice(&chat)?), seconds));
        }
        Ok(timers)
    }

    /// Ближайший срок исчезновения среди сообщений; `None` — исчезающих нет.
    /// По частичному индексу `expires_at` — дёшево.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — чтение не удалось.
    pub fn next_expiry(&self) -> Result<Option<Timestamp>> {
        let connection = self.connection.lock().map_err(|_| GasAppError::Storage)?;
        let next: Option<i64> = connection
            .query_row(
                "SELECT MIN(expires_at) FROM messages WHERE expires_at IS NOT NULL",
                [],
                |row| row.get(0),
            )
            .map_err(storage_error)?;
        Ok(next.map(Timestamp::from_millis))
    }

    /// Общий таймер исчезающих сообщений из настроек: `None` — выключен.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — чтение не удалось.
    pub fn default_disappearing_timer(&self) -> Result<Option<u32>> {
        let seconds = self.setting_int(DEFAULT_DISAPPEARING_SETTING, 0)?;
        Ok(u32::try_from(seconds).ok().filter(|seconds| *seconds > 0))
    }

    /// Возвращает таймер исчезающих сообщений, если он задан.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — чтение не удалось.
    pub fn get_disappearing_timer(&self, chat_id: &ChatId) -> Result<Option<u32>> {
        // Действующий таймер: свой у чата, иначе — общий из настроек.
        match self.explicit_disappearing_timer(chat_id)? {
            Some(explicit) => Ok(explicit),
            None => self.default_disappearing_timer(),
        }
    }

    // --- Attachment repository ---

    /// Сохраняет описание вложения.
    ///
    /// Сам файл лежит **на сервере** в зашифрованном виде; здесь —
    /// описание, по которому его можно получить и расшифровать.
    ///
    /// 🔐 Описание содержит ключ файла, поэтому живёт в той же
    /// зашифрованной базе, что и переписка. Хранить его отдельно
    /// значило бы завести второе место, где ключи можно потерять
    /// или забыть стереть.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — запись не удалась.
    pub fn save_attachment(&self, attachment: &StoredAttachment) -> Result<()> {
        let connection = self.connection.lock().map_err(|_| GasAppError::Storage)?;

        connection
            .execute(
                "
            INSERT INTO attachments
                (message_id, attachment_type, description, size, created_at, descriptor)
            VALUES (?, ?, ?, ?, ?, ?)
            ",
                params![
                    attachment.message_id.as_bytes(),
                    i64::from(attachment.attachment_type),
                    attachment.description.as_deref(),
                    attachment.size,
                    attachment.created_at.as_millis(),
                    attachment.descriptor.as_deref(),
                ],
            )
            .map_err(storage_error)?;

        Ok(())
    }

    /// Возвращает вложения сообщения.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — чтение не удалось.
    pub fn load_attachments(&self, message_id: &MessageId) -> Result<Vec<StoredAttachment>> {
        let connection = self.connection.lock().map_err(|_| GasAppError::Storage)?;

        let mut statement = connection
            .prepare_cached(
                "
            SELECT message_id, attachment_type, description, size, created_at,
                   descriptor
            FROM attachments
            WHERE message_id = ?
            ORDER BY id ASC
            ",
            )
            .map_err(storage_error)?;

        let rows = statement
            .query_map(params![message_id.as_bytes()], |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, Option<Vec<u8>>>(5)?,
                ))
            })
            .map_err(storage_error)?;

        let mut attachments = Vec::new();
        for row in rows {
            let (id, kind, description, size, created, descriptor) = row.map_err(storage_error)?;

            attachments.push(StoredAttachment {
                message_id: MessageId::from_uuid(uuid_from_slice(&id)?),
                attachment_type: u8::try_from(kind).unwrap_or(0),
                description,
                size,
                created_at: Timestamp::from_millis(created),
                descriptor,
            });
        }

        Ok(attachments)
    }

    /// Описания вложений всех сообщений чата — одним запросом, в порядке
    /// вложений внутри сообщения. Строки без описания (до схемы 4) не
    /// отдаются.
    ///
    /// `since` — время самого старого сообщения на экране: у прежних читать
    /// незачем. Прежде на каждое новое сообщение перечитывалось описание вложений
    /// всей переписки, и длинный чат открывался и обновлялся тем дольше, чем
    /// он длиннее. `CROSS JOIN` — порядок обхода: сначала сообщения окна (по
    /// индексу), потом вложения к ним; сам `SQLite` мог начать с другой таблицы.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — чтение не удалось.
    pub fn attachment_descriptors_in_chat(
        &self,
        chat_id: &ChatId,
        since: Timestamp,
    ) -> Result<Vec<(MessageId, Vec<u8>)>> {
        let connection = self.connection.lock().map_err(|_| GasAppError::Storage)?;
        let mut statement = connection
            .prepare_cached(
                "SELECT a.message_id, a.descriptor FROM messages m
                  CROSS JOIN attachments a ON a.message_id = m.message_id
                  WHERE m.chat_id = ? AND m.timestamp >= ? AND a.descriptor IS NOT NULL
                  ORDER BY a.id ASC",
            )
            .map_err(storage_error)?;
        let rows = statement
            .query_map(params![chat_id.as_bytes(), since.as_millis()], |row| {
                Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
            })
            .map_err(storage_error)?;
        let mut found = Vec::new();
        for row in rows {
            let (id, descriptor) = row.map_err(storage_error)?;
            found.push((MessageId::from_uuid(uuid_from_slice(&id)?), descriptor));
        }
        Ok(found)
    }

    /// Готово ли хранилище к работе.
    #[must_use]
    pub fn is_initialized(&self) -> bool {
        self.initialized.read().is_ok_and(|flag| *flag)
    }
}

/// Разбирает UUID из байт, хранящихся в базе.
///
/// Битые байты в собственной базе — признак повреждения, а не сценарий
/// работы: возвращается ошибка, а не паника.
fn uuid_from_slice(bytes: &[u8]) -> Result<uuid::Uuid> {
    uuid::Uuid::from_slice(bytes).map_err(|_| GasAppError::Storage)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Опознаваемая строка, которую тесты ищут в сыром файле базы.
    const CANARY: &str = "ATTACK-AT-DAWN-CANARY";

    fn test_key() -> [u8; SQLCIPHER_KEY_SIZE] {
        [0x5Au8; SQLCIPHER_KEY_SIZE]
    }

    fn now() -> Timestamp {
        Timestamp::from_millis(1_760_000_000_000)
    }

    /// Открывает базу во временном каталоге и возвращает её вместе с путём.
    fn open_temp(key: &[u8; SQLCIPHER_KEY_SIZE]) -> (Storage, tempfile::TempDir, String) {
        let dir = tempfile::tempdir().expect("временный каталог");
        let path = dir.path().join("gasapp.db").to_string_lossy().into_owned();
        let storage = Storage::new(&path, key).expect("база открывается");

        (storage, dir, path)
    }

    #[test]
    fn storage_opens_and_reports_initialized() {
        let (storage, _dir, _path) = open_temp(&test_key());

        assert!(storage.is_initialized());
    }

    #[test]
    fn account_id_round_trips() {
        let (storage, _dir, _path) = open_temp(&test_key());
        assert!(storage.get_account_id().unwrap().is_none());

        let account = AccountId::generate();
        storage.set_account_id(&account, now()).unwrap();
        assert_eq!(storage.get_account_id().unwrap(), Some(account));

        // Повторная запись заменяет значение, а не добавляет вторую строку.
        let replacement = AccountId::generate();
        storage.set_account_id(&replacement, now()).unwrap();
        assert_eq!(storage.get_account_id().unwrap(), Some(replacement));
    }

    /// Сессии перечисляются свежими первыми.
    ///
    /// Перебор входящих идёт по этому списку: сессия, которой нет
    /// в списке, не расшифрует ни одного сообщения.
    #[test]
    fn session_chats_are_listed_newest_first() {
        let (storage, _dir, _path) = open_temp(&test_key());
        let older = ChatId::generate();
        let newer = ChatId::generate();

        storage
            .save_session(
                &older,
                &SessionState::from_serialized(Secret::new(vec![1])),
                now(),
            )
            .unwrap();
        storage
            .save_session(
                &newer,
                &SessionState::from_serialized(Secret::new(vec![2])),
                Timestamp::from_millis(now().as_millis() + 1),
            )
            .unwrap();

        assert_eq!(storage.session_chat_ids(10).unwrap(), vec![newer, older]);
        assert_eq!(storage.session_chat_ids(1).unwrap(), vec![newer]);
    }

    #[test]
    fn session_state_round_trips() {
        let (storage, _dir, _path) = open_temp(&test_key());
        let chat = ChatId::generate();
        assert!(storage.load_session(&chat).unwrap().is_none());

        let state = SessionState::from_serialized(Secret::new(CANARY.as_bytes().to_vec()));
        storage.save_session(&chat, &state, now()).unwrap();

        let loaded = storage.load_session(&chat).unwrap().expect("сессия есть");
        assert_eq!(loaded.serialized().expose_secret(), CANARY.as_bytes());
    }

    /// Данные переживают закрытие и повторное открытие базы.
    ///
    /// Проверяет, что ключ и параметры шифра совпадают между сессиями:
    /// при неверном порядке PRAGMA база открывается, но читается уже иначе.
    #[test]
    fn data_survives_reopen_with_same_key() {
        let key = test_key();
        let (storage, _dir, path) = open_temp(&key);
        let account = AccountId::generate();
        storage.set_account_id(&account, now()).unwrap();
        drop(storage);

        let reopened = Storage::new(&path, &key).expect("та же база с тем же ключом");

        assert_eq!(reopened.get_account_id().unwrap(), Some(account));
    }

    /// С неверным ключом база не открывается.
    ///
    /// Это и есть проверка того, что файл действительно зашифрован: без неё
    /// «шифрование» могло бы молча не применяться (ровно так и было, пока
    /// `PRAGMA key` шёл после параметров шифра).
    #[test]
    fn wrong_key_is_rejected() {
        let (storage, _dir, path) = open_temp(&test_key());
        storage
            .set_account_id(&AccountId::generate(), now())
            .unwrap();
        drop(storage);

        let mut wrong = test_key();
        wrong[0] ^= 0xFF;

        assert!(matches!(
            Storage::new(&path, &wrong),
            Err(GasAppError::Crypto)
        ));
    }

    /// Смена ключа сохраняет данные и делает старый ключ негодным.
    ///
    /// 🔐 Обе половины обязательны. Без первой обновление приложения
    /// стирало бы переписку; без второй `PRAGMA rekey` мог бы молча
    /// ничего не сделать — а база осталась бы под ключом, выведенным
    /// из одного PIN, то есть перебираемым по снятому файлу (P-5,
    /// раздел 23.6).
    #[test]
    fn rekey_keeps_data_and_retires_the_old_key() {
        let old_key = test_key();
        let (storage, _dir, path) = open_temp(&old_key);

        let account = AccountId::generate();
        storage.set_account_id(&account, now()).unwrap();

        let mut new_key = test_key();
        new_key[0] ^= 0xA5;

        storage.rekey(&new_key).unwrap();
        drop(storage);

        // Новый ключ открывает базу, и данные на месте.
        let reopened = Storage::new(&path, &new_key).expect("база под новым ключом");
        assert_eq!(reopened.get_account_id().unwrap(), Some(account));
        drop(reopened);

        // Старый — больше нет.
        assert!(
            matches!(Storage::new(&path, &old_key), Err(GasAppError::Crypto)),
            "старый ключ всё ещё открывает базу: смена ключа не состоялась"
        );
    }

    /// Ключ неверной длины отвергается до того, как тронет файл.
    ///
    /// Молчаливое дополнение или обрезка дали бы базу под ключом,
    /// который вызывающая сторона не считает своим.
    #[test]
    fn rekey_rejects_a_key_of_wrong_length() {
        let key = test_key();
        let (storage, _dir, path) = open_temp(&key);

        for length in [0usize, 16, 31, 33] {
            assert!(
                storage.rekey(&vec![0u8; length]).is_err(),
                "ключ длиной {length} принят"
            );
        }

        drop(storage);

        // Файл не пострадал: прежний ключ по-прежнему открывает базу.
        assert!(Storage::new(&path, &key).is_ok());
    }

    /// 🧪 Задача M3: сырой файл базы не содержит распознаваемых строк.
    #[test]
    fn database_file_contains_no_plaintext() {
        let (storage, _dir, path) = open_temp(&test_key());
        let chat = ChatId::generate();

        storage
            .save_session(
                &chat,
                &SessionState::from_serialized(Secret::new(CANARY.as_bytes().to_vec())),
                now(),
            )
            .unwrap();
        storage
            .log_security_event("identity_key_changed", Some(CANARY), now())
            .unwrap();
        // Закрываем базу, чтобы WAL сбросился в основной файл.
        drop(storage);

        for candidate in [&path, &format!("{path}-wal")] {
            let Ok(raw) = std::fs::read(candidate) else {
                continue;
            };

            assert!(
                !raw.windows(CANARY.len()).any(|w| w == CANARY.as_bytes()),
                "открытый текст найден в {candidate}"
            );
            // Заголовок «SQLite format 3» есть у незашифрованной базы и
            // отсутствует у зашифрованной SQLCipher.
            assert!(
                !raw.starts_with(b"SQLite format 3"),
                "{candidate} не зашифрован"
            );
        }
    }

    /// 🔐 После правки журнал WAL пуст: прежнего текста в нём нет.
    ///
    /// Кадр со страницей исходного текста лежал в `-wal` до автоматической
    /// контрольной точки — то есть правка, сделанная, чтобы убрать
    /// написанное, оставляла его на диске.
    #[test]
    fn editing_a_message_leaves_no_wal_frames() {
        let (storage, _dir, path) = open_temp(&test_key());
        let chat = ChatId::generate();
        let stored = StoredMessage {
            id: MessageId::generate(),
            chat_id: chat,
            sender_id: AccountId::generate(),
            timestamp: now(),
            content: Ciphertext::new(b"first version".to_vec()),
            status: MessageStatus::Delivered,
            message_type: 0,
            expires_at: None,
        };

        storage.save_message(&stored).unwrap();
        let wal = format!("{path}-wal");
        assert!(
            std::fs::metadata(&wal).map_or(0, |meta| meta.len()) > 0,
            "заготовка теста: запись не прошла через журнал"
        );

        storage
            .edit_message(&stored.id, "second version", now())
            .unwrap();

        assert_eq!(
            std::fs::metadata(&wal).map_or(0, |meta| meta.len()),
            0,
            "после правки в журнале остались кадры — с ними и прежний текст"
        );
    }

    /// Журнал безопасности пишется и не теряет события.
    #[test]
    fn security_log_accepts_events() {
        let (storage, _dir, _path) = open_temp(&test_key());

        storage
            .log_security_event("session_reset", None, now())
            .unwrap();
        storage
            .log_security_event("identity_key_changed", Some("device 2"), now())
            .unwrap();

        let connection = storage.connection.lock().unwrap();
        let count: i64 = connection
            .query_row("SELECT COUNT(*) FROM security_log", [], |row| row.get(0))
            .unwrap();

        assert_eq!(count, 2);
    }

    /// 🔐 Задача M3: запись журнала безопасности нельзя изменить.
    ///
    /// Журнал фиксирует смену identity-ключа и сброс сессии — события,
    /// по которым пользователь судит, что произошло с перепиской.
    /// Возможность подправить запись превратила бы журнал из свидетельства
    /// в набор произвольных строк.
    #[test]
    fn security_log_rejects_updates() {
        let (storage, _dir, _path) = open_temp(&test_key());
        storage
            .log_security_event("identity_key_changed", Some("device 2"), now())
            .unwrap();

        let connection = storage.connection.lock().unwrap();
        let result = connection.execute(
            "UPDATE security_log SET event_type = 'nothing_happened'",
            [],
        );

        assert!(result.is_err(), "журнал допустил изменение записи");

        // Запись осталась прежней: триггер откатил операцию целиком.
        let event: String = connection
            .query_row("SELECT event_type FROM security_log", [], |row| row.get(0))
            .unwrap();

        assert_eq!(event, "identity_key_changed");
    }

    /// 🔐 Задача M3: запись журнала безопасности нельзя удалить.
    ///
    /// Иначе атакующий, получивший доступ к устройству, заметал бы следы.
    #[test]
    fn security_log_rejects_deletes() {
        let (storage, _dir, _path) = open_temp(&test_key());
        storage
            .log_security_event("session_reset", None, now())
            .unwrap();

        let connection = storage.connection.lock().unwrap();

        assert!(
            connection.execute("DELETE FROM security_log", []).is_err(),
            "журнал допустил удаление записи"
        );

        let count: i64 = connection
            .query_row("SELECT COUNT(*) FROM security_log", [], |row| row.get(0))
            .unwrap();

        assert_eq!(count, 1, "запись исчезла из журнала");
    }

    /// Триггеры переживают повторное открытие базы.
    ///
    /// `CREATE TRIGGER IF NOT EXISTS` не должен молча пропасть при
    /// открытии уже существующего файла.
    #[test]
    fn security_log_triggers_survive_reopen() {
        let key = test_key();
        let (storage, _dir, path) = open_temp(&key);
        storage
            .log_security_event("session_reset", None, now())
            .unwrap();
        drop(storage);

        let reopened = Storage::new(&path, &key).unwrap();
        let connection = reopened.connection.lock().unwrap();

        assert!(connection.execute("DELETE FROM security_log", []).is_err());
    }

    /// Сообщение переживает сохранение и загрузку.
    #[test]
    fn message_round_trips() {
        let (storage, _dir, _path) = open_temp(&test_key());
        let chat = ChatId::generate();
        let message = StoredMessage {
            id: MessageId::generate(),
            chat_id: chat,
            sender_id: AccountId::generate(),
            timestamp: now(),
            content: Ciphertext::new(b"encrypted blob".to_vec()),
            status: MessageStatus::Sent,
            message_type: 0,
            expires_at: None,
        };

        storage.save_message(&message).unwrap();
        let loaded = storage.load_messages(&chat, 10).unwrap();

        assert_eq!(loaded.len(), 1);
        let first = loaded.first().unwrap();
        assert_eq!(first.id, message.id);
        assert_eq!(first.content.as_bytes(), b"encrypted blob");
        assert_eq!(first.status, MessageStatus::Sent);
    }

    /// Сообщения возвращаются в хронологическом порядке.
    #[test]
    fn messages_are_ordered_by_time() {
        let (storage, _dir, _path) = open_temp(&test_key());
        let chat = ChatId::generate();
        let sender = AccountId::generate();

        for offset in [3_i64, 1, 2] {
            storage
                .save_message(&StoredMessage {
                    id: MessageId::generate(),
                    chat_id: chat,
                    sender_id: sender,
                    timestamp: Timestamp::from_millis(now().as_millis() + offset),
                    content: Ciphertext::new(vec![u8::try_from(offset).unwrap_or(0)]),
                    status: MessageStatus::Sent,
                    message_type: 0,
                    expires_at: None,
                })
                .unwrap();
        }

        let loaded = storage.load_messages(&chat, 10).unwrap();
        let order: Vec<u8> = loaded
            .iter()
            .filter_map(|m| m.content.as_bytes().first().copied())
            .collect();

        assert_eq!(order, vec![1, 2, 3]);
    }

    /// Выборка ограничивается `limit`.
    #[test]
    fn message_limit_is_respected() {
        let (storage, _dir, _path) = open_temp(&test_key());
        let chat = ChatId::generate();

        for index in 0..5_i64 {
            storage
                .save_message(&StoredMessage {
                    id: MessageId::generate(),
                    chat_id: chat,
                    sender_id: AccountId::generate(),
                    timestamp: Timestamp::from_millis(now().as_millis() + index),
                    content: Ciphertext::new(vec![0]),
                    status: MessageStatus::Pending,
                    message_type: 0,
                    expires_at: None,
                })
                .unwrap();
        }

        assert_eq!(storage.load_messages(&chat, 2).unwrap().len(), 2);
    }

    /// Лимит оставляет **последние** сообщения, по-прежнему по порядку.
    ///
    /// Прежде оставлялись первые: в чате длиннее окна экрана новые
    /// сообщения не показывались, а превью списка чатов было самым
    /// старым сообщением.
    #[test]
    fn the_limit_keeps_the_newest_messages_in_order() {
        let (storage, _dir, _path) = open_temp(&test_key());
        let chat = ChatId::generate();
        let base = now().as_millis();

        for index in 0..5_i64 {
            storage
                .save_message(&StoredMessage {
                    id: MessageId::generate(),
                    chat_id: chat,
                    sender_id: AccountId::generate(),
                    timestamp: Timestamp::from_millis(base + index),
                    content: Ciphertext::new(vec![u8::try_from(index).unwrap()]),
                    status: MessageStatus::Pending,
                    message_type: 0,
                    expires_at: None,
                })
                .unwrap();
        }

        let last_two: Vec<u8> = storage
            .load_messages(&chat, 2)
            .unwrap()
            .iter()
            .map(|message| message.content.as_bytes()[0])
            .collect();
        assert_eq!(last_two, [3, 4], "лимит отрезал новые сообщения");

        let newest = storage.load_messages(&chat, 1).unwrap();
        assert_eq!(
            newest[0].content.as_bytes()[0],
            4,
            "превью — не последнее сообщение"
        );
    }

    /// Сообщения других чатов не попадают в выборку.
    #[test]
    fn messages_are_scoped_to_their_chat() {
        let (storage, _dir, _path) = open_temp(&test_key());
        let ours = ChatId::generate();
        let theirs = ChatId::generate();

        for chat in [ours, theirs] {
            storage
                .save_message(&StoredMessage {
                    id: MessageId::generate(),
                    chat_id: chat,
                    sender_id: AccountId::generate(),
                    timestamp: now(),
                    content: Ciphertext::new(vec![1]),
                    status: MessageStatus::Sent,
                    message_type: 0,
                    expires_at: None,
                })
                .unwrap();
        }

        assert_eq!(storage.load_messages(&ours, 10).unwrap().len(), 1);
    }

    /// Статус сообщения обновляется и переживает перезагрузку.
    #[test]
    fn message_status_updates() {
        let (storage, _dir, _path) = open_temp(&test_key());
        let chat = ChatId::generate();
        let id = MessageId::generate();

        storage
            .save_message(&StoredMessage {
                id,
                chat_id: chat,
                sender_id: AccountId::generate(),
                timestamp: now(),
                content: Ciphertext::new(vec![1]),
                status: MessageStatus::Pending,
                message_type: 0,
                expires_at: None,
            })
            .unwrap();

        storage
            .set_message_status(&id, MessageStatus::Delivered, now())
            .unwrap();

        let loaded = storage.load_messages(&chat, 1).unwrap();
        assert_eq!(
            loaded.first().map(|m| m.status),
            Some(MessageStatus::Delivered)
        );
    }

    /// Застрявшее «отправляется» старше порога — «не отправлено»; входящие
    /// и свежие не трогаются; убрать можно только своё неотправленное.
    #[test]
    fn stale_sends_fail_and_only_failed_ones_are_discarded() {
        let (storage, _dir, _path) = open_temp(&test_key());
        let chat = ChatId::generate();
        let save = |id: MessageId, sender: AccountId, at: i64| {
            storage
                .save_message(&StoredMessage {
                    id,
                    chat_id: chat,
                    sender_id: sender,
                    timestamp: Timestamp::from_millis(at),
                    content: Ciphertext::new(vec![1]),
                    status: MessageStatus::Pending,
                    message_type: 0,
                    expires_at: None,
                })
                .unwrap();
        };
        let (old, fresh, incoming) = (
            MessageId::generate(),
            MessageId::generate(),
            MessageId::generate(),
        );
        save(old, AccountId::generate(), 1_000);
        save(fresh, AccountId::generate(), 9_000);
        save(incoming, AccountId::from_uuid(*chat.as_uuid()), 1_000);
        // Загруженное вложение ждёт сети столько же, сколько текст; без
        // описания отправлять нечего — «не отправлено» раньше.
        let attach = |descriptor: Option<Vec<u8>>| {
            let id = MessageId::generate();
            save(id, AccountId::generate(), 4_000);
            storage
                .save_attachment(&StoredAttachment {
                    message_id: id,
                    attachment_type: 1,
                    description: None,
                    size: 1,
                    created_at: now(),
                    descriptor,
                })
                .unwrap();
            id
        };
        let (uploaded, hollow) = (attach(Some(vec![1])), attach(None));
        assert_eq!(
            storage
                .fail_stale_sends(
                    Timestamp::from_millis(5_000),
                    Timestamp::from_millis(500),
                    Timestamp::from_millis(10_000)
                )
                .unwrap(),
            1
        );
        assert!(storage.discard_failed_message(&hollow, now()).unwrap());
        let queue = storage.queued_outgoing(10).unwrap();
        assert!(queue
            .iter()
            .any(|message| message.id == uploaded && message.descriptors == [vec![1]]));
        storage.delete_message(&uploaded, now()).unwrap();

        assert_eq!(
            storage
                .fail_stale_sends(
                    Timestamp::from_millis(5_000),
                    Timestamp::from_millis(5_000),
                    Timestamp::from_millis(10_000)
                )
                .unwrap(),
            1
        );
        assert!(!storage.discard_failed_message(&fresh, now()).unwrap());
        assert!(!storage.discard_failed_message(&incoming, now()).unwrap());
        assert!(storage.discard_failed_message(&old, now()).unwrap());
        assert_eq!(storage.load_messages(&chat, 10).unwrap().len(), 2);
    }

    /// Удалённое сообщение больше не возвращается.
    #[test]
    fn deleted_message_disappears() {
        let (storage, _dir, _path) = open_temp(&test_key());
        let chat = ChatId::generate();
        let id = MessageId::generate();

        storage
            .save_message(&StoredMessage {
                id,
                chat_id: chat,
                sender_id: AccountId::generate(),
                timestamp: now(),
                content: Ciphertext::new(vec![1]),
                status: MessageStatus::Sent,
                message_type: 0,
                expires_at: None,
            })
            .unwrap();

        storage.delete_message(&id, now()).unwrap();

        assert!(storage.load_messages(&chat, 10).unwrap().is_empty());
    }

    /// Статус разбирается устойчиво к повреждению.
    ///
    /// Неизвестное число трактуется как `Pending`: сообщение будет
    /// отправлено повторно, а не потеряно молча.
    #[test]
    fn unknown_status_falls_back_to_pending() {
        assert_eq!(MessageStatus::from_u8(200), MessageStatus::Pending);
        for status in [
            MessageStatus::Pending,
            MessageStatus::Sent,
            MessageStatus::Delivered,
            MessageStatus::Read,
            MessageStatus::Failed,
        ] {
            assert_eq!(MessageStatus::from_u8(status.as_u8()), status);
        }
    }

    /// Identity-ключ контакта сохраняется и читается.
    #[test]
    fn contact_identity_round_trips() {
        let (storage, _dir, _path) = open_temp(&test_key());
        let account = AccountId::generate();

        assert!(storage.get_contact_identity(&account).unwrap().is_none());

        storage
            .save_contact_identity(&account, &[7u8; 32], None)
            .unwrap();

        assert_eq!(
            storage.get_contact_identity(&account).unwrap(),
            Some(vec![7u8; 32])
        );
    }

    /// 🔐 Смена identity-ключа контакта видна вызывающему коду.
    ///
    /// Хранилище перезаписывает ключ, но прежнее значение доступно до
    /// записи — на этом строится обнаружение смены ключа и запись
    /// события в журнал безопасности.
    #[test]
    fn contact_identity_change_is_observable() {
        let (storage, _dir, _path) = open_temp(&test_key());
        let account = AccountId::generate();

        storage
            .save_contact_identity(&account, &[1u8; 32], None)
            .unwrap();
        let previous = storage.get_contact_identity(&account).unwrap();

        storage
            .save_contact_identity(&account, &[2u8; 32], None)
            .unwrap();
        let current = storage.get_contact_identity(&account).unwrap();

        assert_ne!(previous, current, "смена ключа должна быть различима");
    }

    /// Отметка верификации ставится и снимается.
    #[test]
    fn contact_verification_toggles() {
        let (storage, _dir, _path) = open_temp(&test_key());
        let account = AccountId::generate();

        assert!(!storage.is_contact_verified(&account).unwrap());

        storage.set_contact_verified(&account, true, now()).unwrap();
        assert!(storage.is_contact_verified(&account).unwrap());

        storage
            .set_contact_verified(&account, false, now())
            .unwrap();
        assert!(!storage.is_contact_verified(&account).unwrap());
    }

    /// Состояние чата обновляется без дублирования строк.
    #[test]
    fn chat_state_upserts() {
        let (storage, _dir, _path) = open_temp(&test_key());
        let chat = ChatId::generate();
        let first = MessageId::generate();
        let second = MessageId::generate();

        storage.touch_chat(&chat, Some(&first), now()).unwrap();
        storage.touch_chat(&chat, Some(&second), now()).unwrap();

        let connection = storage.connection.lock().unwrap();
        let rows: i64 = connection
            .query_row("SELECT COUNT(*) FROM chat_states", [], |row| row.get(0))
            .unwrap();

        assert_eq!(rows, 1, "состояние чата продублировалось");
    }

    /// Таймер исчезающих сообщений сохраняется и выключается.
    #[test]
    fn disappearing_timer_round_trips() {
        let (storage, _dir, _path) = open_temp(&test_key());
        let chat = ChatId::generate();

        assert_eq!(storage.get_disappearing_timer(&chat).unwrap(), None);

        storage.set_disappearing_timer(&chat, Some(86_400)).unwrap();
        assert_eq!(storage.get_disappearing_timer(&chat).unwrap(), Some(86_400));

        storage.set_disappearing_timer(&chat, None).unwrap();
        assert_eq!(storage.get_disappearing_timer(&chat).unwrap(), None);
    }

    /// Таймер и активность чата не затирают друг друга.
    ///
    /// Обе операции пишут в одну строку через `ON CONFLICT`, поэтому
    /// важно, что каждая обновляет только свои поля.
    #[test]
    fn chat_timer_and_activity_are_independent() {
        let (storage, _dir, _path) = open_temp(&test_key());
        let chat = ChatId::generate();

        storage.set_disappearing_timer(&chat, Some(3600)).unwrap();
        storage.touch_chat(&chat, None, now()).unwrap();

        assert_eq!(
            storage.get_disappearing_timer(&chat).unwrap(),
            Some(3600),
            "обновление активности стёрло таймер"
        );
    }

    /// Вложения сохраняются и читаются по сообщению.
    ///
    /// Сообщение создаётся первым: у таблицы вложений есть внешний ключ
    /// на `messages`, и вложение без сообщения — противоречивое состояние.
    #[test]
    fn attachments_round_trip() {
        let (storage, _dir, _path) = open_temp(&test_key());
        let message_id = MessageId::generate();

        storage
            .save_message(&StoredMessage {
                id: message_id,
                chat_id: ChatId::generate(),
                sender_id: AccountId::generate(),
                timestamp: now(),
                content: Ciphertext::new(vec![1]),
                status: MessageStatus::Sent,
                message_type: 0,
                expires_at: None,
            })
            .unwrap();

        storage
            .save_attachment(&StoredAttachment {
                message_id,
                attachment_type: 1,
                description: Some("photo.jpg".to_owned()),
                size: 2048,
                created_at: now(),
                descriptor: Some(vec![0x01, 0x02, 0x03]),
            })
            .unwrap();

        let loaded = storage.load_attachments(&message_id).unwrap();

        assert_eq!(loaded.len(), 1);
        let first = loaded.first().unwrap();
        assert_eq!(first.description.as_deref(), Some("photo.jpg"));
        assert_eq!(first.size, 2048);
    }

    /// 🔐 Задача M3: содержимое сообщений не видно в сыром файле базы.
    ///
    /// Дополняет `database_file_contains_no_plaintext`: там проверялись
    /// сессии и чаты, здесь — репозиторий сообщений и вложений.
    #[test]
    fn message_repository_writes_no_plaintext() {
        let (storage, _dir, path) = open_temp(&test_key());
        let message_id = MessageId::generate();

        storage
            .save_message(&StoredMessage {
                id: message_id,
                chat_id: ChatId::generate(),
                sender_id: AccountId::generate(),
                timestamp: now(),
                content: Ciphertext::new(CANARY.as_bytes().to_vec()),
                status: MessageStatus::Sent,
                message_type: 0,
                expires_at: None,
            })
            .unwrap();
        storage
            .save_attachment(&StoredAttachment {
                message_id,
                attachment_type: 0,
                description: Some(CANARY.to_owned()),
                size: 1,
                created_at: now(),
                // 🔐 В описании лежит ключ файла: если незашифрованным
                // окажется оно, вложения читаются вместе с базой.
                descriptor: Some(CANARY.as_bytes().to_vec()),
            })
            .unwrap();
        drop(storage);

        let raw = std::fs::read(&path).expect("файл базы читается");

        assert!(
            !raw.windows(CANARY.len()).any(|w| w == CANARY.as_bytes()),
            "содержимое сообщения найдено в сыром файле базы"
        );
    }

    /// 🧪 Задача M3: новая база доводится миграциями до текущей версии.
    #[test]
    fn fresh_database_is_migrated_to_current_version() {
        let (storage, _dir, _path) = open_temp(&test_key());

        let connection = storage.connection.lock().unwrap();

        assert_eq!(
            Storage::get_schema_version(&connection).unwrap(),
            Storage::SCHEMA_VERSION
        );
    }

    /// 🧪 Задача M3: строка версии ровно одна после повторных открытий.
    ///
    /// Регрессионный тест на засев версии. Пока таблица не ограничивала себя
    /// одной строкой, каждое открытие базы добавляло новую запись, и версия
    /// схемы начинала зависеть от того, какую из них вернёт выборка.
    /// Запросы интерфейса идут по индексам, а не перебором таблицы.
    ///
    /// Проверяется план запроса, а не скорость: без индекса окно
    /// переписки просматривало сообщения всех чатов, а вложения
    /// искались перебором на каждое сообщение.
    #[test]
    fn interface_queries_use_indexes() {
        let key = test_key();
        let (storage, _dir, _path) = open_temp(&key);
        let connection = storage.connection.lock().unwrap();

        let plan = |sql: &str| -> String {
            let mut statement = connection
                .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
                .unwrap();
            let steps: Vec<String> = statement
                .query_map([], |row| row.get::<_, String>(3))
                .unwrap()
                .map(|step| step.unwrap())
                .collect();
            steps.join(" | ")
        };

        let window = plan(
            "SELECT message_id FROM messages WHERE chat_id = x'00'
             ORDER BY timestamp DESC, rowid DESC LIMIT 5",
        );
        assert!(window.contains("messages_by_chat_time"), "{window}");
        assert!(
            !window.contains("TEMP B-TREE"),
            "окно переписки не должно сортироваться отдельно: {window}"
        );

        let attachments = plan("SELECT id FROM attachments WHERE message_id = x'00'");
        assert!(
            attachments.contains("attachments_by_message"),
            "{attachments}"
        );

        let expired = plan(
            "SELECT message_id FROM messages WHERE expires_at IS NOT NULL AND expires_at <= 5",
        );
        assert!(expired.contains("messages_by_expiry"), "{expired}");

        let unread = plan(
            "SELECT chat_id, COUNT(*) FROM messages
              WHERE sender_id = chat_id AND status != 3
              GROUP BY chat_id",
        );
        assert!(unread.contains("messages_unread"), "{unread}");

        let queue = plan(
            "SELECT m.message_id FROM messages AS m
              WHERE m.status = 0 AND m.sender_id != m.chat_id
              ORDER BY m.timestamp, m.created_at LIMIT 64",
        );
        assert!(queue.contains("messages_pending"), "{queue}");
        let stale = plan(
            "UPDATE messages SET status = 4
              WHERE status = 0 AND sender_id != chat_id AND (timestamp < 5 OR timestamp < 9)",
        );
        assert!(stale.contains("messages_pending"), "{stale}");
        let confirmed = plan(
            "UPDATE messages SET status = 3
              WHERE chat_id = x'00' AND sender_id = x'01' AND status IN (1, 2)
                AND timestamp <= 5",
        );
        assert!(confirmed.contains("messages_unconfirmed"), "{confirmed}");
        let read = plan(
            "UPDATE messages SET status = 3
              WHERE chat_id = x'00' AND sender_id = chat_id AND status != 3",
        );
        assert!(read.contains("messages_unread"), "{read}");

        let photos = plan("SELECT chat_id, version FROM profile_photos WHERE length(image) > 0");
        assert!(photos.contains("profile_photos_versions"), "{photos}");

        // Чистки, которые идут с каждым конвертом.
        let processed = plan("DELETE FROM processed_envelopes WHERE processed_at < 5");
        assert!(
            processed.contains("processed_envelopes_by_time"),
            "{processed}"
        );
        let sent = plan(
            "DELETE FROM sent_envelopes
              WHERE sent_at < 9
                AND (sent_at < 5 OR NOT EXISTS (
                        SELECT 1 FROM messages AS m
                         WHERE m.message_id = sent_envelopes.message_id
                           AND m.status IN (0, 1)))",
        );
        assert!(sent.contains("sent_envelopes_by_time"), "{sent}");
        let replies =
            plan("DELETE FROM message_replies WHERE message_id = x'00' OR reply_to = x'00'");
        assert!(replies.contains("message_replies_by_target"), "{replies}");
        assert!(!replies.contains("SCAN"), "{replies}");

        // Непрочитанное в каналах — только записи после прочитанной.
        let channels = plan(
            "SELECT count(*) FROM channels c
              CROSS JOIN channel_posts p
                 ON p.channel_id = c.channel_id AND p.seq > c.last_read_seq
              WHERE c.muted = 0 AND p.deleted = 0",
        );
        assert!(channels.contains("channel_id=? AND seq>?"), "{channels}");

        // Окно сообщений — первым, реакции — к нему, а не наоборот.
        let reactions = plan(
            "SELECT r.emoji FROM messages m
              CROSS JOIN message_reactions r ON r.message_id = m.message_id
              WHERE m.chat_id = x'00' AND m.timestamp >= 5",
        );
        let (messages, others) = (
            reactions.find("messages_by_chat_time"),
            reactions.find("SEARCH r"),
        );
        assert!(
            messages.is_some() && messages < others,
            "реакции ищутся не от окна: {reactions}"
        );
    }

    /// Прочитанное, удалённое и своё непрочитанным не считается — ни сразу,
    /// ни после смены статуса: счёт идёт по индексу, и он обязан следовать
    /// за строками.
    #[test]
    fn unread_counts_follow_the_messages() {
        let key = test_key();
        let (storage, _dir, _path) = open_temp(&key);
        let chat = ChatId::generate();
        let peer = AccountId::from_uuid(*chat.as_uuid());
        let store = |sender_id: AccountId, status: MessageStatus| {
            let id = MessageId::generate();
            storage
                .save_message(&StoredMessage {
                    id,
                    chat_id: chat,
                    sender_id,
                    timestamp: now(),
                    content: Ciphertext::new(b"text".to_vec()),
                    status,
                    message_type: 0,
                    expires_at: None,
                })
                .unwrap();
            id
        };
        let first = store(peer, MessageStatus::Delivered);
        let second = store(peer, MessageStatus::Delivered);
        store(peer, MessageStatus::Read);
        store(AccountId::generate(), MessageStatus::Sent);
        assert_eq!(storage.unread_counts().unwrap(), vec![(chat, 2)]);

        storage
            .set_message_status(&first, MessageStatus::Read, now())
            .unwrap();
        assert_eq!(storage.unread_counts().unwrap(), vec![(chat, 1)]);

        storage.delete_message(&second, now()).unwrap();
        assert!(storage.unread_counts().unwrap().is_empty());
    }

    #[test]
    fn schema_version_row_is_unique_across_reopens() {
        let key = test_key();
        let (storage, _dir, path) = open_temp(&key);
        drop(storage);

        let reopened = Storage::new(&path, &key).unwrap();
        let connection = reopened.connection.lock().unwrap();

        let rows: i32 = connection
            .query_row("SELECT COUNT(*) FROM schema_version", [], |row| row.get(0))
            .unwrap();

        assert_eq!(rows, 1, "версия схемы должна храниться в одной строке");
        assert_eq!(
            Storage::get_schema_version(&connection).unwrap(),
            Storage::SCHEMA_VERSION
        );
    }

    /// 🧪 Задача M3: база, созданная более новой версией, отвергается.
    ///
    /// Downgrade не поддерживается: старый код не знает структуры новых таблиц
    /// и, открыв такую базу, повредил бы её.
    #[test]
    fn database_from_newer_version_is_rejected() {
        let key = test_key();
        let (storage, _dir, path) = open_temp(&key);

        {
            let connection = storage.connection.lock().unwrap();
            Storage::set_schema_version(&connection, Storage::SCHEMA_VERSION + 1).unwrap();
        }
        drop(storage);

        assert!(matches!(
            Storage::new(&path, &key),
            Err(GasAppError::Storage)
        ));
    }

    #[test]
    fn own_keys_survive_reopen() {
        let key = test_key();
        let (storage, _dir, path) = open_temp(&key);

        storage
            .save_own_keys(
                &[0x11; 32],
                &[0x22; 32],
                &[0x33; 64],
                Some("11111111-2222-3333-4444-555555555555"),
                Some("alice"),
                now(),
            )
            .expect("ключи сохраняются");

        drop(storage);

        let reopened = Storage::new(&path, &key).expect("та же база с тем же ключом");
        let loaded = reopened
            .load_own_keys()
            .expect("чтение удалось")
            .expect("ключи на месте");

        assert_eq!(*loaded.identity_private, vec![0x11; 32]);
        assert_eq!(loaded.identity_public, vec![0x22; 32]);
        assert_eq!(*loaded.prekey_secrets, vec![0x33; 64]);
        assert_eq!(
            loaded.device_id.as_deref(),
            Some("11111111-2222-3333-4444-555555555555")
        );
        assert_eq!(loaded.username.as_deref(), Some("alice"));
    }

    #[test]
    fn own_keys_absent_before_registration() {
        let (storage, _dir, _path) = open_temp(&test_key());

        // Первый запуск — штатное состояние, а не ошибка: приложение
        // должно отличать «ещё не регистрировались» от «база сломалась».
        assert!(storage.load_own_keys().expect("чтение удалось").is_none());
    }

    /// 🔐 Приватный ключ не лежит в файле открытым текстом.
    ///
    /// Проверка сырых байтов файла, а не API: именно так его увидит тот,
    /// кто снял образ диска с изъятого устройства.
    #[test]
    fn own_private_key_is_not_readable_in_raw_file() {
        let key = test_key();
        let (storage, _dir, path) = open_temp(&key);

        // Узнаваемая последовательность: если шифрование не работает,
        // она найдётся в файле как есть.
        let private = [0xABu8; 32];
        storage
            .save_own_keys(&private, &[0x22; 32], &[0x33; 64], None, None, now())
            .expect("ключи сохраняются");

        drop(storage);

        let raw = std::fs::read(&path).expect("файл базы читается");
        assert!(
            !raw.windows(private.len()).any(|window| window == private),
            "приватный ключ найден в файле базы открытым текстом"
        );
    }

    #[test]
    fn chats_are_listed_by_recent_activity() {
        let (storage, _dir, _path) = open_temp(&test_key());

        let older = ChatId::from_uuid(uuid::Uuid::from_u128(1));
        let newer = ChatId::from_uuid(uuid::Uuid::from_u128(2));

        storage
            .touch_chat(&older, None, Timestamp::from_millis(1_000))
            .expect("чат отмечен");
        storage
            .touch_chat(&newer, None, Timestamp::from_millis(2_000))
            .expect("чат отмечен");

        let chats = storage.list_chats(10).expect("список читается");

        assert_eq!(chats.len(), 2);
        // Свежий чат первым: список, отсортированный иначе, заставлял бы
        // искать новое сообщение прокруткой.
        assert_eq!(chats[0].chat_id, newer);
        assert_eq!(chats[1].chat_id, older);
    }

    /// 🔐 Истёкшие сообщения удаляются после холодного старта.
    ///
    /// Требование раздела M5. Таймер в памяти работает, только пока
    /// приложение запущено: сообщение с часовым сроком, полученное
    /// перед тем, как телефон убрали в ящик на неделю, пережило бы
    /// свой срок в семь раз. Изъятие устройства показало бы переписку,
    /// которую пользователь считает исчезнувшей.
    #[test]
    fn expired_messages_are_purged_after_cold_start() {
        let key = test_key();
        let (storage, _dir, path) = open_temp(&key);

        let chat = ChatId::generate();
        let expiring = MessageId::generate();
        let permanent = MessageId::generate();

        let sent = Timestamp::from_millis(1_000);

        storage
            .save_message(&StoredMessage {
                id: expiring,
                chat_id: chat,
                sender_id: AccountId::generate(),
                timestamp: sent,
                content: Ciphertext::new(b"disappears".to_vec()),
                status: MessageStatus::Delivered,
                message_type: 0,
                expires_at: Some(Timestamp::from_millis(2_000)),
            })
            .expect("сообщение сохранено");

        storage
            .save_message(&StoredMessage {
                id: permanent,
                chat_id: chat,
                sender_id: AccountId::generate(),
                timestamp: sent,
                content: Ciphertext::new(b"stays".to_vec()),
                status: MessageStatus::Delivered,
                message_type: 0,
                expires_at: None,
            })
            .expect("сообщение сохранено");

        // Холодный старт: приложение закрыли и открыли позже срока.
        drop(storage);

        let reopened = Storage::new(&path, &key).expect("база открывается");
        let removed = reopened
            .purge_expired(Timestamp::from_millis(3_000))
            .expect("чистка");

        assert_eq!(removed, 1, "удалено не одно сообщение");

        let remaining = reopened.load_messages(&chat, 10).expect("чтение");

        assert_eq!(remaining.len(), 1, "истёкшее сообщение пережило чистку");
        assert_eq!(remaining[0].id, permanent);
    }

    /// 🔐 Исчезнувшее сообщение не остаётся в основном файле базы.
    ///
    /// # Что здесь проверяется
    ///
    /// База работает в режиме WAL. Удаление пишет новую страницу
    /// в журнал `-wal`, а **старая** — с сообщением — остаётся
    /// в основном файле до контрольной точки. Автоматическая точка
    /// срабатывает примерно на тысячу страниц записи: в тихой
    /// переписке это дни и недели.
    ///
    /// Всё это время сообщение, которое человек считает исчезнувшим,
    /// лежит в файле базы. `secure_delete` здесь не помогает: он
    /// затирает страницу, которую пишет, а не ту, что ещё не заменена.
    ///
    /// # Как проверяется
    ///
    /// Так, как это увидела бы криминалистика: копируется **только**
    /// основной файл — без `-wal`, как при снятии образа с процесса,
    /// убитого до чистого закрытия, — и открывается тем же ключом.
    ///
    /// # Чего тест не проверяет
    ///
    /// Невосстановимость с флеш-памяти. Перезапись страницы в файле
    /// не затирает физические ячейки, и это вне досягаемости
    /// приложения. Закрывается другое: сообщение перестаёт читаться
    /// из самого файла базы, то есть тем, кто узнал ключ.
    #[test]
    fn a_purged_message_does_not_linger_in_the_main_file() {
        let key = test_key();
        let (storage, dir, path) = open_temp(&key);

        let chat = ChatId::generate();

        storage
            .save_message(&StoredMessage {
                id: MessageId::generate(),
                chat_id: chat,
                sender_id: AccountId::generate(),
                timestamp: Timestamp::from_millis(1_000),
                content: Ciphertext::new(b"disappears".to_vec()),
                status: MessageStatus::Delivered,
                message_type: 0,
                expires_at: Some(Timestamp::from_millis(2_000)),
            })
            .expect("сообщение сохранено");

        // Чистое закрытие переносит журнал в основной файл:
        // сообщение теперь лежит именно там.
        drop(storage);

        let reopened = Storage::new(&path, &key).expect("база открывается");

        assert_eq!(
            reopened
                .purge_expired(Timestamp::from_millis(3_000))
                .expect("чистка"),
            1,
            "заготовка теста: чистка не нашла сообщения"
        );

        // Образ основного файла, пока база ещё открыта: журнала
        // в образе нет, как у процесса, убитого до закрытия.
        let image = dir.path().join("image.db");
        std::fs::copy(&path, &image).expect("образ файла снят");

        let forensic = Storage::new(image.to_str().expect("путь"), &key)
            .expect("образ открывается тем же ключом");

        assert!(
            forensic
                .load_messages(&chat, 10)
                .expect("чтение")
                .is_empty(),
            "исчезнувшее сообщение осталось в основном файле базы"
        );

        drop(reopened);
    }

    /// 🔐 Удалённое вручную сообщение не остаётся в основном файле.
    ///
    /// То же, что для исчезающих, но по действию человека: он нажал
    /// «удалить» и вправе считать, что текста больше нет. Образ
    /// основного файла, снятый при открытой базе, не должен его
    /// показывать.
    #[test]
    fn a_deleted_message_does_not_linger_in_the_main_file() {
        let key = test_key();
        let (storage, dir, path) = open_temp(&key);

        let chat = ChatId::generate();
        let id = MessageId::generate();

        storage
            .save_message(&StoredMessage {
                id,
                chat_id: chat,
                sender_id: AccountId::generate(),
                timestamp: Timestamp::from_millis(1_000),
                content: Ciphertext::new(b"deleted by hand".to_vec()),
                status: MessageStatus::Delivered,
                message_type: 0,
                expires_at: None,
            })
            .expect("сообщение сохранено");

        drop(storage);

        let reopened = Storage::new(&path, &key).expect("база открывается");
        reopened
            .delete_message(&id, Timestamp::from_millis(2_000))
            .expect("удаление");

        let image = dir.path().join("image.db");
        std::fs::copy(&path, &image).expect("образ файла снят");

        let forensic = Storage::new(image.to_str().expect("путь"), &key)
            .expect("образ открывается тем же ключом");

        assert!(
            forensic
                .load_messages(&chat, 10)
                .expect("чтение")
                .is_empty(),
            "удалённое сообщение осталось в основном файле базы"
        );

        drop(reopened);
    }

    /// Сообщение, срок которого ещё не наступил, остаётся.
    #[test]
    fn unexpired_message_survives_purge() {
        let (storage, _dir, _path) = open_temp(&test_key());
        let chat = ChatId::generate();

        storage
            .save_message(&StoredMessage {
                id: MessageId::generate(),
                chat_id: chat,
                sender_id: AccountId::generate(),
                timestamp: now(),
                content: Ciphertext::new(b"later".to_vec()),
                status: MessageStatus::Delivered,
                message_type: 0,
                expires_at: Some(Timestamp::from_millis(10_000)),
            })
            .expect("сообщение сохранено");

        let removed = storage
            .purge_expired(Timestamp::from_millis(5_000))
            .expect("чистка");

        assert_eq!(removed, 0);
        assert_eq!(storage.load_messages(&chat, 10).expect("чтение").len(), 1);
    }

    /// Срок отсчитывается от момента получения, а не отправки.
    ///
    /// Часы отправителя могут спешить, и сообщение исчезло бы
    /// у получателя раньше, чем тот успел его прочитать.
    #[test]
    fn expiry_counts_from_receipt() {
        let (storage, _dir, _path) = open_temp(&test_key());
        let chat = ChatId::generate();

        storage
            .set_disappearing_timer(&chat, Some(60))
            .expect("таймер установлен");

        let received = Timestamp::from_millis(100_000);
        let expiry = storage
            .expiry_for_chat(&chat, received)
            .expect("вычисление")
            .expect("таймер задан");

        assert_eq!(expiry.as_millis(), 160_000);
    }

    /// У чата без таймера сообщения не истекают.
    #[test]
    fn chat_without_timer_has_no_expiry() {
        let (storage, _dir, _path) = open_temp(&test_key());

        assert!(storage
            .expiry_for_chat(&ChatId::generate(), now())
            .expect("вычисление")
            .is_none());
    }

    /// 🔐 Передача присутствия выключена по умолчанию.
    ///
    /// Главная проверка настройки: privacy-функция, требующая
    /// отключения, защищает только тех, кто нашёл настройку.
    /// Функция, требующая включения, защищает всех остальных.
    #[test]
    fn presence_sharing_is_off_by_default() {
        let (storage, _dir, _path) = open_temp(&test_key());

        assert!(
            !storage.presence_sharing_enabled().expect("чтение"),
            "передача присутствия включена по умолчанию"
        );
    }

    #[test]
    fn presence_sharing_toggles() {
        let (storage, _dir, _path) = open_temp(&test_key());

        storage.set_presence_sharing(true).expect("включение");
        assert!(storage.presence_sharing_enabled().expect("чтение"));

        storage.set_presence_sharing(false).expect("выключение");
        assert!(!storage.presence_sharing_enabled().expect("чтение"));
    }

    /// Настройка переживает перезапуск.
    #[test]
    fn presence_setting_survives_reopen() {
        let key = test_key();
        let (storage, _dir, path) = open_temp(&key);

        storage.set_presence_sharing(true).expect("включение");
        drop(storage);

        let reopened = Storage::new(&path, &key).expect("база открывается");

        assert!(reopened.presence_sharing_enabled().expect("чтение"));
    }

    /// Поиск находит сообщение по подстроке.
    #[test]
    fn search_finds_message() {
        let (storage, _dir, _path) = open_temp(&test_key());
        let chat = ChatId::generate();

        for text in ["привет мир", "другое сообщение"] {
            storage
                .save_message(&StoredMessage {
                    id: MessageId::generate(),
                    chat_id: chat,
                    sender_id: AccountId::generate(),
                    timestamp: now(),
                    content: Ciphertext::new(text.as_bytes().to_vec()),
                    status: MessageStatus::Delivered,
                    message_type: 0,
                    expires_at: None,
                })
                .expect("сообщение сохранено");
        }

        let found = storage.search_messages("мир", 10).expect("поиск");

        assert_eq!(found.len(), 1);
        assert_eq!(
            found[0].content.as_bytes(),
            b"\xd0\xbf\xd1\x80\xd0\xb8\xd0\xb2\xd0\xb5\xd1\x82 \xd0\xbc\xd0\xb8\xd1\x80"
        );
    }

    /// Пустой запрос не выгружает всю переписку.
    ///
    /// Это не поиск, а выгрузка, и вызывающий код почти наверняка
    /// не этого хочет.
    #[test]
    fn empty_query_returns_nothing() {
        let (storage, _dir, _path) = open_temp(&test_key());

        storage
            .save_message(&StoredMessage {
                id: MessageId::generate(),
                chat_id: ChatId::generate(),
                sender_id: AccountId::generate(),
                timestamp: now(),
                content: Ciphertext::new(b"something".to_vec()),
                status: MessageStatus::Delivered,
                message_type: 0,
                expires_at: None,
            })
            .expect("сообщение сохранено");

        assert!(storage.search_messages("", 10).expect("поиск").is_empty());
    }

    /// 🔐 Символы шаблона не превращают запрос в маску.
    ///
    /// Без экранирования запрос «%» вернул бы всю переписку —
    /// пользователь ищет текст, а не пишет шаблон.
    #[test]
    fn wildcards_are_escaped() {
        let (storage, _dir, _path) = open_temp(&test_key());

        storage
            .save_message(&StoredMessage {
                id: MessageId::generate(),
                chat_id: ChatId::generate(),
                sender_id: AccountId::generate(),
                timestamp: now(),
                content: Ciphertext::new(b"plain text".to_vec()),
                status: MessageStatus::Delivered,
                message_type: 0,
                expires_at: None,
            })
            .expect("сообщение сохранено");

        // Ни один из этих запросов не должен совпасть с «plain text».
        for query in ["%", "_", "%%", "@"] {
            assert!(
                storage
                    .search_messages(query, 10)
                    .expect("поиск")
                    .is_empty(),
                "запрос «{query}» сработал как шаблон"
            );
        }
    }

    /// Предел результатов соблюдается.
    #[test]
    fn search_respects_limit() {
        let (storage, _dir, _path) = open_temp(&test_key());
        let chat = ChatId::generate();

        for index in 0..5 {
            storage
                .save_message(&StoredMessage {
                    id: MessageId::generate(),
                    chat_id: chat,
                    sender_id: AccountId::generate(),
                    timestamp: Timestamp::from_millis(1_000 + index),
                    content: Ciphertext::new(b"repeated".to_vec()),
                    status: MessageStatus::Delivered,
                    message_type: 0,
                    expires_at: None,
                })
                .expect("сообщение сохранено");
        }

        assert_eq!(
            storage.search_messages("repeated", 2).expect("поиск").len(),
            2
        );
    }
    /// Контакт сохраняется и перечисляется.
    #[test]
    fn contact_is_saved_and_listed() {
        let (storage, _dir, _path) = open_temp(&test_key());
        let account = AccountId::generate();
        let chat = ChatId::generate();

        storage
            .save_contact(&account, &[0x11; 32], Some("alex"), Some(&chat), now())
            .expect("контакт сохранён");

        let contacts = storage.list_contacts(10).expect("список");

        assert_eq!(contacts.len(), 1);
        assert_eq!(contacts[0].account_id, account);
        assert_eq!(contacts[0].username.as_deref(), Some("alex"));
        assert_eq!(contacts[0].chat_id, Some(chat));
        assert!(!contacts[0].verified, "новый контакт не верифицирован");
    }

    /// 🔐 Ключ известного контакта не перезаписывается молча.
    ///
    /// Ссылка приходит откуда угодно; молчаливая перезапись позволила бы
    /// подменить ключ верифицированного собеседника пересылкой одной
    /// ссылки.
    #[test]
    fn contact_key_change_is_rejected_on_add() {
        let (storage, _dir, _path) = open_temp(&test_key());
        let account = AccountId::generate();

        storage
            .save_contact(&account, &[0x11; 32], Some("alex"), None, now())
            .expect("контакт сохранён");

        assert!(
            storage
                .save_contact(&account, &[0x22; 32], Some("alex"), None, now())
                .is_err(),
            "ключ контакта переписан без предупреждения"
        );

        assert_eq!(
            storage
                .get_contact_identity(&account)
                .expect("чтение")
                .as_deref(),
            Some(&[0x11u8; 32][..]),
            "в базе оказался подменённый ключ"
        );
    }

    /// Повторное добавление с тем же ключом дополняет запись.
    ///
    /// Контакт мог прийти сначала входящим сообщением (только ключ),
    /// а потом по ссылке (с именем): имя должно добавиться, а не
    /// потеряться.
    #[test]
    fn repeated_add_fills_missing_fields() {
        let (storage, _dir, _path) = open_temp(&test_key());
        let account = AccountId::generate();
        let chat = ChatId::generate();

        storage
            .save_contact(&account, &[0x11; 32], None, None, now())
            .expect("контакт сохранён");

        storage
            .save_contact(&account, &[0x11; 32], Some("alex"), Some(&chat), now())
            .expect("контакт дополнен");

        let contacts = storage.list_contacts(10).expect("список");

        assert_eq!(contacts.len(), 1, "контакт задвоился");
        assert_eq!(contacts[0].username.as_deref(), Some("alex"));
        assert_eq!(contacts[0].chat_id, Some(chat));
    }

    /// Верификация видна в списке.
    #[test]
    fn verification_shows_in_list() {
        let (storage, _dir, _path) = open_temp(&test_key());
        let account = AccountId::generate();

        storage
            .save_contact(&account, &[0x11; 32], Some("alex"), None, now())
            .expect("контакт сохранён");
        storage
            .set_contact_verified(&account, true, now())
            .expect("верификация");

        let contacts = storage.list_contacts(10).expect("список");

        assert!(contacts[0].verified);
    }

    /// Недавно добавленные идут первыми.
    #[test]
    fn contacts_are_ordered_by_recency() {
        let (storage, _dir, _path) = open_temp(&test_key());

        let older = AccountId::generate();
        let newer = AccountId::generate();

        storage
            .save_contact(
                &older,
                &[0x11; 32],
                Some("older"),
                None,
                Timestamp::from_millis(1_000),
            )
            .expect("контакт сохранён");
        storage
            .save_contact(
                &newer,
                &[0x22; 32],
                Some("newer"),
                None,
                Timestamp::from_millis(2_000),
            )
            .expect("контакт сохранён");

        let contacts = storage.list_contacts(10).expect("список");

        assert_eq!(contacts[0].username.as_deref(), Some("newer"));
        assert_eq!(contacts[1].username.as_deref(), Some("older"));
    }

    /// Контакт, записанный только ключом, тоже попадает в список.
    ///
    /// [`Storage::save_contact_identity`] вызывается при каждом входящем
    /// сообщении и имени не знает; такой контакт нужно показать —
    /// без имени, но показать.
    #[test]
    fn identity_only_contact_appears_in_list() {
        let (storage, _dir, _path) = open_temp(&test_key());
        let account = AccountId::generate();

        storage
            .save_contact_identity(&account, &[0x33; 32], None)
            .expect("ключ сохранён");

        let contacts = storage.list_contacts(10).expect("список");

        assert_eq!(contacts.len(), 1);
        assert!(contacts[0].username.is_none());
        assert!(contacts[0].added_at.is_none());
    }
    /// База прежней версии доживает до новой схемы.
    ///
    /// 🔐 Иначе обновление приложения означало бы потерю переписки:
    /// база не открылась бы, а ключ от неё выведен из PIN, который
    /// пользователь помнит, — то есть данные целы, но недоступны.
    #[test]
    fn version_one_database_migrates_to_current() {
        let directory = tempfile::tempdir().expect("каталог");
        let path = directory
            .path()
            .join("legacy.db")
            .to_string_lossy()
            .into_owned();
        let key = test_key();

        // Готовим базу так, как её создала бы версия схемы 1:
        // таблицы есть, столбцов контакта нет, версия — единица.
        {
            let storage = Storage::new(&path, &key).expect("база создана");
            let connection = storage.connection.lock().expect("соединение");

            for statement in [
                "ALTER TABLE known_contacts DROP COLUMN username",
                "ALTER TABLE known_contacts DROP COLUMN chat_id",
                "ALTER TABLE known_contacts DROP COLUMN added_at",
                "ALTER TABLE attachments DROP COLUMN descriptor",
                // Столбец времени изменения добавляет миграция 4 → 5;
                // без отката она повторилась бы на дубликате столбца.
                "ALTER TABLE messages DROP COLUMN updated_at",
                // Столбец замены ключа добавляет миграция 6 → 7.
                "ALTER TABLE known_contacts DROP COLUMN replaced_at",
                // Признак ключа из ссылки — миграция 8 → 9.
                "ALTER TABLE known_contacts DROP COLUMN confirmed_by_link",
                // Состояние запроса на переписку — миграция 10 → 11.
                "ALTER TABLE chat_states DROP COLUMN request_state",
                // Хеш пост-квантовой половины — миграция 11 → 12.
                "ALTER TABLE known_contacts DROP COLUMN pq_identity_hash",
                // Подтверждение журналом ключей — миграция 13 → 14.
                "ALTER TABLE known_contacts DROP COLUMN confirmed_by_kt",
                // own_keys откатывать не нужно: миграция 2 → 3
                // пересоздаёт таблицу целиком и переживает повтор.
                "UPDATE schema_version SET version = 1 WHERE id = 1",
            ] {
                connection.execute(statement, []).expect("откат схемы");
            }

            connection
                .execute(
                    "INSERT INTO known_contacts (account_id, identity_key) VALUES (?, ?)",
                    params![AccountId::generate().as_bytes(), &[0x44u8; 32][..]],
                )
                .expect("старый контакт");
        }

        let migrated = Storage::new(&path, &key).expect("база мигрирована");

        let contacts = migrated.list_contacts(10).expect("список");

        assert_eq!(contacts.len(), 1, "контакт потерян при миграции");
        assert!(contacts[0].username.is_none());
        assert_eq!(contacts[0].identity_key, vec![0x44; 32]);
    }
    /// База версии 2 мигрирует, не теряя ключей.
    ///
    /// 🔐 Потеря `own_keys` означала бы потерю личности: identity-пара
    /// не восстанавливается ниоткуда, и обновление приложения
    /// оставило бы человека без переписки и без возможности доказать
    /// собеседникам, что это он.
    #[test]
    fn version_two_database_migrates_keeping_keys() {
        let directory = tempfile::tempdir().expect("каталог");
        let path = directory
            .path()
            .join("v2.db")
            .to_string_lossy()
            .into_owned();
        let key = test_key();

        // Готовим базу так, как её оставила бы версия схемы 2:
        // device_id — целое число, версия — двойка.
        {
            let storage = Storage::new(&path, &key).expect("база создана");
            let connection = storage.connection.lock().expect("соединение");

            for statement in [
                "DROP TABLE own_keys",
                "
                CREATE TABLE own_keys (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    identity_private BLOB NOT NULL,
                    identity_public BLOB NOT NULL,
                    prekey_secrets BLOB NOT NULL,
                    device_id INTEGER NOT NULL,
                    username TEXT,
                    updated_at INTEGER NOT NULL
                )
                ",
                // Откатывается и столбец описания: без этого миграция
                // 3 → 4 выполнилась бы второй раз по уже изменённой
                // таблице и упала на дубликате.
                "ALTER TABLE attachments DROP COLUMN descriptor",
                "ALTER TABLE messages DROP COLUMN updated_at",
                // Столбец замены ключа добавляет миграция 6 → 7.
                "ALTER TABLE known_contacts DROP COLUMN replaced_at",
                // Признак ключа из ссылки — миграция 8 → 9.
                "ALTER TABLE known_contacts DROP COLUMN confirmed_by_link",
                // Состояние запроса на переписку — миграция 10 → 11.
                "ALTER TABLE chat_states DROP COLUMN request_state",
                // Хеш пост-квантовой половины — миграция 11 → 12.
                "ALTER TABLE known_contacts DROP COLUMN pq_identity_hash",
                // Подтверждение журналом ключей — миграция 13 → 14.
                "ALTER TABLE known_contacts DROP COLUMN confirmed_by_kt",
                "UPDATE schema_version SET version = 2 WHERE id = 1",
            ] {
                connection.execute(statement, []).expect("откат схемы");
            }

            connection
                .execute(
                    "
                    INSERT INTO own_keys
                        (id, identity_private, identity_public, prekey_secrets,
                         device_id, username, updated_at)
                    VALUES (1, ?, ?, ?, 0, ?, ?)
                    ",
                    params![
                        &[0xAAu8; 32][..],
                        &[0xBBu8; 32][..],
                        &[0xCCu8; 64][..],
                        "alice",
                        now().as_millis()
                    ],
                )
                .expect("старые ключи");
        }

        let migrated = Storage::new(&path, &key).expect("база мигрирована");
        let keys = migrated
            .load_own_keys()
            .expect("чтение")
            .expect("ключи на месте");

        assert_eq!(*keys.identity_private, vec![0xAA; 32]);
        assert_eq!(keys.identity_public, vec![0xBB; 32]);
        assert_eq!(keys.username.as_deref(), Some("alice"));

        // Прежний ноль не переносится: устройства с таким
        // идентификатором не существует, и строка «0» выглядела бы
        // настоящим, с которым все запросы получали бы 404.
        assert!(
            keys.device_id.is_none(),
            "литеральный ноль перенесён как настоящий идентификатор"
        );
    }

    /// 🔐 Идентификатор устройства переживает перезапуск.
    ///
    /// Это и была суть ошибки: в столбец писался литеральный ноль,
    /// поэтому после перезапуска приложение не знало своего устройства
    /// и не могло забрать очередь сообщений — ручка адресуется
    /// по устройству.
    #[test]
    fn device_id_survives_reopen() {
        let key = test_key();
        let (storage, _dir, path) = open_temp(&key);

        let device = "9f1c2b3a-4d5e-6f70-8192-a3b4c5d6e7f8";

        storage
            .save_own_keys(
                &[0x11; 32],
                &[0x22; 32],
                &[0x33; 64],
                Some(device),
                Some("alice"),
                now(),
            )
            .expect("ключи сохранены");

        drop(storage);

        let reopened = Storage::new(&path, &key).expect("та же база");

        assert_eq!(
            reopened
                .load_own_keys()
                .expect("чтение")
                .and_then(|keys| keys.device_id)
                .as_deref(),
            Some(device)
        );
    }
    /// Настройка без записи отдаёт умолчание вызывающего.
    ///
    /// 🔐 Умолчание указывается явно, потому что оно разное:
    /// блокировка снимков экрана включена по умолчанию, передача
    /// присутствия выключена. Общий ответ означал бы, что одна
    /// из настроек защищает не так, как задумано.
    #[test]
    fn missing_setting_returns_caller_default() {
        let (storage, _dir, _path) = open_temp(&test_key());

        assert!(storage.setting_bool("unset", true).expect("чтение"));
        assert!(!storage.setting_bool("unset", false).expect("чтение"));
        assert_eq!(storage.setting_int("unset", 42).expect("чтение"), 42);
    }

    /// Записанная настройка перекрывает умолчание.
    #[test]
    fn stored_setting_wins_over_default() {
        let (storage, _dir, _path) = open_temp(&test_key());

        storage.set_setting_bool("flag", false).expect("запись");
        assert!(!storage.setting_bool("flag", true).expect("чтение"));

        storage.set_setting_int("timeout", 60).expect("запись");
        assert_eq!(storage.setting_int("timeout", 5).expect("чтение"), 60);
    }

    /// Настройки переживают перезапуск.
    #[test]
    fn settings_survive_reopen() {
        let key = test_key();
        let (storage, _dir, path) = open_temp(&key);

        storage.set_setting_bool("flag", true).expect("запись");
        storage.set_setting_int("timeout", 300).expect("запись");

        drop(storage);

        let reopened = Storage::new(&path, &key).expect("та же база");

        assert!(reopened.setting_bool("flag", false).expect("чтение"));
        assert_eq!(reopened.setting_int("timeout", 0).expect("чтение"), 300);
    }
}

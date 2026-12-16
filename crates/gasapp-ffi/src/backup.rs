// SPDX-License-Identifier: Apache-2.0

//! Граница FFI резервного копирования и File Vault.
//!
//! # 🔐 Что здесь не пересекает границу
//!
//! **Ключи.** Ни `K_vault`, ни BRK, ни ключи файлов. Recovery key
//! пересекает её строкой — но только в ту сторону, в какую его
//! показывают человеку, и обратно, когда человек его набирает.
//! Иначе нельзя: ключ существует ровно затем, чтобы пользователь
//! записал его на бумагу.
//!
//! Вывод `K_vault` целиком остаётся в Rust: платформа передаёт сюда
//! подтверждённый PIN, а не готовый ключ (см. `Vault::unlock`).
//!
//! # Про файлы
//!
//! Rust не пишет на диск ничего, кроме базы. Файл копии и блобы
//! vault возвращаются байтами, а записывает и читает их платформа —
//! ровно так же, как со вложениями. Причина та же: путь к файлу
//! и права на него — вопрос платформы, а не ядра.

use gasapp_backup::recovery_key::GROUP_COUNT;
use gasapp_backup::RecoveryKey;
use gasapp_core::client::Client;
use gasapp_types::{MessageId, Timestamp};

use crate::messenger::{ForeignTransport, Messenger};
use crate::{guard, FfiError};

/// Recovery key, показанный пользователю.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiRecoveryKey {
    /// Запись ключа: `GASAPP-XXXX-…`, 13 групп по 4 символа.
    ///
    /// 🔐 Показывается **один раз** и на защищённом экране
    /// (`FLAG_SECURE` на Android). Платформа обязана не класть её
    /// ни в буфер обмена по умолчанию, ни в снимок экрана.
    pub display: String,
    /// Сколько групп в записи — чтобы интерфейс не считал сам.
    pub group_count: u32,
}

/// Готовая резервная копия.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiBackup {
    /// Зашифрованный файл: его выгружает платформа.
    pub archive: Vec<u8>,
    /// Номер в цепочке.
    pub generation: u32,
    /// Полный ли это снимок.
    pub is_full: bool,
    /// Сколько строк вошло в копию.
    pub record_count: u32,
}

/// Метаданные копии, прочитанные без расшифровки тела.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiBackupMeta {
    /// Когда собрана копия, миллисекунды.
    pub created_at_millis: i64,
    /// Сколько записей внутри.
    pub record_count: u32,
    /// Сколько из них сообщений.
    pub message_count: u32,
    /// Метка устройства, собравшего копию.
    pub device_label: Option<String>,
}

/// Итог восстановления.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiRestore {
    /// Сколько строк применено.
    pub applied: u32,
    /// Сколько звеньев цепочки применено.
    pub links: u32,
    /// Когда сделана последняя копия цепочки.
    pub created_at_millis: i64,
    /// Сменился ли ключ безопасности устройства.
    ///
    /// Всегда `true`. Интерфейс обязан показать экран «ваш ключ
    /// безопасности изменился»: собеседники увидят это как смену
    /// safety number, и без объяснения смена выглядит как подмена.
    pub identity_changed: bool,
}

/// Итог возвращения аккаунта на новое устройство.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiRecoveredAccount {
    /// Аккаунт — с прежним именем, на новой identity.
    pub account: crate::messenger::FfiAccount,
    /// Итог восстановления переписки.
    pub restore: FfiRestore,
}

/// Копия в ячейке на нашем сервере.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiServerBackupInfo {
    /// Сколько звеньев цепочки: 0 — копии этого ключа на сервере нет.
    pub links: u32,
    /// Сколько байт они занимают.
    pub bytes: u64,
}

/// Итог автоматической копии на сервер.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiServerBackup {
    /// Положено ли звено.
    ///
    /// `false` — на сервере уже лежит копия этого ключа, а у этого
    /// устройства своей цепочки нет (новый телефон, на который копию
    /// не восстанавливали). Ничего не тронуто: заменить её можно только
    /// явно (`allow_replace`), иначе пустой телефон стёр бы переписку.
    pub stored: bool,
    /// Номер звена в цепочке.
    pub generation: u32,
    /// Полный ли это снимок.
    pub is_full: bool,
    /// Сколько строк вошло в звено.
    pub record_count: u32,
    /// Размер звена в байтах.
    pub size_bytes: u64,
}

/// Состояние резервного копирования для Recovery Center.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiBackupStatus {
    /// Настроено ли копирование.
    pub configured: bool,
    /// Когда делалась последняя копия.
    pub last_backup_at_millis: Option<i64>,
}

/// Файл в vault.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiVaultFile {
    /// Идентификатор записи.
    pub file_id: String,
    /// Имя файла.
    pub name: String,
    /// Размер открытого файла в байтах.
    pub size: i64,
    /// Когда добавлен, миллисекунды.
    pub created_at_millis: i64,
    /// Путь к шифроблобу — по нему платформа читает файл.
    pub location: String,
}

/// Только что зашифрованный файл vault.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiSealedVaultFile {
    /// Идентификатор записи.
    pub file_id: String,
    /// Шифроблоб — его платформа записывает по `location`.
    pub ciphertext: Vec<u8>,
}

/// Событие журнала безопасности.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiSecurityEvent {
    /// Тип события.
    pub event_type: String,
    /// Подробности.
    pub details: String,
    /// Когда случилось, миллисекунды.
    pub timestamp_millis: i64,
}

/// Генерирует новый recovery key.
///
/// 🔐 Ключ существует только в возвращённой строке: он не пишется
/// ни в базу, ни в файл. Потерять его — значит потерять доступ
/// к копиям, и это осознанная цена обещания №4.
///
/// # Errors
///
/// [`FfiError::Panic`] — сбой генератора случайных чисел.
#[uniffi::export]
pub fn generate_recovery_key() -> Result<FfiRecoveryKey, FfiError> {
    let display = std::panic::catch_unwind(|| {
        RecoveryKey::generate(&mut rand_core::OsRng).to_display_string()
    })
    .map_err(|_| FfiError::Panic)?;

    Ok(FfiRecoveryKey {
        display,
        group_count: u32::try_from(GROUP_COUNT).unwrap_or(0),
    })
}

/// Проверяет, что набранный ключ похож на настоящий.
///
/// 🔐 Проверяется контрольная сумма — то есть опечатка отвергается
/// мгновенно, до дорогого Argon2id. Успех означает «строка выглядит
/// как ключ», а не «этот ключ открывает вашу копию»: второе
/// выясняется только попыткой расшифровать.
#[uniffi::export]
#[must_use]
pub fn validate_recovery_key(text: String) -> bool {
    RecoveryKey::parse(&text).is_ok()
}

/// Сверяет введённую группу с эталонной.
///
/// Нужно экрану подтверждения записи: у пользователя просят три
/// случайные группы, чтобы он не пролистал показ ключа не глядя.
///
/// # Errors
///
/// [`FfiError::InvalidArgument`] — ключ не разбирается либо номер
/// группы вне диапазона.
#[uniffi::export]
pub fn check_recovery_key_group(
    text: String,
    index: u32,
    entered: String,
) -> Result<bool, FfiError> {
    let key = RecoveryKey::parse(&text).map_err(|_| FfiError::InvalidArgument)?;
    let index = usize::try_from(index).map_err(|_| FfiError::InvalidArgument)?;

    key.check_group(index, &entered)
        .map_err(|_| FfiError::InvalidArgument)
}

#[uniffi::export]
impl Messenger {
    /// Делает резервную копию и отдаёт зашифрованный файл.
    ///
    /// Операция долгая: Argon2id с 256 МиБ памяти плюс чтение всей
    /// базы. Вызывать в фоновом потоке. Замок ядра она не держит.
    ///
    /// # Errors
    ///
    /// [`FfiError::InvalidArgument`] — recovery key не разбирается;
    /// [`FfiError::Core`] — сбой чтения базы или шифрования либо ключ
    /// не тот, которым начата цепочка.
    pub fn create_backup(
        &self,
        recovery_key: String,
        device_label: Option<String>,
        now_millis: i64,
    ) -> Result<FfiBackup, FfiError> {
        let key = RecoveryKey::parse(&recovery_key).map_err(|_| FfiError::InvalidArgument)?;
        let _running = self.backup_running.lock().map_err(|_| FfiError::Panic)?;

        // По шагам (`BackupService::plan`): Argon2id идёт без замка ядра,
        // и копия больше не замораживает отправку и приём.
        let plan = {
            let reader = self.reader()?;
            guard(|| reader.backup_plan())?
        };
        let outcome = self.seal_step(&plan, &key, false, device_label.as_deref(), now_millis)?;

        Ok(FfiBackup {
            archive: outcome.archive,
            generation: outcome.generation,
            is_full: outcome.is_full,
            record_count: u32::try_from(outcome.record_count).unwrap_or(u32::MAX),
        })
    }

    /// Копия этого ключа на нашем сервере: сколько звеньев и байт.
    ///
    /// Нужна до включения автоматической копии — сказать человеку «копия
    /// этого ключа уже есть, восстановить её?» — и на экране копий.
    ///
    /// # Errors
    ///
    /// [`FfiError::InvalidArgument`] — recovery key не разбирается;
    /// [`FfiError::Network`] — сервер недоступен.
    pub fn server_backup_info(
        &self,
        recovery_key: String,
    ) -> Result<FfiServerBackupInfo, FfiError> {
        let secret = slot_secret(&recovery_key)?;
        let links = guard(|| self.client.server_backup_links(&secret))?;

        Ok(FfiServerBackupInfo {
            links: u32::try_from(links.len()).unwrap_or(u32::MAX),
            bytes: links.iter().map(|link| link.size).sum(),
        })
    }

    /// Автоматическая копия: следующее звено цепочки — на наш сервер.
    ///
    /// Звено — инкремент к тому, что уже лежит в ячейке; если там не то,
    /// что помнит устройство (звено потерялось при обрыве связи, копию
    /// клали с другого телефона), цепочка начинается заново полным
    /// снимком, и он заменяет прежние звенья.
    ///
    /// Долго (Argon2id, загрузка через Tor) — в фоновом потоке. Замок ядра
    /// не держит: отправка и приём идут, пока копия собирается.
    ///
    /// # 🔐 Пустой телефон не стирает копию
    ///
    /// Устройство без своей цепочки при непустой ячейке ничего не кладёт
    /// ([`FfiServerBackup::stored`] — `false`), пока `allow_replace` не
    /// скажет иначе: человек либо восстановил эту копию, либо сам решил
    /// её заменить.
    ///
    /// # Errors
    ///
    /// [`FfiError::InvalidArgument`] — recovery key не разбирается;
    /// [`FfiError::Network`] — сервер недоступен либо место копий на нём
    /// исчерпано;
    /// [`FfiError::Core`] — ключ не тот, которым начата цепочка, сбой
    /// базы или шифрования либо звено больше предела сервера.
    pub fn backup_to_server(
        &self,
        recovery_key: String,
        device_label: Option<String>,
        allow_replace: bool,
        now_millis: i64,
    ) -> Result<FfiServerBackup, FfiError> {
        let key = RecoveryKey::parse(&recovery_key).map_err(|_| FfiError::InvalidArgument)?;
        let secret = slot_secret(&recovery_key)?;
        let _running = self.backup_running.lock().map_err(|_| FfiError::Panic)?;

        let links = guard(|| self.client.server_backup_links(&secret))?;
        let plan = {
            let reader = self.reader()?;
            guard(|| reader.backup_plan())?
        };

        if plan.generation().is_none() && !links.is_empty() && !allow_replace {
            return Ok(FfiServerBackup {
                stored: false,
                generation: 0,
                is_full: false,
                record_count: 0,
                size_bytes: 0,
            });
        }

        // Инкремент — только поверх ровно той цепочки, что помнит
        // устройство: звенья 0..=n подряд и n — его последнее. И не
        // длиннее недели (`SERVER_LINKS_BEFORE_FULL`): дальше — свежий
        // полный снимок, и он заменяет на сервере все прежние звенья.
        let fresh =
            chain_end(&links) != plan.generation() || links.len() >= SERVER_LINKS_BEFORE_FULL;

        let mut outcome =
            self.seal_step(&plan, &key, fresh, device_label.as_deref(), now_millis)?;
        let mut size = outcome.archive.len();
        let mut put = guard(|| {
            self.client.put_server_backup(
                &secret,
                outcome.generation,
                std::mem::take(&mut outcome.archive),
            )
        })?;

        // Ячейку сдвинули между списком и загрузкой — заново, один раз.
        if put == gasapp_net::BackupPut::Restart && !outcome.is_full {
            let plan = {
                let reader = self.reader()?;
                guard(|| reader.backup_plan())?
            };
            outcome = self.seal_step(&plan, &key, true, device_label.as_deref(), now_millis)?;
            size = outcome.archive.len();
            put = guard(|| {
                self.client.put_server_backup(
                    &secret,
                    outcome.generation,
                    std::mem::take(&mut outcome.archive),
                )
            })?;
        }
        if put == gasapp_net::BackupPut::Restart {
            return Err(FfiError::Network);
        }

        Ok(FfiServerBackup {
            stored: true,
            generation: outcome.generation,
            is_full: outcome.is_full,
            record_count: u32::try_from(outcome.record_count).unwrap_or(u32::MAX),
            size_bytes: u64::try_from(size).unwrap_or(u64::MAX),
        })
    }

    /// Звенья копии этого ключа с нашего сервера — по порядку, готовые
    /// для [`Messenger::restore_backup`] и [`Messenger::recover_account`].
    /// Копии нет — пустой список.
    ///
    /// # Errors
    ///
    /// [`FfiError::InvalidArgument`] — recovery key не разбирается;
    /// [`FfiError::Network`] — сервер недоступен;
    /// [`FfiError::Core`] — цепочка на сервере разорвана.
    pub fn fetch_server_backup(&self, recovery_key: String) -> Result<Vec<Vec<u8>>, FfiError> {
        let secret = slot_secret(&recovery_key)?;
        let links = guard(|| self.client.server_backup_links(&secret))?;
        if links.is_empty() {
            return Ok(Vec::new());
        }
        let Some(last) = chain_end(&links) else {
            return Err(FfiError::Core(gasapp_types::GasAppError::Malformed));
        };

        (0..=last)
            .map(|generation| guard(|| self.client.server_backup_link(&secret, generation)))
            .collect()
    }

    /// Удаляет копию этого ключа с нашего сервера.
    ///
    /// 🔐 Ждёт копию, которая уже идёт (`backup_running`): иначе её
    /// загрузка, дошедшая после удаления, заводила ячейку снова — и после
    /// «удалить копию» или удаления аккаунта полная копия переписки
    /// оставалась на сервере на год. Копия собирается минуты (Argon2id,
    /// загрузка через Tor) — звать в фоновом потоке.
    ///
    /// # Errors
    ///
    /// [`FfiError::InvalidArgument`] — recovery key не разбирается;
    /// [`FfiError::Network`] — сервер недоступен.
    pub fn delete_server_backup(&self, recovery_key: String) -> Result<(), FfiError> {
        let secret = slot_secret(&recovery_key)?;
        let _running = self.backup_running.lock().map_err(|_| FfiError::Panic)?;
        guard(|| self.client.delete_server_backup(&secret))
    }

    /// Восстанавливает данные из цепочки копий.
    ///
    /// `links` — файлы в порядке создания: сначала полный снимок,
    /// затем инкременты. Разорванная цепочка отвергается целиком.
    ///
    /// # Errors
    ///
    /// [`FfiError::InvalidArgument`] — recovery key не разбирается;
    /// [`FfiError::Core`] — цепочка разорвана, файл изменён либо
    /// ключ не тот.
    pub fn restore_backup(
        &self,
        recovery_key: String,
        links: Vec<Vec<u8>>,
        now_millis: i64,
    ) -> Result<FfiRestore, FfiError> {
        let key = RecoveryKey::parse(&recovery_key).map_err(|_| FfiError::InvalidArgument)?;
        let client = self.client()?;

        let outcome =
            guard(|| client.restore_backup(&key, &links, Timestamp::from_millis(now_millis)))?;

        Ok(FfiRestore {
            applied: u32::try_from(outcome.applied).unwrap_or(u32::MAX),
            links: u32::try_from(outcome.links).unwrap_or(u32::MAX),
            created_at_millis: outcome.created_at.as_millis(),
            identity_changed: outcome.identity_changed,
        })
    }

    /// 🔐 Возвращает аккаунт на новое устройство **с прежним именем**
    /// (`Client::recover_account`): копия восстанавливается в эту базу,
    /// создаётся новая identity, и ключ восстановления аккаунта из копии
    /// подписывает перепривязку.
    ///
    /// # Errors
    ///
    /// [`FfiError::InvalidArgument`] — recovery key не разбирается;
    /// [`FfiError::Core`] — не тот ключ, цепочка разорвана, в копии нет
    /// ключа восстановления аккаунта либо сервер отказал.
    pub fn recover_account(
        &self,
        recovery_key: String,
        links: Vec<Vec<u8>>,
        now_millis: i64,
    ) -> Result<FfiRecoveredAccount, FfiError> {
        let key = RecoveryKey::parse(&recovery_key).map_err(|_| FfiError::InvalidArgument)?;
        let client = self.client()?;

        let (account, outcome) = guard(|| {
            client.recover_account(
                &key,
                &links,
                Timestamp::from_millis(now_millis),
                &mut rand_core::OsRng,
            )
        })?;

        Ok(FfiRecoveredAccount {
            account: crate::messenger::FfiAccount {
                account_id: account.account_id.to_string(),
                device_id: account.device_id.to_string(),
                username: account.username,
            },
            restore: FfiRestore {
                applied: u32::try_from(outcome.applied).unwrap_or(u32::MAX),
                links: u32::try_from(outcome.links).unwrap_or(u32::MAX),
                created_at_millis: outcome.created_at.as_millis(),
                identity_changed: outcome.identity_changed,
            },
        })
    }

    /// Читает метаданные копии, не расшифровывая переписку.
    ///
    /// # Errors
    ///
    /// [`FfiError::InvalidArgument`] — recovery key не разбирается;
    /// [`FfiError::Core`] — файл не разбирается либо ключ не тот.
    pub fn inspect_backup(
        &self,
        recovery_key: String,
        archive: Vec<u8>,
    ) -> Result<FfiBackupMeta, FfiError> {
        let key = RecoveryKey::parse(&recovery_key).map_err(|_| FfiError::InvalidArgument)?;

        let meta = guard(|| Client::<ForeignTransport>::inspect_backup(&key, &archive))?;

        Ok(FfiBackupMeta {
            created_at_millis: meta.created_at_millis,
            record_count: meta.record_count,
            message_count: meta.message_count,
            device_label: meta.device_label,
        })
    }

    /// Состояние резервного копирования для Recovery Center.
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — чтение базы не удалось.
    pub fn backup_status(&self) -> Result<FfiBackupStatus, FfiError> {
        let client = self.reader()?;

        let (configured, last) =
            guard(|| Ok((client.backup_configured()?, client.last_backup_at()?)))?;

        Ok(FfiBackupStatus {
            configured,
            last_backup_at_millis: last.map(|moment| moment.as_millis()),
        })
    }

    /// Забывает цепочку копий — при создании нового recovery key.
    ///
    /// ⚠️ Прежние файлы в облаке остаются читаемыми **старым**
    /// ключом: перешифровать их отсюда нельзя, и удалить их должен
    /// тот, кто ими владеет. Интерфейс обязан это сказать.
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — запись не удалась.
    pub fn forget_backup_chain(&self) -> Result<(), FfiError> {
        // Копия, что идёт сейчас, записала бы цепочку снова — дождаться её.
        let _running = self.backup_running.lock().map_err(|_| FfiError::Panic)?;
        let client = self.client()?;

        guard(|| client.forget_backup_chain())
    }

    /// Уплотняет базу, если пришёл срок.
    ///
    /// Возвращает `true`, если уплотнение выполнено. Вызывать
    /// при холодном старте в фоновом потоке: `VACUUM` переписывает
    /// файл целиком.
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — уплотнение не удалось.
    pub fn maintain_storage(&self, now_millis: i64) -> Result<bool, FfiError> {
        // Фоновая уборка уступает отправке (`client_background`).
        let client = self.client_background()?;

        guard(|| client.maintain_storage(Timestamp::from_millis(now_millis)))
    }

    /// Читает журнал безопасности.
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — чтение не удалось.
    pub fn security_events(&self, limit: u32) -> Result<Vec<FfiSecurityEvent>, FfiError> {
        let client = self.reader()?;

        let events = guard(|| client.security_events(limit))?;

        Ok(events
            .into_iter()
            .map(|(event_type, details, timestamp)| FfiSecurityEvent {
                event_type,
                details,
                timestamp_millis: timestamp.as_millis(),
            })
            .collect())
    }

    /// Открывает File Vault после повторной аутентификации.
    ///
    /// 🔐 PIN передаётся сюда, а ключ vault наружу не выходит:
    /// вывод целиком происходит в ядре. Платформа обязана вызывать
    /// этот метод **только** после свежего подтверждения личности —
    /// ввода PIN или биометрии, — потому что ядро отличить свежее
    /// подтверждение от запомненного не может.
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — PIN короче допустимого, соль не той
    /// длины либо сбой вывода ключей.
    pub fn unlock_vault(
        &self,
        pin: Vec<u8>,
        salt: Vec<u8>,
        now_millis: i64,
    ) -> Result<(), FfiError> {
        let pin = crate::pin_bytes(pin);
        // Без замка ядра, как и закрытие (`seal_vault`, `on_background`):
        // порядок открытия и закрытия задаёт один замок хранилища файлов
        // внутри клиента. Иначе открытие, ждавшее замок ядра за отправкой
        // через Tor, срабатывало после закрытия при уходе в фон — и
        // хранилище оставалось открытым в фоне.
        let client = &self.client;

        guard(|| {
            client.unlock_vault(
                crate::pin_text(&pin)?,
                &salt,
                Timestamp::from_millis(now_millis),
            )
        })
    }

    /// Заводит проверочное значение vault по заведомо верному PIN.
    ///
    /// 🔐 Платформа зовёт это **сразу после** того, как база открылась
    /// этим PIN, — единственный момент, когда верность PIN известна.
    /// После этого [`Self::unlock_vault`] отвергает неверный PIN даже
    /// в пустом vault, и опечатка при первом открытии не привязывает
    /// к себе первый добавленный файл.
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — сбой вывода ключа или записи.
    ///
    /// Локальная запись — через клиент локальных операций: сетевой замок
    /// сразу после входа держит пополнение предключей через Tor, и вход
    /// ждал его десятки секунд.
    pub fn establish_vault_verifier(&self, pin: Vec<u8>, salt: Vec<u8>) -> Result<(), FfiError> {
        let pin = crate::pin_bytes(pin);
        let client = self.reader()?;

        guard(|| {
            client.establish_vault_verifier(crate::pin_text(&pin)?, &salt, &mut rand_core::OsRng)
        })
    }

    /// Закрывает vault и обнуляет его ключ.
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — состояние vault недоступно.
    pub fn seal_vault(&self) -> Result<(), FfiError> {
        // Состояние хранилища файлов — под своим замком клиента; замок ядра
        // (его держит сеть) здесь не нужен — экран хранилища не ждёт отправку.
        let client = &self.client;

        guard(|| client.seal_vault())
    }

    /// 🔐 Сообщает ядру об уходе приложения в фон.
    ///
    /// Vault закрывается немедленно, не дожидаясь таймаута: в фоне
    /// экран попадает в снимок переключателя задач, а телефон —
    /// в чужие руки.
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — состояние vault недоступно.
    pub fn on_background(&self) -> Result<(), FfiError> {
        // Состояние хранилища файлов — под своим замком клиента; замок ядра
        // (его держит сеть) здесь не нужен — экран хранилища не ждёт отправку.
        let client = &self.client;

        guard(|| client.on_background())
    }

    /// Открыт ли vault.
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — состояние vault недоступно.
    pub fn is_vault_open(&self, now_millis: i64) -> Result<bool, FfiError> {
        // Состояние хранилища файлов — под своим замком клиента; замок ядра
        // (его держит сеть) здесь не нужен — экран хранилища не ждёт отправку.
        let client = &self.client;

        guard(|| client.vault_is_open(Timestamp::from_millis(now_millis)))
    }

    /// Сколько файлов в vault.
    ///
    /// Доступно и при закрытом vault: число файлов не говорит,
    /// какие они.
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — чтение не удалось.
    pub fn vault_file_count(&self) -> Result<u32, FfiError> {
        let client = self.reader()?;

        guard(|| client.vault_file_count())
    }

    /// Перечисляет файлы vault.
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — vault закрыт либо чтение не удалось.
    pub fn vault_files(&self, limit: u32, now_millis: i64) -> Result<Vec<FfiVaultFile>, FfiError> {
        // Состояние хранилища файлов — под своим замком клиента; замок ядра
        // (его держит сеть) здесь не нужен — экран хранилища не ждёт отправку.
        let client = &self.client;

        let files = guard(|| client.vault_files(limit, Timestamp::from_millis(now_millis)))?;

        Ok(files
            .into_iter()
            .map(|row| FfiVaultFile {
                file_id: row.file_id.to_string(),
                name: row.name,
                size: row.size,
                created_at_millis: row.created_at.as_millis(),
                location: row.location,
            })
            .collect())
    }

    /// Кладёт файл в vault и отдаёт шифроблоб для записи на диск.
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — vault закрыт либо шифрование не удалось.
    pub fn add_vault_file(
        &self,
        name: String,
        contents: Vec<u8>,
        location: String,
        now_millis: i64,
    ) -> Result<FfiSealedVaultFile, FfiError> {
        let client = self.client()?;

        let sealed = guard(|| {
            client.add_vault_file(
                &name,
                &contents,
                &location,
                Timestamp::from_millis(now_millis),
                &mut rand_core::OsRng,
            )
        })?;

        Ok(FfiSealedVaultFile {
            file_id: sealed.file_id.to_string(),
            ciphertext: sealed.ciphertext,
        })
    }

    /// Расшифровывает файл vault.
    ///
    /// `ciphertext` — содержимое блоба, прочитанное платформой
    /// по пути из [`FfiVaultFile::location`].
    ///
    /// # Errors
    ///
    /// [`FfiError::InvalidArgument`] — идентификатор не разбирается;
    /// [`FfiError::Core`] — vault закрыт либо блоб подменён.
    pub fn open_vault_file(
        &self,
        file_id: String,
        ciphertext: Vec<u8>,
        now_millis: i64,
    ) -> Result<Vec<u8>, FfiError> {
        let parsed = parse_file_id(&file_id)?;
        let client = self.client()?;

        guard(|| client.open_vault_file(&parsed, &ciphertext, Timestamp::from_millis(now_millis)))
    }

    /// Убирает файл из vault и отдаёт путь к его блобу.
    ///
    /// Сам файл с диска стирает платформа: файловой системы ядро
    /// не касается.
    ///
    /// # Errors
    ///
    /// [`FfiError::InvalidArgument`] — идентификатор не разбирается;
    /// [`FfiError::Core`] — vault закрыт либо удаление не удалось.
    pub fn delete_vault_file(
        &self,
        file_id: String,
        now_millis: i64,
    ) -> Result<Option<String>, FfiError> {
        let parsed = parse_file_id(&file_id)?;
        let client = self.client()?;

        guard(|| client.delete_vault_file(&parsed, Timestamp::from_millis(now_millis)))
    }
}

/// Разбирает идентификатор файла vault.
fn parse_file_id(raw: &str) -> Result<MessageId, FfiError> {
    uuid::Uuid::parse_str(raw)
        .map(MessageId::from_uuid)
        .map_err(|_| FfiError::InvalidArgument)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Сгенерированный ключ выглядит так, как обещано разделом 12.2.
    #[test]
    fn generated_key_has_the_promised_shape() {
        let key = generate_recovery_key().expect("ключ");

        assert_eq!(key.group_count, 13);
        assert!(key.display.starts_with("GASAPP-"));
        assert_eq!(
            key.display.split('-').count(),
            14,
            "приставка и 13 групп: {}",
            key.display
        );
    }

    /// Свой же ключ проходит проверку.
    #[test]
    fn generated_key_validates() {
        let key = generate_recovery_key().expect("ключ");

        assert!(validate_recovery_key(key.display));
    }

    /// 🔐 Опечатка отвергается проверкой.
    #[test]
    fn typo_fails_validation() {
        let key = generate_recovery_key().expect("ключ");

        assert!(!validate_recovery_key(format!("{}X", key.display)));
        assert!(!validate_recovery_key("не ключ вовсе".to_owned()));
        assert!(!validate_recovery_key(String::new()));
    }

    /// Подтверждение группы принимает верный ввод.
    #[test]
    fn group_check_accepts_the_right_group() {
        let key = generate_recovery_key().expect("ключ");
        let third = key
            .display
            .split('-')
            .nth(4)
            .expect("четвёртая группа")
            .to_owned();

        assert!(check_recovery_key_group(key.display.clone(), 3, third.clone()).expect("сверка"));
        assert!(!check_recovery_key_group(key.display, 3, "ZZZZ".to_owned()).expect("сверка"));
    }

    /// Номер группы вне диапазона — ошибка аргумента.
    #[test]
    fn group_index_out_of_range_is_an_error() {
        let key = generate_recovery_key().expect("ключ");

        assert!(matches!(
            check_recovery_key_group(key.display, 99, "ZZZZ".to_owned()),
            Err(FfiError::InvalidArgument)
        ));
    }

    /// Мусор вместо ключа не доходит до сверки групп.
    #[test]
    fn garbage_key_is_rejected_before_group_check() {
        assert!(matches!(
            check_recovery_key_group("мусор".to_owned(), 0, "ZZZZ".to_owned()),
            Err(FfiError::InvalidArgument)
        ));
    }

    /// Идентификатор файла разбирается только как UUID.
    #[test]
    fn file_id_must_be_a_uuid() {
        assert!(parse_file_id("не uuid").is_err());
        assert!(parse_file_id(&MessageId::generate().to_string()).is_ok());
    }
}

impl Messenger {
    /// Шаги 2 и 3 копии (`BackupService::plan`): ключ выводится без
    /// замков, звено собирается под замком записи.
    fn seal_step(
        &self,
        plan: &gasapp_core::BackupPlan,
        key: &RecoveryKey,
        fresh: bool,
        device_label: Option<&str>,
        now_millis: i64,
    ) -> Result<gasapp_core::BackupOutcome, FfiError> {
        let prepared = guard(|| plan.prepare(key, fresh, &mut rand_core::OsRng))?;
        let writer = self.writer()?;
        guard(|| {
            writer.seal_backup(
                prepared,
                device_label,
                Timestamp::from_millis(now_millis),
                &mut rand_core::OsRng,
            )
        })
    }
}

/// Звеньев в ячейке на сервере, после которых копия начинается заново
/// полным снимком: при ежедневной копии — раз в неделю.
///
/// 🔐 На сервере у человека одна копия — полный снимок и изменения за
/// дни после него; новый снимок заменяет все прежние звенья разом. Пока
/// его нет, в старом снимке живёт и то, что человек уже удалил на
/// телефоне. Решение владельца (2026-12-16): на сервере — только свежая
/// копия. Прежде новый снимок шёл раз в 30 звеньев (как у копий файлом,
/// `gasapp_core::backup::INCREMENTS_BEFORE_FULL`) — до месяца.
const SERVER_LINKS_BEFORE_FULL: usize = 7;

/// Секрет ячейки на сервере из записи recovery key.
fn slot_secret(recovery_key: &str) -> Result<String, FfiError> {
    let key = RecoveryKey::parse(recovery_key).map_err(|_| FfiError::InvalidArgument)?;
    guard(|| gasapp_backup::server::slot_secret_hex(&key))
}

/// Последнее звено цепочки в ячейке, если звенья идут подряд с нуля.
fn chain_end(links: &[gasapp_net::ServerBackupLink]) -> Option<u32> {
    let contiguous = links
        .iter()
        .enumerate()
        .all(|(index, link)| u32::try_from(index).ok() == Some(link.generation));
    if !contiguous {
        return None;
    }
    links.last().map(|link| link.generation)
}

#[cfg(test)]
mod server_tests {
    use super::chain_end;
    use gasapp_net::ServerBackupLink;

    fn links(generations: &[u32]) -> Vec<ServerBackupLink> {
        generations
            .iter()
            .map(|&generation| ServerBackupLink {
                generation,
                size: 1,
            })
            .collect()
    }

    #[test]
    fn only_contiguous_chains_have_an_end() {
        assert_eq!(chain_end(&links(&[])), None);
        assert_eq!(chain_end(&links(&[0])), Some(0));
        assert_eq!(chain_end(&links(&[0, 1, 2])), Some(2));
        assert_eq!(chain_end(&links(&[1, 2])), None);
        assert_eq!(chain_end(&links(&[0, 2])), None);
    }
}

/// Копия на сервер целиком — против поддельного сервера с правилами
/// настоящих ячеек (`server/gasapp-server-db/src/backups.rs`).
#[cfg(test)]
mod server_flow_tests {
    use std::collections::{BTreeMap, HashMap};
    use std::sync::{Arc, Mutex};

    use crate::messenger::{
        FfiHeader, FfiHttpResponse, FfiTransportError, HttpTransport, Messenger,
    };

    /// Ячейки в памяти: звено `n` — только поверх `n − 1` или вместо `n`,
    /// `0` начинает ячейку заново.
    #[derive(Default)]
    struct FakeServer {
        slots: Mutex<HashMap<String, BTreeMap<u32, Vec<u8>>>>,
        /// Следующая загрузка «теряется»: звено доходит, ответ — нет…
        drop_next_put: Mutex<bool>,
    }

    fn reply(status: u16, body: String, binary: Vec<u8>) -> FfiHttpResponse {
        FfiHttpResponse {
            status,
            body,
            binary_body: binary,
        }
    }

    impl HttpTransport for FakeServer {
        fn execute(
            &self,
            method: String,
            path: String,
            _body: Option<String>,
            binary_body: Option<Vec<u8>>,
            headers: Vec<FfiHeader>,
            anonymous: bool,
            _group: u32,
        ) -> Result<FfiHttpResponse, FfiTransportError> {
            assert!(anonymous, "копия ходит анонимно");
            let secret = headers
                .iter()
                .find(|header| header.name == "x-gasapp-backup-key")
                .map(|header| header.value.clone())
                .expect("секрет ячейки в заголовке");
            assert_eq!(secret.len(), 64);
            assert!(!path.contains(&secret), "секрет не в пути");

            let mut slots = self.slots.lock().unwrap();
            let generation = path
                .strip_prefix("/v1/backups/")
                .map(|raw| raw.parse::<u32>().unwrap());
            match (method.as_str(), generation) {
                ("GET", None) => {
                    let links: Vec<String> = slots
                        .get(&secret)
                        .map(|slot| {
                            slot.iter()
                                .map(|(generation, payload)| {
                                    format!(
                                        r#"{{"generation":{generation},"size":{}}}"#,
                                        payload.len()
                                    )
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    Ok(reply(200, format!("[{}]", links.join(",")), Vec::new()))
                }
                ("GET", Some(generation)) => Ok(slots
                    .get(&secret)
                    .and_then(|slot| slot.get(&generation))
                    .map_or_else(
                        || reply(404, String::new(), Vec::new()),
                        |payload| reply(200, String::new(), payload.clone()),
                    )),
                ("PUT", Some(generation)) => {
                    assert!(
                        headers
                            .iter()
                            .any(|header| header.name == "x-gasapp-upload-pow"),
                        "работа над звеном"
                    );
                    let payload = binary_body.expect("звено сырыми байтами");
                    if generation == 0 {
                        slots.insert(secret, BTreeMap::from([(0, payload)]));
                    } else {
                        let Some(slot) = slots.get_mut(&secret) else {
                            return Ok(reply(404, String::new(), Vec::new()));
                        };
                        let last = slot.keys().next_back().copied();
                        if last != Some(generation - 1) && last != Some(generation) {
                            return Ok(reply(409, String::new(), Vec::new()));
                        }
                        slot.insert(generation, payload);
                    }
                    let mut dropped = self.drop_next_put.lock().unwrap();
                    if *dropped {
                        *dropped = false;
                        return Err(FfiTransportError::Network);
                    }
                    Ok(reply(204, String::new(), Vec::new()))
                }
                ("DELETE", None) => {
                    slots.remove(&secret);
                    Ok(reply(204, String::new(), Vec::new()))
                }
                other => panic!("неожиданный запрос {other:?}"),
            }
        }
    }

    fn open(server: &Arc<FakeServer>, dir: &tempfile::TempDir, name: &str) -> Messenger {
        let path = dir.path().join(name).to_string_lossy().into_owned();
        Messenger::open(
            path,
            vec![7; 32],
            Arc::clone(server) as Arc<dyn HttpTransport>,
        )
        .expect("база открывается")
    }

    fn generations(server: &FakeServer, key: &str) -> Vec<u32> {
        let secret = super::slot_secret(key).unwrap();
        server
            .slots
            .lock()
            .unwrap()
            .get(&secret)
            .map(|slot| slot.keys().copied().collect())
            .unwrap_or_default()
    }

    #[test]
    fn automatic_backup_survives_a_lost_upload_and_restores_on_a_new_phone() {
        let server = Arc::new(FakeServer::default());
        let dir = tempfile::tempdir().unwrap();
        let phone = open(&server, &dir, "phone.db");
        let key = crate::backup::generate_recovery_key().unwrap().display;

        phone
            .set_setting_bool("backup_probe".to_owned(), true)
            .unwrap();
        assert_eq!(phone.server_backup_info(key.clone()).unwrap().links, 0);

        // Первый раз — полный снимок, дальше — инкремент.
        let first = phone
            .backup_to_server(key.clone(), None, false, 1_000)
            .unwrap();
        assert!(first.stored && first.is_full && first.generation == 0);
        let second = phone
            .backup_to_server(key.clone(), None, false, 2_000)
            .unwrap();
        assert!(second.stored && !second.is_full && second.generation == 1);
        assert_eq!(generations(&server, &key), vec![0, 1]);

        // Звено 2 дошло, а ответ на него — нет: ошибка сети. Следующая
        // копия видит в ячейке ровно то, что помнит, и идёт инкрементом.
        *server.drop_next_put.lock().unwrap() = true;
        assert!(phone
            .backup_to_server(key.clone(), None, false, 3_000)
            .is_err());
        let third = phone
            .backup_to_server(key.clone(), None, false, 3_500)
            .unwrap();
        assert!(third.stored && !third.is_full && third.generation == 3);
        assert_eq!(generations(&server, &key), vec![0, 1, 2, 3]);

        // Звено 3 не дошло вовсе: устройство помнит 3, в ячейке — до 2.
        server.slots.lock().unwrap().values_mut().for_each(|slot| {
            slot.remove(&3);
        });

        // Следующая копия видит расхождение и начинает заново.
        let restarted = phone
            .backup_to_server(key.clone(), None, false, 4_000)
            .unwrap();
        assert!(restarted.stored && restarted.is_full && restarted.generation == 0);
        assert_eq!(generations(&server, &key), vec![0]);
        let after = phone
            .backup_to_server(key.clone(), None, false, 5_000)
            .unwrap();
        assert_eq!(after.generation, 1);

        let info = phone.server_backup_info(key.clone()).unwrap();
        assert_eq!(info.links, 2);
        assert!(info.bytes > 0);

        // Новый телефон: пустая база не стирает копию.
        let new_phone = open(&server, &dir, "new.db");
        let refused = new_phone
            .backup_to_server(key.clone(), None, false, 6_000)
            .unwrap();
        assert!(!refused.stored);
        assert_eq!(generations(&server, &key), vec![0, 1]);

        // Ключ — и переписка на месте.
        let links = new_phone.fetch_server_backup(key.clone()).unwrap();
        assert_eq!(links.len(), 2);
        let restored = new_phone.restore_backup(key.clone(), links, 7_000).unwrap();
        assert_eq!(restored.links, 2);
        assert!(new_phone
            .setting_bool("backup_probe".to_owned(), false)
            .unwrap());

        // После восстановления телефон продолжает копию сам — заново.
        let continued = new_phone
            .backup_to_server(key.clone(), None, true, 8_000)
            .unwrap();
        assert!(continued.stored && continued.is_full);
        assert_eq!(generations(&server, &key), vec![0]);

        // Удаление убирает ячейку.
        new_phone.delete_server_backup(key.clone()).unwrap();
        assert_eq!(new_phone.server_backup_info(key).unwrap().links, 0);
    }

    /// 🔐 Неделя ежедневных копий — и следующая идёт свежим полным
    /// снимком: на сервере остаётся только он.
    #[test]
    fn a_week_of_changes_is_folded_into_a_fresh_snapshot() {
        let server = Arc::new(FakeServer::default());
        let dir = tempfile::tempdir().unwrap();
        let phone = open(&server, &dir, "phone.db");
        let key = crate::backup::generate_recovery_key().unwrap().display;

        for day in 0..super::SERVER_LINKS_BEFORE_FULL {
            phone.set_setting_bool(format!("day_{day}"), true).unwrap();
            let made = phone
                .backup_to_server(key.clone(), None, false, 1_000)
                .unwrap();
            assert_eq!(made.is_full, day == 0, "день {day}");
        }
        assert_eq!(
            generations(&server, &key).len(),
            super::SERVER_LINKS_BEFORE_FULL
        );

        let fresh = phone
            .backup_to_server(key.clone(), None, false, 2_000)
            .unwrap();
        assert!(fresh.stored && fresh.is_full && fresh.generation == 0);
        assert_eq!(
            generations(&server, &key),
            vec![0],
            "прежние звенья заменены"
        );

        // Свежий снимок — целая копия: новый телефон получает всё.
        let new_phone = open(&server, &dir, "new.db");
        let links = new_phone.fetch_server_backup(key.clone()).unwrap();
        new_phone.restore_backup(key, links, 3_000).unwrap();
        assert!(new_phone.setting_bool("day_6".to_owned(), false).unwrap());
    }
}

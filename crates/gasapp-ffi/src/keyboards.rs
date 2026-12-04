// SPDX-License-Identifier: Apache-2.0

//! Кнопки под сообщениями на границе с платформой.
//!
//! Интерфейс получает только подписи и вид кнопки: ни данных, которые
//! кнопка отправит, ни ссылки до нажатия. Ссылку ядро отдаёт в ответ на
//! нажатие — и интерфейс обязан показать её человеку целиком, прежде
//! чем открыть.

use gasapp_types::{MessageId, Timestamp};

use crate::messenger::Messenger;
use crate::{guard, FfiError};

/// Кнопка под сообщением.
///
/// 🔐 Подпись написал собеседник: показывать можно, доверять — нет.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiMessageButton {
    /// Подпись.
    pub label: String,
    /// Кнопка открывает ссылку, а не отправляет данные автору.
    pub is_link: bool,
    /// Кнопка открывает мини-приложение внутри GasApp (`web_app_launch`).
    pub is_web_app: bool,
}

/// Запуск мини-приложения (`web_app_launch`).
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiWebAppLaunch {
    /// Адрес сайта из кнопки бота (`https://…`).
    pub url: String,
    /// Данные запуска для страницы (`GasApp.WebApp.initData`): подписаны
    /// ключом этого устройства, бот проверяет их сам.
    pub init_data: String,
    /// Имя бота.
    pub bot_username: String,
}

/// Сообщение переписки для экрана: само сообщение, описания вложений и
/// кнопки бота (`chat_page`).
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiChatItem {
    /// Сообщение.
    pub message: crate::messenger::FfiMessage,
    /// Описания вложений — те же байты, что у `attachments_of`.
    pub attachments: Vec<Vec<u8>>,
    /// Ряды кнопок; пусто — кнопок нет (у своих сообщений — всегда).
    pub buttons: Vec<Vec<FfiMessageButton>>,
}

fn button_rows(keyboard: gasapp_protocol::keyboard::Keyboard) -> Vec<Vec<FfiMessageButton>> {
    keyboard
        .rows
        .into_iter()
        .map(|row| {
            row.into_iter()
                .map(|button| FfiMessageButton {
                    label: button.label,
                    is_link: matches!(
                        button.action,
                        gasapp_protocol::keyboard::ButtonAction::Url(_)
                    ),
                    is_web_app: matches!(
                        button.action,
                        gasapp_protocol::keyboard::ButtonAction::WebApp(_)
                    ),
                })
                .collect()
        })
        .collect()
}

fn message_id(raw: &str) -> Result<MessageId, FfiError> {
    uuid::Uuid::parse_str(raw)
        .map(MessageId::from_uuid)
        .map_err(|_| FfiError::InvalidArgument)
}

#[uniffi::export]
impl Messenger {
    /// Переписка для экрана одним вызовом: сообщения от старых к новым
    /// вместе с вложениями и кнопками. Прежде экран звал `attachments_of`
    /// и `message_buttons` на каждое сообщение — сотни обращений к базе
    /// при каждом обновлении. Без сети.
    ///
    /// # Errors
    ///
    /// [`FfiError::InvalidArgument`] — идентификатор чата не разбирается;
    /// [`FfiError::Core`] — чтение хранилища не удалось.
    pub fn chat_page(&self, chat_id: String, limit: u32) -> Result<Vec<FfiChatItem>, FfiError> {
        let parsed = uuid::Uuid::parse_str(&chat_id).map_err(|_| FfiError::InvalidArgument)?;
        // Истёкшее — удалить до показа (`Messenger::purge_due`).
        self.purge_due();
        let client = self.reader()?;
        let items = guard(|| client.chat_page(&gasapp_types::ChatId::from_uuid(parsed), limit))?;
        items
            .into_iter()
            .map(|item| {
                let attachments = item
                    .attachments
                    .iter()
                    .map(|descriptor| descriptor.to_bytes().map_err(FfiError::from))
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(FfiChatItem {
                    message: item.message.into(),
                    attachments,
                    buttons: item.keyboard.map(button_rows).unwrap_or_default(),
                })
            })
            .collect()
    }

    /// Ряды кнопок под сообщением; пусто — кнопок нет. Без сети.
    ///
    /// # Errors
    ///
    /// [`FfiError::InvalidArgument`] — идентификатор не разбирается;
    /// [`FfiError::Core`] — чтение хранилища не удалось.
    pub fn message_buttons(
        &self,
        message_id_text: String,
    ) -> Result<Vec<Vec<FfiMessageButton>>, FfiError> {
        let id = message_id(&message_id_text)?;
        let client = self.reader()?;

        guard(|| client.message_keyboard(&id)).map(|keyboard| {
            keyboard.map_or_else(Vec::new, |keyboard| {
                keyboard
                    .rows
                    .into_iter()
                    .map(|row| {
                        row.into_iter()
                            .map(|button| FfiMessageButton {
                                label: button.label,
                                is_link: matches!(
                                    button.action,
                                    gasapp_protocol::keyboard::ButtonAction::Url(_)
                                ),
                                is_web_app: matches!(
                                    button.action,
                                    gasapp_protocol::keyboard::ButtonAction::WebApp(_)
                                ),
                            })
                            .collect()
                    })
                    .collect()
            })
        })
    }

    /// Открывает мини-приложение из кнопки под сообщением бота: адрес и
    /// данные запуска, подписанные ключом этого устройства. Без сети.
    ///
    /// # Errors
    ///
    /// [`FfiError::InvalidArgument`] — идентификатор не разбирается;
    /// [`FfiError::Core`] — кнопки нет либо это не мини-приложение.
    pub fn web_app_launch(
        &self,
        message_id_text: String,
        row: u32,
        column: u32,
        now_millis: i64,
    ) -> Result<FfiWebAppLaunch, FfiError> {
        let id = message_id(&message_id_text)?;
        let client = self.client()?;
        let launch = guard(|| {
            client.web_app_launch(
                &id,
                row,
                column,
                Timestamp::from_millis(now_millis),
                &mut rand_core::OsRng,
            )
        })?;
        Ok(FfiWebAppLaunch {
            url: launch.url,
            init_data: launch.init_data,
            bot_username: launch.bot_username,
        })
    }

    /// Данные мини-приложения боту (`GasApp.WebApp.sendData`): сквозным
    /// шифрованием, как нажатие кнопки. Сетевой вызов.
    ///
    /// # Errors
    ///
    /// [`FfiError::InvalidArgument`] — идентификатор не разбирается;
    /// [`FfiError::Core`] — данных больше 4 КиБ, мини-приложения под
    /// сообщением нет либо сеть недоступна.
    pub fn send_web_app_data(
        &self,
        message_id_text: String,
        data: Vec<u8>,
        now_millis: i64,
    ) -> Result<(), FfiError> {
        let id = message_id(&message_id_text)?;
        let client = self.client()?;
        guard(|| {
            client.send_web_app_data(
                &id,
                &data,
                Timestamp::from_millis(now_millis),
                &mut rand_core::OsRng,
            )
        })
    }

    /// Нажимает кнопку под сообщением собеседника.
    ///
    /// Кнопка со ссылкой возвращает ссылку и ничего не отправляет:
    /// открыть её или нет, решает человек. Кнопка с данными отправляет
    /// их автору сообщения (сетевой вызов) и возвращает `None`.
    ///
    /// 🔐 Нажатие кнопки с данными сообщает автору, что человек сейчас
    /// у телефона, — как любой ответ.
    ///
    /// # Errors
    ///
    /// [`FfiError::InvalidArgument`] — идентификатор не разбирается;
    /// [`FfiError::Core`] — кнопки уже нет либо отправка не удалась.
    pub fn press_message_button(
        &self,
        message_id_text: String,
        row: u32,
        column: u32,
        now_millis: i64,
    ) -> Result<Option<String>, FfiError> {
        let id = message_id(&message_id_text)?;
        let client = self.client()?;

        guard(|| {
            client.press_button(
                &id,
                row,
                column,
                Timestamp::from_millis(now_millis),
                &mut rand_core::OsRng,
            )
        })
    }
}

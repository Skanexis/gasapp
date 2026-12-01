// SPDX-License-Identifier: Apache-2.0

//! Мини-приложения: сайт, который бот открывает внутри GasApp кнопкой
//! `web_app` (как Web Apps в Telegram).
//!
//! # Кто открыл — без сервера
//!
//! В Telegram данные запуска (`initData`) подписывает сервер токеном
//! бота: сервер знает, кто открыл приложение. В GasApp сервер переписки не
//! видит, поэтому данные запуска подписывает **сам телефон** ключом своего
//! устройства ([`Client::web_app_launch`]). Бот проверяет подпись ключом,
//! который знает из переписки с этим человеком
//! ([`Client::verify_web_app_data`]), — без сервера и без доверия ему.
//!
//! Подписано: имя бота и человека, сообщение с кнопкой, источник сайта
//! (`https://хост[:порт]`), время и случайное число. Чужой сайт, которому
//! страница передаст строку, её не использует: проверка требует свой
//! источник и свежесть.
//!
//! # Данные обратно
//!
//! `GasApp.WebApp.sendData(...)` уходит боту сквозным шифрованием
//! ([`Content::WebAppData`]), как нажатие кнопки, и принимается, только
//! если под этим сообщением бот сам предложил мини-приложение.
//!
//! 🔐 Сайт мини-приложения — чужой код. Ключей, переписки и иного он не
//! получает: только подписанную строку запуска и то, что человек введёт.

use gasapp_net::client::Transport;
use gasapp_protocol::content::Content;
use gasapp_protocol::keyboard::{ButtonAction, Keyboard, MAX_WEB_APP_DATA_BYTES};
use gasapp_protocol::xeddsa::montgomery;
use gasapp_storage::keyboards::StoredCallback;
use gasapp_types::{ChatId, GasAppError, MessageId, PublicKeyBytes, Result, Timestamp};
use rand_core::{CryptoRng, RngCore};

use super::{hex, unhex, Client};

/// Разделитель домена подписи: подпись запуска мини-приложения не
/// годится ни для чего другого.
const DOMAIN: &str = "gasapp-webapp-v1";

/// Сколько данные запуска годны для проверки ботом.
pub const WEB_APP_DATA_TTL_SECS: i64 = 24 * 60 * 60;

/// Что нужно экрану мини-приложения.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebAppLaunch {
    /// Адрес сайта (`https://…`) — из кнопки бота.
    pub url: String,
    /// Данные запуска для страницы (`GasApp.WebApp.initData`).
    pub init_data: String,
    /// Имя бота.
    pub bot_username: String,
}

/// Кто открыл мини-приложение — по проверенным данным запуска.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebAppUser {
    /// Имя человека.
    pub username: String,
    /// Чат бота с ним.
    pub chat_id: ChatId,
    /// Сообщение бота с кнопкой.
    pub message_id: MessageId,
    /// Когда открыто, секунды Unix.
    pub auth_date: i64,
}

/// Источник адреса: `https://хост[:порт]`.
fn origin_of(url: &str) -> Result<String> {
    let rest = url.strip_prefix("https://").ok_or(GasAppError::Malformed)?;
    let host = rest
        .split(['/', '?', '#'])
        .next()
        .filter(|host| !host.is_empty() && !host.contains('@'))
        .ok_or(GasAppError::Malformed)?;
    let host = host.to_ascii_lowercase();
    // Порт по умолчанию источник не называет.
    let host = host.strip_suffix(":443").unwrap_or(&host);
    Ok(format!("https://{host}"))
}

/// Поля данных запуска в подписываемом порядке.
const FIELDS: [&str; 7] = [
    "bot",
    "user",
    "chat",
    "origin",
    "auth_date",
    "nonce",
    "device_key",
];

/// Строка, которая подписывается: домен и поля `ключ=значение` по строкам.
fn check_string(values: &[(&str, String)]) -> String {
    let mut text = String::from(DOMAIN);
    for (key, value) in values {
        text.push('\n');
        text.push_str(key);
        text.push('=');
        text.push_str(value);
    }
    text
}

/// Кодирует значение для строки запроса: только безопасные знаки как есть.
fn encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            use std::fmt::Write as _;
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

fn decode(value: &str) -> Result<String> {
    let mut out = Vec::with_capacity(value.len());
    let mut bytes = value.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let pair = [
                bytes.next().ok_or(GasAppError::Malformed)?,
                bytes.next().ok_or(GasAppError::Malformed)?,
            ];
            let text = std::str::from_utf8(&pair).map_err(|_| GasAppError::Malformed)?;
            out.push(u8::from_str_radix(text, 16).map_err(|_| GasAppError::Malformed)?);
        } else {
            out.push(byte);
        }
    }
    String::from_utf8(out).map_err(|_| GasAppError::Malformed)
}

/// Секунды Unix из момента.
fn unix_secs(now: Timestamp) -> i64 {
    now.as_millis().div_euclid(1000)
}

impl<T: Transport> Client<T> {
    /// Данные запуска мини-приложения из кнопки `web_app` под сообщением
    /// бота: адрес из кнопки и строка, подписанная ключом этого устройства.
    /// Без сети.
    ///
    /// # Errors
    ///
    /// * [`GasAppError::SessionNotFound`] — кнопки нет, это не
    ///   мини-приложение либо собеседник чата неизвестен;
    /// * [`GasAppError::Malformed`] — адрес негодный.
    pub fn web_app_launch<R: RngCore + CryptoRng>(
        &self,
        message_id: &MessageId,
        row: u32,
        column: u32,
        now: Timestamp,
        rng: &mut R,
    ) -> Result<WebAppLaunch> {
        let stored = self
            .storage
            .message_keyboard(message_id)?
            .filter(|stored| !stored.outgoing)
            .ok_or(GasAppError::SessionNotFound)?;
        let keyboard = Keyboard::from_bytes(&stored.keyboard)?;
        let button = usize::try_from(row)
            .ok()
            .zip(usize::try_from(column).ok())
            .and_then(|(row, column)| keyboard.button(row, column))
            .ok_or(GasAppError::SessionNotFound)?;
        let ButtonAction::WebApp(url) = &button.action else {
            return Err(GasAppError::SessionNotFound);
        };

        let bot = self.peer_of_chat(&stored.chat_id)?;
        let user = self.own_username()?.ok_or(GasAppError::Uninitialized)?;
        let (identity, _) = self.load_identity()?;
        let mut nonce = [0u8; 16];
        rng.fill_bytes(&mut nonce);

        let values: Vec<(&str, String)> = FIELDS
            .iter()
            .zip([
                bot.clone(),
                user,
                message_id.to_string(),
                origin_of(url)?,
                unix_secs(now).to_string(),
                hex(&nonce),
                hex(identity.public().public().as_bytes()),
            ])
            .map(|(key, value)| (*key, value))
            .collect();

        let private = gasapp_types::PrivateKeyBytes::new(*identity.private().expose_secret());
        let signature = montgomery::sign(&private, check_string(&values).as_bytes())?;

        let mut init_data = values
            .iter()
            .map(|(key, value)| format!("{key}={}", encode(value)))
            .collect::<Vec<_>>()
            .join("&");
        init_data.push_str("&signature=");
        init_data.push_str(&hex(&signature));

        Ok(WebAppLaunch {
            url: url.clone(),
            init_data,
            bot_username: bot,
        })
    }

    /// Отправляет боту данные мини-приложения (`GasApp.WebApp.sendData`).
    ///
    /// # Errors
    ///
    /// * [`GasAppError::Malformed`] — данных больше предела;
    /// * [`GasAppError::SessionNotFound`] — под сообщением нет
    ///   мини-приложения;
    /// * те же, что у отправки сообщения.
    pub fn send_web_app_data<R: RngCore + CryptoRng>(
        &self,
        message_id: &MessageId,
        data: &[u8],
        now: Timestamp,
        rng: &mut R,
    ) -> Result<()> {
        if data.len() > MAX_WEB_APP_DATA_BYTES {
            return Err(GasAppError::Malformed);
        }
        let stored = self
            .storage
            .message_keyboard(message_id)?
            .filter(|stored| !stored.outgoing)
            .ok_or(GasAppError::SessionNotFound)?;
        if !Keyboard::from_bytes(&stored.keyboard)?.has_web_app() {
            return Err(GasAppError::SessionNotFound);
        }
        let bot = self.peer_of_chat(&stored.chat_id)?;
        self.send_content(
            &bot,
            &Content::WebAppData {
                target: *message_id.as_uuid().as_bytes(),
                data: data.to_vec(),
            },
            now,
            rng,
        )?;
        Ok(())
    }

    /// Проверяет данные запуска, которые страница мини-приложения передала
    /// своему серверу (сторона бота). `origin` — источник сайта бота
    /// (`https://хост[:порт]`): чужой сайт данные запуска не использует.
    ///
    /// 🔐 Ключ подписи обязан быть ключом этого человека, известным боту
    /// из переписки: ключ аккаунта либо его подключённого устройства.
    /// Сообщение — бота, в чате с ним и с мини-приложением.
    ///
    /// # Errors
    ///
    /// [`GasAppError::InvalidSignature`] — подпись, ключ, имя, сообщение,
    /// источник или срок не сходятся; [`GasAppError::Malformed`] —
    /// строка не разбирается.
    pub fn verify_web_app_data(
        &self,
        init_data: &str,
        origin: &str,
        now: Timestamp,
    ) -> Result<WebAppUser> {
        let mut fields: Vec<(String, String)> = Vec::new();
        for pair in init_data.split('&') {
            let (key, value) = pair.split_once('=').ok_or(GasAppError::Malformed)?;
            fields.push((key.to_owned(), decode(value)?));
        }
        let get = |name: &str| -> Result<String> {
            let mut found = fields.iter().filter(|(key, _)| key == name);
            let value = found.next().ok_or(GasAppError::Malformed)?.1.clone();
            // Повтор поля — подложенная строка.
            if found.next().is_some() {
                return Err(GasAppError::Malformed);
            }
            Ok(value)
        };

        let values: Vec<(&str, String)> = FIELDS
            .iter()
            .map(|key| get(key).map(|value| (*key, value)))
            .collect::<Result<_>>()?;
        let signature = unhex(&get("signature")?)?;
        let value_of = |name: &str| {
            values
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| value.clone())
                .unwrap_or_default()
        };

        let device_key = <[u8; 32]>::try_from(unhex(&value_of("device_key"))?.as_slice())
            .map(PublicKeyBytes::new)
            .map_err(|_| GasAppError::Malformed)?;
        montgomery::verify(&device_key, check_string(&values).as_bytes(), &signature)
            .map_err(|_| GasAppError::InvalidSignature)?;

        // Свой ли это бот, свой ли сайт, свежо ли.
        let own = self.own_username()?.ok_or(GasAppError::Uninitialized)?;
        let origin = origin_of(&format!("{}/", origin.trim_end_matches('/')))?;
        let auth_date: i64 = value_of("auth_date")
            .parse()
            .map_err(|_| GasAppError::Malformed)?;
        let age = unix_secs(now).saturating_sub(auth_date);
        if value_of("bot") != own
            || value_of("origin") != origin
            || !(-300..=WEB_APP_DATA_TTL_SECS).contains(&age)
        {
            return Err(GasAppError::InvalidSignature);
        }

        // Ключ — этого человека: его аккаунт либо его устройство.
        let username = value_of("user");
        let account = self
            .storage
            .contact_identity_by_username(&username)?
            .and_then(|bytes| <[u8; 32]>::try_from(bytes.as_slice()).ok())
            .map(PublicKeyBytes::new)
            .ok_or(GasAppError::InvalidSignature)?;
        let owner = if device_key == account {
            Some(account)
        } else {
            self.storage.account_of_device(&device_key)?
        };
        if owner != Some(account) {
            return Err(GasAppError::InvalidSignature);
        }

        // Сообщение — бота, в чате с этим человеком, с мини-приложением.
        let message_id = MessageId::from_uuid(
            uuid::Uuid::parse_str(&value_of("chat")).map_err(|_| GasAppError::Malformed)?,
        );
        let (identity, _) = self.load_identity()?;
        let chat_id = super::derive_chat_id(&self.own_account(&identity)?, &account);
        let offered = self
            .storage
            .message_keyboard(&message_id)?
            .filter(|stored| stored.outgoing && stored.chat_id == chat_id)
            .and_then(|stored| Keyboard::from_bytes(&stored.keyboard).ok())
            .is_some_and(|keyboard| keyboard.has_web_app());
        if !offered {
            return Err(GasAppError::InvalidSignature);
        }

        Ok(WebAppUser {
            username,
            chat_id,
            message_id,
            auth_date,
        })
    }

    /// Принимает данные мини-приложения к нашему сообщению (сторона бота).
    ///
    /// 🔐 Только если под этим сообщением в этом чате мы предложили
    /// мини-приложение.
    pub(super) fn accept_web_app_data(
        &self,
        chat_id: &ChatId,
        target: &MessageId,
        data: Vec<u8>,
        now: Timestamp,
    ) -> Result<()> {
        let offered = self
            .storage
            .message_keyboard(target)?
            .filter(|stored| stored.outgoing && stored.chat_id == *chat_id)
            .and_then(|stored| Keyboard::from_bytes(&stored.keyboard).ok())
            .is_some_and(|keyboard| keyboard.has_web_app());
        if !offered {
            return Ok(());
        }
        self.storage.push_button_callback(&StoredCallback {
            chat_id: *chat_id,
            message_id: *target,
            web_app: true,
            data,
            received_at: now,
        })
    }

    /// Имя собеседника чата.
    fn peer_of_chat(&self, chat_id: &ChatId) -> Result<String> {
        self.contacts()?
            .into_iter()
            .find(|contact| contact.chat_id == Some(*chat_id) && !contact.replaced)
            .and_then(|contact| contact.username)
            .ok_or(GasAppError::SessionNotFound)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn origins_and_encoding() {
        assert_eq!(
            origin_of("https://App.Example.org/start?x=1").unwrap(),
            "https://app.example.org"
        );
        assert_eq!(
            origin_of("https://example.org:8443").unwrap(),
            "https://example.org:8443"
        );
        assert_eq!(
            origin_of("https://example.org:443/x").unwrap(),
            "https://example.org"
        );
        assert!(origin_of("http://example.org").is_err());
        assert!(origin_of("https://u@evil.example/").is_err());
        let text = "a b&c=d/é";
        assert_eq!(decode(&encode(text)).unwrap(), text);
    }
}

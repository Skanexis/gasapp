// SPDX-License-Identifier: Apache-2.0

//! Токен уведомлений (ADR-040).
//!
//! В фоне приложение заперто PIN, и подписать запрос ему нечем. Поэтому
//! устройство заводит отдельный случайный токен: платформа хранит его
//! вне зашифрованной базы и по нему спрашивает сервер об очереди
//! устройства. Сервер получает SHA-256 токена; регистрация и
//! отзыв идут за подписью устройства.
//!
//! 🔐 По токену сервер отвечает «да» или «нет» и отдаёт сами конверты
//! очереди (`gasapp_ffi::spool`, 2026-12-29) — шифротекст, который без
//! ключей устройства не читается. Подтвердить приём, то есть удалить их с
//! сервера, или отправить что-либо токен не даёт.

use gasapp_net::api::{NotifyTokenRequest, PushTokenRequest};
use gasapp_net::client::Transport;
use gasapp_types::{GasAppError, Result, Timestamp};
use rand_core::{CryptoRng, RngCore};
use sha2::{Digest as _, Sha256};

use super::{hex, Client, DeviceSigner};

/// Длина токена уведомлений.
pub const NOTIFY_TOKEN_LEN: usize = 32;

/// Сколько держится отметка «этот токен сервер уже знает».
///
/// ⚡ Платформа называет токен при каждом запуске: APNs и FCM отдают
/// его приложению заново, и приложение послушно шло с ним на сервер —
/// в замерах `PUT /v1/push/*` набрал за сутки десять вызовов по две с
/// половиной секунды, и столько же `PUT /v1/notify/*`. Токен при этом
/// тот же. Теперь неизменный токен называется раз в сутки: столько же
/// нужно, чтобы починиться самому, если сервер его потеряет (смена
/// устройства, восстановление базы) — а перерегистрация устройства
/// отметку сбрасывает сразу ([`Client::forget_notify_memo`]).
const TOKEN_MEMO_TTL_MILLIS: i64 = 24 * 60 * 60 * 1000;

/// Отпечаток последнего названного серверу токена пушей.
const PUSH_MEMO_SETTING: &str = "notify.push.memo";

/// Когда его назвали, мс Unix.
const PUSH_MEMO_AT_SETTING: &str = "notify.push.at";

/// Отпечаток последнего названного серверу токена уведомлений.
const NOTIFY_MEMO_SETTING: &str = "notify.token.memo";

/// Когда его назвали, мс Unix.
const NOTIFY_MEMO_AT_SETTING: &str = "notify.token.at";

/// Отпечаток токена для отметки: восемь первых байт SHA-256.
///
/// 🔐 Сам токен провайдера в настройки не пишется: база зашифрована, но
/// держать в ней ещё одну копию токена незачем — для сравнения «тот же
/// или новый» хватает отпечатка.
fn fingerprint(parts: &[&str]) -> i64 {
    let mut digest = Sha256::new();
    for part in parts {
        digest.update(part.as_bytes());
        digest.update([0u8]);
    }
    let bytes = digest.finalize();
    let mut head = [0u8; 8];
    if let Some(found) = bytes.get(..8) {
        head.copy_from_slice(found);
    }

    i64::from_le_bytes(head)
}

/// Новый случайный токен уведомлений.
#[must_use]
pub fn new_notify_token<R: RngCore + CryptoRng>(rng: &mut R) -> [u8; NOTIFY_TOKEN_LEN] {
    let mut token = [0u8; NOTIFY_TOKEN_LEN];
    rng.fill_bytes(&mut token);
    token
}

impl<T: Transport> Client<T> {
    /// Называет серверу токен уведомлений этого устройства — хешем.
    ///
    /// # Errors
    ///
    /// * [`GasAppError::Malformed`] — токен не той длины;
    /// * [`GasAppError::Network`] — сервер недоступен.
    pub fn register_notify_token(&self, token: &[u8], now: Timestamp) -> Result<()> {
        if token.len() != NOTIFY_TOKEN_LEN {
            return Err(GasAppError::Malformed);
        }

        let digest = Sha256::digest(token);
        let memo = fingerprint(&["notify", &hex(&digest)]);
        if self.memo_is_fresh(NOTIFY_MEMO_SETTING, NOTIFY_MEMO_AT_SETTING, memo, now)? {
            return Ok(());
        }

        let (device_id, identity) = self.own_device()?;

        self.api.set_notify_token(
            &device_id,
            &NotifyTokenRequest {
                token_hash: hex(&digest),
            },
            &DeviceSigner::new(&identity, now),
        )?;
        self.remember_memo(NOTIFY_MEMO_SETTING, NOTIFY_MEMO_AT_SETTING, memo, now)
    }

    /// Отзывает токен уведомлений: сервер его забывает.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Network`] — сервер недоступен.
    pub fn unregister_notify_token(&self, now: Timestamp) -> Result<()> {
        let (device_id, identity) = self.own_device()?;

        self.forget_notify_memo()?;
        self.api
            .delete_notify_token(&device_id, &DeviceSigner::new(&identity, now))
    }

    /// Называет серверу токен пуш-уведомлений платформы (APNs, FCM).
    ///
    /// 🔐 Пуш пустой: сервер просит провайдера показать «Новое
    /// сообщение» и ничего больше. Провайдер видит факт и время, но не
    /// текст и не отправителя.
    ///
    /// # Errors
    ///
    /// * [`GasAppError::Malformed`] — токен не похож на токен провайдера;
    /// * [`GasAppError::Network`] — сервер недоступен.
    pub fn register_push_token(
        &self,
        provider: PushProvider,
        token: &str,
        now: Timestamp,
    ) -> Result<()> {
        if !provider.accepts(token) {
            return Err(GasAppError::Malformed);
        }

        let memo = fingerprint(&[provider.as_str(), token]);
        if self.memo_is_fresh(PUSH_MEMO_SETTING, PUSH_MEMO_AT_SETTING, memo, now)? {
            return Ok(());
        }

        let (device_id, identity) = self.own_device()?;

        self.api.set_push_token(
            &device_id,
            &PushTokenRequest {
                provider: provider.as_str().to_owned(),
                token: token.to_owned(),
            },
            &DeviceSigner::new(&identity, now),
        )?;
        self.remember_memo(PUSH_MEMO_SETTING, PUSH_MEMO_AT_SETTING, memo, now)
    }

    /// Отзывает токен пуш-уведомлений.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Network`] — сервер недоступен.
    pub fn unregister_push_token(&self, now: Timestamp) -> Result<()> {
        let (device_id, identity) = self.own_device()?;

        // Отметка снимается до запроса: даже если отзыв не дойдёт,
        // следующий токен назовётся серверу, а не промолчит.
        self.forget_notify_memo()?;
        self.api
            .delete_push_token(&device_id, &DeviceSigner::new(&identity, now))
    }

    /// Забывает отметки о названных токенах: оба назовутся серверу
    /// заново при следующем вызове.
    ///
    /// ⚠️ Звать там, где устройство на сервере меняется:
    /// регистрация, восстановление, привязка. Иначе отметка от
    /// прежнего устройства молчала бы сутки, а сервер не знал бы, куда
    /// посылать пуш.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Storage`] — запись не удалась.
    pub fn forget_notify_memo(&self) -> Result<()> {
        for key in [
            PUSH_MEMO_SETTING,
            PUSH_MEMO_AT_SETTING,
            NOTIFY_MEMO_SETTING,
            NOTIFY_MEMO_AT_SETTING,
        ] {
            self.set_setting_int(key, 0)?;
        }

        Ok(())
    }

    /// Назван ли серверу этот самый токен не дольше суток назад.
    fn memo_is_fresh(
        &self,
        memo_key: &str,
        at_key: &str,
        memo: i64,
        now: Timestamp,
    ) -> Result<bool> {
        if self.setting_int(memo_key, 0)? != memo {
            return Ok(false);
        }
        let at = self.setting_int(at_key, 0)?;
        let age = now.as_millis().saturating_sub(at);

        // Часы могли уйти назад: отрицательный возраст — «не знаю».
        Ok(at > 0 && (0..TOKEN_MEMO_TTL_MILLIS).contains(&age))
    }

    /// Запоминает названный токен и время.
    fn remember_memo(&self, memo_key: &str, at_key: &str, memo: i64, now: Timestamp) -> Result<()> {
        self.set_setting_int(memo_key, memo)?;
        self.set_setting_int(at_key, now.as_millis())
    }
}

/// Провайдер пуш-уведомлений.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushProvider {
    /// Apple, выпускная сборка.
    Apns,
    /// Apple, отладочная сборка (песочница APNs).
    ApnsSandbox,
    /// Apple, выпускная сборка, уведомления выключены: телефон будится
    /// забрать сообщение, но ничего не показывает.
    ApnsQuiet,
    /// То же для отладочной сборки.
    ApnsSandboxQuiet,
    /// Apple, выпускная сборка: уведомления выключены в приложении, пуш
    /// убирает до показа расширение — оно работает и у смахнутого.
    ApnsHidden,
    /// То же для отладочной сборки.
    ApnsSandboxHidden,
    /// Google Firebase Cloud Messaging.
    Fcm,
}

impl PushProvider {
    /// Имя провайдера в протоколе.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Apns => "apns",
            Self::ApnsSandbox => "apns-sandbox",
            Self::ApnsQuiet => "apns-quiet",
            Self::ApnsSandboxQuiet => "apns-sandbox-quiet",
            Self::ApnsHidden => "apns-hidden",
            Self::ApnsSandboxHidden => "apns-sandbox-hidden",
            Self::Fcm => "fcm",
        }
    }

    /// Похож ли `token` на токен этого провайдера — то же правило, что
    /// у сервера (`push_token_valid`). Токен APNs — hex (32 байта и
    /// больше), FCM — до 4 КБ печатного ASCII.
    #[must_use]
    pub fn accepts(self, token: &str) -> bool {
        match self {
            Self::Apns
            | Self::ApnsSandbox
            | Self::ApnsQuiet
            | Self::ApnsSandboxQuiet
            | Self::ApnsHidden
            | Self::ApnsSandboxHidden => {
                (64..=200).contains(&token.len())
                    && token.len().is_multiple_of(2)
                    && token.bytes().all(|b| b.is_ascii_hexdigit())
            }
            Self::Fcm => {
                !token.is_empty()
                    && token.len() <= 4096
                    && token.bytes().all(|b| b.is_ascii_graphic())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_random() {
        let mut rng = rand_core::OsRng;

        assert_ne!(new_notify_token(&mut rng), new_notify_token(&mut rng));
    }

    #[test]
    fn push_tokens_are_checked_per_provider() {
        let apns = "a1".repeat(32);
        assert!(PushProvider::Apns.accepts(&apns));
        assert!(PushProvider::ApnsSandbox.accepts(&apns));
        assert!(PushProvider::ApnsQuiet.accepts(&apns));
        assert!(!PushProvider::ApnsSandboxQuiet.accepts("a1b2"));
        assert!(!PushProvider::Apns.accepts("a1b2"));
        assert!(!PushProvider::Apns.accepts(&"zz".repeat(32)));

        let fcm = "dGVzdA:APA91b".to_owned() + &"x".repeat(140);
        assert!(PushProvider::Fcm.accepts(&fcm));
        assert!(!PushProvider::Fcm.accepts(""));
        assert!(!PushProvider::Fcm.accepts("with space"));
        assert!(!PushProvider::Fcm.accepts(&"x".repeat(5000)));
    }
}

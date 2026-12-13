// SPDX-License-Identifier: Apache-2.0

//! Ячейка копии на нашем сервере.
//!
//! Автоматическая копия кладётся на сервер GasApp (решение владельца,
//! 2026-12-13): человек вводит recovery key один раз, а на новом
//! телефоне — тот же ключ, и звенья цепочки скачиваются оттуда.
//!
//! # 🔐 Почему сервер не знает, чья копия
//!
//! Ячейку открывает секрет, выведенный из recovery key, — не аккаунт
//! и не подпись устройства. Сервер хранит только SHA-256 этого
//! секрета как адрес ячейки; сам секрет приходит заголовком запроса
//! и нигде не сохраняется. Содержимое зашифровано другим ключом —
//! выведенным из того же recovery key через Argon2id (`kdf`), — и
//! секрет ячейки его не открывает: HKDF с отдельной меткой.
//!
//! # Почему HKDF, а не Argon2id
//!
//! Recovery key — 256 случайных бит, а не пароль: перебирать его
//! бессмысленно, и растягивание ничего не добавило бы. Зато секрет
//! ячейки нужен **до** первого звена — чтобы найти его на новом
//! телефоне, — а соль Argon2id лежит в заголовке этого звена.

use gasapp_types::{GasAppError, Result, Secret};
use hkdf::Hkdf;
use sha2::Sha256;

use crate::RecoveryKey;

/// Длина секрета ячейки в байтах.
pub const SECRET_LEN: usize = 32;

/// Метка HKDF секрета ячейки. Меняется только вместе с форматом:
/// иная метка — иная ячейка, и прежние копии не найдутся.
const SLOT_INFO: &[u8] = b"gasapp backup server slot v1";

/// Секрет ячейки этого ключа.
///
/// # Errors
///
/// [`GasAppError::Crypto`] — сбой HKDF (не бывает при этой длине).
pub fn slot_secret(recovery_key: &RecoveryKey) -> Result<Secret<[u8; SECRET_LEN]>> {
    let hkdf = Hkdf::<Sha256>::new(None, recovery_key.expose_bytes());
    let mut secret = Secret::new([0u8; SECRET_LEN]);
    hkdf.expand(SLOT_INFO, secret.expose_secret_mut())
        .map_err(|_| GasAppError::Crypto)?;
    Ok(secret)
}

/// Секрет ячейки в hex — так он уходит в заголовок запроса.
///
/// # Errors
///
/// [`GasAppError::Crypto`] — сбой HKDF.
pub fn slot_secret_hex(recovery_key: &RecoveryKey) -> Result<String> {
    use core::fmt::Write as _;

    let secret = slot_secret(recovery_key)?;
    let mut text = String::with_capacity(SECRET_LEN * 2);
    for byte in secret.expose_secret() {
        write!(text, "{byte:02x}").map_err(|_| GasAppError::Crypto)?;
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(bytes: [u8; 32]) -> RecoveryKey {
        RecoveryKey::from_bytes(bytes)
    }

    /// Эталон посчитан независимой реализацией (Python, hmac + hashlib):
    /// HKDF-SHA256 без соли, ключ 00..1f, метка `gasapp backup server slot v1`.
    #[test]
    fn secret_matches_the_reference() {
        let mut bytes = [0u8; 32];
        for (index, byte) in bytes.iter_mut().enumerate() {
            *byte = u8::try_from(index).unwrap();
        }
        assert_eq!(
            slot_secret_hex(&key(bytes)).unwrap(),
            "4c7f357e728bccbc3f32158d6a1d7efc49f5928c33ba7b0fb79d210968f7d09c"
        );
    }

    #[test]
    fn different_keys_open_different_slots() {
        assert_ne!(
            slot_secret_hex(&key([1u8; 32])).unwrap(),
            slot_secret_hex(&key([2u8; 32])).unwrap()
        );
        assert_eq!(
            slot_secret_hex(&key([1u8; 32])).unwrap(),
            slot_secret_hex(&key([1u8; 32])).unwrap()
        );
    }
}

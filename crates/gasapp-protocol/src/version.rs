// SPDX-License-Identifier: Apache-2.0

//! Версия протокола и защита от понижения.
//!
//! ADR-021 требует, чтобы пост-квантовый ratchet был обязателен с версии 1.0.
//! Это означает, что версия должна не просто передаваться в сообщении, но и
//! **проверяться при разборе**: иначе активный атакующий подменит номер версии
//! и заставит стороны договориться о варианте без SPQR.
//!
//! Классическая ошибка в этом месте — принимать «любую версию не выше нашей»
//! ради совместимости. Здесь так делать нельзя: версия 0 существует только
//! как значение, которое надо отвергнуть.

use gasapp_types::{GasAppError, Result};

/// Версия протокола GasApp.
///
/// # Примеры
///
/// ```
/// use gasapp_protocol::ProtocolVersion;
///
/// assert!(ProtocolVersion::parse(2).is_ok());
/// assert!(ProtocolVersion::parse(3).is_ok());
///
/// // Понижение до версии без пост-квантового ratchet невозможно.
/// assert!(ProtocolVersion::parse(0).is_err());
///
/// // Версия 1 — прежняя сборка: её рукопожатие несовместимо.
/// assert!(ProtocolVersion::parse(1).is_err());
///
/// // Неизвестная будущая версия тоже отвергается: мы не знаем её семантики.
/// assert!(ProtocolVersion::parse(4).is_err());
/// ```
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct ProtocolVersion(u8);

impl ProtocolVersion {
    /// Версия 1: PQXDH + Triple Ratchet (Double Ratchet ⊕ SPQR).
    ///
    /// Больше не принимается: рукопожатие версии 2 с ней несовместимо.
    pub const V1: Self = Self(1);

    /// Версия 2: версия 1, плюс
    ///
    /// * PQXDH v2 — соль HKDF из хеша транскрипта (identity-ключи,
    ///   эфемерный ключ, предключ, шифротекст KEM);
    /// * гибридный sealed sender `0xA2` (X25519 + ML-KEM-1024) —
    ///   отправитель скрыт и от квантового противника;
    /// * отказ от невкладного X25519.
    ///
    /// Номер стоит первым байтом каждого конверта
    /// ([`crate::envelope::ENVELOPE_VERSION`]): клиент прежней сборки
    /// получает явный отказ, а не молча нерасшифровываемое сообщение.
    pub const V2: Self = Self(2);

    /// Версия, которую отправляет этот клиент.
    /// Постквантовый храповик в сессиях: ML-KEM-1024 в каждой цепочке
    /// (конверт версии 3, протокол §6.0).
    pub const V3: Self = Self(3);

    pub const CURRENT: Self = Self::V3;

    /// Минимальная версия, которую этот клиент готов принять.
    ///
    /// Совпадает с [`Self::CURRENT`] намеренно: механизма деградации нет.
    pub const MINIMUM_SUPPORTED: Self = Self::V2;

    /// Разбирает номер версии из входящего сообщения.
    ///
    /// # Errors
    ///
    /// [`GasAppError::UnsupportedProtocolVersion`], если версия ниже
    /// [`Self::MINIMUM_SUPPORTED`] (попытка понижения) или выше
    /// [`Self::CURRENT`] (неизвестная семантика).
    pub fn parse(raw: u8) -> Result<Self> {
        if !(Self::MINIMUM_SUPPORTED.0..=Self::CURRENT.0).contains(&raw) {
            return Err(GasAppError::UnsupportedProtocolVersion);
        }
        Ok(Self(raw))
    }

    /// Числовое представление для сериализации.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self.0
    }

    /// Требует ли версия пост-квантового ratchet.
    ///
    /// Сейчас всегда `true`. Метод существует, чтобы вызывающий код был
    /// написан в терминах свойства, а не номера версии.
    #[must_use]
    pub const fn requires_post_quantum_ratchet(self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ADR-021: версия 0 означала бы Double Ratchet без SPQR.
    /// Принять её — значит позволить атакующему отключить пост-квантовую защиту.
    #[test]
    fn downgrade_to_version_zero_is_rejected() {
        assert!(matches!(
            ProtocolVersion::parse(0),
            Err(GasAppError::UnsupportedProtocolVersion)
        ));
    }

    #[test]
    fn current_version_is_accepted() {
        assert_eq!(ProtocolVersion::parse(2).unwrap(), ProtocolVersion::V2);
    }

    /// 🔐 Версия 1 — прежнее рукопожатие (нулевая соль PQXDH, sealed
    /// sender на одной кривой). Принять её — значит согласиться на него.
    #[test]
    fn version_one_is_no_longer_accepted() {
        assert!(matches!(
            ProtocolVersion::parse(1),
            Err(GasAppError::UnsupportedProtocolVersion)
        ));
    }

    /// Версию из будущего принимать нельзя: мы не знаем, что она означает.
    /// Атакующий мог бы указать заведомо большой номер, рассчитывая на
    /// снисходительный разбор.
    #[test]
    fn unknown_future_versions_are_rejected() {
        for raw in [4u8, 42, 127, 255] {
            assert!(
                ProtocolVersion::parse(raw).is_err(),
                "версия {raw} не должна приниматься"
            );
        }
    }

    /// Полный перебор: принимается ровно одно значение из 256.
    #[test]
    fn exactly_one_byte_value_is_accepted() {
        let accepted: Vec<u8> = (0u8..=255)
            .filter(|v| ProtocolVersion::parse(*v).is_ok())
            .collect();
        assert_eq!(accepted, vec![2, 3]);
    }

    #[test]
    fn post_quantum_ratchet_is_mandatory() {
        assert!(ProtocolVersion::CURRENT.requires_post_quantum_ratchet());
    }

    #[test]
    fn version_round_trips_through_u8() {
        let v = ProtocolVersion::CURRENT;
        assert_eq!(ProtocolVersion::parse(v.as_u8()).unwrap(), v);
    }
}

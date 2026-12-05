// SPDX-License-Identifier: AGPL-3.0-only

//! Отпечаток ответа discovery — проверка «список устройств не изменился»
//! при отправке.
//!
//! # Зачем
//!
//! Прежде клиент спрашивал discovery перед **каждым** сообщением: только
//! так он узнавал о новом устройстве собеседника, переустановке или смене
//! ключа. Это лишний круг до сервера на каждое сообщение, а при живой
//! переписке ещё и упор в лимит discovery.
//!
//! Теперь (как у Signal: 409 на несовпадение устройств) клиент помнит
//! проверенный ответ discovery и шлёт сразу, приложив его отпечаток
//! (`SealedSendRequest::discovery`). Узел считает отпечаток того, что
//! discovery ответил бы сейчас; не совпало — `409`, и клиент спрашивает
//! discovery заново, со всеми прежними проверками ключа.
//!
//! # 🔐 Почему отпечаток считает клиент, а не выдаёт сервер
//!
//! Метка, выданная сервером, была бы идеальной меткой слежки: злонамеренный
//! узел выдал бы каждому спрашивающему свою и по ней связал бы анонимную
//! отправку с тем, кто спрашивал. Отпечаток же — хеш содержимого ответа:
//! чтобы пометить спрашивающего, узлу пришлось бы отдать ему другие ключи
//! или другой список устройств, а их клиент проверяет подписью владельца.
//!
//! # Совместимость
//!
//! Тот же расчёт — в клиенте (`gasapp-net`, `discovery_digest`). Сервер под
//! AGPL, клиент под Apache: зависимость между ними запрещена (ADR-006), и
//! совпадение закреплено общим тестовым вектором.

use sha2::{Digest as _, Sha256};

use crate::routes::DiscoveryResponse;

/// Домен-разделитель отпечатка.
const DOMAIN: &[u8] = b"GASAPP_DISCOVERY_v1";

/// Отпечаток ответа discovery на имя `username`, hex.
#[must_use]
pub fn digest(username: &str, response: &DiscoveryResponse) -> String {
    let mut ids: Vec<String> = response
        .device_ids
        .iter()
        .map(std::string::ToString::to_string)
        .collect();
    let mut devices: Vec<[Option<String>; 4]> = response
        .devices
        .iter()
        .map(|device| {
            [
                Some(device.device_id.to_string()),
                Some(device.sealed_kem_public.clone()),
                Some(device.sealed_kem_signature.clone()),
                device.membership.clone(),
            ]
        })
        .collect();
    ids.sort();
    devices.sort();

    let mut hash = Sha256::new();
    hash.update(DOMAIN);
    for field in [
        Some(username.to_owned()),
        Some(response.account_id.to_string()),
        Some(response.identity_key.clone()),
        response.sealed_kem_public.clone(),
        response.sealed_kem_signature.clone(),
        response.pq_identity_key.clone(),
        response.identity_binding.clone(),
        response.device_list.clone(),
    ] {
        put(&mut hash, field.as_deref());
    }
    count(&mut hash, ids.len());
    for id in &ids {
        put(&mut hash, Some(id));
    }
    count(&mut hash, devices.len());
    for device in &devices {
        for field in device {
            put(&mut hash, field.as_deref());
        }
    }
    hex::encode(hash.finalize())
}

/// Поле: длина (4 байта) и байты в нижнем регистре; нет — `FFFFFFFF`.
fn put(hash: &mut Sha256, field: Option<&str>) {
    match field {
        Some(text) => {
            let text = text.to_ascii_lowercase();
            let length = u32::try_from(text.len()).unwrap_or(u32::MAX);
            hash.update(length.to_be_bytes());
            hash.update(text.as_bytes());
        }
        None => hash.update(u32::MAX.to_be_bytes()),
    }
}

/// Число элементов списка (4 байта).
fn count(hash: &mut Sha256, items: usize) {
    hash.update(u32::try_from(items).unwrap_or(u32::MAX).to_be_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::routes::DiscoveredDevice;
    use uuid::Uuid;

    /// Общий с клиентом вектор (`gasapp-net`, тот же ответ — тот же хеш).
    fn vector() -> DiscoveryResponse {
        DiscoveryResponse {
            account_id: Uuid::from_u128(1),
            identity_key: "AA".repeat(32),
            device_ids: vec![Uuid::from_u128(3), Uuid::from_u128(2)],
            sealed_kem_public: Some("bb".into()),
            sealed_kem_signature: Some("cc".into()),
            pq_identity_key: Some("dd".into()),
            identity_binding: None,
            device_list: Some("ee".into()),
            devices: vec![
                DiscoveredDevice {
                    device_id: Uuid::from_u128(3),
                    sealed_kem_public: "33".into(),
                    sealed_kem_signature: "34".into(),
                    membership: None,
                },
                DiscoveredDevice {
                    device_id: Uuid::from_u128(2),
                    sealed_kem_public: "22".into(),
                    sealed_kem_signature: "23".into(),
                    membership: Some("24".into()),
                },
            ],
            send_check: true,
        }
    }

    /// 🔐 Расчёт совпадает с клиентским: тот же вектор, тот же хеш.
    #[test]
    fn matches_the_client_vector() {
        assert_eq!(digest("alice", &vector()), VECTOR_DIGEST);
    }

    /// Любое изменение ответа меняет отпечаток; порядок устройств — нет.
    #[test]
    fn changes_with_content_not_order() {
        let base = digest("alice", &vector());

        let mut reordered = vector();
        reordered.device_ids.reverse();
        reordered.devices.reverse();
        assert_eq!(digest("alice", &reordered), base);

        assert_ne!(digest("bob", &vector()), base, "имя");
        let mut added = vector();
        added.device_ids.push(Uuid::from_u128(4));
        assert_ne!(digest("alice", &added), base, "новое устройство");
        let mut key = vector();
        key.identity_key = "ab".repeat(32);
        assert_ne!(digest("alice", &key), base, "ключ");
        let mut kem = vector();
        if let Some(device) = kem.devices.first_mut() {
            device.sealed_kem_public = "35".into();
        }
        assert_ne!(digest("alice", &kem), base, "ключ устройства");
        let mut binding = vector();
        binding.identity_binding = Some(String::new());
        assert_ne!(digest("alice", &binding), base, "пусто — не «нет»");
    }

    /// Отпечаток вектора (тот же — в тестах `gasapp-net`).
    const VECTOR_DIGEST: &str = "564ded386575623779868c03dfe7d8b245be11092e95088d916b6148f958a7be";
}

// SPDX-License-Identifier: AGPL-3.0-only
//! Загрузка вложения частями: `POST /v1/attachments/part`.
//!
//! # ⚡ Зачем
//!
//! Через Tor одна цепочка идёт со скоростью своего самого медленного узла,
//! и видео уходило одним запросом столько, сколько даёт эта цепочка, а
//! обрыв на девяностом проценте начинал всё заново. Частями файл уходит
//! несколькими цепочками сразу, и повторяется только недошедшая часть.
//! Скачивание так устроено давно (`attachment_range`).
//!
//! # Как это видит получатель
//!
//! Никак: последняя пришедшая часть собирает обычное вложение с обычным
//! адресом, и прежние приложения качают его как всегда.
//!
//! # Почему без новой таблицы
//!
//! Часть — это вложение с коротким сроком, под адресом, выведенным из
//! секрета загрузки. Поэтому для неё уже действует всё, что действует для
//! вложений: общий потолок хранилища, удаление по сроку, исключение из
//! резервных копий, права ролей.
//!
//! # 🔐 Что узнаёт сервер
//!
//! То же, что при загрузке целиком: длину блоба и час загрузки. Части
//! одного файла связывает случайный секрет, который живёт одну загрузку;
//! ни устройства, ни аккаунта в запросе нет. Секрет в базу не пишется:
//! адреса частей и готового вложения — его хеши.

use crate::routes::{ApiError, AppState, UPLOAD_POW_HEADER};
use axum::{extract::State, Json};
use gasapp_server_db::{repo, ATTACHMENT_TTL, MAX_ATTACHMENT_BYTES};
use sha2::{Digest as _, Sha256};
use std::sync::Arc;
use uuid::Uuid;

/// Заголовок с секретом загрузки: 16 случайных байт, hex.
pub const UPLOAD_ID_HEADER: &str = "x-gasapp-upload";

/// Заголовок с местом части: `номер/сколько/длина всего блоба`.
pub const UPLOAD_PART_HEADER: &str = "x-gasapp-upload-part";

/// Наибольшая часть. Столько же пропускает общий предел тела nginx
/// (`client_max_body_size 4m`): отдельного места в нём частям не нужно.
pub const MAX_PART_BYTES: usize = 4 * 1024 * 1024;

/// Частей у одного файла — не больше: сто мегабайт частями по мегабайту
/// укладываются с запасом.
pub const MAX_PARTS: u32 = 128;

/// Сколько ждёт недостающих частей уже пришедшая. Дольше целая загрузка
/// тоже не живёт (`UPLOAD_DEADLINE`), с запасом на огрубление до часа.
const PART_TTL_SECS: i64 = 2 * 3600;

/// Место части в загрузке — то, что клиент называет в заголовках.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PartPlace {
    /// Секрет загрузки.
    pub upload: [u8; 16],
    /// Номер части, с нуля.
    pub index: u32,
    /// Сколько частей всего.
    pub count: u32,
    /// Длина готового блоба.
    pub total: u64,
}

impl PartPlace {
    fn from_headers(headers: &axum::http::HeaderMap) -> Option<Self> {
        let text = |name: &str| headers.get(name)?.to_str().ok();
        let upload: [u8; 16] = hex::decode(text(UPLOAD_ID_HEADER)?).ok()?.try_into().ok()?;
        let mut fields = text(UPLOAD_PART_HEADER)?.split('/');
        let place = Self {
            upload,
            index: fields.next()?.parse().ok()?,
            count: fields.next()?.parse().ok()?,
            total: fields.next()?.parse().ok()?,
        };
        let sane = fields.next().is_none()
            && (1..=MAX_PARTS).contains(&place.count)
            && place.index < place.count
            && place.total > 0;
        sane.then_some(place)
    }

    /// Поля места подряд, все постоянной длины: разные места не дают
    /// одинаковых байт.
    fn absorb(&self, hasher: &mut Sha256) {
        hasher.update(self.upload);
        hasher.update(self.index.to_be_bytes());
        hasher.update(self.count.to_be_bytes());
        hasher.update(self.total.to_be_bytes());
    }

    /// Адрес, под которым часть ждёт остальных.
    fn part_id(&self) -> Uuid {
        let mut hasher = Sha256::new();
        hasher.update(b"GASAPP_UPLOAD_PART_ID_v1");
        self.absorb(&mut hasher);
        uuid_of(&hasher.finalize())
    }

    /// Адрес готового вложения — один у всех частей загрузки.
    fn blob_id(&self) -> Uuid {
        let mut hasher = Sha256::new();
        hasher.update(b"GASAPP_UPLOAD_ID_v1");
        Self { index: 0, ..*self }.absorb(&mut hasher);
        uuid_of(&hasher.finalize())
    }

    /// Челлендж работы над этой частью.
    ///
    /// 🔐 Привязан к месту, а не только к байтам: иначе одна решённая часть
    /// заполняла бы диск, повторённая под сотней номеров.
    ///
    /// ⚠️ Продублирован у клиента (`gasapp-net::pow`): эталон — тест.
    #[must_use]
    pub fn challenge(&self, payload: &[u8]) -> [u8; crate::pow::CHALLENGE_LEN] {
        let mut hasher = Sha256::new();
        hasher.update(b"GASAPP_POW_UPLOAD_PART_v1");
        self.absorb(&mut hasher);
        hasher.update(Sha256::digest(payload));
        hasher.finalize().into()
    }
}

/// Адрес вложения, загруженного целиком, — из хеша шифроблоба.
///
/// 🔐 Прежде адрес был случайным, и одно решение proof-of-work принималось
/// сколько угодно раз: тот же блоб с тем же решением занимал диск снова и
/// снова, пока не кончится общий потолок. Теперь повтор попадает в ту же
/// строку. Заодно повтор после потерянного ответа не оставляет второй
/// копии файла.
///
/// Адрес не выдаёт содержимого: блоб зашифрован случайным ключом, у двух
/// людей с одним файлом блобы разные, а посчитать адрес может только тот,
/// у кого блоб уже есть.
pub(crate) fn whole_blob_id(payload_hash: &[u8; 32]) -> Uuid {
    let mut hasher = Sha256::new();
    hasher.update(b"GASAPP_BLOB_ID_v1");
    hasher.update(payload_hash);
    uuid_of(&hasher.finalize())
}

fn uuid_of(digest: &[u8]) -> Uuid {
    let mut bytes = [0u8; 16];
    for (slot, byte) in bytes.iter_mut().zip(digest) {
        *slot = *byte;
    }
    uuid::Builder::from_random_bytes(bytes).into_uuid()
}

/// Решение proof-of-work из заголовка.
pub(crate) fn nonce_of(headers: &axum::http::HeaderMap) -> Result<u64, ApiError> {
    headers
        .get(UPLOAD_POW_HEADER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse().ok())
        .ok_or(ApiError::Unauthorized)
}

/// Принимает часть. Ответ — адрес вложения, если с этой частью файл
/// собрался, иначе `null`.
///
/// Повтор части безвреден: до сборки она ложится на своё же место, после —
/// отвечает адресом готового вложения.
///
/// # Errors
///
/// * [`ApiError::BadRequest`] — место части не названо или невозможно.
/// * [`ApiError::PayloadTooLarge`] — часть или весь файл больше предела.
/// * [`ApiError::Unauthorized`] — нет решения proof-of-work или оно неверно.
/// * [`ApiError::Conflict`] — части вместе не дают названной длины.
/// * [`ApiError::InsufficientStorage`] — общий потолок хранилища исчерпан.
pub(crate) async fn upload_part(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    payload: axum::body::Bytes,
) -> Result<Json<Option<Uuid>>, ApiError> {
    let place = PartPlace::from_headers(&headers).ok_or(ApiError::BadRequest)?;
    if place.total > MAX_ATTACHMENT_BYTES as u64 {
        return Err(ApiError::PayloadTooLarge);
    }
    if payload.is_empty() || payload.len() as u64 > place.total {
        return Err(ApiError::BadRequest);
    }
    crate::pow::verify(
        &place.challenge(&payload),
        nonce_of(&headers)?,
        crate::pow::upload_difficulty(payload.len()),
    )
    .map_err(|_| ApiError::Unauthorized)?;

    let parts: Vec<Uuid> = (0..place.count)
        .map(|index| PartPlace { index, ..place }.part_id())
        .collect();
    let stored = repo::store_attachment_part(
        &state.pool,
        &repo::AttachmentPart {
            blob_id: place.blob_id(),
            part_id: place.part_id(),
            parts: &parts,
            total: i64::try_from(place.total).unwrap_or(i64::MAX),
            payload: &payload,
            part_ttl_seconds: PART_TTL_SECS,
            blob_ttl_seconds: i64::try_from(ATTACHMENT_TTL.as_secs()).unwrap_or(i64::MAX),
        },
    )
    .await
    .map_err(|error| match error {
        repo::RepoError::Conflict => ApiError::Conflict,
        other => other.into(),
    })?;

    Ok(Json(stored))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn place() -> PartPlace {
        PartPlace {
            upload: [7; 16],
            index: 1,
            count: 3,
            total: 10,
        }
    }

    fn headers(upload: &str, part: &str) -> axum::http::HeaderMap {
        let mut map = axum::http::HeaderMap::new();
        map.insert(UPLOAD_ID_HEADER, upload.parse().unwrap());
        map.insert(UPLOAD_PART_HEADER, part.parse().unwrap());
        map
    }

    /// Место читается только целым и возможным.
    #[test]
    fn a_place_is_read_whole_or_not_at_all() {
        let upload = hex::encode([7u8; 16]);
        assert_eq!(
            PartPlace::from_headers(&headers(&upload, "1/3/10")),
            Some(place())
        );
        for wrong in [
            "3/3/10", "0/0/10", "0/129/10", "0/3/0", "0/3", "0/3/10/1", "a/3/10", "-1/3/10", "",
        ] {
            assert_eq!(
                PartPlace::from_headers(&headers(&upload, wrong)),
                None,
                "{wrong}"
            );
        }
        assert_eq!(PartPlace::from_headers(&headers("0707", "1/3/10")), None);
        assert_eq!(PartPlace::from_headers(&axum::http::HeaderMap::new()), None);
    }

    /// 🔐 У каждого места своя работа и свой адрес, а у всей загрузки —
    /// один адрес готового вложения.
    #[test]
    fn work_and_addresses_belong_to_their_place() {
        let other = PartPlace {
            index: 2,
            ..place()
        };
        assert_ne!(place().challenge(b"x"), other.challenge(b"x"));
        assert_ne!(place().challenge(b"x"), place().challenge(b"y"));
        assert_ne!(place().part_id(), other.part_id());
        assert_eq!(place().blob_id(), other.blob_id());
        let foreign = PartPlace {
            upload: [8; 16],
            ..place()
        };
        assert_ne!(place().blob_id(), foreign.blob_id());
        assert_ne!(place().challenge(b"x"), foreign.challenge(b"x"));
    }
}

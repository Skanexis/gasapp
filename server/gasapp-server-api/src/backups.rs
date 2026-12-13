// SPDX-License-Identifier: AGPL-3.0-only

//! Автоматические резервные копии: ячейки на сервере (миграция 0035).
//!
//! ```text
//! GET    /v1/backups               — звенья ячейки: [{generation, size}]
//! PUT    /v1/backups/{generation}  — положить звено (proof-of-work)
//! GET    /v1/backups/{generation}  — забрать звено
//! DELETE /v1/backups               — удалить ячейку
//! ```
//!
//! # 🔐 Без подписи и без аккаунта
//!
//! Каждый запрос несёт заголовок [`BACKUP_KEY_HEADER`] — 32 байта,
//! выведенные из recovery key (`gasapp_backup::server`). Ячейку называет
//! их SHA-256, и сам секрет нигде не сохраняется: из дампа базы ни
//! прочитать ячейку, ни записать в неё нельзя. Подпись устройства
//! дала бы серверу то, чего он знать не должен, — чья копия.
//!
//! Секрет — в заголовке, а не в пути: путь пишется в журнал
//! балансировщика, заголовки — нет.
//!
//! Право на место — работа над самим звеном (`pow::upload_challenge`),
//! как у анонимных вложений; от потока записей защищают предел ячейки
//! и общий потолок (`gasapp_server_db::backups`).

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use gasapp_server_db::backups;
use gasapp_server_db::repo::RepoError;
use serde::Serialize;
use sha2::{Digest as _, Sha256};

use crate::routes::{ApiError, AppState};

/// Заголовок с секретом ячейки, 64 символа hex.
pub const BACKUP_KEY_HEADER: &str = "x-gasapp-backup-key";

/// Предел тела загрузки: звено плюс запас на заголовки HTTP.
pub const MAX_BACKUP_BODY: usize = backups::MAX_LINK_BYTES + 64 * 1024;

/// Звено в ответе списка.
#[derive(Debug, Serialize)]
pub struct LinkView {
    /// Номер звена: 0 — полный снимок.
    pub generation: i32,
    /// Размер шифроблоба в байтах.
    pub size: i64,
}

/// Ячейка из заголовка: SHA-256 секрета.
///
/// # Errors
///
/// [`ApiError::Unauthorized`] — заголовка нет либо он не 32 байта hex.
pub fn slot_of(headers: &HeaderMap) -> Result<[u8; 32], ApiError> {
    let raw = headers
        .get(BACKUP_KEY_HEADER)
        .and_then(|value| value.to_str().ok())
        .ok_or(ApiError::Unauthorized)?;
    let mut secret = [0u8; 32];
    hex::decode_to_slice(raw, &mut secret).map_err(|_| ApiError::Unauthorized)?;
    let slot: [u8; 32] = Sha256::digest(secret).into();
    Ok(slot)
}

/// Номер звена из пути.
fn generation_of(raw: &str) -> Result<i32, ApiError> {
    raw.parse::<i32>()
        .ok()
        .filter(|generation| (0..=backups::MAX_GENERATION).contains(generation))
        .ok_or(ApiError::BadRequest)
}

/// Звенья ячейки по порядку; ячейки нет — пустой список.
///
/// # Errors
///
/// * [`ApiError::Unauthorized`] — нет секрета ячейки;
/// * [`ApiError::Internal`] — сбой базы.
pub async fn list(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Vec<LinkView>>, ApiError> {
    let slot = slot_of(&headers)?;
    let links = backups::list_links(&state.pool, &slot).await?;
    Ok(Json(
        links
            .into_iter()
            .map(|link| LinkView {
                generation: link.generation,
                size: link.size,
            })
            .collect(),
    ))
}

/// Кладёт звено.
///
/// # Errors
///
/// * [`ApiError::Unauthorized`] — нет секрета ячейки либо решения
///   proof-of-work;
/// * [`ApiError::BadRequest`] — номер звена вне цепочки;
/// * [`ApiError::PayloadTooLarge`] — звено пустое или больше предела;
/// * [`ApiError::NotFound`] — инкремент в ячейку, которой нет;
/// * [`ApiError::Conflict`] — звено не продолжает цепочку ячейки либо
///   ячейка переполнена: начинать заново полным снимком;
/// * [`ApiError::InsufficientStorage`] — общий потолок исчерпан;
/// * [`ApiError::Internal`] — сбой базы.
pub async fn put(
    State(state): State<Arc<AppState>>,
    Path(generation): Path<String>,
    headers: HeaderMap,
    payload: axum::body::Bytes,
) -> Result<StatusCode, ApiError> {
    let slot = slot_of(&headers)?;
    let generation = generation_of(&generation)?;
    if payload.is_empty() {
        return Err(ApiError::PayloadTooLarge);
    }

    // 🔐 Работа над этим звеном — вместо подписи устройства.
    let nonce: u64 = headers
        .get(crate::routes::UPLOAD_POW_HEADER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse().ok())
        .ok_or(ApiError::Unauthorized)?;
    crate::pow::verify(
        &crate::pow::upload_challenge(&payload),
        nonce,
        crate::pow::upload_difficulty(payload.len()),
    )
    .map_err(|_| ApiError::Unauthorized)?;

    backups::put_link(&state.pool, &slot, generation, &payload)
        .await
        .map_err(|error| match error {
            // Звено не продолжает цепочку — клиенту начинать заново,
            // а не «нет прав», как у прочих конфликтов.
            RepoError::Conflict => ApiError::Conflict,
            other => ApiError::from(other),
        })?;

    Ok(StatusCode::NO_CONTENT)
}

/// Отдаёт звено.
///
/// # Errors
///
/// * [`ApiError::Unauthorized`] — нет секрета ячейки;
/// * [`ApiError::BadRequest`] — номер звена вне цепочки;
/// * [`ApiError::NotFound`] — звена нет;
/// * [`ApiError::Internal`] — сбой базы.
pub async fn get(
    State(state): State<Arc<AppState>>,
    Path(generation): Path<String>,
    headers: HeaderMap,
) -> Result<Vec<u8>, ApiError> {
    let slot = slot_of(&headers)?;
    let generation = generation_of(&generation)?;
    Ok(backups::get_link(&state.pool, &slot, generation).await?)
}

/// Удаляет ячейку со всеми звеньями. Ячейки нет — тоже успех: итог тот
/// же, а «была ли» говорить незачем.
///
/// # Errors
///
/// * [`ApiError::Unauthorized`] — нет секрета ячейки;
/// * [`ApiError::Internal`] — сбой базы.
pub async fn delete(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    let slot = slot_of(&headers)?;
    backups::delete_slot(&state.pool, &slot).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slot_is_the_hash_of_the_secret() {
        let mut headers = HeaderMap::new();
        headers.insert(BACKUP_KEY_HEADER, "ab".repeat(32).parse().unwrap());
        let slot = slot_of(&headers).unwrap();
        let expected: [u8; 32] = Sha256::digest([0xABu8; 32]).into();
        assert_eq!(slot, expected);
    }

    #[test]
    fn malformed_secrets_are_refused() {
        for raw in ["", "ab", &"zz".repeat(32), &"ab".repeat(33)] {
            let mut headers = HeaderMap::new();
            if let Ok(value) = raw.parse() {
                headers.insert(BACKUP_KEY_HEADER, value);
            }
            assert_eq!(slot_of(&headers), Err(ApiError::Unauthorized), "{raw:?}");
        }
        assert_eq!(slot_of(&HeaderMap::new()), Err(ApiError::Unauthorized));
    }

    #[test]
    fn generations_stay_inside_the_chain() {
        assert_eq!(generation_of("0"), Ok(0));
        assert_eq!(generation_of("127"), Ok(127));
        assert_eq!(generation_of("128"), Err(ApiError::BadRequest));
        assert_eq!(generation_of("-1"), Err(ApiError::BadRequest));
        assert_eq!(generation_of("x"), Err(ApiError::BadRequest));
    }
}

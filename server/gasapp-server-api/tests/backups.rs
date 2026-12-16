// SPDX-License-Identifier: AGPL-3.0-only

//! Автоматические резервные копии: ячейки на сервере против живого
//! Postgres (миграция 0035).
//!
//! ```text
//! GASAPP_TEST_DATABASE_URL=postgres://gasapp:gasapp-dev@localhost:5433/gasapp \
//!     cargo test -p gasapp-server-api --test backups
//! ```

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use gasapp_server_api::backups::BACKUP_KEY_HEADER;
use gasapp_server_api::{pow, routes::AppState};
use tower::ServiceExt as _;

mod common;

macro_rules! require_state {
    () => {
        match common::state().await {
            Some(state) => state,
            None => {
                eprintln!("GASAPP_TEST_DATABASE_URL не задан — тест пропущен");
                return;
            }
        }
    };
}

/// Свежий секрет ячейки: тесты не мешают друг другу.
fn secret() -> String {
    hex::encode(uuid::Uuid::new_v4().as_bytes().repeat(2))
}

async fn call(
    state: &Arc<AppState>,
    method: &str,
    uri: &str,
    key: Option<&str>,
    body: Vec<u8>,
    pow_nonce: Option<u64>,
) -> (StatusCode, Vec<u8>) {
    let mut request = Request::builder().method(method).uri(uri);
    if let Some(key) = key {
        request = request.header(BACKUP_KEY_HEADER, key);
    }
    if let Some(nonce) = pow_nonce {
        request = request.header("x-gasapp-upload-pow", nonce.to_string());
    }
    let response = gasapp_server_api::router(Arc::clone(state))
        .oneshot(request.body(Body::from(body)).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap()
        .to_vec();
    (status, bytes)
}

fn solve(payload: &[u8]) -> u64 {
    let challenge = pow::upload_challenge(payload);
    let difficulty = pow::upload_difficulty(payload.len());
    (0u64..1 << 30)
        .find(|nonce| pow::verify(&challenge, *nonce, difficulty).is_ok())
        .expect("решение находится")
}

async fn put(state: &Arc<AppState>, key: &str, generation: i32, payload: &[u8]) -> StatusCode {
    let nonce = solve(payload);
    call(
        state,
        "PUT",
        &format!("/v1/backups/{generation}"),
        Some(key),
        payload.to_vec(),
        Some(nonce),
    )
    .await
    .0
}

async fn list(state: &Arc<AppState>, key: &str) -> Vec<(i64, i64)> {
    let (status, body) = call(state, "GET", "/v1/backups", Some(key), Vec::new(), None).await;
    assert_eq!(status, StatusCode::OK);
    let links: Vec<serde_json::Value> = serde_json::from_slice(&body).unwrap();
    links
        .iter()
        .map(|link| {
            (
                link["generation"].as_i64().unwrap(),
                link["size"].as_i64().unwrap(),
            )
        })
        .collect()
}

/// Цепочка кладётся, читается по звеньям, а полный снимок начинает её
/// заново.
#[tokio::test]
async fn chain_round_trips_and_a_full_snapshot_restarts_it() {
    let state = require_state!();
    let key = secret();

    assert!(list(&state, &key).await.is_empty(), "ячейки ещё нет");

    assert_eq!(put(&state, &key, 0, b"full").await, StatusCode::NO_CONTENT);
    assert_eq!(put(&state, &key, 1, b"inc-1").await, StatusCode::NO_CONTENT);
    assert_eq!(
        put(&state, &key, 2, b"inc-22").await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(list(&state, &key).await, vec![(0, 4), (1, 5), (2, 6)]);

    let (status, body) = call(&state, "GET", "/v1/backups/1", Some(&key), Vec::new(), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"inc-1");

    // Повтор последнего звена (ответ на загрузку потерялся) — заменяет его.
    assert_eq!(put(&state, &key, 2, b"inc-2").await, StatusCode::NO_CONTENT);
    assert_eq!(list(&state, &key).await, vec![(0, 4), (1, 5), (2, 5)]);

    // Новый полный снимок убирает прежние звенья.
    assert_eq!(
        put(&state, &key, 0, b"full-2").await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(list(&state, &key).await, vec![(0, 6)]);

    let (status, _) = call(&state, "GET", "/v1/backups/1", Some(&key), Vec::new(), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// Звено, не продолжающее цепочку, отвергается: клиент начнёт заново.
#[tokio::test]
async fn broken_chains_are_refused() {
    let state = require_state!();
    let key = secret();

    // Инкремент в ячейку, которой нет.
    assert_eq!(put(&state, &key, 1, b"inc").await, StatusCode::NOT_FOUND);

    assert_eq!(put(&state, &key, 0, b"full").await, StatusCode::NO_CONTENT);
    // Пропуск звена.
    assert_eq!(put(&state, &key, 2, b"inc").await, StatusCode::CONFLICT);
    // Звено из прошлого.
    assert_eq!(put(&state, &key, 1, b"inc").await, StatusCode::NO_CONTENT);
    assert_eq!(put(&state, &key, 3, b"inc").await, StatusCode::CONFLICT);
    // Номер за пределом цепочки.
    assert_eq!(
        put(&state, &key, 128, b"inc").await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(list(&state, &key).await, vec![(0, 4), (1, 3)]);
}

/// 🔐 Без секрета и без работы ничего не открывается и не пишется;
/// чужой секрет видит пустую ячейку.
#[tokio::test]
async fn slots_need_their_secret_and_writes_need_work() {
    let state = require_state!();
    let key = secret();
    assert_eq!(put(&state, &key, 0, b"full").await, StatusCode::NO_CONTENT);

    let (status, _) = call(&state, "GET", "/v1/backups", None, Vec::new(), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = call(&state, "GET", "/v1/backups", Some("zz"), Vec::new(), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Чужой секрет — пустая ячейка, а не чужая копия.
    assert!(list(&state, &secret()).await.is_empty());
    let (status, _) = call(
        &state,
        "GET",
        "/v1/backups/0",
        Some(&secret()),
        Vec::new(),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Без решения proof-of-work и с неверным — отказ.
    let (status, _) = call(
        &state,
        "PUT",
        "/v1/backups/0",
        Some(&key),
        b"x".to_vec(),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let wrong = (0u64..1 << 20)
        .find(|nonce| {
            pow::verify(
                &pow::upload_challenge(b"x"),
                *nonce,
                pow::upload_difficulty(1),
            )
            .is_err()
        })
        .unwrap();
    let (status, _) = call(
        &state,
        "PUT",
        "/v1/backups/0",
        Some(&key),
        b"x".to_vec(),
        Some(wrong),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Пустое звено — ошибка вызывающего.
    let (status, _) = call(
        &state,
        "PUT",
        "/v1/backups/0",
        Some(&key),
        Vec::new(),
        Some(0),
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);

    assert_eq!(list(&state, &key).await, vec![(0, 4)], "ячейка не тронута");
}

/// Удаление убирает ячейку целиком; повтор — тоже успех.
#[tokio::test]
async fn deleting_a_slot_removes_every_link() {
    let state = require_state!();
    let key = secret();
    assert_eq!(put(&state, &key, 0, b"full").await, StatusCode::NO_CONTENT);
    assert_eq!(put(&state, &key, 1, b"inc").await, StatusCode::NO_CONTENT);

    let (status, _) = call(
        &state,
        "DELETE",
        "/v1/backups",
        Some(&key),
        Vec::new(),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(list(&state, &key).await.is_empty());

    let (status, _) = call(
        &state,
        "DELETE",
        "/v1/backups",
        Some(&key),
        Vec::new(),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // После удаления инкремент некуда класть.
    assert_eq!(put(&state, &key, 1, b"inc").await, StatusCode::NOT_FOUND);
}

/// Ячейка секрета — как её называет сервер (SHA-256 от секрета).
fn slot_of(key: &str) -> [u8; 32] {
    let mut raw = [0u8; 32];
    hex::decode_to_slice(key, &mut raw).unwrap();
    <sha2::Sha256 as sha2::Digest>::digest(raw).into()
}

/// 🔐 Место для копий: новые ячейки упираются в свою долю потолка, а
/// копии, что уже лежат, обновляются до полного потолка — мусор из
/// новых ячеек не лишает людей их копий.
#[tokio::test]
async fn new_slots_stop_before_stored_backups_do() {
    use gasapp_server_db::backups::{put_link_within, Ceilings};
    use gasapp_server_db::repo::RepoError;

    let state = require_state!();
    let key = secret();
    assert_eq!(put(&state, &key, 0, b"full").await, StatusCode::NO_CONTENT);
    let stored = slot_of(&key);

    // Для новых ячеек места уже нет, всего — сколько угодно.
    let tight = Ceilings {
        total: i64::MAX,
        new_slots: 0,
    };
    let fresh = slot_of(&secret());
    assert!(matches!(
        put_link_within(&state.pool, &fresh, 0, b"junk", tight).await,
        Err(RepoError::QuotaExceeded)
    ));
    assert!(
        put_link_within(&state.pool, &stored, 1, b"inc", tight)
            .await
            .is_ok(),
        "инкремент своей ячейки — в запас"
    );
    assert!(
        put_link_within(&state.pool, &stored, 0, b"full2", tight)
            .await
            .is_ok(),
        "свежий снимок своей ячейки — тоже"
    );

    // Исчерпан весь потолок — тогда и своей ячейке нет.
    let full = Ceilings {
        total: 0,
        new_slots: 0,
    };
    assert!(matches!(
        put_link_within(&state.pool, &stored, 1, b"inc", full).await,
        Err(RepoError::QuotaExceeded)
    ));
    assert_eq!(list(&state, &key).await, vec![(0, 5)]);
}

/// Ячейка, которой не касались год, удаляется очисткой.
#[tokio::test]
async fn stale_slots_are_purged() {
    let state = require_state!();
    let key = secret();
    assert_eq!(put(&state, &key, 0, b"full").await, StatusCode::NO_CONTENT);

    let slot = slot_of(&key);
    sqlx::query("UPDATE backup_slots SET touched_on = CURRENT_DATE - 366 WHERE slot_id = $1")
        .bind(slot.as_slice())
        .execute(&state.pool)
        .await
        .unwrap();

    let purged = gasapp_server_db::backups::purge_stale(&state.pool)
        .await
        .unwrap();
    assert!(purged >= 1);
    assert!(list(&state, &key).await.is_empty());
}

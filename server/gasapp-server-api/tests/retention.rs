// SPDX-License-Identifier: Apache-2.0

//! 🔐 Сроки хранения исполняются, а не только обещаны.
//!
//! `repo::purge_expired` и `purge_expired_attachments` существовали,
//! их комментарии говорили «вызывается по расписанию», а расписания
//! не было — их вызывал только тест. Истёкшее переставало выдаваться
//! и оставалось в базе навсегда, вместе с `uploader_device_id`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use gasapp_server_api::retention;
use gasapp_server_db::repo;
use uuid::Uuid;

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

async fn exists(pool: &sqlx::PgPool, table: &str, column: &str, id: Uuid) -> bool {
    sqlx::query_scalar::<_, bool>(&format!(
        "SELECT EXISTS (SELECT 1 FROM {table} WHERE {column} = $1)"
    ))
    .bind(id)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// Случайный ключ: сервер не принимает ключ identity, уже занятый
/// другим аккаунтом (аудит 2026-10-02, S-1), а база у тестов общая.
fn key() -> [u8; 32] {
    let mut key = [0u8; 32];
    key[..16].copy_from_slice(Uuid::new_v4().as_bytes());
    key[16..].copy_from_slice(Uuid::new_v4().as_bytes());
    key
}

/// 🔐 Проход очистки удаляет истёкшее и не трогает живое.
#[tokio::test]
async fn a_purge_removes_expired_rows_and_keeps_live_ones() {
    let state = require_state!();
    let pool = &state.pool;

    let (_account, device) = repo::register_account(
        pool,
        &format!("retention_{}", &Uuid::new_v4().simple().to_string()[..16]),
        &key(),
        &key(),
        &key(),
    )
    .await
    .unwrap();

    // Нулевой срок: истекает в начале текущего часа, то есть уже.
    let expired_envelope = repo::enqueue_envelope(pool, device, b"old", 0)
        .await
        .unwrap();
    let live_envelope = repo::enqueue_envelope(pool, device, b"new", 3600)
        .await
        .unwrap();
    let (expired_attachment, live_attachment) = (Uuid::new_v4(), Uuid::new_v4());
    repo::store_attachment(pool, expired_attachment, &[1; 32], 0)
        .await
        .unwrap();
    repo::store_attachment(pool, live_attachment, &[2; 32], 3600)
        .await
        .unwrap();

    // Счёт удалённого не проверяется: база у тестов общая, и соседний
    // тест (`purge_once` ниже) мог убрать эти строки раньше — тогда этот
    // проход насчитал бы ноль, и тест падал при параллельном запуске.
    // Суть — что истёкшего нет, а живое на месте.
    retention::purge_once(pool).await.unwrap();

    assert!(
        !exists(pool, "envelopes", "envelope_id", expired_envelope).await,
        "истёкший конверт остался"
    );
    assert!(
        !exists(pool, "attachments", "attachment_id", expired_attachment).await,
        "истёкшее вложение осталось"
    );
    assert!(
        exists(pool, "envelopes", "envelope_id", live_envelope).await,
        "удалён живой конверт"
    );
    assert!(
        exists(pool, "attachments", "attachment_id", live_attachment).await,
        "удалено живое вложение"
    );
}

/// 🔐 Процесс сервера действительно запускает очистку.
///
/// Именно этого и не было: механизм существовал и был покрыт тестом,
/// а вызова в процессе не было. Проверка по исходнику грубая, но ловит
/// ровно тот дефект — снятый вызов.
#[test]
fn the_server_process_runs_the_purge() {
    let main = include_str!("../src/main.rs");

    assert!(
        main.contains("tokio::spawn(gasapp_server_api::retention::run("),
        "main.rs не запускает retention::run: сроки хранения не исполняются"
    );
}

/// 🔐 Просроченные ящики связывания удаляет расписание, а не только
/// открытие следующего ящика (аудит 2026-11-28).
#[tokio::test]
async fn a_purge_removes_expired_link_boxes() {
    let state = require_state!();
    let pool = &state.pool;
    let nonce = Uuid::new_v4();

    sqlx::query(
        "INSERT INTO link_boxes (nonce, request, expires_at)
         VALUES ($1, $2, now() - interval '1 minute')",
    )
    .bind(nonce)
    .bind(vec![0u8; 77])
    .execute(pool)
    .await
    .unwrap();

    // Число удалённых не сверяется: соседний тест чистит ту же базу и
    // мог успеть первым.
    retention::purge_once(pool).await.unwrap();

    assert!(
        !exists(pool, "link_boxes", "nonce", nonce).await,
        "просроченный ящик остался"
    );
}

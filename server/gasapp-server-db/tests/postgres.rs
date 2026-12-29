// SPDX-License-Identifier: AGPL-3.0-only

//! Интеграционные тесты против настоящего Postgres.
//!
//! # Зачем нужна живая база
//!
//! Половина гарантий сервера живёт в схеме, а не в коде: каскадное
//! удаление, ограничение размера конверта, уникальность имени,
//! `FOR UPDATE SKIP LOCKED` при выдаче одноразовых ключей. Ни одну
//! из них нельзя проверить моком — мок повторит предположения кода,
//! а не поведение Postgres.
//!
//! # Как запускать
//!
//! ```text
//! docker run -d --name gasapp-postgres \
//!     -e POSTGRES_PASSWORD=gasapp-dev -e POSTGRES_USER=gasapp \
//!     -e POSTGRES_DB=gasapp -p 5433:5432 postgres:16-alpine
//!
//! GASAPP_TEST_DATABASE_URL=postgres://gasapp:gasapp-dev@localhost:5433/gasapp \
//!     cargo test -p gasapp-server-db
//! ```
//!
//! Без переменной окружения тесты **пропускаются**, а не падают: база
//! есть не на каждой машине, и красный прогон из-за её отсутствия
//! приучает игнорировать красный прогон вообще.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use gasapp_server_db::repo::{self, RepoError};
use sqlx::PgPool;
use uuid::Uuid;

// Общий с `gasapp-server-api` файл: см. пояснение внутри него.
#[path = "../../test-support/schema.rs"]
mod schema;

/// Подключается к тестовой базе, либо сообщает о пропуске.
///
/// # Про изоляцию тестов
///
/// Схема создаётся **один раз** на весь прогон, а не в каждом тесте:
/// `cargo test` запускает тесты параллельно, и попытка пересоздать
/// таблицы из нескольких потоков приводит к гонке в системном каталоге
/// Postgres (`duplicate key ... pg_type_typname_nsp_index`).
///
/// Изоляция достигается иначе — уникальными именами аккаунтов
/// ([`unique_name`]): тесты не пересекаются по данным, поэтому им
/// незачем пересекаться по схеме.
async fn pool() -> Option<PgPool> {
    let url = schema::database_url()?;
    let pool = schema::connect(&url).await?;

    schema::bootstrap(&pool).await;

    Some(pool)
}

/// Пропускает тест, если базы нет.
macro_rules! require_pool {
    () => {
        match pool().await {
            Some(pool) => pool,
            None => {
                eprintln!("GASAPP_TEST_DATABASE_URL не задан — тест пропущен");
                return;
            }
        }
    };
}

/// Случайный ключ: сервер не принимает ключ identity, уже занятый
/// другим аккаунтом (аудит 2026-10-02, S-1), а база у тестов общая.
fn key() -> [u8; 32] {
    let mut key = [0u8; 32];
    key[..16].copy_from_slice(Uuid::new_v4().as_bytes());
    key[16..].copy_from_slice(Uuid::new_v4().as_bytes());
    key
}

fn unique_name(prefix: &str) -> String {
    // Каноничное имя: строчные буквы, цифры и `_`, не длиннее 32.
    format!("{prefix}_{}", &Uuid::new_v4().simple().to_string()[..16])
}

#[tokio::test]
async fn account_registers_with_first_device() {
    let pool = require_pool!();
    let username = unique_name("alice");

    let (account_id, device_id) = repo::register_account(&pool, &username, &key(), &key(), &key())
        .await
        .expect("регистрация проходит");

    let found = repo::find_by_username(&pool, &username)
        .await
        .expect("аккаунт находится");

    assert_eq!(found.account_id, account_id);

    let devices = repo::list_devices(&pool, account_id).await.unwrap();
    assert_eq!(devices.len(), 1);
    assert_eq!(devices.first().map(|d| d.device_id), Some(device_id));
}

/// 🔐 Имя занято — повторная регистрация отвергается.
#[tokio::test]
async fn duplicate_username_is_rejected() {
    let pool = require_pool!();
    let username = unique_name("bob");

    repo::register_account(&pool, &username, &key(), &key(), &key())
        .await
        .unwrap();

    let second = repo::register_account(&pool, &username, &key(), &key(), &key()).await;

    assert!(matches!(second, Err(RepoError::UsernameTaken)));
}

/// 🔐 Двойник имени не проходит и мимо приложения: база сама
/// отвергает неканоничное имя (миграция 0010).
#[tokio::test]
async fn the_database_refuses_lookalike_usernames() {
    let pool = require_pool!();
    let genuine = unique_name("alice");
    let lookalikes = [
        genuine.to_uppercase(),
        genuine.replacen('a', "\u{430}", 1),
        format!("{genuine}\u{200b}"),
    ];

    for lookalike in lookalikes {
        assert!(
            repo::register_account(&pool, &lookalike, &key(), &key(), &key())
                .await
                .is_err(),
            "база приняла двойника {lookalike:?}"
        );
    }
}

/// 🔐 Неудачная регистрация не оставляет частичных данных.
///
/// Аккаунт и устройство создаются в одной транзакции: аккаунт без
/// устройства бесполезен и занимал бы имя навсегда.
#[tokio::test]
async fn failed_registration_leaves_nothing_behind() {
    let pool = require_pool!();
    let username = unique_name("carol");

    repo::register_account(&pool, &username, &key(), &key(), &key())
        .await
        .unwrap();
    let before = repo::find_by_username(&pool, &username).await.unwrap();

    // Повторная попытка падает на уникальности имени.
    let _ = repo::register_account(&pool, &username, &key(), &key(), &key()).await;

    let after = repo::find_by_username(&pool, &username).await.unwrap();
    assert_eq!(before.account_id, after.account_id, "аккаунт подменился");

    let devices = repo::list_devices(&pool, after.account_id).await.unwrap();
    assert_eq!(devices.len(), 1, "осталось лишнее устройство");
}

/// 🔐 Несуществующее имя и скрытое неразличимы по ошибке.
#[tokio::test]
async fn unknown_username_is_not_found() {
    let pool = require_pool!();

    let result = repo::find_by_username(&pool, &unique_name("ghost")).await;

    assert!(matches!(result, Err(RepoError::NotFound)));
}

#[tokio::test]
async fn prekey_bundle_round_trips() {
    let pool = require_pool!();
    let (_account, device) =
        repo::register_account(&pool, &unique_name("dave"), &key(), &key(), &key())
            .await
            .unwrap();

    repo::publish_prekeys(
        &pool,
        device,
        (1, &[0x11; 32], &[0xAA; 64]),
        (2, &[0x22; 1568], &[0xBB; 64]),
        &[(10, vec![0x33; 32])],
        &[(20, vec![0x44; 1568], vec![0xCC; 64])],
    )
    .await
    .unwrap();

    let bundle = repo::take_prekey_bundle(&pool, device).await.unwrap();

    assert_eq!(bundle.signed_key_id, 1);
    assert_eq!(bundle.kem_key_id, 2);
    assert_eq!(bundle.one_time.map(|(id, _)| id), Some(10));
    assert_eq!(bundle.one_time_kem.map(|(id, _, _)| id), Some(20));
}

/// 🔐 Одноразовый предключ выдаётся ровно один раз.
///
/// Иначе две сессии получили бы один ключ, и он перестал бы быть
/// одноразовым — то есть forward secrecy первого сообщения исчезла бы
/// незаметно для обеих сторон.
#[tokio::test]
async fn one_time_prekey_is_consumed() {
    let pool = require_pool!();
    let (_account, device) =
        repo::register_account(&pool, &unique_name("erin"), &key(), &key(), &key())
            .await
            .unwrap();

    repo::publish_prekeys(
        &pool,
        device,
        (1, &[0x11; 32], &[0xAA; 64]),
        (2, &[0x22; 1568], &[0xBB; 64]),
        &[(10, vec![0x33; 32])],
        &[],
    )
    .await
    .unwrap();

    let first = repo::take_prekey_bundle(&pool, device).await.unwrap();
    let second = repo::take_prekey_bundle(&pool, device).await.unwrap();

    assert!(first.one_time.is_some(), "первый запрос без ключа");
    assert!(second.one_time.is_none(), "одноразовый ключ выдан дважды");
}

/// Исчерпание пула — не отказ.
///
/// Bundle выдаётся без одноразового ключа, сессия помечается ослабленной.
/// Отказ означал бы, что вычерпав чужой пул, атакующий полностью лишает
/// контакт возможности принимать сообщения.
#[tokio::test]
async fn exhausted_pool_still_yields_a_bundle() {
    let pool = require_pool!();
    let (_account, device) =
        repo::register_account(&pool, &unique_name("frank"), &key(), &key(), &key())
            .await
            .unwrap();

    repo::publish_prekeys(
        &pool,
        device,
        (1, &[0x11; 32], &[0xAA; 64]),
        (2, &[0x22; 1568], &[0xBB; 64]),
        &[],
        &[],
    )
    .await
    .unwrap();

    let bundle = repo::take_prekey_bundle(&pool, device).await.unwrap();

    assert!(bundle.one_time.is_none());
    assert_eq!(bundle.signed_key_id, 1, "подписанный предключ обязан быть");
}

/// Счётчик оставшихся ключей уменьшается при выдаче.
#[tokio::test]
async fn prekey_count_decreases() {
    let pool = require_pool!();
    let (_account, device) =
        repo::register_account(&pool, &unique_name("grace"), &key(), &key(), &key())
            .await
            .unwrap();

    repo::publish_prekeys(
        &pool,
        device,
        (1, &[0x11; 32], &[0xAA; 64]),
        (2, &[0x22; 1568], &[0xBB; 64]),
        &[(10, vec![0x33; 32]), (11, vec![0x34; 32])],
        &[],
    )
    .await
    .unwrap();

    assert_eq!(
        repo::count_one_time_prekeys(&pool, device).await.unwrap(),
        2
    );

    repo::take_prekey_bundle(&pool, device).await.unwrap();

    assert_eq!(
        repo::count_one_time_prekeys(&pool, device).await.unwrap(),
        1
    );
}

/// Пополнение добавляет ключи, а не заменяет пул.
#[tokio::test]
async fn refill_adds_to_the_pool() {
    let pool = require_pool!();
    let (_account, device) =
        repo::register_account(&pool, &unique_name("heidi"), &key(), &key(), &key())
            .await
            .unwrap();

    let signed = (1, &[0x11; 32][..], &[0xAA; 64][..]);
    let kem = (2, &[0x22; 1568][..], &[0xBB; 64][..]);

    repo::publish_prekeys(&pool, device, signed, kem, &[(10, vec![0x33; 32])], &[])
        .await
        .unwrap();
    repo::publish_prekeys(&pool, device, signed, kem, &[(11, vec![0x34; 32])], &[])
        .await
        .unwrap();

    assert_eq!(
        repo::count_one_time_prekeys(&pool, device).await.unwrap(),
        2
    );
}

#[tokio::test]
async fn envelope_round_trips() {
    let pool = require_pool!();
    let (_account, device) =
        repo::register_account(&pool, &unique_name("ivan"), &key(), &key(), &key())
            .await
            .unwrap();

    let envelope_id = repo::enqueue_envelope(&pool, device, b"opaque ciphertext", 3600)
        .await
        .unwrap();

    let waiting = repo::fetch_envelopes(&pool, device, 10).await.unwrap();

    assert_eq!(waiting.len(), 1);
    let first = waiting.first().unwrap();
    assert_eq!(first.envelope_id, envelope_id);
    assert_eq!(first.ciphertext, b"opaque ciphertext");
}

/// ⚡ Повтор запечатанного конверта узнаётся только в окне: след старше
/// окна не мешает, `retention` его стирает, и тот же шифротекст снова
/// встаёт как новый. Минута в следе огрублена.
#[tokio::test]
async fn a_sealed_repeat_is_known_only_within_the_window() {
    let pool = require_pool!();
    let (_account, device) =
        repo::register_account(&pool, &unique_name("once"), &key(), &key(), &key())
            .await
            .unwrap();
    let sealed = vec![b"sealed once".to_vec()];

    let first = repo::enqueue_sealed(&pool, device, &sealed, &[], 3600)
        .await
        .unwrap();
    let again = repo::enqueue_sealed(&pool, device, &sealed, &[], 3600)
        .await
        .unwrap();
    assert_eq!(first.fresh, 1);
    assert_eq!(again.fresh, 0, "повтор встал вторым");
    assert_eq!(again.ids, first.ids);
    assert_eq!(
        repo::fetch_envelopes(&pool, device, 10)
            .await
            .unwrap()
            .len(),
        1
    );

    let unaligned: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM sealed_seen
         WHERE destination_device_id = $1 AND seen_at <> date_trunc('minute', seen_at)",
    )
    .bind(device)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(unaligned, 0, "время следа точнее минуты");

    sqlx::query(
        "UPDATE sealed_seen SET seen_at = seen_at - ($2 * INTERVAL '1 second')
         WHERE destination_device_id = $1",
    )
    .bind(device)
    .bind(repo::SEALED_SEEN_SECONDS)
    .execute(&pool)
    .await
    .unwrap();
    assert!(repo::purge_sealed_seen(&pool).await.unwrap() >= 1);
    let left: i64 =
        sqlx::query_scalar("SELECT count(*) FROM sealed_seen WHERE destination_device_id = $1")
            .bind(device)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(left, 0, "старый след не стёрт");

    let later = repo::enqueue_sealed(&pool, device, &sealed, &[], 3600)
        .await
        .unwrap();
    assert_eq!(later.fresh, 1, "после окна — новый конверт");
    assert_ne!(later.ids, first.ids);
}

/// ⚡ Серия ложится одним запросом: по порядку, вслед за тем, что уже в
/// очереди, и с повторами вперемешку — повтор прежнего и повтор внутри
/// самой серии получают номер первого и места не занимают.
#[tokio::test]
async fn a_series_with_repeats_keeps_its_order() {
    let pool = require_pool!();
    let (_account, device) =
        repo::register_account(&pool, &unique_name("series"), &key(), &key(), &key())
            .await
            .unwrap();
    let texts = |all: &[&str]| -> Vec<Vec<u8>> {
        all.iter().map(|text| text.as_bytes().to_vec()).collect()
    };

    let first = repo::enqueue_sealed(&pool, device, &texts(&["a", "b"]), &[], 3600)
        .await
        .unwrap();
    let second = repo::enqueue_sealed(&pool, device, &texts(&["b", "c", "d", "c", "e"]), &[], 3600)
        .await
        .unwrap();
    assert_eq!((first.fresh, second.fresh), (2, 3));
    assert_eq!(second.ids[0], first.ids[1], "повтор прежнего");
    assert_eq!(second.ids[3], second.ids[1], "повтор внутри серии");
    let plain = repo::enqueue_envelopes(&pool, device, &texts(&["e", "e"]), 3600)
        .await
        .unwrap();
    assert_ne!(plain[0], plain[1], "без узнавания повтор — новый конверт");

    let waiting = repo::fetch_envelopes(&pool, device, 20).await.unwrap();
    let order: Vec<&[u8]> = waiting
        .iter()
        .map(|envelope| envelope.ciphertext.as_slice())
        .collect();
    assert_eq!(order, [b"a", b"b", b"c", b"d", b"e", b"e", b"e"]);
    assert_eq!(waiting[2].envelope_id, second.ids[1]);
    let places: Vec<i64> = sqlx::query_scalar(
        "SELECT queue_position FROM envelopes
         WHERE destination_device_id = $1 ORDER BY queue_position",
    )
    .bind(device)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(places, (1..=7).collect::<Vec<i64>>());

    // Одни повторы — ни одного нового.
    let again = repo::enqueue_sealed(&pool, device, &texts(&["a", "d"]), &[], 3600)
        .await
        .unwrap();
    assert_eq!(again.fresh, 0);
    assert_eq!(again.ids, [first.ids[0], second.ids[2]]);

    // Нет такого устройства — отказ, а не полочереди.
    let missing = repo::enqueue_sealed(&pool, Uuid::new_v4(), &texts(&["x", "y"]), &[], 3600).await;
    assert!(missing.is_err());
}

/// ⚡🔐 «Дошло до телефона» (миграция 0037): забранный по токену конверт
/// отмечается, и отправителю это видно — но только о конвертах с ключом
/// доступа. Конверт незнакомца и несекретный путь не отмечаются никогда.
#[tokio::test]
async fn only_keyed_envelopes_report_reaching_the_phone() {
    let pool = require_pool!();
    let (_account, device) =
        repo::register_account(&pool, &unique_name("reach"), &key(), &key(), &key())
            .await
            .unwrap();
    let sealed = vec![
        b"keyed".to_vec(),
        b"stranger".to_vec(),
        b"keyed too".to_vec(),
    ];

    let queued = repo::enqueue_sealed(&pool, device, &sealed, &[true, false, true], 3600)
        .await
        .unwrap();
    let plain = repo::enqueue_envelope(&pool, device, b"plain", 3600)
        .await
        .unwrap();
    let mut all = queued.ids.clone();
    all.push(plain);

    assert!(
        repo::reached_among(&pool, &all).await.unwrap().is_empty(),
        "не забранное — уже «дошло»"
    );

    assert_eq!(repo::mark_reached(&pool, device, &all).await.unwrap(), 2);
    let mut reached = repo::reached_among(&pool, &all).await.unwrap();
    reached.sort();
    let mut expected = vec![queued.ids[0], queued.ids[2]];
    expected.sort();
    assert_eq!(reached, expected, "сообщено не о тех");

    // Повторная отметка ничего не меняет.
    assert_eq!(repo::mark_reached(&pool, device, &all).await.unwrap(), 0);

    // Чужое устройство не отмечает чужие конверты.
    let (_other, stranger) =
        repo::register_account(&pool, &unique_name("reachother"), &key(), &key(), &key())
            .await
            .unwrap();
    let foreign = repo::enqueue_sealed(&pool, stranger, &sealed, &[true], 3600)
        .await
        .unwrap();
    assert_eq!(
        repo::mark_reached(&pool, device, &foreign.ids)
            .await
            .unwrap(),
        0
    );
    assert!(repo::reached_among(&pool, &foreign.ids)
        .await
        .unwrap()
        .is_empty());
}

/// 🔐 Право «от всех» не выдаётся за ключ: отметка «дошло» — только тому,
/// кто предъявил ключ доступа получателя.
#[tokio::test]
async fn sealed_access_tells_a_key_from_anyone() {
    use gasapp_server_db::repo::SealedAccess;
    use sha2::{Digest as _, Sha256};

    let pool = require_pool!();
    let (_account, device) =
        repo::register_account(&pool, &unique_name("access"), &key(), &key(), &key())
            .await
            .unwrap();
    let secret = b"access key".to_vec();
    let hash: Vec<u8> = Sha256::digest(&secret).to_vec();

    assert_eq!(
        repo::check_sealed_sender_access(&pool, device, Some(&secret))
            .await
            .unwrap(),
        SealedAccess::Refused,
        "без опубликованного ключа — отказ"
    );

    repo::set_sealed_sender_access(&pool, device, &hash, false)
        .await
        .unwrap();
    assert_eq!(
        repo::check_sealed_sender_access(&pool, device, Some(&secret))
            .await
            .unwrap(),
        SealedAccess::Key
    );
    assert_eq!(
        repo::check_sealed_sender_access(&pool, device, Some(b"wrong"))
            .await
            .unwrap(),
        SealedAccess::Refused
    );

    // 🔐 Ключ сменился (блокировка собеседника): прежний принимается, но
    // «дошло» по нему не сообщается; возврат к нему — снова полный.
    let next: Vec<u8> = Sha256::digest(b"next key").to_vec();
    repo::set_sealed_sender_access(&pool, device, &next, false)
        .await
        .unwrap();
    let old = repo::check_sealed_sender_access(&pool, device, Some(&secret))
        .await
        .unwrap();
    assert_eq!(old, SealedAccess::Retired);
    assert!(old.allowed() && !old.by_key());
    assert_eq!(
        repo::check_sealed_sender_access(&pool, device, Some(b"next key"))
            .await
            .unwrap(),
        SealedAccess::Key
    );
    for step in 0u8..20 {
        let fresh: Vec<u8> = Sha256::digest([step]).to_vec();
        repo::set_sealed_sender_access(&pool, device, &fresh, false)
            .await
            .unwrap();
    }
    let kept: i32 = sqlx::query_scalar(
        "SELECT cardinality(retired_hashes) FROM sealed_sender_access WHERE device_id = $1",
    )
    .bind(device)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(kept, 16, "прежних ключей копится без предела");
    assert_eq!(
        repo::check_sealed_sender_access(&pool, device, Some(&secret))
            .await
            .unwrap(),
        SealedAccess::Refused,
        "давно вытесненный ключ — отказ"
    );

    repo::set_sealed_sender_access(&pool, device, &hash, true)
        .await
        .unwrap();
    assert_eq!(
        repo::check_sealed_sender_access(&pool, device, None)
            .await
            .unwrap(),
        SealedAccess::Anyone
    );
    assert_eq!(
        repo::check_sealed_sender_access(&pool, device, Some(&secret))
            .await
            .unwrap(),
        SealedAccess::Key
    );
}

/// 🔐 Очередь получателя не растёт без предела.
///
/// Незнакомец клал конверты в очередь любого, кто не в сети, — 3,7 ГБ
/// в сутки на человека. Сверх потолка — отказ; получатель забирает
/// очередь, и место освобождается.
#[tokio::test]
async fn a_recipients_queue_is_bounded() {
    let pool = require_pool!();
    let (_account, device) =
        repo::register_account(&pool, &unique_name("flooded"), &key(), &key(), &key())
            .await
            .unwrap();

    let envelope = vec![0x5Au8; gasapp_server_db::MAX_ENVELOPE_BYTES];
    let fits =
        gasapp_server_db::MAX_QUEUE_BYTES_PER_DEVICE / i64::try_from(envelope.len()).unwrap();

    for _ in 0..fits {
        repo::enqueue_envelope(&pool, device, &envelope, 3600)
            .await
            .unwrap();
    }

    assert!(
        matches!(
            repo::enqueue_envelope(&pool, device, &envelope, 3600).await,
            Err(RepoError::QuotaExceeded)
        ),
        "очередь растёт сверх потолка"
    );

    // Забрал — место освободилось.
    let waiting = repo::fetch_envelopes(&pool, device, 10).await.unwrap();
    for envelope in &waiting {
        repo::acknowledge_envelope(&pool, device, envelope.envelope_id)
            .await
            .unwrap();
    }
    repo::enqueue_envelope(&pool, device, b"after", 3600)
        .await
        .expect("после приёма очередь снова принимает");
}

/// 🔐 Параллельные постановки одному получателю не обходят потолок очереди
/// и не делят позицию. Прежде каждая видела сумму до остальных — потолок
/// обходился пачкой одновременных запросов, — и брала ту же
/// `MAX(queue_position) + 1`: порядок между такими конвертами решал
/// случайный `envelope_id`.
#[tokio::test]
async fn parallel_enqueues_keep_the_bound_and_distinct_positions() {
    let pool = require_pool!();
    let (_account, device) =
        repo::register_account(&pool, &unique_name("rush"), &key(), &key(), &key())
            .await
            .unwrap();

    let envelope = vec![0x5Au8; gasapp_server_db::MAX_ENVELOPE_BYTES];
    let fits = usize::try_from(
        gasapp_server_db::MAX_QUEUE_BYTES_PER_DEVICE / i64::try_from(envelope.len()).unwrap(),
    )
    .unwrap();

    let mut tasks = Vec::new();
    for _ in 0..fits + 16 {
        let pool = pool.clone();
        let envelope = envelope.clone();
        tasks.push(tokio::spawn(async move {
            repo::enqueue_envelope(&pool, device, &envelope, 3600).await
        }));
    }
    let mut accepted = 0;
    for task in tasks {
        match task.await.unwrap() {
            Ok(_) => accepted += 1,
            Err(RepoError::QuotaExceeded) => {}
            Err(error) => panic!("постановка упала: {error:?}"),
        }
    }
    assert_eq!(
        accepted, fits,
        "потолок очереди обойдён параллельными запросами"
    );

    let (rows, positions): (i64, i64) = sqlx::query_as(
        "SELECT COUNT(*), COUNT(DISTINCT queue_position) FROM envelopes WHERE destination_device_id = $1",
    )
    .bind(device)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(rows, positions, "у конвертов одна позиция в очереди");
}

/// Время постановки, **выдаваемое клиенту**, округлено до часа.
///
/// ⚠️ Этот тест проверяет выдачу, а не хранение — и был зелёным,
/// пока в базе лежало точное время. От дампа защищает то, что
/// проверяют `stored_envelope_times_are_hour_aligned` и соседние.
#[tokio::test]
async fn queued_time_is_bucketed_to_the_hour() {
    let pool = require_pool!();
    let (_account, device) =
        repo::register_account(&pool, &unique_name("judy"), &key(), &key(), &key())
            .await
            .unwrap();

    repo::enqueue_envelope(&pool, device, b"payload", 3600)
        .await
        .unwrap();

    let waiting = repo::fetch_envelopes(&pool, device, 10).await.unwrap();
    let bucketed = waiting.first().map(|e| e.queued_at_bucketed).unwrap();

    assert_eq!(bucketed % 3600, 0, "метка не округлена до часа");
}

/// Сколько строк таблицы хранят время не кратное часу.
///
/// Смотрит на то, что лежит в базе, — то есть ровно на то, что увидел
/// бы дамп, а не на то, что сервер выдаёт клиенту.
async fn unaligned(pool: &PgPool, table: &str, column: &str, owner: &str, id: Uuid) -> i64 {
    sqlx::query_scalar(&format!(
        "SELECT COUNT(*) FROM {table} WHERE {owner} = $1 AND date_trunc('hour', {column}) <> {column}"
    ))
    .bind(id)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// 🔐 В базе нет точного времени отправки конверта.
///
/// Документ о сроках хранения обещал, что сервер не может выдать время
/// отправки: «перечисленного нет в базе». Оно было — `queued_at` и
/// `expires_at` хранили момент постановки с точностью до микросекунды.
/// Округление делалось только при выдаче клиенту.
#[tokio::test]
async fn stored_envelope_times_are_hour_aligned() {
    let pool = require_pool!();
    let (_account, device) =
        repo::register_account(&pool, &unique_name("kate"), &key(), &key(), &key())
            .await
            .unwrap();

    repo::enqueue_envelope(&pool, device, b"payload", 30 * 24 * 3600)
        .await
        .unwrap();

    let rows: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM envelopes WHERE destination_device_id = $1")
            .bind(device)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(rows, 1, "заготовка теста: конверт не записан");

    for column in ["queued_at", "expires_at"] {
        assert_eq!(
            unaligned(&pool, "envelopes", column, "destination_device_id", device).await,
            0,
            "envelopes.{column} хранит время точнее часа"
        );
    }
}

/// 🔐 В базе нет точного времени загрузки вложения.
///
/// Вложение хранит, кто его загрузил. Точное время загрузки рядом
/// с точным временем конверта связывало загрузившего с получателем —
/// то есть обходило sealed sender для любого сообщения с вложением.
#[tokio::test]
async fn stored_attachment_times_are_hour_aligned() {
    let pool = require_pool!();
    let (_account, device) =
        repo::register_account(&pool, &unique_name("liam"), &key(), &key(), &key())
            .await
            .unwrap();

    repo::store_attachment(&pool, Uuid::new_v4(), &[0xAB; 64], 30 * 24 * 3600)
        .await
        .unwrap();

    for column in ["uploaded_at", "expires_at"] {
        assert_eq!(
            unaligned(&pool, "attachments", column, "uploader_device_id", device).await,
            0,
            "attachments.{column} хранит время точнее часа"
        );
    }
}

/// 🔐 В базе нет точного времени публикации подписанного предключа.
///
/// Момент публикации — момент, когда устройство было в сети; ряд таких
/// моментов выдавал распорядок владельца. 0005 это место пропустила.
#[tokio::test]
async fn stored_prekey_time_is_hour_aligned() {
    let pool = require_pool!();
    let (_account, device) =
        repo::register_account(&pool, &unique_name("nina"), &key(), &key(), &key())
            .await
            .unwrap();

    // Дважды: вставка берёт умолчание столбца, обновление — выражение
    // в запросе. Точным могло остаться любое из двух.
    for _ in 0..2 {
        repo::publish_prekeys(
            &pool,
            device,
            (1, &[0x11; 32], &[0xAA; 64]),
            (2, &[0x22; 1568], &[0xBB; 64]),
            &[],
            &[],
        )
        .await
        .unwrap();

        assert_eq!(
            unaligned(&pool, "signed_prekeys", "updated_at", "device_id", device).await,
            0,
            "signed_prekeys.updated_at хранит время точнее часа"
        );
    }
}

/// 🔐 Жалоба на аккаунт хранится с часовой точностью и уходит вместе
/// с ним.
///
/// Жалобы переживали удаление: `reported_account` ни на что
/// не ссылался, и после удаления в базе оставалось «на этот аккаунт
/// жаловались вот эти устройства».
#[tokio::test]
async fn reports_about_an_account_are_hour_aligned_and_leave_with_it() {
    let pool = require_pool!();
    let (reported_account, reported_device) =
        repo::register_account(&pool, &unique_name("oscar"), &key(), &key(), &key())
            .await
            .unwrap();
    let (_complainant, complainant_device) =
        repo::register_account(&pool, &unique_name("pia"), &key(), &key(), &key())
            .await
            .unwrap();

    assert!(
        repo::record_sealed_sender_report(
            &pool,
            reported_account,
            reported_device,
            complainant_device,
            &key(),
            None,
        )
        .await
        .unwrap(),
        "заготовка теста: жалоба не записана"
    );
    assert_eq!(
        unaligned(
            &pool,
            "sealed_sender_reports",
            "created_at",
            "reported_account",
            reported_account
        )
        .await,
        0,
        "sealed_sender_reports.created_at хранит время точнее часа"
    );

    repo::delete_account(&pool, reported_device).await.unwrap();

    let left: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sealed_sender_reports WHERE reported_account = $1",
    )
    .bind(reported_account)
    .fetch_one(&pool)
    .await
    .unwrap();

    assert_eq!(left, 0, "жалобы на удалённый аккаунт остались в базе");
}

/// Конверты одного часа доставляются в порядке отправки.
///
/// Время теперь часовое, и порядок держит позиция в очереди получателя.
/// Начальное сообщение сессии, пришедшее после следующего за ним,
/// не расшифровалось бы.
#[tokio::test]
async fn envelopes_within_one_hour_keep_their_order() {
    let pool = require_pool!();
    let (_account, device) =
        repo::register_account(&pool, &unique_name("mona"), &key(), &key(), &key())
            .await
            .unwrap();

    let mut sent = Vec::new();
    for index in 0u8..8 {
        sent.push(
            repo::enqueue_envelope(&pool, device, &[index], 3600)
                .await
                .unwrap(),
        );
    }

    let delivered: Vec<Uuid> = repo::fetch_envelopes(&pool, device, 10)
        .await
        .unwrap()
        .into_iter()
        .map(|envelope| envelope.envelope_id)
        .collect();

    assert_eq!(delivered, sent, "конверты одного часа пришли не по порядку");
}

/// 🔐 Подтверждение доставки удаляет конверт немедленно.
///
/// Раздел 14.4: доставленное хранится ноль секунд.
#[tokio::test]
async fn acknowledged_envelope_is_deleted() {
    let pool = require_pool!();
    let (_account, device) =
        repo::register_account(&pool, &unique_name("karl"), &key(), &key(), &key())
            .await
            .unwrap();

    let envelope_id = repo::enqueue_envelope(&pool, device, b"payload", 3600)
        .await
        .unwrap();

    repo::acknowledge_envelope(&pool, device, envelope_id)
        .await
        .unwrap();

    assert!(repo::fetch_envelopes(&pool, device, 10)
        .await
        .unwrap()
        .is_empty());
}

/// 🔐 Чужое устройство не может удалить конверт.
#[tokio::test]
async fn foreign_device_cannot_acknowledge() {
    let pool = require_pool!();
    let (_a, first) = repo::register_account(&pool, &unique_name("liam"), &key(), &key(), &key())
        .await
        .unwrap();
    let (_b, second) = repo::register_account(&pool, &unique_name("mia"), &key(), &key(), &key())
        .await
        .unwrap();

    let envelope_id = repo::enqueue_envelope(&pool, first, b"payload", 3600)
        .await
        .unwrap();

    repo::acknowledge_envelope(&pool, second, envelope_id)
        .await
        .unwrap();

    assert_eq!(
        repo::fetch_envelopes(&pool, first, 10).await.unwrap().len(),
        1,
        "чужое устройство удалило конверт"
    );
}

/// 🔐 Конверт сверх лимита отвергается.
#[tokio::test]
async fn oversized_envelope_is_rejected() {
    let pool = require_pool!();
    let (_account, device) =
        repo::register_account(&pool, &unique_name("nina"), &key(), &key(), &key())
            .await
            .unwrap();

    let too_big = vec![0u8; gasapp_server_db::MAX_ENVELOPE_BYTES + 1];
    let result = repo::enqueue_envelope(&pool, device, &too_big, 3600).await;

    assert!(matches!(result, Err(RepoError::EnvelopeTooLarge)));
}

/// Просроченные конверты удаляются и не выдаются.
#[tokio::test]
async fn expired_envelopes_are_purged() {
    let pool = require_pool!();
    let (_account, device) =
        repo::register_account(&pool, &unique_name("olga"), &key(), &key(), &key())
            .await
            .unwrap();

    // Отрицательный TTL: конверт просрочен в момент создания.
    repo::enqueue_envelope(&pool, device, b"stale", -1)
        .await
        .unwrap();

    assert!(
        repo::fetch_envelopes(&pool, device, 10)
            .await
            .unwrap()
            .is_empty(),
        "просроченный конверт выдан клиенту"
    );

    let purged = repo::purge_expired(&pool).await.unwrap();
    assert!(purged >= 1, "просроченный конверт не удалён");
}

/// 🔐 Удаление аккаунта уносит устройства, ключи и конверты.
///
/// Каскад проверяется против настоящей базы: он живёт во внешних ключах
/// схемы, и мок повторил бы предположения кода, а не поведение Postgres.
#[tokio::test]
async fn account_deletion_cascades() {
    let pool = require_pool!();
    let username = unique_name("peter");
    let (account, device) = repo::register_account(&pool, &username, &key(), &key(), &key())
        .await
        .unwrap();

    repo::publish_prekeys(
        &pool,
        device,
        (1, &[0x11; 32], &[0xAA; 64]),
        (2, &[0x22; 1568], &[0xBB; 64]),
        &[(10, vec![0x33; 32])],
        &[],
    )
    .await
    .unwrap();
    repo::enqueue_envelope(&pool, device, b"payload", 3600)
        .await
        .unwrap();

    sqlx::query("DELETE FROM accounts WHERE account_id = $1")
        .bind(account)
        .execute(&pool)
        .await
        .unwrap();

    let devices: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM devices WHERE account_id = $1")
        .bind(account)
        .fetch_one(&pool)
        .await
        .unwrap();
    let envelopes: (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM envelopes WHERE destination_device_id = $1")
            .bind(device)
            .fetch_one(&pool)
            .await
            .unwrap();

    assert_eq!(devices.0, 0, "устройства пережили удаление аккаунта");
    assert_eq!(envelopes.0, 0, "конверты пережили удаление аккаунта");
}

/// 🔐 Сервер не хранит время регистрации, присутствие и имя устройства.
///
/// Столбцы заполнялись умолчаниями базы и не читались ни одним запросом
/// (миграция 0007). Проверка — по самой схеме: вернуть такой столбец
/// «для удобства» значит снова завести журнал того, кто и когда
/// появился и был в сети.
#[tokio::test]
async fn identifying_times_and_device_names_are_not_stored() {
    let pool = require_pool!();

    let columns: Vec<(String, String)> = sqlx::query_as(
        "SELECT table_name::text, column_name::text FROM information_schema.columns
         WHERE table_schema = current_schema() AND table_name IN ('accounts', 'devices')",
    )
    .fetch_all(&pool)
    .await
    .unwrap();

    assert!(!columns.is_empty(), "заготовка теста: таблиц нет");

    for (table, column) in &columns {
        assert!(
            !matches!(
                column.as_str(),
                "created_at" | "last_seen_at" | "device_name"
            ),
            "{table}.{column} снова хранится"
        );
    }
}

/// Тесты чистки неактивных аккаунтов идут по очереди: чистка общая
/// на всю базу, и параллельная удалила бы аккаунт соседнего теста
/// в тот миг, когда он ещё помечен давним.
static PURGE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// 🔐 Аккаунт, не появлявшийся год, удаляется вместе с именем,
/// а активный остаётся (миграция 0011).
#[tokio::test]
async fn an_account_inactive_for_a_year_is_removed_and_frees_its_name() {
    let pool = require_pool!();
    let _purge = PURGE.lock().await;
    let idle = unique_name("idle");
    let active = unique_name("active");

    repo::register_account(&pool, &idle, &key(), &key(), &key())
        .await
        .unwrap();
    let (_, active_device) = repo::register_account(&pool, &active, &key(), &key(), &key())
        .await
        .unwrap();

    // Тринадцать месяцев назад — у обоих; активный потом появляется.
    sqlx::query(
        "UPDATE accounts SET active_month = (date_trunc('month', now()) - interval '13 months')::date
         WHERE username = ANY($1)",
    )
    .bind(vec![idle.clone(), active.clone()])
    .execute(&pool)
    .await
    .unwrap();
    repo::touch_account_activity(&pool, active_device)
        .await
        .unwrap();

    repo::purge_inactive_accounts(&pool).await.unwrap();

    assert!(
        repo::find_by_username(&pool, &idle).await.is_err(),
        "брошенный аккаунт пережил год"
    );
    assert!(
        repo::find_by_username(&pool, &active).await.is_ok(),
        "удалён аккаунт, который заходил"
    );

    // Имя свободно: его можно занять заново.
    repo::register_account(&pool, &idle, &key(), &key(), &key())
        .await
        .expect("имя освободилось");
}

/// Одиннадцать месяцев без входа — ещё не год.
#[tokio::test]
async fn an_account_inactive_for_eleven_months_stays() {
    let pool = require_pool!();
    let _purge = PURGE.lock().await;
    let name = unique_name("recent");

    repo::register_account(&pool, &name, &key(), &key(), &key())
        .await
        .unwrap();
    sqlx::query(
        "UPDATE accounts SET active_month = (date_trunc('month', now()) - interval '11 months')::date
         WHERE username = $1",
    )
    .bind(&name)
    .execute(&pool)
    .await
    .unwrap();

    repo::purge_inactive_accounts(&pool).await.unwrap();

    assert!(repo::find_by_username(&pool, &name).await.is_ok());
}

/// Ещё одно устройство аккаунта — подключённое (с подписью членства),
/// строкой в базе.
async fn extra_device(pool: &PgPool, account: Uuid) -> Uuid {
    let device = Uuid::new_v4();

    sqlx::query(
        "INSERT INTO devices (device_id, account_id, identity_key, membership)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(device)
    .bind(account)
    .bind(key().to_vec())
    .bind(vec![0u8; 64])
    .execute(pool)
    .await
    .unwrap();

    device
}

/// 🔐 Жалоба переживает устройства обидчика и жалобщика, а считаются по
/// ней люди, а не устройства (аудит 2026-11-28, миграция 0033).
///
/// Прежде `reported_device` и `complainant_device` ссылались на `devices`
/// с каскадом: отключив устройство, с которого слал спам, или восстановив
/// аккаунт, обидчик стирал жалобы на себя, а человек с пятью устройствами
/// считался пятью жалобщиками.
#[tokio::test]
async fn reports_outlive_devices_and_count_accounts() {
    let pool = require_pool!();
    let (reported, reported_device) =
        repo::register_account(&pool, &unique_name("quinn"), &key(), &key(), &key())
            .await
            .unwrap();
    let (complainant, complainant_device) =
        repo::register_account(&pool, &unique_name("rosa"), &key(), &key(), &key())
            .await
            .unwrap();
    let second_reported = extra_device(&pool, reported).await;
    let second_complainant = extra_device(&pool, complainant).await;

    assert!(repo::record_sealed_sender_report(
        &pool,
        reported,
        second_reported,
        complainant_device,
        &key(),
        None,
    )
    .await
    .unwrap());
    // Со своего другого устройства на другое устройство обидчика — та же
    // жалоба, только с уточнённой причиной.
    assert!(!repo::record_sealed_sender_report(
        &pool,
        reported,
        reported_device,
        second_complainant,
        &key(),
        Some(2),
    )
    .await
    .unwrap());
    assert_eq!(
        repo::sealed_sender_report_count(&pool, reported)
            .await
            .unwrap(),
        1
    );

    // Устройство обидчика отключено, устройство жалобщика тоже — жалоба
    // на месте.
    sqlx::query("DELETE FROM devices WHERE device_id = ANY($1)")
        .bind(vec![second_reported, complainant_device])
        .execute(&pool)
        .await
        .unwrap();
    let reason: Option<i16> =
        sqlx::query_scalar("SELECT reason FROM sealed_sender_reports WHERE reported_account = $1")
            .bind(reported)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(reason, Some(2), "жалоба ушла вместе с устройством");

    // Удаление аккаунта жалобщика уносит его жалобы.
    repo::delete_account(&pool, second_complainant)
        .await
        .unwrap();
    assert_eq!(
        repo::sealed_sender_report_count(&pool, reported)
            .await
            .unwrap(),
        0
    );
}

/// 🔐 Улики: общий потолок, срок в 30 дней — расписанием, и уход вместе
/// с устройством жалобщика (аудит 2026-11-28).
#[tokio::test]
async fn evidence_has_a_ceiling_and_leaves_with_the_complainant() {
    let pool = require_pool!();
    let (reported, _) = repo::register_account(&pool, &unique_name("sven"), &key(), &key(), &key())
        .await
        .unwrap();
    let (_, complainant_device) =
        repo::register_account(&pool, &unique_name("tove"), &key(), &key(), &key())
            .await
            .unwrap();
    let sealed = [7u8; 64];
    let stored = || async {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM report_evidence WHERE reported_account = $1",
        )
        .bind(reported)
        .fetch_one(&pool)
        .await
        .unwrap()
    };

    // Потолок исчерпан — улики не приняты.
    let refused =
        repo::store_report_evidence_capped(&pool, reported, complainant_device, &sealed, 0).await;
    assert!(matches!(refused, Err(RepoError::QuotaExceeded)));
    assert_eq!(stored().await, 0);

    repo::store_report_evidence(&pool, reported, complainant_device, &sealed)
        .await
        .unwrap();
    assert_eq!(stored().await, 1);

    // Старше 30 дней — уходят при очистке.
    sqlx::query(
        "UPDATE report_evidence SET created_at = now() - interval '31 days'
          WHERE reported_account = $1",
    )
    .bind(reported)
    .execute(&pool)
    .await
    .unwrap();
    // Число удалённых не сверяется: очистку мог успеть сделать соседний
    // набор тестов — база общая.
    repo::purge_old_evidence(&pool).await.unwrap();
    assert_eq!(stored().await, 0);

    // Свежие — уходят вместе с устройством жалобщика.
    repo::store_report_evidence(&pool, reported, complainant_device, &sealed)
        .await
        .unwrap();
    sqlx::query("DELETE FROM devices WHERE device_id = $1")
        .bind(complainant_device)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(stored().await, 0, "улики пережили жалобщика");
}

/// Выполняет запрос под ролью — в транзакции, которая откатывается.
/// `true` — база отказала.
async fn denied_as(pool: &PgPool, role: &str, sql: &str) -> bool {
    let mut tx = pool.begin().await.unwrap();
    sqlx::query(&format!("SET LOCAL ROLE {role}"))
        .execute(&mut *tx)
        .await
        .unwrap();
    let refused = sqlx::query(sql).execute(&mut *tx).await.is_err();
    tx.rollback().await.unwrap();
    refused
}

/// 🔐 Роли служб получают только своё (аудит 2026-11-28, S-10): узел не
/// меняет схему и не трогает состояние оператора (в нём ключ улик),
/// отправщик пушей видит только токены, админ-центр — строки, не схему.
#[tokio::test]
async fn service_roles_get_only_their_rights() {
    let pool = require_pool!();
    for role in ["gasapp_api", "gasapp_admin", "gasapp_push"] {
        // Роль — на весь кластер; гонку двух запусков гасит исключение.
        sqlx::raw_sql(&format!(
            "DO $$ BEGIN CREATE ROLE {role} NOLOGIN; \
             EXCEPTION WHEN duplicate_object THEN NULL; END $$;"
        ))
        .execute(&pool)
        .await
        .unwrap();
    }
    assert!(gasapp_server_db::schema::apply_role_grants(&pool)
        .await
        .unwrap());
    // Повторный проход — без ошибок: так он идёт после каждой миграции.
    assert!(gasapp_server_db::schema::apply_role_grants(&pool)
        .await
        .unwrap());

    // Узел.
    assert!(!denied_as(&pool, "gasapp_api", "SELECT count(*) FROM accounts").await);
    // Ровно тот запрос, что выполняет узел: 🔴 тест проверял свой текст
    // без условия, а узел — с `WHERE id = 1`, и тот падал без права на `id`.
    assert!(!denied_as(&pool, "gasapp_api", repo::REPORT_EVIDENCE_KEY_QUERY).await);
    assert!(
        denied_as(
            &pool,
            "gasapp_api",
            "SELECT evidence_key FROM admin_state WHERE id = 1"
        )
        .await,
        "столбец id узлу не выдан — запрос с ним отказ"
    );
    assert!(!denied_as(&pool, "gasapp_api", "SELECT version FROM _sqlx_migrations").await);
    assert!(
        denied_as(
            &pool,
            "gasapp_api",
            "UPDATE admin_state SET evidence_key = NULL"
        )
        .await
    );
    assert!(
        denied_as(
            &pool,
            "gasapp_api",
            "SELECT last_report_seq FROM admin_state"
        )
        .await
    );
    assert!(denied_as(&pool, "gasapp_api", "SELECT count(*) FROM admin_actions").await);
    assert!(denied_as(&pool, "gasapp_api", "DELETE FROM _sqlx_migrations").await);
    assert!(
        denied_as(
            &pool,
            "gasapp_api",
            "CREATE TABLE gasapp_api_probe (id int)"
        )
        .await
    );

    // Отправщик пушей.
    assert!(!denied_as(&pool, "gasapp_push", "SELECT count(*) FROM push_tokens").await);
    assert!(!denied_as(&pool, "gasapp_push", "DELETE FROM push_tokens WHERE false").await);
    assert!(denied_as(&pool, "gasapp_push", "SELECT count(*) FROM accounts").await);
    assert!(denied_as(&pool, "gasapp_push", "SELECT count(*) FROM envelopes").await);

    // Админ-центр.
    assert!(
        !denied_as(
            &pool,
            "gasapp_admin",
            "UPDATE admin_state SET last_report_seq = last_report_seq"
        )
        .await
    );
    assert!(
        denied_as(
            &pool,
            "gasapp_admin",
            "CREATE TABLE gasapp_admin_probe (id int)"
        )
        .await
    );
}

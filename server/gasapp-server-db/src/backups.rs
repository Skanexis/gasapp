// SPDX-License-Identifier: AGPL-3.0-only

//! Автоматические резервные копии (миграция 0035).
//!
//! Ячейка — цепочка звеньев одной копии: `0` — полный снимок, дальше
//! инкременты подряд. Звено `n` принимается, только если последнее
//! в ячейке — `n − 1` (новое звено) либо `n` (повтор оборвавшейся
//! загрузки). Полный снимок начинает ячейку заново: прежние звенья
//! удаляются в той же транзакции.
//!
//! 🔐 Чья это копия, сервер не знает: ячейку называет SHA-256 от секрета,
//! выведенного из recovery key, и загрузка анонимна (см. миграцию).

use sqlx::PgPool;

use crate::repo::RepoError;

/// Предел одного звена: 32 МиБ шифроблоба.
///
/// Копия — переписка текстом, контакты и описания вложений (сами файлы
/// в неё не входят), так что полный снимок даже за годы переписки —
/// единицы мегабайт. Предел продублирован в схеме (`CHECK`).
pub const MAX_LINK_BYTES: usize = 32 * 1024 * 1024;

/// Предел ячейки: 128 МиБ на всю цепочку.
///
/// Цепочка, переросшая его, начинается заново полным снимком: клиент
/// получает «конфликт» и шлёт звено `0`, которое заменяет прежние.
pub const MAX_SLOT_BYTES: i64 = 128 * 1024 * 1024;

/// Общий потолок копий на сервере: 32 ГиБ.
///
/// 🔐 Отдельный от вложений: поток анонимных вложений не должен лишать
/// людей копий, и наоборот. Без потолка анонимная запись заняла бы диск
/// целиком.
pub const TOTAL_BACKUP_BYTES: i64 = 32 * 1024 * 1024 * 1024;

/// До стольких байт всего принимаются **новые** ячейки: три четверти
/// [`TOTAL_BACKUP_BYTES`]. Остальное — запас для копий, что уже лежат.
///
/// 🔐 Загрузка анонимна: новую ячейку заводит кто угодно, за одну лишь
/// работу над звеном. Без запаса поток мусорных ячеек занимал потолок
/// целиком, и ежедневные копии всех людей получали «места нет» — до
/// года, пока мусор не истечёт. Теперь новые ячейки упираются в три
/// четверти, а копии людей продолжают обновляться в последней четверти;
/// карточка Problems админ-центра говорит об этом заранее.
pub const NEW_SLOTS_UP_TO: i64 = 24 * 1024 * 1024 * 1024;

/// Потолки места копий ([`put_link_within`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ceilings {
    /// Всего, байт.
    pub total: i64,
    /// До скольких байт всего принимаются новые ячейки.
    pub new_slots: i64,
}

impl Ceilings {
    /// Рабочие: [`TOTAL_BACKUP_BYTES`] и [`NEW_SLOTS_UP_TO`].
    pub const DEFAULT: Self = Self {
        total: TOTAL_BACKUP_BYTES,
        new_slots: NEW_SLOTS_UP_TO,
    };
}

/// Наибольший номер звена (`gasapp_backup::MAX_CHAIN_LEN` − 1).
pub const MAX_GENERATION: i32 = 127;

/// Ячейка, которой не касались столько дней, удаляется.
pub const STALE_AFTER_DAYS: i32 = 365;

/// Звено в списке ячейки.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkInfo {
    /// Номер звена.
    pub generation: i32,
    /// Размер шифроблоба в байтах.
    pub size: i64,
}

/// Кладёт звено в ячейку.
///
/// # Errors
///
/// * [`RepoError::AttachmentTooLarge`] — звено пустое или больше
///   [`MAX_LINK_BYTES`];
/// * [`RepoError::NotFound`] — инкремент в ячейку, которой нет;
/// * [`RepoError::Conflict`] — звено не продолжает цепочку ячейки либо
///   ячейка переросла [`MAX_SLOT_BYTES`]: клиенту начинать заново
///   полным снимком;
/// * [`RepoError::QuotaExceeded`] — общий потолок исчерпан (новой
///   ячейке — [`NEW_SLOTS_UP_TO`]);
/// * [`RepoError::Database`] — сбой базы.
pub async fn put_link(
    pool: &PgPool,
    slot_id: &[u8; 32],
    generation: i32,
    payload: &[u8],
) -> Result<(), RepoError> {
    put_link_within(pool, slot_id, generation, payload, Ceilings::DEFAULT).await
}

/// [`put_link`] с заданными потолками — для проверки потолков без
/// десятков гигабайт.
///
/// # Errors
///
/// Те же, что у [`put_link`].
pub async fn put_link_within(
    pool: &PgPool,
    slot_id: &[u8; 32],
    generation: i32,
    payload: &[u8],
    ceilings: Ceilings,
) -> Result<(), RepoError> {
    if payload.is_empty() || payload.len() > MAX_LINK_BYTES {
        return Err(RepoError::AttachmentTooLarge);
    }
    if !(0..=MAX_GENERATION).contains(&generation) {
        return Err(RepoError::Conflict);
    }
    let size = i64::try_from(payload.len()).unwrap_or(i64::MAX);

    let mut transaction = pool.begin().await?;

    let new_slot = if generation == 0 {
        let existed: Option<i32> =
            sqlx::query_scalar("SELECT 1 FROM backup_slots WHERE slot_id = $1 FOR UPDATE")
                .bind(slot_id.as_slice())
                .fetch_optional(&mut *transaction)
                .await?;
        // Полный снимок: ячейка заводится либо начинается заново.
        sqlx::query(
            "INSERT INTO backup_slots (slot_id) VALUES ($1)
             ON CONFLICT (slot_id) DO UPDATE SET touched_on = CURRENT_DATE",
        )
        .bind(slot_id.as_slice())
        .execute(&mut *transaction)
        .await?;
        sqlx::query("DELETE FROM backup_links WHERE slot_id = $1")
            .bind(slot_id.as_slice())
            .execute(&mut *transaction)
            .await?;
        existed.is_none()
    } else {
        // Строка ячейки запирается: два инкремента одной цепочки не
        // проверят «последнее звено» одновременно.
        let exists: Option<i32> =
            sqlx::query_scalar("SELECT 1 FROM backup_slots WHERE slot_id = $1 FOR UPDATE")
                .bind(slot_id.as_slice())
                .fetch_optional(&mut *transaction)
                .await?;
        if exists.is_none() {
            return Err(RepoError::NotFound);
        }

        let latest: Option<i32> =
            sqlx::query_scalar("SELECT max(generation) FROM backup_links WHERE slot_id = $1")
                .bind(slot_id.as_slice())
                .fetch_one(&mut *transaction)
                .await?;
        match latest {
            Some(last) if last.checked_add(1) == Some(generation) => {}
            // Повтор: прошлая загрузка дошла, а ответ на неё — нет.
            Some(last) if last == generation => {
                sqlx::query("DELETE FROM backup_links WHERE slot_id = $1 AND generation = $2")
                    .bind(slot_id.as_slice())
                    .bind(generation)
                    .execute(&mut *transaction)
                    .await?;
            }
            _ => return Err(RepoError::Conflict),
        }

        let used: i64 = sqlx::query_scalar(
            "SELECT COALESCE(SUM(octet_length(payload)), 0)::BIGINT
             FROM backup_links WHERE slot_id = $1",
        )
        .bind(slot_id.as_slice())
        .fetch_one(&mut *transaction)
        .await?;
        if used.saturating_add(size) > MAX_SLOT_BYTES {
            return Err(RepoError::Conflict);
        }
        false
    };

    // Гонка двух загрузок в разные ячейки даёт небольшое превышение
    // потолка, а не его обход.
    let total: i64 = sqlx::query_scalar(
        "SELECT COALESCE(SUM(octet_length(payload)), 0)::BIGINT FROM backup_links",
    )
    .fetch_one(&mut *transaction)
    .await?;
    let ceiling = if new_slot {
        ceilings.new_slots
    } else {
        ceilings.total
    };
    if total.saturating_add(size) > ceiling {
        return Err(RepoError::QuotaExceeded);
    }

    sqlx::query("INSERT INTO backup_links (slot_id, generation, payload) VALUES ($1, $2, $3)")
        .bind(slot_id.as_slice())
        .bind(generation)
        .bind(payload)
        .execute(&mut *transaction)
        .await?;
    sqlx::query("UPDATE backup_slots SET touched_on = CURRENT_DATE WHERE slot_id = $1")
        .bind(slot_id.as_slice())
        .execute(&mut *transaction)
        .await?;

    transaction.commit().await?;
    Ok(())
}

/// Сколько места занимают копии всего, байт: для карточки Problems
/// админ-центра (см. [`NEW_SLOTS_UP_TO`]).
///
/// # Errors
///
/// [`RepoError::Database`] — сбой базы.
pub async fn total_bytes(pool: &PgPool) -> Result<i64, RepoError> {
    Ok(sqlx::query_scalar(
        "SELECT COALESCE(SUM(octet_length(payload)), 0)::BIGINT FROM backup_links",
    )
    .fetch_one(pool)
    .await?)
}

/// Звенья ячейки по порядку; ячейки нет — пустой список.
///
/// Чтение продлевает жизнь ячейки: человек, потерявший телефон, ищет
/// копию, и она не должна истечь у него на глазах.
///
/// # Errors
///
/// [`RepoError::Database`] — сбой базы.
pub async fn list_links(pool: &PgPool, slot_id: &[u8; 32]) -> Result<Vec<LinkInfo>, RepoError> {
    let rows: Vec<(i32, i64)> = sqlx::query_as(
        "SELECT generation, octet_length(payload)::BIGINT
         FROM backup_links WHERE slot_id = $1 ORDER BY generation",
    )
    .bind(slot_id.as_slice())
    .fetch_all(pool)
    .await?;

    if !rows.is_empty() {
        touch(pool, slot_id).await?;
    }

    Ok(rows
        .into_iter()
        .map(|(generation, size)| LinkInfo { generation, size })
        .collect())
}

/// Шифроблоб звена.
///
/// # Errors
///
/// * [`RepoError::NotFound`] — звена нет;
/// * [`RepoError::Database`] — сбой базы.
pub async fn get_link(
    pool: &PgPool,
    slot_id: &[u8; 32],
    generation: i32,
) -> Result<Vec<u8>, RepoError> {
    let payload: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT payload FROM backup_links WHERE slot_id = $1 AND generation = $2",
    )
    .bind(slot_id.as_slice())
    .bind(generation)
    .fetch_optional(pool)
    .await?;

    payload.ok_or(RepoError::NotFound)
}

/// Удаляет ячейку со всеми звеньями. Возвращает, была ли она.
///
/// # Errors
///
/// [`RepoError::Database`] — сбой базы.
pub async fn delete_slot(pool: &PgPool, slot_id: &[u8; 32]) -> Result<bool, RepoError> {
    let result = sqlx::query("DELETE FROM backup_slots WHERE slot_id = $1")
        .bind(slot_id.as_slice())
        .execute(pool)
        .await?;
    Ok(result.rows_affected() > 0)
}

/// Удаляет ячейки, которых не касались [`STALE_AFTER_DAYS`] дней.
///
/// # Errors
///
/// [`RepoError::Database`] — сбой базы.
pub async fn purge_stale(pool: &PgPool) -> Result<u64, RepoError> {
    let result = sqlx::query("DELETE FROM backup_slots WHERE touched_on < CURRENT_DATE - $1")
        .bind(STALE_AFTER_DAYS)
        .execute(pool)
        .await?;
    Ok(result.rows_affected())
}

/// Отмечает, что ячейки касались сегодня.
async fn touch(pool: &PgPool, slot_id: &[u8; 32]) -> Result<(), RepoError> {
    sqlx::query(
        "UPDATE backup_slots SET touched_on = CURRENT_DATE
         WHERE slot_id = $1 AND touched_on < CURRENT_DATE",
    )
    .bind(slot_id.as_slice())
    .execute(pool)
    .await?;
    Ok(())
}

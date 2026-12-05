// SPDX-License-Identifier: AGPL-3.0-only

//! Замеры скорости приложений (миграция 0034): почасовые гистограммы по
//! платформе, версии, маршруту сети и этапу.
//!
//! 🔐 Ни аккаунта, ни устройства, ни адреса — только счётчики (см.
//! миграцию).

use sqlx::PgPool;

use crate::repo::RepoError;

/// Верхние границы корзин гистограммы, мс; последняя корзина — всё, что
/// дольше последней границы.
pub const BUCKETS_MS: [u32; 15] = [
    100, 250, 500, 750, 1_000, 1_500, 2_000, 3_000, 4_000, 5_000, 7_500, 10_000, 15_000, 30_000,
    60_000,
];

/// Сколько корзин: границы и «дольше последней».
pub const BUCKET_COUNT: usize = BUCKETS_MS.len() + 1;

/// Номер корзины для длительности.
#[must_use]
pub fn bucket_of(millis: u32) -> usize {
    BUCKETS_MS
        .iter()
        .position(|&bound| millis <= bound)
        .unwrap_or(BUCKETS_MS.len())
}

/// Замеры одного этапа из одной сводки.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StageSamples {
    /// `ios`, `android`, `other`.
    pub platform: String,
    /// Версия приложения.
    pub app: String,
    /// `direct`, `tor`, `proxy`.
    pub route: String,
    /// Этап.
    pub stage: String,
    /// Длительности, мс.
    pub millis: Vec<u32>,
}

/// Складывает сводку в гистограммы текущего часа — одной транзакцией.
///
/// # Errors
///
/// [`RepoError::Database`] — сбой базы.
pub async fn record(pool: &PgPool, stages: &[StageSamples]) -> Result<(), RepoError> {
    let mut tx = pool.begin().await?;
    for stage in stages.iter().filter(|stage| !stage.millis.is_empty()) {
        let mut buckets = [0_i64; BUCKET_COUNT];
        for &millis in &stage.millis {
            if let Some(slot) = buckets.get_mut(bucket_of(millis)) {
                *slot = slot.saturating_add(1);
            }
        }
        let total: i64 = stage.millis.iter().map(|&millis| i64::from(millis)).sum();
        let max = stage.millis.iter().copied().max().unwrap_or(0);
        sqlx::query(
            "INSERT INTO perf_stats
                 (hour, platform, app, route, stage, samples, total_ms, max_ms, buckets)
             VALUES (date_trunc('hour', now()), $1, $2, $3, $4, $5, $6, $7, $8)
             ON CONFLICT (hour, platform, app, route, stage) DO UPDATE SET
                 samples  = perf_stats.samples + EXCLUDED.samples,
                 total_ms = perf_stats.total_ms + EXCLUDED.total_ms,
                 max_ms   = GREATEST(perf_stats.max_ms, EXCLUDED.max_ms),
                 buckets  = ARRAY(
                     SELECT old + new
                     FROM unnest(perf_stats.buckets, EXCLUDED.buckets)
                          WITH ORDINALITY AS t(old, new, i)
                     ORDER BY i
                 )",
        )
        .bind(&stage.platform)
        .bind(&stage.app)
        .bind(&stage.route)
        .bind(&stage.stage)
        .bind(i64::try_from(stage.millis.len()).unwrap_or(i64::MAX))
        .bind(total)
        .bind(i32::try_from(max).unwrap_or(i32::MAX))
        .bind(buckets.as_slice())
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

/// Сводка этапа за период — для админ-центра.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct StageSummary {
    /// `ios`, `android`, `other`.
    pub platform: String,
    /// `direct`, `tor`, `proxy`.
    pub route: String,
    /// Этап.
    pub stage: String,
    /// Замеров.
    pub samples: i64,
    /// Сумма длительностей, мс.
    pub total_ms: i64,
    /// Максимум, мс.
    pub max_ms: i32,
    /// Корзины гистограммы (`BUCKETS_MS`).
    pub buckets: Vec<i64>,
}

impl StageSummary {
    /// Перцентиль `q` (0–100) по гистограмме: верхняя граница корзины, в
    /// которую он попал (для последней корзины — максимум).
    #[must_use]
    pub fn percentile(&self, q: u32) -> u32 {
        let total: i64 = self.buckets.iter().sum();
        if total <= 0 {
            return 0;
        }
        // Номер замера (с единицы), на который приходится перцентиль.
        let wanted = (total.saturating_mul(i64::from(q)).saturating_add(99) / 100).max(1);
        let mut seen = 0_i64;
        for (index, count) in self.buckets.iter().enumerate() {
            seen = seen.saturating_add(*count);
            if seen >= wanted {
                return BUCKETS_MS
                    .get(index)
                    .copied()
                    .unwrap_or_else(|| u32::try_from(self.max_ms).unwrap_or(0))
                    .min(u32::try_from(self.max_ms).unwrap_or(u32::MAX));
            }
        }
        u32::try_from(self.max_ms).unwrap_or(0)
    }

    /// Средняя длительность, мс.
    #[must_use]
    pub fn mean(&self) -> u32 {
        if self.samples <= 0 {
            return 0;
        }
        u32::try_from(self.total_ms.checked_div(self.samples).unwrap_or(0)).unwrap_or(u32::MAX)
    }
}

/// Этапы за последние `hours` часов, по платформе, маршруту и этапу —
/// версии вместе (`app` — `None`) либо одна версия.
///
/// # Errors
///
/// [`RepoError::Database`] — сбой базы.
pub async fn summary(
    pool: &PgPool,
    hours: i32,
    app: Option<&str>,
) -> Result<Vec<StageSummary>, RepoError> {
    // Строк немного (час × платформа × маршрут × этап): гистограммы
    // складываются здесь, а не в SQL.
    let rows = sqlx::query_as::<_, StageSummary>(
        "SELECT platform, route, stage, samples, total_ms, max_ms, buckets
         FROM perf_stats
         WHERE hour >= now() - make_interval(hours => $1)
           AND ($2::TEXT IS NULL OR app = $2)",
    )
    .bind(hours)
    .bind(app)
    .fetch_all(pool)
    .await?;

    let mut merged: std::collections::BTreeMap<(String, String, String), StageSummary> =
        std::collections::BTreeMap::new();
    for row in rows {
        let key = (row.route.clone(), row.platform.clone(), row.stage.clone());
        if let Some(sum) = merged.get_mut(&key) {
            sum.samples = sum.samples.saturating_add(row.samples);
            sum.total_ms = sum.total_ms.saturating_add(row.total_ms);
            sum.max_ms = sum.max_ms.max(row.max_ms);
            for (into, add) in sum.buckets.iter_mut().zip(row.buckets.iter()) {
                *into = into.saturating_add(*add);
            }
        } else {
            merged.insert(key, row);
        }
    }
    Ok(merged.into_values().collect())
}

/// Версии приложений, приславшие замеры за последние `hours` часов, —
/// новые первыми.
///
/// # Errors
///
/// [`RepoError::Database`] — сбой базы.
pub async fn versions(pool: &PgPool, hours: i32) -> Result<Vec<String>, RepoError> {
    let rows: Vec<(String,)> = sqlx::query_as(
        "SELECT DISTINCT app FROM perf_stats
         WHERE hour >= now() - make_interval(hours => $1)
         ORDER BY app DESC",
    )
    .bind(hours)
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().map(|(app,)| app).collect())
}

/// Удаляет замеры старше 60 дней.
///
/// # Errors
///
/// [`RepoError::Database`] — сбой базы.
pub async fn purge_old(pool: &PgPool) -> Result<u64, RepoError> {
    let result = sqlx::query("DELETE FROM perf_stats WHERE hour < now() - INTERVAL '60 days'")
        .execute(pool)
        .await?;
    Ok(result.rows_affected())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations_land_in_their_buckets() {
        assert_eq!(bucket_of(0), 0);
        assert_eq!(bucket_of(100), 0);
        assert_eq!(bucket_of(101), 1);
        assert_eq!(bucket_of(4_100), 9);
        assert_eq!(bucket_of(60_000), 14);
        assert_eq!(bucket_of(u32::MAX), 15);
    }

    #[test]
    fn percentiles_come_from_the_histogram() {
        let mut buckets = vec![0_i64; BUCKET_COUNT];
        buckets[1] = 8; // ≤ 250 мс
        buckets[9] = 2; // ≤ 5 с
        let summary = StageSummary {
            platform: "ios".to_owned(),
            route: "tor".to_owned(),
            stage: "send queued → sent".to_owned(),
            samples: 10,
            total_ms: 10_000,
            max_ms: 4_800,
            buckets,
        };
        assert_eq!(summary.percentile(50), 250);
        assert_eq!(summary.percentile(80), 250);
        assert_eq!(summary.percentile(90), 4_800, "не выше максимума");
        assert_eq!(summary.mean(), 1_000);
    }
}

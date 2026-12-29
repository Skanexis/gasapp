// SPDX-License-Identifier: AGPL-3.0-only

//! Выгрузка диагностики: те же числа, что на страницах, но файлом.
//!
//! # Зачем
//!
//! Прежде оператор пересказывал страницы руками — снимками экрана и
//! переписанными цифрами. Разбирать по снимку, куда ушли миллисекунды,
//! нельзя: в таблице не видно ни суммы времени на этапе, ни того, как
//! часто этап вообще случается. Здесь те же числа отдаются файлом:
//!
//! * `diagnostics.txt` — сводка для чтения и пересылки: сверху этапы,
//!   где уходит больше всего времени, с частотой вызовов, пометками
//!   «медленно/часто» и подписью, что какой этап значит;
//! * `diagnostics.json` — всё то же машинно, вместе с гистограммами;
//! * `speed.csv`, `journal.csv` — таблицы для обычной таблицы.
//!
//! # 🔐 Граница приватности
//!
//! Выгрузка не добавляет ни одного поля к тому, что уже на страницах:
//! ни имени аккаунта, ни устройства, ни адреса, ни имени канала.
//! Замеры приходят без подписи и без привязки к аккаунту (миграция
//! 0034), решения модерации записаны без имён и с точностью до часа
//! (0015). Поэтому файл можно показывать кому угодно — в том числе
//! помощнику, который разбирает замедления.
//!
//! Единственное, что выгрузка добавляет к странице журнала, — номер
//! записи (`action_id`): по нему видно, не потерялось ли решение между
//! двумя выгрузками. Номер ничего не говорит о том, кого оно касалось.

use std::fmt::Write as _;

use gasapp_server_db::perf::{StageSummary, BUCKETS_MS};
use sqlx::PgPool;

use crate::insights::{self, Dashboard, Health, JournalFilter, JournalRow};
use crate::queries::Reason;
use crate::speed;

/// Решений модерации в текстовой сводке; в JSON и CSV — все, что отдал
/// журнал.
const DIGEST_JOURNAL_ROWS: usize = 40;

/// Этапов в списке «куда уходит время».
const TOP_STAGES: usize = 12;

/// Этап медленный, если 90-й перцентиль не меньше этого, мс.
const SLOW_P90_MS: u32 = 3_000;

/// Этап весомый, если забирает хотя бы столько процентов всего времени
/// своего маршрута.
///
/// Доля, а не частота: сколько приложений присылают замеры, сервер не
/// знает — сводки приходят без подписи, — и «столько-то вызовов в час»
/// ни о чём бы не говорило. Доля времени маршрута от числа приложений
/// не зависит.
const HEAVY_SHARE_PERCENT: i64 = 15;

/// Сколько пометок каждого вида показывать.
const FLAGS: usize = 8;

/// Меньше этого числа замеров — этап не помечается: на трёх случаях и
/// «медленно», и «забирает всё время маршрута» выходят из ничего.
const FLAG_MIN_SAMPLES: i64 = 20;

/// Сбой сбора выгрузки.
#[derive(Debug, thiserror::Error)]
pub enum CollectError {
    /// Сбой базы.
    #[error("database error")]
    Database(#[from] sqlx::Error),
    /// Сбой хранилища замеров.
    #[error("database error")]
    Repo(#[from] gasapp_server_db::repo::RepoError),
}

/// Всё, что уходит в файл.
#[derive(Debug)]
pub struct Diagnostics {
    /// Время сервера, `ГГГГ-ММ-ДД ЧЧ:ММ` UTC.
    pub now: String,
    /// Дата сервера — для имени файла.
    pub date: String,
    /// Период замеров и версия приложения.
    pub speed: speed::Filter,
    /// Период и вид решений модерации.
    pub journal: JournalFilter,
    /// Счётчики сервиса.
    pub counts: Dashboard,
    /// Состояние базы.
    pub health: Health,
    /// Замеры по этапам.
    pub stages: Vec<StageSummary>,
    /// Место резервных копий на сервере, байт (карточка Problems).
    pub backup_bytes: i64,
    /// Версии приложений, присылавшие замеры.
    pub versions: Vec<String>,
    /// Решения модерации по видам, за период журнала.
    pub actions: Vec<(String, i64)>,
    /// Сами решения, новые первыми.
    pub rows: Vec<JournalRow>,
}

/// Собирает всё, что нужно файлу, одним заходом.
///
/// # Errors
///
/// [`CollectError`] — сбой базы.
pub async fn collect(
    pool: &PgPool,
    speed_filter: &speed::Filter,
    journal_filter: &JournalFilter,
) -> Result<Diagnostics, CollectError> {
    let (now, date): (String, String) = sqlx::query_as(
        "SELECT to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI'),
                to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD')",
    )
    .fetch_one(pool)
    .await?;

    Ok(Diagnostics {
        now,
        date,
        speed: speed_filter.clone(),
        journal: journal_filter.clone(),
        counts: insights::dashboard(pool).await?,
        health: insights::health(pool).await?,
        stages: gasapp_server_db::perf::summary(
            pool,
            speed_filter.hours,
            speed_filter.app.as_deref(),
        )
        .await?,
        versions: gasapp_server_db::perf::versions(pool, speed_filter.hours).await?,
        backup_bytes: gasapp_server_db::backups::total_bytes(pool).await?,
        actions: insights::journal_counts(pool, journal_filter.days).await?,
        rows: insights::journal(pool, journal_filter).await?,
    })
}

// ---------------------------------------------------------------------
// Этап как его читают

/// Этап со всем, что о нём стоит сказать: не только перцентили, но и
/// сколько времени он съел за период и как часто случается.
#[derive(Debug, Clone, Copy)]
pub struct Stage<'a> {
    /// `tor`, `direct`, `proxy`.
    pub route: &'a str,
    /// `ios`, `android`, `other`.
    pub platform: &'a str,
    /// Имя этапа.
    pub stage: &'a str,
    /// Замеров.
    pub samples: i64,
    /// Всего времени на этапе за период, мс.
    pub total_ms: i64,
    /// Медиана, мс (верхняя граница корзины).
    pub p50: u32,
    /// 90-й перцентиль, мс.
    pub p90: u32,
    /// 95-й перцентиль, мс.
    pub p95: u32,
    /// Максимум, мс.
    pub max: u32,
    /// Среднее, мс.
    pub mean: u32,
}

impl Stage<'_> {
    /// Раз в час, в десятых: `41` — 4,1 вызова в час.
    #[must_use]
    pub fn per_hour_tenths(&self, hours: i32) -> i64 {
        let hours = i64::from(hours).max(1);
        self.samples
            .saturating_mul(10)
            .checked_div(hours)
            .unwrap_or(0)
    }
}

/// Этапы, где больше всего ушло времени, — первыми.
#[must_use]
pub fn stages(rows: &[StageSummary]) -> Vec<Stage<'_>> {
    let mut out: Vec<Stage<'_>> = rows
        .iter()
        .map(|row| Stage {
            route: &row.route,
            platform: &row.platform,
            stage: &row.stage,
            samples: row.samples,
            total_ms: row.total_ms,
            p50: row.percentile(50),
            p90: row.percentile(90),
            p95: row.percentile(95),
            max: u32::try_from(row.max_ms).unwrap_or(0),
            mean: row.mean(),
        })
        .collect();
    out.sort_by(|a, b| {
        b.total_ms
            .cmp(&a.total_ms)
            .then_with(|| a.route.cmp(b.route))
            .then_with(|| a.stage.cmp(b.stage))
    });
    out
}

// ---------------------------------------------------------------------
// Числа словами

/// Длительность коротко: `420 ms`, `4.2 s`, `3 m 28 s`.
#[must_use]
pub fn short(millis: i64) -> String {
    if millis < 1_000 {
        return format!("{millis} ms");
    }
    if millis < 60_000 {
        return format!("{}.{} s", millis / 1_000, millis % 1_000 / 100);
    }
    let seconds = millis / 1_000;
    if seconds < 3_600 {
        return format!("{} m {} s", seconds / 60, seconds % 60);
    }
    format!("{} h {} m", seconds / 3_600, seconds % 3_600 / 60)
}

/// Окончание множественного числа по-английски: `1 stage`, `2 stages`.
const fn plural(count: i64) -> &'static str {
    if count == 1 {
        ""
    } else {
        "s"
    }
}

/// Доля в процентах, целочисленно.
fn percent(part: i64, whole: i64) -> i64 {
    if whole <= 0 {
        return 0;
    }
    part.saturating_mul(100).checked_div(whole).unwrap_or(0)
}

/// Десятые как `4.1`.
fn tenths(value: i64) -> String {
    format!("{}.{}", value / 10, value.abs() % 10)
}

/// Название причины жалобы по коду.
fn reason_label(code: &str) -> String {
    Reason::parse(code).map_or_else(|| code.to_owned(), |reason| reason.label().to_owned())
}

// ---------------------------------------------------------------------
// Сводка словами

/// Сводка для чтения и пересылки.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn digest(data: &Diagnostics) -> String {
    let mut out = String::new();
    let app = data.speed.app.as_deref().unwrap_or("all versions");
    let _ = writeln!(out, "GasApp diagnostics · {} UTC", data.now);
    let _ = writeln!(
        out,
        "speed window {} h · app {app} · moderation window {} d",
        data.speed.hours, data.journal.days
    );
    out.push_str(
        "no account names, devices or addresses in this file; moderation rows are hour-granular\n",
    );

    let counts = &data.counts;
    out.push_str("\nSERVICE\n");
    let _ = writeln!(
        out,
        "  accounts {} (bots {}, premium {}, dormant {})",
        counts.accounts, counts.bots, counts.premium, counts.dormant
    );
    let _ = writeln!(
        out,
        "  active this month {} · last month {} · devices {}",
        counts.active_this_month, counts.active_last_month, counts.devices
    );
    let _ = writeln!(
        out,
        "  channels {} (public {}, closed {}) · posts {} · subscriptions {}",
        counts.channels,
        counts.public_channels,
        counts.closed_channels,
        counts.posts,
        counts.subscriptions
    );
    let _ = writeln!(
        out,
        "  undelivered envelopes {} (oldest {}) · attachments {} ({})",
        counts.envelopes,
        counts
            .oldest_envelope_hours
            .map_or_else(|| "none".to_owned(), |hours| format!("{hours} h")),
        counts.attachments,
        crate::bytes(counts.attachments_bytes)
    );
    let _ = writeln!(
        out,
        "  reported accounts {} · reported channels {} · key log epoch {}",
        counts.reported_accounts,
        counts.reported_channels,
        counts
            .kt_epoch
            .map_or_else(|| "—".to_owned(), |epoch| epoch.to_string())
    );

    let health = &data.health;
    out.push_str("\nDATABASE\n");
    let _ = writeln!(
        out,
        "  postgres {} · uptime {} · connections {} · size {}",
        health.version,
        health.uptime,
        health.connections,
        crate::bytes(health.database_bytes)
    );
    let largest: Vec<String> = health
        .tables
        .iter()
        .take(6)
        .map(|(name, size)| format!("{name} {}", crate::bytes(*size)))
        .collect();
    if !largest.is_empty() {
        let _ = writeln!(out, "  largest tables: {}", largest.join(" · "));
    }

    digest_speed(&mut out, data);
    digest_journal(&mut out, data);

    let _ = writeln!(
        out,
        "\nfull numbers, histogram buckets included: /export/diagnostics.json?hours={}",
        data.speed.hours
    );
    out
}

/// Раздел здоровья приложения: что приложение сообщает о себе (`app …`).
///
/// 🔴 `app died at <место>` — приложение сняла система (сторож главного
/// потока либо нехватка памяти): незакончившийся этап в замерах не
/// остаётся, и без этой строки такое падение в выгрузке не видно вовсе.
/// Числа — как есть, без перевода в секунды: единица названа в имени
/// этапа (`(ms)`, `(mb)`, `(count)`).
fn digest_health(out: &mut String, all: &[Stage<'_>], hours: i32) {
    let mut rows: Vec<&Stage<'_>> = all
        .iter()
        .filter(|stage| stage.stage.starts_with("app "))
        .collect();
    if rows.is_empty() {
        return;
    }
    rows.sort_by(|a, b| {
        let died = |stage: &Stage<'_>| stage.stage.starts_with("app died");
        died(b)
            .cmp(&died(a))
            .then_with(|| b.samples.cmp(&a.samples))
            .then_with(|| a.stage.cmp(b.stage))
    });
    let deaths: i64 = rows
        .iter()
        .filter(|stage| stage.stage.starts_with("app died"))
        .fold(0_i64, |sum, stage| sum.saturating_add(stage.samples));
    let _ = writeln!(
        out,
        "\n  APP HEALTH · {deaths} run{} killed by the system",
        plural(deaths)
    );
    let _ = writeln!(
        out,
        "  {:>7}{:>7}{:>9}{:>9}{:>9}  {:<8}{:<7}event",
        "n", "/h", "p50", "p90", "max", "os", "route"
    );
    for stage in rows {
        let _ = writeln!(
            out,
            "  {:>7}{:>7}{:>9}{:>9}{:>9}  {:<8}{:<7}{}",
            stage.samples,
            tenths(stage.per_hour_tenths(hours)),
            stage.p50,
            stage.p90,
            stage.max,
            stage.platform,
            stage.route,
            stage.stage
        );
    }
}

/// Раздел скорости: маршрут за маршрутом, дороже первым.
// Таблица и пометки: одна строка на столбец, дробить нечего.
#[allow(clippy::too_many_lines)]
fn digest_speed(out: &mut String, data: &Diagnostics) {
    let all = stages(&data.stages);
    let measurements: i64 = all.iter().map(|stage| stage.samples).sum();
    let versions = if data.versions.is_empty() {
        "none".to_owned()
    } else {
        data.versions.join(", ")
    };
    let _ = writeln!(
        out,
        "\nSPEED · {} h · {measurements} measurements · versions seen: {versions}",
        data.speed.hours
    );

    // Поломки — первыми: их видно по замерам и состоянию сервера самим
    // (`crate::problems`), и место для копий — даже без замеров.
    let problems = crate::problems::all(&data.stages, data.backup_bytes);
    if !problems.is_empty() {
        out.push_str("\n  PROBLEMS\n");
        for problem in &problems {
            let _ = writeln!(
                out,
                "  !  {} ({} {})\n     {}",
                problem.title, problem.platform, problem.route, problem.detail
            );
        }
    }
    if all.is_empty() {
        out.push_str(
            "  no measurements in this window; apps send a summary every 10 minutes and when backgrounded\n",
        );
        return;
    }

    digest_health(out, &all, data.speed.hours);

    for (route, title) in [("tor", "tor"), ("direct", "direct"), ("proxy", "proxy")] {
        let rows: Vec<&Stage<'_>> = all
            .iter()
            .filter(|stage| stage.route == route && !stage.stage.starts_with("app "))
            .collect();
        if rows.is_empty() {
            continue;
        }
        let samples: i64 = rows.iter().map(|stage| stage.samples).sum();
        let spent: i64 = rows
            .iter()
            .fold(0_i64, |sum, stage| sum.saturating_add(stage.total_ms));
        let _ = writeln!(
            out,
            "\n  {title} · {samples} measurement{} · {} stage{} · {} spent in total",
            plural(samples),
            rows.len(),
            plural(i64::try_from(rows.len()).unwrap_or(i64::MAX)),
            short(spent)
        );
        let _ = writeln!(
            out,
            "  {:>10}{:>7}{:>7}{:>9}{:>9}{:>9}{:>9}{:>9}  {:<8}stage",
            "total", "n", "/h", "p50", "p90", "p95", "max", "mean", "os"
        );
        for stage in rows {
            let _ = writeln!(
                out,
                "  {:>10}{:>7}{:>7}{:>9}{:>9}{:>9}{:>9}{:>9}  {:<8}{}",
                short(stage.total_ms),
                stage.samples,
                tenths(stage.per_hour_tenths(data.speed.hours)),
                short(i64::from(stage.p50)),
                short(i64::from(stage.p90)),
                short(i64::from(stage.p95)),
                short(i64::from(stage.max)),
                short(i64::from(stage.mean)),
                stage.platform,
                stage.stage
            );
        }
    }

    out.push_str("\n  WHERE THE TIME GOES (all routes, by total time spent)\n");
    let spent = all
        .iter()
        .filter(|stage| crate::speed::is_work(stage.stage));
    for (place, stage) in spent.take(TOP_STAGES).enumerate() {
        let _ = writeln!(
            out,
            "  {:>2}. {} · {} over {} calls ({}/h) · p90 {} · {} {}",
            place.saturating_add(1),
            stage.stage,
            short(stage.total_ms),
            stage.samples,
            tenths(stage.per_hour_tenths(data.speed.hours)),
            short(i64::from(stage.p90)),
            stage.route,
            stage.platform
        );
    }

    // Не работа — не медленная работа: ожидание на узле, мегабайты, срок
    // фона (`speed::is_work`).
    let flagged = |stage: &&Stage<'_>| {
        stage.samples >= FLAG_MIN_SAMPLES && crate::speed::is_work(stage.stage)
    };
    let slow: Vec<&Stage<'_>> = all
        .iter()
        .filter(|stage| stage.p90 >= SLOW_P90_MS && flagged(stage))
        .take(FLAGS)
        .collect();
    let route_spent = |route: &str| {
        all.iter()
            .filter(|stage| stage.route == route && crate::speed::is_work(stage.stage))
            .fold(0_i64, |sum, stage| sum.saturating_add(stage.total_ms))
    };
    let heavy: Vec<(&Stage<'_>, i64)> = all
        .iter()
        .filter(flagged)
        .map(|stage| (stage, percent(stage.total_ms, route_spent(stage.route))))
        .filter(|(_, share)| *share >= HEAVY_SHARE_PERCENT)
        .take(FLAGS)
        .collect();
    if !slow.is_empty() || !heavy.is_empty() {
        out.push_str("\n  FLAGS\n");
        for stage in slow {
            let _ = writeln!(
                out,
                "  slow   {} ({} {}) · p90 {} · max {}",
                stage.stage,
                stage.route,
                stage.platform,
                short(i64::from(stage.p90)),
                short(i64::from(stage.max))
            );
        }
        for (stage, share) in heavy {
            let _ = writeln!(
                out,
                "  heavy  {} ({} {}) · {share}% of all {} time · {} calls, {} each on average",
                stage.stage,
                stage.route,
                stage.platform,
                stage.route,
                stage.samples,
                short(i64::from(stage.mean))
            );
        }
    }

    out.push_str(
        "\n  LEGEND\n\
         \x20 send series          a whole outgoing message: from tapping Send to the node accepting it\n\
         \x20 send queued → …      how long it sat in the outbox before the app started sending\n\
         \x20 receive fetch        one pull of new envelopes; receive process — opening them\n\
         \x20 lock wait (send)     a message waiting for the core lock; lock hold — who was holding it\n\
         \x20 net <METHOD> <path>  one request to the node; the path keeps API words only, names are *\n",
    );
}

/// Раздел модерации.
fn digest_journal(out: &mut String, data: &Diagnostics) {
    let total: i64 = data.actions.iter().map(|(_, count)| *count).sum();
    let kind = data
        .journal
        .action
        .as_deref()
        .map_or_else(|| "all kinds".to_owned(), str::to_owned);
    let _ = writeln!(
        out,
        "\nMODERATION · {} d · {total} decisions · {kind}",
        data.journal.days
    );
    if data.actions.is_empty() {
        out.push_str("  no moderation decisions in this window\n");
        return;
    }
    let by_kind: Vec<String> = data
        .actions
        .iter()
        .map(|(action, count)| format!("{action} {count}"))
        .collect();
    let _ = writeln!(out, "  {}", by_kind.join(" · "));
    for row in data.rows.iter().take(DIGEST_JOURNAL_ROWS) {
        let _ = writeln!(
            out,
            "  #{:<6}  {}  {:<26}  {:<24}  {} reporter{}",
            row.id,
            row.hour,
            row.action,
            reason_label(&row.reason),
            row.reporters,
            plural(i64::from(row.reporters))
        );
    }
    if data.rows.len() > DIGEST_JOURNAL_ROWS {
        let _ = writeln!(
            out,
            "  … {} more in journal.csv",
            data.rows.len().saturating_sub(DIGEST_JOURNAL_ROWS)
        );
    }
}

// ---------------------------------------------------------------------
// Машинное

/// Всё машинно, вместе с гистограммами.
#[must_use]
// Перечень полей: дробить нечего.
#[allow(clippy::too_many_lines)]
pub fn json(data: &Diagnostics) -> String {
    let counts = &data.counts;
    let health = &data.health;
    let stage_rows: Vec<serde_json::Value> = stages(&data.stages)
        .iter()
        .map(|stage| {
            serde_json::json!({
                "route": stage.route,
                "platform": stage.platform,
                "stage": stage.stage,
                "samples": stage.samples,
                "total_ms": stage.total_ms,
                "per_hour": tenths(stage.per_hour_tenths(data.speed.hours)),
                "p50_ms": stage.p50,
                "p90_ms": stage.p90,
                "p95_ms": stage.p95,
                "max_ms": stage.max,
                "mean_ms": stage.mean,
                "buckets": data
                    .stages
                    .iter()
                    .find(|row| {
                        row.route == stage.route
                            && row.platform == stage.platform
                            && row.stage == stage.stage
                    })
                    .map(|row| row.buckets.clone())
                    .unwrap_or_default(),
            })
        })
        .collect();

    let value = serde_json::json!({
        "schema": "gasapp-diagnostics/1",
        "generated_utc": data.now,
        "privacy": "counters only: no account names, devices, addresses or channel names; \
                    speed summaries arrive unsigned, moderation rows are hour-granular",
        "window": {
            "speed_hours": data.speed.hours,
            "app": data.speed.app,
            "journal_days": data.journal.days,
            "journal_action": data.journal.action,
        },
        "service": {
            "accounts": counts.accounts,
            "bots": counts.bots,
            "premium": counts.premium,
            "dormant": counts.dormant,
            "active_this_month": counts.active_this_month,
            "active_last_month": counts.active_last_month,
            "devices": counts.devices,
            "channels": counts.channels,
            "public_channels": counts.public_channels,
            "closed_channels": counts.closed_channels,
            "posts": counts.posts,
            "subscriptions": counts.subscriptions,
            "reported_accounts": counts.reported_accounts,
            "reported_channels": counts.reported_channels,
            "undelivered_envelopes": counts.envelopes,
            "oldest_envelope_hours": counts.oldest_envelope_hours,
            "attachments": counts.attachments,
            "attachments_bytes": counts.attachments_bytes,
            "database_bytes": counts.database_bytes,
            "key_log_epoch": counts.kt_epoch,
            "accounts_by_active_month": counts
                .activity
                .iter()
                .map(|(month, count)| serde_json::json!({ "month": month, "accounts": count }))
                .collect::<Vec<_>>(),
        },
        "database": {
            "postgres": health.version,
            "uptime": health.uptime,
            "connections": health.connections,
            "size_bytes": health.database_bytes,
            "undelivered_envelopes": health.envelopes,
            "oldest_envelope_hours": health.oldest_envelope_hours,
            "tables": health
                .tables
                .iter()
                .map(|(name, size)| serde_json::json!({ "table": name, "bytes": size }))
                .collect::<Vec<_>>(),
        },
        "speed": {
            "bucket_bounds_ms": BUCKETS_MS,
            "buckets_note": "one count per bound, last count is everything slower than the last bound",
            "versions_seen": data.versions,
            "problems": crate::problems::all(&data.stages, data.backup_bytes)
                .iter()
                .map(|problem| serde_json::json!({
                    "platform": problem.platform,
                    "route": problem.route,
                    "title": problem.title,
                    "detail": problem.detail,
                }))
                .collect::<Vec<_>>(),
            "stages": stage_rows,
        },
        "moderation": {
            "by_action": data
                .actions
                .iter()
                .map(|(action, count)| serde_json::json!({ "action": action, "decisions": count }))
                .collect::<Vec<_>>(),
            "decisions": data
                .rows
                .iter()
                .map(|row| {
                    serde_json::json!({
                        "id": row.id,
                        "hour_utc": row.hour,
                        "action": row.action,
                        "reason": row.reason,
                        "reason_label": reason_label(&row.reason),
                        "reporters": row.reporters,
                    })
                })
                .collect::<Vec<_>>(),
        },
    });

    serde_json::to_string_pretty(&value).unwrap_or_else(|_| "{}".to_owned())
}

/// Поле CSV: кавычки вокруг, кавычки внутри удвоены.
fn field(text: &str) -> String {
    format!("\"{}\"", text.replace('"', "\"\""))
}

/// Замеры таблицей.
#[must_use]
pub fn speed_csv(data: &Diagnostics) -> String {
    let mut out = String::from(
        "route,platform,stage,samples,per_hour,total_ms,p50_ms,p90_ms,p95_ms,max_ms,mean_ms\n",
    );
    for stage in stages(&data.stages) {
        let _ = writeln!(
            out,
            "{},{},{},{},{},{},{},{},{},{},{}",
            field(stage.route),
            field(stage.platform),
            field(stage.stage),
            stage.samples,
            tenths(stage.per_hour_tenths(data.speed.hours)),
            stage.total_ms,
            stage.p50,
            stage.p90,
            stage.p95,
            stage.max,
            stage.mean
        );
    }
    out
}

/// Журнал модерации таблицей.
#[must_use]
pub fn journal_csv(data: &Diagnostics) -> String {
    let mut out = String::from("id,hour_utc,action,reason,reason_label,reporters\n");
    for row in &data.rows {
        let _ = writeln!(
            out,
            "{},{},{},{},{},{}",
            row.id,
            field(&row.hour),
            field(&row.action),
            field(&row.reason),
            field(&reason_label(&row.reason)),
            row.reporters
        );
    }
    out
}

// ---------------------------------------------------------------------
// Кнопки на страницах

/// Кнопки выгрузки: подпись, значок, адрес. Адрес собирает страница —
/// в нём уже стоит её период, и он уже пригоден для HTML.
#[must_use]
pub fn buttons(items: &[(&str, &str, String)]) -> String {
    let mut html = String::from("<div class=\"d-flex flex-wrap gap-2 mb-3\">");
    for (label, glyph, href) in items {
        let _ = write!(
            html,
            "<a class=\"btn btn-sm btn-outline-secondary\" href=\"{href}\" download>{}{label}</a>",
            crate::icon(glyph)
        );
    }
    html.push_str("</div>");
    html
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn stage(route: &str, name: &str, samples: i64, total_ms: i64, bucket: usize) -> StageSummary {
        let mut buckets = vec![0_i64; gasapp_server_db::perf::BUCKET_COUNT];
        buckets[bucket] = samples;
        StageSummary {
            platform: "ios".to_owned(),
            route: route.to_owned(),
            stage: name.to_owned(),
            samples,
            total_ms,
            max_ms: 7_400,
            buckets,
        }
    }

    fn sample() -> Diagnostics {
        Diagnostics {
            now: "2026-12-09 14:32".to_owned(),
            date: "2026-12-09".to_owned(),
            speed: speed::Filter::parse(Some(24), None),
            journal: JournalFilter::parse(Some(30), None),
            counts: Dashboard {
                accounts: 1_240,
                ..Dashboard::default()
            },
            health: Health {
                version: "16.4".to_owned(),
                uptime: "12 d 3 h".to_owned(),
                ..Health::default()
            },
            stages: vec![
                stage("tor", "net GET /v1/messages/*", 99, 207_900, 9),
                stage("tor", "send series", 12, 36_000, 7),
                stage("direct", "receive fetch", 4, 800, 1),
            ],
            versions: vec!["1.3.3".to_owned()],
            backup_bytes: 0,
            actions: vec![("account_deleted".to_owned(), 4)],
            rows: vec![JournalRow {
                id: 212,
                hour: "2026-12-08 14:00".to_owned(),
                action: "account_deleted".to_owned(),
                reason: "harassment".to_owned(),
                reporters: 3,
            }],
        }
    }

    /// Сводку надо видеть глазами: с `ADMIN_PREVIEW_DIR` она пишется
    /// файлом рядом с предпросмотром страниц (`lib::tests`).
    #[test]
    fn preview_digest() {
        let Ok(dir) = std::env::var("ADMIN_PREVIEW_DIR") else {
            return;
        };
        let data = sample();
        let _ = std::fs::write(format!("{dir}/diagnostics.txt"), digest(&data));
        let _ = std::fs::write(format!("{dir}/diagnostics.json"), json(&data));
        let _ = std::fs::write(format!("{dir}/speed.csv"), speed_csv(&data));
        let _ = std::fs::write(format!("{dir}/journal.csv"), journal_csv(&data));
    }

    #[test]
    fn durations_read_short() {
        assert_eq!(short(420), "420 ms");
        assert_eq!(short(4_250), "4.2 s");
        assert_eq!(short(207_900), "3 m 27 s");
        assert_eq!(short(7_200_000), "2 h 0 m");
    }

    #[test]
    fn the_digest_puts_the_costliest_stage_first() {
        let text = digest(&sample());
        let sink = text
            .split("WHERE THE TIME GOES")
            .nth(1)
            .unwrap()
            .lines()
            .nth(1)
            .unwrap();
        assert!(sink.contains("net GET /v1/messages/*"), "{sink}");
        assert!(sink.contains("4.1/h"), "частота вызовов: {sink}");
        assert!(text.contains("tor ·"), "маршруты отдельно");
        assert!(text.contains("LEGEND"), "подпись к этапам");
        assert!(text.contains("#212"), "решение модерации с номером");
    }

    #[test]
    fn slow_and_heavy_stages_are_flagged() {
        let text = digest(&sample());
        let flags = text.split("FLAGS").nth(1).unwrap();
        assert!(flags.contains("slow   net GET /v1/messages/*"), "{flags}");
        assert!(
            flags.contains("heavy  net GET /v1/messages/* (tor ios) · 85% of all tor time"),
            "{flags}"
        );
    }

    /// Долгий опрос ждёт нарочно: ни «медленным», ни «тяжёлым» он не
    /// назван, и доля прочих этапов считается без него.
    #[test]
    fn a_long_poll_is_not_flagged() {
        let mut data = sample();
        data.stages
            .push(stage("tor", "receive wait", 50, 900_000, 13));
        // Мегабайты и срок фона — не миллисекунды работы.
        data.stages
            .push(stage("tor", "app memory left (mb)", 50, 900_000, 13));
        data.stages
            .push(stage("tor", "app resumed after (ms)", 50, 900_000, 13));
        let text = digest(&data);
        let flags = text.split("WHERE THE TIME GOES").nth(1).unwrap_or_default();
        for idle in ["receive wait", "memory left", "resumed after"] {
            assert!(!flags.contains(idle), "{idle}: {flags}");
        }
        assert!(flags.contains("85% of all tor time"), "{flags}");
    }

    #[test]
    fn json_keeps_the_histogram() {
        let text = json(&sample());
        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(value["schema"], "gasapp-diagnostics/1");
        assert_eq!(value["window"]["speed_hours"], 24);
        let first = &value["speed"]["stages"][0];
        assert_eq!(first["stage"], "net GET /v1/messages/*");
        assert_eq!(first["samples"], 99);
        assert_eq!(first["buckets"][9], 99);
        assert_eq!(value["moderation"]["decisions"][0]["id"], 212);
        assert!(!text.contains("username"), "имён в выгрузке нет");
    }

    #[test]
    fn csv_quotes_the_stage_name() {
        let data = Diagnostics {
            stages: vec![stage("tor", "net GET /v1/\"odd\"", 1, 10, 0)],
            ..sample()
        };
        let csv = speed_csv(&data);
        assert!(csv.lines().next().unwrap().starts_with("route,platform"));
        assert!(csv.contains("\"net GET /v1/\"\"odd\"\"\""), "{csv}");
        let journal = journal_csv(&data);
        assert!(journal.contains("212,\"2026-12-08 14:00\",\"account_deleted\""));
    }
}

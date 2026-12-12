// SPDX-License-Identifier: AGPL-3.0-only

//! Приём сводок замеров скорости приложений (`POST /v1/perf`) —
//! мониторинг, пока скорость доводится (решение владельца, 2026-12-05).
//!
//! Приложение раз в несколько минут присылает накопленное: длительности
//! этапов по маршруту сети (Tor, напрямую, свой прокси). Узел складывает
//! их в почасовые гистограммы (`gasapp_server_db::perf`), админ-центр
//! показывает медиану, 90-й перцентиль и максимум.
//!
//! # 🔐 Что узел узнаёт
//!
//! Без подписи и без устройства: платформа, версия приложения, маршрут и
//! длительности. Имена этапов — словарь API и места в коде; узел
//! принимает только их вид (`validate`), чтобы в поле этапа не уехало
//! что-то ещё. Сводка как есть не хранится — только счётчики часа.
//!
//! # Выключить
//!
//! `GASAPP_PERF_REPORTS=off` в окружении узла: маршрут отвечает `404`, и
//! приложение до перезапуска сводок не шлёт.

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use gasapp_server_db::perf::StageSamples;
use serde::Deserialize;

use crate::routes::{ApiError, AppState};

/// Предел тела сводки.
pub const MAX_BODY_BYTES: usize = 256 * 1024;

/// Этапов в сводке не больше (на маршрут).
const MAX_STAGES: usize = 128;

/// Замеров этапа в сводке не больше (приложение копит до 256).
const MAX_SAMPLES: usize = 256;

/// Длина имени этапа.
const MAX_STAGE_LEN: usize = 96;

/// С чего начинается имя этапа (`gasapp-ffi::perf`).
///
/// `app ` — то, что приложение сообщает о себе, а не о своих этапах:
/// пережило ли прошлый прогон (`app died at …`), память, сокет
/// уведомлений (`gasapp-ffi::health`, `FfiAppEvent`). Единица
/// измерения названа в самом имени: `(ms)`, `(mb)`, `(count)`.
const STAGE_PREFIXES: [&str; 5] = ["net ", "lock ", "send ", "receive ", "app "];

/// Длительность больше часа — сбой часов, а не замер: обрезается.
const MAX_MILLIS: u32 = 3_600_000;

/// Сводка приложения (`gasapp_net::api::PerfReport`).
#[derive(Debug, Deserialize)]
pub struct PerfReport {
    /// Версия формата: 1.
    pub v: u8,
    /// `ios`, `android`, `other`.
    pub platform: String,
    /// Версия приложения.
    pub app: String,
    /// Маршрут → этап → длительности, мс.
    pub routes: BTreeMap<String, BTreeMap<String, Vec<u32>>>,
}

/// Сбор включён (`GASAPP_PERF_REPORTS` не `off`).
fn enabled() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| {
        std::env::var("GASAPP_PERF_REPORTS").map_or(true, |value| value.trim() != "off")
    })
}

/// Принимает сводку и складывает в гистограммы часа.
///
/// # Errors
///
/// [`ApiError::NotFound`] — сбор выключен; [`ApiError::BadRequest`] —
/// сводка не того вида; [`ApiError::Internal`] — сбой базы.
pub async fn receive(
    State(state): State<Arc<AppState>>,
    Json(report): Json<PerfReport>,
) -> Result<StatusCode, ApiError> {
    if !enabled() {
        return Err(ApiError::NotFound);
    }
    let stages = validate(report)?;
    gasapp_server_db::perf::record(&state.pool, &stages).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Проверяет сводку и раскладывает по этапам.
///
/// # Errors
///
/// [`ApiError::BadRequest`] — версия формата, платформа, версия
/// приложения, маршрут или имя этапа не того вида; этапов или замеров
/// больше предела.
pub fn validate(report: PerfReport) -> Result<Vec<StageSamples>, ApiError> {
    if report.v != 1
        || !matches!(report.platform.as_str(), "ios" | "android" | "other")
        || report.app.len() > 16
        || !report.app.chars().all(|c| c.is_ascii_digit() || c == '.')
        || report.routes.len() > 3
    {
        return Err(ApiError::BadRequest);
    }
    let mut out = Vec::new();
    for (route, stages) in report.routes {
        if !matches!(route.as_str(), "direct" | "tor" | "proxy") || stages.len() > MAX_STAGES {
            return Err(ApiError::BadRequest);
        }
        for (stage, mut millis) in stages {
            if !stage_name_ok(&stage) || millis.len() > MAX_SAMPLES {
                return Err(ApiError::BadRequest);
            }
            for value in &mut millis {
                *value = (*value).min(MAX_MILLIS);
            }
            out.push(StageSamples {
                platform: report.platform.clone(),
                app: report.app.clone(),
                route: route.clone(),
                stage,
                millis,
            });
        }
    }
    Ok(out)
}

/// Слова API, которые остаются в пути запроса (`gasapp-ffi::perf::path_template`).
const API_WORDS: [&str; 52] = [
    "v1",
    "accounts",
    "by-id",
    "device-list",
    "email",
    "challenge",
    "code",
    "recover",
    "register",
    "status",
    "attachments",
    "blob",
    "bots",
    "own",
    "channels",
    "feed",
    "media",
    "posts",
    "admins",
    "bans",
    "invites",
    "keys",
    "requests",
    "subscribers",
    "reader",
    "seen",
    "devices",
    "link",
    "linked",
    "discovery",
    "bundle",
    "count",
    "kt",
    "heads",
    "proofs",
    "complete",
    "grant",
    "request",
    "linking",
    "messages",
    "mine",
    "theirs",
    "ack",
    "notify",
    "push",
    "sealed",
    "access",
    "certificate",
    "batch",
    "report-key",
    "report",
    "perf",
];

/// После этих слов в пути — только `*` (имя, адрес канала, поиск).
const NAMED_WORDS: [&str; 3] = ["username", "handle", "search"];

/// Имя этапа того вида, что пишет приложение: `net GET /v1/messages/*`,
/// `lock hold messenger.rs:2004 (background)`, `send queued → sent`.
///
/// 🔐 Путь запроса — только из слов API и `*`, как его сводит приложение:
/// иначе в этап уехало бы имя (`…/username/alice`) или идентификатор.
fn stage_name_ok(stage: &str) -> bool {
    let charset = stage.chars().all(|c| {
        c.is_ascii_alphanumeric()
            || matches!(c, ' ' | '/' | '*' | '(' | ')' | '-' | '.' | ':' | '_' | '→')
    });
    if stage.is_empty()
        || stage.chars().count() > MAX_STAGE_LEN
        || !charset
        || !STAGE_PREFIXES
            .iter()
            .any(|prefix| stage.starts_with(prefix))
    {
        return false;
    }
    match stage.strip_prefix("net ") {
        Some(request) => request_ok(request.strip_suffix(" (failed)").unwrap_or(request)),
        None => true,
    }
}

/// `GET /v1/messages/*`: метод и путь из слов API.
fn request_ok(request: &str) -> bool {
    let Some((method, path)) = request.split_once(' ') else {
        return false;
    };
    if !matches!(method, "GET" | "POST" | "PUT" | "DELETE") || !path.starts_with('/') {
        return false;
    }
    let mut named = false;
    for segment in path.split('/').skip(1) {
        let ok = if named {
            named = false;
            segment == "*"
        } else if NAMED_WORDS.contains(&segment) {
            named = true;
            true
        } else {
            segment == "*" || API_WORDS.contains(&segment)
        };
        if !ok {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(stage: &str) -> PerfReport {
        let mut stages = BTreeMap::new();
        stages.insert(stage.to_owned(), vec![120, 4_000_000]);
        let mut routes = BTreeMap::new();
        routes.insert("tor".to_owned(), stages);
        PerfReport {
            v: 1,
            platform: "ios".to_owned(),
            app: "1.3.3".to_owned(),
            routes,
        }
    }

    #[test]
    fn app_stage_names_pass_and_durations_are_capped() {
        for stage in [
            "net GET /v1/messages/*",
            "net GET /v1/discovery/username/*",
            "net POST /v1/sealed/messages/batch (failed)",
            "lock hold messenger.rs:2004 (background)",
            "send queued → sent",
            "send queue oldest (ms)",
            "receive fetch",
            "app died at messenger.rs:2661 (plain)",
            "app memory left (mb)",
            "app socket lived (ms)",
        ] {
            let stages = validate(report(stage)).expect(stage);
            assert_eq!(stages[0].millis, vec![120, MAX_MILLIS]);
        }
    }

    /// 🔐 В поле этапа не уедет ни имя, ни что-то ещё не того вида.
    #[test]
    fn foreign_stage_names_are_refused() {
        for stage in [
            "net GET /v1/discovery/username/alice@example",
            "net GET /v1/discovery/username/alice",
            "net GET /v1/messages/3f2504e0",
            "net PATCH /v1/messages/*",
            "hello",
            "app died at alice@example.org",
            "net <script>",
            &"net ".repeat(40),
        ] {
            assert!(validate(report(stage)).is_err(), "{stage}");
        }
        let mut wrong = report("receive fetch");
        wrong.app = "1.3.3-beta".to_owned();
        assert!(validate(wrong).is_err());
    }
}

// SPDX-License-Identifier: AGPL-3.0-only

//! Страница «Speed»: замеры скорости приложений (миграция 0034,
//! `gasapp_server_db::perf`) — где провисает, отдельно для Tor, прямого
//! соединения и своего прокси.
//!
//! Медиана и 90-й перцентиль — по почасовой гистограмме: показывается
//! верхняя граница корзины («≤ 500 ms»), максимум и среднее — точные.

use std::fmt::Write as _;

use gasapp_server_db::perf::StageSummary;

use crate::escape;

/// Периоды, которые можно выбрать, часы.
const PERIODS: [(i32, &str); 5] = [
    (1, "1 h"),
    (6, "6 h"),
    (24, "24 h"),
    (168, "7 d"),
    (720, "30 d"),
];

/// Что показать: период и версия приложения (`None` — все).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Filter {
    /// Период, часы.
    pub hours: i32,
    /// Версия приложения.
    pub app: Option<String>,
}

impl Filter {
    /// Из строки запроса; негодное — умолчание (24 часа, все версии).
    #[must_use]
    pub fn parse(hours: Option<i32>, app: Option<&str>) -> Self {
        let hours = hours
            .filter(|hours| PERIODS.iter().any(|(period, _)| period == hours))
            .unwrap_or(24);
        let app = app
            .filter(|app| {
                !app.is_empty()
                    && app.len() <= 16
                    && app.chars().all(|c| c.is_ascii_digit() || c == '.')
            })
            .map(str::to_owned);
        Self { hours, app }
    }
}

/// Адрес страницы или выгрузки с этим периодом и версией.
fn link(page: &str, hours: i32, app: Option<&str>) -> String {
    match app {
        Some(app) => format!("{page}?hours={hours}&amp;app={}", escape(app)),
        None => format!("{page}?hours={hours}"),
    }
}

/// Длительность коротко: `420 ms`, `4.2 s`.
fn millis(value: u32) -> String {
    if value < 1_000 {
        format!("{value} ms")
    } else {
        format!("{}.{} s", value / 1_000, value % 1_000 / 100)
    }
}

/// Единица измерения этапа: она названа в его имени (`gasapp-ffi::perf`).
///
/// В сводке рядом лежат миллисекунды, мегабайты и штуки: `app memory
/// left (mb)` в миллисекундах читался бы как «180 мс памяти».
fn value(stage: &str, number: u32) -> String {
    if stage.ends_with("(mb)") {
        format!("{number} mb")
    } else if stage.ends_with("(count)") {
        number.to_string()
    } else {
        millis(number)
    }
}

/// Измеряет ли этап работу, которая бывает медленной. Нет — у мегабайт и
/// штук; у `receive wait` — узел держит долгий опрос до конверта (до 20 с)
/// нарочно; у срока, что приложение было свёрнуто, и срока прогона, который
/// убила система: это не задержки.
///
/// 🔴 Без этого выгрузка за неделю 2026-12-29 назвала медленным «app memory
/// left (mb) · p90 3.3 s» — 3347 мегабайт.
pub(crate) fn is_work(stage: &str) -> bool {
    !(stage.ends_with("(mb)")
        || stage.ends_with("(count)")
        || stage == "receive wait"
        || stage == "app resumed after (ms)"
        || stage == "app socket lived (ms)"
        || stage.starts_with("app died at "))
}

/// Тон по 90-му перцентилю: медленно — жёлтым, очень — красным. Не работу
/// ([`is_work`]) красить нечего.
fn tone(stage: &str, p90: u32) -> &'static str {
    if !is_work(stage) {
        ""
    } else if p90 >= 3_000 {
        "text-danger"
    } else if p90 >= 1_000 {
        "text-warning"
    } else {
        ""
    }
}

/// Карточка «здоровье приложения»: что приложение сообщает о себе, а не
/// о своих этапах (`app …`).
///
/// 🔴 Главное здесь — `app died at <место>`: приложение, снятое системой
/// (сторож главного потока или нехватка памяти), в замерах этапов не
/// оставляет ничего — незакончившийся этап не записывается. Строка
/// называет место в коде, на котором его сняли, и сколько оно прожило.
fn health(rows: &[StageSummary]) -> String {
    let mut app: Vec<(&StageSummary, u32)> = rows
        .iter()
        .filter(|row| row.stage.starts_with("app "))
        .map(|row| (row, row.percentile(50)))
        .collect();
    if app.is_empty() {
        return String::new();
    }
    // Сначала смерти, потом по частоте: что чаще, то и болит.
    app.sort_by(|a, b| {
        let died = |row: &StageSummary| row.stage.starts_with("app died");
        died(b.0)
            .cmp(&died(a.0))
            .then_with(|| b.0.samples.cmp(&a.0.samples))
            .then_with(|| a.0.stage.cmp(&b.0.stage))
    });
    let mut html = String::from(
        "<div class=\"card mb-4\"><div class=\"card-header\"><h3 class=\"card-title\">App health</h3>\
         <span class=\"ms-auto text-secondary small\">what the app says about itself</span></div>\
         <div class=\"table-responsive\"><table class=\"table table-vcenter card-table\"><thead><tr>\
         <th>Event</th><th>Platform</th><th>Route</th><th class=\"text-end\">Count</th>\
         <th class=\"text-end\">Median</th><th class=\"text-end\">Max</th></tr></thead><tbody>",
    );
    for (row, p50) in app {
        let died = row.stage.starts_with("app died");
        let _ = write!(
            html,
            "<tr><td><code class=\"{}\">{}</code></td><td>{}</td><td>{}</td>\
             <td class=\"text-end num {}\">{}</td><td class=\"text-end num\">{}</td>\
             <td class=\"text-end num\">{}</td></tr>",
            if died { "text-danger" } else { "" },
            escape(&row.stage),
            escape(&row.platform),
            escape(&row.route),
            if died { "text-danger" } else { "" },
            row.samples,
            value(&row.stage, p50),
            value(&row.stage, u32::try_from(row.max_ms).unwrap_or(0)),
        );
    }
    html.push_str("</tbody></table></div></div>");
    html
}

/// Карточка «Problems» — поломки, найденные по замерам и состоянию
/// сервера сами ([`crate::problems`]), первой на странице. Нет поломок —
/// нет карточки.
fn problems(rows: &[StageSummary], backup_bytes: i64) -> String {
    let found = crate::problems::all(rows, backup_bytes);
    if found.is_empty() {
        return String::new();
    }
    let mut html = String::from(
        "<div class=\"card mb-4 border-danger\"><div class=\"card-header\">\
         <h3 class=\"card-title text-danger\">Problems</h3>\
         <span class=\"ms-auto text-secondary small\">found in the measurements of all users and on the server</span></div>\
         <div class=\"list-group list-group-flush\">",
    );
    for problem in found {
        let _ = write!(
            html,
            "<div class=\"list-group-item\"><div><strong>{}</strong> \
             <span class=\"text-secondary\">· {} · {}</span></div>\
             <div class=\"text-secondary small\">{}</div></div>",
            escape(&problem.title),
            escape(&problem.platform),
            escape(&problem.route),
            escape(&problem.detail),
        );
    }
    html.push_str("</div></div>");
    html
}

/// Страница целиком.
#[must_use]
// Полосы фильтров, кнопки и таблицы: одна разметка.
#[allow(clippy::too_many_lines)]
pub fn html(
    rows: &[StageSummary],
    versions: &[String],
    filter: &Filter,
    backup_bytes: i64,
) -> String {
    let mut html = String::from("<div class=\"d-flex flex-wrap gap-2 mb-3\">");
    for (hours, label) in PERIODS {
        let active = if hours == filter.hours {
            " btn-primary"
        } else {
            " btn-outline-secondary"
        };
        let _ = write!(
            html,
            "<a class=\"btn btn-sm{active}\" href=\"{}\">{label}</a>",
            link("/speed", hours, filter.app.as_deref())
        );
    }
    html.push_str("<span class=\"mx-2\"></span>");
    let all = if filter.app.is_none() {
        " btn-primary"
    } else {
        " btn-outline-secondary"
    };
    let _ = write!(
        html,
        "<a class=\"btn btn-sm{all}\" href=\"{}\">All versions</a>",
        link("/speed", filter.hours, None)
    );
    for version in versions {
        let active = if filter.app.as_deref() == Some(version.as_str()) {
            " btn-primary"
        } else {
            " btn-outline-secondary"
        };
        let _ = write!(
            html,
            "<a class=\"btn btn-sm{active}\" href=\"{}\">{}</a>",
            link("/speed", filter.hours, Some(version)),
            escape(version)
        );
    }
    html.push_str("</div>");

    let app = filter.app.as_deref();
    html.push_str(&crate::export::buttons(&[
        (
            "diagnostics.txt",
            "download",
            link("/export/diagnostics.txt", filter.hours, app),
        ),
        (
            "speed.csv",
            "download",
            link("/export/speed.csv", filter.hours, app),
        ),
        (
            "diagnostics.json",
            "download",
            link("/export/diagnostics.json", filter.hours, app),
        ),
    ]));

    // Состояние сервера — и без замеров.
    html.push_str(&problems(rows, backup_bytes));

    if rows.is_empty() {
        html.push_str(
            "<div class=\"card\"><div class=\"card-body text-secondary\">No measurements in this period yet. \
             Apps send a summary every 10 minutes and when they go to the background.</div></div>",
        );
        return html;
    }

    html.push_str(&health(rows));

    for (route, title) in [("tor", "Tor"), ("direct", "Direct"), ("proxy", "Own proxy")] {
        let mut stages: Vec<(&StageSummary, u32, u32)> = rows
            .iter()
            .filter(|row| row.route == route && !row.stage.starts_with("app "))
            .map(|row| (row, row.percentile(50), row.percentile(90)))
            .collect();
        if stages.is_empty() {
            continue;
        }
        stages.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.stage.cmp(&b.0.stage)));
        let samples: i64 = stages.iter().map(|(row, _, _)| row.samples).sum();
        let _ = write!(
            html,
            "<div class=\"card mb-4\"><div class=\"card-header\"><h3 class=\"card-title\">{title}</h3>\
             <span class=\"ms-auto text-secondary small\">{samples} measurements</span></div>\
             <div class=\"table-responsive\"><table class=\"table table-vcenter card-table\"><thead><tr>\
             <th>Stage</th><th>Platform</th><th class=\"text-end\">Count</th><th class=\"text-end\">Median</th>\
             <th class=\"text-end\">p90</th><th class=\"text-end\">Max</th><th class=\"text-end\">Mean</th>\
             </tr></thead><tbody>"
        );
        for (row, p50, p90) in stages {
            let _ = write!(
                html,
                "<tr><td><code>{}</code></td><td>{}</td><td class=\"text-end num\">{}</td>\
                 <td class=\"text-end num\">≤ {}</td><td class=\"text-end num {}\">≤ {}</td>\
                 <td class=\"text-end num\">{}</td><td class=\"text-end num\">{}</td></tr>",
                escape(&row.stage),
                escape(&row.platform),
                row.samples,
                value(&row.stage, p50),
                tone(&row.stage, p90),
                value(&row.stage, p90),
                value(&row.stage, u32::try_from(row.max_ms).unwrap_or(0)),
                value(&row.stage, row.mean()),
            );
        }
        html.push_str("</tbody></table></div></div>");
    }
    html.push_str(
        "<p class=\"text-secondary small\">What to look at first: <code>send queued → sent</code> (from tapping Send \
         to the server accepting it), <code>receive fetch</code>, and <code>lock wait (send)</code> — a message \
         waiting for other work inside the app. <code>net …</code> rows are single requests by API path. \
         In the App health card: <code>app died at …</code> means the system killed the app at that place in the \
         code (main-thread watchdog or out of memory) — the median is how long that run lived; \
         <code>app memory left (mb)</code> near zero points at memory, a long <code>lock hold</code> at the \
         same place points at the watchdog. <code>send queue depth (count)</code> and \
         <code>send queue oldest (ms)</code> show a stuck outbox even when nothing finishes. \
         Summaries carry no account, device or address; rows are kept for 60 days.</p>",
    );
    html
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_filter_falls_back_to_safe_values() {
        assert_eq!(
            Filter::parse(Some(5), Some("<x>")),
            Filter {
                hours: 24,
                app: None
            }
        );
        assert_eq!(
            Filter::parse(Some(168), Some("1.3.3")),
            Filter {
                hours: 168,
                app: Some("1.3.3".to_owned())
            }
        );
    }

    #[test]
    fn durations_read_short() {
        assert_eq!(millis(420), "420 ms");
        assert_eq!(millis(4_250), "4.2 s");
    }

    /// Единица берётся из имени этапа, и порог «медленно» к мегабайтам
    /// и штукам не применяется.
    #[test]
    fn units_follow_the_stage_name() {
        assert_eq!(value("receive fetch", 4_250), "4.2 s");
        assert_eq!(value("app memory left (mb)", 180), "180 mb");
        assert_eq!(value("send queue depth (count)", 7), "7");
        assert_eq!(tone("receive fetch", 4_000), "text-danger");
        assert_eq!(
            tone("receive wait", 20_000),
            "",
            "долгий опрос ждёт нарочно"
        );
        assert_eq!(tone("app memory left (mb)", 4_000), "");
        assert_eq!(tone("app resumed after (ms)", 400_000), "");
        assert_eq!(tone("app caught up after (ms)", 4_000), "text-danger");
    }

    /// Смерти — в своей карточке, первой строкой и красным; в таблицах
    /// маршрутов их нет.
    #[test]
    fn deaths_lead_the_app_health_card() {
        let mut buckets = vec![0_i64; gasapp_server_db::perf::BUCKET_COUNT];
        buckets[8] = 1;
        let row = |stage: &str, samples: i64| StageSummary {
            platform: "ios".to_owned(),
            route: "tor".to_owned(),
            stage: stage.to_owned(),
            samples,
            total_ms: 1_000,
            max_ms: 42_000,
            buckets: buckets.clone(),
        };
        let html = html(
            &[
                row("app memory left (mb)", 50),
                row("app died at messenger.rs:7 (plain)", 3),
                row("receive fetch", 9),
            ],
            &[],
            &Filter::parse(None, None),
            0,
        );
        assert!(html.contains(">App health<"));
        let died = html.find("app died at").expect("смерть");
        let memory = html.find("app memory left").expect("память");
        assert!(died < memory, "смерти — выше");
        let routes = html.find(">Tor<").expect("маршрут");
        assert!(died < routes, "карточка здоровья — выше таблиц маршрутов");
        // Смерть — и в карточке поломок, первой на странице.
        let problems = html.find(">Problems<").expect("поломки");
        assert!(problems < html.find(">App health<").expect("здоровье"));
        // В таблице маршрута остались только этапы: место смерти
        // встречается в карточке поломок и в карточке здоровья — и всё.
        assert_eq!(html.matches("messenger.rs:7").count(), 2);
    }

    #[test]
    fn stages_are_escaped_and_grouped_by_route() {
        let mut buckets = vec![0_i64; gasapp_server_db::perf::BUCKET_COUNT];
        buckets[8] = 3;
        let row = |route: &str, stage: &str| StageSummary {
            platform: "ios".to_owned(),
            route: route.to_owned(),
            stage: stage.to_owned(),
            samples: 3,
            total_ms: 12_000,
            max_ms: 4_100,
            buckets: buckets.clone(),
        };
        let html = html(
            &[row("tor", "send queued → sent"), row("direct", "net <b>")],
            &["1.3.3".to_owned()],
            &Filter::parse(None, None),
            0,
        );
        assert!(html.contains(">Tor<") && html.contains(">Direct<"));
        assert!(html.contains("text-danger"), "4 с — красным");
        assert!(!html.contains("<b>"));
    }

    #[test]
    fn backup_storage_is_shown_without_measurements() {
        let used = gasapp_server_db::backups::NEW_SLOTS_UP_TO;
        let html = html(&[], &[], &Filter::parse(None, None), used);
        let problems = html.find(">Problems<").expect("поломки");
        let empty = html.find("No measurements").expect("пусто");
        assert!(problems < empty, "место для копий — и без замеров");
        assert!(html.contains("full for new backups"));
        let calm = super::html(&[], &[], &Filter::parse(None, None), 0);
        assert!(!calm.contains(">Problems<"), "мало занято — карточки нет");
    }
}

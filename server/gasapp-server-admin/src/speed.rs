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

/// Тон по 90-му перцентилю: медленно — жёлтым, очень — красным.
const fn tone(p90: u32) -> &'static str {
    if p90 >= 3_000 {
        "text-danger"
    } else if p90 >= 1_000 {
        "text-warning"
    } else {
        ""
    }
}

/// Страница целиком.
#[must_use]
// Полосы фильтров, кнопки и таблицы: одна разметка.
#[allow(clippy::too_many_lines)]
pub fn html(rows: &[StageSummary], versions: &[String], filter: &Filter) -> String {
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

    if rows.is_empty() {
        html.push_str(
            "<div class=\"card\"><div class=\"card-body text-secondary\">No measurements in this period yet. \
             Apps send a summary every 10 minutes and when they go to the background.</div></div>",
        );
        return html;
    }

    for (route, title) in [("tor", "Tor"), ("direct", "Direct"), ("proxy", "Own proxy")] {
        let mut stages: Vec<(&StageSummary, u32, u32)> = rows
            .iter()
            .filter(|row| row.route == route)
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
                millis(p50),
                tone(p90),
                millis(p90),
                millis(u32::try_from(row.max_ms).unwrap_or(0)),
                millis(row.mean()),
            );
        }
        html.push_str("</tbody></table></div></div>");
    }
    html.push_str(
        "<p class=\"text-secondary small\">What to look at first: <code>send queued → sent</code> (from tapping Send \
         to the server accepting it), <code>receive fetch</code>, and <code>lock wait (send)</code> — a message \
         waiting for other work inside the app. <code>net …</code> rows are single requests by API path. \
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
        );
        assert!(html.contains(">Tor<") && html.contains(">Direct<"));
        assert!(html.contains("text-danger"), "4 с — красным");
        assert!(!html.contains("<b>"));
    }
}

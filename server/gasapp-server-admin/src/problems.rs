// SPDX-License-Identifier: AGPL-3.0-only

//! Поломки, которые видны по замерам сами — словами, над таблицами
//! страницы «Speed» и в выгрузке диагностики.
//!
//! 🔴 Зачем: 2026-12-15 запросы разговора на iOS отвергал сам телефон
//! (ATS не пускал поддомены моста Tor) — отказ за 0 мс и ни одного
//! удачного, — а сокет уведомлений через Tor не открылся ни разу. Всё это
//! было в выгрузке, но найти можно было, только читая её строка за
//! строкой. Здесь те же признаки проверяются сами, на всех пользователях
//! сразу: никого не нужно просить прислать файл.

use gasapp_server_db::perf::StageSummary;

/// Сколько отказов нужно, чтобы назвать запрос сломанным, а не случайным.
const MIN_FAILURES: i64 = 3;
/// «До сети»: 90% отказов быстрее этого, мс. Круг даже напрямую — десятки
/// миллисекунд, через Tor — сотни: быстрее отказывает только сам телефон.
const BEFORE_NETWORK_MS: u32 = 100;
/// Сколько приёмов на маршруте без единого открытого сокета — «сокет не
/// открывается», а не «ещё не успел».
const MIN_RECEIVES: i64 = 5;
/// Отправка ждёт долго: 90-й перцентиль от «отправить» до «принято».
const SLOW_SEND_MS: u32 = 3_000;
/// Сколько отправок нужно, чтобы судить об их скорости.
const MIN_SENDS: i64 = 5;
/// Сообщение долго идёт до телефона собеседника: медиана от сервера до
/// телефона, мс. Половина и должна быть быстрой: пуш доходит за секунду-две,
/// а хвост — выключенные телефоны и энергосбережение.
const SLOW_REACH_MS: u32 = 5_000;
/// Сколько дошедших нужно, чтобы судить о них.
const MIN_REACHED: i64 = 10;
/// Tor подключается долго: медиана от запуска до готовности, мс. Всё это
/// время человек видит «Подключение к Tor…», и новое не приходит.
const SLOW_TOR_MS: u32 = 15_000;
/// Сколько подключений нужно, чтобы судить о них.
const MIN_TOR_STARTS: i64 = 3;
/// Новое при входе ждёт долго: медиана от возврата на экран (PIN, снова
/// на экране) до забранной очереди, мс. Всё это время список чатов —
/// прежний: «захожу — и долго не обновляется».
const SLOW_CATCH_UP_MS: u32 = 5_000;
/// Сколько возвратов нужно, чтобы судить о них.
const MIN_CATCH_UPS: i64 = 5;
/// Сколько открытий потока через Tor (из запаса и с нуля) нужно, чтобы
/// судить о запасе прогретых цепочек.
const MIN_OPENS: i64 = 20;
/// Запас пуст слишком часто: такая доля открытий строила цепочку с нуля, %.
const DRY_SHARE_PERCENT: i64 = 25;
/// Место для резервных копий на сервере: с такой доли потолка — карточка, %.
const BACKUP_WARN_PERCENT: i64 = 60;

/// Вид поломки.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Запрос отвергается до сети.
    BeforeNetwork,
    /// Сокет уведомлений не открывается.
    NoSocket,
    /// Отправка ждёт долго.
    SlowSend,
    /// Сообщение долго идёт до телефона собеседника.
    SlowReach,
    /// Tor подключается долго.
    SlowTor,
    /// Новое при входе в приложение появляется долго.
    SlowCatchUp,
    /// Запаса прогретых цепочек Tor не хватает.
    WarmPoolDry,
    /// Место для резервных копий на сервере заканчивается.
    BackupStorage,
    /// Система снимает приложение.
    Killed,
}

/// Одна поломка: что, где и чем подтверждено.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    /// Вид.
    pub kind: Kind,
    /// `ios`, `android`.
    pub platform: String,
    /// `tor`, `direct`, `proxy`.
    pub route: String,
    /// Что сломано — одной строкой.
    pub title: String,
    /// Чем подтверждено и что это обычно значит.
    pub detail: String,
}

/// Всё, что показывает карточка: состояние сервера (место для копий,
/// `backup_bytes` — [`gasapp_server_db::backups::total_bytes`]) — первым,
/// затем поломки по замерам ([`find`]).
#[must_use]
pub fn all(rows: &[StageSummary], backup_bytes: i64) -> Vec<Problem> {
    let mut found: Vec<Problem> = backup_storage(backup_bytes).into_iter().collect();
    found.extend(find(rows));
    found
}

/// Поломки по сводке этапов (версии вместе либо одна версия).
#[must_use]
pub fn find(rows: &[StageSummary]) -> Vec<Problem> {
    let mut found = before_network(rows);
    found.extend(no_socket(rows));
    found.extend(slow_sends(rows));
    found.extend(slow_reach(rows));
    found.extend(slow_tor(rows));
    found.extend(slow_catch_up(rows));
    found.extend(warm_pool_dry(rows));
    found.extend(deaths(rows));
    found
}

/// Сколько замеров у этапа на этой платформе и маршруте.
fn samples(rows: &[StageSummary], platform: &str, route: &str, stage: &str) -> i64 {
    rows.iter()
        .filter(|row| row.platform == platform && row.route == route && row.stage == stage)
        .map(|row| row.samples)
        .sum()
}

/// Отказ до сети: быстрые отказы, а удачных меньше, чем отказов.
fn before_network(rows: &[StageSummary]) -> Vec<Problem> {
    let mut found = Vec::new();
    for row in rows {
        let Some(request) = row.stage.strip_suffix(" (failed)") else {
            continue;
        };
        let Some(call) = request.strip_prefix("net ") else {
            continue;
        };
        if row.samples < MIN_FAILURES || row.percentile(90) > BEFORE_NETWORK_MS {
            continue;
        }
        let succeeded = samples(rows, &row.platform, &row.route, request);
        if succeeded >= row.samples {
            continue;
        }
        found.push(Problem {
            kind: Kind::BeforeNetwork,
            platform: row.platform.clone(),
            route: row.route.clone(),
            title: format!("{call} fails before reaching the network"),
            detail: format!(
                "{} of {} calls failed in under {BEFORE_NETWORK_MS} ms ({succeeded} succeeded). \
                 A failure this fast never left the phone: the platform refused the request \
                 itself (security policy, closed route) — not the server and not Tor.",
                row.samples,
                row.samples.saturating_add(succeeded),
            ),
        });
    }
    found
}

/// Сокет уведомлений не открывается: приём идёт, а открытий нет.
fn no_socket(rows: &[StageSummary]) -> Vec<Problem> {
    let mut pairs: Vec<(&str, &str)> = rows
        .iter()
        .map(|row| (row.platform.as_str(), row.route.as_str()))
        .collect();
    pairs.sort_unstable();
    pairs.dedup();
    let mut found = Vec::new();
    for (platform, route) in pairs {
        let receives = samples(rows, platform, route, "receive fetch").saturating_add(samples(
            rows,
            platform,
            route,
            "receive wait",
        ));
        if receives < MIN_RECEIVES || samples(rows, platform, route, "app socket opened (ms)") > 0 {
            continue;
        }
        let reason = rows
            .iter()
            .filter(|row| {
                row.platform == platform
                    && row.route == route
                    && row.stage.starts_with("app socket failed ")
            })
            .max_by_key(|row| row.samples)
            .map_or_else(
                || {
                    "no refusal reason reported (app builds before 2026-12-15 do not send it)"
                        .to_owned()
                },
                |row| {
                    format!(
                        "most common refusal: {} (×{})",
                        row.stage.trim_start_matches("app socket failed "),
                        row.samples
                    )
                },
            );
        found.push(Problem {
            kind: Kind::NoSocket,
            platform: platform.to_owned(),
            route: route.to_owned(),
            title: "notification socket never opens".to_owned(),
            detail: format!(
                "{receives} receives and not one socket opened; {reason}. Without the socket new \
                 messages wait for the next poll or a long poll (receive wait)."
            ),
        });
    }
    found
}

/// Сообщение долго идёт с сервера до телефона собеседника.
fn slow_reach(rows: &[StageSummary]) -> Vec<Problem> {
    rows.iter()
        .filter(|row| row.stage == "send sent → on their phone" && row.samples >= MIN_REACHED)
        .filter_map(|row| {
            let p50 = row.percentile(50);
            (p50 >= SLOW_REACH_MS).then(|| Problem {
                kind: Kind::SlowReach,
                platform: row.platform.clone(),
                route: row.route.clone(),
                title: "messages take long to reach the other phone".to_owned(),
                detail: format!(
                    "from the server to the recipient's phone: p50 ≤ {p50} ms over {} messages. \
                     Check that gasapp-push is running; a phone in Low Power Mode or with the app \
                     swiped away is not woken by iOS and takes messages only when opened.",
                    row.samples
                ),
            })
        })
        .collect()
}

/// Отправка ждёт долго: от «отправить» до «принято».
fn slow_sends(rows: &[StageSummary]) -> Vec<Problem> {
    rows.iter()
        .filter(|row| row.stage == "send queued → sent" && row.samples >= MIN_SENDS)
        .filter_map(|row| {
            let p90 = row.percentile(90);
            (p90 >= SLOW_SEND_MS).then(|| Problem {
                kind: Kind::SlowSend,
                platform: row.platform.clone(),
                route: row.route.clone(),
                title: "messages take long to send".to_owned(),
                detail: format!(
                    "from tapping Send to the server accepting it: p90 ≤ {p90} ms over {} messages.",
                    row.samples
                ),
            })
        })
        .collect()
}

/// Tor подключается долго (`app tor ready …`, приложения с 2026-12-15).
fn slow_tor(rows: &[StageSummary]) -> Vec<Problem> {
    rows.iter()
        .filter(|row| row.stage.starts_with("app tor ready") && row.samples >= MIN_TOR_STARTS)
        .filter_map(|row| {
            let p50 = row.percentile(50);
            let via = if row.stage.contains("bridges") {
                " via bridges"
            } else {
                ""
            };
            (p50 >= SLOW_TOR_MS).then(|| Problem {
                kind: Kind::SlowTor,
                platform: row.platform.clone(),
                route: row.route.clone(),
                title: format!("Tor takes long to connect{via}"),
                detail: format!(
                    "median ≤ {p50} ms from start to ready over {} starts: until then the app \
                     shows «Connecting to Tor…» and nothing arrives.",
                    row.samples
                ),
            })
        })
        .collect()
}

/// Новое при входе появляется долго (`app caught up after`, приложения с
/// 2026-12-15).
fn slow_catch_up(rows: &[StageSummary]) -> Vec<Problem> {
    rows.iter()
        .filter(|row| row.stage == "app caught up after (ms)" && row.samples >= MIN_CATCH_UPS)
        .filter_map(|row| {
            let p50 = row.percentile(50);
            (p50 >= SLOW_CATCH_UP_MS).then(|| Problem {
                kind: Kind::SlowCatchUp,
                platform: row.platform.clone(),
                route: row.route.clone(),
                title: "new messages take long to appear on return".to_owned(),
                detail: format!(
                    "median ≤ {p50} ms from returning to the app (PIN, back on screen) to the \
                     fetched queue over {} returns: the chat list stays stale that long. \
                     Compare «app tor ready» and «receive …» on the same route.",
                    row.samples
                ),
            })
        })
        .collect()
}

/// Запаса прогретых цепочек Tor не хватает (`app tor open …`, приложения
/// с 2026-12-16): заметная доля соединений строит цепочку с нуля.
///
/// 🔴 Зачем: размер запаса (`WARM_POOL` в `crates/gasapp-tor/src/lib.rs`)
/// подбирался на глаз. Каждая лишняя цепочка — батарея телефона и цепочка
/// встречи, которую строит onion-сервис сервера; поднимать — только когда
/// здесь видно, что не хватает.
fn warm_pool_dry(rows: &[StageSummary]) -> Vec<Problem> {
    const COLD: &str = "app tor open cold (ms)";
    let mut pairs: Vec<(&str, &str)> = rows
        .iter()
        .filter(|row| row.stage == COLD)
        .map(|row| (row.platform.as_str(), row.route.as_str()))
        .collect();
    pairs.sort_unstable();
    pairs.dedup();
    let mut found = Vec::new();
    for (platform, route) in pairs {
        let cold = samples(rows, platform, route, COLD);
        let pooled = samples(rows, platform, route, "app tor open hot (ms)")
            .saturating_add(samples(rows, platform, route, "app tor open warm (ms)"));
        let total = cold.saturating_add(pooled);
        if total < MIN_OPENS || cold.saturating_mul(100) < total.saturating_mul(DRY_SHARE_PERCENT) {
            continue;
        }
        let p50 = rows
            .iter()
            .filter(|row| row.platform == platform && row.route == route && row.stage == COLD)
            .max_by_key(|row| row.samples)
            .map_or(0, |row| row.percentile(50));
        found.push(Problem {
            kind: Kind::WarmPoolDry,
            platform: platform.to_owned(),
            route: route.to_owned(),
            title: "Tor warm pool runs dry".to_owned(),
            detail: format!(
                "{cold} of {total} connections found no pre-built circuit and built one from \
                 scratch (median ≤ {p50} ms). Raise WARM_POOL in crates/gasapp-tor/src/lib.rs."
            ),
        });
    }
    found
}

/// Место для резервных копий на сервере заканчивается.
///
/// 🔴 Зачем: загрузка копий анонимна, и забить место мусором может кто
/// угодно. Новые копии сервер принимает лишь до трёх четвертей потолка
/// (`NEW_SLOTS_UP_TO`), дальше — только те, что уже лежат; карточка
/// говорит об этом заранее, с [`BACKUP_WARN_PERCENT`].
fn backup_storage(used: i64) -> Option<Problem> {
    use gasapp_server_db::backups::{NEW_SLOTS_UP_TO, TOTAL_BACKUP_BYTES};

    let percent = used
        .saturating_mul(100)
        .checked_div(TOTAL_BACKUP_BYTES)
        .unwrap_or(0);
    if percent < BACKUP_WARN_PERCENT {
        return None;
    }
    let title = if used >= NEW_SLOTS_UP_TO {
        "Backup storage is full for new backups"
    } else {
        "Backup storage is filling up"
    };
    Some(Problem {
        kind: Kind::BackupStorage,
        platform: "server".to_owned(),
        route: "backups".to_owned(),
        title: title.to_owned(),
        detail: format!(
            "{} of {} used ({percent}%). Above {} the server refuses new backups; \
             backups already stored keep updating. A sudden jump means junk uploads.",
            crate::bytes(used),
            crate::bytes(TOTAL_BACKUP_BYTES),
            crate::bytes(NEW_SLOTS_UP_TO),
        ),
    })
}

/// Система снимает приложение (`app died at …`).
fn deaths(rows: &[StageSummary]) -> Vec<Problem> {
    rows.iter()
        .filter(|row| row.stage.starts_with("app died at "))
        .map(|row| Problem {
            kind: Kind::Killed,
            platform: row.platform.clone(),
            route: row.route.clone(),
            title: format!(
                "app killed {} time{}",
                row.samples,
                if row.samples == 1 { "" } else { "s" }
            ),
            detail: format!(
                "last held: {} — the run lived {} ms (median).",
                row.stage.trim_start_matches("app died at "),
                row.percentile(50)
            ),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(platform: &str, route: &str, stage: &str, samples: i64, bucket: usize) -> StageSummary {
        let mut buckets = vec![0_i64; gasapp_server_db::perf::BUCKET_COUNT];
        buckets[bucket] = samples;
        StageSummary {
            platform: platform.to_owned(),
            route: route.to_owned(),
            stage: stage.to_owned(),
            samples,
            total_ms: 0,
            max_ms: 60_000,
            buckets,
        }
    }

    /// Ровно то, что было 2026-12-15: отказы за 0 мс без удачных — это
    /// поломка в телефоне; отказы за секунды при удачных — сеть, не она.
    #[test]
    fn instant_failures_without_successes_are_named() {
        let rows = [
            row("ios", "tor", "net POST /v1/sealed/messages (failed)", 9, 0),
            row("ios", "tor", "net GET /v1/messages/* (failed)", 4, 8),
            row("ios", "tor", "net GET /v1/messages/*", 40, 3),
            row(
                "ios",
                "tor",
                "net GET /v1/discovery/username/* (failed)",
                5,
                0,
            ),
            row("ios", "tor", "net GET /v1/discovery/username/*", 30, 2),
        ];
        let found = find(&rows);
        let titles: Vec<&str> = found.iter().map(|p| p.title.as_str()).collect();
        assert_eq!(
            titles,
            ["POST /v1/sealed/messages fails before reaching the network"],
            "медленный отказ и отказ при многих удачных — не поломка"
        );
        assert!(found[0].detail.contains("9 of 9 calls"));
    }

    /// Приём есть, открытий сокета нет — названо, с самой частой причиной.
    #[test]
    fn a_socket_that_never_opens_is_named_with_its_reason() {
        let rows = [
            row("ios", "tor", "receive fetch", 27, 3),
            row("ios", "tor", "app socket failed url -1003", 12, 0),
            row("ios", "tor", "app socket failed url -1001", 2, 9),
            row("android", "tor", "receive fetch", 30, 3),
            row("android", "tor", "app socket opened (ms)", 4, 5),
        ];
        let found = find(&rows);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].kind, Kind::NoSocket);
        assert_eq!(found[0].platform, "ios");
        assert!(
            found[0].detail.contains("url -1003 (×12)"),
            "{}",
            found[0].detail
        );
    }

    #[test]
    fn slow_sends_and_deaths_are_named() {
        let rows = [
            row("ios", "tor", "send queued → sent", 10, 9),
            row("ios", "tor", "app died at messenger.rs:7 (plain)", 2, 12),
        ];
        let kinds: Vec<Kind> = find(&rows).iter().map(|p| p.kind).collect();
        assert_eq!(kinds, [Kind::SlowSend, Kind::Killed]);
    }

    /// Долгое «новое при входе» названо; быстрое и редкое — нет.
    #[test]
    fn a_long_way_to_the_phone_is_named() {
        let rows = [
            row("ios", "tor", "send sent → on their phone", 12, 11),
            row("ios", "direct", "send sent → on their phone", 40, 4),
            row("android", "tor", "send sent → on their phone", 3, 13),
        ];
        let found = find(&rows);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].kind, Kind::SlowReach);
        assert_eq!((&*found[0].platform, &*found[0].route), ("ios", "tor"));
    }

    #[test]
    fn slow_catch_up_is_named() {
        let rows = [
            row("ios", "tor", "app caught up after (ms)", 6, 11),
            row("android", "tor", "app caught up after (ms)", 8, 4),
            row("ios", "direct", "app caught up after (ms)", 2, 13),
        ];
        let found = find(&rows);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].kind, Kind::SlowCatchUp);
        assert_eq!(found[0].platform, "ios");
        assert!(found[0].detail.contains("10000 ms"), "{}", found[0].detail);
    }

    /// Место для копий: до 60 % — молчит, дальше — карточка, с трёх
    /// четвертей — «новые не принимаются»; и она первая в списке.
    #[test]
    fn backup_storage_is_named_before_it_runs_out() {
        use gasapp_server_db::backups::{NEW_SLOTS_UP_TO, TOTAL_BACKUP_BYTES};

        let half = TOTAL_BACKUP_BYTES / 2;
        assert!(all(&[], half).is_empty());

        // 5/8 от 32 ГБ — ровно 20 ГБ, без остатка от деления.
        let filling = all(&[], TOTAL_BACKUP_BYTES / 8 * 5);
        assert_eq!(filling.len(), 1);
        assert_eq!(filling[0].kind, Kind::BackupStorage);
        assert_eq!(filling[0].title, "Backup storage is filling up");
        let detail = &filling[0].detail;
        assert!(
            detail.starts_with("20.0 GB of 32.0 GB used (62%)"),
            "{detail}"
        );

        let rows = [row("ios", "tor", "app died at receive", 3, 0)];
        let full = all(&rows, NEW_SLOTS_UP_TO);
        assert_eq!(full[0].title, "Backup storage is full for new backups");
        assert_eq!(full.len(), 2, "и поломки по замерам — следом");
    }

    /// Пустой запас назван; полный и редкий — нет.
    #[test]
    fn a_dry_warm_pool_is_named() {
        let rows = [
            row("ios", "tor", "app tor open cold (ms)", 9, 9),
            row("ios", "tor", "app tor open warm (ms)", 15, 2),
            row("ios", "tor", "app tor open hot (ms)", 6, 0),
            row("android", "tor", "app tor open cold (ms)", 2, 9),
            row("android", "tor", "app tor open warm (ms)", 40, 2),
            row("ios", "direct", "app tor open cold (ms)", 5, 9),
        ];
        let found = find(&rows);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].kind, Kind::WarmPoolDry);
        assert_eq!(found[0].platform, "ios");
        assert!(found[0].detail.contains("9 of 30"), "{}", found[0].detail);
    }

    /// Медленное подключение Tor названо; быстрое и редкое — нет.
    #[test]
    fn slow_tor_is_named() {
        let rows = [
            row("ios", "tor", "app tor ready via bridges (ms)", 4, 13),
            row("ios", "tor", "app tor ready (ms)", 9, 7),
            row("android", "tor", "app tor ready (ms)", 2, 14),
        ];
        let found = find(&rows);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].kind, Kind::SlowTor);
        assert_eq!(found[0].title, "Tor takes long to connect via bridges");
    }
}

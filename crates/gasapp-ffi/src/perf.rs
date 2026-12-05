// SPDX-License-Identifier: Apache-2.0

//! Замер скорости: где уходят секунды между «отправить» и «доставлено».
//!
//! Чинить скорость наугад — значит чинить не то. Здесь копятся
//! длительности этапов: ожидание замка ядра, удержание его каждой
//! операцией (по месту в коде), каждый сетевой запрос (по шаблону пути),
//! discovery, серия отправки, приём. Экран «Скорость» в настройках
//! показывает медиану, 90-й перцентиль и максимум.
//!
//! 🔐 Только длительности и имена этапов. Ни текста, ни имён
//! собеседников, ни идентификаторов: путь запроса сводится к словарю
//! API, всё прочее — `*` ([`path_template`]). Только в памяти: на диск
//! и в сеть не уходит, при перезапуске пропадает.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::panic::Location;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

/// Сколько последних замеров хранить на этап.
const KEEP: usize = 128;

/// Этапов не больше — защита от разрастания (путь, которого нет в словаре,
/// всё равно сводится к шаблону, но мало ли).
const MAX_STAGES: usize = 256;

/// Удержание замка короче не записывается: чтения базы за миллисекунду
/// заслонили бы то, что ищется.
const HOLD_FLOOR: Duration = Duration::from_millis(5);

static STAGES: Mutex<BTreeMap<String, Samples>> = Mutex::new(BTreeMap::new());

#[derive(Default)]
struct Samples {
    /// Кольцо последних замеров, миллисекунды.
    recent: Vec<u32>,
    next: usize,
    /// Всего за жизнь процесса.
    total: u64,
}

impl Samples {
    fn push(&mut self, millis: u32) {
        if self.recent.len() < KEEP {
            self.recent.push(millis);
        } else {
            self.recent[self.next] = millis;
        }
        self.next = (self.next + 1) % KEEP;
        self.total = self.total.saturating_add(1);
    }
}

/// Записать длительность этапа.
pub(crate) fn record(stage: &str, elapsed: Duration) {
    let millis = u32::try_from(elapsed.as_millis()).unwrap_or(u32::MAX);
    let mut stages = STAGES.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(samples) = stages.get_mut(stage) {
        samples.push(millis);
    } else if stages.len() < MAX_STAGES {
        stages.entry(stage.to_owned()).or_default().push(millis);
    }
}

/// Замерить `work` как этап `stage`.
pub(crate) fn time<R>(stage: &str, work: impl FnOnce() -> R) -> R {
    let started = Instant::now();
    let result = work();
    record(stage, started.elapsed());
    result
}

/// Когда в переписку поставлено первое ещё не ушедшее сообщение.
/// 🔐 Имя собеседника — только ключ в памяти, наружу не выходит.
static QUEUED: Mutex<BTreeMap<String, Instant>> = Mutex::new(BTreeMap::new());

/// Сообщение поставлено в очередь (`queue_message`).
pub(crate) fn queued(peer: &str) {
    let mut queued = QUEUED.lock().unwrap_or_else(PoisonError::into_inner);
    if queued.len() < MAX_STAGES {
        queued.entry(peer.to_owned()).or_insert_with(Instant::now);
    }
}

/// Доставка в переписку началась: сколько очередь ждала доставщика.
pub(crate) fn flush_began(peer: &str) {
    let since = QUEUED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(peer)
        .copied();
    if let Some(since) = since {
        record("send queued → flush start", since.elapsed());
    }
}

/// Серия ушла: то, что видит человек, — от «отправить» до «ушло».
pub(crate) fn sent(peer: &str) {
    let since = QUEUED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .remove(peer);
    if let Some(since) = since {
        record("send queued → sent", since.elapsed());
    }
}

/// Этап одной строкой: путь запроса без имён и идентификаторов.
///
/// Остаются только слова API; всё прочее — `*`, и после `username`,
/// `handle`, `search` — всегда `*`, даже если имя совпало со словом.
/// Запрос (`?…`) отбрасывается целиком.
pub(crate) fn path_template(method: &str, path: &str) -> String {
    const WORDS: &[&str] = &[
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
    ];
    const NAMED: &[&str] = &["username", "handle", "search"];
    let path = path.split('?').next().unwrap_or_default();
    let mut out = String::with_capacity(path.len());
    out.push_str(method);
    out.push(' ');
    let mut named = false;
    for segment in path.split('/').filter(|s| !s.is_empty()) {
        out.push('/');
        if named {
            out.push('*');
            named = false;
        } else if NAMED.contains(&segment) {
            out.push_str(segment);
            named = true;
        } else if WORDS.contains(&segment) {
            out.push_str(segment);
        } else {
            out.push('*');
        }
    }
    out
}

thread_local! {
    /// Сколько этот поток держал замок ядра в текущей операции: время
    /// сетевого запроса, на которое замок уступался, не считается.
    static HELD: Cell<Duration> = const { Cell::new(Duration::ZERO) };
    static HELD_SINCE: Cell<Option<Instant>> = const { Cell::new(None) };
}

/// Замок взят этим потоком (`CoreLock::acquire`).
pub(crate) fn lock_taken() {
    HELD_SINCE.with(|since| since.set(Some(Instant::now())));
}

/// Замок отпущен этим потоком (`CoreLock::release`).
pub(crate) fn lock_released() {
    if let Some(since) = HELD_SINCE.with(Cell::take) {
        HELD.with(|held| held.set(held.get().saturating_add(since.elapsed())));
    }
}

/// Замер одной операции под замком ядра: ожидание и удержание.
/// Ставится полем **после** `CoreGuard`, чтобы сброситься после него.
pub(crate) struct LockTimer {
    at: &'static Location<'static>,
    kind: &'static str,
}

impl LockTimer {
    /// До взятия замка: обнулить счётчик удержания.
    pub(crate) fn before() -> Instant {
        HELD.with(|held| held.set(Duration::ZERO));
        Instant::now()
    }

    /// Замок взят: записать ожидание.
    pub(crate) fn taken(
        at: &'static Location<'static>,
        kind: &'static str,
        asked: Instant,
    ) -> Self {
        record(&format!("lock wait ({kind})"), asked.elapsed());
        Self { at, kind }
    }
}

impl Drop for LockTimer {
    fn drop(&mut self) {
        let held = HELD.with(Cell::take);
        if held >= HOLD_FLOOR {
            let file = self
                .at
                .file()
                .rsplit(['/', '\\'])
                .next()
                .unwrap_or_default();
            record(
                &format!("lock hold {file}:{} ({})", self.at.line(), self.kind),
                held,
            );
        }
    }
}

/// Сводка этапа для экрана «Скорость».
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiPerfStage {
    /// Этап: `net POST /v1/sealed/messages/batch`, `lock wait (send)`…
    pub name: String,
    /// Замеров за жизнь процесса.
    pub count: u64,
    /// Медиана последних замеров, мс.
    pub median_ms: u32,
    /// 90-й перцентиль последних замеров, мс.
    pub p90_ms: u32,
    /// Максимум последних замеров, мс.
    pub max_ms: u32,
}

/// Сводка по всем этапам, самые долгие (по 90-му перцентилю) — первыми.
#[uniffi::export]
#[must_use]
pub fn perf_report() -> Vec<FfiPerfStage> {
    let stages = STAGES.lock().unwrap_or_else(PoisonError::into_inner);
    let mut report: Vec<FfiPerfStage> = stages
        .iter()
        .filter(|(_, samples)| !samples.recent.is_empty())
        .map(|(name, samples)| {
            let mut sorted = samples.recent.clone();
            sorted.sort_unstable();
            let at = |q: usize| sorted[(sorted.len() - 1) * q / 100];
            FfiPerfStage {
                name: name.clone(),
                count: samples.total,
                median_ms: at(50),
                p90_ms: at(90),
                max_ms: sorted[sorted.len() - 1],
            }
        })
        .collect();
    report.sort_by(|a, b| b.p90_ms.cmp(&a.p90_ms).then_with(|| a.name.cmp(&b.name)));
    report
}

/// Начать замер с чистого листа.
#[uniffi::export]
pub fn perf_reset() {
    STAGES
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clear();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_keeps_only_api_words() {
        assert_eq!(
            path_template("GET", "/v1/discovery/username/bob"),
            "GET /v1/discovery/username/*"
        );
        // Имя, совпавшее со словом API, всё равно скрыто.
        assert_eq!(
            path_template("GET", "/v1/discovery/username/push"),
            "GET /v1/discovery/username/*"
        );
        assert_eq!(
            path_template("POST", "/v1/messages/dev-1/ack"),
            "POST /v1/messages/*/ack"
        );
        assert_eq!(
            path_template("GET", "/v1/channels/search?q=secret"),
            "GET /v1/channels/search"
        );
        assert_eq!(
            path_template("GET", "/v1/channels/feed/3f25/posts?limit=20"),
            "GET /v1/channels/feed/*/posts"
        );
    }

    #[test]
    fn the_report_is_sorted_by_the_slowest() {
        for ms in [10, 20, 30] {
            record("test fast", Duration::from_millis(ms));
        }
        for ms in [500, 900, 700] {
            record("test slow", Duration::from_millis(ms));
        }
        let report: Vec<_> = perf_report()
            .into_iter()
            // Только свои этапы: тесты идут параллельно над общей сводкой.
            .filter(|stage| stage.name == "test fast" || stage.name == "test slow")
            .collect();
        assert_eq!(report[0].name, "test slow");
        assert_eq!(report[0].median_ms, 700);
        assert_eq!(report[0].max_ms, 900);
        assert_eq!(report[1].count, 3);
    }

    #[test]
    fn the_ring_keeps_the_latest() {
        for ms in 0..(KEEP as u64 + 10) {
            record("test ring", Duration::from_millis(ms));
        }
        let stage = perf_report()
            .into_iter()
            .find(|stage| stage.name == "test ring")
            .expect("этап");
        assert_eq!(stage.count, KEEP as u64 + 10);
        assert_eq!(stage.max_ms, KEEP as u32 + 9);
    }
}

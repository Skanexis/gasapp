// SPDX-License-Identifier: Apache-2.0

//! Замер скорости: где уходят секунды между «отправить» и «доставлено».
//!
//! Чинить скорость наугад — значит чинить не то. Здесь копятся
//! длительности этапов: ожидание замка ядра, удержание его каждой
//! операцией (по месту в коде), каждый сетевой запрос (по шаблону пути),
//! discovery, серия отправки, приём. Смотреть их — в админ-центре,
//! страница «Speed» (экран «Скорость» в приложении убран 2026-12-05).
//!
//! 🔐 Только длительности и имена этапов. Ни текста, ни имён
//! собеседников, ни идентификаторов: путь запроса сводится к словарю
//! API, всё прочее — `*` (`path_template`). На диск не пишется.
//!
//! # Мониторинг
//!
//! Пока скорость доводится (решение владельца, 2026-12-05), замеры уходят
//! на сервер: раз в несколько минут платформа зовёт
//! [`Messenger::send_perf_report`], и накопленное с прошлого раза уходит
//! одной анонимной сводкой ([`gasapp_net::api::PerfReport`]) — по
//! маршруту сети (Tor, напрямую, свой прокси), чтобы было видно, где
//! провисает. Ни аккаунта, ни устройства в сводке нет; сервер может сбор
//! выключить — тогда до перезапуска приложения сводки не уходят.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::panic::Location;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use crate::messenger::Messenger;
use crate::{guard, FfiError};

/// Этапов не больше — защита от разрастания (путь, которого нет в словаре,
/// всё равно сводится к шаблону, но мало ли).
const MAX_STAGES: usize = 256;

/// Удержание замка короче не записывается: чтения базы за миллисекунду
/// заслонили бы то, что ищется.
const HOLD_FLOOR: Duration = Duration::from_millis(5);

/// Маршрут сети: напрямую (мост прямого подключения).
pub(crate) const ROUTE_DIRECT: u8 = 0;
/// Маршрут сети: встроенный Tor.
pub(crate) const ROUTE_TOR: u8 = 1;
/// Маршрут сети: свой прокси (или напрямую без моста).
pub(crate) const ROUTE_PROXY: u8 = 2;

/// Каким маршрутом сейчас идут запросы ([`set_route`]): замеры копятся
/// отдельно по нему.
static ROUTE: AtomicU8 = AtomicU8::new(ROUTE_PROXY);

/// Когда приложение последний раз свернули или вернули на экран.
static SCREEN_CHANGED: Mutex<Option<Instant>> = Mutex::new(None);

/// Приложение свернули или вернули (`crate::tor::tor_app_foreground`).
pub(crate) fn screen_changed() {
    *SCREEN_CHANGED
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = Some(Instant::now());
}

/// Захватил ли замер длиной `elapsed`, кончившийся сейчас, смену экрана.
///
/// 🔴 Свёрнутое приложение iOS усыпляет вместе с запросом в пути, а часы
/// идут: в сводке за неделю 2026-12-29 «приём» длился до семи минут,
/// «открытие цепочки Tor» — минуту, и по таким хвостам чинить было нечего.
/// Замер, посреди которого приложение свернули или вернули, — это время
/// сна, а не скорость, и в сводку не идёт.
fn spans_a_screen_change(elapsed: Duration) -> bool {
    SCREEN_CHANGED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .is_some_and(|at| at.elapsed() < elapsed)
}

/// Маршрут сменился: запущен Tor или мост прямого подключения.
pub(crate) fn set_route(route: u8) {
    ROUTE.store(route, Ordering::Relaxed);
}

/// Остановлен мост `route`: если шли им — теперь «свой прокси». Прочий
/// маршрут (его уже сменили) не трогается: остановка прежнего и запуск
/// нового идут из разных потоков в любом порядке.
pub(crate) fn route_stopped(route: u8) {
    let _ = ROUTE.compare_exchange(route, ROUTE_PROXY, Ordering::Relaxed, Ordering::Relaxed);
}

const fn route_name(route: u8) -> &'static str {
    match route {
        ROUTE_DIRECT => "direct",
        ROUTE_TOR => "tor",
        _ => "proxy",
    }
}

/// Сколько неотправленных замеров держать на этап: дальше новые не
/// копятся до следующей сводки (сводка — не больше нескольких десятков КБ).
const UNSENT_PER_STAGE: usize = 256;

/// Неотправленные замеры: (маршрут, этап) → длительности, мс.
static UNSENT: Mutex<BTreeMap<(u8, String), Vec<u32>>> = Mutex::new(BTreeMap::new());

/// Сервер сводки не принимает (сбор выключен) — до перезапуска не слать.
static REPORTS_OFF: AtomicBool = AtomicBool::new(false);

/// Что приложение сообщает о себе, кроме длительностей своих этапов.
///
/// Перечисление, а не строка: имена этапов уходят на сервер, и свободный
/// текст от платформы там не нужен — 🔐 словарь здесь, в ядре, и платформа
/// выбирает из него.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiAppEvent {
    /// Приложение вернулось на экран; значение — сколько было свёрнуто, мс.
    Resumed,
    /// Сокет уведомлений открылся; значение — сколько его открывали, мс.
    SocketUp,
    /// Сокет оборвался; значение — сколько он прожил, мс.
    SocketDown,
    /// Сервер прислал конверты сам, по сокету; значение — сколько их.
    SocketPush,
    /// Память приложения; значение — мегабайты.
    MemoryUsed,
    /// Сколько памяти остаётся до предела системы; значение — мегабайты.
    MemoryLeft,
    /// Переписка открылась; значение — сколько прошло от касания
    /// до сообщений на экране, мс.
    ChatOpened,
    /// Список чатов показан; значение — сколько прошло от
    /// появления экрана до списка на нём, мс.
    ChatsOpened,
    /// Принятое сообщение показано; значение — сколько прошло
    /// от прихода конверта до его текста на экране, мс. Это то самое
    /// «моментально или нет», что видит человек: сеть, расшифровка
    /// и перерисовка вместе.
    MessageShown,
    /// Вход по PIN; значение — сколько заняло открытие хранилища
    /// (растяжка ключа и база), мс. Растяжка медленна нарочно —
    /// замер показывает, когда к ней прибавилось что-то ещё.
    Unlocked,
    /// Приложение снова на экране (из фона либо после входа по PIN), и
    /// очередь сервера забрана; значение — сколько это заняло, мс,
    /// подключение Tor включительно. Ровно то, что человек ждёт «новые
    /// сообщения при входе» (владелец, 2026-12-15).
    CaughtUp,
}

impl FfiAppEvent {
    /// Имя этапа в сводке. Единица измерения — в имени: в сводке рядом
    /// лежат миллисекунды, мегабайты и штуки, и спутать их нельзя.
    const fn stage(self) -> &'static str {
        match self {
            Self::Resumed => "app resumed after (ms)",
            Self::SocketUp => "app socket opened (ms)",
            Self::SocketDown => "app socket lived (ms)",
            Self::SocketPush => "app socket pushed (count)",
            Self::MemoryUsed => "app memory used (mb)",
            Self::MemoryLeft => "app memory left (mb)",
            Self::ChatOpened => "app chat opened (ms)",
            Self::ChatsOpened => "app chats opened (ms)",
            Self::MessageShown => "app message shown after (ms)",
            Self::Unlocked => "app unlocked in (ms)",
            Self::CaughtUp => "app caught up after (ms)",
        }
    }
}

/// Событие приложения — в ту же сводку, что замеры скорости.
///
/// Зовётся платформой из любого потока; в базу не пишет и замка ядра не
/// берёт, поэтому годится и для обработчика сокета, и для момента
/// сворачивания.
#[uniffi::export]
pub fn perf_app_event(event: FfiAppEvent, value: u64) {
    record_value(event.stage(), u32::try_from(value).unwrap_or(u32::MAX));
}

/// Откуда код отказа сокета уведомлений ([`perf_app_socket_failed`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiSocketFailure {
    /// Сервер ответил на рукопожатие не `101`; код — статус HTTP.
    Http,
    /// Ошибка загрузки платформы (`NSURLErrorDomain`); код — её номер.
    Url,
    /// Ошибка сокета (`NSPOSIXErrorDomain`, errno).
    Posix,
    /// Прочее; код — номер ошибки как есть.
    Other,
}

impl FfiSocketFailure {
    const fn word(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Url => "url",
            Self::Posix => "posix",
            Self::Other => "other",
        }
    }
}

/// Сокет уведомлений не открылся: этап `app socket failed <вид> <код>`,
/// значение — сколько длилась попытка, мс.
///
/// 🔴 Зачем: через Tor на iOS сокет не открылся ни разу за сутки
/// (2026-12-15), а почему — не видно: `app socket opened` просто не было.
/// Код отказа отличает «прокси не применился» (имя моста не найдено),
/// «мост не ответил» и отказ сервера (`401`, `404`).
///
/// 🔐 Только вид и число: текст ошибки платформы в сводку не идёт. Код —
/// в пределах ±99999, чтобы и он не мог унести ничего, кроме номера.
#[uniffi::export]
pub fn perf_app_socket_failed(kind: FfiSocketFailure, code: i64, after_millis: u64) {
    // Свёрнутому сокет рвёт iOS — это не отказ.
    if spans_a_screen_change(Duration::from_millis(after_millis)) {
        return;
    }
    let code = code.clamp(-99_999, 99_999);
    record_value(
        &format!("app socket failed {} {code}", kind.word()),
        u32::try_from(after_millis).unwrap_or(u32::MAX),
    );
}

/// Записать длительность этапа.
pub(crate) fn record(stage: &str, elapsed: Duration) {
    if REPORTS_OFF.load(Ordering::Relaxed) || spans_a_screen_change(elapsed) {
        return;
    }
    record_value(
        stage,
        u32::try_from(elapsed.as_millis()).unwrap_or(u32::MAX),
    );
}

/// Записать число этапа: миллисекунды, мегабайты или штуки — единица
/// названа в имени этапа.
pub(crate) fn record_value(stage: &str, millis: u32) {
    if REPORTS_OFF.load(Ordering::Relaxed) {
        return;
    }
    let key = (ROUTE.load(Ordering::Relaxed), stage.to_owned());
    let mut unsent = UNSENT.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(samples) = unsent.get_mut(&key) {
        if samples.len() < UNSENT_PER_STAGE {
            samples.push(millis);
        }
    } else if unsent.len() < MAX_STAGES {
        unsent.insert(key, vec![millis]);
    }
}

/// Есть ли среди накопленного этап, начинающийся так — для проверок.
#[cfg(test)]
pub(crate) fn unsent_has(prefix: &str) -> bool {
    UNSENT
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .keys()
        .any(|(_, stage)| stage.starts_with(prefix))
}

/// Забрать накопленное для сводки; пусто — `None`.
fn take_unsent() -> Option<BTreeMap<(u8, String), Vec<u32>>> {
    let taken = std::mem::take(&mut *UNSENT.lock().unwrap_or_else(PoisonError::into_inner));
    (!taken.is_empty()).then_some(taken)
}

/// Сводка не ушла (сети нет) — вернуть, не превышая пределов.
fn restore_unsent(taken: BTreeMap<(u8, String), Vec<u32>>) {
    let mut unsent = UNSENT.lock().unwrap_or_else(PoisonError::into_inner);
    for (key, mut samples) in taken {
        if let Some(newer) = unsent.get_mut(&key) {
            samples.append(newer);
            samples.truncate(UNSENT_PER_STAGE);
            *newer = samples;
        } else if unsent.len() < MAX_STAGES {
            unsent.insert(key, samples);
        }
    }
}

/// Узел не знает этапов `app …` (сводку отверг): впредь без них.
///
/// 🔴 Иначе новое приложение против необновлённого узла замолчало бы
/// целиком — и именно тогда, когда замеры нужны больше всего.
static APP_STAGES_REFUSED: AtomicBool = AtomicBool::new(false);

/// Сводка из накопленного: маршрут → этап → длительности.
///
/// `drop_app` — без того, что приложение сообщает о себе
/// ([`FfiAppEvent`], `app died at …`): для узла, который таких этапов
/// не принимает.
fn report_of(
    taken: &BTreeMap<(u8, String), Vec<u32>>,
    app_version: &str,
    drop_app: bool,
) -> gasapp_net::api::PerfReport {
    let mut routes: BTreeMap<String, BTreeMap<String, Vec<u32>>> = BTreeMap::new();
    for ((route, stage), samples) in taken {
        if drop_app && stage.starts_with("app ") {
            continue;
        }
        routes
            .entry(route_name(*route).to_owned())
            .or_default()
            .insert(stage.clone(), samples.clone());
    }
    routes.retain(|_, stages| !stages.is_empty());
    gasapp_net::api::PerfReport {
        v: 1,
        platform: if cfg!(target_os = "ios") {
            "ios"
        } else if cfg!(target_os = "android") {
            "android"
        } else {
            "other"
        }
        .to_owned(),
        // Только цифры и точки: версия — не место для чего-то ещё.
        app: app_version
            .chars()
            .filter(|c| c.is_ascii_digit() || *c == '.')
            .take(16)
            .collect(),
        routes,
    }
}

#[uniffi::export]
impl Messenger {
    /// Отправить накопленные замеры скорости на сервер мониторинга —
    /// одной анонимной сводкой (см. описание модуля). Звать раз в
    /// несколько минут и при уходе в фон, из фонового потока: это сетевой
    /// запрос, но без замка ядра.
    ///
    /// Возвращает, ушла ли сводка. Нечего слать или сбор выключен — `false`.
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — сеть недоступна (замеры остаются до следующего
    /// раза).
    pub fn send_perf_report(&self, app_version: String, now_millis: i64) -> Result<bool, FfiError> {
        if REPORTS_OFF.load(Ordering::Relaxed) {
            return Ok(false);
        }
        self.note_outbox_health(now_millis);
        let Some(taken) = take_unsent() else {
            return Ok(false);
        };
        let refused = APP_STAGES_REFUSED.load(Ordering::Relaxed);
        match self.deliver(&taken, &app_version, refused) {
            Outcome::Sent => Ok(true),
            Outcome::NoNetwork => {
                restore_unsent(taken);
                Err(FfiError::Core(gasapp_types::GasAppError::Network))
            }
            // Сводку не приняли, а этапы `app …` в ней были: узел старой
            // версии их не знает — ещё раз без них, и впредь без них.
            Outcome::Malformed if !refused => {
                APP_STAGES_REFUSED.store(true, Ordering::Relaxed);
                match self.deliver(&taken, &app_version, true) {
                    Outcome::Sent => Ok(true),
                    Outcome::NoNetwork => {
                        restore_unsent(taken);
                        Err(FfiError::Core(gasapp_types::GasAppError::Network))
                    }
                    _ => Ok(collection_off()),
                }
            }
            // Сервер сводки не принимает: сбор выключен.
            _ => Ok(collection_off()),
        }
    }
}

/// Внутренние помощники сводки.
///
/// Отдельным блоком, без `#[uniffi::export]`: UniFFI выносит наружу
/// **каждый** метод экспортируемого блока, а этим наружу незачем —
/// у них типы, которых в FFI нет.
impl Messenger {
    /// Отправить сводку; `drop_app` — без того, что приложение сообщает
    /// о себе.
    fn deliver(
        &self,
        taken: &BTreeMap<(u8, String), Vec<u32>>,
        app_version: &str,
        drop_app: bool,
    ) -> Outcome {
        let report = report_of(taken, app_version, drop_app);
        if report.routes.is_empty() {
            return Outcome::Sent;
        }
        match guard(|| self.client.send_perf_report(&report)) {
            Ok(()) => Outcome::Sent,
            Err(FfiError::Core(gasapp_types::GasAppError::Network)) => Outcome::NoNetwork,
            Err(FfiError::Core(gasapp_types::GasAppError::Malformed)) => Outcome::Malformed,
            Err(_) => Outcome::Refused,
        }
    }

    /// Состояние очереди отправки — в ту же сводку.
    ///
    /// ⚡ Замеры показывают только **законченные** отправки. Висящая
    /// очередь не кончается ничем, и в замерах её не видно вовсе — а это
    /// ровно та жалоба, с которой начинается разбор («сообщения не
    /// доходят»). Отсюда видно и сколько висит, и сколько ждёт самое
    /// старое.
    fn note_outbox_health(&self, now_millis: i64) {
        // Без замка ядра: чтение очереди не ждёт ни сети, ни отправки.
        let Ok((depth, oldest)) = self
            .client
            .outbox_health(gasapp_types::Timestamp::from_millis(now_millis))
        else {
            return;
        };
        if depth == 0 {
            return;
        }
        record_value("send queue depth (count)", depth);
        record_value(
            "send queue oldest (ms)",
            u32::try_from(oldest).unwrap_or(u32::MAX),
        );
    }
}

/// Сбор выключен: копить и слать нечего до перезапуска приложения.
fn collection_off() -> bool {
    REPORTS_OFF.store(true, Ordering::Relaxed);
    UNSENT
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clear();

    false
}

/// Чем кончилась отправка сводки.
enum Outcome {
    /// Ушла (или отправлять было нечего).
    Sent,
    /// Сети нет: замеры остаются до следующего раза.
    NoNetwork,
    /// Узел сводку не понял — например, не знает этапов `app …`.
    Malformed,
    /// Узел сводок не принимает: сбор выключен.
    Refused,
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

/// Долгий опрос: узел держит запрос нарочно (`?wait=N`, `N > 0`).
pub(crate) fn is_waiting(path: &str) -> bool {
    path.split_once('?').is_some_and(|(_, query)| {
        query
            .split('&')
            .filter_map(|pair| pair.strip_prefix("wait="))
            .any(|secs| secs.parse::<u32>().is_ok_and(|secs| secs > 0))
    })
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
        "part",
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
        "backups",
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
            // То же имя места, что в отметке прогона (`crate::health`):
            // «держал замок здесь» и «умер здесь» сходятся по одной строке.
            record(
                &format!("lock hold {}", crate::health::place(self.at, self.kind)),
                held,
            );
        }
    }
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
        // Выгрузка автокопии — своим этапом на Speed, а не `PUT /v1/*/*`.
        assert_eq!(path_template("PUT", "/v1/backups/3"), "PUT /v1/backups/*");
        assert_eq!(path_template("GET", "/v1/backups"), "GET /v1/backups");
    }

    /// Смена экрана — общая на процесс и отбрасывает замеры соседей: тесты,
    /// которым она важна, идут по одному.
    static SCREEN_TESTS: Mutex<()> = Mutex::new(());

    /// Отказ сокета — словом вида и числом в пределах, без текста.
    #[test]
    fn a_socket_failure_is_a_kind_and_a_bounded_number() {
        let _alone = SCREEN_TESTS.lock().unwrap_or_else(PoisonError::into_inner);
        perf_app_socket_failed(FfiSocketFailure::Url, -1004, 30);
        assert!(unsent_has("app socket failed url -1004"));
        perf_app_socket_failed(FfiSocketFailure::Http, 4_000_000_000, 30);
        assert!(unsent_has("app socket failed http 99999"));
        perf_app_socket_failed(FfiSocketFailure::Posix, i64::MIN, 30);
        assert!(unsent_has("app socket failed posix -99999"));
    }

    /// Долгий опрос узнаётся по `wait` больше нуля и только в запросе.
    #[test]
    fn a_long_poll_is_told_apart_from_a_plain_fetch() {
        assert!(is_waiting("/v1/messages/dev-1?wait=20"));
        assert!(is_waiting("/v1/messages/dev-1?limit=5&wait=1"));
        assert!(!is_waiting("/v1/messages/dev-1"));
        assert!(!is_waiting("/v1/messages/dev-1?wait=0"));
        assert!(!is_waiting("/v1/messages/wait=20"));
        assert!(!is_waiting("/v1/messages/dev-1?nowait=20"));
    }

    /// Сводка — по маршруту; версия — только цифры и точки; неотправленное
    /// возвращается, не теряя новых и не превышая предела.
    #[test]
    fn the_report_groups_by_route_and_survives_a_failed_send() {
        let mut taken = BTreeMap::new();
        taken.insert((ROUTE_TOR, "test report".to_owned()), vec![900, 4000]);
        taken.insert((ROUTE_DIRECT, "test report".to_owned()), vec![300]);
        let report = report_of(&taken, "1.3.3<script>", false);
        assert_eq!(report.app, "1.3.3");
        assert_eq!(report.routes["tor"]["test report"], vec![900, 4000]);
        assert_eq!(report.routes["direct"]["test report"], vec![300]);

        let key = (ROUTE_PROXY, "test restore".to_owned());
        UNSENT
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key.clone(), vec![7]);
        let mut old = BTreeMap::new();
        old.insert(key.clone(), vec![1; UNSENT_PER_STAGE]);
        restore_unsent(old);
        let unsent = UNSENT.lock().unwrap_or_else(PoisonError::into_inner);
        let samples = &unsent[&key];
        assert_eq!(samples.len(), UNSENT_PER_STAGE);
        assert_eq!(samples[0], 1, "прежние — первыми");
    }

    /// Узел, который не знает этапов `app …`, не должен лишать нас
    /// замеров вовсе: сводка пересобирается без них.
    #[test]
    fn a_summary_can_drop_what_the_app_says_about_itself() {
        let mut taken = BTreeMap::new();
        taken.insert((ROUTE_TOR, "receive fetch".to_owned()), vec![500]);
        taken.insert(
            (ROUTE_TOR, "app died at messenger.rs:7 (plain)".to_owned()),
            vec![42_000],
        );
        let full = report_of(&taken, "1.3.5", false);
        assert_eq!(full.routes["tor"].len(), 2);

        let trimmed = report_of(&taken, "1.3.5", true);
        assert_eq!(trimmed.routes["tor"].len(), 1, "остались только этапы");
        assert!(trimmed.routes["tor"].contains_key("receive fetch"));

        // Если своего в сводке только и было — маршрут исчезает целиком,
        // и пустую сводку отправлять не надо.
        let mut only_app = BTreeMap::new();
        only_app.insert((ROUTE_TOR, "app memory left (mb)".to_owned()), vec![180]);
        assert!(report_of(&only_app, "1.3.5", true).routes.is_empty());
    }

    /// 🔴 Замер, посреди которого приложение свернули, — время сна, а не
    /// скорость. Одной проверкой на отметку: она общая на процесс.
    #[test]
    fn a_sample_across_a_screen_change_is_dropped() {
        let _alone = SCREEN_TESTS.lock().unwrap_or_else(PoisonError::into_inner);
        screen_changed();
        std::thread::sleep(Duration::from_millis(30));
        record("test slept", Duration::from_secs(400));
        assert!(!unsent_has("test slept"), "сон попал в замеры");
        perf_app_socket_failed(FfiSocketFailure::Posix, 53, 400_000);
        assert!(!unsent_has("app socket failed posix 53"));
        record("test awake", Duration::from_millis(1));
        assert!(unsent_has("test awake"));
    }

    #[test]
    fn a_sample_waits_for_the_report_under_its_route() {
        record_value("test record", 42);
        let unsent = UNSENT.lock().unwrap_or_else(PoisonError::into_inner);
        let samples = unsent
            .iter()
            .find(|((_, stage), _)| stage == "test record")
            .map(|(_, samples)| samples)
            .expect("замер");
        assert!(samples.contains(&42));
    }
}

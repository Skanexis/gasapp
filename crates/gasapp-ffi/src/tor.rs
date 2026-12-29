// SPDX-License-Identifier: Apache-2.0

//! Встроенный Tor на границе FFI (`gasapp-tor`, раздел 23.18).
//!
//! Один экземпляр на процесс: мост и охранные узлы Tor — общие для
//! всех соединений приложения. Платформа запускает его до первого
//! сетевого запроса и направляет сеть на порт моста — как прежде на
//! Orbot, только без Orbot.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::Instant;

use gasapp_tor::moat::MoatError;
use gasapp_tor::{
    Allowlist, DirectFront, EmbeddedTor, FrontSettings, OpenSource, TorError, TorSettings,
    TorStatus,
};
use gasapp_types::GasAppError;

use crate::FfiError;

/// Запущенный Tor процесса.
static TOR: Mutex<Option<EmbeddedTor>> = Mutex::new(None);

/// Когда запущен Tor, чья готовность ещё не в замерах, и через мосты ли.
///
/// 🔴 Зачем: «долго обновляет при входе» (2026-12-15) — а сколько из
/// этого ждали сам Tor, не видно было нигде: замеры начинались с первого
/// запроса, то есть уже после подключения.
static STARTED: Mutex<Option<(Instant, bool)>> = Mutex::new(None);

/// Tor готов: сколько заняло подключение — в замеры (`app tor ready (ms)`),
/// один раз на запуск. Через мосты — отдельным этапом: там своя скорость.
fn note_ready() {
    let Some((at, bridges)) = STARTED.lock().ok().and_then(|mut started| started.take()) else {
        return;
    };
    let stage = if bridges {
        "app tor ready via bridges (ms)"
    } else {
        "app tor ready (ms)"
    };
    crate::perf::record(stage, at.elapsed());
}

/// Поток к серверу через Tor открыт: сколько ждали — в замеры, по тому,
/// откуда цепочка (`app tor open … (ms)`). Доля `cold` против `hot` и
/// `warm` показывает, хватает ли запаса прогретых цепочек (страница Speed,
/// карточка Problems).
fn note_open(source: OpenSource, elapsed: std::time::Duration) {
    crate::perf::record(open_stage(source), elapsed);
}

/// Имя этапа открытия потока.
fn open_stage(source: OpenSource) -> &'static str {
    match source {
        OpenSource::Group => "app tor open group (ms)",
        OpenSource::Hot => "app tor open hot (ms)",
        OpenSource::Warm => "app tor open warm (ms)",
        OpenSource::Cold => "app tor open cold (ms)",
        OpenSource::Shared => "app tor open shared (ms)",
        OpenSource::SharedHot => "app tor open shared hot (ms)",
    }
}

/// Скоро анонимный запрос — сообщение, квитанция, «печатает»: встроенный
/// Tor на полминуты держит пару потоков к серверу уже открытыми, и запрос
/// начинается сразу с TLS — на круг через Tor быстрее
/// ([`EmbeddedTor::prepare_send`]). Встроенный Tor не запущен — ничего.
///
/// Не ждёт: замок занят (Tor запускают или останавливают) — подсказка
/// пропускается, следующая придёт со следующим действием.
pub(crate) fn prepare_send() {
    if let Ok(running) = TOR.try_lock() {
        if let Some(tor) = running.as_ref() {
            tor.prepare_send();
        }
    }
    if let Ok(running) = DIRECT.try_lock() {
        if let Some(direct) = running.as_ref() {
            direct.prepare_send();
        }
    }
}

/// На экране ли приложение — по последней подсказке платформы
/// ([`tor_app_foreground`]); до первой — на экране, как прежде.
///
/// Tor, запущенный позже подсказки (в фоне — пуш, перезапуск после
/// молчания сервера), получает её при запуске: прежде он держал полный
/// запас и открытые потоки свёрнутым, пока приложение не вернут и не
/// свернут снова. Подсказка, пришедшая, пока Tor запускался (замок занят),
/// тоже не теряется.
static FOREGROUND: AtomicBool = AtomicBool::new(true);

/// Приложение на экране (`true`) или свёрнуто. 🔋 Свёрнутому встроенный
/// Tor держит малый запас прогретых цепочек и не держит открытых потоков;
/// вернули — запас добирается сразу ([`EmbeddedTor::set_foreground`]).
/// Не ждёт: замок занят — подсказку получит Tor в конце запуска
/// ([`FOREGROUND`]).
#[uniffi::export]
pub fn tor_app_foreground(foreground: bool) {
    FOREGROUND.store(foreground, Ordering::SeqCst);
    crate::perf::screen_changed();
    if let Ok(running) = TOR.try_lock() {
        if let Some(tor) = running.as_ref() {
            tor.set_foreground(foreground);
        }
    }
}

/// Сеть устройства сменилась (Wi-Fi ↔ мобильная): заранее построенные
/// цепочки Tor и открытые потоки шли через прежнюю — сбросить и построить
/// заново ([`EmbeddedTor::network_changed`]); то же с запасом соединений
/// моста прямого подключения ([`DirectFront::network_changed`]). Ничего
/// не запущено — ничего. Не ждёт.
#[uniffi::export]
pub fn tor_network_changed() {
    if let Ok(running) = TOR.try_lock() {
        if let Some(tor) = running.as_ref() {
            tor.network_changed();
        }
    }
    if let Ok(running) = DIRECT.try_lock() {
        if let Some(direct) = running.as_ref() {
            direct.network_changed();
        }
    }
}

/// Сеть сменилась, но общую цепочку подписанных запросов минуту назад
/// построил пуш ([`tor_push_wake`]): сбросить всё, кроме неё
/// ([`EmbeddedTor::network_changed_keep_shared`]). Не ждёт.
#[uniffi::export]
pub fn tor_network_changed_keep_shared() {
    if let Ok(running) = TOR.try_lock() {
        if let Some(tor) = running.as_ref() {
            tor.network_changed_keep_shared();
        }
    }
    if let Ok(running) = DIRECT.try_lock() {
        if let Some(direct) = running.as_ref() {
            direct.network_changed();
        }
    }
}

/// Пуш разбудил свёрнутое приложение (iOS): построить общую цепочку
/// подписанных запросов сейчас, пока человек видит уведомление
/// ([`EmbeddedTor::push_wake`]); `stale` — прежние цепочки мертвы. 🔐 Запас
/// анонимных изоляций по пушу не строится. Встроенный Tor не запущен —
/// ничего. Не ждёт.
#[uniffi::export]
pub fn tor_push_wake(stale: bool) {
    if let Ok(running) = TOR.try_lock() {
        if let Some(tor) = running.as_ref() {
            tor.push_wake(stale);
        }
    }
}

/// Порты моста встроенного Tor — заново на тех же номерах, Tor остаётся
/// ([`EmbeddedTor::reopen_ports`]): iOS забирает слушающие сокеты
/// приостановленного приложения. `false` — Tor не запущен либо порты не
/// открылись: тогда платформа перезапускает Tor целиком.
#[uniffi::export]
pub fn reopen_tor_ports() -> bool {
    catch_unwind(|| {
        TOR.lock()
            .ok()
            .and_then(|running| running.as_ref().map(EmbeddedTor::reopen_ports))
            .unwrap_or(false)
    })
    .unwrap_or(false)
}

/// Скоро откроют мини-приложение: на экране переписка с его кнопкой.
/// Встроенный Tor прогревает onion-сайты из сборки (магазин GAS) той
/// изоляцией, которой пойдут страницы, и пару минут держит к ним поток
/// открытым: окно открывается на готовой цепочке встречи
/// ([`EmbeddedTor::warm_sites`]). Встроенный Tor не запущен или в сборке
/// нет onion-сайтов — ничего. Не ждёт: замок занят — подсказка
/// пропускается.
#[uniffi::export]
pub fn tor_warm_sites() {
    if let Ok(running) = TOR.try_lock() {
        if let Some(tor) = running.as_ref() {
            tor.warm_sites();
        }
    }
}

/// Мост прямого подключения процесса (`gasapp_tor::DirectFront`).
static DIRECT: Mutex<Option<DirectFront>> = Mutex::new(None);

/// Что нужно мосту прямого подключения от платформы.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiDirectFrontSettings {
    /// Хост сервера GasApp — единственное, куда мост открывает соединения.
    pub server_host: String,
    /// Порт сервера.
    pub server_port: u16,
    /// Пины TLS сервера (base64 SHA-256 SPKI, как в конфиге сборки); меньше
    /// двух — мост не запускается, анонимные запросы ведёт платформа.
    pub pins: Vec<String>,
    /// До какого времени (мс Unix) пины действуют; `None` — всегда.
    pub pins_expire_millis: Option<i64>,
}

/// Запущенный мост прямого подключения.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiDirectFront {
    /// Порт SOCKS5 на 127.0.0.1.
    pub port: u16,
    /// 🔐 Логин SOCKS5 — случайный на запуск.
    pub socks_username: String,
    /// Пароль SOCKS5.
    pub socks_password: String,
    /// Адрес, по которому анонимный запрос идёт через мост открытым HTTP
    /// (`http://адрес:порт`); 🔐 в зоне `.invalid` — мимо моста никуда.
    pub front_host: String,
    /// Порт [`FfiDirectFront::front_host`].
    pub front_port: u16,
}

impl FfiDirectFront {
    fn of(direct: &DirectFront) -> Self {
        let (front_host, front_port) = direct.front();
        Self {
            port: direct.port(),
            socks_username: direct.socks_credentials().0.to_owned(),
            socks_password: direct.socks_credentials().1.to_owned(),
            front_host: front_host.to_owned(),
            front_port,
        }
    }
}

/// Запускает мост прямого подключения: анонимные запросы (отправка,
/// квитанции) идут по TLS-соединениям, открытым заранее, — круг до сервера
/// вместо трёх. Уже запущен — тот же. Соединения мост открывает только
/// после подсказки «скоро отправка».
///
/// # Errors
///
/// * [`FfiError::InvalidArgument`] — пустой хост, нулевой порт либо пинов
///   меньше двух (тогда анонимные запросы ведёт платформа, как прежде);
/// * [`FfiError::Core`] — не поднялся рантайм.
#[uniffi::export]
pub fn start_direct_front(settings: FfiDirectFrontSettings) -> Result<FfiDirectFront, FfiError> {
    if settings.server_host.trim().is_empty() || settings.server_port == 0 {
        return Err(FfiError::InvalidArgument);
    }
    let front = front_of(
        &settings.server_host,
        settings.server_port,
        &settings.pins,
        settings.pins_expire_millis,
    )
    .ok_or(FfiError::InvalidArgument)?;

    catch_unwind(AssertUnwindSafe(|| {
        let mut slot = DIRECT.lock().map_err(|_| FfiError::Panic)?;
        // Замеры скорости — по маршруту (`perf`).
        crate::perf::set_route(crate::perf::ROUTE_DIRECT);
        if let Some(direct) = slot.as_ref() {
            return Ok(FfiDirectFront::of(direct));
        }
        let direct = DirectFront::start(&front).map_err(|error| match error {
            TorError::Config | TorError::NoDestinations => FfiError::InvalidArgument,
            TorError::Runtime => FfiError::Core(GasAppError::Network),
        })?;
        let info = FfiDirectFront::of(&direct);
        *slot = Some(direct);
        Ok(info)
    }))
    .unwrap_or(Err(FfiError::Panic))
}

/// Останавливает мост прямого подключения (выбран Tor или свой прокси).
#[uniffi::export]
pub fn stop_direct_front() {
    let _ = catch_unwind(|| {
        if let Ok(mut slot) = DIRECT.lock() {
            *slot = None;
        }
        crate::perf::route_stopped(crate::perf::ROUTE_DIRECT);
    });
}

/// Что нужно встроенному Tor от платформы.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiTorSettings {
    /// Каталог состояния (охранные узлы): должен переживать перезапуск.
    pub state_dir: String,
    /// Каталог кеша (консенсус Tor).
    pub cache_dir: String,
    /// Каталог, который вместе с предками проверка прав Arti пропускает:
    /// системные каталоги приложения на Android открыты группе
    /// приложения. Всё внутри него проверяется.
    pub trusted_prefix: Option<String>,
    /// 🔐 Хост сервера GasApp — единственное назначение моста.
    pub server_host: String,
    /// Порт сервера GasApp.
    pub server_port: u16,
    /// Мосты Tor (как их возвращает `Messenger::tor_bridges`); пусто —
    /// прямое подключение к сети Tor.
    pub bridges: Vec<String>,
    /// Onion-сервис сервера, `адрес.onion:порт`, если сборка его знает.
    ///
    /// Соединения к серверу мост ведёт туда, а не через выходной узел:
    /// TLS и пиннинг платформы — прежние (см. `Allowlist::via_onion`).
    /// 🔐 Задаётся сборкой приложения, не сервером.
    pub server_onion: Option<String>,
    /// Onion-адреса сайтов мини-приложений: строки
    /// `домен=адрес.onion:порт` (например,
    /// `shop.gasapp.eu=….onion:443`). Пусто — сайты идут через
    /// выходной узел, как прежде.
    ///
    /// ⚡ Свой сайт через onion — четыре узла вместо шести: мини-приложение
    /// открывается заметно быстрее.
    ///
    /// 🔐 Задаётся сборкой, не сервером и не страницей: страница не
    /// может увести свой домен на чужой onion-сервис, а TLS и проверка
    /// сертификата остаются на домене.
    pub site_onions: Vec<String>,
    /// Пины TLS сервера — base64 от SHA-256 SPKI, как в конфиге сборки
    /// (`GASAPP_PINS`). Два и больше — TLS до сервера ведёт мост
    /// (`FfiTorStatus::front_host`), и он открывается заранее, вместе с
    /// потоком: отправка через Tor — круг вместо двух. Пусто — TLS ведёт
    /// платформа, как прежде.
    pub pins: Vec<String>,
    /// До какого времени (мс Unix) пины действуют; `None` — всегда. После
    /// срока — только проверка цепочки, как у платформ.
    pub pins_expire_millis: Option<i64>,
}

/// Состояние встроенного Tor.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiTorStatus {
    /// Запущен ли вообще.
    pub running: bool,
    /// Готов пропускать соединения.
    pub ready: bool,
    /// Готовность подключения, 0–100.
    pub percent: u8,
    /// Подключение застряло: нет сети, сбиты часы или Tor заблокирован.
    pub stalled: bool,
    /// Порт моста на 127.0.0.1; 0 — не запущен.
    pub port: u16,
    /// Порт для анонимных запросов: каждое соединение — своя цепочка
    /// Tor; 0 — не запущен.
    pub isolated_port: u16,
    /// Подключается через мосты.
    pub bridges: bool,
    /// 🔐 Логин SOCKS5 моста — случайный на запуск; без него мост
    /// не пускает (порт на 127.0.0.1 виден всем приложениям).
    pub socks_username: String,
    /// Пароль SOCKS5 моста.
    pub socks_password: String,
    /// Адрес, по которому платформа говорит с сервером через мост открытым
    /// HTTP (`http://адрес:порт`, через тот же SOCKS5): TLS до сервера с
    /// пиннингом ведёт мост. Пусто — TLS ведёт платформа (`https`).
    ///
    /// 🔐 Адрес — в зоне `.invalid`: мимо моста он никуда не ведёт.
    pub front_host: String,
    /// Порт [`FfiTorStatus::front_host`]; 0 — нет.
    pub front_port: u16,
}

impl FfiTorStatus {
    const STOPPED: Self = Self {
        running: false,
        ready: false,
        percent: 0,
        stalled: false,
        port: 0,
        isolated_port: 0,
        bridges: false,
        socks_username: String::new(),
        socks_password: String::new(),
        front_host: String::new(),
        front_port: 0,
    };

    fn of(tor: &EmbeddedTor) -> Self {
        let (ready, percent, stalled) = match tor.status() {
            TorStatus::Ready => (true, 100, false),
            TorStatus::Starting { percent, stalled } => (false, percent, stalled),
        };

        Self {
            running: true,
            ready,
            percent,
            stalled,
            port: tor.port(),
            isolated_port: tor.isolated_port(),
            bridges: !tor.bridges().is_empty(),
            socks_username: tor.socks_credentials().0.to_owned(),
            socks_password: tor.socks_credentials().1.to_owned(),
            front_host: tor
                .tls_front()
                .map(|(host, _)| host.to_owned())
                .unwrap_or_default(),
            front_port: tor.tls_front().map_or(0, |(_, port)| port),
        }
    }
}

/// Запускает встроенный Tor и возвращает порт моста на 127.0.0.1.
///
/// Повторный вызов с теми же мостами возвращает порт уже запущенного:
/// мост один на процесс. С другими мостами прежний Tor останавливается
/// и запускается заново — порт может смениться.
///
/// # Errors
///
/// * [`FfiError::InvalidArgument`] — пустой хост или нулевой порт;
/// * [`FfiError::Core`] — каталоги непригодны
///   ([`GasAppError::Storage`]) либо не поднялся рантайм
///   ([`GasAppError::Network`]).
#[uniffi::export]
pub fn start_embedded_tor(settings: FfiTorSettings) -> Result<u16, FfiError> {
    if settings.server_host.trim().is_empty() || settings.server_port == 0 {
        return Err(FfiError::InvalidArgument);
    }

    // Onion-сервис сервера — проверяется до запуска: опечатка в адресе
    // увела бы всё соединение в никуда.
    let mut destinations = Allowlist::new([(settings.server_host.as_str(), settings.server_port)]);
    if let Some(onion) = settings
        .server_onion
        .as_deref()
        .map(str::trim)
        .filter(|text| !text.is_empty())
    {
        let (host, port) = onion
            .rsplit_once(':')
            .and_then(|(host, port)| Some((host, port.parse::<u16>().ok()?)))
            .ok_or(FfiError::InvalidArgument)?;

        destinations = destinations
            .via_onion(&settings.server_host, settings.server_port, host, port)
            .map_err(|_| FfiError::InvalidArgument)?;
    }

    // Onion-адреса сайтов мини-приложений — тоже до запуска: опечатка
    // в адресе иначе вскрылась бы только пустым экраном магазина.
    let sites = site_allowlist(&settings.site_onions).ok_or(FfiError::InvalidArgument)?;

    // TLS моста — только с полным набором пинов; иначе TLS ведёт платформа.
    let front = front_settings(&settings);

    // 🔐 Та же проверка, что при сохранении: отпечаток обязателен,
    // транспорт — только поддерживаемый.
    let bridges = settings
        .bridges
        .iter()
        .map(|line| gasapp_net::proxy::normalize_bridge_line(line))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| FfiError::InvalidArgument)?;

    catch_unwind(AssertUnwindSafe(|| {
        let began = Instant::now();
        let mut slot = TOR.lock().map_err(|_| FfiError::Panic)?;
        crate::perf::set_route(crate::perf::ROUTE_TOR);

        if let Some(tor) = slot.as_ref() {
            if tor.bridges() == bridges.as_slice() {
                return Ok(tor.port());
            }
        }

        // Другие мосты — прежний Tor останавливается до запуска нового:
        // каталог состояния один, и Arti держит на нём блокировку.
        *slot = None;

        let with_bridges = !bridges.is_empty();
        let tor = EmbeddedTor::start(TorSettings {
            state_dir: PathBuf::from(settings.state_dir),
            cache_dir: PathBuf::from(settings.cache_dir),
            trusted_prefix: settings.trusted_prefix.map(PathBuf::from),
            destinations,
            sites,
            bridges,
            transports: Vec::new(),
            allow_private_bridges: false,
            front,
        })
        .map_err(|error| match error {
            TorError::NoDestinations => FfiError::InvalidArgument,
            TorError::Config => FfiError::Core(GasAppError::Storage),
            TorError::Runtime => FfiError::Core(GasAppError::Network),
        })?;

        // Свёрнуто ли приложение — по последней подсказке, а не «на экране»
        // по умолчанию (`FOREGROUND`).
        tor.set_foreground(FOREGROUND.load(Ordering::SeqCst));
        let port = tor.port();
        *slot = Some(tor);
        if let Ok(mut started) = STARTED.lock() {
            *started = Some((began, with_bridges));
        }
        gasapp_tor::observe_opens(note_open);

        Ok(port)
    }))
    .unwrap_or(Err(FfiError::Panic))
}

/// Выдержка из каталога Tor для расширения уведомлений iOS
/// (`gasapp-notify`): несколько десятков узлов, через которые оно дойдёт до
/// сервера, когда приложение смахнуто. Без сети; не на главном потоке.
///
/// `None` — Tor не запущен либо ещё не готов.
#[uniffi::export]
#[must_use]
pub fn embedded_tor_excerpt() -> Option<String> {
    catch_unwind(AssertUnwindSafe(|| {
        TOR.lock().ok()?.as_ref().and_then(EmbeddedTor::excerpt)
    }))
    .unwrap_or(None)
}

/// Останавливает встроенный Tor (например, при выборе прямого
/// соединения или SOCKS5): незачем держать цепочки, которыми никто
/// не пользуется.
#[uniffi::export]
pub fn stop_embedded_tor() {
    let _ = catch_unwind(|| {
        if let Ok(mut slot) = TOR.lock() {
            *slot = None;
        }
        // Остановлен, не подключившись, — это не подключение.
        if let Ok(mut started) = STARTED.lock() {
            *started = None;
        }
        crate::perf::route_stopped(crate::perf::ROUTE_TOR);
    });
}

/// Допустимы ли строки мостов (строка на мост) — для подсветки ошибки
/// до сохранения.
#[uniffi::export]
#[must_use]
pub fn validate_tor_bridges(text: String) -> bool {
    gasapp_net::proxy::parse_bridges(&text).is_ok()
}

/// Свежие мосты `WebTunnel` от Tor Project (moat) — там, где Tor
/// заблокирован, а встроенные в сборку мосты уже не проходят.
///
/// `country` — код страны ISO 3166-1 (`ru`, `ir`…) или `None`.
/// Блокирует до двух минут: звать из фонового потока.
///
/// 🔐 Сервер GasApp в этом не участвует. Tor Project видит, что с этого
/// адреса спросили мосты для такой-то страны, — как у Tor Browser;
/// провайдер — HTTPS к крупному сайту (meek через CDN). Строки
/// проверяются той же [`gasapp_net::proxy::normalize_bridge_line`], что
/// и введённые человеком; негодные отбрасываются поштучно — это чужой
/// ответ, а не список, на который человек рассчитывает.
///
/// # Errors
///
/// * [`FfiError::InvalidArgument`] — код страны не из двух букв;
/// * [`FfiError::Core`] ([`GasAppError::Network`]) — moat недостижим или
///   ответ не разобран.
#[uniffi::export]
pub fn fetch_tor_bridges(country: Option<String>) -> Result<Vec<String>, FfiError> {
    catch_unwind(|| {
        let country = country
            .as_deref()
            .map(str::trim)
            .filter(|code| !code.is_empty());
        let lines = gasapp_tor::moat::fetch_bridges(country).map_err(|error| match error {
            MoatError::Country => FfiError::InvalidArgument,
            MoatError::Unreachable | MoatError::Answer => FfiError::Core(GasAppError::Network),
        })?;

        let mut bridges: Vec<String> = Vec::new();
        for bridge in lines
            .iter()
            .filter_map(|line| gasapp_net::proxy::normalize_bridge_line(line).ok())
        {
            if !bridges.contains(&bridge) {
                bridges.push(bridge);
            }
        }
        bridges.truncate(gasapp_net::proxy::MAX_BRIDGES);

        Ok(bridges)
    })
    .unwrap_or(Err(FfiError::Panic))
}

/// Состояние встроенного Tor — для индикатора подключения.
#[uniffi::export]
#[must_use]
pub fn embedded_tor_status() -> FfiTorStatus {
    let status = TOR
        .lock()
        .ok()
        .and_then(|slot| slot.as_ref().map(FfiTorStatus::of))
        .unwrap_or(FfiTorStatus::STOPPED);
    // Платформы спрашивают состояние часто, пока Tor подключается
    // (iOS — раз в 150 мс): первая готовность и есть момент подключения.
    if status.ready {
        note_ready();
    }
    status
}

/// Вход для сайтов с onion-адресами из сборки
/// ([`FfiTorSettings::site_onions`]); `None` — строка не разобралась.
///
/// Формат — `домен=адрес.onion:порт`. Пустые строки
/// пропускаются: в сборке без настройки поле приходит пустым.
fn site_allowlist(lines: &[String]) -> Option<Allowlist> {
    let mut sites = Allowlist::web();
    for line in lines {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let (host, onion) = line.split_once('=')?;
        let (onion, port) = onion.trim().rsplit_once(':')?;
        let port = port.parse::<u16>().ok()?;
        sites = sites.via_onion(host.trim(), 443, onion, port).ok()?;
    }

    Some(sites)
}

/// Настройки TLS моста из пинов сборки; `None` — пинов меньше двух или
/// хоть один не разобрался: тогда TLS ведёт платформа со своими пинами.
fn front_settings(settings: &FfiTorSettings) -> Option<FrontSettings> {
    front_of(
        &settings.server_host,
        settings.server_port,
        &settings.pins,
        settings.pins_expire_millis,
    )
}

/// Настройки TLS моста по хосту, порту и пинам сборки (общие у моста Tor
/// и моста прямого подключения).
fn front_of(
    server_host: &str,
    server_port: u16,
    pins: &[String],
    pins_expire_millis: Option<i64>,
) -> Option<FrontSettings> {
    use base64::Engine as _;
    let pins = pins
        .iter()
        .map(|pin| pin.trim())
        .filter(|pin| !pin.is_empty())
        .map(|pin| {
            base64::engine::general_purpose::STANDARD
                .decode(pin)
                .ok()
                .and_then(|raw| <[u8; 32]>::try_from(raw).ok())
        })
        .collect::<Option<Vec<_>>>()?;
    if pins.len() < 2 {
        return None;
    }
    Some(FrontSettings {
        server_name: server_host.trim().to_owned(),
        server_port,
        pins,
        pins_expire: pins_expire_millis
            .map(|millis| u64::try_from(millis.max(0) / 1000).unwrap_or(0)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Этапы открытия — те, что примет узел: `app …`, без лишних знаков
    /// (`gasapp-server-api/src/perf.rs`, `stage_name_ok`), и все разные.
    #[test]
    fn open_stages_are_distinct_app_stages() {
        let all = [
            OpenSource::Group,
            OpenSource::Hot,
            OpenSource::Warm,
            OpenSource::Cold,
            OpenSource::Shared,
            OpenSource::SharedHot,
        ]
        .map(open_stage);
        for stage in all {
            assert!(stage.starts_with("app tor open "), "{stage}");
            assert!(
                stage
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '(' | ')')),
                "{stage}"
            );
        }
        let distinct: std::collections::HashSet<_> = all.iter().collect();
        assert_eq!(distinct.len(), all.len());

        note_open(OpenSource::Cold, std::time::Duration::from_millis(7));
        assert!(crate::perf::unsent_has("app tor open cold (ms)"));
    }

    #[test]
    fn tor_readiness_is_recorded_once_per_start() {
        if let Ok(mut started) = STARTED.lock() {
            *started = Some((Instant::now(), true));
        }
        note_ready();
        assert!(crate::perf::unsent_has("app tor ready via bridges (ms)"));
        // Второй опрос готового Tor — не второе подключение.
        assert!(STARTED.lock().is_ok_and(|started| started.is_none()));
        note_ready();
    }

    fn settings(dir: &std::path::Path, host: &str, port: u16) -> FfiTorSettings {
        FfiTorSettings {
            state_dir: dir.join("state").to_string_lossy().into_owned(),
            cache_dir: dir.join("cache").to_string_lossy().into_owned(),
            trusted_prefix: None,
            server_host: host.to_owned(),
            server_port: port,
            bridges: Vec::new(),
            server_onion: None,
            site_onions: Vec::new(),
            pins: Vec::new(),
            pins_expire_millis: None,
        }
    }

    /// Пины: два и больше разобранных — TLS моста; меньше либо негодный —
    /// TLS ведёт платформа.
    #[test]
    fn front_needs_two_valid_pins() {
        let dir = std::env::temp_dir();
        let mut with = settings(&dir, "gasapp.example.org", 443);
        with.pins = vec![
            "MBTjAAasPRzKnp6gIy6c03Yf0VKluvRmF2pfpjwKHpo=".to_owned(),
            "s/tdAOmUzd8syaTuqfgGvFcn6DzA5Cmb+Vby1ST+U3Y=".to_owned(),
        ];
        with.pins_expire_millis = Some(1_900_000_000_000);
        let front = front_settings(&with).expect("TLS моста");
        assert_eq!(front.pins.len(), 2);
        assert_eq!(front.pins_expire, Some(1_900_000_000));

        let mut one = with.clone();
        one.pins.truncate(1);
        assert!(front_settings(&one).is_none());

        let mut broken = with;
        broken.pins.push("не base64".to_owned());
        assert!(front_settings(&broken).is_none());
    }

    /// Мост прямого подключения: без пинов либо сервера — не запускается
    /// (анонимные запросы ведёт платформа); с ними — один на процесс.
    #[test]
    fn a_direct_front_needs_pins_and_is_shared() {
        let mut settings = FfiDirectFrontSettings {
            server_host: "gasapp.example.org".to_owned(),
            server_port: 443,
            pins: vec!["MBTjAAasPRzKnp6gIy6c03Yf0VKluvRmF2pfpjwKHpo=".to_owned()],
            pins_expire_millis: None,
        };
        assert!(matches!(
            start_direct_front(settings.clone()),
            Err(FfiError::InvalidArgument)
        ));
        settings
            .pins
            .push("s/tdAOmUzd8syaTuqfgGvFcn6DzA5Cmb+Vby1ST+U3Y=".to_owned());
        let first = start_direct_front(settings.clone()).expect("мост");
        let second = start_direct_front(settings).expect("тот же мост");
        assert_eq!(first.port, second.port);
        assert_eq!(first.socks_password, second.socks_password);
        assert_eq!(first.front_host, gasapp_tor::FRONT_HOST);
        stop_direct_front();
    }

    /// 🔐 Без назначения мост не запускается.
    #[test]
    fn a_bridge_needs_a_server() {
        // Отказ — до любого обращения к каталогам.
        let dir = std::env::temp_dir();

        assert!(matches!(
            start_embedded_tor(settings(&dir, " ", 443)),
            Err(FfiError::InvalidArgument)
        ));
        assert!(matches!(
            start_embedded_tor(settings(&dir, "gasapp.example.org", 0)),
            Err(FfiError::InvalidArgument)
        ));
    }

    /// 🔐 Опечатка в onion-адресе сервера — отказ до запуска, а не Tor,
    /// который ведёт все соединения в никуда.
    #[test]
    fn a_bad_server_onion_is_refused_before_start() {
        let dir = std::env::temp_dir();

        for onion in [
            "notanonion:443",
            "abc.onion",
            "abc.onion:x",
            "abc.onion:443",
        ] {
            let mut bad = settings(&dir, "gasapp.example.org", 443);
            bad.server_onion = Some(onion.to_owned());

            assert!(
                matches!(start_embedded_tor(bad), Err(FfiError::InvalidArgument)),
                "принят onion {onion:?}"
            );
        }
    }

    /// ⚡ Onion-адрес сайта разбирается и ведёт домен туда;
    /// 🔐 опечатка — отказ, а не магазин без Tor или пустой экран.
    #[test]
    fn a_site_onion_is_parsed_and_typos_are_refused() {
        const ONION: &str = "wiek32zh2g2tf2sgjuat6r3s34ihfzqykqrqntmvn62jmsid3ew3vxqd.onion";

        let sites = site_allowlist(&[String::new(), format!("  shop.gasapp.eu = {ONION}:443  ")])
            .expect("адреса сайтов");
        assert!(sites.uses_onion());

        for bad in [
            "shop.gasapp.eu",
            "shop.gasapp.eu=notanonion:443",
            "shop.gasapp.eu=abc.onion:x",
            "localhost=wiek32zh2g2tf2sgjuat6r3s34ihfzqykqrqntmvn62jmsid3ew3vxqd.onion:443",
        ] {
            assert!(
                site_allowlist(&[bad.to_owned()]).is_none(),
                "принято {bad:?}"
            );
        }
    }

    /// 🔐 Код страны уходит в запрос к moat — негодный отвергается до сети.
    #[test]
    fn a_bad_country_is_refused_before_moat() {
        for country in ["rus", "r1", "\"}"] {
            assert!(
                matches!(
                    fetch_tor_bridges(Some(country.to_owned())),
                    Err(FfiError::InvalidArgument)
                ),
                "принята страна {country:?}"
            );
        }
    }
}

/// Вход Tor для сайтов мини-приложений ([`open_tor_web_port`]).
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiTorWebPort {
    /// Порт SOCKS5 на 127.0.0.1.
    pub port: u16,
    /// Логин SOCKS5; пусто — вход без пароля.
    pub username: Option<String>,
    /// Пароль SOCKS5.
    pub password: Option<String>,
}

/// Открывает вход Tor для сайтов мини-приложений: любой публичный адрес
/// на порту 443, у каждого сайта своя цепочка. `password` — с паролем
/// SOCKS5 (iOS); без пароля (WebView Android его не умеет) вход открыт
/// любому приложению устройства — держать его следует, только пока
/// мини-приложение на экране ([`close_tor_web_port`]).
///
/// # Errors
///
/// [`FfiError::Core`] — Tor не запущен ([`GasAppError::Network`]) либо
/// слушатель не поднялся.
#[uniffi::export]
pub fn open_tor_web_port(password: bool) -> Result<FfiTorWebPort, FfiError> {
    catch_unwind(AssertUnwindSafe(|| {
        let slot = TOR.lock().map_err(|_| FfiError::Panic)?;
        let tor = slot.as_ref().ok_or(FfiError::Core(GasAppError::Network))?;
        let web = tor
            .open_web_port(password)
            .map_err(|_| FfiError::Core(GasAppError::Network))?;
        let (username, password) = web
            .credentials
            .map_or((None, None), |(user, pass)| (Some(user), Some(pass)));
        Ok(FfiTorWebPort {
            port: web.port,
            username,
            password,
        })
    }))
    .unwrap_or(Err(FfiError::Panic))
}

/// Закрывает вход Tor для сайтов: мини-приложение закрыто.
#[uniffi::export]
pub fn close_tor_web_port() {
    let _ = catch_unwind(|| {
        if let Ok(slot) = TOR.lock() {
            if let Some(tor) = slot.as_ref() {
                tor.close_web_port();
            }
        }
    });
}

/// Сервер требует обновить приложение (ответил `426`): платформа
/// показывает экран «Обновите GasApp» вместо переписки.
#[uniffi::export]
pub fn update_required() -> bool {
    gasapp_net::client::update_required()
}

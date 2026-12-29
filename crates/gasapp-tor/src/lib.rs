// SPDX-License-Identifier: Apache-2.0

//! Встроенный Tor: Arti внутри приложения вместо Orbot (ADR-024,
//! раздел 23.18 плана).
//!
//! # Зачем
//!
//! Tor по умолчанию обязателен (сервер не должен знать адресов), но с
//! Orbot это означало «поставьте ещё одно приложение и держите его
//! включённым». Встроенный Tor работает из коробки.
//!
//! # Как
//!
//! Сеть в проекте открывает платформа (`gasapp-net::proxy`): её TLS
//! и пиннинг остаются в силе. Поэтому этот крейт не заменяет
//! транспорт, а делает то же, что делал Orbot, — поднимает SOCKS5 на
//! 127.0.0.1, только внутри процесса и на случайном порту. Платформа
//! подключается к нему, как прежде к Orbot; TLS идёт сквозь Tor до
//! самого сервера.
//!
//! # 🔐 Ограничения моста
//!
//! * Слушает только 127.0.0.1, порт случайный.
//! * Пускает только к назначениям из списка — к серверу GasApp
//!   ([`socks::Allowlist`]). Локальный адрес на Android общий для всех
//!   приложений; без списка мост был бы открытым Tor-прокси для любого
//!   из них.
//! * Имена хостов разрешает выходной узел Tor, не устройство.
//! * Адреса назначений в журнал не пишутся.
//!
//! # Чего это НЕ меняет
//!
//! Tor прячет адрес от сервера, но не факт использования Tor от
//! провайдера. Там, где Tor блокируют, — мосты `WebTunnel` ([`webtunnel`],
//! свой клиент в этом крейте); свежие мосты — от Tor Project ([`moat`]).

mod bridge;
mod descriptors;
mod direct;
mod dropped;
mod excerpt;
mod front;
mod hedge;
mod meek;
pub mod moat;
mod shared;
mod sites;
#[cfg(feature = "small")]
pub mod small;
pub mod socks;
pub mod webtunnel;
mod wire;

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arti_client::config::pt::TransportConfigBuilder;
use arti_client::config::{BoolOrAuto, BridgeConfigBuilder, CfgPath, TorClientConfigBuilder};
use arti_client::{BootstrapBehavior, DataStream, IsolationToken, StreamPrefs, TorClient};
use arti_client::{HasKind as _, TorClientConfig};
use futures::StreamExt as _;
use tokio::net::TcpListener;
use tokio::runtime::Runtime;
use tokio::sync::watch;
use tor_rtcompat::RuntimeSubstExt as _;

pub use direct::DirectFront;
pub use dropped::drop_group;
pub use front::{FrontSettings, FRONT_HOST, FRONT_PORT};
pub use socks::{Allowlist, OnionError};

use bridge::Connector;
use socks::Target;

/// Откуда цепочка у потока к серверу ([`observe_opens`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenSource {
    /// Цепочка разговора (`Target::group`), ещё свежая.
    Group,
    /// Из запаса — с уже открытым потоком.
    Hot,
    /// Из запаса — изоляция с готовой цепочкой встречи.
    Warm,
    /// Запас пуст: цепочка строится с нуля (секунды через Tor).
    Cold,
    /// Общая цепочка подписанных запросов.
    Shared,
    /// Общая цепочка — с потоком, открытым заранее (`shared.rs`).
    SharedHot,
}

/// Кому сообщать об открытых потоках ([`observe_opens`]).
static OPEN_OBSERVER: std::sync::OnceLock<fn(OpenSource, Duration)> = std::sync::OnceLock::new();

/// Сообщать об открытых через Tor потоках к серверу: откуда цепочка и
/// сколько ждали открытия. Один наблюдатель на процесс — замеры скорости
/// (`gasapp-ffi`); повторный вызов ничего не меняет.
///
/// 🔴 Зачем: размер запаса прогретых цепочек (`WARM_POOL`) подбирался
/// на глаз — «три не хватало, шести тоже». Как часто запас пуст и
/// сообщение ждёт постройки с нуля, не было видно нигде. Теперь видно,
/// и запас поднимается по замерам, а не наугад: каждая лишняя цепочка —
/// это и батарея, и цепочка встречи, которую строит onion-сервис сервера.
pub fn observe_opens(observer: fn(OpenSource, Duration)) {
    let _ = OPEN_OBSERVER.set(observer);
}

/// Рантайм клиента Tor: обычный, но соединения до узлов — свои (`wire.rs`).
type Rt = tor_rtcompat::CompoundRuntime<
    tor_rtcompat::PreferredRuntime,
    tor_rtcompat::PreferredRuntime,
    tor_rtcompat::PreferredRuntime,
    wire::Wire,
    tor_rtcompat::PreferredRuntime,
    tor_rtcompat::PreferredRuntime,
    tor_rtcompat::PreferredRuntime,
>;

/// Первая пауза между попытками бутстрапа; дальше удваивается.
const RETRY_FIRST: Duration = Duration::from_secs(5);

/// Сколько ждать остановки задач при остановке Tor.
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);

/// Предел паузы между попытками бутстрапа.
const RETRY_MAX: Duration = Duration::from_mins(1);

/// Сколько изоляций держать прогретыми для анонимных соединений с
/// onion-сервисом сервера ([`WarmPool`]). Сообщение — discovery и конверт,
/// ответ собеседнику — ещё квитанция. Трёх хватало на полтора сообщения:
/// в живой переписке запас кончался, и следующее соединение строило
/// цепочку встречи с нуля — 5–15 секунд на сообщение. Шести тоже не
/// хватало: квитанции, копии своим устройствам и фото профиля берут из
/// того же запаса, и в живой переписке сообщение снова ждало постройки
/// (2026-12, «первое — 5 секунд, остальные по 10»). Теперь запросы идут
/// и пачками (части файла, все устройства собеседника) — запас больше.
const WARM_POOL: usize = 12;

/// Запас, пока приложение свёрнуто ([`EmbeddedTor::set_foreground`]).
/// 🔋 Полный запас перестраивается каждые [`WARM_MAX_AGE`] — двенадцать
/// цепочек встречи за восемь минут, пока телефон лежит в кармане. В фоне
/// держатся три: первое сообщение после возврата уходит без постройки,
/// а остальной запас добирается по четыре постройки сразу, пока человек
/// читает.
const WARM_BACKGROUND: usize = 3;

/// Меньше стольких прогретых — запас на исходе: короткие паузы между
/// постройками и по две в пути сразу.
const WARM_LOW: usize = 6;

/// Меньше стольких — [`WARM_PARALLEL`] построек в пути сразу: одна
/// постройка — 5–15 секунд, и по одной-две пустой запас не догонял
/// переписку.
const WARM_CRITICAL: usize = 3;

/// Сколько построек держать в пути, пока запас почти пуст (после смены
/// сети и долгого фона он пуст весь). Каждая готовая цепочка идёт в запас
/// сразу, не дожидаясь соседних: прежде постройки шли пачкой по три,
/// и все три ждали самую медленную. У Arti своё состояние onion-сервиса на
/// каждую изоляцию — дескриптор качается заново, — поэтому разброс велик:
/// одна готова за пять секунд, другая за пятнадцать.
const WARM_PARALLEL: usize = 4;

/// Предел одной постройки запаса: дольше — её место в очереди построек
/// занимает новая. Arti держит свои сроки на каждый шаг, но цепочка,
/// которая строится минуту, запросу всё равно не годится.
const WARM_BUILD_TIMEOUT: Duration = Duration::from_mins(1);

/// Сколько прогретая изоляция годна: Arti держит цепочку встречи десять
/// минут после последнего использования (`tor-hsclient`,
/// `RETAIN_CIRCUIT_AFTER_LAST_USE`), берём с запасом.
const WARM_MAX_AGE: Duration = Duration::from_mins(8);

/// Как часто пул проверяет, не устарели ли прогретые изоляции.
const WARM_CHECK: Duration = Duration::from_mins(1);

/// Сколько потоков держать открытыми, пока ждут отправку ([`WarmPool::arm`]).
/// Шесть: discovery, конверт, квитанция и второе устройство собеседника
/// (конверты всем устройствам уходят одновременно) — и так в двух живых
/// переписках сразу: с четырьмя запас кончался, и отправка ждала открытия
/// потока через Tor.
const HOT_STREAMS: usize = 6;

/// Сколько открытый поток годен — меньше 90 секунд, после которых nginx
/// входа закрывает соединение, не дождавшись запроса
/// (`client_header_timeout` в `server/deploy/nginx/gasapp.conf`). Плюс
/// случайные до 2 секунд, чтобы потоки разных изоляций не
/// переоткрывались одной пачкой.
///
/// Прежде здесь стояло 8 секунд, потому что узел рвал соединение через
/// 15. Выходило, что любая пауза в переписке дольше десяти секунд —
/// а это обычная пауза, пока человек читает и печатает, — и следующее
/// сообщение снова платило за открытие потока и рукопожатие TLS, то есть
/// 5–15 секунд через Tor. Предел на узле поднят до 90 с, и запас теперь
/// переживает разговор, а не одну реплику.
const HOT_MAX_AGE: Duration = Duration::from_secs(70);

/// Сколько держать потоки открытыми после подсказки платформы. Три
/// минуты: пауза между репликами в живой переписке бывает и минутой, а
/// держать открытый поток дешевле, чем строить его заново.
const HOT_FOR: Duration = Duration::from_mins(3);

/// Как часто проверять открытые потоки, пока пул «горячий».
const HOT_CHECK: Duration = Duration::from_secs(1);

/// Во сколько раз медленнее медианы цепочка считается медленной и уходит
/// из запаса ([`WarmPool::measured`]).
const SLOW_FACTOR: u32 = 2;

/// Сколько замеренных цепочек нужно, чтобы судить о медиане.
const SLOW_MIN_SAMPLES: usize = 3;

/// Предел открытия одного потока для запаса.
const HOT_CONNECT_TIMEOUT: Duration = Duration::from_secs(20);

/// Сколько живёт цепочка группы изоляции (`Target::group`). Минута:
/// решение владельца 2026-12-12 — «одна цепочка на чат на минуту».
/// Дольше — и долгая переписка собралась бы для сервера в одну нить;
/// короче — и запас снова не догонял бы живой разговор.
const GROUP_MAX_AGE: Duration = Duration::from_mins(1);

/// ⚡ Сколько молчания после запроса через Tor — мёртвый путь
/// (`bridge::StallClock`): ответ по живой цепочке приходит за круг,
/// секунды даже на 3G; молчание в несколько раз дольше — цепочка умерла
/// (сменилась вышка, скачок 4G↔5G), и ждать таймаута платформы (45 с)
/// незачем.
const TOR_STALL_AFTER: Duration = Duration::from_secs(10);

/// ⚡ Копия запроса через Tor запасной цепочкой (`hedge`) — не раньше
/// этого: по живой цепочке ответ приходит за 0,3–0,6 с (замер 2026-12-29).
/// Дальше срок следует за недавними кругами (два обычных), но не дольше
/// [`TOR_HEDGE_CEILING`].
const TOR_HEDGE_FLOOR: Duration = Duration::from_millis(1_200);

/// Раньше этого рядом с открывающимся потоком не строится ещё один путь с
/// нуля: после смены сети своя цепочка готова через две-три секунды, и
/// вторая лишь спорила бы с ней за канал. Готовая из запаса берётся раньше
/// (`bridge::worth_a_spare`).
const TOR_CONNECT_HEDGE_FLOOR: Duration = Duration::from_secs(4);

/// Дольше этого копию не откладывать даже на медленной сети: заметно
/// раньше «зависло» ([`TOR_STALL_AFTER`]).
const TOR_HEDGE_CEILING: Duration = Duration::from_secs(6);

/// ⚡ Сколько ждать хоть байта от линии сразу после возврата в приложение:
/// пока оно спало, соединение до узла Tor умирает чаще всего, а человек
/// смотрит на экран. Живая линия отзывается за доли секунды.
const LINE_SILENT_ON_RETURN: Duration = Duration::from_millis(2_500);

/// Сколько после возврата считать его недавним.
const RETURN_WINDOW: Duration = Duration::from_secs(15);

/// Настройки встроенного Tor.
#[derive(Debug, Clone)]
pub struct TorSettings {
    /// Каталог состояния Arti (охранные узлы и прочее — важно сохранять:
    /// постоянные охранные узлы защищают от части атак на анонимность).
    pub state_dir: PathBuf,
    /// Каталог кеша Arti (консенсус, дескрипторы).
    pub cache_dir: PathBuf,
    /// Каталог, который вместе с предками не проверяется на права доступа.
    ///
    /// На Android каталоги приложения принадлежат системе либо открыты
    /// на запись группе приложения, и проверка Arti их бы отвергла, хотя
    /// чужим приложениям они недоступны. Всё внутри него проверяется
    /// как обычно.
    pub trusted_prefix: Option<PathBuf>,
    /// Куда мост пускает.
    pub destinations: Allowlist,
    /// Куда пускает вход для сайтов мини-приложений
    /// ([`EmbeddedTor::open_web_port`]): [`Allowlist::web`], возможно с
    /// onion-адресами сайтов из сборки ([`Allowlist::via_onion`]).
    pub sites: Allowlist,
    /// Мосты Tor — строки вида `obfs4 1.2.3.4:443 FINGERPRINT cert=…`
    /// (приставка `Bridge` допустима). Пусто — прямое подключение к сети
    /// Tor.
    ///
    /// ⚠️ Там, где Tor блокируют (Россия, Иран, Китай и др.), без мостов
    /// бутстрап не идёт: каналы до узлов открываются, но трафик режут.
    pub bridges: Vec<String>,
    /// Подключаемые транспорты (PT), через которые идут мосты.
    pub transports: Vec<Transport>,
    /// ⚠️ Мосты `WebTunnel` на частных адресах — только для проверки со
    /// своим мостом в локальной сети. Платформа это поле не выставляет.
    pub allow_private_bridges: bool,
    /// TLS до сервера в самом мосте ([`FRONT_HOST`], `front.rs`): платформа
    /// говорит с мостом открытым HTTP, и TLS открывается заранее, вместе с
    /// потоком. `None` — TLS ведёт платформа, как прежде.
    pub front: Option<FrontSettings>,
}

/// Подключаемый транспорт: как добраться до моста.
#[derive(Debug, Clone)]
pub enum Transport {
    /// Бинарник PT, который Arti запускает сам.
    Managed {
        /// Протоколы, которые он даёт (`obfs4`, `snowflake`, `webtunnel`…).
        protocols: Vec<String>,
        /// Путь к исполняемому файлу.
        path: PathBuf,
        /// Аргументы командной строки.
        arguments: Vec<String>,
    },
    /// PT, уже запущенный платформой: SOCKS на локальном порту
    /// (на Android — `IPtProxy`).
    Local {
        /// Протоколы, которые он даёт.
        protocols: Vec<String>,
        /// Его адрес.
        proxy: SocketAddr,
    },
}

/// Состояние встроенного Tor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TorStatus {
    /// Подключается к сети Tor.
    Starting {
        /// Готовность, 0–100.
        percent: u8,
        /// Бутстрап застрял: нет сети, часы сбиты или Tor заблокирован.
        stalled: bool,
    },
    /// Готов пропускать соединения.
    Ready,
}

/// Отказ запуска.
#[derive(Debug, thiserror::Error)]
pub enum TorError {
    /// Список назначений пуст: мост никого никуда не пустил бы.
    #[error("tor: no destinations")]
    NoDestinations,
    /// Настройки Arti не собрались (каталоги, права).
    #[error("tor: configuration")]
    Config,
    /// Рантайм или слушатель не поднялись.
    #[error("tor: runtime")]
    Runtime,
}

/// Работающий встроенный Tor.
///
/// Живёт, пока жив объект: при уничтожении рантайм останавливается,
/// и мост закрывается.
pub struct EmbeddedTor {
    port: u16,
    /// Порт для анонимных запросов: каждое соединение — своя цепочка.
    isolated_port: u16,
    status: watch::Receiver<TorStatus>,
    /// Мосты, с которыми запущен.
    bridges: Vec<String>,
    /// Каталоги состояния и кеша Arti ([`EmbeddedTor::excerpt`]).
    dirs: (PathBuf, PathBuf),
    /// Логин и пароль SOCKS5 моста.
    socks_credentials: (String, String),
    /// Клиент Tor — для входа сайтов ([`EmbeddedTor::open_web_port`]).
    client: Arc<TorClient<Rt>>,
    /// Прогретые изоляции анонимного порта ([`EmbeddedTor::prepare_send`]).
    warm: Arc<WarmPool>,
    /// Пути, которые смена сети и зависший поток выбрасывают ([`Paths`]).
    paths: Arc<Paths>,
    /// Входы моста ([`EmbeddedTor::reopen_ports`]).
    ports: Ports,
    /// Мосты `WebTunnel`: у их клиента свой порт, адрес которого знает Arti.
    tunnel: bool,
    /// TLS до сервера ведёт мост ([`EmbeddedTor::tls_front`]).
    front: bool,
    /// Открытый вход для сайтов мини-приложений.
    web: std::sync::Mutex<Option<WebSession>>,
    /// Куда пускает вход для сайтов (`TorSettings::sites`).
    sites: Arc<Allowlist>,
    /// Onion-сайты из сборки: общая изоляция и заранее открытый поток
    /// ([`EmbeddedTor::warm_sites`]).
    site_warm: Arc<sites::Sites<DataStream>>,
    /// `Option` — чтобы [`Drop`] мог остановить рантайм с таймаутом.
    runtime: Option<Runtime>,
}

/// Входы моста — и всё, чтобы открыть их заново на тех же номерах
/// ([`EmbeddedTor::reopen_ports`]).
struct Ports {
    shared: Arc<Arti<Rt>>,
    isolated: Arc<Arti<Rt>>,
    destinations: Arc<Allowlist>,
    credentials: Arc<socks::Credentials>,
    /// Задачи, которые слушают порты.
    tasks: std::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

impl Ports {
    /// Слушать оба порта: без изоляции и анонимный.
    fn serve(
        &self,
        runtime: &Runtime,
        shared: TcpListener,
        isolated: TcpListener,
    ) -> [tokio::task::JoinHandle<()>; 2] {
        [
            runtime.spawn(bridge::serve(
                shared,
                Arc::clone(&self.shared),
                Arc::clone(&self.destinations),
                Some(Arc::clone(&self.credentials)),
            )),
            runtime.spawn(bridge::serve(
                isolated,
                Arc::clone(&self.isolated),
                Arc::clone(&self.destinations),
                Some(Arc::clone(&self.credentials)),
            )),
        ]
    }
}

/// Снять прежние входы и занять те же номера. Задача, которая слушает
/// мёртвый сокет, держит его вечно (`bridge::serve` переживает сбои
/// `accept`), поэтому сначала она снимается — и только когда снята, номер
/// свободен. Открытые соединения — свои задачи, их это не трогает.
async fn rebind(
    old: Vec<tokio::task::JoinHandle<()>>,
    port: u16,
    isolated_port: u16,
) -> Option<(TcpListener, TcpListener)> {
    for task in old {
        task.abort();
        let _ = task.await;
    }
    let shared = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await.ok()?;
    let isolated = TcpListener::bind((Ipv4Addr::LOCALHOST, isolated_port))
        .await
        .ok()?;
    Some((shared, isolated))
}

/// Открытый вход для сайтов мини-приложений.
struct WebSession {
    port: WebPort,
    task: tokio::task::JoinHandle<()>,
}

/// Вход для сайтов мини-приложений ([`EmbeddedTor::open_web_port`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebPort {
    /// Порт SOCKS5 на 127.0.0.1.
    pub port: u16,
    /// Логин и пароль SOCKS5; `None` — вход без пароля (`WebView` Android
    /// не умеет пароль прокси).
    pub credentials: Option<(String, String)>,
}

impl Drop for EmbeddedTor {
    /// Останавливает рантайм: задачи Arti и мосты закрываются, блокировка
    /// каталога состояния снимается — следующий запуск (например, уже
    /// с мостами) её получит.
    fn drop(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_timeout(SHUTDOWN_TIMEOUT);
        }
    }
}

impl std::fmt::Debug for EmbeddedTor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EmbeddedTor")
            .field("port", &self.port)
            .field("status", &self.status())
            .finish_non_exhaustive()
    }
}

impl EmbeddedTor {
    /// Запускает Tor и мост.
    ///
    /// Возвращается сразу: порт уже слушает, а бутстрап идёт в фоне.
    /// Соединение, пришедшее до готовности, ждёт её.
    ///
    /// # Errors
    ///
    /// [`TorError`] — пустой список назначений, негодные каталоги либо
    /// не поднялся рантайм.
    pub fn start(settings: TorSettings) -> Result<Self, TorError> {
        if settings.destinations.is_empty() {
            return Err(TorError::NoDestinations);
        }

        let mut settings = settings;

        // Arti требует, чтобы приложение выбрало провайдера TLS.
        // Повторная установка (второй запуск в процессе) — не ошибка.
        let _ = rustls::crypto::ring::default_provider().install_default();

        let runtime = tor_runtime()?;

        // Мосты WebTunnel обслуживает свой клиент в этом же процессе
        // (`webtunnel`): Arti видит его как запущенный PT.
        let tunnel_targets = webtunnel::Targets::from_bridge_lines(&settings.bridges)
            .allow_private(settings.allow_private_bridges);

        let (listener, isolated_listener, tunnel) = runtime.block_on(async {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .map_err(|_| TorError::Runtime)?;
            let isolated_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .map_err(|_| TorError::Runtime)?;
            let tunnel = pt_listener(!tunnel_targets.is_empty()).await?;

            Ok::<_, TorError>((listener, isolated_listener, tunnel))
        })?;

        if let Some(tunnel) = &tunnel {
            settings.transports.push(Transport::Local {
                protocols: vec![webtunnel::TRANSPORT.to_owned()],
                proxy: tunnel.local_addr().map_err(|_| TorError::Runtime)?,
            });
        }

        let config = client_config(&settings)?;

        // Адрес точек знакомства сервера — с прошлого запуска
        // (`descriptors.rs`): холодный старт не качает его заново.
        tor_hsclient::set_desc_store(Arc::new(descriptors::Descriptors::new(
            settings.cache_dir.clone(),
        )));

        let wire = wire::Wire::default();
        let client = runtime.block_on(async { tor_client(config, &wire) })?;

        let tunnel_used = tunnel.is_some();
        if let Some(tunnel) = tunnel {
            runtime.spawn(webtunnel::serve(tunnel, Arc::new(tunnel_targets)));
        }

        let port = listener.local_addr().map_err(|_| TorError::Runtime)?.port();
        let isolated_port = isolated_listener
            .local_addr()
            .map_err(|_| TorError::Runtime)?
            .port();
        let (status_tx, status) = watch::channel(TorStatus::Starting {
            percent: 0,
            stalled: false,
        });

        runtime.spawn(watch_bootstrap(Arc::clone(&client), status_tx));
        runtime.spawn(keep_bootstrapping(Arc::clone(&client)));
        // 🔐 Пароль моста — случайный на каждый запуск: знает его только
        // этот процесс (см. `socks::Credentials`).
        let (username, password) = (random_token(), random_token());
        let credentials = Arc::new(socks::Credentials::new(&username, &password));

        let (destinations, front) = with_front(settings.destinations, settings.front.as_ref())?;
        let destinations = Arc::new(destinations);

        // Прогрев onion-сервиса сервера: первая встреча — это дескриптор
        // и цепочки встречи, десятки секунд. Без прогрева их ждал первый
        // настоящий запрос (регистрация) и не укладывался в таймаут.
        for (host, port) in destinations.onion_targets() {
            runtime.spawn(warm_onion(Arc::clone(&client), host, port));
        }

        let warm = spawn_warm_pool(
            &runtime,
            &client,
            destinations.onion_targets(),
            front.clone(),
            &wire,
        );

        let paths = Paths::new(Arc::clone(&warm), wire);

        // ⚡ Общая цепочка подписанных запросов — с потоком, открытым
        // заранее (`shared.rs`): приём после входа в приложение не ждёт
        // постройки цепочки встречи, потока и TLS.
        if let Some(target) = destinations.onion_targets().into_iter().next() {
            runtime.spawn(keep_shared(
                Arc::clone(&client),
                Arc::clone(&paths),
                target,
                front.clone(),
            ));
        }

        let ports = Ports {
            shared: Arti::new(&client, false, front.clone(), &paths),
            isolated: Arti::new(&client, true, front.clone(), &paths),
            destinations,
            credentials,
            tasks: std::sync::Mutex::new(Vec::new()),
        };
        let serving = ports.serve(&runtime, listener, isolated_listener);
        if let Ok(mut tasks) = ports.tasks.lock() {
            tasks.extend(serving);
        }

        Ok(Self {
            port,
            isolated_port,
            status,
            bridges: settings.bridges,
            dirs: (settings.state_dir, settings.cache_dir),
            socks_credentials: (username, password),
            client,
            warm,
            paths,
            ports,
            tunnel: tunnel_used,
            front: front.is_some(),
            web: std::sync::Mutex::new(None),
            site_warm: Arc::new(sites::Sites::new(
                settings.sites.onion_targets(),
                Instant::now(),
            )),
            sites: Arc::new(settings.sites),
            runtime: Some(runtime),
        })
    }

    /// Скоро анонимный запрос — сообщение, квитанция, «печатает»: человек
    /// набирает текст, нажал «Отправить» или получил сообщение.
    ///
    /// На `HOT_FOR` пул держит `HOT_STREAMS` потоков к onion-сервису
    /// уже открытыми, каждый на своей прогретой изоляции. Запрос, который
    /// возьмёт такой поток, начинает сразу с TLS: на круг через Tor меньше
    /// (было три — поток, TLS, запрос; стало два).
    ///
    /// 🔐 Одна изоляция — по-прежнему одно соединение с данными. Поток,
    /// которому не досталось запроса, закрывается пустым, без единого байта:
    /// серверу он ничего не говорит и ни с чем не связывает.
    ///
    /// Не ждёт и ничего не блокирует: зовётся из потока отправки.
    pub fn prepare_send(&self) {
        // (TLS моста — см. `tls_front`: тогда открытый поток приходит уже
        // с TLS, и остаётся один круг — сам запрос.)
        if let Some(until) = Instant::now().checked_add(HOT_FOR) {
            self.warm.arm(until);
        }
    }

    /// Сеть устройства сменилась (Wi-Fi ↔ мобильная, новая точка, новый
    /// адрес той же сотовой сети) либо запрос через Tor завис: цепочки,
    /// построенные заранее, и открытые на них потоки шли через прежнюю и
    /// мертвы, а пул считал их готовыми — первые запросы после смены висели
    /// до таймаута. Пул сбрасывается и сразу строится заново: первая
    /// постройка — без паузы, в пути до [`WARM_PARALLEL`], постройки
    /// прежней сети в запас не попадают.
    ///
    /// ⚡ Цепочки разговоров (группы, минута на чат) — тоже: прежде они
    /// переживали смену сети, и отправка в открытый чат сразу после
    /// скачка шла по мёртвой цепочке до таймаута платформы (45 с), а всё
    /// набранное за это время уходило пачкой.
    ///
    /// Общая цепочка подписанных запросов — новая, и поток ею открывается
    /// сразу (`shared.rs`): приём после скачка не ждёт постройки.
    ///
    /// ⚡ И соединения до узлов Tor — новые (`wire.rs`): прежние шли по
    /// прежней сети, и цепочки, строящиеся поверх мёртвого, ждали бы таймаута.
    ///
    /// Не ждёт: зовётся из потока платформы.
    pub fn network_changed(&self) {
        if let Some(runtime) = self.runtime.as_ref() {
            new_network(runtime.handle(), &self.client, &self.paths);
        }
        self.site_warm.reset();
    }

    /// То же, что [`EmbeddedTor::network_changed`], но общая цепочка
    /// подписанных запросов остаётся: её минуту назад построил пуш
    /// ([`EmbeddedTor::push_wake`]), и приём после нажатия на уведомление
    /// идёт по ней, без новой встречи с onion-сервисом. Не ждёт.
    pub fn network_changed_keep_shared(&self) {
        self.paths.reset_keep_shared();
        self.site_warm.reset();
    }

    /// Пуш о новом сообщении разбудил свёрнутое приложение (iOS): общая
    /// цепочка подписанных запросов строится сейчас и держит поток к
    /// сервису открытым, пока человек видит уведомление и нажимает на
    /// него, — приём очереди после входа идёт по готовой цепочке. `stale`
    /// — прежние цепочки мертвы (долгий фон): общая берётся новая.
    ///
    /// 🔐 Только общая цепочка: ею и так ходят подписанные запросы этого
    /// устройства (приём очереди), сервер знает, чьи они. Запас анонимных
    /// изоляций по пушу не строится: цепочки, появившиеся через секунду
    /// после пуша этому устройству, сервер связал бы с ним, а по ним потом
    /// уходили бы запечатанные конверты. Не ждёт.
    pub fn push_wake(&self, stale: bool) {
        if stale {
            self.paths.shared.rotate();
        }
        self.paths.shared.set_background(false);
    }

    /// Порты моста заново, на тех же номерах, — Tor и его цепочки остаются.
    ///
    /// ⚡ iOS забирает слушающие сокеты приостановленного приложения: после
    /// фона порт моста мёртв, хотя Tor в памяти жив (каталог, охранные
    /// узлы, цепочки встречи). Прежде за мёртвый порт перезапускался весь
    /// Tor — и каждый вход после фона ждал загрузки каталога и всех
    /// цепочек с нуля. Теперь — только порты.
    ///
    /// `false` — не вышло (номер занят, мосты `WebTunnel` со своим портом,
    /// который знает Arti): тогда Tor перезапускается целиком, как прежде.
    pub fn reopen_ports(&self) -> bool {
        if self.tunnel {
            return false;
        }
        let Some(runtime) = self.runtime.as_ref() else {
            return false;
        };
        let Ok(mut tasks) = self.ports.tasks.lock() else {
            return false;
        };
        let old = std::mem::take(&mut *tasks);
        let Some((shared, isolated)) = runtime.block_on(rebind(old, self.port, self.isolated_port))
        else {
            return false;
        };
        tasks.extend(self.ports.serve(runtime, shared, isolated));
        true
    }

    /// Приложение на экране (`true`) или свёрнуто. 🔋 Свёрнутому — малый
    /// запас прогретых цепочек (`WARM_BACKGROUND`) и ни одного открытого
    /// потока; вернули — запас добирается сразу, а поток общей цепочки
    /// открывается тут же (`shared.rs`). Не ждёт.
    pub fn set_foreground(&self, foreground: bool) {
        self.warm.set_background(!foreground);
        self.paths.shared.set_background(!foreground);
        if foreground {
            self.paths.note_return();
        } else {
            self.site_warm.cool();
        }
    }

    /// Скоро откроют мини-приложение: на экране чат с его кнопкой либо
    /// открывается само окно. Onion-сайты из сборки (`TorSettings::sites`)
    /// прогреваются **той изоляцией, которой потом пойдут страницы**, и
    /// `sites::SITE_HOT_FOR` к каждому держится поток, открытый заранее.
    /// Окно открывается на готовой цепочке встречи, а первое соединение
    /// страницы начинается сразу с TLS. Подробнее и 🔐 — в `sites.rs`.
    ///
    /// Повторная подсказка только продлевает срок. Не ждёт.
    pub fn warm_sites(&self) {
        let Some(runtime) = self.runtime.as_ref() else {
            return;
        };
        for key in self.site_warm.arm(Instant::now()) {
            runtime.spawn(keep_site(
                Arc::clone(&self.client),
                Arc::clone(&self.site_warm),
                key,
            ));
        }
    }

    /// Адрес и порт, по которым платформа говорит с сервером через мост
    /// открытым HTTP (мост ведёт TLS сам, `front.rs`); `None` — TLS ведёт
    /// платформа.
    #[must_use]
    pub fn tls_front(&self) -> Option<(&'static str, u16)> {
        self.front.then_some((FRONT_HOST, FRONT_PORT))
    }

    /// Открывает вход для сайтов мини-приложений: SOCKS5 на 127.0.0.1,
    /// любой публичный адрес на порту 443 ([`Allowlist::web`]), у каждого
    /// сайта своя цепочка Tor (сайты не свяжут посетителя по выходному
    /// узлу). Уже открыт — тот же.
    ///
    /// Сайт с onion-адресом из сборки (`TorSettings::sites`) идёт туда
    /// без выходного узла, и его сервис прогревается сразу при
    /// открытии входа.
    ///
    /// `password` — вход с паролем (iOS умеет пароль прокси у `WebView`).
    /// Без пароля вход доступен любому приложению устройства, поэтому
    /// держать его открытым следует, только пока мини-приложение на экране
    /// ([`EmbeddedTor::close_web_port`]).
    ///
    /// # Errors
    ///
    /// [`TorError::Runtime`] — слушатель не поднялся.
    pub fn open_web_port(&self, password: bool) -> Result<WebPort, TorError> {
        let mut slot = self.web.lock().map_err(|_| TorError::Runtime)?;
        if let Some(session) = slot.as_ref() {
            if session.port.credentials.is_some() == password && !session.task.is_finished() {
                return Ok(session.port.clone());
            }
        }
        if let Some(previous) = slot.take() {
            previous.task.abort();
        }
        let runtime = self.runtime.as_ref().ok_or(TorError::Runtime)?;
        let listener = runtime
            .block_on(TcpListener::bind((Ipv4Addr::LOCALHOST, 0)))
            .map_err(|_| TorError::Runtime)?;
        let port = listener.local_addr().map_err(|_| TorError::Runtime)?.port();
        let credentials = password.then(|| (random_token(), random_token()));
        let check = credentials
            .as_ref()
            .map(|(user, pass)| Arc::new(socks::Credentials::new(user, pass)));
        // ⚡ Прогрев onion-сайтов из сборки — той изоляцией, которой пойдут
        // страницы (`sites.rs`). Обычно он уже начат подсказкой из чата.
        self.warm_sites();

        let task = runtime.spawn(bridge::serve(
            listener,
            Arc::new(WebArti {
                client: Arc::clone(&self.client),
                isolation: std::sync::Mutex::new(std::collections::HashMap::new()),
                sites: Arc::clone(&self.site_warm),
            }),
            Arc::clone(&self.sites),
            check,
        ));
        let opened = WebPort { port, credentials };
        *slot = Some(WebSession {
            port: opened.clone(),
            task,
        });
        Ok(opened)
    }

    /// Закрывает вход для сайтов: новые соединения не принимаются.
    pub fn close_web_port(&self) {
        if let Ok(mut slot) = self.web.lock() {
            if let Some(session) = slot.take() {
                session.task.abort();
            }
        }
    }

    /// Порт моста на 127.0.0.1.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// Порт моста для анонимных запросов: каждое соединение идёт своей
    /// цепочкой Tor (см. `Arti::isolated`).
    #[must_use]
    pub const fn isolated_port(&self) -> u16 {
        self.isolated_port
    }

    /// Логин и пароль SOCKS5 моста — их обязан предъявить каждый,
    /// кто подключается к [`EmbeddedTor::port`] и
    /// [`EmbeddedTor::isolated_port`].
    #[must_use]
    pub fn socks_credentials(&self) -> (&str, &str) {
        (&self.socks_credentials.0, &self.socks_credentials.1)
    }

    /// Мосты, с которыми запущен (пусто — без мостов).
    #[must_use]
    pub fn bridges(&self) -> &[String] {
        &self.bridges
    }

    /// Текущее состояние.
    #[must_use]
    pub fn status(&self) -> TorStatus {
        *self.status.borrow()
    }

    /// Выдержка из каталога сети для расширения уведомлений iOS
    /// (`excerpt.rs`): им оно ходит через Tor, когда приложение закрыто.
    /// Без сети. `None` — Tor ещё не готов.
    ///
    /// ⚠️ Читает файлы и перебирает каталог: не на главном потоке.
    #[must_use]
    pub fn excerpt(&self) -> Option<String> {
        let netdir = self.client.known_network()?;
        let guards = std::fs::read_to_string(self.dirs.0.join("state").join("guards.json"));
        let onion = self.ports.destinations.onion_targets().into_iter().next();
        let hsdirs = onion
            .map(|(host, _)| excerpt::hsdirs(&netdir, &host))
            .unwrap_or_default();
        excerpt::excerpt(
            &netdir,
            &guards.ok()?,
            &descriptors::Descriptors::new(self.dirs.1.clone()).all(),
            &hsdirs,
            !self.bridges.is_empty(),
        )
    }
}

/// Сеть сменилась или умерла: соединения до узлов обрываются, пути поверх них
/// — на выброс, и всё нужное сразу строится заново. Не ждёт.
fn new_network<R: tor_rtcompat::Runtime>(
    runtime: &tokio::runtime::Handle,
    client: &Arc<TorClient<R>>,
    paths: &Paths,
) {
    paths.wire.cut();
    new_paths(runtime, client, paths);
}

/// Пути заново после обрыва соединений до узлов ([`new_network`]).
fn new_paths<R: tor_rtcompat::Runtime>(
    runtime: &tokio::runtime::Handle,
    client: &Arc<TorClient<R>>,
    paths: &Paths,
) {
    // 🔐 Обрыв — не вина охранного узла: без этого Arti счёл бы его
    // недоступным и полминуты ходил бы через другой.
    let client = Arc::clone(client);
    runtime.spawn(async move {
        tokio::time::sleep(GUARDS_RETRIABLE_AFTER).await;
        client.mark_guards_retriable();
    });
    paths.reset();
}

/// Когда вернуть охранным узлам доверие после обрыва: Arti успевает записать
/// им отказ за миллисекунды, а новые цепочки начнутся чуть позже
/// ([`wire::Wire::settle`]).
const GUARDS_RETRIABLE_AFTER: Duration = Duration::from_millis(15);

/// Клиент Tor — ещё без бутстрапа. ⚡ Соединения до узлов открывает `wire`:
/// без алгоритма Нейгла, и смена сети их обрывает (`wire.rs`). Звать внутри
/// рантайма.
fn tor_client(config: TorClientConfig, wire: &wire::Wire) -> Result<Arc<TorClient<Rt>>, TorError> {
    let current = tor_rtcompat::PreferredRuntime::current().map_err(|_| TorError::Runtime)?;
    TorClient::with_runtime(current.with_tcp_provider(wire.clone()))
        .config(config)
        .bootstrap_behavior(BootstrapBehavior::OnDemand)
        .create_unbootstrapped()
        .map_err(|_| TorError::Config)
}

/// Рантайм встроенного Tor: два рабочих потока — мост, Arti и прогрев.
fn tor_runtime() -> Result<tokio::runtime::Runtime, TorError> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("gasapp-tor")
        .enable_all()
        .build()
        .map_err(|_| TorError::Runtime)
}

/// Слушатель своего PT на 127.0.0.1 — только если есть его мосты.
async fn pt_listener(needed: bool) -> Result<Option<TcpListener>, TorError> {
    if !needed {
        return Ok(None);
    }

    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .map(Some)
        .map_err(|_| TorError::Runtime)
}

/// Случайная строка: 16 байт в hex (пароль моста, сессия meek).
pub(crate) fn random_token() -> String {
    use rand_core::RngCore as _;

    let mut bytes = [0u8; 16];
    rand_core::OsRng.fill_bytes(&mut bytes);

    hex(&bytes)
}

/// Байты шестнадцатеричной строкой.
pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(
        String::with_capacity(bytes.len().saturating_mul(2)),
        |mut text, byte| {
            use std::fmt::Write as _;
            let _ = write!(text, "{byte:02x}");
            text
        },
    )
}

/// Обратно к [`hex`].
#[cfg(feature = "small")]
pub(crate) fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.is_ascii() || !text.len().is_multiple_of(2) {
        return None;
    }
    text.as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
        .collect()
}

/// Со скольких построенных цепочек Arti считает порог, дольше которого
/// постройка бросается (`cbtmincircs`; в сети Tor — 100). См.
/// [`client_config`].
const CIRCUIT_BUILD_MIN_SAMPLES: i32 = 30;

/// Раньше этого постройка не бросается, каким бы быстрым ни был порог
/// (`cbtmintimeout`, мс; в сети Tor — 10).
const CIRCUIT_BUILD_FLOOR_MILLIS: i32 = 2_500;

/// Порог, пока замеров мало (`cbtinitialtimeout`, мс; в сети Tor — минута).
/// Без мостов: через них цепочка и правда строится десятки секунд.
const CIRCUIT_BUILD_INITIAL_MILLIS: i32 = 15_000;

/// Больше стольких обрывов по порогу из последних [`CIRCUIT_BUILD_RECENT`] —
/// сеть стала другой, и порог учится заново (`cbtmaxtimeouts` и
/// `cbtrecentcount`; в сети Tor — 18 из 20).
const CIRCUIT_BUILD_MAX_TIMEOUTS: i32 = 6;

/// Сколько последних построек помнить для [`CIRCUIT_BUILD_MAX_TIMEOUTS`].
const CIRCUIT_BUILD_RECENT: i32 = 10;

/// Собирает настройки Arti.
fn client_config(settings: &TorSettings) -> Result<TorClientConfig, TorError> {
    let mut builder =
        TorClientConfigBuilder::from_directories(&settings.state_dir, &settings.cache_dir);

    if settings.destinations.onion_targets().is_empty() {
        // Цепочки к порту сервера строятся заранее, ещё до первого запроса:
        // иначе первый запрос ждёт постройки цепочки (секунды через Tor).
        let predicted = builder.preemptive_circuits().initial_predicted_ports();
        for port in settings.destinations.ports() {
            if !predicted.contains(&port) {
                predicted.push(port);
            }
        }
    } else {
        // ⚡🔋 Сервер — на onion-адресе: цепочки к выходным узлам, которые Arti
        // строит заранее (по две на порты 80 и 443), не понадобятся, а на
        // старте и после смены сети они спорят с нужными за канал. Сайт
        // мини-приложения без onion-адреса построит свою, когда откроют.
        builder
            .preemptive_circuits()
            .set_initial_predicted_ports(Vec::new());
        builder.preemptive_circuits().min_exit_circs_for_port(0);
        builder.preemptive_circuits().disable_at_threshold(0);
    }

    // Порог постройки: Arti замеряет, сколько строятся его цепочки, и
    // бросает те, что строятся дольше обычного, начиная заново.
    //
    // 🔴 Прежде порог здесь ещё и занижался (`cbtquantile` 70: бросать
    // самые медленные 30 %) — ради быстрых цепочек. Выученный на хорошей
    // сети, он опускался до полусекунды, и на холодном старте, пока цепочки
    // строятся вместе с соединением, рубил их одну за другой: по две-три
    // секунды впустую (замер 2026-12-29). А на мобильной сети после Wi-Fi
    // порог Wi-Fi обрывал подряд почти всё, пока их не набиралось
    // восемнадцать. Для встречи с сервером нужны три цепочки, и вероятность
    // собрать их без обрыва была одна треть.
    //
    // Теперь порог — только против мёртвых: не раньше 2,5 с. А медленную
    // обгоняет вторая, начатая рядом (`vendor/tor-hsclient`,
    // `SECOND_CIRCUIT_AFTER`), и из готовых запас берёт быстрые по замеру
    // круга ([`WarmPool::measured`]). Сменилась сеть — порог учится заново
    // после шести обрывов из десяти.
    //
    // Учиться — с 30 цепочек, а не со 100: телефон строит их немного. Замеры
    // Arti хранит в каталоге состояния, между запусками они не теряются.
    //
    // 🔐 Узлы по-прежнему выбираются случайно, тем же весом сети Tor.
    let mut override_param = |name: &str, value: i32| {
        builder.override_net_params().insert(name.to_owned(), value);
    };
    override_param("cbtmincircs", CIRCUIT_BUILD_MIN_SAMPLES);
    override_param("cbtmintimeout", CIRCUIT_BUILD_FLOOR_MILLIS);
    override_param("cbtmaxtimeouts", CIRCUIT_BUILD_MAX_TIMEOUTS);
    override_param("cbtrecentcount", CIRCUIT_BUILD_RECENT);
    if settings.bridges.is_empty() {
        override_param("cbtinitialtimeout", CIRCUIT_BUILD_INITIAL_MILLIS);
    }

    if let Some(prefix) = &settings.trusted_prefix {
        builder
            .storage()
            .permissions()
            .ignore_prefix(prefix.clone());
    }

    if !settings.bridges.is_empty() {
        for line in &settings.bridges {
            let line = line.trim();
            let line = line.strip_prefix("Bridge ").unwrap_or(line);
            let bridge: BridgeConfigBuilder = line.parse().map_err(|_| TorError::Config)?;
            builder.bridges().bridges().push(bridge);
        }

        // 🔐 Явно: с мостами — только через мосты, без прямых узлов.
        builder.bridges().enabled(BoolOrAuto::Explicit(true));
    }

    for transport in &settings.transports {
        let mut config = TransportConfigBuilder::default();

        match transport {
            Transport::Managed {
                protocols,
                path,
                arguments,
            } => {
                config
                    .protocols(transport_names(protocols)?)
                    .path(CfgPath::new_literal(path.clone()))
                    .arguments(arguments.clone());
            }
            Transport::Local { protocols, proxy } => {
                config
                    .protocols(transport_names(protocols)?)
                    .proxy_addr(*proxy);
            }
        }

        builder.bridges().transports().push(config);
    }

    builder.build().map_err(|_| TorError::Config)
}

/// Имена протоколов PT.
fn transport_names(
    protocols: &[String],
) -> Result<Vec<arti_client::config::PtTransportName>, TorError> {
    protocols
        .iter()
        .map(|name| name.parse().map_err(|_| TorError::Config))
        .collect()
}

/// Переводит события бутстрапа Arti в [`TorStatus`].
async fn watch_bootstrap<R: tor_rtcompat::Runtime>(
    client: Arc<TorClient<R>>,
    status: watch::Sender<TorStatus>,
) {
    let mut events = client.bootstrap_events();

    while let Some(event) = events.next().await {
        let next = if event.ready_for_traffic() {
            TorStatus::Ready
        } else {
            TorStatus::Starting {
                percent: percent(event.as_frac()),
                stalled: event.blocked().is_some(),
            }
        };

        status.send_replace(next);
    }
}

/// Доля в проценты 0–100.
fn percent(fraction: f32) -> u8 {
    let clamped = if fraction.is_nan() {
        0.0
    } else {
        fraction.clamp(0.0, 1.0)
    };

    // Значение уже в 0..=100: усечение и знак не теряют ничего.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let value = (clamped * 100.0).round() as u8;

    value
}

/// Повторяет бутстрап, пока он не удастся: без сети при запуске
/// первая попытка провалится, и сеть может появиться позже.
async fn keep_bootstrapping<R: tor_rtcompat::Runtime>(client: Arc<TorClient<R>>) {
    let mut pause = RETRY_FIRST;

    while let Err(error) = client.bootstrap().await {
        tracing::warn!(kind = ?error.kind(), "tor bootstrap failed; retrying");
        tokio::time::sleep(pause).await;
        pause = pause.saturating_mul(2).min(RETRY_MAX);
    }
}

/// Один раз соединяется с onion-сервисом после бутстрапа и закрывает
/// соединение: дескриптор и цепочки встречи остаются у Arti.
async fn warm_onion<R: tor_rtcompat::Runtime>(client: Arc<TorClient<R>>, host: String, port: u16) {
    while client.bootstrap().await.is_err() {
        tokio::time::sleep(RETRY_FIRST).await;
    }

    let mut prefs = StreamPrefs::new();
    prefs.connect_to_onion_services(BoolOrAuto::Explicit(true));

    if let Err(error) = client.connect_with_prefs((host, port), &prefs).await {
        // Не страшно: настоящий запрос попробует сам.
        tracing::debug!(kind = ?error.kind(), "tor: onion warm-up failed");
    }
}

/// Сколько ждать заранее открываемого потока к onion-сайту: первая
/// встреча с сервисом (дескриптор, точка входа, цепочка встречи) через
/// медленную сеть бывает долгой.
const SITE_CONNECT_TIMEOUT: Duration = Duration::from_mins(1);

/// Держит открытый поток к onion-сайту из сборки, пока в силе подсказка
/// ([`EmbeddedTor::warm_sites`]). Первый поток заодно строит цепочку
/// встречи изоляцией сайта, и страницы приходят на готовую.
async fn keep_site<R: tor_rtcompat::Runtime>(
    client: Arc<TorClient<R>>,
    sites: Arc<sites::Sites<DataStream>>,
    key: sites::Key,
) {
    loop {
        match sites.step(&key, Instant::now()) {
            sites::Step::Stop => return,
            sites::Step::Wait(pause) => tokio::time::sleep(pause).await,
            sites::Step::Open(token, epoch) => {
                let mut prefs = StreamPrefs::new();
                prefs.set_isolation(token);
                prefs.connect_to_onion_services(BoolOrAuto::Explicit(true));
                let connect = client.connect_with_prefs((key.0.as_str(), key.1), &prefs);
                match tokio::time::timeout(SITE_CONNECT_TIMEOUT, connect).await {
                    Ok(Ok(stream)) => sites.opened(&key, epoch, stream, Instant::now()),
                    Ok(Err(error)) => {
                        // Не страшно: страница попробует сама.
                        tracing::debug!(kind = ?error.kind(), "tor: site warm-up failed");
                        tokio::time::sleep(RETRY_FIRST).await;
                    }
                    Err(_) => tracing::debug!("tor: site warm-up timed out"),
                }
            }
        }
    }
}

/// Соединитель через Arti.
///
/// `isolated` — соединение не делит цепочку с запросами за подписью
/// устройства. Для анонимных запросов (sealed sender, вложения, поиск,
/// журнал ключей): иначе сервер связал бы их с устройством по цепочке и
/// времени.
///
/// # Группы изоляции
///
/// Без группы (`Target::group == 0`) каждое соединение получает свою
/// цепочку, как было всегда. С группой соединения одной группы идут
/// одной цепочкой не дольше [`GROUP_MAX_AGE`].
///
/// Зачем: через Tor своя цепочка на каждый запрос стоила 2,4 с в среднем
/// против 0,55 с у запросов по уже открытому соединению (замеры
/// 2026-12-12). Одно сообщение — это discovery собеседника и конверт
/// каждому его устройству, то есть три-четыре цепочки встречи, а строится
/// каждая 5–15 с: запас не догонял живую переписку.
///
/// 🔐 Что при этом узнаёт сервер и чего не узнаёт. Группу назначает ядро
/// по собеседнику (`gasapp_net::client::grouping`), и в одну группу
/// попадает только то, что сервер и так связывает: ключи **этого**
/// собеседника и конверты **его** устройствам. Отправки разным людям,
/// ленты каналов, поиск и журнал ключей — разные группы и разные
/// цепочки. Имя отправителя сервер по-прежнему не узнаёт: конверт
/// запечатан, подписи устройства в этих запросах нет. Через минуту
/// группа получает новую цепочку, поэтому долгая переписка не собирается
/// в одну нить. Решение владельца, 2026-12-12: «одна цепочка на чат на
/// минуту».
struct Arti<R: tor_rtcompat::Runtime> {
    client: Arc<TorClient<R>>,
    isolated: bool,
    /// TLS моста до сервера (`front.rs`), если включён.
    front: Option<front::TlsFront>,
    /// Цепочки групп, общая цепочка, запас — общие у обоих портов.
    paths: Arc<Paths>,
    /// Изоляции запасных путей, открытых последними (`hedge`).
    spares: Spares,
}

/// Изоляция запасного пути, открытого последним, — по группе (у порта без
/// изоляции — одна, `0`). Ответил запасной путь первым — его цепочка
/// доказано жива, и группа (или общая цепочка) переходит на неё, а не на
/// новую, которую ещё строить.
///
/// 🔐 По группе, а не одна на всех: иначе разговор мог бы перейти на
/// цепочку, открытую для другого, — два собеседника на одной цепочке.
#[derive(Default)]
struct Spares(Mutex<HashMap<u32, IsolationToken>>);

impl Spares {
    fn note(&self, key: u32, token: IsolationToken) {
        if let Ok(mut spares) = self.0.lock() {
            spares.insert(key, token);
        }
    }

    fn take(&self, key: u32) -> Option<IsolationToken> {
        self.0.lock().ok()?.remove(&key)
    }
}

/// Пути через Tor, которые смена сети и зависания подряд выбрасывают
/// разом (`Arti::stalled`): цепочки разговоров, общая цепочка подписанных
/// запросов и запас заранее построенных. Прежде смена сети сбрасывала
/// только запас, а разговор ещё минуту шёл мёртвой цепочкой, подписанные
/// запросы — тоже.
struct Paths {
    /// Цепочки разговоров (анонимный порт).
    groups: Groups,
    /// Общая цепочка порта без изоляции — сменная, с потоком, открытым
    /// заранее (`shared.rs`).
    shared: shared::Shared<Upstream>,
    /// Запас прогретых (анонимный порт).
    warm: Arc<WarmPool>,
    /// Срок молчания до «зависло» (`bridge::StallClock`).
    stalls: bridge::StallClock,
    /// Темп копий запросов запасной цепочкой (`hedge`).
    hedging: hedge::Hedging,
    /// Соединения до узлов Tor, поверх которых идёт всё остальное.
    wire: wire::Wire,
    /// Когда приложение последний раз вернули на экран.
    returned: Mutex<Option<Instant>>,
}

impl Paths {
    fn new(warm: Arc<WarmPool>, wire: wire::Wire) -> Arc<Self> {
        Arc::new(Self {
            wire,
            returned: Mutex::new(None),
            groups: Groups::default(),
            shared: shared::Shared::default(),
            warm,
            stalls: bridge::StallClock::new(TOR_STALL_AFTER),
            hedging: hedge::Hedging::new(TOR_HEDGE_FLOOR, TOR_HEDGE_CEILING)
                .with_connect_floor(TOR_CONNECT_HEDGE_FLOOR),
        })
    }

    /// Приложение вернули на экран — первые запросы проверяют линию строже
    /// ([`LINE_SILENT_ON_RETURN`]).
    fn note_return(&self) {
        if let Ok(mut returned) = self.returned.lock() {
            *returned = Some(Instant::now());
        }
    }

    /// Сколько ждать хоть байта от линии после запроса.
    fn line_patience(&self) -> Duration {
        let just_returned = self
            .returned
            .lock()
            .is_ok_and(|at| at.is_some_and(|at| at.elapsed() < RETURN_WINDOW));
        if just_returned {
            LINE_SILENT_ON_RETURN
        } else {
            bridge::LINE_SILENT_AFTER
        }
    }

    /// Всё — на выброс; запас строится заново сразу.
    fn reset(&self) {
        self.reset_keep_shared();
        self.shared.rotate();
    }

    /// Всё, кроме общей цепочки: её только что построил пуш
    /// ([`EmbeddedTor::push_wake`]).
    fn reset_keep_shared(&self) {
        self.groups.clear();
        self.warm.reset();
    }
}

/// Цепочки групп изоляции ([`GROUP_MAX_AGE`]).
#[derive(Default)]
struct Groups(
    Mutex<HashMap<u32, (IsolationToken, Instant)>>,
    /// Группы, чья цепочка недавно зависла, и когда.
    Mutex<HashMap<u32, Instant>>,
);

/// Столько после зависания группы следующее в ней же — о той же цепочке:
/// соединения одной группы замолкают вместе.
const SAME_STALL: Duration = Duration::from_secs(20);

impl Groups {
    /// Цепочка группы, пока ей меньше [`GROUP_MAX_AGE`]. Старше — забыть:
    /// группа возьмёт новую, и долгая переписка не идёт одной нитью.
    fn token(&self, group: u32) -> Option<IsolationToken> {
        let mut groups = self.0.lock().ok()?;
        let (token, at) = groups.get(&group).copied()?;
        if at.elapsed() >= GROUP_MAX_AGE {
            groups.remove(&group);
            return None;
        }
        Some(token)
    }

    /// Запомнить цепочку за группой; попутно убрать просроченные, чтобы
    /// список не рос от каждого собеседника за сеанс.
    fn remember(&self, group: u32, token: IsolationToken) {
        if let Ok(mut groups) = self.0.lock() {
            groups.retain(|_, (_, at)| at.elapsed() < GROUP_MAX_AGE);
            groups.insert(group, (token, Instant::now()));
        }
    }

    /// Зависла ли цепочка группы только что — и отметить, что зависла.
    fn knows_stalled(&self, group: u32) -> bool {
        let Ok(mut stalled) = self.1.lock() else {
            return false;
        };
        stalled.retain(|_, at| at.elapsed() < SAME_STALL);
        if stalled.contains_key(&group) {
            return true;
        }
        stalled.insert(group, Instant::now());
        false
    }

    /// Забыть цепочку группы: поток по ней не открылся — следующий запрос
    /// разговора возьмёт другую, а не ту же мёртвую.
    fn forget(&self, group: u32) {
        if let Ok(mut groups) = self.0.lock() {
            groups.remove(&group);
        }
    }

    /// Забыть все: сеть сменилась ([`EmbeddedTor::network_changed`]).
    fn clear(&self) {
        if let Ok(mut groups) = self.0.lock() {
            groups.clear();
        }
    }

    /// Сколько групп помнится (для проверок).
    #[cfg(test)]
    fn len(&self) -> usize {
        self.0.lock().map_or(0, |groups| groups.len())
    }

    /// Сдвинуть время взятия назад — вместо ожидания в проверках.
    #[cfg(test)]
    fn age(&self, by: Duration) {
        if let Ok(mut groups) = self.0.lock() {
            for (_, at) in groups.values_mut() {
                *at = at.checked_sub(by).unwrap_or(*at);
            }
        }
    }
}

/// Поток до назначения: как есть либо уже с TLS моста (`front.rs`).
pub(crate) enum Upstream {
    Plain(Box<DataStream>),
    Tls(Box<tokio_rustls::client::TlsStream<DataStream>>),
}

impl tokio::io::AsyncRead for Upstream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => std::pin::Pin::new(stream.as_mut()).poll_read(cx, buf),
            Self::Tls(stream) => std::pin::Pin::new(stream.as_mut()).poll_read(cx, buf),
        }
    }
}

impl tokio::io::AsyncWrite for Upstream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(stream) => std::pin::Pin::new(stream.as_mut()).poll_write(cx, buf),
            Self::Tls(stream) => std::pin::Pin::new(stream.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => std::pin::Pin::new(stream.as_mut()).poll_flush(cx),
            Self::Tls(stream) => std::pin::Pin::new(stream.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => std::pin::Pin::new(stream.as_mut()).poll_shutdown(cx),
            Self::Tls(stream) => std::pin::Pin::new(stream.as_mut()).poll_shutdown(cx),
        }
    }
}

impl Upstream {
    fn is_tls(&self) -> bool {
        matches!(self, Self::Tls(_))
    }
}

/// TLS моста поверх открытого потока.
async fn front_handshake(front: &front::TlsFront, stream: DataStream) -> io::Result<Upstream> {
    let tls = front
        .connector
        .connect(front.server_name.clone(), stream)
        .await
        .map_err(|error| {
            tracing::debug!(kind = ?error.kind(), "tor front: tls failed");
            io::Error::new(io::ErrorKind::ConnectionRefused, "tor: tls failed")
        })?;
    Ok(Upstream::Tls(Box::new(tls)))
}

/// Прогретые изоляции для анонимных соединений с onion-сервисом сервера.
///
/// Каждое анонимное соединение идёт в своей изоляции Arti, а у Arti
/// состояние onion-сервиса своё на каждую изоляцию: дескриптор, точка
/// знакомства, цепочка встречи — заново, 5–15 секунд через Tor. Отправка
/// сообщения — два таких соединения (discovery и конверт): 20–30 секунд.
///
/// Пул строит эти цепочки заранее, в фоне, с паузами ([`Refill`]):
/// изоляция соединяется с сервисом (соединение сразу закрывается), а потом
/// отдаётся ровно одному настоящему соединению. 🔐 Как и прежде, одна
/// изоляция — одно соединение: сервер не свяжет соседние анонимные
/// запросы общей цепочкой. Случайные паузы между постройками — чтобы
/// и время появления цепочек не складывало их в одну пачку.
#[derive(Default)]
struct WarmPool {
    ready: std::sync::Mutex<VecDeque<Warm>>,
    /// Номер сброса ([`WarmPool::reset`]): постройка, начатая до смены
    /// сети, в запас не попадает ([`WarmPool::add`]). Меняется под замком
    /// `ready`.
    epoch: std::sync::atomic::AtomicU64,
    /// Изоляцию забрали (или медленную убрали) — пора строить замену.
    taken: tokio::sync::Notify,
    /// До какого времени держать потоки открытыми ([`WarmPool::arm`]).
    armed_until: std::sync::Mutex<Option<Instant>>,
    /// Пул «нагрели» либо забрали открытый поток — пора открыть ещё.
    hot_wake: tokio::sync::Notify,
    /// Номера записей: открытый поток возвращается в ту же запись.
    next_id: std::sync::atomic::AtomicU64,
    /// Приложение свёрнуто: запас меньше ([`WARM_BACKGROUND`]).
    background: std::sync::atomic::AtomicBool,
}

struct Warm {
    id: u64,
    target: (String, u16),
    token: IsolationToken,
    at: Instant,
    /// Открывается поток для запаса ([`keep_hot`]).
    heating: bool,
    /// Уже открытый поток к сервису — без единого байта данных.
    hot: Option<Hot>,
    /// Круг через цепочку: время открытия пустого потока. Запросы берут
    /// самые быстрые цепочки первыми.
    rtt: Option<Duration>,
}

impl Warm {
    /// Для сравнения: не замеренная — после замеренных.
    fn speed(&self) -> Duration {
        self.rtt.unwrap_or(Duration::MAX)
    }
}

/// Открытый поток к onion-сервису, ещё без данных.
struct Hot {
    stream: Upstream,
    at: Instant,
    ttl: Duration,
}

impl Hot {
    /// Годен ли поток: не устарел и сервер его не закрыл.
    fn usable(&mut self) -> bool {
        use futures::FutureExt as _;
        use tokio::io::AsyncReadExt as _;
        if self.at.elapsed() >= self.ttl {
            return false;
        }
        // Сервер молчит до запроса (до ClientHello, а с TLS моста — до
        // HTTP-запроса; служебные записи TLS читает сам rustls): готовое
        // чтение — это закрытие (0 байт) либо сбой; данные до запроса тоже
        // повод не брать поток.
        let mut probe = [0_u8; 1];
        self.stream.read(&mut probe).now_or_never().is_none()
    }
}

/// Что досталось соединению из пула. Изоляция называется и у открытого
/// потока: по ней группа ([`GROUP_MAX_AGE`]) запомнит свою цепочку.
enum Taken {
    /// Поток уже открыт (и с TLS моста, если он нужен): остаётся запрос.
    Hot(Box<Upstream>, IsolationToken),
    /// Изоляция с готовой цепочкой встречи: поток открыть самим.
    Token(IsolationToken),
}

impl WarmPool {
    /// Свежая прогретая изоляция для назначения — один раз. Сначала —
    /// с уже открытым потоком.
    fn take(&self, target: &(String, u16), tls: bool) -> Option<Taken> {
        let (taken, was_hot) = {
            let mut ready = self.ready.lock().ok()?;
            ready.retain(|warm| warm.at.elapsed() < WARM_MAX_AGE);
            // Из годных — самая быстрая цепочка.
            let hot = ready
                .iter_mut()
                .enumerate()
                .filter(|(_, warm)| &warm.target == target)
                .filter_map(|(index, warm)| {
                    let speed = warm.speed();
                    warm.hot
                        .as_mut()
                        .is_some_and(|hot| hot.stream.is_tls() == tls && hot.usable())
                        .then_some((index, speed))
                })
                .min_by_key(|(_, speed)| *speed)
                .map(|(index, _)| index);
            let fastest = |heating: Option<bool>| {
                ready
                    .iter()
                    .enumerate()
                    .filter(|(_, warm)| {
                        &warm.target == target && heating.is_none_or(|flag| warm.heating == flag)
                    })
                    .min_by_key(|(_, warm)| warm.speed())
                    .map(|(index, _)| index)
            };
            // Без открытого потока — та, что не открывается сейчас: иначе
            // открытие для запаса потратилось бы впустую.
            let position = hot.or_else(|| fastest(Some(false)).or_else(|| fastest(None)))?;
            let warm = ready.remove(position)?;
            let token = warm.token;
            match (hot, warm.hot) {
                (Some(_), Some(open)) => (Taken::Hot(Box::new(open.stream), token), true),
                // Негодный открытый поток закрывается пустым; изоляция та же.
                _ => (Taken::Token(token), false),
            }
        };
        self.taken.notify_one();
        if was_hot {
            self.hot_wake.notify_one();
        }
        Some(taken)
    }

    /// Сколько свежих изоляций к назначению.
    fn fresh(&self, target: &(String, u16)) -> usize {
        self.ready.lock().map_or(WARM_POOL, |mut ready| {
            ready.retain(|warm| warm.at.elapsed() < WARM_MAX_AGE);
            ready.iter().filter(|warm| &warm.target == target).count()
        })
    }

    /// Номер последнего сброса ([`WarmPool::reset`]).
    fn epoch(&self) -> u64 {
        self.epoch.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Построенная цепочка — в запас сразу, ещё без замера круга (его
    /// принесёт [`WarmPool::measured`]): запрос возьмёт её, лишь когда
    /// замеренных нет, а это и есть пустой запас после смены сети, когда
    /// годится любая готовая. Начата до сброса (`epoch` не тот) — `None`:
    /// она шла по прежней сети.
    fn add(&self, epoch: u64, target: (String, u16), token: IsolationToken) -> Option<u64> {
        let mut ready = self.ready.lock().ok()?;
        if self.epoch() != epoch {
            return None;
        }
        let id = self
            .next_id
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        ready.push_back(Warm {
            id,
            target,
            token,
            at: Instant::now(),
            heating: false,
            hot: None,
            rtt: None,
        });
        Some(id)
    }

    #[cfg(test)]
    fn put(&self, target: (String, u16), token: IsolationToken) {
        let _ = self.add(self.epoch(), target, token);
    }

    /// Замер круга новой цепочки ([`probe_warm`]). Медленная — круг больше
    /// [`SLOW_FACTOR`] медиан запаса — уходит из запаса (`false`), и
    /// строится другая. Пока замеров мало, остаётся любая: на медленной
    /// сети (мосты) медленны все. Без замера (поток не открылся) —
    /// остаётся, но запросы берут её последней. Записи уже нет (её забрало
    /// соединение) или её успел замерить открытый поток
    /// ([`WarmPool::heated`]) — ничего.
    ///
    /// 🔐 Отбор лишь отбрасывает худшие из построенных Arti цепочек, как
    /// его же отсечка по времени постройки; выбор узлов не меняется.
    fn measured(&self, id: u64, rtt: Option<Duration>) -> bool {
        let Some(rtt) = rtt else {
            return true;
        };
        let slow = {
            let Ok(mut ready) = self.ready.lock() else {
                return true;
            };
            let Some(position) = ready
                .iter()
                .position(|warm| warm.id == id && warm.rtt.is_none())
            else {
                return true;
            };
            let Some(target) = ready.get(position).map(|warm| warm.target.clone()) else {
                return true;
            };
            let mut measured: Vec<Duration> = ready
                .iter()
                .filter(|warm| warm.target == target)
                .filter_map(|warm| warm.rtt)
                .collect();
            let slow = measured.len() >= SLOW_MIN_SAMPLES && {
                measured.sort_unstable();
                measured
                    .len()
                    .checked_div(2)
                    .and_then(|middle| measured.get(middle).copied())
                    .is_some_and(|median| rtt > median.saturating_mul(SLOW_FACTOR))
            };
            if slow {
                ready.remove(position);
            } else if let Some(warm) = ready.get_mut(position) {
                warm.rtt = Some(rtt);
            }
            slow
        };
        if slow {
            self.taken.notify_one();
        }
        !slow
    }

    /// Держать потоки открытыми до `until` (продлевает, не укорачивает).
    fn arm(&self, until: Instant) {
        if let Ok(mut armed) = self.armed_until.lock() {
            if armed.is_none_or(|current| current < until) {
                *armed = Some(until);
            }
        }
        self.hot_wake.notify_one();
    }

    /// «Горячий» ли пул сейчас.
    fn armed(&self) -> bool {
        self.armed_until
            .lock()
            .ok()
            .and_then(|armed| *armed)
            .is_some_and(|until| Instant::now() < until)
    }

    /// Сколько прогретых держать сейчас: свёрнуто — меньше.
    fn target_size(&self) -> usize {
        if self.background.load(std::sync::atomic::Ordering::Relaxed) {
            WARM_BACKGROUND
        } else {
            WARM_POOL
        }
    }

    /// Приложение свернули или вернули. Свернули — открытые потоки
    /// закрываются, лишние цепочки не перестраиваются, доживают свой срок.
    /// Вернули — запас добирается сразу.
    fn set_background(&self, background: bool) {
        let was = self
            .background
            .swap(background, std::sync::atomic::Ordering::Relaxed);
        if background {
            // Свёрнутому отправка не грозит: окно «скоро отправка» закрыто,
            // открытые потоки — тоже.
            if let Ok(mut armed) = self.armed_until.lock() {
                *armed = None;
            }
            self.cool();
        } else if was {
            self.taken.notify_one();
        }
    }

    /// Сеть сменилась: всё готовое — на выброс, постройки в пути — тоже
    /// (они шли по прежней сети, [`WarmPool::add`]), новая — сразу.
    fn reset(&self) {
        if let Ok(mut ready) = self.ready.lock() {
            ready.clear();
            self.epoch
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        self.taken.notify_one();
        self.hot_wake.notify_one();
    }

    /// Закрыть все открытые потоки: отправки не ждут.
    fn cool(&self) {
        if let Ok(mut ready) = self.ready.lock() {
            for warm in ready.iter_mut() {
                warm.hot = None;
            }
        }
    }

    /// Какие изоляции открыть: негодные потоки закрываются, и до
    /// [`HOT_STREAMS`] открытых добираются записи без потока.
    fn to_heat(&self, target: &(String, u16)) -> Vec<(u64, IsolationToken)> {
        let Ok(mut ready) = self.ready.lock() else {
            return Vec::new();
        };
        ready.retain(|warm| warm.at.elapsed() < WARM_MAX_AGE);
        let mut open = 0_usize;
        for warm in ready.iter_mut().filter(|warm| &warm.target == target) {
            let usable = warm.hot.as_mut().map(Hot::usable);
            match usable {
                Some(true) => open = open.saturating_add(1),
                Some(false) => warm.hot = None,
                None if warm.heating => open = open.saturating_add(1),
                None => {}
            }
        }
        let wanted = HOT_STREAMS.saturating_sub(open);
        // Открывать — на самых быстрых цепочках.
        let mut idle: Vec<&mut Warm> = ready
            .iter_mut()
            .filter(|warm| &warm.target == target && warm.hot.is_none() && !warm.heating)
            .collect();
        idle.sort_by_key(|warm| warm.speed());
        idle.into_iter()
            .take(wanted)
            .map(|warm| {
                warm.heating = true;
                (warm.id, warm.token)
            })
            .collect()
    }

    /// Поток для запаса открыт (или нет). Записи уже нет — её забрало
    /// соединение, пока поток открывался: поток закрывается пустым.
    fn heated(&self, id: u64, stream: Option<Upstream>, rtt: Duration) {
        let Ok(mut ready) = self.ready.lock() else {
            return;
        };
        if let Some(warm) = ready.iter_mut().find(|warm| warm.id == id) {
            warm.heating = false;
            if stream.is_some() {
                // Свежий замер той же цепочки.
                warm.rtt = Some(rtt);
            }
            warm.hot = stream.map(|stream| Hot {
                stream,
                at: Instant::now(),
                ttl: HOT_MAX_AGE.saturating_add(jitter_millis(0, 2_000)),
            });
        }
    }
}

/// Держит открытыми [`HOT_STREAMS`] потоков, пока пул «горячий»
/// ([`WarmPool::arm`]); остыл — закрывает их и ждёт следующей подсказки.
async fn keep_hot<R: tor_rtcompat::Runtime>(
    client: Arc<TorClient<R>>,
    pool: Arc<WarmPool>,
    targets: Vec<(String, u16)>,
    front: Option<front::TlsFront>,
) {
    loop {
        if !pool.armed() {
            pool.cool();
            pool.hot_wake.notified().await;
            continue;
        }
        for target in &targets {
            for (id, token) in pool.to_heat(target) {
                let client = Arc::clone(&client);
                let pool = Arc::clone(&pool);
                let target = target.clone();
                let front = front.clone();
                tokio::spawn(async move {
                    // 🔐 Случайная задержка: открытия разных изоляций не
                    // складываются для сервера в одну пачку.
                    tokio::time::sleep(jitter_millis(0, 400)).await;
                    let started = Instant::now();
                    // С TLS моста — и рукопожатие заранее: запросу остаётся
                    // один круг.
                    let stream = open_hot(&client, &target, token, front.as_ref()).await;
                    pool.heated(id, stream, started.elapsed());
                });
            }
        }
        tokio::select! {
            () = pool.hot_wake.notified() => {}
            () = tokio::time::sleep(HOT_CHECK) => {}
        }
    }
}

/// Держит общей цепочкой подписанных запросов открытый заранее поток —
/// а к возврату в приложение несколько, — пока оно на экране (`shared.rs`). Не открылся — пауза
/// растёт (без сети задача не стучится каждую секунду), а смена цепочки и
/// возврат на экран будят сразу.
async fn keep_shared<R: tor_rtcompat::Runtime>(
    client: Arc<TorClient<R>>,
    paths: Arc<Paths>,
    target: (String, u16),
    front: Option<front::TlsFront>,
) {
    while client.bootstrap().await.is_err() {
        tokio::time::sleep(RETRY_FIRST).await;
    }

    let chain = &paths.shared;
    chain.expect_many();
    let mut pause = RETRY_FIRST;
    // Открытия в пути — все одним поколением цепочки.
    let mut opens = futures::stream::FuturesUnordered::new();
    let mut flying = 0_u64;
    // После сбоя: раньше этого новых не начинать.
    let mut calm_until: Option<Instant> = None;
    loop {
        // Цепочка сменилась или приложение свернули, пока потоки
        // открывались, — открытия бросаются, и новые идут новой цепочкой
        // сразу (`Shared::wanted`).
        if !opens.is_empty() && !chain.wanted(flying) {
            opens.clear();
            calm_until = None;
        }
        let now = Instant::now();
        let after = match calm_until.filter(|until| now < *until) {
            Some(until) => Some(until.saturating_duration_since(now)),
            None => match chain.step(now) {
                shared::Step::Idle => None,
                shared::Step::Wait(after) => Some(after),
                shared::Step::Open(token, epoch) => {
                    flying = epoch;
                    let (client, target, front) = (&client, &target, front.as_ref());
                    let wire = &paths.wire;
                    opens.push(async move {
                        wire.settle().await;
                        (epoch, open_hot(client, target, token, front).await)
                    });
                    continue;
                }
            },
        };
        tokio::select! {
            Some((epoch, opened)) = opens.next() => {
                if let Some(stream) = opened {
                    let tls = stream.is_tls();
                    // Плюс случайные до 2 секунд, как у запаса: открытия
                    // не идут ровным пульсом.
                    let ttl = HOT_MAX_AGE.saturating_add(jitter_millis(0, 2_000));
                    chain.opened(epoch, stream, target.clone(), tls, ttl);
                    pause = RETRY_FIRST;
                } else {
                    // Не страшно: запрос откроет поток сам.
                    chain.failed(epoch);
                    calm_until = Instant::now().checked_add(pause);
                    pause = pause.saturating_mul(2).min(RETRY_MAX);
                }
            }
            () = chain.woken() => {
                if !chain.wanted(flying) {
                    calm_until = None;
                }
            }
            () = pending_or_sleep(after) => {}
        }
    }
}

/// Спать `after`; `None` — пока не разбудит другое.
async fn pending_or_sleep(after: Option<Duration>) {
    match after {
        Some(after) => tokio::time::sleep(after).await,
        None => std::future::pending().await,
    }
}

/// Поток изоляцией `token`, открытый заранее, — с TLS моста, если он
/// есть; `None` — не открылся за [`HOT_CONNECT_TIMEOUT`] (на каждый шаг).
///
/// ⚡ С TLS моста поток открывается вместе с рукопожатием, за один круг:
/// первое сообщение TLS уходит, не дожидаясь подтверждения потока
/// (`StreamPrefs::optimistic`). Открылся ли он, скажет само рукопожатие.
async fn open_hot<R: tor_rtcompat::Runtime>(
    client: &TorClient<R>,
    target: &(String, u16),
    token: IsolationToken,
    front: Option<&front::TlsFront>,
) -> Option<Upstream> {
    let mut prefs = warm_prefs(token);
    if front.is_some() {
        prefs.optimistic();
    }
    let stream = tokio::time::timeout(
        HOT_CONNECT_TIMEOUT,
        client.connect_with_prefs(target.clone(), &prefs),
    )
    .await
    .ok()?
    .ok()?;
    match front {
        // 🔐 Без возобновления сессий (`front.rs`), как у запаса.
        Some(front) => tokio::time::timeout(HOT_CONNECT_TIMEOUT, front_handshake(front, stream))
            .await
            .ok()?
            .ok(),
        None => Some(Upstream::Plain(Box::new(stream))),
    }
}

/// TLS моста: адрес-фронт ([`FRONT_HOST`]) ведёт к назначению сервера, и
/// TLS до него ведёт мост (`front.rs`).
fn with_front(
    destinations: Allowlist,
    settings: Option<&FrontSettings>,
) -> Result<(Allowlist, Option<front::TlsFront>), TorError> {
    let Some(settings) = settings else {
        return Ok((destinations, None));
    };
    let destinations = destinations
        .with_tls_front(
            FRONT_HOST,
            FRONT_PORT,
            &settings.server_name,
            settings.server_port,
        )
        .map_err(|_| TorError::Config)?;
    Ok((destinations, Some(front::TlsFront::new(settings)?)))
}

/// Анонимные соединения с onion-сервисом — на заранее прогретых изоляциях
/// (`WarmPool`): каждая по-прежнему одна на соединение; пока ждут
/// отправку — и с открытыми потоками (`keep_hot`).
fn spawn_warm_pool<R: tor_rtcompat::Runtime>(
    runtime: &Runtime,
    client: &Arc<TorClient<R>>,
    onion_targets: Vec<(String, u16)>,
    front: Option<front::TlsFront>,
    wire: &wire::Wire,
) -> Arc<WarmPool> {
    let warm = Arc::new(WarmPool::default());
    if !onion_targets.is_empty() {
        runtime.spawn(keep_warm(
            Arc::clone(client),
            Arc::clone(&warm),
            onion_targets.clone(),
            wire.clone(),
        ));
        runtime.spawn(keep_hot(
            Arc::clone(client),
            Arc::clone(&warm),
            onion_targets,
            front,
        ));
    }
    warm
}

/// Держит пул полным ([`Refill`]): постройки идут в пути по нескольку,
/// каждая готовая — в запас сразу, замер её круга — следом.
async fn keep_warm<R: tor_rtcompat::Runtime>(
    client: Arc<TorClient<R>>,
    pool: Arc<WarmPool>,
    targets: Vec<(String, u16)>,
    wire: wire::Wire,
) {
    while client.bootstrap().await.is_err() {
        tokio::time::sleep(RETRY_FIRST).await;
    }

    let mut plan = Refill::new(targets.len(), pool.epoch());
    let mut building = futures::stream::FuturesUnordered::new();
    let mut probing = futures::stream::FuturesUnordered::new();
    loop {
        let mut wake_at = None;
        loop {
            let epoch = pool.epoch();
            let fresh: Vec<usize> = targets.iter().map(|target| pool.fresh(target)).collect();
            let size = pool.target_size();
            match plan.step(Instant::now(), epoch, &fresh, size, &mut warm_jitter) {
                RefillStep::Build(index) => {
                    if let Some(target) = targets.get(index) {
                        building.push(build_warm(&client, &wire, index, target.clone(), epoch));
                    }
                }
                RefillStep::Until(at) => {
                    wake_at = Some(at);
                    break;
                }
                RefillStep::Idle => break,
            }
        }
        let pause = wake_at.map_or(WARM_CHECK, |at| {
            at.saturating_duration_since(Instant::now()).min(WARM_CHECK)
        });
        tokio::select! {
            Some((index, epoch, token)) = building.next() => {
                plan.finished(Instant::now(), epoch, index, token.is_some());
                if let (Some(token), Some(target)) = (token, targets.get(index)) {
                    if let Some(id) = pool.add(epoch, target.clone(), token) {
                        probing.push(probe_warm(&client, target.clone(), token, id));
                    }
                }
            }
            Some((id, rtt)) = probing.next() => {
                // Медленная ушла из запаса — пул сам позовёт замену (`taken`).
                pool.measured(id, rtt);
            }
            () = pool.taken.notified() => {}
            () = tokio::time::sleep(pause) => {}
        }
    }
}

/// Шаг расписания пополнения запаса ([`Refill::step`]).
#[derive(Debug, PartialEq, Eq)]
enum RefillStep {
    /// Начать постройку к назначению с этим номером.
    Build(usize),
    /// До этого времени — ничего: случайная пауза перед постройкой либо
    /// передышка после сбоев. Раньше разбудит пул (взяли, сбросили).
    Until(Instant),
    /// Запас полон либо все нужные постройки уже в пути.
    Idle,
}

/// Расписание построек запаса ([`keep_warm`]) — отдельно от Tor и часов,
/// чтобы его проверяли тесты.
///
/// * В пути — до [`warm_parallel`] построек на назначение, вместе со
///   свежими не больше запаса.
/// * Перед каждой постройкой — случайная пауза с момента, как запасу стало
///   не хватать ([`warm_jitter`]). 🔐 Замена взятой изоляции не строится
///   в ту же секунду: время новой цепочки не выдаёт, после какого запроса
///   она появилась. Без паузы — только первая постройка после запуска и
///   после смены сети, пока запас пуст весь: время смены сети ни с одним
///   запросом не связано.
/// * Сбои подряд — передышка растёт: 5, 10, 20, 40 с, дальше минута;
///   смена сети начинает заново.
struct Refill {
    /// Построек в пути по назначениям — начатых после последнего сброса.
    flying: Vec<usize>,
    /// Не раньше этого — следующая постройка.
    due: Option<Instant>,
    /// Не раньше этого — после сбоев.
    calm_until: Option<Instant>,
    /// Сбоев построек подряд.
    failures: u32,
    /// Сброс пула, при котором начаты постройки из `flying`.
    epoch: u64,
    /// Следующая постройка — без паузы.
    at_once: bool,
}

impl Refill {
    fn new(targets: usize, epoch: u64) -> Self {
        Self {
            flying: vec![0; targets],
            due: None,
            calm_until: None,
            failures: 0,
            epoch,
            at_once: true,
        }
    }

    /// Что делать сейчас. `fresh` — свежих изоляций по назначениям, `size`
    /// — сколько держать, `jitter(depleted)` — случайная пауза.
    fn step(
        &mut self,
        now: Instant,
        epoch: u64,
        fresh: &[usize],
        size: usize,
        jitter: &mut impl FnMut(bool) -> Duration,
    ) -> RefillStep {
        if epoch != self.epoch {
            // Сеть сменилась: постройки в пути идут по прежней и в запас не
            // попадут (`WarmPool::add`), её сбои — не в счёт.
            *self = Self::new(self.flying.len(), epoch);
        }
        let wanted =
            fresh
                .iter()
                .zip(&self.flying)
                .enumerate()
                .find_map(|(index, (&fresh, &flying))| {
                    (fresh.saturating_add(flying) < size && flying < warm_parallel(fresh))
                        .then_some((index, fresh))
                });
        let Some((index, fresh)) = wanted else {
            // Запас полон (или всё нужное в пути): дальше — только замены.
            self.due = None;
            self.at_once = false;
            return RefillStep::Idle;
        };
        if let Some(calm) = self.calm_until.filter(|calm| now < *calm) {
            return RefillStep::Until(calm);
        }
        let at_once = self.at_once && fresh == 0;
        let due = *self.due.get_or_insert_with(|| {
            if at_once {
                now
            } else {
                now.checked_add(jitter(fresh < WARM_LOW)).unwrap_or(now)
            }
        });
        if now < due {
            return RefillStep::Until(due);
        }
        self.due = None;
        self.at_once = false;
        if let Some(flying) = self.flying.get_mut(index) {
            *flying = flying.saturating_add(1);
        }
        RefillStep::Build(index)
    }

    /// Постройка к назначению `index`, начатая при сбросе `epoch`,
    /// закончилась: `built` — цепочка готова.
    fn finished(&mut self, now: Instant, epoch: u64, index: usize, built: bool) {
        if epoch != self.epoch {
            return;
        }
        if let Some(flying) = self.flying.get_mut(index) {
            *flying = flying.saturating_sub(1);
        }
        if built {
            self.failures = 0;
            self.calm_until = None;
        } else {
            self.failures = self.failures.saturating_add(1);
            self.calm_until = now.checked_add(warm_backoff(self.failures));
        }
    }
}

/// Сколько построек держать в пути при `fresh` свежих: запас почти пуст —
/// [`WARM_PARALLEL`], на исходе — две, иначе одна.
const fn warm_parallel(fresh: usize) -> usize {
    if fresh < WARM_CRITICAL {
        WARM_PARALLEL
    } else if fresh < WARM_LOW {
        2
    } else {
        1
    }
}

/// Передышка после `failures` сбоев построек подряд: 5, 10, 20, 40 с,
/// дальше минута — без сети пул не стучится в Tor каждую секунду.
fn warm_backoff(failures: u32) -> Duration {
    let doublings = failures.saturating_sub(1).min(4);
    RETRY_FIRST
        .saturating_mul(2_u32.saturating_pow(doublings))
        .min(RETRY_MAX)
}

/// Настройки потока для изоляции запаса.
fn warm_prefs(token: IsolationToken) -> StreamPrefs {
    let mut prefs = StreamPrefs::new();
    prefs.set_isolation(token);
    prefs.connect_to_onion_services(BoolOrAuto::Explicit(true));
    prefs
}

/// Одна прогретая изоляция: цепочка встречи с сервисом построена и
/// остаётся у Arti, соединение закрыто. Возвращает номер назначения
/// и сброс, при котором постройка начата ([`Refill::finished`],
/// [`WarmPool::add`]).
async fn build_warm<R: tor_rtcompat::Runtime>(
    client: &Arc<TorClient<R>>,
    wire: &wire::Wire,
    index: usize,
    target: (String, u16),
    epoch: u64,
) -> (usize, u64, Option<IsolationToken>) {
    wire.settle().await;
    let token = IsolationToken::new();
    // Нужна цепочка, а не поток: его подтверждения не ждать.
    let mut prefs = warm_prefs(token);
    prefs.optimistic();
    let built = tokio::time::timeout(
        WARM_BUILD_TIMEOUT,
        client.connect_with_prefs(target, &prefs),
    )
    .await;
    let token = match built {
        // Соединение не нужно — нужна цепочка, она остаётся у Arti.
        Ok(Ok(stream)) => {
            drop(stream);
            Some(token)
        }
        Ok(Err(error)) => {
            tracing::debug!(kind = ?error.kind(), "tor: warm isolation failed");
            None
        }
        Err(_) => {
            tracing::debug!("tor: warm isolation timed out");
            None
        }
    };
    (index, epoch, token)
}

/// Замер круга готовой цепочки — второй пустой поток по ней
/// ([`WarmPool::measured`]): в Tor круг разных цепочек различается в разы,
/// и запросы берут быстрые. 🔐 Замер — пустой поток без единого байта, как
/// и первый.
async fn probe_warm<R: tor_rtcompat::Runtime>(
    client: &Arc<TorClient<R>>,
    target: (String, u16),
    token: IsolationToken,
    id: u64,
) -> (u64, Option<Duration>) {
    let started = Instant::now();
    let rtt = tokio::time::timeout(
        HOT_CONNECT_TIMEOUT,
        client.connect_with_prefs(target, &warm_prefs(token)),
    )
    .await
    .ok()
    .and_then(Result::ok)
    .map(|probe| {
        drop(probe);
        started.elapsed()
    });
    (id, rtt)
}

/// Случайная пауза между постройками: 2–12 секунд, а когда запас на
/// исходе — 0,3–1,5 секунды. 🔐 Пауза остаётся случайной: время появления
/// цепочек не складывает их в одну пачку.
fn warm_jitter(depleted: bool) -> Duration {
    if depleted {
        jitter_millis(300, 1_200)
    } else {
        jitter_millis(2_000, 10_000)
    }
}

/// `base` плюс случайные до `spread` миллисекунд.
fn jitter_millis(base: u64, spread: u64) -> Duration {
    use rand_core::RngCore as _;
    let random = u64::from(rand_core::OsRng.next_u32())
        .checked_rem(spread)
        .unwrap_or(0);
    Duration::from_millis(base.saturating_add(random))
}

impl<R: tor_rtcompat::Runtime> Arti<R> {
    /// Соединитель порта: `isolated` — анонимный порт (группы и запас).
    fn new(
        client: &Arc<TorClient<R>>,
        isolated: bool,
        front: Option<front::TlsFront>,
        paths: &Arc<Paths>,
    ) -> Arc<Self> {
        Arc::new(Self {
            client: Arc::clone(client),
            isolated,
            front,
            paths: Arc::clone(paths),
            spares: Spares::default(),
        })
    }

    /// Чей запасной путь ([`Spares`]): группа разговора; у порта без
    /// изоляции — общая цепочка, `0`.
    const fn spare_key(&self, group: u32) -> u32 {
        if self.isolated {
            group
        } else {
            0
        }
    }
}

impl<R: tor_rtcompat::Runtime> Connector for Arti<R> {
    type Stream = Upstream;

    fn connect(&self, target: &Target) -> impl Future<Output = io::Result<Upstream>> + Send {
        let client = Arc::clone(&self.client);
        let tls = target.tls;
        let front = self.front.clone();
        let group = target.group;
        let target = (target.host.clone(), target.port);
        let mut prefs = arti_prefs(&target.0);
        let mut hot = None;
        let mut source = OpenSource::Shared;
        if self.isolated {
            // Цепочка группы, если она свежая: по ней поток открывается за
            // круг, а не за постройку. Иначе — открытый поток либо
            // прогретая изоляция из запаса (`WarmPool`), иначе новая.
            let known = (group != 0)
                .then(|| self.paths.groups.token(group))
                .flatten();
            let token = match known {
                Some(token) => {
                    source = OpenSource::Group;
                    token
                }
                None => match self.paths.warm.take(&target, tls) {
                    Some(Taken::Hot(stream, token)) => {
                        source = OpenSource::Hot;
                        hot = Some(*stream);
                        token
                    }
                    Some(Taken::Token(token)) => {
                        source = OpenSource::Warm;
                        token
                    }
                    None => {
                        source = OpenSource::Cold;
                        IsolationToken::new()
                    }
                },
            };
            // У открытого потока цепочка уже выбрана — изоляция ему не нужна.
            if hot.is_none() {
                prefs.set_isolation(token);
            }
            // Срок группы считается от первой связи, а не от последней:
            // иначе живой разговор держал бы одну цепочку без конца.
            if group != 0 && known.is_none() {
                self.paths.groups.remember(group, token);
            }
        } else {
            // Общая цепочка — сменная (`shared.rs`): после скачка сети или
            // зависшего потока подписанные запросы идут новой. Поток, открытый
            // ею заранее, — первым: запросу остаётся сам запрос.
            prefs.set_isolation(self.paths.shared.token());
            if let Some(stream) = self.paths.shared.take_hot(&target, tls, Instant::now()) {
                source = OpenSource::SharedHot;
                hot = Some(stream);
            }
        }

        let paths = (self.isolated && group != 0).then(|| Arc::clone(&self.paths));
        let forget = paths.map(|paths| (paths, group));

        let started = Instant::now();
        let open = arti_open(client, target, prefs, hot, tls, front, forget);
        let wire = self.paths.wire.clone();
        async move {
            wire.settle().await;
            let opened = open.await;
            if let (Ok(_), Some(observer)) = (&opened, OPEN_OBSERVER.get()) {
                observer(source, started.elapsed());
            }
            opened
        }
    }

    /// Следить можно только за соединениями, TLS которых ведёт мост: в них
    /// он видит запрос открытым HTTP.
    fn stall_after(&self, target: &Target) -> Option<Duration> {
        target.tls.then(|| self.paths.stalls.after())
    }

    /// ⚡ Поток завис. Первое зависание — на выброс только путь этого
    /// соединения (цепочка разговора либо общая): у других цепочек свои
    /// узлы, а запас прогретых строился секундами. Второе подряд (за
    /// память сторожа, `bridge::StallClock`) — мёртв, видимо, сам выход в
    /// сеть: всё на выброс, как при смене сети. Повтор платформы идёт новой.
    ///
    /// 🔴 Прежде любое зависание выбрасывало всё — цепочки всех разговоров
    /// и запас, — и следующие сообщения ждали постройки цепочки с нуля
    /// (секунды), хотя медленной была одна.
    fn stalled(&self, target: &Target) {
        // ⚡ По одной цепочке идут и два соединения сразу (части большого
        // файла). Второе говорит о той же цепочке: считать его «вторым
        // зависанием подряд» значило бы выбросить и все остальные.
        if self.isolated && target.group != 0 && self.paths.groups.knows_stalled(target.group) {
            return;
        }
        if self.paths.stalls.note() {
            self.paths.reset();
        } else if !self.isolated {
            self.paths.shared.rotate();
        } else if target.group != 0 {
            self.paths.groups.forget(target.group);
        }
    }

    fn hedging(&self, target: &Target) -> Option<&hedge::Hedging> {
        target.tls.then_some(&self.paths.hedging)
    }

    /// ⚡ Запасной путь для копии запроса — изоляция из запаса (`WarmPool`):
    /// с готовой цепочкой встречи, а то и с открытым потоком, — иначе
    /// новая. Не цепочка разговора и не общая: копия нужна именно потому,
    /// что та молчит.
    ///
    /// 🔐 Изоляция из запаса, как и всегда, — одному соединению: копия
    /// забирает её целиком, и дальше соединение платформы, если копия
    /// ответила первой, идёт ею.
    fn connect_spare(&self, target: &Target) -> impl Future<Output = io::Result<Upstream>> + Send {
        let client = Arc::clone(&self.client);
        let tls = target.tls;
        let front = self.front.clone();
        let group = target.group;
        let target = (target.host.clone(), target.port);
        let mut prefs = arti_prefs(&target.0);
        let mut hot = None;
        let token = match self.paths.warm.take(&target, tls) {
            Some(Taken::Hot(stream, token)) => {
                hot = Some(*stream);
                token
            }
            Some(Taken::Token(token)) => token,
            None => IsolationToken::new(),
        };
        prefs.set_isolation(token);
        self.spares.note(self.spare_key(group), token);
        arti_open(client, target, prefs, hot, tls, front, None)
    }

    /// Готова ли в запасе цепочка: взять её дешевле, чем ждать, пока
    /// достроится своя.
    fn spare_ready(&self, target: &Target) -> bool {
        self.paths.warm.fresh(&(target.host.clone(), target.port)) > 0
    }

    fn line_patience(&self) -> Duration {
        self.paths.line_patience()
    }

    fn line_silent(&self, since: Instant) -> bool {
        self.paths.wire.silent_since(since)
    }

    /// ⚡ Мертво само соединение до узла Tor (сигнал пропал, а телефон о
    /// смене сети не сказал): как при смене сети, всё заново — и сразу, а не
    /// после двух зависаний подряд.
    fn line_lost(&self, since: Instant) {
        // Соседние запросы той же линии замечают тишину вместе с этим:
        // обрывает первый, новой линии остальные не трогают.
        if self.paths.wire.cut_once(since) {
            new_paths(
                &tokio::runtime::Handle::current(),
                &self.client,
                &self.paths,
            );
        }
    }

    /// Запасной путь ответил (или открылся) первым — цепочка, которой шёл
    /// запрос, медленная или мёртвая. Новые соединения разговора (или
    /// подписанные) идут цепочкой запасного пути — она доказано жива;
    /// неизвестна — новой. Остальное не трогается: это не смена сети.
    fn spare_won(&self, target: &Target) {
        let spare = self.spares.take(self.spare_key(target.group));
        match (self.isolated, spare) {
            (false, Some(token)) => self.paths.shared.adopt(token),
            (false, None) => self.paths.shared.rotate(),
            // Без группы у каждого соединения и так своя цепочка.
            (true, _) if target.group == 0 => {}
            (true, Some(token)) => self.paths.groups.remember(target.group, token),
            (true, None) => self.paths.groups.forget(target.group),
        }
    }
}

/// Настройки потока Arti к назначению.
///
/// Onion-сервис сервера (см. `Allowlist::via_onion`): Arti по умолчанию к
/// ним не ходит, разрешение — явное и только для адресов `.onion`, которые
/// мост получил из собственного списка.
fn arti_prefs(host: &str) -> StreamPrefs {
    let mut prefs = StreamPrefs::new();
    if host
        .rsplit_once('.')
        .is_some_and(|(_, tld)| tld.eq_ignore_ascii_case("onion"))
    {
        prefs.connect_to_onion_services(BoolOrAuto::Explicit(true));
    }
    prefs
}

/// Поток Arti до назначения — уже открытый (`hot`) либо новый, с TLS моста,
/// если он нужен. `forget` — группа, чью цепочку забыть, если поток не
/// открылся: повтор пойдёт другой, а не той же мёртвой.
async fn arti_open<R: tor_rtcompat::Runtime>(
    client: Arc<TorClient<R>>,
    target: (String, u16),
    prefs: StreamPrefs,
    hot: Option<Upstream>,
    tls: bool,
    front: Option<front::TlsFront>,
    forget: Option<(Arc<Paths>, u32)>,
) -> io::Result<Upstream> {
    if let Some(stream) = hot {
        return Ok(stream);
    }
    let opened = open_stream(&client, target, prefs, tls, front).await;
    if let (Err(_), Some((paths, group))) = (&opened, &forget) {
        paths.groups.forget(*group);
    }
    opened
}

/// Новый поток Arti до назначения. ⚡ С TLS моста — одним кругом вместе с
/// рукопожатием ([`open_hot`]).
async fn open_stream<R: tor_rtcompat::Runtime>(
    client: &TorClient<R>,
    target: (String, u16),
    mut prefs: StreamPrefs,
    tls: bool,
    front: Option<front::TlsFront>,
) -> io::Result<Upstream> {
    if tls {
        prefs.optimistic();
    }
    let stream = client
        .connect_with_prefs(target, &prefs)
        .await
        .map_err(|error| {
            tracing::debug!(kind = ?error.kind(), "tor connect failed");
            io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "tor: destination unreachable",
            )
        })?;
    if !tls {
        return Ok(Upstream::Plain(Box::new(stream)));
    }
    // 🔐 Назначение с TLS моста, а TLS не собран — отказ, а не
    // открытый HTTP до сервера.
    let front = front
        .ok_or_else(|| io::Error::new(io::ErrorKind::ConnectionRefused, "tor: no tls front"))?;
    front_handshake(&front, stream).await
}

/// Соединитель входа для сайтов: у каждого сайта (хоста) своя изоляция
/// Arti, то есть своя цепочка, на всё время, пока вход открыт. Страница
/// одного сайта делает много соединений — им одна цепочка; разные сайты
/// по выходному узлу посетителя не свяжут.
///
/// Onion-сайт из сборки идёт изоляцией сайта, общей с прогревом и
/// переживающей закрытие окна, и первым берёт заранее открытый поток
/// (`sites.rs`).
struct WebArti<R: tor_rtcompat::Runtime> {
    client: Arc<TorClient<R>>,
    isolation: std::sync::Mutex<std::collections::HashMap<String, IsolationToken>>,
    sites: Arc<sites::Sites<DataStream>>,
}

impl<R: tor_rtcompat::Runtime> Connector for WebArti<R> {
    type Stream = DataStream;

    fn connect(&self, target: &Target) -> impl Future<Output = io::Result<DataStream>> + Send {
        let client = Arc::clone(&self.client);
        let host = target.host.to_ascii_lowercase();
        let port = target.port;
        let site = (host, port);
        let now = Instant::now();
        let ready = self.sites.take_hot(&site, now);
        let token = self.sites.token(&site, now).unwrap_or_else(|| {
            self.isolation.lock().map_or_else(
                |_| IsolationToken::new(),
                |mut map| {
                    *map.entry(site.0.clone())
                        .or_insert_with(IsolationToken::new)
                },
            )
        });
        let (host, port) = site;
        let mut prefs = StreamPrefs::new();
        prefs.set_isolation(token);
        if host.rsplit('.').next() == Some("onion") {
            prefs.connect_to_onion_services(BoolOrAuto::Explicit(true));
        }
        async move {
            if let Some(stream) = ready {
                return Ok(stream);
            }
            client
                .connect_with_prefs((host, port), &prefs)
                .await
                .map_err(|error| {
                    tracing::debug!(kind = ?error.kind(), "tor web connect failed");
                    io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        "tor: destination unreachable",
                    )
                })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fractions_become_percent() {
        assert_eq!(percent(0.0), 0);
        assert_eq!(percent(0.456), 46);
        assert_eq!(percent(1.0), 100);
        assert_eq!(percent(1.7), 100);
        assert_eq!(percent(-0.2), 0);
        assert_eq!(percent(f32::NAN), 0);
    }

    fn target() -> (String, u16) {
        ("example.onion".to_owned(), 443)
    }

    /// Свёрнутому — малый запас и закрытое окно отправки.
    #[test]
    fn background_keeps_a_small_reserve_and_disarms() {
        let pool = WarmPool::default();
        assert_eq!(pool.target_size(), WARM_POOL);
        pool.arm(Instant::now() + Duration::from_secs(30));
        pool.set_background(true);
        assert_eq!(pool.target_size(), WARM_BACKGROUND);
        assert!(!pool.armed(), "свёрнутому окно отправки закрыто");
        pool.set_background(false);
        assert_eq!(pool.target_size(), WARM_POOL);
    }

    /// Подсказка продлевает «горячее» окно, но не укорачивает его.
    #[test]
    fn arming_extends_and_never_shortens() {
        let pool = WarmPool::default();
        assert!(!pool.armed());
        let now = Instant::now();
        pool.arm(now + Duration::from_secs(30));
        assert!(pool.armed());
        pool.arm(now + Duration::from_secs(1));
        let until = pool.armed_until.lock().expect("замок").expect("окно");
        assert_eq!(until, now + Duration::from_secs(30));
        pool.arm(now.checked_sub(Duration::from_secs(1)).unwrap_or(now));
        assert!(pool.armed(), "прошлое время окно не закрывает");
    }

    /// Открывается не больше `HOT_STREAMS`, и соединение берёт изоляцию,
    /// которую сейчас не открывают для запаса.
    #[test]
    fn heating_is_bounded_and_skipped_by_connections() {
        let pool = WarmPool::default();
        for _ in 0..3 {
            pool.put(target(), IsolationToken::new());
        }
        for _ in 0..HOT_STREAMS {
            pool.put(target(), IsolationToken::new());
        }
        let heating = pool.to_heat(&target());
        assert_eq!(heating.len(), HOT_STREAMS);
        assert!(pool.to_heat(&target()).is_empty(), "уже открываются");

        let Some(Taken::Token(token)) = pool.take(&target(), false) else {
            panic!("ожидалась изоляция без потока");
        };
        assert!(heating.iter().all(|(_, heated)| *heated != token));
    }

    /// 🔐 Запись забрали, пока для неё открывался поток: поток не
    /// возвращается в пул и не достанется второму соединению.
    #[test]
    fn a_stream_for_a_taken_isolation_is_not_kept() {
        let pool = WarmPool::default();
        pool.put(target(), IsolationToken::new());
        let heating = pool.to_heat(&target());
        assert_eq!(heating.len(), 1);
        assert!(matches!(pool.take(&target(), false), Some(Taken::Token(_))));
        pool.heated(heating[0].0, None, Duration::ZERO);
        assert!(pool.ready.lock().expect("замок").is_empty());
        assert!(pool.take(&target(), false).is_none());
    }

    /// Смена сети: всё готовое выбрасывается.
    #[test]
    fn a_network_change_drops_everything() {
        let pool = WarmPool::default();
        pool.put(target(), IsolationToken::new());
        pool.put(target(), IsolationToken::new());
        pool.reset();
        assert_eq!(pool.fresh(&target()), 0);
        assert!(pool.take(&target(), false).is_none());
    }

    /// Неудачное открытие снимает отметку: изоляцию откроют снова.
    #[test]
    fn a_failed_heat_can_be_retried() {
        let pool = WarmPool::default();
        pool.put(target(), IsolationToken::new());
        let first = pool.to_heat(&target());
        pool.heated(first[0].0, None, Duration::ZERO);
        assert_eq!(pool.to_heat(&target()).len(), 1);
    }

    /// Цепочка в запас — сразу и без замера; медленная (больше двух
    /// медиан) уходит, как только замерена; пока замеров мало — остаётся
    /// любая; запрос берёт самую быструю.
    #[test]
    fn slow_circuits_are_dropped_and_fast_ones_taken_first() {
        let pool = WarmPool::default();
        let ms = Duration::from_millis;
        let add = |rtt: Option<Duration>| {
            let token = IsolationToken::new();
            let id = pool
                .add(pool.epoch(), target(), token)
                .expect("тот же сброс");
            assert_eq!(
                pool.ready.lock().expect("замок").back().map(|warm| warm.id),
                Some(id),
                "в запасе ещё до замера"
            );
            (token, pool.measured(id, rtt))
        };
        assert!(add(Some(ms(5_000))).1, "замеров мало");
        assert!(add(Some(ms(400))).1);
        let (fast, kept) = add(Some(ms(300)));
        assert!(kept);
        // Медиана из 300, 400, 5000 — 400: 900 — медленно, 700 — нет.
        assert!(!add(Some(ms(900))).1);
        assert!(add(Some(ms(700))).1);
        assert!(add(None).1, "без замера — остаётся");
        assert_eq!(pool.fresh(&target()), 5, "медленная ушла из запаса");

        let Some(Taken::Token(token)) = pool.take(&target(), false) else {
            panic!("ожидалась изоляция");
        };
        assert_eq!(token, fast, "первой — самая быстрая");
    }

    /// Замер пришёл, когда изоляцию уже забрали, — ничего не меняет. Поток
    /// для запаса не открылся — замера он не дал, и решает пробный.
    #[test]
    fn a_late_measurement_changes_nothing() {
        let pool = WarmPool::default();
        let id = pool
            .add(pool.epoch(), target(), IsolationToken::new())
            .expect("тот же сброс");
        assert!(pool.take(&target(), false).is_some());
        assert!(pool.measured(id, Some(Duration::from_mins(1))));
        assert_eq!(pool.fresh(&target()), 0);

        for rtt in [300, 400, 500] {
            let id = pool
                .add(pool.epoch(), target(), IsolationToken::new())
                .expect("тот же сброс");
            assert!(pool.measured(id, Some(Duration::from_millis(rtt))));
        }
        let id = pool
            .add(pool.epoch(), target(), IsolationToken::new())
            .expect("тот же сброс");
        let heating = pool.to_heat(&target());
        let (heated, _) = heating
            .iter()
            .copied()
            .find(|(heated, _)| *heated == id)
            .expect("открывается и незамеренная");
        pool.heated(heated, None, Duration::from_millis(350));
        // Поток не открылся — замера нет, и пробный замер решает сам.
        assert!(!pool.measured(id, Some(Duration::from_secs(5))));
        assert_eq!(pool.fresh(&target()), 3);
    }

    /// 🔐 Постройка, начатая до смены сети, в запас не попадает: она шла
    /// по прежней сети.
    #[test]
    fn a_build_from_before_a_network_change_is_dropped() {
        let pool = WarmPool::default();
        let before = pool.epoch();
        pool.reset();
        assert_ne!(pool.epoch(), before);
        assert_eq!(pool.add(before, target(), IsolationToken::new()), None);
        assert_eq!(pool.fresh(&target()), 0);
        assert!(pool
            .add(pool.epoch(), target(), IsolationToken::new())
            .is_some());
        assert_eq!(pool.fresh(&target()), 1);
    }

    /// Пауза расписания — всегда своя, чтобы тесты видели, какая.
    fn pauses() -> impl FnMut(bool) -> Duration {
        |depleted| {
            if depleted {
                Duration::from_millis(500)
            } else {
                Duration::from_secs(5)
            }
        }
    }

    /// После запуска и смены сети первая постройка — сразу, следующие —
    /// с короткой паузой, и в пути их не больше `WARM_PARALLEL`; готовая
    /// освобождает место.
    #[test]
    fn refill_starts_at_once_and_keeps_several_builds_in_flight() {
        let mut jitter = pauses();
        let mut plan = Refill::new(1, 0);
        let start = Instant::now();
        assert_eq!(
            plan.step(start, 0, &[0], WARM_POOL, &mut jitter),
            RefillStep::Build(0)
        );
        let mut now = start;
        for _ in 1..WARM_PARALLEL {
            let next = now + Duration::from_millis(500);
            assert_eq!(
                plan.step(now, 0, &[0], WARM_POOL, &mut jitter),
                RefillStep::Until(next)
            );
            now = next;
            assert_eq!(
                plan.step(now, 0, &[0], WARM_POOL, &mut jitter),
                RefillStep::Build(0)
            );
        }
        assert_eq!(
            plan.step(now, 0, &[0], WARM_POOL, &mut jitter),
            RefillStep::Idle,
            "в пути уже WARM_PARALLEL"
        );

        // Одна готова: место свободно — следующая после паузы.
        plan.finished(now, 0, 0, true);
        assert_eq!(
            plan.step(now, 0, &[1], WARM_POOL, &mut jitter),
            RefillStep::Until(now + Duration::from_millis(500))
        );
    }

    /// Взятую изоляцию заменяет постройка после случайной паузы, а не в ту
    /// же секунду; полный запас ничего не строит.
    #[test]
    fn a_taken_isolation_is_replaced_after_a_pause() {
        let mut jitter = pauses();
        let mut plan = Refill::new(1, 0);
        let now = Instant::now();
        assert_eq!(
            plan.step(now, 0, &[WARM_POOL], WARM_POOL, &mut jitter),
            RefillStep::Idle
        );
        let later = now + Duration::from_secs(5);
        assert_eq!(
            plan.step(now, 0, &[WARM_POOL - 1], WARM_POOL, &mut jitter),
            RefillStep::Until(later)
        );
        assert_eq!(
            plan.step(later, 0, &[WARM_POOL - 1], WARM_POOL, &mut jitter),
            RefillStep::Build(0)
        );
        assert_eq!(
            plan.step(later, 0, &[WARM_POOL - 1], WARM_POOL, &mut jitter),
            RefillStep::Idle,
            "одной в пути хватает"
        );
        // Свёрнутому — малый запас: трёх хватает.
        let mut plan = Refill::new(1, 0);
        assert_eq!(
            plan.step(now, 0, &[WARM_BACKGROUND], WARM_BACKGROUND, &mut jitter),
            RefillStep::Idle
        );
    }

    /// Сбои подряд — передышка растёт до минуты; удача и смена сети её
    /// снимают, а постройки прежней сети не держат места новой.
    #[test]
    fn failures_back_off_and_a_network_change_starts_over() {
        let mut jitter = pauses();
        let mut plan = Refill::new(1, 0);
        let now = Instant::now();
        for _ in 0..WARM_PARALLEL {
            assert!(matches!(
                plan.step(now, 0, &[0], WARM_POOL, &mut |_| Duration::ZERO),
                RefillStep::Build(0)
            ));
        }
        for (failures, pause) in [(1, 5), (2, 10), (3, 20), (4, 40)] {
            plan.finished(now, 0, 0, false);
            assert_eq!(plan.failures, failures);
            assert_eq!(
                plan.step(now, 0, &[0], WARM_POOL, &mut jitter),
                RefillStep::Until(now + Duration::from_secs(pause))
            );
        }
        assert_eq!(warm_backoff(5), RETRY_MAX);
        assert_eq!(warm_backoff(50), RETRY_MAX);

        // Сеть сменилась: сразу, и постройки прежней сети не в счёт.
        assert!(matches!(
            plan.step(now, 0, &[0], WARM_POOL, &mut |_| Duration::ZERO),
            RefillStep::Until(_)
        ));
        plan.finished(now, 0, 0, false);
        assert_eq!(
            plan.step(now, 1, &[0], WARM_POOL, &mut jitter),
            RefillStep::Build(0)
        );
        plan.finished(now, 0, 0, true);
        assert_eq!(
            plan.flying,
            vec![1],
            "прежняя сеть не освобождает места новой"
        );
        plan.finished(now, 1, 0, false);
        plan.finished(now, 1, 0, true);
        assert_eq!(plan.failures, 0, "удача снимает передышку");
        assert_eq!(plan.calm_until, None);
    }

    /// Группа держит одну цепочку минуту, а потом берёт новую: чат идёт
    /// по готовой цепочке, но вся переписка не ложится в одну нить.
    #[test]
    fn a_group_keeps_one_circuit_for_a_minute() {
        let groups = Groups::default();
        assert_eq!(groups.token(7), None, "ничего не помним");

        let first = IsolationToken::new();
        groups.remember(7, first);
        assert_eq!(groups.token(7), Some(first), "та же цепочка чату");
        assert_eq!(groups.token(8), None, "другой чат — своя цепочка");

        groups.age(GROUP_MAX_AGE);
        assert_eq!(groups.token(7), None, "минута прошла");
        assert_eq!(groups.len(), 0, "просроченное не копится");

        // Новая цепочка группы живёт свою минуту, а не минуту прежней.
        let second = IsolationToken::new();
        groups.remember(7, second);
        assert_eq!(groups.token(7), Some(second));
        assert_ne!(second, first);
    }

    /// Поток по цепочке разговора не открылся — она забыта; сеть сменилась
    /// — забыты все: повтор и отправка после скачка идут новой цепочкой,
    /// а не мёртвой прежней.
    #[test]
    fn a_failed_or_stale_group_circuit_is_forgotten() {
        let groups = Groups::default();
        groups.remember(7, IsolationToken::new());
        groups.remember(8, IsolationToken::new());

        groups.forget(7);
        assert_eq!(groups.token(7), None, "мёртвая цепочка забыта");
        assert!(groups.token(8).is_some(), "чужая цепочка цела");

        groups.clear();
        assert_eq!(groups.len(), 0, "сеть сменилась — всё заново");
    }

    /// Два соединения одной группы, замолчавшие вместе, — одно зависание:
    /// остальные цепочки оно не выбрасывает.
    #[test]
    fn two_streams_of_one_group_stall_once() {
        let groups = Groups::default();
        assert!(!groups.knows_stalled(7), "первое — новость");
        assert!(groups.knows_stalled(7), "второе — о той же цепочке");
        assert!(!groups.knows_stalled(8), "другая цепочка — сама по себе");
    }

    /// Цепочку, построенную пушем, вход не выбрасывает: запас и цепочки
    /// разговоров — заново, общая — та же; полный сброс меняет и её.
    #[test]
    fn a_reset_can_keep_the_shared_chain() {
        let paths = Paths::new(Arc::new(WarmPool::default()), wire::Wire::default());
        let shared = paths.shared.token();
        paths.groups.remember(7, IsolationToken::new());
        paths.warm.put(target(), IsolationToken::new());

        paths.reset_keep_shared();
        assert_eq!(paths.shared.token(), shared, "общая цепочка та же");
        assert_eq!(paths.groups.len(), 0);
        assert_eq!(paths.warm.fresh(&target()), 0);

        paths.reset();
        assert_ne!(paths.shared.token(), shared, "полный сброс — новая");
    }

    /// ⚡ Порты моста открываются заново на тех же номерах: задача,
    /// державшая прежний сокет, снята, и новый вход принимает соединения.
    #[test]
    fn ports_are_reopened_on_the_same_numbers() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("рантайм");
        runtime.block_on(async {
            let first = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("порт");
            let second = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("порт");
            let port = first.local_addr().expect("адрес").port();
            let isolated = second.local_addr().expect("адрес").port();
            let hold = |listener: TcpListener| {
                tokio::spawn(async move {
                    loop {
                        let _ = listener.accept().await;
                    }
                })
            };
            let old = vec![hold(first), hold(second)];

            let (shared, isolated_listener) =
                rebind(old, port, isolated).await.expect("те же номера");
            assert_eq!(shared.local_addr().expect("адрес").port(), port);
            assert_eq!(
                isolated_listener.local_addr().expect("адрес").port(),
                isolated
            );
            let (accepted, connected) = tokio::join!(
                shared.accept(),
                tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            );
            assert!(accepted.is_ok() && connected.is_ok(), "вход принимает");
        });
    }

    /// 🔐 Мост без назначений не запускается: он никого бы не пустил,
    /// а приложение считало бы сеть рабочей.
    #[test]
    fn an_empty_allowlist_is_refused() {
        let dir = tempfile::tempdir().expect("каталог");
        let result = EmbeddedTor::start(TorSettings {
            state_dir: dir.path().join("state"),
            cache_dir: dir.path().join("cache"),
            trusted_prefix: None,
            destinations: Allowlist::new(Vec::<(String, u16)>::new()),
            sites: Allowlist::web(),
            bridges: Vec::new(),
            transports: Vec::new(),
            allow_private_bridges: false,
            front: None,
        });

        assert!(matches!(result, Err(TorError::NoDestinations)));
    }
}

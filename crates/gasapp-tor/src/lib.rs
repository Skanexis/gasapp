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
mod meek;
pub mod moat;
pub mod socks;
pub mod webtunnel;

use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use arti_client::config::pt::TransportConfigBuilder;
use arti_client::config::{BoolOrAuto, BridgeConfigBuilder, CfgPath, TorClientConfigBuilder};
use arti_client::{BootstrapBehavior, DataStream, IsolationToken, StreamPrefs, TorClient};
use arti_client::{HasKind as _, TorClientConfig};
use futures::StreamExt as _;
use tokio::net::TcpListener;
use tokio::runtime::Runtime;
use tokio::sync::watch;

pub use socks::{Allowlist, OnionError};

use bridge::Connector;
use socks::Target;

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
/// (2026-12, «первое — 5 секунд, остальные по 10»).
const WARM_POOL: usize = 10;

/// Меньше стольких прогретых — запас на исходе, пополнять быстрее.
const WARM_LOW: usize = 5;

/// Меньше стольких — строить по две сразу: одна постройка — 5–15 секунд,
/// и по одной пустой запас не догонял переписку.
const WARM_CRITICAL: usize = 2;

/// Сколько прогретая изоляция годна: Arti держит цепочку встречи десять
/// минут после последнего использования (`tor-hsclient`,
/// `RETAIN_CIRCUIT_AFTER_LAST_USE`), берём с запасом.
const WARM_MAX_AGE: Duration = Duration::from_mins(8);

/// Как часто пул проверяет, не устарели ли прогретые изоляции.
const WARM_CHECK: Duration = Duration::from_mins(1);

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
    /// Логин и пароль SOCKS5 моста.
    socks_credentials: (String, String),
    /// Клиент Tor — для входа сайтов ([`EmbeddedTor::open_web_port`]).
    client: Arc<TorClient<tor_rtcompat::PreferredRuntime>>,
    /// Открытый вход для сайтов мини-приложений.
    web: std::sync::Mutex<Option<WebSession>>,
    /// `Option` — чтобы [`Drop`] мог остановить рантайм с таймаутом.
    runtime: Option<Runtime>,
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

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("gasapp-tor")
            .enable_all()
            .build()
            .map_err(|_| TorError::Runtime)?;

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

        let client = runtime.block_on(async {
            TorClient::builder()
                .config(config)
                .bootstrap_behavior(BootstrapBehavior::OnDemand)
                .create_unbootstrapped()
                .map_err(|_| TorError::Config)
        })?;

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

        let destinations = Arc::new(settings.destinations);

        // Прогрев onion-сервиса сервера: первая встреча — это дескриптор
        // и цепочки встречи, десятки секунд. Без прогрева их ждал первый
        // настоящий запрос (регистрация) и не укладывался в таймаут.
        for (host, port) in destinations.onion_targets() {
            runtime.spawn(warm_onion(Arc::clone(&client), host, port));
        }

        // Анонимные соединения с onion-сервисом — на заранее прогретых
        // изоляциях (`WarmPool`): каждая по-прежнему одна на соединение.
        let warm = Arc::new(WarmPool::default());
        let onion_targets = destinations.onion_targets();
        if !onion_targets.is_empty() {
            runtime.spawn(keep_warm(
                Arc::clone(&client),
                Arc::clone(&warm),
                onion_targets,
            ));
        }

        runtime.spawn(bridge::serve(
            listener,
            Arc::new(Arti {
                client: Arc::clone(&client),
                isolated: false,
                warm: None,
            }),
            Arc::clone(&destinations),
            Some(Arc::clone(&credentials)),
        ));
        runtime.spawn(bridge::serve(
            isolated_listener,
            Arc::new(Arti {
                client: Arc::clone(&client),
                isolated: true,
                warm: Some(warm),
            }),
            destinations,
            Some(credentials),
        ));

        Ok(Self {
            port,
            isolated_port,
            status,
            bridges: settings.bridges,
            socks_credentials: (username, password),
            client,
            web: std::sync::Mutex::new(None),
            runtime: Some(runtime),
        })
    }

    /// Открывает вход для сайтов мини-приложений: SOCKS5 на 127.0.0.1,
    /// любой публичный адрес на порту 443 ([`Allowlist::web`]), у каждого
    /// сайта своя цепочка Tor (сайты не свяжут посетителя по выходному
    /// узлу). Уже открыт — тот же.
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
        let task = runtime.spawn(bridge::serve(
            listener,
            Arc::new(WebArti {
                client: Arc::clone(&self.client),
                isolation: std::sync::Mutex::new(std::collections::HashMap::new()),
            }),
            Arc::new(Allowlist::web()),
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

    bytes
        .iter()
        .fold(String::with_capacity(32), |mut text, byte| {
            use std::fmt::Write as _;
            let _ = write!(text, "{byte:02x}");
            text
        })
}

/// Собирает настройки Arti.
fn client_config(settings: &TorSettings) -> Result<TorClientConfig, TorError> {
    let mut builder =
        TorClientConfigBuilder::from_directories(&settings.state_dir, &settings.cache_dir);

    // Цепочки к порту сервера строятся заранее, ещё до первого запроса:
    // иначе первый запрос ждёт постройки цепочки (секунды через Tor).
    let predicted = builder.preemptive_circuits().initial_predicted_ports();
    for port in settings.destinations.ports() {
        if !predicted.contains(&port) {
            predicted.push(port);
        }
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

/// Соединитель через Arti.
///
/// `isolated` — каждое соединение в своей изоляции Arti, то есть на
/// своей цепочке. Для анонимных запросов (sealed sender, вложения,
/// поиск, журнал ключей): иначе они шли бы той же цепочкой, что
/// запросы за подписью устройства, и сервер связал бы их по выходному
/// узлу и времени. Общая цепочка на минуту ускоряла бы загрузку альбома,
/// но связывала бы для сервера и прочие анонимные запросы (отправки
/// разным людям, ленты каналов) — поэтому на каждое соединение своя.
struct Arti<R: tor_rtcompat::Runtime> {
    client: Arc<TorClient<R>>,
    isolated: bool,
    /// Прогретые изоляции — только у анонимного порта.
    warm: Option<Arc<WarmPool>>,
}

/// Прогретые изоляции для анонимных соединений с onion-сервисом сервера.
///
/// Каждое анонимное соединение идёт в своей изоляции Arti, а у Arti
/// состояние onion-сервиса своё на каждую изоляцию: дескриптор, точка
/// знакомства, цепочка встречи — заново, 5–15 секунд через Tor. Отправка
/// сообщения — два таких соединения (discovery и конверт): 20–30 секунд.
///
/// Пул строит эти цепочки заранее, в фоне, по одной и с паузами: изоляция
/// соединяется с сервисом (соединение сразу закрывается), а потом
/// отдаётся ровно одному настоящему соединению. 🔐 Как и прежде, одна
/// изоляция — одно соединение: сервер не свяжет соседние анонимные
/// запросы общей цепочкой. Случайные паузы между постройками — чтобы
/// и время появления цепочек не складывало их в одну пачку.
#[derive(Default)]
struct WarmPool {
    ready: std::sync::Mutex<VecDeque<Warm>>,
    /// Изоляцию забрали — пора строить замену.
    taken: tokio::sync::Notify,
}

struct Warm {
    target: (String, u16),
    token: IsolationToken,
    at: Instant,
}

impl WarmPool {
    /// Свежая прогретая изоляция для назначения — один раз.
    fn take(&self, target: &(String, u16)) -> Option<IsolationToken> {
        let token = {
            let mut ready = self.ready.lock().ok()?;
            ready.retain(|warm| warm.at.elapsed() < WARM_MAX_AGE);
            let position = ready.iter().position(|warm| &warm.target == target)?;
            ready.remove(position)?.token
        };
        self.taken.notify_one();
        Some(token)
    }

    /// Сколько свежих изоляций к назначению.
    fn fresh(&self, target: &(String, u16)) -> usize {
        self.ready.lock().map_or(WARM_POOL, |mut ready| {
            ready.retain(|warm| warm.at.elapsed() < WARM_MAX_AGE);
            ready.iter().filter(|warm| &warm.target == target).count()
        })
    }

    fn put(&self, target: (String, u16), token: IsolationToken) {
        if let Ok(mut ready) = self.ready.lock() {
            ready.push_back(Warm {
                target,
                token,
                at: Instant::now(),
            });
        }
    }
}

/// Держит пул полным: по одной изоляции, со случайной паузой между ними.
async fn keep_warm<R: tor_rtcompat::Runtime>(
    client: Arc<TorClient<R>>,
    pool: Arc<WarmPool>,
    targets: Vec<(String, u16)>,
) {
    while client.bootstrap().await.is_err() {
        tokio::time::sleep(RETRY_FIRST).await;
    }

    let mut first = true;
    loop {
        for target in &targets {
            while pool.fresh(target) < WARM_POOL {
                if !first {
                    // Запас на исходе (идёт переписка) — пополнять быстрее.
                    tokio::time::sleep(warm_jitter(pool.fresh(target) < WARM_LOW)).await;
                }
                first = false;

                // Запас почти пуст — две постройки сразу.
                let built = if pool.fresh(target) < WARM_CRITICAL {
                    let (first, second) =
                        tokio::join!(warm_one(&client, target), warm_one(&client, target));
                    [first, second]
                        .into_iter()
                        .flatten()
                        .map(|token| pool.put(target.clone(), token))
                        .count()
                } else {
                    warm_one(&client, target)
                        .await
                        .map(|token| pool.put(target.clone(), token))
                        .into_iter()
                        .count()
                };
                if built == 0 {
                    tokio::time::sleep(RETRY_FIRST).await;
                    break;
                }
            }
        }

        tokio::select! {
            () = pool.taken.notified() => {}
            () = tokio::time::sleep(WARM_CHECK) => {}
        }
    }
}

/// Одна прогретая изоляция: цепочка встречи с сервисом построена и
/// остаётся у Arti, соединение закрыто.
async fn warm_one<R: tor_rtcompat::Runtime>(
    client: &Arc<TorClient<R>>,
    target: &(String, u16),
) -> Option<IsolationToken> {
    let token = IsolationToken::new();
    let mut prefs = StreamPrefs::new();
    prefs.set_isolation(token);
    prefs.connect_to_onion_services(BoolOrAuto::Explicit(true));
    match client.connect_with_prefs(target.clone(), &prefs).await {
        // Соединение не нужно — нужна цепочка, она остаётся у Arti.
        Ok(stream) => {
            drop(stream);
            Some(token)
        }
        Err(error) => {
            tracing::debug!(kind = ?error.kind(), "tor: warm isolation failed");
            None
        }
    }
}

/// Случайная пауза между постройками: 2–12 секунд, а когда запас на
/// исходе — 0,3–1,5 секунды. 🔐 Пауза остаётся случайной: время появления
/// цепочек не складывает их в одну пачку.
fn warm_jitter(depleted: bool) -> Duration {
    use rand_core::RngCore as _;
    let (base, spread): (u64, u64) = if depleted {
        (300, 1_200)
    } else {
        (2_000, 10_000)
    };
    let random = u64::from(rand_core::OsRng.next_u32())
        .checked_rem(spread)
        .unwrap_or(0);
    Duration::from_millis(base.saturating_add(random))
}

impl<R: tor_rtcompat::Runtime> Connector for Arti<R> {
    type Stream = DataStream;

    fn connect(&self, target: &Target) -> impl Future<Output = io::Result<DataStream>> + Send {
        let client = Arc::clone(&self.client);
        let target = (target.host.clone(), target.port);
        let mut prefs = StreamPrefs::new();
        if self.isolated {
            // Прогретая изоляция, если есть (`WarmPool`), иначе новая.
            let token = self
                .warm
                .as_ref()
                .and_then(|pool| pool.take(&target))
                .unwrap_or_else(IsolationToken::new);
            prefs.set_isolation(token);
        }
        // Onion-сервис сервера (см. `Allowlist::via_onion`): Arti по
        // умолчанию к ним не ходит, разрешение — явное и только для
        // адресов `.onion`, которые мост получил из собственного списка.
        if target
            .0
            .rsplit_once('.')
            .is_some_and(|(_, tld)| tld.eq_ignore_ascii_case("onion"))
        {
            prefs.connect_to_onion_services(BoolOrAuto::Explicit(true));
        }

        async move {
            client
                .connect_with_prefs(target, &prefs)
                .await
                .map_err(|error| {
                    tracing::debug!(kind = ?error.kind(), "tor connect failed");
                    io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        "tor: destination unreachable",
                    )
                })
        }
    }
}

/// Соединитель входа для сайтов: у каждого сайта (хоста) своя изоляция
/// Arti, то есть своя цепочка, на всё время, пока вход открыт. Страница
/// одного сайта делает много соединений — им одна цепочка; разные сайты
/// по выходному узлу посетителя не свяжут.
struct WebArti<R: tor_rtcompat::Runtime> {
    client: Arc<TorClient<R>>,
    isolation: std::sync::Mutex<std::collections::HashMap<String, IsolationToken>>,
}

impl<R: tor_rtcompat::Runtime> Connector for WebArti<R> {
    type Stream = DataStream;

    fn connect(&self, target: &Target) -> impl Future<Output = io::Result<DataStream>> + Send {
        let client = Arc::clone(&self.client);
        let host = target.host.to_ascii_lowercase();
        let token = self.isolation.lock().map_or_else(
            |_| IsolationToken::new(),
            |mut map| *map.entry(host.clone()).or_insert_with(IsolationToken::new),
        );
        let mut prefs = StreamPrefs::new();
        prefs.set_isolation(token);
        if host.rsplit('.').next() == Some("onion") {
            prefs.connect_to_onion_services(BoolOrAuto::Explicit(true));
        }
        let port = target.port;
        async move {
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
            bridges: Vec::new(),
            transports: Vec::new(),
            allow_private_bridges: false,
        });

        assert!(matches!(result, Err(TorError::NoDestinations)));
    }
}

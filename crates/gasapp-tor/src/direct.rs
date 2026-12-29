// SPDX-License-Identifier: Apache-2.0

//! Мост для **прямого** подключения: анонимные запросы — по заранее
//! открытым TLS-соединениям до сервера.
//!
//! # Зачем
//!
//! Напрямую (режим по умолчанию) анонимный запрос — отправка сообщения,
//! квитанция, «печатает» — не переиспользует соединение: иначе сервер
//! связал бы его с запросами за подписью устройства, шедшими по тому же
//! соединению. Значит, каждый такой запрос — три круга до сервера:
//! TCP, TLS, сам запрос. На мобильной сети это сотни миллисекунд на
//! каждое сообщение.
//!
//! Тот же приём, что у встроенного Tor (`front.rs`): платформа говорит с
//! мостом открытым HTTP через SOCKS5 на 127.0.0.1, а мост берёт соединение
//! с TLS до сервера, открытое **заранее**, пока человек набирает текст
//! ([`DirectFront::prepare_send`]). Запросу остаётся один круг.
//!
//! # 🔐 Что остаётся прежним
//!
//! * Одно соединение — один анонимный запрос: соединение из запаса
//!   отдаётся ровно одному запросу и закрывается после ответа (платформа
//!   шлёт `Connection: close`). Ненужное закрывается пустым, без единого
//!   байта HTTP: серверу оно ничего не говорит.
//! * TLS до сервера с проверкой цепочки и пиннингом — тот же, что у моста
//!   Tor (`front::TlsFront`), без возобновления сессий: билет связал бы
//!   соединения между собой.
//! * Запросы за подписью идут, как прежде, платформой — мимо моста.
//!
//! # 🔐 Ограничения моста
//!
//! * Слушает только 127.0.0.1, порт случайный, пароль SOCKS5 — случайный
//!   на запуск (как у моста Tor: порт на петле виден всем приложениям).
//! * Пускает только на адрес-фронт [`FRONT_HOST`]; сам открывает
//!   соединения только к серверу из настроек. Открытого TCP насквозь нет.
//!
//! # Чего это НЕ меняет
//!
//! Напрямую сервер видит адрес устройства — с мостом так же. Мост ускоряет
//! и разводит соединения, но адреса не прячет: для этого — Tor.

use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::Runtime;
use tokio::sync::Notify;
use tokio_rustls::client::TlsStream;

use crate::bridge::{self, Connector};
use crate::front::{FrontSettings, TlsFront, FRONT_HOST, FRONT_PORT};
use crate::hedge::Hedging;
use crate::socks::{self, Allowlist, Target};
use crate::TorError;

/// Сколько соединений держать открытыми, пока ждём отправку. Восемь: в живой
/// переписке за секунду уходят сообщение, следующее за ним, квитанции
/// прочтения и «печатает» — нескольким собеседникам сразу. Взятое из запаса
/// тут же заменяется новым, но новое в мобильной сети открывается до 3–4 с:
/// с пятью при двух живых чатах запас кончался, и сообщение ждало открытия
/// (замеры «Скорости» 2026-12-05: отправка 4–7 с при обычных 0,3).
const HOT: usize = 8;

/// Сколько держать открытое соединение. nginx сервера закрывает соединение
/// без запроса через 90 с (`client_header_timeout`): берём с запасом.
/// Прежде предел на узле был 15 с, и запас умирал при любой паузе в
/// переписке дольше десяти секунд — следующее сообщение снова платило за
/// TCP и TLS (в мобильной сети 3–4 с).
const HOT_MAX_AGE: Duration = Duration::from_secs(70);

/// Сколько держать запас после подсказки «скоро отправка»: три минуты —
/// пауза между репликами в живой переписке бывает и минутой, а держать
/// открытое соединение дешевле, чем открывать его заново.
const HOT_FOR: Duration = Duration::from_mins(3);

/// Как часто проверять запас (устаревшие — на замену).
const CHECK: Duration = Duration::from_secs(1);

/// Пауза после неудачного открытия: без сети мост не стучится в неё
/// каждую секунду.
const RETRY_AFTER: Duration = Duration::from_secs(5);

/// Предел открытия одного соединения (TCP и TLS).
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Предел TCP до одного адреса сервера: не ответил — следующий адрес
/// (IPv6 бывает сломан у оператора, и ждать его целиком незачем).
const ADDRESS_TIMEOUT: Duration = Duration::from_secs(4);

/// Через сколько, если адрес молчит, открыть к нему ещё одно TCP в
/// параллель (как «happy eyeballs» у браузеров): потерянный SYN либо
/// застрявший путь в мобильной сети иначе стоит секунды ожидания, а новое
/// соединение идёт с другого порта и часто другим путём.
const ADDRESS_STAGGER: Duration = Duration::from_millis(750);

/// Сколько TCP к одному адресу открывать в параллель, не больше.
const ADDRESS_ATTEMPTS: usize = 3;

/// ⚡ Сколько молчания после запроса напрямую — мёртвое соединение
/// (`bridge::StallClock`): сервер отвечает за круг, доли секунды даже на
/// 3G; молчание дольше — соединение умерло при смене вышки или скачке
/// сети, и ждать таймаута платформы незачем.
const STALL_AFTER: Duration = Duration::from_secs(6);

/// ⚡ Копия запроса свежим соединением (`hedge`) — не раньше этого: напрямую
/// ответ приходит за доли секунды даже по сотовой сети.
const HEDGE_FLOOR: Duration = Duration::from_secs(1);

/// Дольше этого копию не откладывать: заметно раньше [`STALL_AFTER`].
const HEDGE_CEILING: Duration = Duration::from_secs(3);

/// Работающий мост прямого подключения.
///
/// Живёт, пока жив объект: при уничтожении рантайм останавливается,
/// слушатель и соединения запаса закрываются.
pub struct DirectFront {
    port: u16,
    credentials: (String, String),
    pool: Arc<HotPool>,
    runtime: Option<Runtime>,
}

impl std::fmt::Debug for DirectFront {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DirectFront")
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

impl Drop for DirectFront {
    fn drop(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_timeout(Duration::from_secs(1));
        }
    }
}

impl DirectFront {
    /// Запускает мост: слушатель на 127.0.0.1 сразу, соединения — только
    /// после [`DirectFront::prepare_send`].
    ///
    /// # Errors
    ///
    /// [`TorError::Config`] — имя сервера негодно или пинов меньше двух;
    /// [`TorError::Runtime`] — рантайм или слушатель не поднялись.
    pub fn start(settings: &FrontSettings) -> Result<Self, TorError> {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let tls = TlsFront::new(settings)?;
        let server = (settings.server_name.clone(), settings.server_port);
        let destinations = Allowlist::new([(server.0.as_str(), server.1)])
            .with_tls_front(FRONT_HOST, FRONT_PORT, &server.0, server.1)
            .map_err(|_| TorError::Config)?;

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .thread_name("gasapp-direct")
            .enable_all()
            .build()
            .map_err(|_| TorError::Runtime)?;

        let listener = runtime
            .block_on(TcpListener::bind((Ipv4Addr::LOCALHOST, 0)))
            .map_err(|_| TorError::Runtime)?;
        let port = listener.local_addr().map_err(|_| TorError::Runtime)?.port();

        // 🔐 Пароль — случайный на каждый запуск (см. `socks::Credentials`).
        let (username, password) = (crate::random_token(), crate::random_token());
        let check = Arc::new(socks::Credentials::new(&username, &password));

        let pool = Arc::new(HotPool::default());
        let opener = Arc::new(Opener { tls, server });

        runtime.spawn(keep_hot(Arc::clone(&pool), Arc::clone(&opener)));
        runtime.spawn(bridge::serve(
            listener,
            Arc::new(Direct {
                pool: Arc::clone(&pool),
                opener,
                stalls: bridge::StallClock::new(STALL_AFTER),
                hedging: Hedging::new(HEDGE_FLOOR, HEDGE_CEILING),
            }),
            Arc::new(destinations),
            Some(check),
        ));

        Ok(Self {
            port,
            credentials: (username, password),
            pool,
            runtime: Some(runtime),
        })
    }

    /// Скоро анонимный запрос (человек набирает текст, открыл чат, получил
    /// сообщение): на `HOT_FOR` держать `HOT` соединений с TLS открытыми.
    /// Не ждёт.
    pub fn prepare_send(&self) {
        if let Some(until) = Instant::now().checked_add(HOT_FOR) {
            self.pool.arm(until);
        }
    }

    /// Сеть устройства сменилась: открытые соединения шли через прежнюю и
    /// мертвы. Запас выбрасывается, открытия в пути не принимаются.
    pub fn network_changed(&self) {
        self.pool.reset();
    }

    /// Порт моста на 127.0.0.1.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// Логин и пароль SOCKS5 моста.
    #[must_use]
    pub fn socks_credentials(&self) -> (&str, &str) {
        (&self.credentials.0, &self.credentials.1)
    }

    /// Адрес и порт, по которым платформа идёт к серверу открытым HTTP
    /// через мост.
    #[must_use]
    pub const fn front(&self) -> (&'static str, u16) {
        (FRONT_HOST, FRONT_PORT)
    }
}

/// Открывает соединения с TLS до сервера.
struct Opener {
    tls: TlsFront,
    server: (String, u16),
}

impl Opener {
    async fn open(&self) -> io::Result<TlsStream<TcpStream>> {
        tokio::time::timeout(CONNECT_TIMEOUT, async {
            let tcp = connect_any(&self.server.0, self.server.1).await?;
            self.tls
                .connector
                .connect(self.tls.server_name.clone(), tcp)
                .await
                .map_err(|error| {
                    tracing::debug!(kind = ?error.kind(), "direct front: tls failed");
                    io::Error::new(io::ErrorKind::ConnectionRefused, "direct: tls failed")
                })
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "direct: connect timed out"))?
    }
}

/// TCP до сервера: адреса по очереди, на каждый — не дольше
/// [`ADDRESS_TIMEOUT`].
pub(crate) async fn connect_any(host: &str, port: u16) -> io::Result<TcpStream> {
    let addresses: Vec<SocketAddr> = tokio::net::lookup_host((host, port)).await?.collect();
    let mut last = io::Error::new(io::ErrorKind::NotFound, "direct: no address");
    for address in addresses {
        match connect_address(address).await {
            Ok(stream) => {
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Err(error) => last = error,
        }
    }
    Err(last)
}

/// TCP до одного адреса: молчит [`ADDRESS_STAGGER`] — ещё попытка в
/// параллель (до [`ADDRESS_ATTEMPTS`]), берётся первая удавшаяся, остальные
/// закрываются. Всё — не дольше [`ADDRESS_TIMEOUT`].
async fn connect_address(address: SocketAddr) -> io::Result<TcpStream> {
    let started = tokio::time::Instant::now();
    let deadline = started.checked_add(ADDRESS_TIMEOUT).unwrap_or(started);
    let mut attempts = tokio::task::JoinSet::new();
    let mut launched = 0;
    let mut next_launch = tokio::time::Instant::now();
    let mut last = io::Error::new(io::ErrorKind::TimedOut, "direct: address timed out");
    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "direct: address timed out",
            ));
        }
        if launched < ADDRESS_ATTEMPTS && now >= next_launch {
            attempts.spawn(TcpStream::connect(address));
            launched = launched.saturating_add(1);
            next_launch = now.checked_add(ADDRESS_STAGGER).unwrap_or(deadline);
        }
        if attempts.is_empty() {
            // Все попытки отказали сразу (нет сети, порт закрыт).
            return Err(last);
        }
        let wake = if launched < ADDRESS_ATTEMPTS {
            next_launch.min(deadline)
        } else {
            deadline
        };
        tokio::select! {
            joined = attempts.join_next() => match joined {
                // Остальные попытки закрываются вместе с `attempts`.
                Some(Ok(Ok(stream))) => return Ok(stream),
                Some(Ok(Err(error))) => {
                    last = error;
                    if attempts.is_empty() && launched < ADDRESS_ATTEMPTS {
                        // Отказ, а не молчание: следующая — не через паузу,
                        // а сейчас (например, сеть только что переключилась).
                        next_launch = tokio::time::Instant::now();
                    }
                }
                Some(Err(_)) | None => {}
            },
            () = tokio::time::sleep_until(wake) => {}
        }
    }
}

/// Соединитель моста: адрес-фронт — соединение из запаса либо новое.
struct Direct {
    pool: Arc<HotPool>,
    opener: Arc<Opener>,
    /// Срок молчания до «зависло».
    stalls: bridge::StallClock,
    /// Темп копий запросов свежим соединением.
    hedging: Hedging,
}

impl Connector for Direct {
    type Stream = TlsStream<TcpStream>;

    fn connect(&self, target: &Target) -> impl Future<Output = io::Result<Self::Stream>> + Send {
        let tls = target.tls;
        let hot = if tls { self.pool.take() } else { None };
        let opener = Arc::clone(&self.opener);
        async move {
            // 🔐 Только адрес-фронт: TCP насквозь мост не пропускает.
            if !tls {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "direct: only the front is served",
                ));
            }
            if let Some(stream) = hot {
                return Ok(stream);
            }
            opener.open().await
        }
    }

    fn stall_after(&self, target: &Target) -> Option<Duration> {
        target.tls.then(|| self.stalls.after())
    }

    /// ⚡ Соединение зависло — запас открытых тем же путём, скорее всего,
    /// мёртв тоже: на выброс, повтор платформы идёт новым.
    fn stalled(&self, _target: &Target) {
        self.stalls.note();
        self.pool.reset();
    }

    fn hedging(&self, target: &Target) -> Option<&Hedging> {
        target.tls.then_some(&self.hedging)
    }

    /// ⚡ Запасной путь — свежее соединение, не из запаса: открытые заранее
    /// шли тем же путём, что и молчащее, и после скачка сотовой сети,
    /// скорее всего, мертвы так же. Новое идёт по сети, какая есть сейчас.
    fn connect_spare(
        &self,
        target: &Target,
    ) -> impl Future<Output = io::Result<Self::Stream>> + Send {
        let tls = target.tls;
        let opener = Arc::clone(&self.opener);
        async move {
            if !tls {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "direct: only the front is served",
                ));
            }
            opener.open().await
        }
    }

    /// Копия ответила первой — запас открыт, вероятно, тем же медленным
    /// или мёртвым путём: на выброс, откроется новый.
    fn spare_won(&self, _target: &Target) {
        self.pool.reset();
    }
}

/// Открытое соединение запаса, ещё без данных.
struct Hot {
    stream: TlsStream<TcpStream>,
    at: Instant,
}

impl Hot {
    /// Годно ли: не устарело, и сервер его не закрыл.
    fn usable(&mut self) -> bool {
        use futures::FutureExt as _;
        use tokio::io::AsyncReadExt as _;
        if self.at.elapsed() >= HOT_MAX_AGE {
            return false;
        }
        // До запроса сервер молчит (служебные записи TLS rustls читает
        // сам): готовое чтение — закрытие либо сбой.
        let mut probe = [0_u8; 1];
        self.stream.read(&mut probe).now_or_never().is_none()
    }
}

/// Запас открытых соединений.
#[derive(Default)]
struct HotPool {
    ready: Mutex<VecDeque<Hot>>,
    armed_until: Mutex<Option<Instant>>,
    /// Открывается сейчас.
    opening: AtomicUsize,
    /// Поколение сети: открытое в прошлом поколении в запас не берётся.
    generation: AtomicU64,
    /// Последняя неудача открытия.
    failed_at: Mutex<Option<Instant>>,
    wake: Notify,
}

impl HotPool {
    /// Годное соединение из запаса — один раз.
    fn take(&self) -> Option<TlsStream<TcpStream>> {
        let taken = {
            let mut ready = self.ready.lock().ok()?;
            let mut found = None;
            while let Some(mut hot) = ready.pop_front() {
                if hot.usable() {
                    found = Some(hot.stream);
                    break;
                }
            }
            found
        };
        if taken.is_some() {
            self.wake.notify_one();
        }
        taken
    }

    fn arm(&self, until: Instant) {
        if let Ok(mut armed) = self.armed_until.lock() {
            if armed.is_none_or(|current| current < until) {
                *armed = Some(until);
            }
        }
        // Подсказка от человека — повод попробовать снова и после неудачи.
        if let Ok(mut failed) = self.failed_at.lock() {
            *failed = None;
        }
        self.wake.notify_one();
    }

    fn armed(&self) -> bool {
        self.armed_until
            .lock()
            .ok()
            .and_then(|armed| *armed)
            .is_some_and(|until| Instant::now() < until)
    }

    fn reset(&self) {
        self.generation.fetch_add(1, Ordering::SeqCst);
        if let Ok(mut ready) = self.ready.lock() {
            ready.clear();
        }
        if let Ok(mut failed) = self.failed_at.lock() {
            *failed = None;
        }
        self.wake.notify_one();
    }

    /// Убирает устаревшие и закрытые; возвращает, сколько годных.
    fn prune(&self) -> usize {
        self.ready.lock().map_or(0, |mut ready| {
            ready.retain_mut(Hot::usable);
            ready.len()
        })
    }

    fn cool(&self) {
        if let Ok(mut ready) = self.ready.lock() {
            ready.clear();
        }
    }

    fn backing_off(&self) -> bool {
        self.failed_at
            .lock()
            .ok()
            .and_then(|failed| *failed)
            .is_some_and(|at| at.elapsed() < RETRY_AFTER)
    }

    /// Открытие закончилось: годное — в запас, если сеть та же и запас ещё
    /// нужен; иначе закрывается пустым.
    fn opened(&self, generation: u64, stream: io::Result<TlsStream<TcpStream>>) {
        self.opening.fetch_sub(1, Ordering::SeqCst);
        match stream {
            Ok(stream) => {
                if generation == self.generation.load(Ordering::SeqCst) && self.armed() {
                    if let Ok(mut ready) = self.ready.lock() {
                        ready.push_back(Hot {
                            stream,
                            at: Instant::now(),
                        });
                    }
                }
            }
            Err(_) => {
                if let Ok(mut failed) = self.failed_at.lock() {
                    *failed = Some(Instant::now());
                }
            }
        }
        self.wake.notify_one();
    }

    /// Сколько открыть сейчас, чтобы в запасе и в пути было [`HOT`].
    fn missing(&self) -> usize {
        HOT.saturating_sub(
            self.prune()
                .saturating_add(self.opening.load(Ordering::SeqCst)),
        )
    }
}

/// Держит [`HOT`] соединений открытыми, пока запас «горячий»; остыл —
/// закрывает их и ждёт следующей подсказки.
async fn keep_hot(pool: Arc<HotPool>, opener: Arc<Opener>) {
    loop {
        if !pool.armed() {
            pool.cool();
            pool.wake.notified().await;
            continue;
        }
        if !pool.backing_off() {
            for _ in 0..pool.missing() {
                pool.opening.fetch_add(1, Ordering::SeqCst);
                let generation = pool.generation.load(Ordering::SeqCst);
                let pool = Arc::clone(&pool);
                let opener = Arc::clone(&opener);
                tokio::spawn(async move {
                    let stream = opener.open().await;
                    pool.opened(generation, stream);
                });
            }
        }
        tokio::select! {
            () = pool.wake.notified() => {}
            () = tokio::time::sleep(CHECK) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arming_extends_and_never_shortens() {
        let pool = HotPool::default();
        assert!(!pool.armed());
        let later = Instant::now() + Duration::from_mins(1);
        pool.arm(later);
        pool.arm(Instant::now() + Duration::from_secs(1));
        assert_eq!(*pool.armed_until.lock().expect("замок"), Some(later));
        assert!(pool.armed());
    }

    #[test]
    fn an_empty_pool_asks_for_all_streams() {
        let pool = HotPool::default();
        assert_eq!(pool.missing(), HOT);
        pool.opening.fetch_add(1, Ordering::SeqCst);
        assert_eq!(pool.missing(), HOT - 1);
        assert!(pool.take().is_none());
    }

    #[test]
    fn a_failure_backs_off_until_the_next_hint() {
        let pool = HotPool::default();
        pool.opening.fetch_add(1, Ordering::SeqCst);
        pool.opened(
            0,
            Err(io::Error::new(io::ErrorKind::ConnectionRefused, "нет")),
        );
        assert!(pool.backing_off());
        pool.arm(Instant::now() + Duration::from_secs(5));
        assert!(!pool.backing_off());
    }

    #[test]
    fn a_network_change_starts_a_new_generation() {
        let pool = HotPool::default();
        let before = pool.generation.load(Ordering::SeqCst);
        pool.reset();
        assert_ne!(before, pool.generation.load(Ordering::SeqCst));
    }

    /// 🔐 Мост не пропускает TCP насквозь: только адрес-фронт с TLS.
    #[tokio::test]
    async fn only_the_front_is_served() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let settings = FrontSettings {
            server_name: "gasapp.example.org".to_owned(),
            server_port: 443,
            pins: vec![[1; 32], [2; 32]],
            pins_expire: None,
        };
        let direct = Direct {
            pool: Arc::new(HotPool::default()),
            opener: Arc::new(Opener {
                tls: TlsFront::new(&settings).expect("tls"),
                server: ("gasapp.example.org".to_owned(), 443),
            }),
            stalls: bridge::StallClock::new(STALL_AFTER),
            hedging: Hedging::new(HEDGE_FLOOR, HEDGE_CEILING),
        };
        let plain = Target {
            host: "gasapp.example.org".to_owned(),
            port: 443,
            tls: false,
            group: 0,
        };
        let error = direct.connect(&plain).await.expect_err("насквозь");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }

    /// Запуск с негодными пинами — отказ, а не мост без пиннинга.
    #[test]
    fn too_few_pins_are_refused() {
        let settings = FrontSettings {
            server_name: "gasapp.example.org".to_owned(),
            server_port: 443,
            pins: vec![[1; 32]],
            pins_expire: None,
        };
        assert!(matches!(
            DirectFront::start(&settings),
            Err(TorError::Config)
        ));
    }
}

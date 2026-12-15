// SPDX-License-Identifier: Apache-2.0

//! Мост: локальный SOCKS5-слушатель → соединение через Tor.
//!
//! Отделён от Arti через [`Connector`], чтобы разбор, список назначений
//! и пересылку можно было проверить без сети Tor.

use std::future::Future;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::time::timeout;

use crate::socks::{self, Allowlist, Credentials, Reply, Target};

/// Сколько ждать рукопожатия SOCKS. Локальный клиент отвечает мгновенно;
/// молчащий дольше держит место зря.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// Предел одновременных рукопожатий. Отдельный от слотов соединений:
/// 🔐 чужое приложение без пароля дальше рукопожатия не проходит,
/// и слоты, нужные мессенджеру, ему не достаются.
const MAX_HANDSHAKES: usize = 64;

/// Сколько ждать соединения через Tor. С запасом на первый бутстрап:
/// соединение, пришедшее до готовности, ждёт его, а не падает.
const CONNECT_TIMEOUT: Duration = Duration::from_mins(2);

/// Предел одновременных соединений. Приложению хватает нескольких
/// (HTTP и сокет уведомлений); предел не даёт чужому приложению
/// на устройстве истощить мост.
const MAX_CONNECTIONS: usize = 32;

/// Сколько молчания сверх своего ожидания разрешено долгому опросу
/// (`?wait=N`): узел отвечает не позже `N` секунд, дальше — запас на круг.
const WAIT_GRACE: Duration = Duration::from_secs(10);

/// Буфер пересылки в одну сторону.
const RELAY_BUFFER: usize = 16 * 1024;

/// Как долго помнить зависание: следующее за это время — признак
/// медленной сети, а не мёртвой, и срок молчания растёт ([`StallClock`]).
const STALL_MEMORY: Duration = Duration::from_mins(2);

/// Способ открыть поток до назначения.
pub(crate) trait Connector: Send + Sync + 'static {
    /// Открытый поток.
    type Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static;

    /// Открывает поток до `target`.
    fn connect(&self, target: &Target) -> impl Future<Output = io::Result<Self::Stream>> + Send;

    /// Сколько молчания после запроса считать мёртвым путём; `None` — не
    /// следить. Следить можно только там, где мост видит запрос открытым
    /// HTTP (TLS до сервера ведёт он сам, [`Target::tls`]).
    fn stall_after(&self, _target: &Target) -> Option<Duration> {
        None
    }

    /// Поток завис: запрос ушёл, а ответа нет [`Connector::stall_after`].
    /// Путь, скорее всего, мёртв (скачок сотовой сети, сменилась вышка):
    /// выбросить его, чтобы повтор пошёл новым.
    fn stalled(&self, _target: &Target) {}
}

/// ⚡ Срок молчания до «зависло» — с ростом, если зависания идут подряд.
///
/// На мобильной сети при смене вышки или скачке 4G↔5G соединение часто
/// умирает молча: запрос ушёл, ответа нет — и платформа ждала его до
/// своего таймаута (45 с), а всё набранное за это время уходило пачкой.
/// Ответ на запрос по живому пути приходит за круг (через Tor — секунды),
/// поэтому молчание в несколько раз дольше — мёртвый путь.
///
/// Медленная, но живая сеть (3G) может дать и долгий круг: тогда первое
/// «зависло» — ошибка, и срок удваивается (до ×4), пока зависания идут
/// подряд, — чтобы не обрывать живые запросы снова и снова.
pub(crate) struct StallClock {
    base: Duration,
    recent: Mutex<(u32, Option<Instant>)>,
}

impl StallClock {
    pub(crate) const fn new(base: Duration) -> Self {
        Self {
            base,
            recent: Mutex::new((0, None)),
        }
    }

    /// Срок молчания сейчас.
    pub(crate) fn after(&self) -> Duration {
        self.after_at(Instant::now())
    }

    /// Зависание случилось.
    pub(crate) fn note(&self) {
        self.note_at(Instant::now());
    }

    fn after_at(&self, now: Instant) -> Duration {
        let Ok(recent) = self.recent.lock() else {
            return self.base;
        };
        let (count, last) = *recent;
        let fresh = last.is_some_and(|at| now.saturating_duration_since(at) < STALL_MEMORY);
        if !fresh {
            return self.base;
        }
        self.base.saturating_mul(1_u32 << count.min(2))
    }

    fn note_at(&self, now: Instant) {
        if let Ok(mut recent) = self.recent.lock() {
            let fresh = recent
                .1
                .is_some_and(|at| now.saturating_duration_since(at) < STALL_MEMORY);
            recent.0 = if fresh { recent.0.saturating_add(1) } else { 1 };
            recent.1 = Some(now);
        }
    }
}

/// Принимает соединения, пока жив слушатель.
pub(crate) async fn serve<C: Connector>(
    listener: TcpListener,
    connector: Arc<C>,
    allow: Arc<Allowlist>,
    credentials: Option<Arc<Credentials>>,
) {
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let handshakes = Arc::new(Semaphore::new(MAX_HANDSHAKES));

    loop {
        let Ok((socket, _)) = listener.accept().await else {
            // Временная нехватка дескрипторов и подобное: не повод
            // гасить мост, но и крутиться вхолостую незачем.
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };

        // Нет места для рукопожатия — соединение закрывается сразу.
        let Ok(pending) = Arc::clone(&handshakes).try_acquire_owned() else {
            continue;
        };

        let connector = Arc::clone(&connector);
        let allow = Arc::clone(&allow);
        let credentials = credentials.clone();
        let slots = Arc::clone(&slots);

        tokio::spawn(async move {
            handle(
                socket,
                connector.as_ref(),
                &allow,
                credentials.as_deref(),
                pending,
                &slots,
            )
            .await;
        });
    }
}

/// Обслуживает одно соединение.
async fn handle<C: Connector>(
    mut socket: TcpStream,
    connector: &C,
    allow: &Allowlist,
    credentials: Option<&Credentials>,
    pending: tokio::sync::OwnedSemaphorePermit,
    slots: &Arc<Semaphore>,
) {
    let _ = socket.set_nodelay(true);

    let Ok(Ok(target)) = timeout(
        HANDSHAKE_TIMEOUT,
        socks::handshake(&mut socket, credentials),
    )
    .await
    else {
        return;
    };
    drop(pending);

    // Слот соединения — только после рукопожатия (и пароля).
    let Ok(_slot) = Arc::clone(slots).try_acquire_owned() else {
        let _ = socks::reply(&mut socket, Reply::HostUnreachable).await;
        return;
    };

    // 🔐 Назначение не из списка — отказ. Имя назначения в журнал не
    // пишется: журнал — не место для адресов.
    //
    // Разрешённое назначение может вести на onion-сервис сервера
    // (см. `Allowlist::via_onion`): соединяемся туда, куда оно ведёт.
    let Some(target) = allow.route(&target) else {
        tracing::debug!("tor bridge: destination refused");
        let _ = socks::reply(&mut socket, Reply::NotAllowed).await;

        return;
    };

    let Ok(Ok(mut upstream)) = timeout(CONNECT_TIMEOUT, connector.connect(&target)).await else {
        let _ = socks::reply(&mut socket, Reply::HostUnreachable).await;

        return;
    };

    if socks::reply(&mut socket, Reply::Succeeded).await.is_err() {
        return;
    }

    match connector.stall_after(&target) {
        Some(after) => {
            if relay_watched(&mut socket, &mut upstream, after).await == Relayed::Stalled {
                tracing::debug!("tor bridge: stream stalled, path dropped");
                connector.stalled(&target);
            }
        }
        None => {
            let _ = tokio::io::copy_bidirectional(&mut socket, &mut upstream).await;
        }
    }
}

/// Чем кончилась пересылка с наблюдением.
#[derive(Debug, PartialEq, Eq)]
enum Relayed {
    /// Закрыла одна из сторон.
    Closed,
    /// Запрос ушёл, а ответа нет — путь мёртв.
    Stalled,
}

/// Что видно по началу запроса.
#[derive(Debug, PartialEq, Eq)]
enum Opening {
    /// Обычный запрос; `Some` — долгий опрос с таким ожиданием.
    Request(Option<Duration>),
    /// Сокет уведомлений: у него свой ping, молчание — норма.
    WebSocket,
}

/// Начало HTTP-запроса в куске от клиента — `None`, если кусок не
/// начинает запрос (тело, продолжение).
fn opening(chunk: &[u8]) -> Option<Opening> {
    const METHODS: [&[u8]; 6] = [b"GET ", b"POST ", b"PUT ", b"DELETE ", b"PATCH ", b"HEAD "];
    if !METHODS.iter().any(|method| chunk.starts_with(method)) {
        return None;
    }
    let head = String::from_utf8_lossy(chunk.get(..chunk.len().min(4096)).unwrap_or(chunk))
        .to_ascii_lowercase();
    if head.contains("\r\nupgrade: websocket") {
        return Some(Opening::WebSocket);
    }
    let line = head.lines().next().unwrap_or_default();
    let target = line.split(' ').nth(1).unwrap_or_default();
    let wait = target
        .split_once('?')
        .map(|(_, query)| query)
        .unwrap_or_default()
        .split('&')
        .find_map(|pair| pair.strip_prefix("wait="))
        .and_then(|seconds| seconds.parse::<u64>().ok())
        .map(Duration::from_secs);
    Some(Opening::Request(wait))
}

/// Пересылка, которая замечает мёртвый путь: запрос ушёл, а за `after`
/// (у долгого опроса — за его ожидание и [`WAIT_GRACE`]) от сервера ни
/// байта — соединение закрывается сразу. Платформа получает обрыв и
/// повторяет запрос сейчас, а не через свой таймаут.
///
/// Запись, которая стоит дольше `after` (поток Tor не принимает данных —
/// цепочка мертва), — то же зависание.
async fn relay_watched<S>(client: &mut TcpStream, upstream: &mut S, after: Duration) -> Relayed
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut from_client, mut to_client) = client.split();
    let (mut from_upstream, mut to_upstream) = tokio::io::split(upstream);
    let mut client_buffer = vec![0_u8; RELAY_BUFFER];
    let mut upstream_buffer = vec![0_u8; RELAY_BUFFER];
    // Когда ушёл последний байт запроса, на который ответа ещё не было.
    let mut asked: Option<tokio::time::Instant> = None;
    let mut silence = after;
    let mut watching = true;
    let mut client_open = true;

    loop {
        let deadline = asked
            .filter(|_| watching)
            .and_then(|at| at.checked_add(silence));
        let stall = async {
            match deadline {
                Some(deadline) => tokio::time::sleep_until(deadline).await,
                None => std::future::pending::<()>().await,
            }
        };

        tokio::select! {
            read = from_client.read(&mut client_buffer), if client_open => {
                let size = match read {
                    Ok(0) | Err(_) => {
                        client_open = false;
                        let _ = to_upstream.shutdown().await;
                        continue;
                    }
                    Ok(size) => size,
                };
                let chunk = client_buffer.get(..size).unwrap_or_default();
                match opening(chunk) {
                    Some(Opening::WebSocket) => watching = false,
                    Some(Opening::Request(wait)) => {
                        silence = wait.map_or(after, |wait| wait.saturating_add(WAIT_GRACE));
                    }
                    None => {}
                }
                match timeout(after, to_upstream.write_all(chunk)).await {
                    Ok(Ok(())) => {}
                    Err(_) if watching => return Relayed::Stalled,
                    Ok(Err(_)) | Err(_) => return Relayed::Closed,
                }
                asked = Some(tokio::time::Instant::now());
            }
            read = from_upstream.read(&mut upstream_buffer) => {
                let size = match read {
                    Ok(0) | Err(_) => return Relayed::Closed,
                    Ok(size) => size,
                };
                let chunk = upstream_buffer.get(..size).unwrap_or_default();
                if to_client.write_all(chunk).await.is_err() {
                    return Relayed::Closed;
                }
                asked = None;
            }
            () = stall => return Relayed::Stalled,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Соединитель без Tor: идёт на локальный порт, куда бы ни просили.
    struct Local(u16);

    impl Connector for Local {
        type Stream = TcpStream;

        fn connect(&self, _target: &Target) -> impl Future<Output = io::Result<TcpStream>> + Send {
            TcpStream::connect((Ipv4Addr::LOCALHOST, self.0))
        }
    }

    /// Эхо-сервер на случайном порту.
    async fn echo() -> u16 {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("эхо");
        let port = listener.local_addr().expect("адрес").port();

        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let (mut read, mut write) = socket.split();
                    let _ = tokio::io::copy(&mut read, &mut write).await;
                });
            }
        });

        port
    }

    async fn bridge(allow: Allowlist, upstream: u16) -> u16 {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("мост");
        let port = listener.local_addr().expect("адрес").port();
        tokio::spawn(serve(
            listener,
            Arc::new(Local(upstream)),
            Arc::new(allow),
            None,
        ));
        port
    }

    async fn request(bridge: u16, host: &str) -> (TcpStream, [u8; 12]) {
        let mut socket = TcpStream::connect((Ipv4Addr::LOCALHOST, bridge))
            .await
            .expect("соединение");
        let mut bytes = vec![
            5,
            1,
            0,
            5,
            1,
            0,
            3,
            u8::try_from(host.len()).expect("длина"),
        ];
        bytes.extend_from_slice(host.as_bytes());
        bytes.extend_from_slice(&443u16.to_be_bytes());
        socket.write_all(&bytes).await.expect("запрос");

        let mut answer = [0u8; 12];
        socket.read_exact(&mut answer).await.expect("ответ");
        (socket, answer)
    }

    /// Разрешённое назначение: ответ «успех», затем байты идут насквозь.
    #[tokio::test]
    async fn an_allowed_destination_is_relayed() {
        let port = bridge(Allowlist::new([("gasapp.example.org", 443)]), echo().await).await;
        let (mut socket, answer) = request(port, "gasapp.example.org").await;

        assert_eq!(answer, [5, 0, 5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);

        socket.write_all(b"ping").await.expect("запись");
        let mut back = [0u8; 4];
        socket.read_exact(&mut back).await.expect("чтение");
        assert_eq!(&back, b"ping");
    }

    /// 🔐 Чужое назначение — отказ «запрещено правилами», до соединения.
    #[tokio::test]
    async fn another_destination_is_refused() {
        let port = bridge(Allowlist::new([("gasapp.example.org", 443)]), echo().await).await;
        let (mut socket, answer) = request(port, "tracker.example.com").await;

        assert_eq!(answer, [5, 0, 5, 2, 0, 1, 0, 0, 0, 0, 0, 0]);
        let mut rest = Vec::new();
        socket.read_to_end(&mut rest).await.expect("закрытие");
        assert!(rest.is_empty());
    }

    /// Соединитель, который следит за зависанием и помнит, что оно было.
    struct Watched {
        upstream: u16,
        after: Duration,
        stalled: std::sync::atomic::AtomicBool,
    }

    impl Connector for Watched {
        type Stream = TcpStream;

        fn connect(&self, _target: &Target) -> impl Future<Output = io::Result<TcpStream>> + Send {
            TcpStream::connect((Ipv4Addr::LOCALHOST, self.upstream))
        }

        fn stall_after(&self, _target: &Target) -> Option<Duration> {
            Some(self.after)
        }

        fn stalled(&self, _target: &Target) {
            self.stalled
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// Сервер, который принимает запрос и молчит — мёртвый путь.
    async fn silent() -> u16 {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("молчун");
        let port = listener.local_addr().expect("адрес").port();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut sink = Vec::new();
                    let _ = socket.read_to_end(&mut sink).await;
                });
            }
        });
        port
    }

    async fn watched_bridge(upstream: u16, after: Duration) -> (u16, Arc<Watched>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("мост");
        let port = listener.local_addr().expect("адрес").port();
        let connector = Arc::new(Watched {
            upstream,
            after,
            stalled: std::sync::atomic::AtomicBool::new(false),
        });
        tokio::spawn(serve(
            listener,
            Arc::clone(&connector),
            Arc::new(Allowlist::new([("gasapp.example.org", 443)])),
            None,
        ));
        (port, connector)
    }

    /// ⚡ Запрос ушёл, сервер молчит — мост рвёт соединение через срок, а не
    /// держит его до таймаута платформы, и выбрасывает путь.
    #[tokio::test]
    async fn a_silent_path_is_dropped_quickly() {
        let (port, connector) = watched_bridge(silent().await, Duration::from_millis(200)).await;
        let (mut socket, answer) = request(port, "gasapp.example.org").await;
        assert_eq!(answer[1], 0, "соединение открыто");

        let began = Instant::now();
        socket
            .write_all(b"POST /v1/sealed/messages HTTP/1.1\r\nHost: g7.api.gasapp.invalid\r\n\r\n")
            .await
            .expect("запрос");
        let mut rest = Vec::new();
        let closed = timeout(Duration::from_secs(5), socket.read_to_end(&mut rest)).await;
        assert!(closed.is_ok(), "мост не оборвал мёртвый путь");
        assert!(
            began.elapsed() < Duration::from_secs(2),
            "{:?}",
            began.elapsed()
        );
        assert!(
            connector.stalled.load(std::sync::atomic::Ordering::SeqCst),
            "путь не выброшен"
        );
    }

    /// Живой путь не трогается: сервер отвечает — молчание после ответа
    /// не «зависание».
    #[tokio::test]
    async fn an_answered_request_is_not_cut() {
        let (port, connector) = watched_bridge(echo().await, Duration::from_millis(150)).await;
        let (mut socket, _) = request(port, "gasapp.example.org").await;

        socket
            .write_all(b"GET /health HTTP/1.1\r\n\r\n")
            .await
            .expect("запрос");
        let mut back = [0_u8; 24];
        socket.read_exact(&mut back).await.expect("ответ");
        tokio::time::sleep(Duration::from_millis(500)).await;
        socket.write_all(b"ping").await.expect("соединение живо");
        let mut pong = [0_u8; 4];
        socket.read_exact(&mut pong).await.expect("и отвечает");
        assert!(!connector.stalled.load(std::sync::atomic::Ordering::SeqCst));
    }

    /// Долгий опрос и сокет уведомлений молчат по своей природе — их мост
    /// не обрывает через обычный срок.
    #[tokio::test]
    async fn a_long_poll_and_a_websocket_may_stay_silent() {
        for opening in [
            &b"GET /v1/messages/abc?wait=20 HTTP/1.1\r\n\r\n"[..],
            &b"GET /v1/ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\n\r\n"[..],
        ] {
            let (port, connector) =
                watched_bridge(silent().await, Duration::from_millis(100)).await;
            let (mut socket, _) = request(port, "gasapp.example.org").await;
            socket.write_all(opening).await.expect("запрос");
            let mut byte = [0_u8; 1];
            let still = timeout(Duration::from_millis(600), socket.read(&mut byte)).await;
            assert!(still.is_err(), "оборвано молчание, которое норма");
            assert!(!connector.stalled.load(std::sync::atomic::Ordering::SeqCst));
        }
    }

    #[test]
    fn the_opening_of_a_request_is_recognised() {
        assert_eq!(
            opening(b"GET /v1/messages/x?limit=5&wait=20 HTTP/1.1\r\n"),
            Some(Opening::Request(Some(Duration::from_secs(20))))
        );
        assert_eq!(
            opening(b"POST /v1/sealed/messages HTTP/1.1\r\n"),
            Some(Opening::Request(None))
        );
        assert_eq!(
            opening(b"GET /v1/ws HTTP/1.1\r\nUpgrade: WebSocket\r\n\r\n"),
            Some(Opening::WebSocket)
        );
        assert_eq!(
            opening(b"\x16\x03\x01 body bytes"),
            None,
            "тело — не начало"
        );
    }

    /// Зависания подряд — срок растёт (медленная сеть), через память — снова
    /// обычный.
    #[test]
    fn the_stall_clock_backs_off_and_recovers() {
        let clock = StallClock::new(Duration::from_secs(10));
        let start = Instant::now();
        assert_eq!(clock.after_at(start), Duration::from_secs(10));

        clock.note_at(start);
        assert_eq!(clock.after_at(start), Duration::from_secs(20));
        clock.note_at(start);
        clock.note_at(start);
        clock.note_at(start);
        assert_eq!(
            clock.after_at(start),
            Duration::from_secs(40),
            "не больше ×4"
        );

        let later = start.checked_add(STALL_MEMORY).expect("время");
        assert_eq!(clock.after_at(later), Duration::from_secs(10), "забыто");
    }

    /// Недоступное назначение — «узел недоступен», а не зависание.
    #[tokio::test]
    async fn an_unreachable_destination_is_reported() {
        // Порт, который только что освободился: соединение не удастся.
        let closed = {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("порт");
            listener.local_addr().expect("адрес").port()
        };
        let port = bridge(Allowlist::new([("gasapp.example.org", 443)]), closed).await;
        let (_, answer) = request(port, "gasapp.example.org").await;

        assert_eq!(answer[3], Reply::HostUnreachable as u8);
    }
}

// SPDX-License-Identifier: Apache-2.0

//! Мост: локальный SOCKS5-слушатель → соединение через Tor.
//!
//! Отделён от Arti через [`Connector`], чтобы разбор, список назначений
//! и пересылку можно было проверить без сети Tor.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::time::timeout;

use crate::hedge::{Captured, Hedging};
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

/// Самый медленный живой канал от телефона к серверу, байт в секунду
/// (плохой 3G, EDGE): по нему срок молчания растёт с размером запроса
/// ([`drain`]).
const SLOW_UPLINK: u64 = 16 * 1024;

/// Столько запроса уходит сразу (первое окно TCP): за него срок
/// молчания не растёт — сообщения, приём и чтения сторожатся как прежде.
const FIRST_WINDOW: usize = 16 * 1024;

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

    /// Подстраховка копией запроса ([`crate::hedge`]); `None` — без неё.
    /// Как и наблюдение, только там, где мост видит открытый HTTP.
    fn hedging(&self, _target: &Target) -> Option<&Hedging> {
        None
    }

    /// Запасной поток для копии — другим путём, чем идёт основной (не
    /// цепочкой разговора): лучше всего заранее готовым.
    fn connect_spare(
        &self,
        target: &Target,
    ) -> impl Future<Output = io::Result<Self::Stream>> + Send {
        self.connect(target)
    }

    /// Готов ли запасной путь уже сейчас: взять его дешевле, чем ждать, пока
    /// достроится свой.
    fn spare_ready(&self, _target: &Target) -> bool {
        false
    }

    /// Копия ответила раньше основного пути: он медленный либо мёртвый —
    /// новые соединения не должны идти им.
    fn spare_won(&self, _target: &Target) {}

    /// Сколько после запроса ждать хоть байта от линии ([`LINE_SILENT_AFTER`]).
    fn line_patience(&self) -> Duration {
        LINE_SILENT_AFTER
    }

    /// Не пришло ли с момента `since` ни байта вообще — ни по этому пути, ни
    /// по соседним: мертва сама линия, а не путь.
    fn line_silent(&self, _since: Instant) -> bool {
        false
    }

    /// Линия мертва ([`Connector::line_silent`]): всё, что шло по ней, — на
    /// выброс.
    fn line_lost(&self, _since: Instant) {}
}

/// Сколько после запроса ждать хоть байта от линии, прежде чем счесть
/// мёртвой её саму ([`Connector::line_silent`]). ⚡ Вдвое раньше, чем
/// «зависло» у одного пути: медленная цепочка молчит, а живая линия — нет.
pub(crate) const LINE_SILENT_AFTER: Duration = Duration::from_secs(5);

/// Первый байт кадра `ping` сокета уведомлений (RFC 6455: последний кадр,
/// код 9). На него сервер отвечает всегда — в отличие от прочих кадров.
const PING_FRAME: u8 = 0x89;

/// Открытие тянется дольше — и запасной путь уже готов
/// ([`Connector::spare_ready`]): берётся он.
const READY_SPARE_AFTER: Duration = Duration::from_millis(1_500);

/// Как часто смотреть, не готов ли запасной путь.
const READY_SPARE_CHECK: Duration = Duration::from_millis(100);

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

    /// Зависание случилось. `true` — не первое подряд: прошлое было
    /// недавно (за [`STALL_MEMORY`]).
    pub(crate) fn note(&self) -> bool {
        self.note_at(Instant::now())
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

    fn note_at(&self, now: Instant) -> bool {
        let Ok(mut recent) = self.recent.lock() else {
            return false;
        };
        let fresh = recent
            .1
            .is_some_and(|at| now.saturating_duration_since(at) < STALL_MEMORY);
        recent.0 = if fresh { recent.0.saturating_add(1) } else { 1 };
        recent.1 = Some(now);
        fresh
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

    // Ответа группы больше не ждут (`dropped`) — соединение закрывается,
    // открылось оно уже или ещё нет.
    tokio::select! {
        () = carry(&mut socket, connector, &target) => {}
        () = crate::dropped::until_dropped(target.group) => {}
    }
}

/// Открывает поток до назначения и пересылает, пока одна из сторон не
/// закроется.
async fn carry<C: Connector>(socket: &mut TcpStream, connector: &C, target: &Target) {
    let Ok(Ok(upstream)) = timeout(CONNECT_TIMEOUT, open_upstream(connector, target)).await else {
        let _ = socks::reply(socket, Reply::HostUnreachable).await;

        return;
    };

    if socks::reply(socket, Reply::Succeeded).await.is_err() {
        return;
    }

    if let Some(after) = connector.stall_after(target) {
        let relay = Relay::new(connector, target, upstream, after);
        match relay_watched(socket, relay).await {
            Relayed::Closed => {}
            Relayed::Stalled => {
                tracing::debug!("tor bridge: stream stalled, path dropped");
                connector.stalled(target);
            }
            Relayed::LineDead(since) => {
                tracing::debug!("tor bridge: the line is silent, dropped");
                connector.line_lost(since);
            }
        }
    } else {
        let mut upstream = upstream;
        let _ = tokio::io::copy_bidirectional(socket, &mut upstream).await;
    }
}

/// Открывает поток до назначения. ⚡ Открытие медлит дольше обычного
/// (вдвое против срока копии запроса, [`Hedging::after`]) либо сразу
/// отказало — параллельно открывается запасной путь
/// ([`Connector::connect_spare`]), и берётся первый открывшийся. Есть уже
/// готовый запасной — раньше ([`worth_a_spare`]).
///
/// Гонять открытие безопасно всегда: данных ещё не ушло ни одним путём.
/// Через Tor поток по мёртвой цепочке (скачок сотовой сети) открывался
/// до отказа Arti — около 10 с, и запрос платформы всё это время стоял.
async fn open_upstream<C: Connector>(connector: &C, target: &Target) -> io::Result<C::Stream> {
    let Some(hedging) = connector.hedging(target) else {
        return connector.connect(target).await;
    };
    let primary = connector.connect(target);
    tokio::pin!(primary);
    let failed = tokio::select! {
        opened = &mut primary => match opened {
            Ok(stream) => return Ok(stream),
            Err(error) => Some(error),
        },
        () = worth_a_spare(connector, target, hedging.connect_after()) => None,
    };

    tracing::debug!("tor bridge: slow or failed connect, opening a spare path");
    let spare = connector.connect_spare(target);
    tokio::pin!(spare);
    let opened = if failed.is_some() {
        spare.await
    } else {
        tokio::select! {
            opened = &mut primary => match opened {
                Ok(stream) => return Ok(stream),
                Err(_) => spare.await,
            },
            opened = &mut spare => match opened {
                Ok(stream) => Ok(stream),
                Err(_) => return primary.await,
            },
        }
    };
    if opened.is_ok() {
        connector.spare_won(target);
    }
    opened
}

/// Ждёт, пока не станет выгоднее открыть запасной путь: через `slow` — любой,
/// а готовый — уже через [`READY_SPARE_AFTER`].
async fn worth_a_spare<C: Connector>(connector: &C, target: &Target, slow: Duration) {
    let began = Instant::now();
    tokio::time::sleep(READY_SPARE_AFTER.min(slow)).await;
    while began.elapsed() < slow && !connector.spare_ready(target) {
        tokio::time::sleep(READY_SPARE_CHECK).await;
    }
}

/// Чем кончилась пересылка с наблюдением.
#[derive(Debug, PartialEq, Eq)]
enum Relayed {
    /// Запрос ушёл, а линия не дала ни байта ([`LINE_SILENT_AFTER`]).
    LineDead(Instant),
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

/// Сколько молчания сверх обычного срока дать запросу в `bytes`: после
/// последнего байта, отданного мостом, запрос ещё идёт к серверу — из
/// буфера сокета (на сотовой сети это мегабайты) и окон Tor, со скоростью
/// канала. Первые [`FIRST_WINDOW`] уходят сразу и сроку не прибавляют.
///
/// 🔴 Прежде срок считался от последнего байта, отданного мосту: фото на
/// медленной сети ещё шло из буфера, а мост уже решал «зависло», рвал
/// загрузку и выбрасывал пути — и платформа слала весь файл заново.
fn drain(bytes: usize) -> Duration {
    let behind = u64::try_from(bytes.saturating_sub(FIRST_WINDOW)).unwrap_or(u64::MAX);
    Duration::from_millis(
        behind
            .saturating_mul(1_000)
            .checked_div(SLOW_UPLINK)
            .unwrap_or(u64::MAX),
    )
}

/// Начало ответа — отказ сервера, а не ответ на запрос: `429` (предел
/// частоты) либо `5xx` (узел перегружен или обновляется).
fn refused(response: &[u8]) -> bool {
    let Some(rest) = response.strip_prefix(b"HTTP/1.") else {
        return false;
    };
    matches!(rest.get(2..5), Some([b'5', _, _] | [b'4', b'2', b'9']))
}

/// 🔐 Заголовок `Host` без номера группы: `g7.api.gasapp.invalid` →
/// `api.gasapp.invalid`; `None` — номера нет.
///
/// Номер в имени нужен только своему мосту — по нему он выбирает цепочку
/// ([`socks`]). Номер — хеш имени собеседника (`gasapp_net::Grouping`), и
/// дошедший до сервера, он говорил бы, о ком запрос: например, копия
/// сообщения своему второму устройству называла бы собеседника.
fn without_group(head: &[u8]) -> Option<Vec<u8>> {
    const NAME: &[u8] = b"\r\nhost:";
    let end = head
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .unwrap_or(head.len());
    let lower = head.get(..end)?.to_ascii_lowercase();
    let line = lower
        .windows(NAME.len())
        .position(|window| window == NAME)?;
    let mut start = line.checked_add(NAME.len())?;
    while lower
        .get(start)
        .is_some_and(|byte| *byte == b' ' || *byte == b'\t')
    {
        start = start.checked_add(1)?;
    }
    let number = lower.get(start..)?.strip_prefix(b"g")?;
    let digits = number
        .iter()
        .take_while(|byte| byte.is_ascii_digit())
        .count();
    if digits == 0 || number.get(digits) != Some(&b'.') {
        return None;
    }
    // `g`, цифры и точка.
    let cut = start.checked_add(digits)?.checked_add(2)?;
    let mut ungrouped = Vec::with_capacity(head.len());
    ungrouped.extend_from_slice(head.get(..start)?);
    ungrouped.extend_from_slice(head.get(cut..)?);
    Some(ungrouped)
}

/// Пересылка, которая замечает мёртвый путь и обходит медленный.
///
/// * Запрос ушёл, а за `after` (у долгого опроса — за его ожидание и
///   [`WAIT_GRACE`]) от сервера ни байта — соединение закрывается сразу.
///   Платформа получает обрыв и повторяет запрос сейчас, а не через свой
///   таймаут. Запись, которая стоит дольше `after` (поток Tor не принимает
///   данных — цепочка мертва), — то же зависание.
/// * ⚡ Раньше того, через пару обычных кругов ([`Hedging::after`]), запрос,
///   повтор которого безвреден, уходит копией запасным путём
///   ([`Connector::connect_spare`]). Чей ответ пришёл первым, тот и
///   идёт платформе; дальше соединение идёт этим путём, второй
///   закрывается. Основной путь оборвался до ответа — копия уходит сразу:
///   платформа обрыва не видит.
/// * ⚡ Молчит не путь, а вся линия ([`Connector::line_silent`]) — ждать
///   нечего ни от копии, ни до «зависло»: соединение закрывается, и повтор
///   платформы идёт по новой.
async fn relay_watched<C: Connector>(client: &mut TcpStream, mut relay: Relay<'_, C>) -> Relayed {
    let (mut from_client, mut to_client) = client.split();
    let mut client_buffer = vec![0_u8; RELAY_BUFFER];
    let mut upstream_buffer = vec![0_u8; RELAY_BUFFER];
    let mut spare_buffer = vec![0_u8; RELAY_BUFFER];
    let mut client_open = true;

    loop {
        let stall = sleep_until(relay.stall_deadline());
        let hedge = sleep_until(relay.hedge_deadline());
        let line = sleep_until(relay.line_deadline());

        let outcome = tokio::select! {
            read = from_client.read(&mut client_buffer), if client_open => match read {
                Ok(0) | Err(_) => {
                    client_open = false;
                    relay.client_done().await;
                    None
                }
                Ok(size) => relay.client_said(client_buffer.get(..size).unwrap_or_default()).await,
            },
            read = relay.from_upstream.read(&mut upstream_buffer), if relay.upstream_open => {
                relay.upstream_said(read, &upstream_buffer, &mut to_client).await
            }
            opened = pending_or(relay.spare_opening.as_mut()) => relay.spare_opened(opened),
            read = read_or_pending(relay.spare.as_mut().map(|(from, _)| from), &mut spare_buffer) => {
                relay.spare_said(read, &spare_buffer, &mut to_client).await
            }
            () = hedge => {
                relay.hedge();
                None
            }
            () = stall => Some(Relayed::Stalled),
            () = line => relay.line_dead().map(Relayed::LineDead),
        };
        if let Some(outcome) = outcome {
            return outcome;
        }
    }
}

/// Спит до срока; без срока — никогда не просыпается.
async fn sleep_until(deadline: Option<tokio::time::Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => std::future::pending::<()>().await,
    }
}

/// Ждёт будущее, если оно есть; иначе — никогда.
async fn pending_or<F: Future + Unpin>(future: Option<&mut F>) -> F::Output {
    match future {
        Some(future) => future.await,
        None => std::future::pending().await,
    }
}

/// Читает из потока, если он есть; иначе — никогда.
async fn read_or_pending<R: AsyncRead + Unpin>(
    from: Option<&mut R>,
    buffer: &mut [u8],
) -> io::Result<usize> {
    match from {
        Some(from) => from.read(buffer).await,
        None => std::future::pending().await,
    }
}

/// Открытие запасного потока вместе с записью в него копии запроса.
type SpareOpening<'a, S> = Pin<Box<dyn Future<Output = io::Result<S>> + Send + 'a>>;

/// Пересылка одного соединения ([`relay_watched`]): пути и что о них
/// известно.
struct Relay<'a, C: Connector> {
    connector: &'a C,
    target: &'a Target,
    hedging: Option<&'a Hedging>,
    /// Срок молчания до «зависло» у обычного запроса.
    after: Duration,
    /// Срок молчания у текущего (у долгого опроса — дольше).
    silence: Duration,
    /// Сколько байт текущего запроса отдано основному пути ([`drain`]).
    sent: usize,
    /// Следить ли: сокет уведомлений молчит по своей природе.
    watching: bool,
    from_upstream: ReadHalf<C::Stream>,
    to_upstream: WriteHalf<C::Stream>,
    /// Основной путь открыт.
    upstream_open: bool,
    /// Когда ушёл последний байт запроса, на который ответа ещё не было.
    asked: Option<tokio::time::Instant>,
    /// Начало текущего запроса — для темпа (у долгого опроса нет).
    started: Option<Instant>,
    /// Текущий запрос целиком, если его можно повторить.
    request: Option<Captured>,
    /// Копия текущего запроса уже уходила.
    hedged: bool,
    /// Когда проверить, жива ли сама линия ([`LINE_SILENT_AFTER`]); `None` —
    /// проверена, либо ответа и не должно быть (долгий опрос, кадры сокета,
    /// кроме пинга).
    line_at: Option<tokio::time::Instant>,
    /// Запасной поток открывается.
    spare_opening: Option<SpareOpening<'a, C::Stream>>,
    /// Запасной поток с копией — ждёт ответа.
    spare: Option<(ReadHalf<C::Stream>, WriteHalf<C::Stream>)>,
}

impl<'a, C: Connector> Relay<'a, C> {
    fn new(connector: &'a C, target: &'a Target, upstream: C::Stream, after: Duration) -> Self {
        let (from_upstream, to_upstream) = tokio::io::split(upstream);
        Self {
            connector,
            target,
            hedging: connector.hedging(target),
            after,
            silence: after,
            sent: 0,
            watching: true,
            from_upstream,
            to_upstream,
            upstream_open: true,
            asked: None,
            started: None,
            request: None,
            hedged: false,
            line_at: None,
            spare_opening: None,
            spare: None,
        }
    }

    /// Когда проверить, жива ли сама линия.
    fn line_deadline(&self) -> Option<tokio::time::Instant> {
        self.line_at.filter(|_| self.asked.is_some())
    }

    /// Мертва ли линия: с запроса — ни байта ни от кого. Возвращает, с какого
    /// времени.
    fn line_dead(&mut self) -> Option<Instant> {
        self.line_at = None;
        self.asked
            .map(tokio::time::Instant::into_std)
            .filter(|asked| self.connector.line_silent(*asked))
    }

    fn stall_deadline(&self) -> Option<tokio::time::Instant> {
        self.asked
            .filter(|_| self.watching)
            .and_then(|at| at.checked_add(self.silence.saturating_add(drain(self.sent))))
    }

    /// Когда слать копию: запрос дошёл целиком, ответа нет, копии не было.
    fn hedge_deadline(&self) -> Option<tokio::time::Instant> {
        if self.hedged || !self.watching {
            return None;
        }
        let hedging = self.hedging?;
        self.request.as_ref()?.whole()?;
        self.asked?
            .checked_add(hedging.after().saturating_add(drain(self.sent)))
    }

    /// Кусок запроса от платформы — основному пути.
    async fn client_said(&mut self, chunk: &[u8]) -> Option<Relayed> {
        let opening = opening(chunk);
        let ungrouped = opening.as_ref().and_then(|_| without_group(chunk));
        let chunk = ungrouped.as_deref().unwrap_or(chunk);
        match opening {
            Some(Opening::WebSocket) => {
                self.watching = false;
                self.request = None;
                self.started = None;
            }
            Some(Opening::Request(wait)) => {
                self.silence = wait.map_or(self.after, |wait| wait.saturating_add(WAIT_GRACE));
                self.sent = 0;
                self.started = wait.is_none().then(Instant::now);
                self.request = self
                    .hedging
                    .filter(|_| wait.is_none())
                    .and_then(|hedging| Captured::begin(chunk, hedging.once()));
                self.hedged = false;
                self.drop_spare();
            }
            None => {
                if let Some(request) = self.request.as_mut() {
                    if !request.extend(chunk) {
                        self.request = None;
                    }
                }
            }
        }
        if !self.upstream_open {
            return Some(Relayed::Closed);
        }
        // 🔴 2026-12-18: без `flush` запрос не уходил вовсе. Поток Arti
        // копит записанное, пока не наберёт ячейку или не позовут `flush`
        // (так и написано в его документации), а TLS моста `flush` дальше
        // сам не передаёт. Короткий запрос (сообщение, опрос, квитанция)
        // лежал в буфере, сервер молчал, через `after` мост решал
        // «зависло» и выбрасывал цепочки — в 1.3.8 не уходило ничего.
        // `copy_bidirectional` в 1.3.7 сбрасывал буфер сам.
        let write = async {
            self.to_upstream.write_all(chunk).await?;
            self.to_upstream.flush().await
        };
        match timeout(self.after, write).await {
            Ok(Ok(())) => {}
            Err(_) if self.watching => return Some(Relayed::Stalled),
            Ok(Err(_)) | Err(_) => return Some(Relayed::Closed),
        }
        self.sent = self.sent.saturating_add(chunk.len());
        let now = tokio::time::Instant::now();
        self.asked = Some(now);
        // Долгому опросу положено молчать, и тогда молчит, может быть, и линия.
        // ⚡ А сокет уведомлений сам спрашивает, жив ли он: прежде пинг в
        // мёртвую линию ждал ответа двенадцать секунд, и всё это время новое
        // не приходило.
        let pinged = !self.watching && chunk.first() == Some(&PING_FRAME);
        self.line_at = (self.started.is_some() || pinged)
            .then(|| {
                self.connector
                    .line_patience()
                    .saturating_add(drain(self.sent))
            })
            .and_then(|patience| now.checked_add(patience));
        None
    }

    /// Платформа закрыла свою сторону.
    async fn client_done(&mut self) {
        let _ = self.to_upstream.shutdown().await;
    }

    /// Байты от сервера основным путём.
    async fn upstream_said<W: AsyncWrite + Unpin>(
        &mut self,
        read: io::Result<usize>,
        buffer: &[u8],
        client: &mut W,
    ) -> Option<Relayed> {
        let size = match read {
            Ok(0) | Err(_) => return self.upstream_lost(),
            Ok(size) => size,
        };
        let chunk = buffer.get(..size).unwrap_or_default();
        if self.asked.is_some() {
            // Первый байт ответа: путь жив, копия не нужна.
            if let Some(hedging) = self.hedging {
                hedging.learn(chunk);
                if let Some(started) = self.started {
                    hedging.record(started.elapsed());
                }
            }
            self.answered();
        }
        if client.write_all(chunk).await.is_err() {
            return Some(Relayed::Closed);
        }
        None
    }

    /// Основной путь закрылся. До ответа, с запросом, который можно
    /// повторить, — ждём копию (или шлём её сейчас): платформа обрыва не
    /// видит.
    fn upstream_lost(&mut self) -> Option<Relayed> {
        self.upstream_open = false;
        if self.asked.is_none() {
            return Some(Relayed::Closed);
        }
        if self.spare.is_some() || self.spare_opening.is_some() || self.hedge() {
            return None;
        }
        Some(Relayed::Closed)
    }

    /// Шлёт копию текущего запроса запасным путём; `false` — нечего слать.
    fn hedge(&mut self) -> bool {
        if self.hedged || self.hedging.is_none() {
            return false;
        }
        let Some(bytes) = self
            .request
            .as_ref()
            .and_then(Captured::whole)
            .map(<[u8]>::to_vec)
        else {
            return false;
        };
        self.hedged = true;
        tracing::debug!("tor bridge: no answer yet, request copied to a spare path");
        let opening = self.connector.connect_spare(self.target);
        self.spare_opening = Some(Box::pin(async move {
            let mut stream = opening.await?;
            stream.write_all(&bytes).await?;
            // Как и у основного пути: без `flush` копия лежала бы в буфере.
            stream.flush().await?;
            Ok(stream)
        }));
        true
    }

    /// Запасной поток открылся (копия в нём) либо не открылся.
    fn spare_opened(&mut self, opened: io::Result<C::Stream>) -> Option<Relayed> {
        self.spare_opening = None;
        match opened {
            Ok(stream) => {
                self.spare = Some(tokio::io::split(stream));
                None
            }
            Err(_) if self.upstream_open => None,
            Err(_) => Some(Relayed::Closed),
        }
    }

    /// Байты от сервера запасным путём: он ответил первым — дальше
    /// соединение идёт им, основной закрывается.
    ///
    /// Отказ ([`refused`]: `429`, `5xx`) первым не побеждает, пока основной
    /// путь жив: ждём его ответа. 🔴 Прежде побеждал любой первый байт —
    /// и ответ «200», который вот-вот пришёл бы медленной цепочкой,
    /// выбрасывался ради мгновенного «429» от общего на всех Tor предела
    /// частоты балансировщика: платформа видела «нет связи» и повторяла.
    async fn spare_said<W: AsyncWrite + Unpin>(
        &mut self,
        read: io::Result<usize>,
        buffer: &[u8],
        client: &mut W,
    ) -> Option<Relayed> {
        let size = match read {
            Ok(0) | Err(_) => {
                self.spare = None;
                return (!self.upstream_open).then_some(Relayed::Closed);
            }
            Ok(size) => size,
        };
        let chunk = buffer.get(..size).unwrap_or_default();
        if self.upstream_open && refused(chunk) {
            tracing::debug!("tor bridge: the spare path was refused, waiting for the primary");
            self.spare = None;
            return None;
        }
        let (from, to) = self.spare.take()?;
        self.from_upstream = from;
        self.to_upstream = to;
        self.upstream_open = true;
        if let Some(hedging) = self.hedging {
            hedging.learn(chunk);
        }
        tracing::debug!("tor bridge: the spare path answered first");
        self.connector.spare_won(self.target);
        self.answered();
        if client.write_all(chunk).await.is_err() {
            return Some(Relayed::Closed);
        }
        None
    }

    /// Ответ на запрос пошёл: ждать больше нечего.
    fn answered(&mut self) {
        self.asked = None;
        self.started = None;
        self.request = None;
        self.drop_spare();
    }

    fn drop_spare(&mut self) {
        self.spare = None;
        self.spare_opening = None;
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

        assert!(!clock.note_at(start), "первое зависание");
        assert_eq!(clock.after_at(start), Duration::from_secs(20));
        assert!(clock.note_at(start), "второе подряд");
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

    /// Соединитель с запасным путём: основной и запасной — разные порты.
    struct Spared {
        primary: u16,
        spare: u16,
        /// Основной путь открывается столько…
        connect_delay: Duration,
        /// …и отказывает.
        connect_fails: bool,
        hedging: Hedging,
        spares: std::sync::atomic::AtomicUsize,
        won: std::sync::atomic::AtomicBool,
    }

    impl Connector for Spared {
        type Stream = TcpStream;

        fn connect(&self, _target: &Target) -> impl Future<Output = io::Result<TcpStream>> + Send {
            let (port, delay, fails) = (self.primary, self.connect_delay, self.connect_fails);
            async move {
                tokio::time::sleep(delay).await;
                if fails {
                    return Err(io::Error::other("путь мёртв"));
                }
                TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await
            }
        }

        fn stall_after(&self, _target: &Target) -> Option<Duration> {
            Some(Duration::from_secs(5))
        }

        fn hedging(&self, _target: &Target) -> Option<&Hedging> {
            Some(&self.hedging)
        }

        fn connect_spare(
            &self,
            _target: &Target,
        ) -> impl Future<Output = io::Result<TcpStream>> + Send {
            self.spares
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            TcpStream::connect((Ipv4Addr::LOCALHOST, self.spare))
        }

        fn spare_won(&self, _target: &Target) {
            self.won.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    const ANSWER: &[u8] = b"HTTP/1.1 200 OK\r\nx-gasapp-once: 1\r\nContent-Length: 2\r\n\r\nok";

    /// Сервер, который отвечает на каждый запрос (на каждый кусок).
    async fn answering() -> u16 {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("сервер");
        let port = listener.local_addr().expect("адрес").port();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buffer = [0_u8; 4096];
                    while let Ok(size) = socket.read(&mut buffer).await {
                        if size == 0 || socket.write_all(ANSWER).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        port
    }

    /// Путь, который рвётся, получив запрос.
    async fn breaking() -> u16 {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("обрыв");
        let port = listener.local_addr().expect("адрес").port();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let mut buffer = [0_u8; 4096];
                let _ = socket.read(&mut buffer).await;
            }
        });
        port
    }

    fn spared(primary: u16, spare: u16, floor: Duration) -> Spared {
        Spared {
            primary,
            spare,
            connect_delay: Duration::ZERO,
            connect_fails: false,
            hedging: Hedging::new(floor, floor),
            spares: std::sync::atomic::AtomicUsize::new(0),
            won: std::sync::atomic::AtomicBool::new(false),
        }
    }

    async fn spared_bridge(primary: u16, spare: u16, floor: Duration) -> (u16, Arc<Spared>) {
        serve_spared(spared(primary, spare, floor)).await
    }

    async fn serve_spared(connector: Spared) -> (u16, Arc<Spared>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("мост");
        let port = listener.local_addr().expect("адрес").port();
        let connector = Arc::new(connector);
        tokio::spawn(serve(
            listener,
            Arc::clone(&connector),
            Arc::new(Allowlist::new([("gasapp.example.org", 443)])),
            None,
        ));
        (port, connector)
    }

    /// Ответ целиком (`ANSWER`) — либо `None`, если не пришёл за `within`.
    async fn answer(socket: &mut TcpStream, within: Duration) -> Option<Vec<u8>> {
        let mut answer = vec![0_u8; ANSWER.len()];
        timeout(within, socket.read_exact(&mut answer))
            .await
            .ok()?
            .ok()?;
        Some(answer)
    }

    /// ⚡ Основной путь молчит — через срок копия уходит запасным, её
    /// ответ приходит платформе, и дальше соединение идёт запасным.
    #[tokio::test]
    async fn a_slow_path_is_overtaken_by_a_spare() {
        let (port, connector) = spared_bridge(
            silent().await,
            answering().await,
            Duration::from_millis(150),
        )
        .await;
        let (mut socket, _) = request(port, "gasapp.example.org").await;

        let began = Instant::now();
        socket
            .write_all(b"GET /v1/discovery/username/bob HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .expect("запрос");
        assert_eq!(
            answer(&mut socket, Duration::from_secs(3)).await.as_deref(),
            Some(ANSWER)
        );
        assert!(
            began.elapsed() < Duration::from_secs(2),
            "{:?}",
            began.elapsed()
        );
        assert!(connector.won.load(std::sync::atomic::Ordering::SeqCst));

        socket
            .write_all(b"GET /v1/kt/heads HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .expect("следующий");
        assert_eq!(
            answer(&mut socket, Duration::from_millis(100))
                .await
                .as_deref(),
            Some(ANSWER),
            "следующий запрос — сразу живым путём"
        );
        assert_eq!(
            connector.spares.load(std::sync::atomic::Ordering::SeqCst),
            1
        );
    }

    /// Соединитель, чей поток, как поток Arti, держит записанное в буфере,
    /// пока не позовут `flush`.
    struct Buffered {
        primary: u16,
        spare: u16,
        hedging: Option<Hedging>,
    }

    impl Connector for Buffered {
        type Stream = tokio::io::BufWriter<TcpStream>;

        fn connect(
            &self,
            _target: &Target,
        ) -> impl Future<Output = io::Result<Self::Stream>> + Send {
            let port = self.primary;
            async move {
                Ok(tokio::io::BufWriter::new(
                    TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await?,
                ))
            }
        }

        fn stall_after(&self, _target: &Target) -> Option<Duration> {
            Some(Duration::from_secs(5))
        }

        fn hedging(&self, _target: &Target) -> Option<&Hedging> {
            self.hedging.as_ref()
        }

        fn connect_spare(
            &self,
            _target: &Target,
        ) -> impl Future<Output = io::Result<Self::Stream>> + Send {
            let port = self.spare;
            async move {
                Ok(tokio::io::BufWriter::new(
                    TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await?,
                ))
            }
        }
    }

    async fn buffered_bridge(connector: Buffered) -> u16 {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("мост");
        let port = listener.local_addr().expect("адрес").port();
        tokio::spawn(serve(
            listener,
            Arc::new(connector),
            Arc::new(Allowlist::new([("gasapp.example.org", 443)])),
            None,
        ));
        port
    }

    /// 🔴 Короткий запрос уходит потоком, который копит записанное до
    /// `flush` (поток Arti): 2026-12-18 в 1.3.8 он лежал в буфере, сервер
    /// молчал, и мост через 10 с рвал соединение — не уходило ничего.
    #[tokio::test]
    async fn a_short_request_is_flushed_to_a_buffering_path() {
        let port = buffered_bridge(Buffered {
            primary: answering().await,
            spare: silent().await,
            hedging: None,
        })
        .await;
        let (mut socket, _) = request(port, "gasapp.example.org").await;
        socket
            .write_all(b"GET /v1/kt/heads HTTP/1.1\r\nHost: g7.api.gasapp.invalid\r\n\r\n")
            .await
            .expect("запрос");
        assert_eq!(
            answer(&mut socket, Duration::from_secs(2)).await.as_deref(),
            Some(ANSWER),
            "запрос остался в буфере потока"
        );
    }

    /// Копия запроса запасным путём — тоже не в буфере.
    #[tokio::test]
    async fn a_copy_is_flushed_to_a_buffering_spare() {
        let port = buffered_bridge(Buffered {
            primary: silent().await,
            spare: answering().await,
            hedging: Some(Hedging::new(
                Duration::from_millis(100),
                Duration::from_millis(100),
            )),
        })
        .await;
        let (mut socket, _) = request(port, "gasapp.example.org").await;
        socket
            .write_all(b"GET /v1/discovery/username/bob HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .expect("запрос");
        assert_eq!(
            answer(&mut socket, Duration::from_secs(3)).await.as_deref(),
            Some(ANSWER),
            "копия осталась в буфере запасного потока"
        );
    }

    /// Отправка конверта копируется, только когда сервер узнаёт повтор.
    #[tokio::test]
    async fn a_send_is_copied_only_if_the_server_drops_repeats() {
        const SEND: &[u8] =
            b"POST /v1/sealed/messages HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\n{}";

        let (port, connector) = spared_bridge(
            silent().await,
            answering().await,
            Duration::from_millis(100),
        )
        .await;
        let (mut socket, _) = request(port, "gasapp.example.org").await;
        socket.write_all(SEND).await.expect("отправка");
        assert!(answer(&mut socket, Duration::from_millis(600))
            .await
            .is_none());
        assert_eq!(
            connector.spares.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "сервер не сказал, что узнаёт повтор"
        );

        let (port, connector) = spared_bridge(
            silent().await,
            answering().await,
            Duration::from_millis(100),
        )
        .await;
        connector.hedging.learn(ANSWER);
        let (mut socket, _) = request(port, "gasapp.example.org").await;
        socket.write_all(SEND).await.expect("отправка");
        assert_eq!(
            answer(&mut socket, Duration::from_secs(3)).await.as_deref(),
            Some(ANSWER)
        );
        assert_eq!(
            connector.spares.load(std::sync::atomic::Ordering::SeqCst),
            1
        );
    }

    /// Основной путь оборвался до ответа — копия уходит сразу, не дожидаясь
    /// срока, и платформа обрыва не видит.
    #[tokio::test]
    async fn a_broken_path_hands_the_request_to_a_spare_at_once() {
        let (port, connector) =
            spared_bridge(breaking().await, answering().await, Duration::from_secs(4)).await;
        let (mut socket, _) = request(port, "gasapp.example.org").await;

        socket
            .write_all(b"GET /v1/messages/abc HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .expect("запрос");
        assert_eq!(
            answer(&mut socket, Duration::from_secs(2)).await.as_deref(),
            Some(ANSWER),
            "ответ пришёл запасным путём раньше срока копии"
        );
        assert!(connector.won.load(std::sync::atomic::Ordering::SeqCst));
    }

    /// Живой путь отвечает быстро — копии нет, а ответ учтён в темпе.
    #[tokio::test]
    async fn a_quick_answer_needs_no_copy() {
        let (port, connector) = spared_bridge(
            answering().await,
            silent().await,
            Duration::from_millis(300),
        )
        .await;
        let (mut socket, _) = request(port, "gasapp.example.org").await;

        socket
            .write_all(b"GET /v1/kt/heads HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .expect("запрос");
        assert_eq!(
            answer(&mut socket, Duration::from_secs(2)).await.as_deref(),
            Some(ANSWER)
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(
            connector.spares.load(std::sync::atomic::Ordering::SeqCst),
            0
        );
        assert!(
            connector.hedging.once(),
            "ответ сказал, что сервер узнаёт повтор"
        );
    }

    /// ⚡ Основной путь открывается дольше обычного — параллельно
    /// открывается запасной, и соединение идёт им.
    #[tokio::test]
    async fn a_slow_connect_is_overtaken_by_a_spare() {
        let mut connector = spared(
            answering().await,
            answering().await,
            Duration::from_millis(100),
        );
        connector.connect_delay = Duration::from_secs(30);
        let (port, connector) = serve_spared(connector).await;

        let began = Instant::now();
        let (mut socket, reply) = request(port, "gasapp.example.org").await;
        assert_eq!(reply[1], 0, "соединение открыто");
        assert!(
            began.elapsed() < Duration::from_secs(2),
            "{:?}",
            began.elapsed()
        );
        assert!(connector.won.load(std::sync::atomic::Ordering::SeqCst));

        socket
            .write_all(b"GET /v1/kt/heads HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .expect("запрос");
        assert_eq!(
            answer(&mut socket, Duration::from_secs(2)).await.as_deref(),
            Some(ANSWER)
        );
    }

    /// ⚡ Готовый запасной путь берётся раньше, чем строился бы новый; пока он
    /// не готов, своё открытие ждёт полный срок.
    #[tokio::test]
    async fn a_ready_spare_is_taken_sooner() {
        /// Запасной путь готов — или нет.
        struct Ready(Spared, bool);
        impl Connector for Ready {
            type Stream = TcpStream;
            fn connect(
                &self,
                target: &Target,
            ) -> impl Future<Output = io::Result<TcpStream>> + Send {
                self.0.connect(target)
            }
            fn spare_ready(&self, _target: &Target) -> bool {
                self.1
            }
        }
        let target = Target {
            host: "gasapp.example.org".to_owned(),
            port: 443,
            tls: true,
            group: 0,
        };
        let slow = Duration::from_secs(4);
        for (ready, within) in [(true, READY_SPARE_AFTER), (false, slow)] {
            let connector = Ready(spared(0, 0, Duration::from_secs(1)), ready);
            let began = Instant::now();
            worth_a_spare(&connector, &target, slow).await;
            let waited = began.elapsed();
            assert!(waited >= within, "готов: {ready}, ждали {waited:?}");
            assert!(
                waited < within + Duration::from_secs(1),
                "готов: {ready}, ждали {waited:?}"
            );
        }
    }

    /// Линия до узла Tor: молчит она или нет, решает тест.
    struct Lined {
        silent: bool,
        upstream: u16,
        lost: std::sync::atomic::AtomicUsize,
    }

    impl Connector for Lined {
        type Stream = TcpStream;

        fn connect(&self, _target: &Target) -> impl Future<Output = io::Result<TcpStream>> + Send {
            TcpStream::connect((Ipv4Addr::LOCALHOST, self.upstream))
        }

        fn stall_after(&self, _target: &Target) -> Option<Duration> {
            Some(Duration::from_secs(30))
        }

        fn line_patience(&self) -> Duration {
            Duration::from_millis(200)
        }

        fn line_silent(&self, _since: Instant) -> bool {
            self.silent
        }

        fn line_lost(&self, _since: Instant) {
            self.lost.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    async fn lined_bridge(silent_line: bool) -> (u16, Arc<Lined>) {
        let connector = Arc::new(Lined {
            silent: silent_line,
            upstream: silent().await,
            lost: std::sync::atomic::AtomicUsize::new(0),
        });
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("мост");
        let port = listener.local_addr().expect("адрес").port();
        tokio::spawn(serve(
            listener,
            Arc::clone(&connector),
            Arc::new(Allowlist::new([("gasapp.example.org", 443)])),
            None,
        ));
        (port, connector)
    }

    /// ⚡ От линии ни байта после запроса — соединение закрывается сразу, а не
    /// через «зависло», и линия выбрасывается; живая линия медленному пути
    /// ждать не мешает, а долгому опросу молчать положено.
    #[tokio::test]
    async fn a_dead_line_is_dropped_long_before_a_stall() {
        let ask = |head: &'static [u8], silent_line: bool| async move {
            let (port, connector) = lined_bridge(silent_line).await;
            let (mut socket, _) = request(port, "gasapp.example.org").await;
            socket.write_all(head).await.expect("запрос");
            let closed = answer(&mut socket, Duration::from_millis(900)).await;
            (
                closed.is_some(),
                connector.lost.load(std::sync::atomic::Ordering::SeqCst),
            )
        };
        let plain = b"GET /v1/kt/heads HTTP/1.1\r\nHost: x\r\n\r\n";
        let poll = b"GET /v1/messages/x?wait=20 HTTP/1.1\r\nHost: x\r\n\r\n";
        let socket = b"GET /v1/ws/x HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\n\r\n";
        assert_eq!(ask(plain, true).await.1, 1, "мёртвая линия не замечена");
        assert_eq!(ask(plain, false).await, (false, 0), "живая — ждём");
        assert_eq!(ask(poll, true).await, (false, 0), "опросу положено молчать");
        assert_eq!(ask(socket, true).await, (false, 0), "сокету — тоже");
    }

    /// ⚡ Пинг сокета уведомлений остался без единого байта — линия мертва;
    /// прочие его кадры ответа не ждут.
    #[tokio::test]
    async fn an_unanswered_socket_ping_reveals_a_dead_line() {
        for (frame, lost) in [(PING_FRAME, 1), (0x81, 0)] {
            let (port, connector) = lined_bridge(true).await;
            let (mut socket, _) = request(port, "gasapp.example.org").await;
            socket
                .write_all(b"GET /v1/ws/x HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\n\r\n")
                .await
                .expect("рукопожатие");
            tokio::time::sleep(Duration::from_millis(50)).await;
            socket
                .write_all(&[frame, 0x80, 1, 2, 3, 4])
                .await
                .expect("кадр");
            tokio::time::sleep(Duration::from_millis(700)).await;
            assert_eq!(
                connector.lost.load(std::sync::atomic::Ordering::SeqCst),
                lost,
                "кадр {frame:#x}"
            );
        }
    }

    /// Основной путь сразу отказал — запасной открывается тут же, и
    /// платформа отказа не видит.
    #[tokio::test]
    async fn a_failed_connect_falls_over_to_a_spare() {
        let mut connector = spared(answering().await, answering().await, Duration::from_secs(5));
        connector.connect_fails = true;
        let (port, connector) = serve_spared(connector).await;

        let began = Instant::now();
        let (_socket, reply) = request(port, "gasapp.example.org").await;
        assert_eq!(reply[1], 0, "соединение открыто запасным путём");
        assert!(
            began.elapsed() < Duration::from_secs(2),
            "{:?}",
            began.elapsed()
        );
        assert_eq!(
            connector.spares.load(std::sync::atomic::Ordering::SeqCst),
            1
        );
    }

    /// Сервер, который отвечает `reply` на каждый кусок — через `delay`.
    async fn replying(delay: Duration, reply: &'static [u8]) -> u16 {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("сервер");
        let port = listener.local_addr().expect("адрес").port();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buffer = [0_u8; 4096];
                    while let Ok(size) = socket.read(&mut buffer).await {
                        if size == 0 {
                            break;
                        }
                        tokio::time::sleep(delay).await;
                        if socket.write_all(reply).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        port
    }

    /// Сервер, который отвечает, лишь приняв запрос целиком (по
    /// `Content-Length`), и не сразу — как узел, сохраняющий загрузку.
    async fn storing(delay: Duration) -> u16 {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("сервер");
        let port = listener.local_addr().expect("адрес").port();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut got = Vec::new();
                    let mut buffer = vec![0_u8; RELAY_BUFFER];
                    while let Ok(size) = socket.read(&mut buffer).await {
                        if size == 0 {
                            break;
                        }
                        got.extend_from_slice(buffer.get(..size).unwrap_or_default());
                        let Some(end) = got.windows(4).position(|window| window == b"\r\n\r\n")
                        else {
                            continue;
                        };
                        let head = String::from_utf8_lossy(got.get(..end).unwrap_or_default())
                            .to_ascii_lowercase();
                        let length: usize = head
                            .lines()
                            .find_map(|line| line.strip_prefix("content-length:"))
                            .and_then(|value| value.trim().parse().ok())
                            .unwrap_or(0);
                        if got.len() >= end.saturating_add(4).saturating_add(length) {
                            tokio::time::sleep(delay).await;
                            if socket.write_all(ANSWER).await.is_err() {
                                break;
                            }
                            got.clear();
                        }
                    }
                });
            }
        });
        port
    }

    /// Отказ запасным путём не побеждает медленный, но живой ответ
    /// основного: платформа получает «200», а не «429».
    #[tokio::test]
    async fn a_refused_copy_does_not_beat_a_slow_answer() {
        const REFUSED: &[u8] = b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\n\r\n";
        let (port, connector) = spared_bridge(
            replying(Duration::from_millis(600), ANSWER).await,
            replying(Duration::ZERO, REFUSED).await,
            Duration::from_millis(100),
        )
        .await;
        let (mut socket, _) = request(port, "gasapp.example.org").await;

        socket
            .write_all(b"GET /v1/discovery/username/bob HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .expect("запрос");
        assert_eq!(
            answer(&mut socket, Duration::from_secs(3)).await.as_deref(),
            Some(ANSWER),
            "ответ основного пути, а не отказ копии"
        );
        assert_eq!(
            connector.spares.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "копия уходила"
        );
        assert!(!connector.won.load(std::sync::atomic::Ordering::SeqCst));
    }

    /// ⚡ Большая загрузка ещё идёт к серверу из буферов после последнего
    /// байта моста — её молчание не «зависание»; маленький запрос с тем же
    /// молчанием по-прежнему рвётся.
    #[tokio::test]
    async fn a_large_upload_may_take_its_time() {
        let pause = Duration::from_millis(500);
        let (port, connector) =
            watched_bridge(storing(pause).await, Duration::from_millis(200)).await;
        let (mut socket, _) = request(port, "gasapp.example.org").await;
        let body = vec![7_u8; 64 * 1024];
        let mut upload = format!(
            "POST /v1/attachments/blob HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        upload.extend_from_slice(&body);
        socket.write_all(&upload).await.expect("загрузка");
        assert_eq!(
            answer(&mut socket, Duration::from_secs(3)).await.as_deref(),
            Some(ANSWER),
            "загрузку оборвали"
        );
        assert!(!connector.stalled.load(std::sync::atomic::Ordering::SeqCst));

        let (port, connector) =
            watched_bridge(storing(pause).await, Duration::from_millis(200)).await;
        let (mut socket, _) = request(port, "gasapp.example.org").await;
        socket
            .write_all(
                b"POST /v1/sealed/messages HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\n{}",
            )
            .await
            .expect("отправка");
        let mut rest = Vec::new();
        let closed = timeout(Duration::from_secs(3), socket.read_to_end(&mut rest)).await;
        assert!(closed.is_ok(), "маленький запрос сторожится как прежде");
        assert!(connector.stalled.load(std::sync::atomic::Ordering::SeqCst));
    }

    /// 🔐 Номер группы из имени моста до сервера не доходит.
    #[tokio::test]
    async fn the_group_number_never_reaches_the_server() {
        let (port, _) = watched_bridge(echo().await, Duration::from_secs(2)).await;
        let (mut socket, _) = request(port, "gasapp.example.org").await;
        socket
            .write_all(b"GET /v1/kt/heads HTTP/1.1\r\nHost: g2147483655.api.gasapp.invalid\r\n\r\n")
            .await
            .expect("запрос");
        let seen = b"GET /v1/kt/heads HTTP/1.1\r\nHost: api.gasapp.invalid\r\n\r\n";
        let mut back = vec![0_u8; seen.len()];
        socket.read_exact(&mut back).await.expect("эхо");
        assert_eq!(back, seen);
    }

    #[test]
    fn a_group_host_is_ungrouped() {
        assert_eq!(
            without_group(
                b"POST /v1/sealed/messages HTTP/1.1\r\nHost: g7.api.gasapp.invalid\r\nContent-Length: 2\r\n\r\n{}"
            )
            .as_deref(),
            Some(&b"POST /v1/sealed/messages HTTP/1.1\r\nHost: api.gasapp.invalid\r\nContent-Length: 2\r\n\r\n{}"[..])
        );
        assert_eq!(
            without_group(b"GET / HTTP/1.1\r\nhost:g12.x.invalid\r\n\r\n").as_deref(),
            Some(&b"GET / HTTP/1.1\r\nhost:x.invalid\r\n\r\n"[..])
        );
        for kept in [
            &b"GET / HTTP/1.1\r\nHost: gasapp.example.org\r\n\r\n"[..],
            b"GET / HTTP/1.1\r\nHost: api.gasapp.invalid\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: g.api.gasapp.invalid\r\n\r\n",
            b"POST / HTTP/1.1\r\nHost: x\r\n\r\n\r\nHost: g7.y",
        ] {
            assert!(
                without_group(kept).is_none(),
                "{}",
                String::from_utf8_lossy(kept)
            );
        }
    }

    #[test]
    fn refusals_and_slow_uploads_are_recognised() {
        assert!(refused(b"HTTP/1.1 429 Too Many Requests\r\n"));
        assert!(refused(b"HTTP/1.1 503 Service Unavailable\r\n"));
        assert!(refused(b"HTTP/1.0 502 Bad Gateway\r\n"));
        assert!(!refused(b"HTTP/1.1 200 OK\r\n"));
        assert!(!refused(b"HTTP/1.1 404 Not Found\r\n"));
        assert!(!refused(b"HTTP/1.1 5"), "кода не видно — не отказ");
        assert!(!refused(b"{\"error\":503}"));

        assert_eq!(drain(3_000), Duration::ZERO, "сообщение — как прежде");
        assert_eq!(
            drain(FIRST_WINDOW.saturating_add(16 * 1024)),
            Duration::from_secs(1)
        );
        assert_eq!(
            drain(FIRST_WINDOW.saturating_add(2 * 1024 * 1024)),
            Duration::from_secs(128)
        );
    }
}

// SPDX-License-Identifier: Apache-2.0

//! Маленький клиент сервера — для расширения уведомлений iOS.
//!
//! # Зачем
//!
//! Приложение, смахнутое из списка, iOS не запускает ни по какому пушу.
//! Запускает она расширение уведомлений: отдельный процесс на полминуты, с
//! памятью около 24 МБ. Он забирает конверты по токену, не расшифровывая, и
//! собеседник видит вторую галочку.
//!
//! Здесь — вся сеть этого процесса: один запрос, одно соединение, без моста
//! на 127.0.0.1, без запаса цепочек и без `URLSession`.
//!
//! # Дорога — та же, что выбрана в приложении
//!
//! * Напрямую — TLS до сервера с теми же пинами.
//! * Свой SOCKS5 — через него и только через него.
//! * Tor — настоящий Tor до onion-адреса сервера, но с выдержкой из каталога
//!   вместо полного (`excerpt.rs`). 🔐 Выдержки нет или Tor не построился —
//!   ошибка, а не прямое соединение: адрес человека сервер не узнаёт ни при
//!   каком исходе. Вторая галочка тогда придёт позже, когда откроют
//!   приложение.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arti_client::{
    BootstrapBehavior, DataStream, DirProviderBuilder, IsolationToken, StreamPrefs, TorClient,
};
use futures::stream::{BoxStream, FuturesUnordered};
use futures::StreamExt as _;
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::runtime::Runtime;
use tokio_rustls::client::TlsStream;
use tor_dirmgr::{DirBootstrapStatus, DirMgrConfig, DirMgrStore, DirProvider};
use tor_llcrypto::pk::{curve25519, ed25519::Ed25519Identity, rsa::RsaIdentity};
use tor_netdir::{
    params::NetParameters, DirEvent, MdReceiver as _, NetDir, NetDirProvider, PartialNetDir,
    Timeliness,
};
use tor_netdoc::doc::microdesc::MicrodescAndHash;
use tor_netdoc::doc::netstatus::{Lifetime, MdConsensus, RelayWeight};
use tor_netdoc::types::relay_flags::RelayFlag;
use tor_rtcompat::RuntimeSubstExt as _;

use crate::front::{FrontSettings, TlsFront};
use crate::{direct, excerpt, webtunnel, wire, Rt, TorError, TorSettings};

/// Старше выдержка не годится: узлы меняют ключи раз в несколько недель, а
/// дескриптор сервера живёт дни.
const MAX_AGE: Duration = Duration::from_hours(7 * 24);

/// Ответ сервера длиннее не бывает (выборка — до 768 КБ шифра и обёртка).
const MAX_ANSWER: usize = 2 * 1024 * 1024;

/// ⚡ Сколько дорог к серверу строить разом, когда готовой нет.
///
/// Дорога через Tor — это три цепочки через случайные узлы, и быстрая она или
/// медленная, решает случай. Из нескольких начатых вместе берётся первая
/// готовая, остальные закрываются пустыми: сервер по ним не получает ни байта
/// запроса. 🔐 Узлы у каждой выбраны случайно, как всегда, а охранный узел у
/// всех один.
const RACERS: usize = 3;

/// Через сколько рядом с каждой цепочкой начинать вторую: расширению её
/// скорость важнее лишней постройки (в приложении — 700 мс).
const SECOND_CIRCUIT_AFTER: Duration = Duration::from_millis(250);

/// Дорога прошлого раза молчит столько — рядом строятся новые.
const REUSED_PATIENCE: Duration = Duration::from_millis(1_200);

/// Запрос ушёл, а ответа нет столько — он же уходит по следующей готовой.
/// Выборка ничего не меняет на сервере, повтор безвреден.
const ANSWER_PATIENCE: Duration = Duration::from_millis(1_500);

/// Вес каждого узла выдержки: одинаковый (см. `excerpt.rs`).
const EQUAL_WEIGHT: u32 = 1_000;

/// Какой дорогой идти к серверу.
#[derive(Debug, Clone)]
pub enum Route {
    /// Напрямую.
    Direct,
    /// Через SOCKS5 человека.
    Socks {
        /// Адрес прокси.
        host: String,
        /// Его порт.
        port: u16,
    },
    /// Через Tor: выдержка приложения и обычные настройки моста. Каталоги в
    /// них — свои у расширения: файлы приложения оно не трогает.
    Tor {
        /// Выдержка из каталога ([`crate::EmbeddedTor::excerpt`]).
        excerpt: String,
        /// Куда и через какие мосты.
        settings: Box<TorSettings>,
    },
}

/// Ответ сервера.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    /// Код состояния.
    pub status: u16,
    /// Тело.
    pub body: Vec<u8>,
}

/// Клиент на несколько запросов подряд: пуши приходят сериями, и iOS держит
/// процесс расширения между ними.
pub struct SmallClient {
    tls: TlsFront,
    server: (String, u16),
    way: Way,
    /// `Option` — чтобы [`Drop`] остановил рантайм, никого не дожидаясь.
    runtime: Option<Runtime>,
}

impl Drop for SmallClient {
    fn drop(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            // Имя сервера ещё разрешается, сеть молчит — ждать этого незачем.
            runtime.shutdown_background();
        }
    }
}

impl std::fmt::Debug for SmallClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SmallClient").finish_non_exhaustive()
    }
}

/// Готовая дорога.
enum Way {
    Direct,
    Socks(String, u16),
    Tor(Box<Onion>),
}

/// Дорога через Tor до onion-сервиса сервера.
struct Onion {
    client: Arc<TorClient<Rt>>,
    address: (String, u16),
    /// Изоляция, по которой ответили в прошлый раз: её цепочка ещё цела.
    known: Mutex<Option<IsolationToken>>,
}

impl SmallClient {
    /// Собирает клиент. Сети не трогает: соединение откроет запрос.
    ///
    /// # Errors
    ///
    /// [`TorError::Config`] — пины или имя сервера негодны, выдержка чужая,
    /// устарела либо неполна; [`TorError::NoDestinations`] — в настройках нет
    /// onion-адреса; [`TorError::Runtime`] — рантайм не поднялся.
    pub fn start(front: &FrontSettings, route: Route) -> Result<Self, TorError> {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let tls = TlsFront::new(front)?;
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .max_blocking_threads(2)
            .thread_name("gasapp-small")
            .enable_all()
            .build()
            .map_err(|_| TorError::Runtime)?;
        let way = match route {
            Route::Direct => Way::Direct,
            Route::Socks { host, port } => Way::Socks(host, port),
            Route::Tor { excerpt, settings } => tor_way(&runtime, &excerpt, *settings)?,
        };
        Ok(Self {
            tls,
            server: (front.server_name.clone(), front.server_port),
            way,
            runtime: Some(runtime),
        })
    }

    /// Один запрос на своём соединении, не дольше `within`.
    ///
    /// # Errors
    ///
    /// [`io::Error`] — дороги нет, сервер молчит либо ответил не по HTTP.
    pub fn post(
        &self,
        path: &str,
        headers: &[(String, String)],
        body: &[u8],
        within: Duration,
    ) -> io::Result<Answer> {
        let request = request_bytes(&self.server.0, path, headers, body)?;
        let runtime = self.runtime.as_ref().ok_or(io::ErrorKind::NotConnected)?;
        runtime.block_on(async {
            tokio::time::timeout(within, self.exchange(&request))
                .await
                .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
        })
    }

    async fn exchange(&self, request: &[u8]) -> io::Result<Answer> {
        match &self.way {
            Way::Direct => {
                let stream = direct::connect_any(&self.server.0, self.server.1).await?;
                self.talk(stream, request).await
            }
            Way::Socks(host, port) => {
                let mut stream = direct::connect_any(host, *port).await?;
                socks_connect(&mut stream, &self.server.0, self.server.1).await?;
                self.talk(stream, request).await
            }
            Way::Tor(onion) => self.exchange_over_tor(onion, request).await,
        }
    }

    /// TLS до сервера с пинами и сам запрос.
    async fn talk<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: S,
        request: &[u8],
    ) -> io::Result<Answer> {
        let stream = self
            .tls
            .connector
            .connect(self.tls.server_name.clone(), stream)
            .await?;
        ask(stream, request).await
    }

    /// Соединение с сервером на своей изоляции: цепочка, поток, TLS.
    async fn line(
        &self,
        onion: &Onion,
        token: IsolationToken,
    ) -> io::Result<(IsolationToken, TlsStream<DataStream>)> {
        let mut prefs = StreamPrefs::new();
        prefs.connect_to_onion_services(arti_client::config::BoolOrAuto::Explicit(true));
        prefs.set_isolation(token);
        // Данные вместе с открытием потока: на круг через Tor меньше.
        prefs.optimistic();
        let stream = onion
            .client
            .connect_with_prefs((onion.address.0.as_str(), onion.address.1), &prefs)
            .await
            .map_err(io::Error::other)?;
        let stream = self
            .tls
            .connector
            .connect(self.tls.server_name.clone(), stream)
            .await?;
        Ok((token, stream))
    }

    /// Запрос по первой готовой дороге ([`RACERS`]).
    async fn exchange_over_tor(&self, onion: &Onion, request: &[u8]) -> io::Result<Answer> {
        let ask_over = |(token, stream)| async move { (token, ask(stream, request).await) };
        // Дороги, что ещё строятся; готовые про запас; заданные вопросы.
        let mut lines = FuturesUnordered::new();
        let mut spare = Vec::new();
        let mut answers = FuturesUnordered::new();
        let mut last = io::Error::from(io::ErrorKind::NotConnected);

        let known = onion.known.lock().ok().and_then(|mut known| known.take());
        lines.extend(known.map(|token| self.line(onion, token)));
        let mut raced = false;
        let mut race = known.is_none();
        let mut patience = pin!(tokio::time::sleep(REUSED_PATIENCE));
        loop {
            if race && !raced {
                raced = true;
                lines.extend((0..RACERS).map(|_| self.line(onion, IsolationToken::new())));
            }
            if lines.is_empty() && answers.is_empty() {
                match spare.pop() {
                    Some(line) => answers.push(ask_over(line)),
                    None if raced => return Err(last),
                    // Прежняя дорога умерла: новые — сразу.
                    None => {
                        race = true;
                        continue;
                    }
                }
            }
            tokio::select! {
                Some(line) = lines.next() => match line {
                    Ok(line) if answers.is_empty() => {
                        answers.push(ask_over(line));
                        patience.set(tokio::time::sleep(ANSWER_PATIENCE));
                    }
                    Ok(line) => spare.push(line),
                    Err(error) => last = error,
                },
                Some((token, answer)) = answers.next() => match answer {
                    Ok(answer) => {
                        if let Ok(mut known) = onion.known.lock() {
                            *known = Some(token);
                        }
                        return Ok(answer);
                    }
                    Err(error) => {
                        last = error;
                        answers.extend(spare.pop().map(ask_over));
                    }
                },
                () = &mut patience => {
                    patience.set(tokio::time::sleep(ANSWER_PATIENCE));
                    match spare.pop() {
                        Some(line) => answers.push(ask_over(line)),
                        None => race = true,
                    }
                }
            }
        }
    }
}

/// Запрос и ответ по готовому соединению.
async fn ask<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    request: &[u8],
) -> io::Result<Answer> {
    stream.write_all(request).await?;
    stream.flush().await?;
    read_answer(&mut stream).await
}

// ---------------------------------------------------------------- HTTP

/// Запрос целиком. Соединение — на один ответ.
fn request_bytes(
    host: &str,
    path: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> io::Result<Vec<u8>> {
    use std::fmt::Write as _;

    // Перевод строки в заголовке дописал бы в запрос чужое.
    let clean = |text: &str| !text.bytes().any(|byte| byte.is_ascii_control());
    if !path.starts_with('/')
        || !clean(path)
        || !headers
            .iter()
            .all(|(name, value)| clean(name) && clean(value))
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut head = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (name, value) in headers {
        let _ = write!(head, "{name}: {value}\r\n");
    }
    head.push_str("\r\n");
    let mut request = head.into_bytes();
    request.extend_from_slice(body);
    Ok(request)
}

/// Разобранные заголовки ответа.
struct Head {
    status: u16,
    /// Где начинается тело.
    body: usize,
    length: Option<usize>,
    chunked: bool,
}

/// Заголовки, когда они пришли целиком; `Ok(None)` — ещё не все.
fn parse_head(raw: &[u8]) -> io::Result<Option<Head>> {
    let bad = || io::Error::from(io::ErrorKind::InvalidData);
    let Some(end) = raw.windows(4).position(|part| part == b"\r\n\r\n") else {
        return if raw.len() > 32 * 1024 {
            Err(bad())
        } else {
            Ok(None)
        };
    };
    let text = std::str::from_utf8(raw.get(..end).unwrap_or_default()).map_err(|_| bad())?;
    let mut lines = text.split("\r\n");
    let status = lines
        .next()
        .and_then(|line| line.strip_prefix("HTTP/1."))
        .and_then(|line| line.split(' ').nth(1))
        .and_then(|code| code.parse().ok())
        .ok_or_else(bad)?;
    let mut head = Head {
        status,
        body: end.saturating_add(4),
        length: None,
        chunked: false,
    };
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        if name.eq_ignore_ascii_case("content-length") {
            head.length = Some(value.parse().map_err(|_| bad())?);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            head.chunked = value.eq_ignore_ascii_case("chunked");
        }
    }
    Ok(Some(head))
}

/// Тело из частей; `Ok(None)` — последняя ещё не пришла.
fn join_chunks(mut raw: &[u8]) -> io::Result<Option<Vec<u8>>> {
    let bad = || io::Error::from(io::ErrorKind::InvalidData);
    let mut body = Vec::new();
    loop {
        let Some(line) = raw.windows(2).position(|part| part == b"\r\n") else {
            return Ok(None);
        };
        let size = std::str::from_utf8(raw.get(..line).unwrap_or_default())
            .ok()
            .and_then(|text| usize::from_str_radix(text.split(';').next()?.trim(), 16).ok())
            .ok_or_else(bad)?;
        if size == 0 {
            return Ok(Some(body));
        }
        if size > MAX_ANSWER {
            return Err(bad());
        }
        let start = line.saturating_add(2);
        let end = start.saturating_add(size);
        let (Some(part), Some(rest)) = (raw.get(start..end), raw.get(end.saturating_add(2)..))
        else {
            return Ok(None);
        };
        body.extend_from_slice(part);
        raw = rest;
    }
}

/// Читает ответ до конца тела — и не ждёт, пока сервер закроет соединение.
async fn read_answer<S: AsyncRead + Unpin>(stream: &mut S) -> io::Result<Answer> {
    let mut raw = Vec::with_capacity(4096);
    let mut buffer = vec![0u8; 16 * 1024];
    let mut head: Option<Head> = None;
    loop {
        let count = match stream.read(&mut buffer).await {
            Ok(count) => count,
            // Сервер оборвал TLS без прощания: пришедшее целиком уже видно ниже.
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => 0,
            Err(error) => return Err(error),
        };
        raw.extend_from_slice(buffer.get(..count).unwrap_or_default());
        if raw.len() > MAX_ANSWER {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if head.is_none() {
            head = parse_head(&raw)?;
        }
        if let Some(head) = &head {
            let body = raw.get(head.body..).unwrap_or_default();
            let whole = if head.chunked {
                join_chunks(body)?
            } else {
                match head.length {
                    Some(length) => body.get(..length).map(<[u8]>::to_vec),
                    None if count == 0 => Some(body.to_vec()),
                    None => None,
                }
            };
            if let Some(body) = whole {
                return Ok(Answer {
                    status: head.status,
                    body,
                });
            }
        }
        if count == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
    }
}

// ---------------------------------------------------------------- SOCKS5

/// Просит SOCKS5 человека соединить с сервером. 🔐 Имя сервера разрешает
/// прокси, а не телефон.
async fn socks_connect<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    host: &str,
    port: u16,
) -> io::Result<()> {
    let refused = || io::Error::from(io::ErrorKind::ConnectionRefused);
    stream.write_all(&[5, 1, 0]).await?;
    let mut hello = [0u8; 2];
    stream.read_exact(&mut hello).await?;
    if hello != [5, 0] {
        return Err(refused());
    }
    let mut request = vec![5, 1, 0, 3, u8::try_from(host.len()).map_err(|_| refused())?];
    request.extend_from_slice(host.as_bytes());
    request.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&request).await?;
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await?;
    let [5, 0, _, kind] = head else {
        return Err(refused());
    };
    // Адрес, с которого прокси соединился: не нужен, но дочитать надо.
    let rest = match kind {
        1 => 4,
        4 => 16,
        3 => usize::from(stream.read_u8().await?),
        _ => return Err(refused()),
    };
    let mut skipped = vec![0u8; rest.saturating_add(2)];
    stream.read_exact(&mut skipped).await?;
    Ok(())
}

// ---------------------------------------------------------------- Tor

/// Каталог Tor из выдержки: один на всю жизнь процесса.
#[derive(Clone)]
struct Fixed(Arc<NetDir>);

impl NetDirProvider for Fixed {
    fn netdir(&self, _timeliness: Timeliness) -> tor_netdir::Result<Arc<NetDir>> {
        // Срок проверен при чтении ([`MAX_AGE`]): сами узлы живут дольше
        // трёхчасового срока каталога.
        Ok(Arc::clone(&self.0))
    }

    fn events(&self) -> BoxStream<'static, DirEvent> {
        futures::stream::pending().boxed()
    }

    fn params(&self) -> Arc<dyn AsRef<NetParameters>> {
        Arc::clone(&self.0) as _
    }

    fn protocol_statuses(
        &self,
    ) -> Option<(SystemTime, Arc<tor_netdoc::doc::netstatus::ProtoStatuses>)> {
        // Подходит ли версия сети, решает приложение: у него полный каталог.
        None
    }
}

#[async_trait::async_trait]
impl DirProvider for Fixed {
    fn reconfigure(
        &self,
        _new_config: &DirMgrConfig,
        _how: tor_config::Reconfigure,
    ) -> Result<(), tor_config::ReconfigureError> {
        Ok(())
    }

    async fn bootstrap(&self) -> tor_dirmgr::Result<()> {
        Ok(())
    }

    fn bootstrap_events(&self) -> BoxStream<'static, DirBootstrapStatus> {
        futures::stream::pending().boxed()
    }
}

impl<R: tor_rtcompat::Runtime> DirProviderBuilder<R> for Fixed {
    fn build(
        &self,
        _runtime: R,
        _store: DirMgrStore<R>,
        _circmgr: Arc<tor_circmgr::CircMgr<R>>,
        _config: DirMgrConfig,
    ) -> arti_client::Result<Arc<dyn DirProvider + 'static>> {
        Ok(Arc::new(self.clone()))
    }
}

/// Дескрипторы сервера из выдержки — в памяти процесса.
struct Carried(Mutex<Vec<(String, String)>>);

impl tor_hsclient::DescStore for Carried {
    fn load(&self, name: &str) -> Option<String> {
        let kept = self.0.lock().ok()?;
        kept.iter()
            .find(|(known, _)| known == name)
            .map(|(_, text)| text.clone())
    }

    fn save(&self, name: &str, text: &str) {
        if let Ok(mut kept) = self.0.lock() {
            kept.retain(|(known, _)| known != name);
            kept.push((name.to_owned(), text.to_owned()));
        }
    }
}

/// Читает каталог из выдержки.
fn read_netdir(excerpt: &Value, now: SystemTime) -> Option<NetDir> {
    if excerpt.get("v")?.as_u64()? != excerpt::VERSION {
        return None;
    }
    let time =
        |name: &str| UNIX_EPOCH.checked_add(Duration::from_secs(excerpt.get(name)?.as_u64()?));
    let after = time("after")?;
    // Часы телефона, отставшие от каталога, — не повод отказываться.
    if now.duration_since(after).unwrap_or_default() > MAX_AGE {
        return None;
    }
    let lifetime = Lifetime::new(after, time("fresh")?, time("until")?).ok()?;

    let mut consensus = MdConsensus::builder();
    consensus
        .consensus_method(34)
        .lifetime(lifetime)
        .param("bwweightscale", 1)
        .weights("".parse().ok()?);
    let mut descriptors = Vec::new();
    for relay in excerpt.get("relays")?.as_array()? {
        // Негодный узел не портит остальных.
        let _ = add_relay(&mut consensus, &mut descriptors, relay);
    }
    let mut netdir = PartialNetDir::new(consensus.testing_consensus().ok()?, None);
    for descriptor in descriptors {
        netdir.add_microdesc(descriptor);
    }
    netdir.unwrap_if_sufficient().ok()
}

/// Узел выдержки — в каталог.
fn add_relay(
    consensus: &mut tor_netdoc::doc::netstatus::MdConsensusBuilder,
    descriptors: &mut Vec<MicrodescAndHash>,
    relay: &Value,
) -> Option<()> {
    let text = |name: &str| relay.get(name).and_then(Value::as_str);
    let flag = |name: &str| relay.get(name).and_then(Value::as_bool) == Some(true);
    let ntor: [u8; 32] = crate::unhex(text("n")?)?.try_into().ok()?;
    let descriptor = MicrodescAndHash::builder()
        .ntor_key(curve25519::PublicKey::from(ntor))
        .ed25519_id(Ed25519Identity::from_base64(text("e")?)?)
        .testing_md()
        .ok()?;

    let mut flags = RelayFlag::Running
        | RelayFlag::Valid
        | RelayFlag::Fast
        | RelayFlag::Stable
        | RelayFlag::V2Dir;
    if flag("g") {
        flags |= RelayFlag::Guard;
    }
    if flag("h") {
        flags |= RelayFlag::HSDir;
    }
    let mut status = consensus.rs();
    status
        .identity(RsaIdentity::from_bytes(&crate::unhex(text("r")?)?)?)
        .protos(text("p")?.parse().ok()?)
        .set_flags(flags)
        .weight(RelayWeight::Measured(EQUAL_WEIGHT))
        .doc_digest(*descriptor.digest());
    for address in relay.get("a")?.as_array()? {
        status.add_or_port(address.as_str()?.parse::<SocketAddr>().ok()?);
    }
    status.build_into(consensus).ok()?;
    descriptors.push(descriptor);
    Some(())
}

/// Дорога через Tor. 🔐 Состояние — своё, а охранные узлы — приложения: они
/// переписываются из выдержки при каждом запуске.
fn tor_way(runtime: &Runtime, excerpt: &str, mut settings: TorSettings) -> Result<Way, TorError> {
    let excerpt: Value = serde_json::from_str(excerpt).map_err(|_| TorError::Config)?;
    let netdir = read_netdir(&excerpt, SystemTime::now()).ok_or(TorError::Config)?;
    let onion = settings
        .destinations
        .onion_targets()
        .into_iter()
        .next()
        .ok_or(TorError::NoDestinations)?;

    let guards = excerpt.get("guards").ok_or(TorError::Config)?.to_string();
    write_guards(&settings.state_dir, &guards).map_err(|_| TorError::Config)?;
    let descriptors = excerpt
        .get("descriptors")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|one| {
            Some((
                one.get("name")?.as_str()?.to_owned(),
                one.get("text")?.as_str()?.to_owned(),
            ))
        })
        .collect();
    tor_hsclient::set_second_circuit_after(SECOND_CIRCUIT_AFTER);
    tor_hsclient::set_desc_store(Arc::new(Carried(Mutex::new(descriptors))));

    let targets = webtunnel::Targets::from_bridge_lines(&settings.bridges)
        .allow_private(settings.allow_private_bridges);
    if let Some(tunnel) = runtime.block_on(crate::pt_listener(!targets.is_empty()))? {
        settings.transports.push(crate::Transport::Local {
            protocols: vec![webtunnel::TRANSPORT.to_owned()],
            proxy: tunnel.local_addr().map_err(|_| TorError::Runtime)?,
        });
        runtime.spawn(webtunnel::serve(tunnel, Arc::new(targets)));
    }

    let config = crate::client_config(&settings)?;
    let client = runtime.block_on(async {
        let current = tor_rtcompat::PreferredRuntime::current().map_err(|_| TorError::Runtime)?;
        TorClient::with_runtime(current.with_tcp_provider(wire::Wire::default()))
            .config(config)
            .bootstrap_behavior(BootstrapBehavior::OnDemand)
            .dirmgr_builder::<Fixed>(Arc::new(Fixed(Arc::new(netdir))))
            .create_unbootstrapped()
            .map_err(|_| TorError::Config)
    })?;
    Ok(Way::Tor(Box::new(Onion {
        client,
        address: onion,
        known: Mutex::new(None),
    })))
}

/// Кладёт охранные узлы приложения в состояние расширения — туда, где их
/// ищет Arti.
fn write_guards(state_dir: &std::path::Path, guards: &str) -> io::Result<()> {
    let dir = state_dir.join("state");
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        // Arti не примет каталог, открытый другим.
        builder.mode(0o700);
    }
    builder.create(&dir)?;
    std::fs::write(dir.join("guards.json"), guards)
}

/// Адрес прокси человека — сам телефон (Orbot и подобные)?
#[must_use]
pub fn is_loopback(host: &str) -> bool {
    host.parse::<IpAddr>()
        .map_or(host.eq_ignore_ascii_case("localhost"), |ip| {
            ip.is_loopback()
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("рантайм")
            .block_on(future)
    }

    fn answer(raw: &[u8]) -> io::Result<Answer> {
        let mut raw = raw;
        block(read_answer(&mut raw))
    }

    #[test]
    fn an_answer_with_a_length_is_read_without_waiting_for_the_end() {
        let got = answer(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n{}tail".as_ref());
        assert_eq!(
            got.expect("ответ"),
            Answer {
                status: 200,
                body: b"{}".to_vec()
            }
        );
    }

    #[test]
    fn a_chunked_answer_is_joined() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2;x=1\r\nde\r\n0\r\n\r\n";
        assert_eq!(answer(raw).expect("ответ").body, b"abcde");
    }

    #[test]
    fn a_torn_answer_is_an_error() {
        assert!(answer(b"HTTP/1.1 200 OK\r\ncontent-length: 9\r\n\r\n{}").is_err());
        assert!(answer(b"HTTP/1.1 200 OK\r\ncont").is_err());
        assert!(answer(b"SSH-2.0-x\r\n\r\n").is_err());
        let torn = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nabc";
        assert!(answer(torn).is_err());
    }

    #[test]
    fn a_line_break_does_not_get_into_the_request() {
        let headers = |value: &str| vec![("x-a".to_owned(), value.to_owned())];
        assert!(request_bytes("h", "/v1", &headers("1\r\nx-b: 2"), b"").is_err());
        assert!(request_bytes("h", "/v1 HTTP/1.1\r\n", &[], b"").is_err());
        let request = request_bytes("h", "/v1", &headers("1"), b"{}").expect("запрос");
        let text = String::from_utf8(request).expect("текст");
        assert!(text.starts_with("POST /v1 HTTP/1.1\r\nHost: h\r\n"));
        assert!(text.contains("\r\nContent-Length: 2\r\nx-a: 1\r\n\r\n{}"));
    }

    fn relay(number: u8, guard: bool) -> Value {
        serde_json::json!({
            "e": Ed25519Identity::from([number; 32]).to_string(),
            "r": crate::hex(&[number; 20]),
            "n": crate::hex(&[number; 32]),
            "a": [format!("10.{number}.0.1:9001")],
            "p": "HSRend=2 Relay=2-4",
            "g": guard,
            "h": false,
        })
    }

    /// Сейчас — 2027-01-15, ровно 500 000 часов от начала Unix.
    const NOW: u64 = 1_800_000_000;

    fn now() -> SystemTime {
        UNIX_EPOCH
            .checked_add(Duration::from_hours(500_000))
            .expect("время")
    }

    fn book(after: u64) -> Value {
        let relays: Vec<Value> = (1..=30).map(|number| relay(number, number <= 5)).collect();
        serde_json::json!({
            "v": excerpt::VERSION, "after": after,
            "fresh": after.saturating_add(3_600), "until": after.saturating_add(10_800),
            "relays": relays, "guards": {}, "descriptors": [],
        })
    }

    #[test]
    fn an_excerpt_becomes_a_directory_and_a_bad_relay_is_skipped() {
        let mut excerpt = book(NOW - 86_400);
        excerpt["relays"]
            .as_array_mut()
            .expect("узлы")
            .push(serde_json::json!({ "e": "мусор" }));
        let netdir = read_netdir(&excerpt, now()).expect("каталог");
        assert_eq!(netdir.relays().count(), 30);
        let guards = netdir
            .relays()
            .filter(|relay| relay.low_level_details().is_suitable_as_guard())
            .count();
        assert_eq!(guards, 5);
    }

    #[test]
    fn an_old_or_foreign_excerpt_is_refused() {
        assert!(read_netdir(&book(NOW - 8 * 86_400), now()).is_none());
        let mut foreign = book(NOW);
        foreign["v"] = serde_json::json!(excerpt::VERSION + 1);
        assert!(read_netdir(&foreign, now()).is_none());
        assert!(read_netdir(&serde_json::json!({}), now()).is_none());
    }

    #[test]
    fn a_proxy_on_the_phone_itself_is_recognised() {
        for host in ["127.0.0.1", "::1", "localhost"] {
            assert!(is_loopback(host));
        }
        assert!(!is_loopback("10.0.0.1"));
    }
}

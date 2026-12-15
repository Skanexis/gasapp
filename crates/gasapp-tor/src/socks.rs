// SPDX-License-Identifier: Apache-2.0

//! Серверная половина SOCKS5 (RFC 1928) — ровно столько, сколько нужно
//! платформенному транспорту.
//!
//! # Что принимается
//!
//! * Способ аутентификации — только «без аутентификации» (0x00):
//!   слушатель доступен лишь на 127.0.0.1, а назначение ограничено
//!   списком (см. [`Allowlist`]).
//! * Команда — только CONNECT. BIND и UDP ASSOCIATE отвергаются.
//! * Адрес — имя хоста, IPv4 или IPv6. 🔐 Имя хоста передаётся в Tor
//!   неразрешённым: DNS выполняет выходной узел, а не устройство.
//!
//! Всё прочее — отказ с кодом RFC 1928 и закрытие соединения.

use std::net::{Ipv4Addr, Ipv6Addr};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Версия протокола SOCKS.
const VERSION: u8 = 5;

/// Способ «без аутентификации».
const METHOD_NONE: u8 = 0x00;

/// Способ «логин и пароль» (RFC 1929).
const METHOD_USERNAME: u8 = 0x02;

/// «Ни один предложенный способ не подходит».
const METHOD_UNACCEPTABLE: u8 = 0xFF;

/// Версия подпротокола «логин и пароль».
const AUTH_VERSION: u8 = 0x01;

/// Учётные данные моста: случайные на каждый запуск.
///
/// 🔐 Мост слушает на 127.0.0.1, а этот адрес доступен любому приложению
/// устройства. Без пароля чужое приложение могло бы ходить через наш Tor
/// (пусть и только к серверу GasApp) и занимать слоты моста, отрезая
/// мессенджер от сети. Пароль знает только наш процесс.
#[derive(Clone)]
pub struct Credentials {
    username: Vec<u8>,
    password: Vec<u8>,
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Credentials(..)")
    }
}

impl Credentials {
    /// Учётные данные из логина и пароля (ASCII, не длиннее 255).
    #[must_use]
    pub fn new(username: &str, password: &str) -> Self {
        Self {
            username: username.as_bytes().to_vec(),
            password: password.as_bytes().to_vec(),
        }
    }

    /// Совпадают ли предъявленные — сравнение без раннего выхода.
    fn matches(&self, username: &[u8], password: &[u8]) -> bool {
        let same = |a: &[u8], b: &[u8]| {
            a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
        };

        // Оба сравнения — всегда, чтобы время не выдавало, какое не сошлось.
        let user = same(&self.username, username);
        let pass = same(&self.password, password);

        user & pass
    }
}

/// Команда CONNECT.
const COMMAND_CONNECT: u8 = 0x01;

/// Тип адреса: IPv4.
const ATYP_IPV4: u8 = 0x01;
/// Тип адреса: имя хоста.
const ATYP_DOMAIN: u8 = 0x03;
/// Тип адреса: IPv6.
const ATYP_IPV6: u8 = 0x04;

/// Коды ответа (RFC 1928, §6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum Reply {
    /// Соединение установлено.
    Succeeded = 0x00,
    /// Назначение запрещено правилами.
    NotAllowed = 0x02,
    /// Узел недоступен.
    HostUnreachable = 0x04,
    /// Команда не поддерживается.
    CommandNotSupported = 0x07,
    /// Тип адреса не поддерживается.
    AddressNotSupported = 0x08,
}

/// Назначение, запрошенное клиентом.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Target {
    /// Имя хоста или IP-адрес в текстовом виде.
    pub host: String,
    /// Порт.
    pub port: u16,
    /// TLS до назначения ведёт мост ([`Allowlist::with_tls_front`]):
    /// клиент говорит с мостом открытым HTTP.
    pub tls: bool,
    /// Номер группы изоляции: соединения одной группы идут одной
    /// цепочкой Tor (см. `Connector`). `0` — без группы, то есть своя
    /// цепочка на каждое соединение, как было всегда.
    ///
    /// Группу несёт имя хоста (`g7.api.gasapp.invalid`): так платформа
    /// сама держит отдельный пул соединений на группу — пулы HTTP
    /// ведутся по имени хоста, — и переиспользует открытое соединение
    /// внутри группы, не открывая нового потока через Tor.
    pub group: u32,
}

/// Почему рукопожатие не состоялось.
#[derive(Debug, thiserror::Error)]
pub(crate) enum HandshakeError {
    /// Сбой чтения или записи.
    #[error("socks i/o")]
    Io(#[from] std::io::Error),
    /// Клиент говорит не на SOCKS5 либо нарушил формат.
    #[error("socks protocol")]
    Protocol,
    /// Запрос отвергнут; ответ клиенту уже отправлен.
    #[error("socks request refused")]
    Refused,
}

/// Назначения, к которым мост пропускает.
///
/// 🔐 Мост слушает на 127.0.0.1, а локальный адрес на Android общий для
/// всех приложений устройства. Без списка любое приложение могло бы
/// ходить в Tor через GasApp — и, хуже, пользоваться нашим бутстрапом
/// как своим. Со списком чужое приложение достигает только сервера
/// GasApp, куда ему и так можно без нас.
///
/// # Onion-адрес сервера
///
/// Назначению можно сопоставить onion-сервис ([`Allowlist::via_onion`]):
/// платформа по-прежнему соединяется с `домен:порт` — её TLS, SNI
/// и пиннинг не меняются, — а мост ведёт это соединение на `.onion`.
/// Выходной узел Tor тогда не участвует вовсе, и сервер достижим без
/// публичного адреса. 🔐 Сопоставление задаёт сборка приложения, а не
/// сервер: подменить onion-адрес сервер не может.
///
/// Так же сопоставляются сайты мини-приложений во входе для сайтов
/// ([`Allowlist::web`]): магазин GAS открывается через onion-сервис —
/// четыре узла вместо шести и без выходного узла, который видел бы,
/// на какой домен идёт TLS. Страница и её TLS не меняются: платформа
/// по-прежнему говорит с `shop.gasapp.eu` и проверяет его сертификат.
#[derive(Debug, Clone)]
pub struct Allowlist {
    entries: Vec<(String, u16)>,
    /// Куда на самом деле ведёт каждое назначение: `(хост, порт)` →
    /// onion-адрес и порт.
    onion: Vec<((String, u16), (String, u16))>,
    /// Вход для сайтов мини-приложений ([`Allowlist::web`]).
    web: bool,
    /// Адреса, на которых TLS до назначения ведёт мост: адрес → назначение
    /// из списка ([`Allowlist::with_tls_front`]).
    fronts: Vec<((String, u16), (String, u16))>,
}

impl Allowlist {
    /// Список из пар «хост, порт». Хосты сравниваются без учёта регистра.
    #[must_use]
    pub fn new<I, S>(entries: I) -> Self
    where
        I: IntoIterator<Item = (S, u16)>,
        S: AsRef<str>,
    {
        Self {
            entries: entries
                .into_iter()
                .map(|(host, port)| (normalize(host.as_ref()), port))
                .collect(),
            onion: Vec::new(),
            web: false,
            fronts: Vec::new(),
        }
    }

    /// Вход для сайтов мини-приложений: любой публичный адрес, но только
    /// порт 443 (HTTPS).
    ///
    /// 🔐 Не пускает к адресам самого устройства и локальной сети
    /// (`localhost`, `127.0.0.0/8`, `10/8`, `192.168/16`, `fe80::/10` и
    /// подобные): страница не должна достучаться через Tor-мост до
    /// служб на телефоне или в домашней сети. Выходной узел Tor и так их
    /// не видит, но правило — здесь, а не на доверии к нему.
    #[must_use]
    pub fn web() -> Self {
        Self {
            entries: Vec::new(),
            onion: Vec::new(),
            web: true,
            fronts: Vec::new(),
        }
    }

    /// Ведёт назначение `host:port` на onion-сервис `onion:onion_port`.
    ///
    /// # Errors
    ///
    /// [`OnionError`] — назначения нет в списке либо адрес не onion v3
    /// (56 знаков base32 и `.onion`): опечатка в адресе увела бы всё
    /// соединение в никуда, и лучше узнать об этом при запуске.
    pub fn via_onion(
        mut self,
        host: &str,
        port: u16,
        onion: &str,
        onion_port: u16,
    ) -> Result<Self, OnionError> {
        let from = (normalize(host), port);
        // У входа для сайтов списка назначений нет (пускает на любой
        // публичный адрес): сопоставление проверяется по тем же
        // правилам, какими он пускает (`Allowlist::web`).
        if self.web {
            if port != 443 || !is_public_host(&from.0) {
                return Err(OnionError::UnknownDestination);
            }
        } else if !self.entries.contains(&from) {
            return Err(OnionError::UnknownDestination);
        }

        let onion = normalize(onion);
        if !is_onion_v3(&onion) || onion_port == 0 {
            return Err(OnionError::BadAddress);
        }

        self.onion.retain(|(key, _)| *key != from);
        self.onion.push((from, (onion, onion_port)));

        Ok(self)
    }

    /// Адрес `front:front_port`, соединение с которым мост ведёт к
    /// назначению `host:port` **со своим TLS** (`front.rs`): клиент говорит
    /// с мостом открытым HTTP, и TLS можно начать заранее.
    ///
    /// # Errors
    ///
    /// [`OnionError::UnknownDestination`] — назначения нет в списке.
    pub fn with_tls_front(
        mut self,
        front: &str,
        front_port: u16,
        host: &str,
        port: u16,
    ) -> Result<Self, OnionError> {
        let to = (normalize(host), port);
        if !self.entries.contains(&to) {
            return Err(OnionError::UnknownDestination);
        }
        let from = (normalize(front), front_port);
        self.fronts.retain(|(key, _)| *key != from);
        self.fronts.push((from, to));
        Ok(self)
    }

    /// Onion-сервисы, на которые ведут назначения, — для прогрева.
    pub(crate) fn onion_targets(&self) -> Vec<(String, u16)> {
        self.onion.iter().map(|(_, to)| to.clone()).collect()
    }

    /// Ведёт ли хоть одно назначение на onion-сервис.
    #[must_use]
    pub fn uses_onion(&self) -> bool {
        !self.onion.is_empty()
    }

    /// Пуст ли список: такой мост никого никуда не пустит.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty() && !self.web
    }

    /// Порты назначений — для заранее построенных цепочек.
    #[must_use]
    pub fn ports(&self) -> Vec<u16> {
        let mut ports: Vec<u16> = self.entries.iter().map(|(_, port)| *port).collect();
        ports.sort_unstable();
        ports.dedup();
        ports
    }

    /// Разрешено ли назначение.
    #[cfg(test)]
    pub(crate) fn permits(&self, target: &Target) -> bool {
        self.route(target).is_some()
    }

    /// Куда на самом деле соединяться; `None` — назначение не разрешено.
    pub(crate) fn route(&self, target: &Target) -> Option<Target> {
        if self.web {
            if target.port != 443 || !is_public_host(&target.host) {
                return None;
            }
            // Сайт с onion-адресом из сборки — туда, без выходного узла.
            let key = (normalize(&target.host), target.port);
            return Some(
                self.onion
                    .iter()
                    .find(|(from, _)| *from == key)
                    .map_or_else(
                        || target.clone(),
                        |(_, (onion, port))| Target {
                            host: onion.clone(),
                            port: *port,
                            tls: target.tls,
                            group: target.group,
                        },
                    ),
            );
        }

        let mut key = (normalize(&target.host), target.port);
        let mut tls = false;
        let mut group = 0;
        if let Some((_, to)) = self.fronts.iter().find(|(from, _)| *from == key) {
            key = to.clone();
            tls = true;
        } else if let Some((number, tail)) = split_group(&key.0) {
            // Имя с номером группы ведёт к тому же назначению. Сначала
            // проверяется имя целиком (выше): имя-фронт никогда не
            // примут за группу, даже начинайся оно с `g` и цифр.
            let probe = (normalize(tail), key.1);
            if let Some((_, to)) = self.fronts.iter().find(|(from, _)| *from == probe) {
                key = to.clone();
                tls = true;
                group = number;
            }
        }

        if !self.entries.contains(&key) {
            return None;
        }

        let routed = self
            .onion
            .iter()
            .find(|(from, _)| *from == key)
            .map_or_else(
                || Target {
                    host: key.0.clone(),
                    port: key.1,
                    tls,
                    group,
                },
                |(_, (onion, port))| Target {
                    host: onion.clone(),
                    port: *port,
                    tls,
                    group,
                },
            );

        Some(routed)
    }
}

/// Разбирает имя с номером группы: `g7.api.gasapp.invalid` → `(7,
/// "api.gasapp.invalid")`. `None` — номера нет.
///
/// 🔐 Номер — только для моста: он выбирает цепочку Tor и наружу не
/// уходит. В запросе его нет, в TLS до сервера идёт настоящее имя
/// сервера ([`Allowlist::with_tls_front`]).
fn split_group(host: &str) -> Option<(u32, &str)> {
    let (digits, tail) = host.strip_prefix('g')?.split_once('.')?;
    if digits.is_empty() || tail.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    // Номер не длиннее десяти знаков: иначе это не наш номер.
    if digits.len() > 10 {
        return None;
    }
    let number = digits.parse::<u32>().ok()?;
    (number != 0).then_some((number, tail))
}

/// Публичный ли адрес для входа сайтов ([`Allowlist::web`]): имя из
/// печатных знаков DNS либо публичный IP. Адреса устройства, локальной
/// сети, служебные — нет.
fn is_public_host(host: &str) -> bool {
    let host = normalize(host);
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(v4) => {
                !(v4.is_loopback()
                    || v4.is_private()
                    || v4.is_link_local()
                    || v4.is_unspecified()
                    || v4.is_multicast()
                    || v4.is_broadcast()
                    || v4.is_documentation()
                    // 100.64.0.0/10 — общий адрес оператора (CGNAT).
                    || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xC0) == 64))
            }
            std::net::IpAddr::V6(v6) => {
                let first = v6.segments()[0];
                !(v6.is_loopback()
                    || v6.is_unspecified()
                    || v6.is_multicast()
                    // fc00::/7 — локальные, fe80::/10 — канальные.
                    || (first & 0xFE00) == 0xFC00
                    || (first & 0xFFC0) == 0xFE80
                    || v6.to_ipv4_mapped().is_some())
            }
        };
    }
    let mut labels = host.rsplit('.');
    let (last, previous) = (
        labels.next().unwrap_or_default(),
        labels.next().unwrap_or_default(),
    );
    let local = matches!(last, "localhost" | "local" | "internal")
        || (last == "arpa" && previous == "home");
    !local
        && host.contains('.')
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// Почему onion-сопоставление не принято.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum OnionError {
    /// Сопоставляемого назначения нет в списке.
    #[error("onion: destination is not allowed")]
    UnknownDestination,
    /// Адрес не onion v3.
    #[error("onion: not a v3 onion address")]
    BadAddress,
}

/// Адрес onion-сервиса v3: 56 знаков base32 (a–z, 2–7) и `.onion`.
fn is_onion_v3(host: &str) -> bool {
    host.strip_suffix(".onion").is_some_and(|label| {
        label.len() == 56
            && label
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || (b'2'..=b'7').contains(&byte))
    })
}

/// Хост в сравнимом виде: нижний регистр, без завершающей точки
/// (`example.org.` и `example.org` — одно имя) и без скобок IPv6.
fn normalize(host: &str) -> String {
    host.trim_end_matches('.')
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase()
}

/// Проводит рукопожатие и возвращает назначение.
///
/// После успеха ответ клиенту ещё **не** отправлен: его отправляет
/// вызывающий через [`reply`], когда узнает, удалось ли соединиться.
///
/// # Errors
///
/// [`HandshakeError`] — сбой ввода-вывода, нарушение протокола либо
/// отказ (ответ с кодом отказа уже отправлен).
pub(crate) async fn handshake<S>(
    stream: &mut S,
    credentials: Option<&Credentials>,
) -> Result<Target, HandshakeError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // Приветствие: VER, NMETHODS, METHODS.
    let mut greeting = [0u8; 2];
    stream.read_exact(&mut greeting).await?;
    let [version, count] = greeting;

    if version != VERSION || count == 0 {
        return Err(HandshakeError::Protocol);
    }

    let mut methods = vec![0u8; usize::from(count)];
    stream.read_exact(&mut methods).await?;

    // 🔐 Пароль задан — только «логин и пароль»: без него мост
    // никого никуда не пускает.
    if let Some(credentials) = credentials {
        if !methods.contains(&METHOD_USERNAME) {
            stream.write_all(&[VERSION, METHOD_UNACCEPTABLE]).await?;

            return Err(HandshakeError::Refused);
        }

        stream.write_all(&[VERSION, METHOD_USERNAME]).await?;

        let mut header = [0u8; 2];
        stream.read_exact(&mut header).await?;
        let [auth_version, user_len] = header;
        if auth_version != AUTH_VERSION {
            return Err(HandshakeError::Protocol);
        }
        let mut username = vec![0u8; usize::from(user_len)];
        stream.read_exact(&mut username).await?;
        let mut pass_len = [0u8; 1];
        stream.read_exact(&mut pass_len).await?;
        let [pass_len] = pass_len;
        let mut password = vec![0u8; usize::from(pass_len)];
        stream.read_exact(&mut password).await?;

        if !credentials.matches(&username, &password) {
            stream.write_all(&[AUTH_VERSION, 0x01]).await?;

            return Err(HandshakeError::Refused);
        }

        stream.write_all(&[AUTH_VERSION, 0x00]).await?;
    } else {
        if !methods.contains(&METHOD_NONE) {
            stream.write_all(&[VERSION, METHOD_UNACCEPTABLE]).await?;

            return Err(HandshakeError::Refused);
        }

        stream.write_all(&[VERSION, METHOD_NONE]).await?;
    }

    // Запрос: VER, CMD, RSV, ATYP, DST.ADDR, DST.PORT.
    let mut header = [0u8; 4];
    stream.read_exact(&mut header).await?;
    let [version, command, reserved, address_type] = header;

    if version != VERSION || reserved != 0 {
        return Err(HandshakeError::Protocol);
    }

    if command != COMMAND_CONNECT {
        reply(stream, Reply::CommandNotSupported).await?;

        return Err(HandshakeError::Refused);
    }

    let host = match address_type {
        ATYP_IPV4 => {
            let mut octets = [0u8; 4];
            stream.read_exact(&mut octets).await?;
            Ipv4Addr::from(octets).to_string()
        }
        ATYP_IPV6 => {
            let mut octets = [0u8; 16];
            stream.read_exact(&mut octets).await?;
            Ipv6Addr::from(octets).to_string()
        }
        ATYP_DOMAIN => {
            let mut length = [0u8; 1];
            stream.read_exact(&mut length).await?;
            let [length] = length;

            if length == 0 {
                return Err(HandshakeError::Protocol);
            }

            let mut name = vec![0u8; usize::from(length)];
            stream.read_exact(&mut name).await?;

            // 🔐 Только печатный ASCII: имя уходит в Tor как есть,
            // и управляющим символам в нём делать нечего.
            if !name.iter().all(u8::is_ascii_graphic) {
                reply(stream, Reply::AddressNotSupported).await?;

                return Err(HandshakeError::Refused);
            }

            String::from_utf8(name).map_err(|_| HandshakeError::Protocol)?
        }
        _ => {
            reply(stream, Reply::AddressNotSupported).await?;

            return Err(HandshakeError::Refused);
        }
    };

    let mut port = [0u8; 2];
    stream.read_exact(&mut port).await?;

    Ok(Target {
        host,
        port: u16::from_be_bytes(port),
        tls: false,
        group: 0,
    })
}

/// Отправляет ответ на запрос.
///
/// Адрес привязки — всегда нулевой: настоящий адрес выходного узла
/// клиенту не нужен, и выдавать его незачем.
pub(crate) async fn reply<S>(stream: &mut S, code: Reply) -> std::io::Result<()>
where
    S: AsyncWrite + Unpin,
{
    stream
        .write_all(&[VERSION, code as u8, 0, ATYP_IPV4, 0, 0, 0, 0, 0, 0])
        .await?;
    stream.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Прогоняет рукопожатие на заданных байтах клиента.
    async fn run(client_bytes: &[u8]) -> (Result<Target, HandshakeError>, Vec<u8>) {
        let (mut client, mut server) = tokio::io::duplex(1024);
        client.write_all(client_bytes).await.expect("запись");
        // Клиент больше не пишет: оборванный запрос — конец потока,
        // а не вечное ожидание.
        client.shutdown().await.expect("закрытие записи");

        let result = handshake(&mut server, None).await;
        drop(server);

        let mut answer = Vec::new();
        client.read_to_end(&mut answer).await.expect("чтение");

        (result, answer)
    }

    fn connect_domain(host: &str, port: u16) -> Vec<u8> {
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
        bytes.extend_from_slice(&port.to_be_bytes());
        bytes
    }

    /// Обычный запрос платформы: имя хоста, неразрешённое.
    #[tokio::test]
    async fn a_domain_connect_is_parsed() {
        let (result, answer) = run(&connect_domain("gasapp.example.org", 443)).await;

        assert_eq!(
            result.expect("рукопожатие"),
            Target {
                host: "gasapp.example.org".to_owned(),
                port: 443,
                tls: false,
                group: 0,
            }
        );
        // Только выбор способа: ответ на запрос — после соединения.
        assert_eq!(answer, [5, 0]);
    }

    #[tokio::test]
    async fn ip_addresses_are_parsed() {
        let (result, _) = run(&[5, 1, 0, 5, 1, 0, 1, 10, 0, 2, 2, 0x20, 0xFB]).await;
        assert_eq!(result.expect("IPv4").host, "10.0.2.2");

        let mut v6 = vec![5, 1, 0, 5, 1, 0, 4];
        v6.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        v6.extend_from_slice(&443u16.to_be_bytes());
        let (result, _) = run(&v6).await;
        assert_eq!(result.expect("IPv6").host, "::1");
    }

    /// 🔐 Клиент, требующий пароль, получает отказ, а не молчаливое
    /// «без пароля».
    #[tokio::test]
    async fn only_no_authentication_is_offered() {
        let (result, answer) = run(&[5, 1, 2]).await;

        assert!(matches!(result, Err(HandshakeError::Refused)));
        assert_eq!(answer, [5, 0xFF]);
    }

    #[tokio::test]
    async fn bind_and_udp_are_refused() {
        for command in [2u8, 3] {
            let (result, answer) = run(&[5, 1, 0, 5, command, 0, 1, 1, 1, 1, 1, 0, 80]).await;

            assert!(matches!(result, Err(HandshakeError::Refused)));
            assert_eq!(answer, [5, 0, 5, 7, 0, 1, 0, 0, 0, 0, 0, 0]);
        }
    }

    #[tokio::test]
    async fn malformed_requests_are_rejected() {
        // SOCKS4.
        assert!(matches!(
            run(&[4, 1, 0, 80]).await.0,
            Err(HandshakeError::Protocol)
        ));
        // Ноль способов.
        assert!(matches!(
            run(&[5, 0]).await.0,
            Err(HandshakeError::Protocol)
        ));
        // Пустое имя.
        assert!(matches!(
            run(&[5, 1, 0, 5, 1, 0, 3, 0, 0, 80]).await.0,
            Err(HandshakeError::Protocol)
        ));
        // Неизвестный тип адреса.
        assert!(matches!(
            run(&[5, 1, 0, 5, 1, 0, 9]).await.0,
            Err(HandshakeError::Refused)
        ));
        // Оборванный запрос.
        assert!(matches!(
            run(&[5, 1, 0, 5, 1]).await.0,
            Err(HandshakeError::Io(_))
        ));
    }

    /// 🔐 Управляющие символы и пробелы в имени хоста не проходят.
    #[tokio::test]
    async fn host_names_must_be_printable() {
        for name in ["a b.org", "evil\n.org", "x\0y"] {
            let (result, _) = run(&connect_domain(name, 443)).await;
            assert!(matches!(result, Err(HandshakeError::Refused)), "{name:?}");
        }
    }

    /// Рукопожатие с паролем: удалось ли и что ответил мост.
    async fn attempt(credentials: &Credentials, client_bytes: Vec<u8>) -> (bool, Vec<u8>) {
        let (mut client, mut server) = tokio::io::duplex(1024);
        client.write_all(&client_bytes).await.expect("запись");
        client.shutdown().await.expect("закрытие");
        let ok = handshake(&mut server, Some(credentials)).await.is_ok();
        drop(server);
        let mut answer = Vec::new();
        client.read_to_end(&mut answer).await.expect("чтение");
        (ok, answer)
    }

    /// 🔐 С паролем мост пускает только знающего его: без пароля,
    /// с чужим паролем и с паролем другой длины — отказ.
    #[tokio::test]
    async fn a_password_protected_bridge_admits_only_its_owner() {
        let credentials = Credentials::new("owner", "s3cret");

        let with = |user: &str, pass: &str| {
            let mut bytes = vec![5, 2, 0, 2, 1];
            bytes.push(u8::try_from(user.len()).expect("длина"));
            bytes.extend_from_slice(user.as_bytes());
            bytes.push(u8::try_from(pass.len()).expect("длина"));
            bytes.extend_from_slice(pass.as_bytes());
            bytes.extend_from_slice(&[5, 1, 0, 3, 1, b'h', 0, 80]);
            bytes
        };

        let (ok, answer) = attempt(&credentials, with("owner", "s3cret")).await;
        assert!(ok, "владелец не прошёл");
        assert_eq!(answer, [5, 2, 1, 0]);

        for (user, pass) in [
            ("owner", "wrong!"),
            ("other", "s3cret"),
            ("owner", "s3cre"),
            ("", ""),
        ] {
            let (ok, answer) = attempt(&credentials, with(user, pass)).await;
            assert!(!ok, "пропущен {user}/{pass}");
            assert_eq!(answer, [5, 2, 1, 1]);
        }

        // Без предложения пароля — отказ выбором способа.
        let (ok, answer) = attempt(&credentials, vec![5, 1, 0]).await;
        assert!(!ok);
        assert_eq!(answer, [5, 0xFF]);
    }

    /// 🔐 Мост пускает только туда, куда разрешено, — вплоть до порта.
    #[test]
    fn the_allowlist_is_exact() {
        let list = Allowlist::new([("GasApp.Example.org", 443), ("2001:db8::1", 8443)]);
        let target = |host: &str, port| Target {
            host: host.to_owned(),
            port,
            tls: false,
            group: 0,
        };

        assert!(list.permits(&target("gasapp.example.org", 443)));
        assert!(list.permits(&target("GasApp.example.org.", 443)));
        assert!(list.permits(&target("2001:db8::1", 8443)));

        assert!(!list.permits(&target("gasapp.example.org", 80)));
        assert!(!list.permits(&target("evil.example.org", 443)));
        assert!(!list.permits(&target("gasapp.example.org.evil.org", 443)));
        assert!(!Allowlist::new(Vec::<(String, u16)>::new().into_iter()).permits(&target("x", 1)));
    }

    /// Onion v3 из примеров спецификации Tor: 56 знаков base32.
    const ONION: &str = "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion";

    /// Назначение сервера ведёт на его onion-сервис; прочее — как было.
    #[test]
    fn the_server_destination_leads_to_its_onion_service() {
        let target = |host: &str, port| Target {
            host: host.to_owned(),
            port,
            tls: false,
            group: 0,
        };
        let list = Allowlist::new([("gasapp.example.org", 443), ("10.0.2.2", 8443)])
            .via_onion("GasApp.Example.org", 443, ONION, 443)
            .expect("onion принят");

        assert!(list.uses_onion());
        assert_eq!(
            list.route(&target("gasapp.example.org", 443)),
            Some(target(ONION, 443))
        );
        assert_eq!(
            list.route(&target("10.0.2.2", 8443)),
            Some(target("10.0.2.2", 8443))
        );
        assert_eq!(list.route(&target("evil.example.org", 443)), None);
    }

    /// 🔐 Опечатка в onion-адресе или чужое назначение — отказ при
    /// запуске, а не соединения в никуда.
    #[test]
    fn a_bad_onion_route_is_refused() {
        let list = || Allowlist::new([("gasapp.example.org", 443)]);

        assert_eq!(
            list().via_onion("other.example.org", 443, ONION, 443).err(),
            Some(OnionError::UnknownDestination)
        );
        for bad in [
            "short.onion",
            "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscry1.onion",
            "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.com",
            "",
        ] {
            assert_eq!(
                list().via_onion("gasapp.example.org", 443, bad, 443).err(),
                Some(OnionError::BadAddress),
                "принят адрес {bad:?}"
            );
        }
        assert_eq!(
            list().via_onion("gasapp.example.org", 443, ONION, 0).err(),
            Some(OnionError::BadAddress)
        );
    }

    #[tokio::test]
    async fn replies_carry_no_real_address() {
        let (mut client, mut server) = tokio::io::duplex(64);
        reply(&mut server, Reply::NotAllowed).await.expect("ответ");
        drop(server);

        let mut answer = Vec::new();
        client.read_to_end(&mut answer).await.expect("чтение");
        assert_eq!(answer, [5, 2, 0, 1, 0, 0, 0, 0, 0, 0]);
    }

    /// Вход для сайтов: любой публичный HTTPS, но не устройство и не
    /// локальная сеть.
    /// TLS моста: адрес-фронт ведёт к onion-сервису сервера с `tls`, обычный
    /// адрес сервера — туда же без него; фронт только к назначению из списка.
    #[test]
    fn the_tls_front_leads_to_the_server_with_bridge_tls() {
        let target = |host: &str, port| Target {
            host: host.to_owned(),
            port,
            tls: false,
            group: 0,
        };
        let list = Allowlist::new([("gasapp.example.org", 443)])
            .via_onion("gasapp.example.org", 443, ONION, 443)
            .expect("onion")
            .with_tls_front("api.gasapp.invalid", 80, "GasApp.Example.org", 443)
            .expect("фронт");

        let front = list
            .route(&target("API.gasapp.invalid", 80))
            .expect("фронт разрешён");
        assert_eq!(
            (front.host.as_str(), front.port, front.tls),
            (ONION, 443, true)
        );
        let direct = list
            .route(&target("gasapp.example.org", 443))
            .expect("сервер");
        assert_eq!(
            (direct.host.as_str(), direct.port, direct.tls),
            (ONION, 443, false)
        );
        assert!(
            list.route(&target("api.gasapp.invalid", 443)).is_none(),
            "другой порт"
        );
        assert!(list.route(&target("other.gasapp.invalid", 80)).is_none());

        assert!(Allowlist::new([("gasapp.example.org", 443)])
            .with_tls_front("api.gasapp.invalid", 80, "evil.example.org", 443)
            .is_err());
    }

    /// ⚡ Сайт с onion-адресом из сборки идёт туда — без выходного
    /// узла. Остальные сайты — как были, а запреты входа для сайтов
    /// остаются в силе.
    #[test]
    fn a_site_can_be_led_to_its_onion() {
        let target = |host: &str, port| Target {
            host: host.to_owned(),
            port,
            tls: false,
            group: 0,
        };
        let sites = Allowlist::web()
            .via_onion("shop.example.org", 443, ONION, 443)
            .expect("onion сайта");

        let routed = sites
            .route(&target("Shop.Example.ORG", 443))
            .expect("магазин");
        assert_eq!((routed.host.as_str(), routed.port), (ONION, 443));

        // Чужой сайт — прежним путём, со своим адресом.
        assert_eq!(
            sites
                .route(&target("example.com", 443))
                .expect("чужой сайт")
                .host,
            "example.com"
        );
        // 🔐 Правила входа не ослабли: не 443 и не публичный — нельзя.
        assert!(sites.route(&target("shop.example.org", 8443)).is_none());
        assert!(sites.route(&target("127.0.0.1", 443)).is_none());
        // 🔐 Сопоставление — только на onion v3 и только для публичного
        // домена на 443: опечатка заметна при запуске, а не пустым экраном.
        assert!(Allowlist::web()
            .via_onion("shop.example.org", 443, "not-an-onion", 443)
            .is_err());
        assert!(Allowlist::web()
            .via_onion("localhost", 443, ONION, 443)
            .is_err());
        assert!(Allowlist::web()
            .via_onion("shop.example.org", 8443, ONION, 443)
            .is_err());
    }

    /// Номер группы в имени-фронте ведёт к тому же назначению и доезжает
    /// до моста; мусор вместо номера — не группа, а неизвестное имя.
    #[test]
    fn a_group_number_rides_in_the_front_name() {
        let target = |host: &str, port| Target {
            host: host.to_owned(),
            port,
            tls: false,
            group: 0,
        };
        let list = Allowlist::new([("gasapp.example.org", 443)])
            .via_onion("gasapp.example.org", 443, ONION, 443)
            .expect("onion")
            .with_tls_front("api.gasapp.invalid", 80, "gasapp.example.org", 443)
            .expect("фронт");

        for (host, number) in [
            ("g1.api.gasapp.invalid", 1),
            ("G7.API.gasapp.invalid", 7),
            ("g2147483649.api.gasapp.invalid", 2_147_483_649),
        ] {
            let routed = list
                .route(&target(host, 80))
                .unwrap_or_else(|| panic!("{host}"));
            assert_eq!(
                (routed.host.as_str(), routed.port, routed.tls, routed.group),
                (ONION, 443, true, number),
                "{host}"
            );
        }
        // Без номера — прежний путь, общая часть запаса.
        assert_eq!(
            list.route(&target("api.gasapp.invalid", 80))
                .expect("фронт")
                .group,
            0
        );
        for bad in [
            "g0.api.gasapp.invalid",
            "g.api.gasapp.invalid",
            "gx1.api.gasapp.invalid",
            "g99999999999.api.gasapp.invalid",
            "g1.other.gasapp.invalid",
            "g1.api.gasapp.invalid.evil.org",
        ] {
            assert!(list.route(&target(bad, 80)).is_none(), "{bad}");
        }
        // Имя-фронт целиком сильнее разбора на группу: будь оно само
        // похоже на номер, группой его не примут.
        let odd = Allowlist::new([("gasapp.example.org", 443)])
            .with_tls_front("g5.api.gasapp.invalid", 80, "gasapp.example.org", 443)
            .expect("фронт");
        assert_eq!(
            odd.route(&target("g5.api.gasapp.invalid", 80))
                .expect("фронт")
                .group,
            0
        );
    }

    #[test]
    fn the_web_entry_reaches_only_public_https() {
        let web = Allowlist::web();
        let target = |host: &str, port: u16| Target {
            host: host.to_owned(),
            port,
            tls: false,
            group: 0,
        };
        for good in [
            "example.org",
            "mini.app.example.com",
            "93.184.216.34",
            "[2606:2800::1]",
        ] {
            assert!(web.permits(&target(good, 443)), "{good}");
        }
        for bad in [
            ("example.org", 80),
            ("example.org", 8443),
            ("localhost", 443),
            ("printer.local", 443),
            ("127.0.0.1", 443),
            ("10.0.0.5", 443),
            ("192.168.1.1", 443),
            ("172.16.0.1", 443),
            ("169.254.1.1", 443),
            ("100.64.1.1", 443),
            ("[::1]", 443),
            ("[fe80::1]", 443),
            ("[fd00::1]", 443),
            ("[::ffff:127.0.0.1]", 443),
            ("bad host", 443),
            ("nodot", 443),
        ] {
            assert!(!web.permits(&target(bad.0, bad.1)), "{bad:?}");
        }
        assert!(!web.is_empty());
    }
}

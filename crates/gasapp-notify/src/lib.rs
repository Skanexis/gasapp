// SPDX-License-Identifier: Apache-2.0

//! Ядро расширения уведомлений iOS.
//!
//! # Зачем
//!
//! Приложение, смахнутое из списка, iOS не запускает: пуш показывает она
//! сама, а сказать серверу «сообщение на телефоне» некому. Собеседник видел
//! одну галочку, хотя телефон был в сети. Расширение уведомлений iOS
//! запускает и тогда: оно забирает конверты по токену, не расшифровывая, и
//! складывает в ту же копилку, что и запертое приложение (`gasapp-spool`).
//!
//! # 🔐 Чего оно не может
//!
//! * Прочесть сообщение: ключей без PIN на телефоне нет, и сюда они не
//!   передаются. Токен умеет одно — забрать шифр.
//! * Пойти в обход выбранной дороги. Выбран Tor — только Tor
//!   (`gasapp_tor::small`), выбран свой прокси — только он. Не вышло —
//!   ошибка, и вторая галочка появится, когда приложение откроют.
//! * Писать журнал или замеры.

use std::hash::{DefaultHasher, Hash as _, Hasher as _};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};

use gasapp_net::api::{NotifyFetchRequest, NotifyFetchResponse};
use gasapp_net::client::{ApiClient, HttpRequest, HttpResponse, Transport};
use gasapp_spool::Stop;
use gasapp_tor::small::{Route, SmallClient};
use gasapp_tor::{Allowlist, FrontSettings, TorSettings};
use gasapp_types::GasAppError;

uniffi::setup_scaffolding!();

/// Длина токена уведомлений.
const TOKEN_LEN: usize = 32;

/// Какой дорогой идти: та же, что выбрана в приложении.
#[derive(Debug, Clone, PartialEq, Eq, Hash, uniffi::Enum)]
pub enum WakeRoute {
    /// Напрямую.
    Direct,
    /// Через SOCKS5 человека.
    Socks5 {
        /// Адрес прокси.
        host: String,
        /// Его порт.
        port: u16,
    },
    /// Через Tor.
    Tor {
        /// Onion-адрес сервера, `адрес.onion:443`.
        onion: String,
        /// Мосты приложения; пусто — без мостов.
        bridges: Vec<String>,
        /// Выдержка из каталога Tor (`embedded_tor_excerpt` приложения).
        excerpt: String,
    },
}

/// Поручение расширению: всё, что оставило ему приложение.
#[derive(Debug, Clone, uniffi::Record)]
pub struct WakeErrand {
    /// Адрес сервера.
    pub server_host: String,
    /// Порт сервера.
    pub server_port: u16,
    /// Пины TLS (base64 SHA-256 SPKI) — из сборки.
    pub pins: Vec<String>,
    /// До какого времени пины действуют, мс Unix.
    pub pins_expire_millis: Option<i64>,
    /// Дорога.
    pub route: WakeRoute,
    /// Устройство.
    pub device_id: String,
    /// Токен уведомлений.
    pub token: Vec<u8>,
    /// Копилка — общая с приложением.
    pub spool_dir: String,
    /// Свой каталог расширения: состояние Tor.
    pub work_dir: String,
    /// Сколько ждать самое большее, мс.
    pub within_millis: u32,
}

/// Итог.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct WakeTaken {
    /// Сколько конвертов забрано сейчас.
    pub fetched: u32,
    /// Сколько всего ждёт входа.
    pub waiting: u32,
}

/// Почему не вышло. Человеку этого не показывают: уведомление появится в
/// любом случае.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error, uniffi::Error)]
pub enum WakeError {
    /// Поручение негодно: нет пинов, чужой токен, старая выдержка Tor.
    #[error("errand is not usable")]
    Errand,
    /// Дороги к серверу нет, или он отказал.
    #[error("server is not reachable")]
    Network,
    /// Копилка не пишется.
    #[error("spool is not writable")]
    Disk,
    /// Внутренний сбой.
    #[error("internal failure")]
    Internal,
}

/// Дольше простоявший клиент не берётся: iOS усыпляет процесс между пушами,
/// и соединения в нём к этому времени мертвы.
const FRESH_FOR: Duration = Duration::from_secs(45);

/// Сколько ждать прежнего клиента: он либо отвечает сразу, либо мёртв, и
/// время нужнее новому.
const REUSED_WITHIN: Duration = Duration::from_secs(5);

/// Клиент между пушами: iOS держит процесс расширения живым, и следующее
/// сообщение едет по уже построенной цепочке.
struct Kept {
    key: u64,
    client: SmallClient,
    /// Когда ответил последний раз. По часам, а не [`Instant`]: тот у
    /// спящего телефона стоит.
    used: SystemTime,
}

impl Kept {
    fn is_alive(&self) -> bool {
        self.used.elapsed().is_ok_and(|since| since < FRESH_FOR)
    }
}

static KEPT: Mutex<Option<Kept>> = Mutex::new(None);

/// Забирает конверты и складывает их в копилку. Сетевой вызов: не на главном
/// потоке. Сервер отмечает забранные дошедшими до телефона.
///
/// # Errors
///
/// [`WakeError`]; забранное до сбоя остаётся в копилке.
#[uniffi::export]
pub fn wake_fetch(errand: WakeErrand) -> Result<WakeTaken, WakeError> {
    catch_unwind(AssertUnwindSafe(|| run(&errand))).unwrap_or(Err(WakeError::Internal))
}

fn run(errand: &WakeErrand) -> Result<WakeTaken, WakeError> {
    if errand.token.len() != TOKEN_LEN {
        return Err(WakeError::Errand);
    }
    let until = Instant::now()
        .checked_add(Duration::from_millis(errand.within_millis.into()))
        .ok_or(WakeError::Errand)?;
    let key = key_of(errand);
    // Два пуша сразу: второй ждёт первого и едет по его цепочке.
    let mut kept = KEPT.lock().map_err(|_| WakeError::Internal)?;
    if let Some(old) = kept.take().filter(|old| old.key == key && old.is_alive()) {
        let soon = Instant::now().checked_add(REUSED_WITHIN).unwrap_or(until);
        if let Ok((taken, client)) = take(errand, old.client, until.min(soon)) {
            *kept = Some(Kept {
                key,
                client,
                used: SystemTime::now(),
            });
            return Ok(taken);
        }
    }
    let (taken, client) = take(errand, connect(errand)?, until)?;
    // Дорога рабочая — пригодится следующему пушу. Сломанную не храним:
    // следующий построит новую.
    *kept = Some(Kept {
        key,
        client,
        used: SystemTime::now(),
    });
    Ok(taken)
}

/// Забирает очередь этим клиентом и возвращает его живым.
fn take(
    errand: &WakeErrand,
    client: SmallClient,
    until: Instant,
) -> Result<(WakeTaken, SmallClient), WakeError> {
    let api = ApiClient::new(Small { client, until });
    let answer = gasapp_spool::fetch(
        Path::new(&errand.spool_dir),
        &errand.device_id,
        &hex(&errand.token),
        |request: &NotifyFetchRequest| -> Result<NotifyFetchResponse, GasAppError> {
            api.notify_fetch(request)
        },
    );
    match answer {
        Ok(taken) => Ok((
            WakeTaken {
                fetched: taken.fetched,
                waiting: taken.waiting,
            },
            api.into_transport().client,
        )),
        Err(Stop::Disk) => Err(WakeError::Disk),
        Err(Stop::Asked(_)) => Err(WakeError::Network),
    }
}

/// Та же ли это дорога, что в прошлый раз.
fn key_of(errand: &WakeErrand) -> u64 {
    let mut hasher = DefaultHasher::new();
    (&errand.server_host, errand.server_port).hash(&mut hasher);
    (&errand.pins, errand.pins_expire_millis).hash(&mut hasher);
    errand.route.hash(&mut hasher);
    hasher.finish()
}

fn connect(errand: &WakeErrand) -> Result<SmallClient, WakeError> {
    let front = front_of(errand).ok_or(WakeError::Errand)?;
    let route = match &errand.route {
        WakeRoute::Direct => Route::Direct,
        WakeRoute::Socks5 { host, port } => Route::Socks {
            host: host.clone(),
            port: *port,
        },
        WakeRoute::Tor {
            onion,
            bridges,
            excerpt,
        } => Route::Tor {
            excerpt: excerpt.clone(),
            settings: Box::new(
                tor_settings(errand, &front, onion, bridges).ok_or(WakeError::Errand)?,
            ),
        },
    };
    SmallClient::start(&front, route).map_err(|_| WakeError::Errand)
}

/// TLS до сервера: пинов меньше двух — отказ, без проверки ключа расширение
/// никуда не ходит.
fn front_of(errand: &WakeErrand) -> Option<FrontSettings> {
    use base64::Engine as _;
    let pins = errand
        .pins
        .iter()
        .map(|pin| {
            base64::engine::general_purpose::STANDARD
                .decode(pin.trim())
                .ok()?
                .try_into()
                .ok()
        })
        .collect::<Option<Vec<[u8; 32]>>>()?;
    if pins.len() < 2 || errand.server_host.trim().is_empty() || errand.server_port == 0 {
        return None;
    }
    Some(FrontSettings {
        server_name: errand.server_host.clone(),
        server_port: errand.server_port,
        pins,
        pins_expire: errand
            .pins_expire_millis
            .and_then(|millis| u64::try_from(millis.div_euclid(1000)).ok()),
    })
}

fn tor_settings(
    errand: &WakeErrand,
    front: &FrontSettings,
    onion: &str,
    bridges: &[String],
) -> Option<TorSettings> {
    let (host, port) = onion.trim().rsplit_once(':')?;
    let destinations = Allowlist::new([(errand.server_host.as_str(), errand.server_port)])
        .via_onion(
            &errand.server_host,
            errand.server_port,
            host,
            port.parse().ok()?,
        )
        .ok()?;
    let bridges = bridges
        .iter()
        .map(|line| gasapp_net::proxy::normalize_bridge_line(line))
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    let work = PathBuf::from(&errand.work_dir);
    Some(TorSettings {
        state_dir: work.join("state"),
        cache_dir: work.join("cache"),
        trusted_prefix: Some(work),
        destinations,
        sites: Allowlist::web(),
        bridges,
        transports: Vec::new(),
        allow_private_bridges: false,
        front: Some(front.clone()),
    })
}

/// Транспорт ядра поверх маленького клиента.
struct Small {
    client: SmallClient,
    until: Instant,
}

impl Transport for Small {
    fn execute(&self, request: &HttpRequest) -> gasapp_types::Result<HttpResponse> {
        let left = self
            .until
            .checked_duration_since(Instant::now())
            .ok_or(GasAppError::Network)?;
        let answer = self
            .client
            .post(
                &request.path,
                &request.headers,
                request.body.as_deref().unwrap_or_default().as_bytes(),
                left,
            )
            .map_err(|_| GasAppError::Network)?;
        Ok(HttpResponse {
            status: answer.status,
            body: String::from_utf8(answer.body).map_err(|_| GasAppError::Network)?,
            binary_body: Vec::new(),
        })
    }
}

/// Байты строкой hex.
fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(
        String::with_capacity(bytes.len().saturating_mul(2)),
        |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const PIN: &str = "MBTjAAasPRzKnp6gIy6c03Yf0VKluvRmF2pfpjwKHpo=";
    const ONION: &str = "wiek32zh2g2tf2sgjuat6r3s34ihfzqykqrqntmvn62jmsid3ew3vxqd.onion:443";

    fn errand(dir: &Path) -> WakeErrand {
        WakeErrand {
            server_host: "gasapp.invalid".to_owned(),
            server_port: 443,
            pins: vec![PIN.to_owned(), PIN.to_owned()],
            pins_expire_millis: None,
            route: WakeRoute::Direct,
            device_id: "00000000-0000-4000-8000-000000000001".to_owned(),
            token: vec![7; TOKEN_LEN],
            spool_dir: dir.join("spool").to_string_lossy().into_owned(),
            work_dir: dir.join("work").to_string_lossy().into_owned(),
            within_millis: 3_000,
        }
    }

    /// 🔐 Без пинов, с чужим токеном или негодной выдержкой расширение не
    /// открывает ни одного соединения.
    #[test]
    fn an_unusable_errand_goes_nowhere() {
        let dir = tempfile::tempdir().unwrap();
        let base = errand(dir.path());
        let refused = |change: &dyn Fn(&mut WakeErrand)| {
            let mut errand = base.clone();
            change(&mut errand);
            assert_eq!(wake_fetch(errand), Err(WakeError::Errand));
        };
        refused(&|errand| errand.token = vec![7; 5]);
        refused(&|errand| errand.pins = vec![PIN.to_owned()]);
        refused(&|errand| errand.pins = vec!["мусор".to_owned(), PIN.to_owned()]);
        refused(&|errand| errand.server_host = String::new());
        for excerpt in ["", "{}", "{\"v\":99}"] {
            refused(&|errand| {
                errand.route = WakeRoute::Tor {
                    onion: ONION.to_owned(),
                    bridges: Vec::new(),
                    excerpt: excerpt.to_owned(),
                };
            });
        }
        refused(&|errand| {
            errand.route = WakeRoute::Tor {
                onion: "api.gasapp.eu:443".to_owned(),
                bridges: Vec::new(),
                excerpt: "{}".to_owned(),
            };
        });
    }

    /// 🔐 Выбранный прокси не отвечает — ошибка, а не поход напрямую.
    #[test]
    fn a_dead_proxy_is_not_bypassed() {
        let dir = tempfile::tempdir().unwrap();
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = closed.local_addr().unwrap().port();
        drop(closed);
        let mut errand = errand(dir.path());
        errand.route = WakeRoute::Socks5 {
            host: "127.0.0.1".to_owned(),
            port,
        };
        assert_eq!(wake_fetch(errand), Err(WakeError::Network));
    }

    /// Через прокси уходит имя сервера, а не его адрес: разрешает прокси.
    #[test]
    fn the_proxy_is_asked_for_the_server_by_name() {
        use std::io::{Read as _, Write as _};
        let dir = tempfile::tempdir().unwrap();
        let proxy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = proxy.local_addr().unwrap().port();
        let seen = std::thread::spawn(move || {
            let (mut socket, _) = proxy.accept().unwrap();
            let mut hello = [0u8; 3];
            socket.read_exact(&mut hello).unwrap();
            socket.write_all(&[5, 0]).unwrap();
            let mut request = [0u8; 5 + 14 + 2];
            socket.read_exact(&mut request).unwrap();
            // «Соединение запрещено правилами».
            socket.write_all(&[5, 2, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
            request
        });
        let mut errand = errand(dir.path());
        errand.route = WakeRoute::Socks5 {
            host: "127.0.0.1".to_owned(),
            port,
        };
        // Клиент в процессе один: соседний тест может держать его секунды.
        errand.within_millis = 30_000;
        assert_eq!(wake_fetch(errand), Err(WakeError::Network));
        let request = seen.join().unwrap();
        assert_eq!(request[..5], [5, 1, 0, 3, 14]);
        assert_eq!(&request[5..19], b"gasapp.invalid");
        assert_eq!(request[19..], 443u16.to_be_bytes());
    }

    #[test]
    fn a_changed_route_is_a_new_client() {
        let dir = tempfile::tempdir().unwrap();
        let one = errand(dir.path());
        let mut two = one.clone();
        two.token = vec![8; TOKEN_LEN];
        assert_eq!(key_of(&one), key_of(&two), "дорога та же");
        two.route = WakeRoute::Socks5 {
            host: "127.0.0.1".to_owned(),
            port: 9050,
        };
        assert_ne!(key_of(&one), key_of(&two));
    }
}

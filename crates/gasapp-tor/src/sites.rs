// SPDX-License-Identifier: Apache-2.0

//! Onion-сайты мини-приложений из сборки (магазин GAS): быстрое открытие.
//!
//! # Почему было медленно
//!
//! Первая встреча с onion-сервисом — дескриптор, точка входа и цепочка
//! встречи — занимает 5–15 с через Tor. Вход для сайтов прогревал сервис
//! при открытии, но прогрев шёл изоляцией по умолчанию, а страницы шли
//! своей изоляцией, новой на каждое открытие окна. Arti хранит
//! состояние onion-сервиса (дескриптор, цепочки, историю точек входа)
//! отдельно для каждой изоляции (`tor-hsclient`, `state.rs`: «only
//! share state subject to isolations»). Поэтому прогрев странице ничего
//! не давал, и каждое открытие магазина строило путь заново.
//!
//! # Как теперь
//!
//! * У сайта одна изоляция: ею идут прогрев, заранее открытый поток и
//!   страницы. Закрытие окна её не сбрасывает, и повторное открытие
//!   попадает на уже готовую цепочку встречи.
//! * После подсказки (открыт чат с кнопкой мини-приложения или
//!   открывается само окно) к сайту держится один поток, открытый
//!   заранее и без данных. Первое соединение страницы начинается сразу
//!   с TLS.
//!
//! # 🔐 Что это меняет
//!
//! В пределах [`SITE_IDLE`] сайт может связать открытия окна между
//! собой по цепочке встречи. Так устроено только для сайтов, чей
//! onion-адрес задан **сборкой**, то есть для своих (магазин GAS); такой
//! сайт и так узнаёт посетителя по подписанным данным запуска
//! (`initData`). Чужие сайты по-прежнему получают свою цепочку на
//! каждое открытие окна. После простоя дольше [`SITE_IDLE`] или смены
//! сети изоляция новая.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use arti_client::IsolationToken;

/// Сколько изоляция сайта живёт без дела. Столько же Arti держит
/// цепочку встречи после последнего потока
/// (`RETAIN_CIRCUIT_AFTER_LAST_USE` в `tor-hsclient`). После этого
/// цепочки уже нет, и новая изоляция не связывает следующий визит
/// с прошлым.
pub(crate) const SITE_IDLE: Duration = Duration::from_mins(10);

/// Сколько держать заранее открытый поток (без данных). Меньше минуты:
/// столько nginx ждёт `ClientHello` (`ssl_handshake_timeout`), и поток
/// старше он мог уже закрыть.
pub(crate) const SITE_HOT_TTL: Duration = Duration::from_secs(40);

/// Сколько после подсказки держать поток к сайту открытым (каждые
/// [`SITE_HOT_TTL`] он заменяется свежим).
pub(crate) const SITE_HOT_FOR: Duration = Duration::from_mins(2);

/// Сайт: onion-адрес и порт.
pub(crate) type Key = (String, u16);

/// Onion-сайты из сборки: изоляция и заранее открытый поток каждого.
pub(crate) struct Sites<S> {
    sites: Mutex<HashMap<Key, Site<S>>>,
}

struct Site<S> {
    /// Изоляция сайта: ею идут прогрев, открытый поток и страницы.
    token: IsolationToken,
    /// Когда изоляцией пользовались последний раз.
    used: Instant,
    /// Поток, открытый заранее, и когда он открыт.
    hot: Option<(S, Instant)>,
    /// До какого времени держать поток открытым; `None` — подсказки нет.
    armed_until: Option<Instant>,
    /// Работает ли задача, которая держит поток.
    running: bool,
    /// Поколение изоляции: поток, открытый прежним, не берётся.
    epoch: u64,
}

/// Что делать задаче, которая держит поток ([`Sites::step`]).
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Step {
    /// Подсказки больше нет — задача завершается.
    Stop,
    /// Поток свежий: проверить снова через столько.
    Wait(Duration),
    /// Открыть поток этой изоляцией; поколение вернуть в [`Sites::opened`].
    Open(IsolationToken, u64),
}

impl<S> Site<S> {
    /// Простой дольше [`SITE_IDLE`]: изоляция новая, поток — прочь.
    fn refresh(&mut self, now: Instant) {
        if now.saturating_duration_since(self.used) >= SITE_IDLE {
            self.renew();
        }
    }

    fn renew(&mut self) {
        self.token = IsolationToken::new();
        self.hot = None;
        self.epoch = self.epoch.wrapping_add(1);
    }
}

impl<S: tokio::io::AsyncRead + Unpin> Sites<S> {
    /// Сайты — onion-адреса, на которые сборка ведёт вход для сайтов.
    pub(crate) fn new(targets: impl IntoIterator<Item = Key>, now: Instant) -> Self {
        let sites = targets
            .into_iter()
            .map(|key| {
                (
                    key,
                    Site {
                        token: IsolationToken::new(),
                        used: now,
                        hot: None,
                        armed_until: None,
                        running: false,
                        epoch: 0,
                    },
                )
            })
            .collect();
        Self {
            sites: Mutex::new(sites),
        }
    }

    /// Изоляция сайта для соединения страницы; `None` — сайт не из сборки.
    pub(crate) fn token(&self, key: &Key, now: Instant) -> Option<IsolationToken> {
        let mut sites = self.sites.lock().ok()?;
        let site = sites.get_mut(key)?;
        site.refresh(now);
        site.used = now;
        Some(site.token)
    }

    /// Заранее открытый поток, если он ещё годен. Окно получило поток,
    /// поэтому подсказка снимается: следующее соединение той же страницы
    /// откроется на уже готовой цепочке.
    pub(crate) fn take_hot(&self, key: &Key, now: Instant) -> Option<S> {
        let mut sites = self.sites.lock().ok()?;
        let site = sites.get_mut(key)?;
        site.refresh(now);
        let (mut stream, at) = site.hot.take()?;
        site.armed_until = None;
        if now.saturating_duration_since(at) >= SITE_HOT_TTL || !quiet(&mut stream) {
            return None;
        }
        site.used = now;
        Some(stream)
    }

    /// Подсказка: скоро откроют. Поток к каждому сайту держится открытым
    /// [`SITE_HOT_FOR`] (повторная подсказка продлевает срок). Возвращает
    /// сайты, для которых задачу, держащую поток, надо запустить.
    pub(crate) fn arm(&self, now: Instant) -> Vec<Key> {
        let Some(until) = now.checked_add(SITE_HOT_FOR) else {
            return Vec::new();
        };
        let Ok(mut sites) = self.sites.lock() else {
            return Vec::new();
        };
        let mut start = Vec::new();
        for (key, site) in sites.iter_mut() {
            site.armed_until = Some(site.armed_until.map_or(until, |at| at.max(until)));
            if !site.running {
                site.running = true;
                start.push(key.clone());
            }
        }
        start
    }

    /// Следующий шаг задачи, которая держит поток к сайту.
    pub(crate) fn step(&self, key: &Key, now: Instant) -> Step {
        let Ok(mut sites) = self.sites.lock() else {
            return Step::Stop;
        };
        let Some(site) = sites.get_mut(key) else {
            return Step::Stop;
        };
        if site.armed_until.is_none_or(|until| now >= until) {
            site.armed_until = None;
            site.running = false;
            return Step::Stop;
        }
        site.refresh(now);
        if let Some((_, at)) = &site.hot {
            let age = now.saturating_duration_since(*at);
            if age < SITE_HOT_TTL {
                return Step::Wait(SITE_HOT_TTL.saturating_sub(age));
            }
            site.hot = None;
        }
        site.used = now;
        Step::Open(site.token, site.epoch)
    }

    /// Поток открыт. Он кладётся, только если подсказка ещё в силе и
    /// изоляция с тех пор не сменилась (смена сети, простой).
    pub(crate) fn opened(&self, key: &Key, epoch: u64, stream: S, now: Instant) {
        if let Ok(mut sites) = self.sites.lock() {
            if let Some(site) = sites.get_mut(key) {
                if site.epoch == epoch && site.armed_until.is_some() {
                    site.hot = Some((stream, now));
                }
            }
        }
    }

    /// Сменилась сеть: цепочки и потоки шли через прежнюю и мертвы.
    /// Изоляция новая, поток закрывается; задача, если подсказка в силе,
    /// откроет новый.
    pub(crate) fn reset(&self) {
        if let Ok(mut sites) = self.sites.lock() {
            for site in sites.values_mut() {
                site.renew();
            }
        }
    }

    /// 🔋 Приложение свёрнуто: потоки закрываются, подсказки снимаются.
    /// Изоляция остаётся: вернулись быстро — цепочка ещё готова.
    pub(crate) fn cool(&self) {
        if let Ok(mut sites) = self.sites.lock() {
            for site in sites.values_mut() {
                site.hot = None;
                site.armed_until = None;
            }
        }
    }
}

/// Молчит ли поток. Сервер ничего не шлёт до `ClientHello`, поэтому
/// готовое чтение означает закрытие (0 байт) либо сбой.
fn quiet<S: tokio::io::AsyncRead + Unpin>(stream: &mut S) -> bool {
    use futures::FutureExt as _;
    use tokio::io::AsyncReadExt as _;
    let mut probe = [0_u8; 1];
    stream.read(&mut probe).now_or_never().is_none()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Поток, который молчит, пока жив собеседник.
    fn pair() -> (tokio::io::DuplexStream, tokio::io::DuplexStream) {
        tokio::io::duplex(64)
    }

    fn key() -> Key {
        ("a".repeat(56) + ".onion", 443)
    }

    fn sites(now: Instant) -> Sites<tokio::io::DuplexStream> {
        Sites::new([key()], now)
    }

    #[test]
    fn a_site_outside_the_build_gets_nothing() {
        let now = Instant::now();
        let sites = sites(now);
        let other = ("b".repeat(56) + ".onion", 443);
        assert_eq!(sites.token(&other, now), None);
        assert!(sites.take_hot(&other, now).is_none());
    }

    #[test]
    fn warm_up_and_pages_share_one_isolation_across_windows() {
        let now = Instant::now();
        let sites = sites(now);
        assert_eq!(sites.arm(now), vec![key()]);
        let Step::Open(warm, _) = sites.step(&key(), now) else {
            panic!("прогрев должен открыть поток");
        };
        // Окно открыли через минуту, закрыли и открыли снова.
        let later = now + Duration::from_mins(1);
        assert_eq!(sites.token(&key(), later), Some(warm));
        assert_eq!(
            sites.token(&key(), later + Duration::from_mins(5)),
            Some(warm)
        );
    }

    #[test]
    fn a_long_idle_or_a_network_change_gives_a_new_isolation() {
        let now = Instant::now();
        let sites = sites(now);
        let first = sites.token(&key(), now);
        let idle = sites.token(&key(), now + SITE_IDLE);
        assert_ne!(first, idle);
        sites.reset();
        assert_ne!(sites.token(&key(), now + SITE_IDLE), idle);
    }

    #[test]
    fn the_hot_stream_is_taken_once_and_the_hint_ends() {
        let now = Instant::now();
        let sites = sites(now);
        sites.arm(now);
        let Step::Open(_, epoch) = sites.step(&key(), now) else {
            panic!("должен открыть поток");
        };
        let (stream, _peer) = pair();
        sites.opened(&key(), epoch, stream, now);
        assert_eq!(sites.step(&key(), now), Step::Wait(SITE_HOT_TTL));

        assert!(sites
            .take_hot(&key(), now + Duration::from_secs(5))
            .is_some());
        assert!(sites
            .take_hot(&key(), now + Duration::from_secs(5))
            .is_none());
        // Окно получило поток — задача не открывает новый.
        assert_eq!(sites.step(&key(), now + Duration::from_secs(5)), Step::Stop);
    }

    #[test]
    fn a_stale_or_closed_stream_is_not_taken() {
        let now = Instant::now();
        let sites = sites(now);
        sites.arm(now);
        let Step::Open(_, epoch) = sites.step(&key(), now) else {
            panic!("должен открыть поток");
        };
        let (stream, _peer) = pair();
        sites.opened(&key(), epoch, stream, now);
        assert!(sites.take_hot(&key(), now + SITE_HOT_TTL).is_none());

        sites.arm(now);
        let Step::Open(_, epoch) = sites.step(&key(), now) else {
            panic!("должен открыть поток");
        };
        let (stream, peer) = pair();
        sites.opened(&key(), epoch, stream, now);
        drop(peer);
        assert!(sites.take_hot(&key(), now).is_none());
    }

    #[test]
    fn the_stream_is_renewed_while_the_hint_lasts_and_dropped_after() {
        let now = Instant::now();
        let sites = sites(now);
        sites.arm(now);
        let Step::Open(_, epoch) = sites.step(&key(), now) else {
            panic!("должен открыть поток");
        };
        let (stream, _peer) = pair();
        sites.opened(&key(), epoch, stream, now);
        assert!(matches!(
            sites.step(&key(), now + SITE_HOT_TTL),
            Step::Open(..)
        ));
        assert_eq!(sites.step(&key(), now + SITE_HOT_FOR), Step::Stop);
        // Задача завершилась — следующая подсказка запустит новую.
        assert_eq!(sites.arm(now + SITE_HOT_FOR), vec![key()]);
    }

    #[test]
    fn a_stream_opened_before_a_network_change_is_dropped() {
        let now = Instant::now();
        let sites = sites(now);
        sites.arm(now);
        let Step::Open(_, epoch) = sites.step(&key(), now) else {
            panic!("должен открыть поток");
        };
        sites.reset();
        let (stream, _peer) = pair();
        sites.opened(&key(), epoch, stream, now);
        assert!(sites.take_hot(&key(), now).is_none());
    }

    #[test]
    fn going_to_background_closes_the_stream_and_keeps_the_isolation() {
        let now = Instant::now();
        let sites = sites(now);
        sites.arm(now);
        let Step::Open(token, epoch) = sites.step(&key(), now) else {
            panic!("должен открыть поток");
        };
        let (stream, _peer) = pair();
        sites.opened(&key(), epoch, stream, now);
        sites.cool();
        assert!(sites.take_hot(&key(), now).is_none());
        assert_eq!(sites.step(&key(), now), Step::Stop);
        assert_eq!(sites.token(&key(), now), Some(token));
    }

    #[test]
    fn a_repeated_hint_extends_and_does_not_start_a_second_task() {
        let now = Instant::now();
        let sites = sites(now);
        assert_eq!(sites.arm(now).len(), 1);
        assert!(sites.arm(now + Duration::from_mins(1)).is_empty());
        assert!(matches!(
            sites.step(&key(), now + SITE_HOT_FOR),
            Step::Open(..)
        ));
    }
}

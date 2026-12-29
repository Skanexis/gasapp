// SPDX-License-Identifier: Apache-2.0

//! Общая цепочка подписанных запросов (порт без изоляции) и поток,
//! открытый ею заранее.
//!
//! # Почему было медленно
//!
//! Подписанные запросы — прежде всего приём новых сообщений — идут одной
//! общей цепочкой. Она сменная: смена сети, зависший поток, фон дольше
//! двух минут — и следующий запрос идёт новой изоляцией. А Arti хранит
//! состояние onion-сервиса отдельно для каждой изоляции (`sites.rs`):
//! первый приём после возврата в приложение строил цепочку встречи с нуля
//! (секунды через Tor), открывал поток, проходил рукопожатие TLS моста — и
//! только потом спрашивал сервер. Человек всё это время смотрел на старый
//! список чатов. То же — каждое новое соединение платформы рядом с долгим
//! опросом: поток и TLS, два круга через Tor до запроса.
//!
//! # Как теперь
//!
//! Пока приложение на экране, общей цепочкой держится один поток, открытый
//! заранее (с TLS моста) и без данных. Его берёт первое соединение порта;
//! забрали, цепочка сменилась или поток устарел — открывается новый.
//! Возврат в приложение и смена сети открывают его сразу, ещё пока
//! человек вводит PIN, и первый приём после входа начинается с запроса.
//! Свернули приложение — поток закрывается и не открывается, пока не
//! вернут.
//!
//! Возврату и смене сети одного мало: разом уходят приём очереди, сокет
//! уведомлений и ожидание на узле — каждому своё соединение. 🔴 С одним
//! потоком готовый доставался первому, а остальные открывали свой с нуля: в
//! замерах 2026-12-29 — 4 готовых на 22 построенных, по две секунды каждый.
//! Поэтому на эти минуты открывается ещё [`BURST`]; забранные, они не
//! возобновляются. Открываются все сразу: цепочка у них одна, и строится она
//! один раз, а поток и TLS — каждому свой круг.
//!
//! # 🔐 Что это меняет
//!
//! Для связывания — ничего: поток идёт той же общей цепочкой, что и
//! подписанные запросы, которые сервер и так относит к устройству.
//! Сервер видит пустое соединение, закрытое без запроса, и только пока
//! приложение на экране, — это он узнаёт и по приёму, который идёт сразу
//! при возврате.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use arti_client::IsolationToken;
use tokio::sync::Notify;

/// Назначение потока: адрес и порт.
pub(crate) type Target = (String, u16);

/// Как часто проверять открытый поток, не закрыл ли его сервер: закрытый
/// заменяется сразу, а не тогда, когда его попробует взять запрос.
pub(crate) const SHARED_CHECK: Duration = Duration::from_secs(5);

/// Сколько потоков сверх одного открыть к возврату в приложение.
const BURST: usize = 2;

/// Общая цепочка и потоки, открытые ею заранее.
pub(crate) struct Shared<S> {
    state: Mutex<State<S>>,
    /// Пора открыть поток: забрали, цепочка сменилась, вернули на экран.
    wake: Notify,
}

struct State<S> {
    /// Изоляция общей цепочки; `None` — новая при первом запросе.
    token: Option<IsolationToken>,
    /// Потоки, открытые заранее; старые первыми.
    hot: Vec<Opened<S>>,
    /// Сколько ещё держать сверх одного ([`BURST`]).
    extra: usize,
    /// Сколько открывается сейчас — этой же цепочкой.
    opening: usize,
    /// Приложение свёрнуто: потока не держать.
    background: bool,
    /// Поколение цепочки: поток, открытый прежней, не кладётся.
    epoch: u64,
}

/// Открытый заранее поток, ещё без данных.
struct Opened<S> {
    stream: S,
    target: Target,
    /// С TLS моста.
    tls: bool,
    at: Instant,
    ttl: Duration,
}

/// Что делать задаче, которая держит поток ([`Shared::step`]).
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Step {
    /// Приложение свёрнуто: ждать возврата ([`Shared::woken`]).
    Idle,
    /// Поток открыт и годен: проверить снова через столько.
    Wait(Duration),
    /// Открыть поток этой изоляцией; поколение вернуть в [`Shared::opened`].
    Open(IsolationToken, u64),
}

impl<S> Default for Shared<S> {
    fn default() -> Self {
        Self {
            state: Mutex::new(State {
                token: None,
                hot: Vec::new(),
                extra: 0,
                opening: 0,
                background: false,
                epoch: 0,
            }),
            wake: Notify::new(),
        }
    }
}

impl<S: tokio::io::AsyncRead + Unpin> Shared<S> {
    /// Изоляция общей цепочки: та же, пока её не сменят.
    pub(crate) fn token(&self) -> IsolationToken {
        match self.state.lock() {
            Ok(mut state) => *state.token.get_or_insert_with(IsolationToken::new),
            Err(_) => IsolationToken::new(),
        }
    }

    /// Сменить цепочку: сеть сменилась либо поток по ней завис. Следующий
    /// запрос идёт новой; поток прежней закрывается, новый открывается сразу.
    pub(crate) fn rotate(&self) {
        self.renew(None);
    }

    /// Дальше — эта цепочка (запасной путь ответил первым).
    pub(crate) fn adopt(&self, token: IsolationToken) {
        self.renew(Some(token));
    }

    fn renew(&self, token: Option<IsolationToken>) {
        let old = self.state.lock().ok().map(|mut state| {
            state.token = token;
            state.epoch = state.epoch.wrapping_add(1);
            state.extra = BURST;
            // Открытия прежней цепочкой — уже не наши.
            state.opening = 0;
            std::mem::take(&mut state.hot)
        });
        drop(old);
        self.wake.notify_one();
    }

    /// Сейчас соединений понадобится сразу несколько: Tor только запущен,
    /// приложение открывают.
    pub(crate) fn expect_many(&self) {
        if let Ok(mut state) = self.state.lock() {
            state.extra = BURST;
        }
        self.wake.notify_one();
    }

    /// Открытый заранее поток к `target`, если он годен: не устарел, и
    /// сервер его не закрыл. Один раз — дальше открывается новый. Поток с
    /// другим назначением или TLS остаётся своему соединению.
    pub(crate) fn take_hot(&self, target: &Target, tls: bool, now: Instant) -> Option<S> {
        loop {
            let mut hot = {
                let mut state = self.state.lock().ok()?;
                let index = state
                    .hot
                    .iter()
                    .position(|hot| hot.target == *target && hot.tls == tls)?;
                state.extra = state.extra.saturating_sub(1);
                state.hot.remove(index)
            };
            // Забран или негоден — открыть новый.
            self.wake.notify_one();
            let fresh = now.saturating_duration_since(hot.at) < hot.ttl;
            if fresh && quiet(&mut hot.stream) {
                return Some(hot.stream);
            }
        }
    }

    /// Следующий шаг задачи, которая держит поток.
    pub(crate) fn step(&self, now: Instant) -> Step {
        let Ok(mut state) = self.state.lock() else {
            return Step::Idle;
        };
        if state.background {
            return Step::Idle;
        }
        let mut soonest = SHARED_CHECK;
        let mut refused = false;
        let mut lost = 0_usize;
        state.hot.retain_mut(|hot| {
            let age = now.saturating_duration_since(hot.at);
            let good = age < hot.ttl && quiet(&mut hot.stream);
            if good {
                soonest = soonest.min(hot.ttl.saturating_sub(age));
            } else {
                lost = lost.saturating_add(1);
                refused |= age < SHARED_CHECK;
            }
            good
        });
        // Лишний, который никто не забрал, не возобновляется.
        state.extra = state.extra.saturating_sub(lost);
        // Сервер закрыл поток сразу после открытия — новый не тут же:
        // иначе задача открывала бы их по кругу, рукопожатие за
        // рукопожатием, пока сервер не в себе.
        if refused {
            return Step::Wait(SHARED_CHECK);
        }
        if state.hot.len().saturating_add(state.opening) > state.extra {
            return Step::Wait(soonest);
        }
        state.opening = state.opening.saturating_add(1);
        let token = *state.token.get_or_insert_with(IsolationToken::new);
        Step::Open(token, state.epoch)
    }

    /// Поток, начатый в поколении `epoch`, не открылся.
    pub(crate) fn failed(&self, epoch: u64) {
        if let Ok(mut state) = self.state.lock() {
            if state.epoch == epoch {
                state.opening = state.opening.saturating_sub(1);
            }
        }
    }

    /// Поток открыт. Кладётся, только если приложение на экране и цепочка
    /// с тех пор не сменилась; иначе закрывается пустым.
    pub(crate) fn opened(&self, epoch: u64, stream: S, target: Target, tls: bool, ttl: Duration) {
        let opened = Opened {
            stream,
            target,
            tls,
            at: Instant::now(),
            ttl,
        };
        let rejected = match self.state.lock() {
            Ok(mut state) if state.epoch == epoch && !state.background => {
                state.opening = state.opening.saturating_sub(1);
                state.hot.push(opened);
                None
            }
            _ => Some(opened),
        };
        drop(rejected);
    }

    /// Нужен ли ещё поток, начатый в поколении `epoch`: цепочка та же, и
    /// приложение на экране. Нет — открытие бросается сразу. 🔴 Иначе после
    /// долгого фона задача до 20 с открывала бы поток прежней, мёртвой
    /// цепочкой, а поток новой — тот, что ждёт приём после входа, — ждал бы.
    pub(crate) fn wanted(&self, epoch: u64) -> bool {
        self.state
            .lock()
            .is_ok_and(|state| state.epoch == epoch && !state.background)
    }

    /// 🔋 Свёрнуто (`true`): потоки закрываются и не открывается, пока не
    /// вернут. Вернули — открывается сразу.
    pub(crate) fn set_background(&self, background: bool) {
        let old = self.state.lock().ok().map(|mut state| {
            // Подсказка приходит и повторно: возврат — только из фона.
            if state.background && !background {
                state.extra = BURST;
            }
            state.background = background;
            if background {
                state.opening = 0;
                std::mem::take(&mut state.hot)
            } else {
                Vec::new()
            }
        });
        drop(old);
        self.wake.notify_one();
    }

    /// Ждать повода открыть поток: забрали, цепочка сменилась, вернули.
    pub(crate) async fn woken(&self) {
        self.wake.notified().await;
    }
}

/// Молчит ли поток. Сервер ничего не шлёт до запроса (служебные записи
/// TLS читает сам rustls), поэтому готовое чтение — это закрытие (0 байт)
/// либо сбой.
fn quiet<S: tokio::io::AsyncRead + Unpin>(stream: &mut S) -> bool {
    use futures::FutureExt as _;
    use tokio::io::AsyncReadExt as _;
    let mut probe = [0_u8; 1];
    stream.read(&mut probe).now_or_never().is_none()
}

#[cfg(test)]
mod tests {
    use futures::FutureExt as _;

    use super::*;

    const TTL: Duration = Duration::from_secs(70);

    fn target() -> Target {
        ("a".repeat(56) + ".onion", 443)
    }

    fn shared() -> Shared<tokio::io::DuplexStream> {
        Shared::default()
    }

    /// Открыть поток, как задача: шаг, поток, «открыт». Возвращает
    /// собеседника — пока он жив, поток молчит.
    fn open(shared: &Shared<tokio::io::DuplexStream>) -> tokio::io::DuplexStream {
        let Step::Open(_, epoch) = shared.step(Instant::now()) else {
            panic!("задача должна открыть поток");
        };
        let (stream, peer) = tokio::io::duplex(64);
        shared.opened(epoch, stream, target(), true, TTL);
        peer
    }

    fn woken(shared: &Shared<tokio::io::DuplexStream>) -> bool {
        shared.woken().now_or_never().is_some()
    }

    #[test]
    fn the_chain_stays_until_it_is_rotated_or_adopted() {
        let shared = shared();
        let first = shared.token();
        assert_eq!(shared.token(), first);
        shared.rotate();
        let second = shared.token();
        assert_ne!(second, first);
        shared.adopt(first);
        assert_eq!(shared.token(), first);
    }

    #[test]
    fn the_task_opens_on_the_chain_of_the_requests() {
        let shared = shared();
        let Step::Open(token, _) = shared.step(Instant::now()) else {
            panic!("задача должна открыть поток");
        };
        assert_eq!(shared.token(), token);
    }

    #[test]
    fn the_hot_stream_is_taken_once_and_a_new_one_is_opened() {
        let shared = shared();
        let _peer = open(&shared);
        let now = Instant::now();
        assert!(matches!(shared.step(now), Step::Wait(after) if after <= SHARED_CHECK));
        let _ = woken(&shared);

        assert!(shared.take_hot(&target(), true, now).is_some());
        assert!(woken(&shared), "забранный поток будит задачу");
        assert!(shared.take_hot(&target(), true, now).is_none());
        assert!(matches!(shared.step(now), Step::Open(..)));
    }

    #[test]
    fn a_stream_for_another_destination_or_tls_stays() {
        let shared = shared();
        let _peer = open(&shared);
        let now = Instant::now();
        let other = ("b".repeat(56) + ".onion", 443);
        assert!(shared.take_hot(&other, true, now).is_none());
        assert!(shared.take_hot(&target(), false, now).is_none());
        assert!(shared.take_hot(&target(), true, now).is_some());
    }

    #[test]
    fn a_stale_or_closed_stream_is_not_taken_and_is_replaced() {
        let shared = shared();
        let _peer = open(&shared);
        let later = Instant::now() + TTL;
        assert!(shared.take_hot(&target(), true, later).is_none());

        let peer = open(&shared);
        drop(peer);
        // Закрытый сервером — задача видит это сама и открывает новый.
        let later = Instant::now() + SHARED_CHECK;
        assert!(matches!(shared.step(later), Step::Open(..)));
        assert!(shared.take_hot(&target(), true, later).is_none());
    }

    #[test]
    fn a_stream_closed_right_after_opening_pauses_the_task() {
        let shared = shared();
        let peer = open(&shared);
        drop(peer);
        // Сервер закрывает сразу — не открывать новый тут же, по кругу.
        assert_eq!(shared.step(Instant::now()), Step::Wait(SHARED_CHECK));
        assert!(matches!(shared.step(Instant::now()), Step::Open(..)));
    }

    #[test]
    fn a_rotation_drops_the_stream_and_wakes_the_task() {
        let shared = shared();
        let _peer = open(&shared);
        let _ = woken(&shared);
        let before = shared.token();
        shared.rotate();
        assert!(woken(&shared));
        assert!(shared.take_hot(&target(), true, Instant::now()).is_none());
        let Step::Open(token, _) = shared.step(Instant::now()) else {
            panic!("после смены цепочки — новый поток");
        };
        assert_ne!(token, before);
    }

    /// ⚡ К возврату — три потока: приёму, сокету и ожиданию на узле. Дальше
    /// держится один, а не забранные лишние не возобновляются.
    #[test]
    fn a_return_opens_several_streams_and_then_keeps_one() {
        let shared = shared();
        shared.set_background(true);
        shared.set_background(false);
        let mut peers: Vec<_> = (0..=BURST).map(|_| open(&shared)).collect();
        let now = Instant::now();
        assert!(
            matches!(shared.step(now), Step::Wait(_)),
            "четвёртый лишний"
        );
        for _ in 0..=BURST {
            assert!(shared.take_hot(&target(), true, now).is_some());
        }
        assert!(shared.take_hot(&target(), true, now).is_none());
        peers.push(open(&shared));
        assert!(matches!(shared.step(now), Step::Wait(_)), "дальше — один");

        // Возврат, после которого никто ничего не взял: устарели — остался
        // один.
        shared.set_background(true);
        shared.set_background(false);
        peers.extend((0..=BURST).map(|_| open(&shared)));
        let later = Instant::now() + TTL;
        let Step::Open(_, epoch) = shared.step(later) else {
            panic!("устаревшие заменяются");
        };
        let (stream, peer) = tokio::io::duplex(64);
        shared.opened(epoch, stream, target(), true, TTL);
        peers.push(peer);
        assert!(matches!(shared.step(Instant::now()), Step::Wait(_)));

        // Повторная подсказка «на экране» — не возврат.
        shared.set_background(false);
        assert!(matches!(shared.step(Instant::now()), Step::Wait(_)));
    }

    /// ⚡ Все нужные потоки начинаются сразу, а не один после другого; сбой
    /// одного освобождает его место.
    #[test]
    fn the_burst_is_opened_at_once() {
        let shared = shared();
        shared.expect_many();
        let now = Instant::now();
        let started: Vec<_> = (0..=BURST)
            .map(|_| match shared.step(now) {
                Step::Open(token, epoch) => (token, epoch),
                other => panic!("ждали открытия, а не {other:?}"),
            })
            .collect();
        assert!(started.iter().all(|(token, _)| *token == shared.token()));
        assert!(matches!(shared.step(now), Step::Wait(_)), "лишний");

        shared.failed(started[0].1);
        assert!(matches!(shared.step(now), Step::Open(..)), "место свободно");

        // Смена цепочки: прежние открытия не в счёт — ни сбой, ни успех.
        shared.rotate();
        shared.failed(started[1].1);
        for _ in 0..=BURST {
            assert!(matches!(shared.step(now), Step::Open(..)));
        }
        assert!(matches!(shared.step(now), Step::Wait(_)));
    }

    #[test]
    fn a_stream_opened_on_the_previous_chain_is_dropped() {
        let shared = shared();
        let Step::Open(_, epoch) = shared.step(Instant::now()) else {
            panic!("задача должна открыть поток");
        };
        shared.rotate();
        let (stream, _peer) = tokio::io::duplex(64);
        shared.opened(epoch, stream, target(), true, TTL);
        assert!(shared.take_hot(&target(), true, Instant::now()).is_none());
    }

    #[test]
    fn background_closes_the_stream_and_waits_for_the_return() {
        let shared = shared();
        let _peer = open(&shared);
        let token = shared.token();
        shared.set_background(true);
        assert!(shared.take_hot(&target(), true, Instant::now()).is_none());
        assert_eq!(shared.step(Instant::now()), Step::Idle);

        // Открылся, пока сворачивали, — не кладётся.
        let (stream, _late) = tokio::io::duplex(64);
        shared.opened(0, stream, target(), true, TTL);
        assert!(shared.take_hot(&target(), true, Instant::now()).is_none());

        let _ = woken(&shared);
        shared.set_background(false);
        assert!(woken(&shared), "возврат будит задачу");
        // Вернулись быстро — цепочка та же.
        assert_eq!(shared.step(Instant::now()), Step::Open(token, 0));
    }

    #[test]
    fn an_opening_on_a_replaced_chain_or_in_background_is_abandoned() {
        let shared = shared();
        let Step::Open(_, epoch) = shared.step(Instant::now()) else {
            panic!("задача должна открыть поток");
        };
        assert!(shared.wanted(epoch));
        // Вернули на экран ещё раз — повод проснуться, но не бросать.
        shared.set_background(false);
        assert!(shared.wanted(epoch));

        shared.rotate();
        assert!(!shared.wanted(epoch));
        let Step::Open(_, renewed) = shared.step(Instant::now()) else {
            panic!("после смены цепочки — новый поток");
        };
        assert!(shared.wanted(renewed));
        shared.set_background(true);
        assert!(!shared.wanted(renewed));
    }
}

// SPDX-License-Identifier: Apache-2.0

//! Состояние связи — один расчёт для обеих платформ, с оповещением.
//!
//! # Зачем это здесь, а не в приложении
//!
//! Прежде состояние считала каждая платформа сама: Swift и Kotlin
//! складывали его из встроенного Tor, ошибки последнего приёма и
//! открытости сокета — и складывали по-разному. Полоса опрашивала
//! ядро таймером (раз в секунду, пока Tor подключается, и раз в три
//! в покое), поэтому новость опаздывала на секунды, а «Нет связи»
//! держалась до следующего удачного опроса — с открытым сокетом это
//! до полуминуты лжи на экране.
//!
//! Здесь — один автомат: платформа сообщает ему о своём (есть ли сеть
//! у телефона, открыт ли сокет, сбиты ли часы, какой режим выбран),
//! транспорт сам отмечает каждый удачный и неудачный запрос, а Tor
//! читается прямо из моста. Об изменении автомат **сообщает**
//! ([`ConnectionListener`]), и интерфейс больше ничего не опрашивает.
//!
//! # Чем «подключено» считается на самом деле
//!
//! Открытым сокетом уведомлений либо удачным запросом к серверу не
//! старше [`FRESH_MILLIS`]. Это проверяемые факты, а не догадка по
//! последней ошибке: ошибка живёт до следующей удачи, и именно она
//! держала на экране «Нет связи», когда связь уже была.
//!
//! 🔐 Наружу ничего не уходит: состояние считается на телефоне из того,
//! что телефон и так знает.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Сколько удачный запрос считается свидетельством связи.
///
/// Двадцать секунд: опрос очереди при открытом сокете редок, а держать
/// «подключено» вечно после одной удачи значит снова врать.
const FRESH_MILLIS: u64 = 20_000;

/// Как часто автомат сам смотрит на встроенный Tor, пока тот
/// подключается: процент меняется, и полоса должна расти.
const WATCH_BUSY: Duration = Duration::from_millis(300);

/// Как часто — когда всё уже подключено: здесь он ждёт не Tor, а
/// истечения [`FRESH_MILLIS`], чтобы вовремя признать молчание сервера.
const WATCH_CALM: Duration = Duration::from_secs(2);

/// Что показывать человеку.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum FfiLink {
    /// Ничего не известно: база ещё не открыта, режим не выбран.
    Idle,
    /// Встроенный Tor подключается.
    Connecting {
        /// Готовность, 0–100.
        percent: u8,
        /// Через мосты.
        bridges: bool,
    },
    /// Приложение само подбирает мост: Tor в этой сети заблокирован.
    SearchingBridges,
    /// Подключение к Tor застряло.
    Stalled {
        /// На каком проценте.
        percent: u8,
    },
    /// Связь есть.
    Ready {
        /// Через встроенный Tor (иначе — напрямую либо своим прокси).
        tor: bool,
        /// Через мосты.
        bridges: bool,
        /// Сервер виден напрямую: он знает адрес телефона.
        direct: bool,
    },
    /// Маршрут открыт, а сервер не отвечает.
    ServerSilent,
    /// У телефона нет сети вовсе.
    NoNetwork,
    /// Часы телефона сбиты: сервер отвергает запросы.
    ClockWrong,
}

/// Кому сообщать об изменении состояния.
///
/// Платформа ставит одного слушателя на всё приложение и больше ничего
/// не опрашивает.
#[uniffi::export(callback_interface)]
pub trait ConnectionListener: Send + Sync {
    /// Состояние изменилось.
    fn changed(&self, state: FfiLink);
}

/// Что известно автомату.
#[derive(Debug, Default)]
struct Inputs {
    /// Выбранный режим; `None` — ещё не выбран.
    mode: Option<Mode>,
    /// Есть ли сеть у самого телефона (iOS — `NWPathMonitor`,
    /// Android — `ConnectivityManager`). `None` — платформа не сказала.
    network: Option<bool>,
    /// Часы сбиты.
    clock_off: bool,
    /// Открыт ли сокет уведомлений.
    socket_open: bool,
    /// Когда сервер в последний раз ответил.
    last_ok: Option<Instant>,
    /// Когда запрос в последний раз не удался.
    last_fail: Option<Instant>,
    /// Идёт подбор моста.
    searching_bridges: bool,
}

/// Режим сети — то же, что [`crate::network::FfiProxy`], без адреса
/// прокси: состоянию связи он не нужен.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Direct,
    Socks5,
    Tor,
}

/// Общий автомат.
struct Link {
    inputs: Mutex<Inputs>,
    /// Последнее сообщённое состояние: оповещение — только при смене.
    shown: Mutex<FfiLink>,
    listener: Mutex<Option<Box<dyn ConnectionListener>>>,
    /// Разбудить наблюдателя: что-то изменилось, пересчитать сразу.
    wake: Condvar,
    /// Состояние, из-за которого наблюдателя будят.
    woken: Mutex<bool>,
    /// Поток наблюдателя уже поднят.
    watching: AtomicBool,
}

fn link() -> &'static Link {
    static LINK: OnceLock<Link> = OnceLock::new();
    LINK.get_or_init(|| Link {
        inputs: Mutex::new(Inputs::default()),
        shown: Mutex::new(FfiLink::Idle),
        listener: Mutex::new(None),
        wake: Condvar::new(),
        woken: Mutex::new(false),
        watching: AtomicBool::new(false),
    })
}

/// Текущее состояние связи.
///
/// Считается из уже известного и не ждёт ни сети, ни замка ядра:
/// интерфейс может звать это откуда угодно.
#[must_use]
#[uniffi::export]
pub fn connection_state() -> FfiLink {
    compute()
}

/// Ставит слушателя изменений и поднимает наблюдателя.
///
/// Слушатель один: второй вызов заменяет первого (приложение
/// переподписывается при перезапуске интерфейса).
#[uniffi::export]
pub fn connection_listen(listener: Box<dyn ConnectionListener>) {
    let link = link();
    if let Ok(mut held) = link.listener.lock() {
        *held = Some(listener);
    }
    start_watching();
    // Первое состояние — сразу, не дожидаясь перемены.
    let state = compute();
    if let Ok(mut shown) = link.shown.lock() {
        *shown = state.clone();
    }
    tell(&state);
}

/// Снимает слушателя (интерфейс ушёл с экрана).
#[uniffi::export]
pub fn connection_forget_listener() {
    if let Ok(mut held) = link().listener.lock() {
        *held = None;
    }
}

/// Платформа сообщает, есть ли сеть у телефона.
#[uniffi::export]
pub fn connection_report_network(available: bool) {
    update(|inputs| inputs.network = Some(available));
}

/// Платформа сообщает, открыт ли сокет уведомлений. Открытый сокет —
/// самое прямое свидетельство связи: сервер отвечает прямо сейчас.
#[uniffi::export]
pub fn connection_report_socket(open: bool) {
    update(|inputs| {
        inputs.socket_open = open;
        if open {
            inputs.last_ok = Some(Instant::now());
        }
    });
}

/// Платформа сообщает, что часы телефона сбиты.
#[uniffi::export]
pub fn connection_report_clock(off: bool) {
    update(|inputs| inputs.clock_off = off);
}

/// Платформа сообщает выбранный режим сети.
#[uniffi::export]
pub fn connection_report_mode(mode: Option<crate::network::FfiProxy>) {
    update(|inputs| {
        inputs.mode = mode.map(|mode| match mode {
            crate::network::FfiProxy::Direct => Mode::Direct,
            crate::network::FfiProxy::Socks5 { .. } => Mode::Socks5,
            crate::network::FfiProxy::Tor => Mode::Tor,
        });
    });
}

/// Платформа сообщает, что идёт подбор моста.
#[uniffi::export]
pub fn connection_report_searching_bridges(searching: bool) {
    update(|inputs| inputs.searching_bridges = searching);
}

/// Транспорт отмечает исход запроса к серверу. Зовётся из
/// [`crate::messenger::ForeignTransport`] на каждый запрос.
pub(crate) fn note_request(ok: bool) {
    update(|inputs| {
        if ok {
            inputs.last_ok = Some(Instant::now());
        } else {
            inputs.last_fail = Some(Instant::now());
        }
    });
}

/// Меняет известное и сообщает, если состояние стало другим.
fn update(change: impl FnOnce(&mut Inputs)) {
    {
        let Ok(mut inputs) = link().inputs.lock() else {
            return;
        };
        change(&mut inputs);
    }
    announce();
    // Наблюдатель пересчитает и дальше сам: режим мог стать «Tor».
    nudge();
}

/// Считает состояние из известного.
fn compute() -> FfiLink {
    let Ok(inputs) = link().inputs.lock() else {
        return FfiLink::Idle;
    };

    if inputs.clock_off {
        return FfiLink::ClockWrong;
    }
    // Сети нет у самого телефона — это известно сразу, и ни Tor, ни
    // сервер тут ни при чём.
    if inputs.network == Some(false) {
        return FfiLink::NoNetwork;
    }

    let Some(mode) = inputs.mode else {
        return FfiLink::Idle;
    };

    if mode == Mode::Tor {
        let tor = crate::tor::embedded_tor_status();
        if !tor.ready {
            if inputs.searching_bridges {
                return FfiLink::SearchingBridges;
            }
            return if tor.stalled {
                FfiLink::Stalled {
                    percent: tor.percent,
                }
            } else {
                FfiLink::Connecting {
                    percent: tor.percent,
                    bridges: tor.bridges,
                }
            };
        }
        if let Some(silent) = server_silent(&inputs) {
            return silent;
        }
        return FfiLink::Ready {
            tor: true,
            bridges: tor.bridges,
            direct: false,
        };
    }

    if let Some(silent) = server_silent(&inputs) {
        return silent;
    }
    FfiLink::Ready {
        tor: false,
        bridges: false,
        direct: mode == Mode::Direct,
    }
}

/// Молчит ли сервер: ни открытого сокета, ни свежей удачи, а последняя
/// попытка не удалась. `None` — связь есть.
fn server_silent(inputs: &Inputs) -> Option<FfiLink> {
    if inputs.socket_open {
        return None;
    }
    let fresh = inputs
        .last_ok
        .is_some_and(|at| at.elapsed() < Duration::from_millis(FRESH_MILLIS));
    if fresh {
        return None;
    }
    // Ни одной попытки — молчания ещё не было: не пугать раньше времени.
    inputs.last_fail.map(|_| FfiLink::ServerSilent)
}

/// Сообщает слушателю, если состояние изменилось.
fn announce() {
    let state = compute();
    let changed = link()
        .shown
        .lock()
        .is_ok_and(|mut shown| {
            let changed = *shown != state;
            if changed {
                *shown = state.clone();
            }
            changed
        });
    if changed {
        tell(&state);
    }
}

fn tell(state: &FfiLink) {
    if let Ok(listener) = link().listener.lock() {
        if let Some(listener) = listener.as_ref() {
            listener.changed(state.clone());
        }
    }
}

/// Будит наблюдателя: пересчитать сейчас, а не через свою паузу.
fn nudge() {
    if let Ok(mut woken) = link().woken.lock() {
        *woken = true;
    }
    link().wake.notify_all();
}

/// Поднимает поток, который смотрит за встроенным Tor и за истечением
/// свежести удачи. Поток один на всё время работы приложения: он спит
/// на `Condvar` и просыпается либо по паузе, либо когда что-то изменили.
fn start_watching() {
    if link().watching.swap(true, Ordering::AcqRel) {
        return;
    }
    let spawned = std::thread::Builder::new()
        .name("gasapp-link".to_owned())
        .spawn(|| loop {
            announce();
            let pause = match compute() {
                FfiLink::Connecting { .. } | FfiLink::Stalled { .. } | FfiLink::SearchingBridges => {
                    WATCH_BUSY
                }
                _ => WATCH_CALM,
            };
            let link = link();
            if let Ok(woken) = link.woken.lock() {
                let mut woken = woken;
                *woken = false;
                let _ = link.wake.wait_timeout(woken, pause);
            }
        });
    if spawned.is_err() {
        // Поток не создался — состояние остаётся доступным запросом
        // (`connection_state`), и платформа спросит его сама.
        link().watching.store(false, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inputs(change: impl FnOnce(&mut Inputs)) -> FfiLink {
        {
            let mut held = link().inputs.lock().expect("замок");
            *held = Inputs::default();
            change(&mut held);
        }
        compute()
    }

    #[test]
    fn nothing_known_shows_nothing() {
        assert_eq!(inputs(|_| {}), FfiLink::Idle);
    }

    #[test]
    fn a_phone_without_network_is_named_first() {
        // Даже при выбранном Tor: ни Tor, ни сервер здесь ни при чём.
        let state = inputs(|inputs| {
            inputs.mode = Some(Mode::Tor);
            inputs.network = Some(false);
        });
        assert_eq!(state, FfiLink::NoNetwork);
    }

    #[test]
    fn a_wrong_clock_outranks_everything() {
        let state = inputs(|inputs| {
            inputs.clock_off = true;
            inputs.network = Some(false);
        });
        assert_eq!(state, FfiLink::ClockWrong);
    }

    #[test]
    fn an_open_socket_means_connected() {
        // 🔴 Прежде хватало одной ошибки приёма, чтобы показать «Нет
        // связи» — при открытом сокете, то есть когда сервер отвечал.
        let state = inputs(|inputs| {
            inputs.mode = Some(Mode::Direct);
            inputs.network = Some(true);
            inputs.socket_open = true;
            inputs.last_fail = Some(Instant::now());
        });
        assert_eq!(
            state,
            FfiLink::Ready {
                tor: false,
                bridges: false,
                direct: true,
            }
        );
    }

    #[test]
    fn a_fresh_success_outlives_an_old_failure() {
        let state = inputs(|inputs| {
            inputs.mode = Some(Mode::Socks5);
            inputs.network = Some(true);
            inputs.last_ok = Some(Instant::now());
            inputs.last_fail = Some(Instant::now());
        });
        assert_eq!(
            state,
            FfiLink::Ready {
                tor: false,
                bridges: false,
                direct: false,
            }
        );
    }

    #[test]
    fn a_failure_without_any_success_is_silence() {
        let state = inputs(|inputs| {
            inputs.mode = Some(Mode::Direct);
            inputs.network = Some(true);
            inputs.last_fail = Some(Instant::now());
        });
        assert_eq!(state, FfiLink::ServerSilent);
    }

    #[test]
    fn a_first_launch_without_attempts_is_not_scary() {
        // Ни удачи, ни сбоя: сказать «нет связи» нечем.
        let state = inputs(|inputs| {
            inputs.mode = Some(Mode::Direct);
            inputs.network = Some(true);
        });
        assert_eq!(
            state,
            FfiLink::Ready {
                tor: false,
                bridges: false,
                direct: true,
            }
        );
    }
}

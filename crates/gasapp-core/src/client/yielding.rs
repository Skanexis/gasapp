// SPDX-License-Identifier: Apache-2.0

//! Когда платформа может отпустить замок ядра на время сетевого запроса.
//!
//! Платформа (`gasapp-ffi`) ведёт операции ядра по одной: состояние
//! сессий, очереди и кэши меняются без гонок. Но отправка держала замок
//! и всё время запроса через Tor — секунды, — и входящее сообщение, чья
//! обработка занимает миллисекунды, ждало за ней: с тремя-четырьмя
//! живыми переписками новые сообщения и список чатов отставали на
//! секунды.
//!
//! Отпустить замок на время запроса можно не всегда, а только когда
//! ничто в памяти не переживает запрос. Так устроена доставка запечатанного
//! конверта (`Client::deliver`): сессия к ней уже сохранена (порядок
//! операций — «сохранить, затем отправить»), и после ответа сервера
//! остаются лишь отдельные записи в базу. Это окно и отмечается здесь.
//!
//! Три условия, все сразу:
//!
//! 1. платформа сама разрешила это для операции ([`allow_network_yield`]) —
//!    отправка, квитанции, «печатает», копии своим устройствам; приём и
//!    всё прочее не разрешают;
//! 2. идёт сама доставка конверта ([`Delivering`]);
//! 3. ничто выше по стеку не запретило ([`Forbid`]) — первое сообщение
//!    новой сессии: её состояние сохраняется только *после* доставки
//!    (`send_own_access_key`), и до того его нельзя никому уступать.
//!
//! 🔐 Отпускание меняет только порядок, в котором идут операции, а не их
//! проверки: каждая по-прежнему целиком проверяет ключи и читает сессию
//! из базы.

use std::cell::Cell;

thread_local! {
    static ALLOWED: Cell<bool> = const { Cell::new(false) };
    static DELIVERING: Cell<bool> = const { Cell::new(false) };
    static FORBIDDEN: Cell<u32> = const { Cell::new(0) };
}

/// Выполняет `operation`, разрешив транспорту отпускать замок ядра на
/// время доставки конвертов (см. описание модуля).
pub fn allow_network_yield<R>(operation: impl FnOnce() -> R) -> R {
    let _allowed = YieldAllowed::start();
    operation()
}

/// Разрешение [`allow_network_yield`], пока жив: платформа берёт его
/// вслед за замком ядра в операциях, что только отправляют.
#[must_use = "разрешение действует, пока значение живо"]
pub struct YieldAllowed {
    previous: bool,
}

impl YieldAllowed {
    /// Разрешить в этом потоке до конца жизни значения.
    pub fn start() -> Self {
        Self {
            previous: ALLOWED.with(|allowed| allowed.replace(true)),
        }
    }
}

impl Drop for YieldAllowed {
    fn drop(&mut self) {
        let previous = self.previous;
        ALLOWED.with(|allowed| allowed.set(previous));
    }
}

/// Можно ли сейчас, в этом потоке, отпустить замок ядра на время
/// сетевого запроса. Зовёт транспорт платформы.
#[must_use]
pub fn network_may_yield() -> bool {
    ALLOWED.with(Cell::get) && DELIVERING.with(Cell::get) && FORBIDDEN.with(Cell::get) == 0
}

/// Идёт доставка конверта, состояние которого уже сохранено.
pub(crate) struct Delivering(bool);

impl Delivering {
    pub(crate) fn start() -> Self {
        Self(DELIVERING.with(|delivering| delivering.replace(true)))
    }
}

impl Drop for Delivering {
    fn drop(&mut self) {
        let previous = self.0;
        DELIVERING.with(|delivering| delivering.set(previous));
    }
}

/// Окно обслуживания: фоновый запрос, ответ которого проверяется и
/// записывается после него заново, а в памяти через него ничего не
/// переносится (сертификат отправителя, журнал ключей). Для транспорта —
/// то же, что доставка: замок на время запроса можно отпустить, если
/// платформа разрешила.
///
/// Прежде такие запросы шли под замком целиком, и сообщение, написанное
/// в эти секунды, ждало их круга через Tor: «первые ушли быстро,
/// следующие — все разом секунд через десять».
pub(crate) fn maintenance_window() -> Delivering {
    Delivering::start()
}

/// Запрет отпускать замок, пока жив: состояние в памяти переживает запрос.
pub(crate) struct Forbid;

impl Forbid {
    pub(crate) fn start() -> Self {
        FORBIDDEN.with(|count| count.set(count.get().saturating_add(1)));
        Self
    }
}

impl Drop for Forbid {
    fn drop(&mut self) {
        FORBIDDEN.with(|count| count.set(count.get().saturating_sub(1)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_three_conditions_are_needed() {
        assert!(!network_may_yield());
        {
            let _delivering = Delivering::start();
            assert!(!network_may_yield(), "без разрешения платформы");
        }
        allow_network_yield(|| {
            assert!(!network_may_yield(), "не доставка");
            let _delivering = Delivering::start();
            assert!(network_may_yield());
            {
                let _forbid = Forbid::start();
                assert!(!network_may_yield(), "запрещено выше по стеку");
            }
            assert!(network_may_yield());
        });
        assert!(!network_may_yield());
    }

    #[test]
    fn permission_is_restored_after_a_panic() {
        let caught = std::panic::catch_unwind(|| allow_network_yield(|| panic!("сбой")));
        assert!(caught.is_err());
        let _delivering = Delivering::start();
        assert!(!network_may_yield());
    }
}

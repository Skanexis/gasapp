// SPDX-License-Identifier: Apache-2.0

//! Замок ядра, который транспорт может уступить на время доставки.
//!
//! Операции клиента идут по одной (см. [`crate::messenger::Messenger`]):
//! две отправки в один чат провернули бы храповик дважды из одного
//! состояния. Но отправка держала замок и весь сетевой запрос — через Tor
//! секунды, напрямую сотни миллисекунд, — а входящее сообщение, которое
//! обрабатывается за миллисекунды, ждало её. С несколькими живыми
//! переписками сообщения и список чатов отставали.
//!
//! Теперь на время доставки уже сохранённого конверта
//! (`gasapp_core::client::network_may_yield`) транспорт отпускает замок и
//! берёт его снова после ответа: приём и другие отправки проходят в это
//! время. Обычный `Mutex` так не умеет — отпустить можно только из того
//! кадра, где взят. Здесь замок — владелец-поток под `Mutex` и `Condvar`.
//!
//! Отравления нет: паника внутри операции ловится `guard` и не оставляет
//! клиент в полусостоянии сильнее, чем прежде (состояние — в базе).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex, PoisonError};
use std::thread::{self, ThreadId};

/// Замок ядра.
#[derive(Default)]
pub(crate) struct CoreLock {
    owner: Mutex<Option<ThreadId>>,
    released: Condvar,
    /// Сколько приоритетных (отправка человека, приём) ждут замок: фоновая
    /// работа их пропускает (`Messenger::client_background`).
    priority_waiting: AtomicUsize,
}

impl CoreLock {
    /// Взять замок (ждать, пока свободен).
    pub(crate) fn lock(&self) -> CoreGuard<'_> {
        self.acquire();
        CoreGuard { lock: self }
    }

    /// Взять замок раньше фоновой работы.
    pub(crate) fn lock_priority(&self) -> CoreGuard<'_> {
        self.priority_waiting.fetch_add(1, Ordering::AcqRel);
        let _waiting = Waiting(&self.priority_waiting);
        self.lock()
    }

    /// Ждут ли замок приоритетные.
    pub(crate) fn priority_waiting(&self) -> bool {
        self.priority_waiting.load(Ordering::Acquire) > 0
    }

    /// Выполнить `request` без замка, если его держит этот поток, и снова
    /// взять — приоритетно: операция уже идёт, и ей осталось немного.
    pub(crate) fn yield_during<R>(&self, request: impl FnOnce() -> R) -> R {
        if !self.held_by_current_thread() {
            return request();
        }
        self.release();
        // Замок возвращается и при панике запроса: кадр выше держит
        // `CoreGuard` и при раскрутке отпустит его как свой.
        let _reacquire = Reacquire(self);
        request()
    }

    fn held_by_current_thread(&self) -> bool {
        *self.owner.lock().unwrap_or_else(PoisonError::into_inner) == Some(thread::current().id())
    }

    fn acquire(&self) {
        let me = thread::current().id();
        let mut owner = self.owner.lock().unwrap_or_else(PoisonError::into_inner);
        while owner.is_some() {
            owner = self
                .released
                .wait(owner)
                .unwrap_or_else(PoisonError::into_inner);
        }
        *owner = Some(me);
        crate::perf::lock_taken();
    }

    fn release(&self) {
        let mut owner = self.owner.lock().unwrap_or_else(PoisonError::into_inner);
        if *owner == Some(thread::current().id()) {
            crate::perf::lock_released();
            *owner = None;
            drop(owner);
            self.released.notify_all();
        }
    }
}

/// Взятый замок: отпускается при выходе из области видимости.
pub(crate) struct CoreGuard<'a> {
    lock: &'a CoreLock,
}

impl Drop for CoreGuard<'_> {
    fn drop(&mut self) {
        self.lock.release();
    }
}

struct Waiting<'a>(&'a AtomicUsize);

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

struct Reacquire<'a>(&'a CoreLock);

impl Drop for Reacquire<'_> {
    fn drop(&mut self) {
        self.0.priority_waiting.fetch_add(1, Ordering::AcqRel);
        let _waiting = Waiting(&self.0.priority_waiting);
        self.0.acquire();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    #[test]
    fn one_owner_at_a_time() {
        let lock = Arc::new(CoreLock::default());
        let inside = Arc::new(AtomicUsize::new(0));
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let lock = Arc::clone(&lock);
                let inside = Arc::clone(&inside);
                thread::spawn(move || {
                    for _ in 0..200 {
                        let _guard = lock.lock();
                        assert_eq!(inside.fetch_add(1, Ordering::SeqCst), 0);
                        inside.fetch_sub(1, Ordering::SeqCst);
                    }
                })
            })
            .collect();
        for handle in handles {
            handle.join().expect("поток");
        }
    }

    /// Пока держатель ждёт сеть, другой поток проходит — и держатель
    /// получает замок обратно, прежде чем продолжить.
    #[test]
    fn a_yielding_request_lets_others_through() {
        let lock = Arc::new(CoreLock::default());
        let guard = lock.lock();
        let other = {
            let lock = Arc::clone(&lock);
            thread::spawn(move || {
                let started = Instant::now();
                let _guard = lock.lock();
                started.elapsed()
            })
        };
        let result = lock.yield_during(|| {
            thread::sleep(Duration::from_millis(300));
            7
        });
        assert_eq!(result, 7);
        assert!(lock.held_by_current_thread(), "замок снова у держателя");
        let waited = other.join().expect("поток");
        assert!(
            waited < Duration::from_millis(250),
            "ждал весь запрос: {waited:?}"
        );
        drop(guard);
        assert!(!lock.held_by_current_thread());
    }

    #[test]
    fn without_the_lock_nothing_is_released() {
        let lock = CoreLock::default();
        assert_eq!(lock.yield_during(|| 1), 1);
        let _guard = lock.lock();
        assert!(lock.held_by_current_thread());
    }
}

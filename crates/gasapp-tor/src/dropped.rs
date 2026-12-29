// SPDX-License-Identifier: Apache-2.0

//! Ненужные группы: оборвать соединения, ответа которых больше не ждут.
//!
//! ⚡ Большой файл идёт частями по нескольким цепочкам, и последнюю часть
//! на медленной или замолчавшей цепочке свободные дорожки запрашивают ещё
//! раз (`gasapp-net::client::transfer`). Копия дошла — а отставший запрос
//! платформа ждала бы до своего срока, до двух минут: оборвать его сама она
//! не умеет, ядро зовёт её и ждёт ответа. Зато соединение идёт через мост, и
//! закрыть его может он.
//!
//! Номер группы у каждой загрузки свой, поэтому чужих соединений это не
//! касается.

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::Notify;

/// Сколько помнить ненужную группу: платформа, увидев обрыв, может молча
/// повторить запрос по новому соединению — его тоже не нужно.
const REMEMBERED: Duration = Duration::from_mins(2);

static DROPPED: LazyLock<Dropped> = LazyLock::new(Dropped::default);

#[derive(Default)]
struct Dropped {
    groups: Mutex<HashMap<u32, Instant>>,
    bell: Notify,
}

impl Dropped {
    fn add(&self, group: u32) {
        if group == 0 {
            return;
        }
        if let Ok(mut groups) = self.groups.lock() {
            groups.retain(|_, at| at.elapsed() < REMEMBERED);
            groups.insert(group, Instant::now());
        }
        self.bell.notify_waiters();
    }

    fn holds(&self, group: u32) -> bool {
        self.groups.lock().is_ok_and(|groups| {
            groups
                .get(&group)
                .is_some_and(|at| at.elapsed() < REMEMBERED)
        })
    }

    async fn until(&self, group: u32) {
        loop {
            // Слушать — до проверки: звонок между ними иначе потерялся бы.
            let rung = self.bell.notified();
            tokio::pin!(rung);
            rung.as_mut().enable();
            if group != 0 && self.holds(group) {
                return;
            }
            rung.await;
        }
    }
}

/// Соединения группы больше не нужны: идущие закрываются, новые не
/// открываются. Группа `0` — «без группы» — не закрывается никогда.
pub fn drop_group(group: u32) {
    DROPPED.add(group);
}

/// Ждёт, пока группа не станет ненужной; без группы — вечно.
pub(crate) async fn until_dropped(group: u32) {
    if group == 0 {
        std::future::pending::<()>().await;
    }
    DROPPED.until(group).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Ждущий узнаёт о своей группе — и раньше, и позже звонка; чужая и
    /// нулевая его не касаются.
    #[tokio::test]
    async fn only_the_named_group_is_dropped() {
        let short = Duration::from_millis(30);
        let waiting = tokio::spawn(until_dropped(0x8000_0101));
        tokio::task::yield_now().await;
        drop_group(0);
        drop_group(0x8000_0102);
        tokio::time::sleep(short).await;
        assert!(!waiting.is_finished(), "закрылось чужое");
        drop_group(0x8000_0101);
        assert!(tokio::time::timeout(short, waiting).await.is_ok());
        assert!(tokio::time::timeout(short, until_dropped(0x8000_0101))
            .await
            .is_ok());
        assert!(tokio::time::timeout(short, until_dropped(0)).await.is_err());
    }
}

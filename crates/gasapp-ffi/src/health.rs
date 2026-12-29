// SPDX-License-Identifier: Apache-2.0

//! Здоровье прогона: пережило ли приложение прошлый раз, где оно было
//! в последний момент, что с очередью отправки.
//!
//! # Зачем
//!
//! Замеры скорости ([`crate::perf`]) показывают **законченные** этапы.
//! Этап, на котором приложение убили, в них не попадает никогда — а
//! именно он и нужен: iOS снимает приложение, если главный поток занят
//! секунд десять (сторож), и снимает его при нехватке памяти. Снаружи
//! и то и другое выглядит одинаково: «крашится». Поэтому здесь
//! ставится отметка — где приложение было, — и при следующем запуске
//! проверяется, успело ли оно уйти чисто.
//!
//! Отметка живёт в зашифрованной базе (текстовая настройка): пережить
//! она должна именно смерть процесса.
//!
//! 🔐 В отметке — место в коде (`messenger.rs:2661 (plain)`) и
//! миллисекунды. Ни переписки, ни собеседников, ни адресов: то же, что
//! уже уходит в замерах скорости.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use gasapp_core::client::Client;
use gasapp_net::client::Transport;

/// Прогон идёт: `1` — приложение было на экране, когда писало отметку.
const OPEN_SETTING: &str = "run.open";

/// Где приложение было в последний раз (место в коде).
const PLACE_SETTING: &str = "run.place";

/// Сколько прогон прожил к моменту отметки, мс.
const LIVED_SETTING: &str = "run.lived";

/// Отметка пишется не чаще: на каждую операцию под замком ядра писать
/// в базу незачем, а потерянные доли секунды в поиске виновника не
/// мешают — виновник держит замок секундами.
const PLACE_EVERY: Duration = Duration::from_millis(250);

/// Когда начался этот прогон — для «сколько прожил».
fn started() -> Instant {
    use std::sync::OnceLock;
    static STARTED: OnceLock<Instant> = OnceLock::new();
    *STARTED.get_or_init(Instant::now)
}

/// Когда последний раз писали отметку, мс от начала прогона.
static PLACE_WRITTEN: AtomicU64 = AtomicU64::new(0);

/// Последнее записанное место: писать то же самое ещё раз незачем.
static PLACE_LAST: Mutex<String> = Mutex::new(String::new());

/// Миллисекунды с начала прогона.
fn lived() -> u64 {
    u64::try_from(started().elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// Место в коде одной строкой: `messenger.rs:2661 (plain)`.
///
/// 🔐 Только имя файла, строка и вид замка — то же, что уже уходит
/// в замерах удержания замка ([`crate::perf::LockTimer`]).
pub(crate) fn place(at: &'static std::panic::Location<'static>, kind: &str) -> String {
    let file = at.file().rsplit(['/', '\\']).next().unwrap_or_default();

    format!("{file}:{} ({kind})", at.line())
}

/// Отметить, где приложение сейчас: место взятия замка ядра.
///
/// Зовётся на каждом взятии замка ([`crate::messenger::Messenger::client`]),
/// поэтому должна быть дешёвой: запись в базу — не чаще
/// [`PLACE_EVERY`] и только когда место изменилось.
pub(crate) fn note_place<T: Transport>(client: &Client<T>, place: &str) {
    let now = lived();
    let written = PLACE_WRITTEN.load(Ordering::Relaxed);
    let soon = now.saturating_sub(written) < u64::try_from(PLACE_EVERY.as_millis()).unwrap_or(250);
    {
        let Ok(mut last) = PLACE_LAST.lock() else {
            return;
        };
        if *last == place || (soon && written > 0) {
            return;
        }
        last.clear();
        last.push_str(place);
    }
    PLACE_WRITTEN.store(now, Ordering::Relaxed);
    // Сбой записи не мешает работе: это мониторинг.
    //
    // ⚡ Одной записью и без сброса на диск: отметка обязана пережить смерть
    // процесса, а не отключение питания. Прежде это были две записи со
    // сбросом под замком ядра — перед каждой отправкой и каждым приёмом, и
    // стоили они столько же, сколько сама отправка.
    let _ = client.set_marks(
        &[(PLACE_SETTING, place)],
        &[(LIVED_SETTING, i64::try_from(now).unwrap_or(i64::MAX))],
    );
}

/// База открылась: прошлый прогон кончился чисто или его убили.
///
/// Убили — отметка осталась с `run.open = 1`: в замеры уходит этап
/// `app died at <место>` длительностью «сколько прогон прожил». Так в
/// админ-центре видно и как часто это бывает, и после чего.
pub(crate) fn opened<T: Transport>(client: &Client<T>) {
    let was_open = client.setting_int(OPEN_SETTING, 0).unwrap_or(0) == 1;
    if was_open {
        let place = client
            .setting_text(PLACE_SETTING)
            .ok()
            .flatten()
            .unwrap_or_else(|| "unknown".to_owned());
        let alive = client.setting_int(LIVED_SETTING, 0).unwrap_or(0).max(0);
        // Не `record`: это срок прошлого прогона, а не замер этого, и
        // смена экрана здесь ни при чём.
        crate::perf::record_value(
            &format!("app died at {place}"),
            u32::try_from(alive).unwrap_or(u32::MAX),
        );
    }
    let _ = client.set_marks(
        &[(PLACE_SETTING, "opened")],
        &[(OPEN_SETTING, 1), (LIVED_SETTING, 0)],
    );
}

/// Приложение на экране (`true`) или свёрнуто (`false`).
///
/// Свёрнутое приложение iOS и Android вправе снять когда угодно, и это
/// не сбой: отметка снимается, и следующий запуск не считает это
/// смертью. Вернулось на экран — отметка ставится снова.
pub(crate) fn active<T: Transport>(client: &Client<T>, active: bool) {
    let _ = if active {
        client.set_marks(
            &[(PLACE_SETTING, "foreground")],
            &[
                (OPEN_SETTING, 1),
                (LIVED_SETTING, i64::try_from(lived()).unwrap_or(i64::MAX)),
            ],
        )
    } else {
        client.set_marks(&[], &[(OPEN_SETTING, 0)])
    };
}

/// Сбросить ограничитель записи — для проверок.
#[cfg(test)]
fn forget_throttle() {
    PLACE_WRITTEN.store(0, Ordering::Relaxed);
    if let Ok(mut last) = PLACE_LAST.lock() {
        last.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gasapp_net::client::{HttpRequest, HttpResponse};
    use gasapp_storage::Storage;
    use gasapp_types::GasAppError;

    struct NoNetwork;

    impl Transport for NoNetwork {
        fn execute(&self, _request: &HttpRequest) -> gasapp_types::Result<HttpResponse> {
            Err(GasAppError::Network)
        }
    }

    fn open_client(directory: &std::path::Path) -> Client<NoNetwork> {
        let path = directory.join("gasapp.db").to_string_lossy().into_owned();

        Client::new(NoNetwork, Storage::new(&path, &[0x5A; 32]).expect("база"))
    }

    /// Прогон, кончившийся чисто (приложение свернули), смертью не
    /// считается; прерванный на экране — считается, и место остаётся
    /// в замерах. Одно и то же место второй раз в базу не пишется.
    ///
    /// Одной проверкой, а не тремя: ограничитель записи и накопленные
    /// замеры — на весь процесс, и раздельные проверки мешали бы друг
    /// другу в параллельном прогоне.
    #[test]
    fn a_killed_run_is_named_at_the_next_start() {
        let directory = tempfile::tempdir().expect("каталог");
        let client = open_client(directory.path());
        forget_throttle();

        opened(&client);
        assert_eq!(client.setting_int(OPEN_SETTING, 0).expect("флаг"), 1);
        assert_eq!(
            client
                .setting_text(PLACE_SETTING)
                .expect("место")
                .as_deref(),
            Some("opened")
        );

        // Приложение свернули — прогон закрыт, следующий запуск спокоен.
        active(&client, false);
        opened(&client);
        assert!(
            !crate::perf::unsent_has("app died at"),
            "чистый уход смертью не считается"
        );

        // А теперь его убили на экране: отметка осталась открытой.
        active(&client, true);
        forget_throttle();
        note_place(&client, "health.rs:7 (plain)");
        let written = client.setting_text(PLACE_SETTING).expect("место");
        assert_eq!(written.as_deref(), Some("health.rs:7 (plain)"));

        // То же место второй раз не пишется: ограничитель не пускает.
        note_place(&client, "health.rs:7 (plain)");
        assert_eq!(client.setting_text(PLACE_SETTING).expect("место"), written);

        opened(&client);
        assert!(
            crate::perf::unsent_has("app died at health.rs:7 (plain)"),
            "место смерти попало в замеры"
        );
    }
}

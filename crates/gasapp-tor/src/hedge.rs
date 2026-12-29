// SPDX-License-Identifier: Apache-2.0

//! ⚡ Подстраховка запроса: нет ответа дольше обычного — та же копия идёт
//! запасным путём, заранее готовым, и побеждает первый ответивший.
//!
//! Через Tor у запроса бывает долгий хвост: обычно ответ за секунду, но
//! иногда цепочка медленная (перегружен узел) или мёртвая (скачок сотовой
//! сети). Прежде мост ждал её до «зависло» (`bridge::StallClock`, 10 с), и
//! лишь потом платформа повторяла запрос — сообщение уходило через 12–15 с,
//! а набранные за это время шли пачкой. Теперь через пару обычных кругов
//! без ответа (не раньше [`Hedging`] `floor`) копия уходит по цепочке из
//! запаса — с готовой цепочкой встречи, часто с уже открытым потоком, — и
//! ответ приходит той, что жива. Так делают gRPC (hedging) и большие
//! сервисы против медленного хвоста.
//!
//! Копия — только у запросов, повтор которых ничего не меняет
//! ([`Captured::begin`]): чтение и запечатанная отправка, если сервер
//! узнаёт повтор конверта (заголовок ответа `x-gasapp-once`). Чтение,
//! которое расходует ресурс получателя (одноразовый предключ, разрешение
//! на привязку), не копируется.
//!
//! 🔐 Что видит сервер: тот же запрос ещё раз, с другой цепочки. Обе
//! цепочки он связывает между собой — но лишь с тем, с чем уже связан сам
//! запрос: с разговором (одна цепочка на чат на минуту, `GROUP_MAX_AGE`)
//! либо с подписанным устройством. Нового о человеке копия не говорит.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::Duration;

/// Сколько последних кругов помнить для темпа.
const PACE_SAMPLES: usize = 16;

/// Копия — через столько обычных кругов (медиан недавних) без ответа.
const PACE_FACTOR: u32 = 2;

/// Самый большой запрос, который мост держит для копии. Конверт
/// сообщения — единицы КБ, серия из 32 — до сотен; вложения идут
/// отдельной загрузкой и сюда не попадают.
const MAX_COPY: usize = 512 * 1024;

/// Заголовок ответа: сервер узнаёт повтор запечатанного конверта и
/// отвечает на него тем же номером, не ставя второй
/// (`gasapp-server-api`, `ONCE_HEADER`).
const ONCE_HEADER: &str = "\r\nx-gasapp-once: 1";

/// Сколько начала ответа смотреть в поисках заголовков.
const HEAD_SCAN: usize = 4096;

/// Темп подстраховки одного вида путей (Tor либо напрямую).
pub(crate) struct Hedging {
    /// Раньше этого копию не слать: живой путь отвечает быстрее.
    floor: Duration,
    /// Позже этого не ждать: дальше — «зависло».
    ceiling: Duration,
    /// Раньше этого не открывать запасной поток, пока открывается свой
    /// ([`Hedging::connect_after`]).
    connect_floor: Duration,
    /// Время до первого байта ответа у недавних запросов.
    recent: Mutex<VecDeque<Duration>>,
    /// Последний ответ сервера говорил, что повтор конверта узнаётся.
    once: AtomicBool,
}

impl Hedging {
    pub(crate) const fn new(floor: Duration, ceiling: Duration) -> Self {
        Self {
            floor,
            ceiling,
            connect_floor: Duration::ZERO,
            recent: Mutex::new(VecDeque::new()),
            once: AtomicBool::new(false),
        }
    }

    /// Через сколько без ответа слать копию: вдвое дольше обычного круга,
    /// в пределах `floor..=ceiling`. Медленная, но живая сеть (3G) даёт
    /// долгие круги — и копия ждёт дольше, а не удваивает трафик зря.
    pub(crate) fn after(&self) -> Duration {
        let median = self.recent.lock().ok().and_then(|recent| {
            let mut sorted: Vec<Duration> = recent.iter().copied().collect();
            sorted.sort_unstable();
            sorted
                .len()
                .checked_div(2)
                .and_then(|middle| sorted.get(middle).copied())
        });
        median
            .map_or(self.floor, |median| median.saturating_mul(PACE_FACTOR))
            .max(self.floor)
            .min(self.ceiling)
    }

    /// Через сколько открытия потока открывать рядом запасной: вдвое дольше,
    /// чем у копии запроса, но не раньше `connect_floor`.
    pub(crate) fn connect_after(&self) -> Duration {
        self.after().saturating_mul(2).max(self.connect_floor)
    }

    /// Не раньше `floor` открывать запасной поток, пока свой открывается:
    /// построить путь дольше, чем получить по нему ответ.
    pub(crate) const fn with_connect_floor(mut self, floor: Duration) -> Self {
        self.connect_floor = floor;
        self
    }

    /// Ответ пришёл основным путём через `took` после запроса.
    pub(crate) fn record(&self, took: Duration) {
        if let Ok(mut recent) = self.recent.lock() {
            if recent.len() >= PACE_SAMPLES {
                recent.pop_front();
            }
            recent.push_back(took);
        }
    }

    /// Можно ли повторять запечатанную отправку.
    pub(crate) fn once(&self) -> bool {
        self.once.load(Ordering::Relaxed)
    }

    /// Начало ответа сервера: помнит, узнаёт ли сервер повтор конверта.
    /// Каждый ответ переписывает знание: узел без этого (старая версия
    /// посреди выкатки) сразу выключает копии отправок.
    pub(crate) fn learn(&self, response: &[u8]) {
        if !response.starts_with(b"HTTP/") {
            return;
        }
        let head = response
            .get(..response.len().min(HEAD_SCAN))
            .unwrap_or(response);
        let head = String::from_utf8_lossy(head).to_ascii_lowercase();
        let head = head.split("\r\n\r\n").next().unwrap_or_default();
        self.once
            .store(head.contains(ONCE_HEADER), Ordering::Relaxed);
    }
}

/// Запрос, который можно повторить копией: копится целиком, как ушёл.
pub(crate) struct Captured {
    bytes: Vec<u8>,
    /// Полная длина — заголовки и тело; `None` — заголовки ещё не дошли.
    total: Option<usize>,
}

impl Captured {
    /// Начало запроса — `None`, если такой запрос повторять нельзя.
    /// `once` — сервер узнаёт повтор конверта ([`Hedging::once`]).
    pub(crate) fn begin(chunk: &[u8], once: bool) -> Option<Self> {
        if !repeatable(chunk, once) {
            return None;
        }
        let mut captured = Self {
            bytes: Vec::new(),
            total: None,
        };
        captured.extend(chunk).then_some(captured)
    }

    /// Продолжение запроса (тело). `false` — повторять нельзя: длина тела
    /// неизвестна, запрос слишком велик либо за ним уже следующий.
    pub(crate) fn extend(&mut self, chunk: &[u8]) -> bool {
        if self.bytes.len().saturating_add(chunk.len()) > MAX_COPY {
            return false;
        }
        self.bytes.extend_from_slice(chunk);
        if self.total.is_none() {
            if let Some(end) = header_end(&self.bytes) {
                let Some(total) = self
                    .bytes
                    .get(..end)
                    .and_then(body_length)
                    .and_then(|body| end.checked_add(body))
                else {
                    return false;
                };
                self.total = Some(total);
            }
        }
        self.total.is_none_or(|total| self.bytes.len() <= total)
    }

    /// Запрос целиком — когда дошёл весь.
    pub(crate) fn whole(&self) -> Option<&[u8]> {
        (self.total == Some(self.bytes.len())).then_some(self.bytes.as_slice())
    }
}

/// Где кончаются заголовки (позиция после пустой строки).
fn header_end(bytes: &[u8]) -> Option<usize> {
    bytes
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .and_then(|position| position.checked_add(4))
}

/// Длина тела по заголовкам; `None` — длина неизвестна (`chunked`) либо
/// запрос ждёт разрешения (`Expect: 100-continue`): такой не повторить.
fn body_length(head: &[u8]) -> Option<usize> {
    let head = String::from_utf8_lossy(head).to_ascii_lowercase();
    let mut length = 0;
    for line in head.split("\r\n").skip(1) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        match name.trim() {
            "transfer-encoding" | "expect" => return None,
            "content-length" => length = value.trim().parse().ok()?,
            _ => {}
        }
    }
    Some(length)
}

/// Можно ли повторить запрос копией (долгий опрос и сокет уведомлений
/// отсеяны раньше: у них молчание — норма).
///
/// * Чтение — да, кроме того, что расходует ресурс: `…/bundle` выдаёт
///   одноразовый предключ получателя, `/v1/link/…` — забирает разрешение
///   на привязку устройства.
/// * Запечатанная отправка — только если сервер узнаёт повтор конверта:
///   иначе копия легла бы вторым конвертом, который получатель не
///   расшифрует.
/// * Остальное (запись, загрузки) — нет.
fn repeatable(chunk: &[u8], once: bool) -> bool {
    let line = chunk
        .split(|byte| *byte == b'\r')
        .next()
        .unwrap_or_default();
    let mut parts = line.split(|byte| *byte == b' ');
    let method = parts.next().unwrap_or_default();
    let target = parts.next().unwrap_or_default();
    let path = target
        .split(|byte| *byte == b'?')
        .next()
        .unwrap_or_default();
    match method {
        b"GET" | b"HEAD" => !path.ends_with(b"/bundle") && !path.starts_with(b"/v1/link/"),
        b"POST" => once && matches!(path, b"/v1/sealed/messages" | b"/v1/sealed/messages/batch"),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_and_sends_the_server_dedups_are_repeatable() {
        assert!(repeatable(
            b"GET /v1/discovery/username/bob HTTP/1.1\r\n",
            false
        ));
        assert!(repeatable(b"HEAD /health HTTP/1.1\r\n", false));
        assert!(!repeatable(b"POST /v1/sealed/messages HTTP/1.1\r\n", false));
        assert!(repeatable(b"POST /v1/sealed/messages HTTP/1.1\r\n", true));
        assert!(repeatable(
            b"POST /v1/sealed/messages/batch HTTP/1.1\r\n",
            true
        ));
        assert!(!repeatable(b"POST /v1/attachments HTTP/1.1\r\n", true));
        assert!(!repeatable(b"DELETE /v1/messages/x/y HTTP/1.1\r\n", true));
        assert!(
            !repeatable(b"GET /v1/keys/abc/bundle HTTP/1.1\r\n", true),
            "расходует предключ"
        );
        assert!(!repeatable(b"GET /v1/link/abc/grant HTTP/1.1\r\n", true));
    }

    #[test]
    fn a_request_is_kept_whole_across_chunks() {
        let mut captured = Captured::begin(
            b"POST /v1/sealed/messages HTTP/1.1\r\nContent-Length: 5\r\n\r\nab",
            true,
        )
        .expect("повторяемый");
        assert!(captured.whole().is_none(), "тело ещё не дошло");
        assert!(captured.extend(b"cde"));
        assert_eq!(
            captured.whole(),
            Some(&b"POST /v1/sealed/messages HTTP/1.1\r\nContent-Length: 5\r\n\r\nabcde"[..])
        );
        assert!(
            !captured.extend(b"GET / HTTP/1.1\r\n\r\n"),
            "за ним следующий"
        );

        let get = Captured::begin(b"GET /v1/kt/heads HTTP/1.1\r\nHost: x\r\n\r\n", false)
            .expect("чтение");
        assert!(get.whole().is_some(), "без тела — целиком сразу");
    }

    #[test]
    fn a_body_of_unknown_length_is_not_repeated() {
        assert!(Captured::begin(
            b"POST /v1/sealed/messages HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n",
            true
        )
        .is_none());
        assert!(
            Captured::begin(
                b"POST /v1/sealed/messages HTTP/1.1\r\nExpect: 100-continue\r\nContent-Length: 3\r\n\r\n",
                true
            )
            .is_none()
        );
    }

    #[test]
    fn the_pace_follows_recent_round_trips() {
        let hedging = Hedging::new(Duration::from_secs(2), Duration::from_secs(6));
        assert_eq!(hedging.after(), Duration::from_secs(2), "без замеров — пол");
        for _ in 0..PACE_SAMPLES {
            hedging.record(Duration::from_millis(1_500));
        }
        assert_eq!(hedging.after(), Duration::from_secs(3), "два обычных круга");
        for _ in 0..PACE_SAMPLES {
            hedging.record(Duration::from_secs(9));
        }
        assert_eq!(hedging.after(), Duration::from_secs(6), "не дольше потолка");
    }

    #[test]
    fn the_server_tells_whether_it_drops_duplicates() {
        let hedging = Hedging::new(Duration::from_secs(1), Duration::from_secs(2));
        assert!(!hedging.once());
        hedging.learn(b"HTTP/1.1 200 OK\r\nX-GasApp-Once: 1\r\ncontent-length: 2\r\n\r\n{}");
        assert!(hedging.once());
        hedging.learn(b"body bytes \r\nx-gasapp-once: 0");
        assert!(hedging.once(), "не начало ответа — не в счёт");
        hedging.learn(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nx-gasapp-once: 1");
        assert!(!hedging.once(), "в теле — не заголовок; узел без защиты");
    }
}

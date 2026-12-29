// SPDX-License-Identifier: Apache-2.0
//! Большие файлы частями: загрузка и скачивание вложений.
//!
//! # ⚡ Зачем
//!
//! Через Tor цепочка идёт со скоростью своего самого медленного узла, и
//! скорости соседних цепочек различаются в разы. Один поток — это одна
//! случайная цепочка на весь файл. Части по нескольким цепочкам
//! складывают их скорости.
//!
//! # Почему части разбирают, а не раздают
//!
//! Прежде файл делился на столько частей, сколько цепочек: быстрые
//! заканчивали и ждали самую медленную, и время файла было её временем.
//! Теперь частей больше, чем дорожек, и каждая дорожка берёт следующую,
//! как только управилась с прежней: быстрая цепочка успевает больше.
//!
//! Первые части маленькие: по ним за секунду-другую узнаётся темп каждой
//! цепочки. Явно медленная меняется на новую сразу ([`Board::laggards`]) —
//! живой замер через Tor: 60 КБ/с у трёх цепочек против 370 у четвёртой, и
//! видео ждало их до конца.
//!
//! # Обрыв и хвост
//!
//! Повторяется только недошедшая часть, и по новой цепочке: прежняя,
//! скорее всего, и оборвалась. Раньше сбой на последнем мегабайте видео
//! начинал загрузку заново.
//!
//! Последние части ждали бы самую медленную цепочку — а замолчавшую до
//! срока платформы, до двух минут. Поэтому свободная дорожка шлёт отставшую
//! часть ещё раз по своей, быстрой ([`Board::straggler`]): повтор безвреден,
//! засчитывается первая дошедшая, а отставший запрос обрывается
//! ([`Wire::abandon`]).
//!
//! # 🔐 Что видит сервер
//!
//! Что части — один файл: он и так видел это по адресу блоба. Поэтому
//! части одной дорожки идут одной цепочкой, а не каждая своей. Дорожки
//! разных файлов цепочек не делят.

use super::{
    canonical_attachment_id, check_status, parse, ApiClient, GasAppError, Grouping, HttpRequest,
    HttpResponse, Method, Result, Transport, SERIES_RETRY_AFTER, UPLOAD_POW_HEADER,
};
use std::collections::{HashMap, VecDeque};
use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

/// Заголовок с секретом загрузки частями (сервер: `uploads`).
pub const UPLOAD_ID_HEADER: &str = "x-gasapp-upload";

/// Заголовок с местом части: `номер/сколько/длина всего блоба`.
pub const UPLOAD_PART_HEADER: &str = "x-gasapp-upload-part";

/// С какой длины вложение идёт частями: меньше — один запрос быстрее, чем
/// постройка лишних цепочек.
pub const PARTS_FROM: usize = 1 << 20;

/// Цепочек одновременно. Больше не ускоряет: упирается в канал телефона, —
/// а запас прогретых цепочек тратит.
const CIRCUITS: usize = 4;

/// Дорожек одновременно — по две на цепочку. После каждой части дорожка
/// ждёт круг до сервера; пока ждёт одна, цепочку занимает вторая.
const LANES: usize = CIRCUITS * 2;

/// Дорожек на все файлы сразу. Мост ведёт не больше тридцати двух
/// соединений (`gasapp-tor`, `MAX_CONNECTIONS`), и файлы не должны занять
/// места сообщений.
const LANES_IN_ALL: usize = 12;

/// Меньше файлу не достаётся: одна дорожка — это снова одна случайная
/// цепочка.
const LANES_AT_LEAST: usize = 2;

/// Сколько частей приходится на дорожку после первой, пробной: больше
/// нуля, чтобы быстрые помогали медленным.
const PARTS_PER_LANE: usize = 1;

/// Часть не меньше: на каждую уходит круг до сервера. Такие же — первые,
/// пробные.
const MIN_PART: usize = 512 << 10;

/// Сколько цепочек одного файла можно сменить за медленность. Предел — на
/// случай сети, где медленны все: иначе она только и делала бы, что начинала
/// заново.
const SWAPS: usize = CIRCUITS;

/// Часть не больше: столько пропускает общий предел тела nginx (4 МБ), и
/// столько теряет обрыв.
const MAX_PART: usize = 2 << 20;

/// Попыток на одну часть. Паузы между ними — [`PAUSE`], двойная, тройная:
/// смена Wi-Fi на сотовую сеть укладывается.
const ATTEMPTS: u32 = 4;
const PAUSE: Duration = Duration::from_millis(if cfg!(test) { 5 } else { 700 });

/// Столько без единой дошедшей части — и второй сбой уже окончательный,
/// сколько бы попыток ни осталось: без сети каждая ждёт своего срока, и
/// человек минутами смотрел бы на замершее кольцо.
const GIVE_UP_AFTER: Duration = Duration::from_mins(1);

/// Часть отстала, если идёт вдвое дольше обычной, — но не раньше этого.
const STRAGGLER_FLOOR: Duration = Duration::from_millis(if cfg!(test) { 40 } else { 1_500 });

/// Ни одна часть ещё не дошла, и сравнивать не с чем: столько ждать, прежде
/// чем считать самую давнюю отставшей.
const STRAGGLER_BLIND: Duration = Duration::from_secs(12);

/// Как часто свободная дорожка смотрит, не отстал ли кто.
const STRAGGLER_CHECK: Duration = Duration::from_millis(if cfg!(test) { 5 } else { 100 });

/// Выполнение одного запроса на дорожке ([`Transport::lanes`]).
pub type Execute<'a> = dyn Fn(&HttpRequest) -> Result<HttpResponse> + 'a;

/// Что транспорт даёт дорожке.
#[derive(Clone, Copy)]
pub struct Wire<'a> {
    /// Выполнить запрос и дождаться ответа.
    pub execute: &'a Execute<'a>,
    /// Запросы группы больше не нужны: оборвать, если транспорт умеет. Не
    /// умеет — их просто дождутся.
    pub abandon: &'a (dyn Fn(u32) + 'a),
}

/// Дорожки в потоках: `count` одновременно, нулевая — в вызвавшем потоке
/// (платформа узнаёт по нему, чья это загрузка). Общая реализация
/// [`Transport::lanes`] для транспортов, которым можно звать `execute` из
/// нескольких потоков сразу.
pub fn threaded_lanes(
    count: usize,
    lane: &(dyn Fn(usize, &Wire<'_>) + Sync),
    execute: &(dyn Fn(&HttpRequest) -> Result<HttpResponse> + Sync),
    abandon: &(dyn Fn(u32) + Sync),
) {
    std::thread::scope(|scope| {
        for number in 1..count {
            scope.spawn(move || lane(number, &Wire { execute, abandon }));
        }
        lane(0, &Wire { execute, abandon });
    });
}

/// Чем кончилась попытка.
enum Step {
    /// С этой частью всё ясно: дошла или больше не нужна.
    Done,
    /// Сбой сети или перегрузка: повторить по новой цепочке.
    Again,
    /// Дальше незачем и остальным.
    Stop,
}

/// Одна попытка выполнить кусок работы.
struct Attempt<'a> {
    /// Группа изоляции: своя у дорожки и новая после каждого сбоя.
    group: u32,
    execute: &'a Execute<'a>,
}

impl Attempt<'_> {
    /// Выполняет запрос с версией протокола и группой этой попытки.
    fn send(&self, mut request: HttpRequest) -> Result<HttpResponse> {
        request.group = self.group;
        super::announce(&mut request);
        let response = (self.execute)(&request)?;
        super::note_upgrade(&response);
        Ok(response)
    }
}

/// Часть в пути.
struct Flight {
    piece: usize,
    /// Которая это попытка; у копии вдогонку — та же, что у отставшей.
    tries: u32,
    group: u32,
    since: Instant,
    /// Вдогонку уже послана копия.
    doubled: bool,
}

/// Кто что несёт: общая доска дорожек.
struct Board {
    /// Сколько килобайт в каждой части.
    sizes: Vec<u32>,
    /// Ждущие части: номер и которая это попытка.
    waiting: VecDeque<(usize, u32)>,
    flying: Vec<Flight>,
    /// Оборванные группы: по ним больше ничего не пойдёт.
    dropped: Vec<u32>,
    arrived: Vec<bool>,
    /// Сколько частей ещё не дошло.
    left: usize,
    /// Темп дошедших: сколько шёл килобайт.
    paces: Vec<Duration>,
    /// Темп цепочек — по последней части группы.
    pace: HashMap<u32, Duration>,
    /// Сколько ещё цепочек можно сменить.
    swaps: usize,
    /// Когда дошла последняя.
    progressed: Instant,
    stopped: bool,
}

impl Board {
    /// `sizes` — длина каждой части в байтах.
    fn new(sizes: impl Iterator<Item = usize>) -> Self {
        let sizes: Vec<u32> = sizes
            .map(|size| u32::try_from(size.div_ceil(1024)).unwrap_or(u32::MAX))
            .collect();
        let pieces = sizes.len();
        Self {
            sizes,
            waiting: (0..pieces).map(|piece| (piece, 1)).collect(),
            flying: Vec::new(),
            dropped: Vec::new(),
            arrived: vec![false; pieces],
            left: pieces,
            paces: Vec::new(),
            pace: HashMap::new(),
            swaps: SWAPS,
            progressed: Instant::now(),
            stopped: false,
        }
    }

    fn has_arrived(&self, piece: usize) -> bool {
        self.arrived.get(piece).copied().unwrap_or(true)
    }

    /// С частью всё ясно: ждать её больше не нужно.
    fn settle(&mut self, piece: usize) {
        if let Some(arrived) = self.arrived.get_mut(piece) {
            *arrived = true;
        }
        self.left = self.left.saturating_sub(1);
    }

    fn is_over(&self) -> bool {
        self.stopped || self.left == 0
    }

    /// Часть, которой пора послать копию вдогонку по цепочке `own`: сначала
    /// та, которую эта цепочка точно донесёт раньше, иначе — просто
    /// отставшая.
    fn straggler(&mut self, own: u32) -> Option<&mut Flight> {
        if let Some(index) = self.overtaken(own) {
            return self.flying.get_mut(index);
        }
        let late: Vec<bool> = self
            .flying
            .iter()
            .map(|flight| self.is_late(flight))
            .collect();
        self.flying
            .iter_mut()
            .zip(late)
            .filter(|(flight, late)| *late && !flight.doubled)
            .map(|(flight, _)| flight)
            .min_by_key(|flight| flight.since)
    }

    /// Сколько килобайт в части; `0` — не торопить.
    fn size(&self, piece: usize) -> u32 {
        self.sizes.get(piece).copied().unwrap_or(0)
    }

    /// Идёт ли часть вдвое дольше обычного.
    fn is_late(&self, flight: &Flight) -> bool {
        if self.size(flight.piece) == 0 {
            return false;
        }
        let mut paces = self.paces.clone();
        paces.sort_unstable();
        let patience = paces
            .get(paces.len().div_euclid(2))
            .map_or(STRAGGLER_BLIND, |usual| {
                usual
                    .saturating_mul(self.size(flight.piece))
                    .saturating_mul(2)
                    .max(STRAGGLER_FLOOR)
            });
        flight.since.elapsed() >= patience
    }

    /// ⚡ Цепочки, которые пора сменить: часть опаздывает вдвое, а работы ещё
    /// много. Их запросы обрываются, и части берут новые цепочки. Под конец,
    /// когда ждущих частей нет, лучше копия ([`Self::straggler`]): она не
    /// теряет того, что медленная уже перенесла.
    ///
    /// Ни одна часть ещё не дошла — сравнивать не с чем: медленна, может быть,
    /// сама сеть, и смена только потеряла бы переданное.
    fn laggards(&mut self) -> Vec<u32> {
        if self.paces.is_empty() || self.waiting.is_empty() || self.is_over() {
            return Vec::new();
        }
        let mut groups: Vec<u32> = self
            .flying
            .iter()
            .filter(|flight| !self.dropped.contains(&flight.group) && self.is_late(flight))
            .map(|flight| flight.group)
            .collect();
        groups.sort_unstable();
        groups.dedup();
        groups.truncate(self.swaps);
        self.swaps = self.swaps.saturating_sub(groups.len());
        self.dropped.extend_from_slice(&groups);
        groups
    }

    /// ⚡ Часть на медленной цепочке, которую `own` донесёт заметно раньше.
    /// Темп обеих известен по прошлым частям, и ждать, пока медленная
    /// отстанет, незачем. Цепочки равны (узок сам канал телефона) — копий
    /// нет, и лишнего трафика тоже.
    fn overtaken(&self, own: u32) -> Option<usize> {
        let mine = *self.pace.get(&own)?;
        self.flying
            .iter()
            .enumerate()
            .filter(|(_, flight)| !flight.doubled && flight.group != own)
            .filter_map(|(index, flight)| {
                let size = self.size(flight.piece);
                let usual = self.pace.get(&flight.group)?.saturating_mul(size);
                let ahead = usual.checked_sub(flight.since.elapsed())?;
                // Выигрыш меньше четверти копии не стоит.
                let copy = mine.saturating_mul(size);
                let worth = copy.saturating_add(copy.checked_div(4)?);
                (ahead > worth).then_some((index, ahead))
            })
            .max_by_key(|&(_, ahead)| ahead)
            .map(|(index, _)| index)
    }

    /// Группы, в которых ждать больше нечего: всё, что они несут, дошло
    /// другими.
    fn needless(&mut self) -> Vec<u32> {
        let mut groups: Vec<u32> = self
            .flying
            .iter()
            .filter(|flight| {
                self.is_over()
                    || self
                        .flying
                        .iter()
                        .filter(|other| other.group == flight.group)
                        .all(|other| self.has_arrived(other.piece))
            })
            .map(|flight| flight.group)
            .collect();
        groups.sort_unstable();
        groups.dedup();
        self.dropped.extend_from_slice(&groups);
        groups
    }
}

/// Доска и звонок о том, что на ней что-то изменилось.
struct Crew {
    board: Mutex<Board>,
    changed: Condvar,
}

impl Crew {
    /// Следующая часть дорожке — ждущая либо отставшая у соседа; `None` —
    /// работы больше не будет. `group` выбирает цепочку; ей говорят, какие не
    /// годятся: оборванные и та, по которой идёт отставшая, — копия по той же
    /// самой ничего не ускорит.
    ///
    /// Нулевая дорожка берёт с конца, остальные с начала: файл лежит
    /// последним и, если он идёт одним запросом, достаётся вызвавшему потоку,
    /// — по нему платформа показывает ход.
    fn next(&self, number: usize, group: &mut dyn FnMut(&[u32]) -> u32) -> Option<Ticket> {
        let mut board = self.board.lock().ok()?;
        loop {
            if board.is_over() {
                return None;
            }
            let taken = if number == 0 {
                board.waiting.pop_back()
            } else {
                board.waiting.pop_front()
            };
            let found = match taken {
                // Пока часть ждала повтора, дошла её копия.
                Some((piece, _)) if board.has_arrived(piece) => continue,
                Some((piece, tries)) => Some((piece, tries, group(&board.dropped))),
                // Ждать некого: сосед, у которого часть сорвётся, сам её и
                // повторит.
                None if board.flying.is_empty() => return None,
                None => {
                    let mut unfit = board.dropped.clone();
                    let own = group(&unfit);
                    board.straggler(own).map(|flight| {
                        flight.doubled = true;
                        unfit.push(flight.group);
                        (flight.piece, flight.tries, group(&unfit))
                    })
                }
            };
            if let Some((piece, tries, group)) = found {
                let stale = board.progressed.elapsed() >= GIVE_UP_AFTER;
                board.flying.push(Flight {
                    piece,
                    tries,
                    group,
                    since: Instant::now(),
                    doubled: false,
                });
                return Some(Ticket {
                    piece,
                    tries,
                    group,
                    last: tries >= ATTEMPTS || (stale && tries > 1),
                });
            }
            board = self.changed.wait_timeout(board, STRAGGLER_CHECK).ok()?.0;
        }
    }

    /// Пауза перед повтором — короче, если часть дошла копией.
    fn rest(&self, ticket: &Ticket) {
        let until = Instant::now()
            .checked_add(PAUSE.saturating_mul(ticket.tries))
            .unwrap_or_else(Instant::now);
        let Ok(mut board) = self.board.lock() else {
            return;
        };
        while !board.is_over()
            && !board.has_arrived(ticket.piece)
            && !board.dropped.contains(&ticket.group)
        {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return;
            }
            let Ok((next, _)) = self.changed.wait_timeout(board, left) else {
                return;
            };
            board = next;
        }
    }

    /// Чем кончилась часть. `lost` спрашивается, когда она потеряна
    /// окончательно — и попытки вышли, и копии её в пути нет: `Step::Done` —
    /// остальным продолжать, иначе остановиться. Возвращает группы, которые
    /// больше не нужны.
    ///
    /// 🔴 Решает доска, а не сама попытка: оборванная за ненадобностью копия —
    /// тоже сбой сети, и файл, который уже дошёл, по ней считался бы
    /// неудачей.
    fn land(
        &self,
        number: usize,
        ticket: &Ticket,
        step: &Step,
        lost: &dyn Fn() -> Step,
    ) -> Vec<u32> {
        let Ok(mut board) = self.board.lock() else {
            return Vec::new();
        };
        let landed = board
            .flying
            .iter()
            .position(|flight| flight.piece == ticket.piece && flight.group == ticket.group)
            .map(|index| board.flying.swap_remove(index));
        let known = board.has_arrived(ticket.piece);
        if let (Step::Done, Some(flight)) = (step, &landed) {
            let pace = flight.since.elapsed().checked_div(board.size(flight.piece));
            if let Some(pace) = pace {
                board.pace.insert(flight.group, pace);
                if !known {
                    board.paces.push(pace);
                }
            }
        }
        // Цепочку сменили за медленность — это не сбой, и попытка не в счёт.
        let swapped = board.dropped.contains(&ticket.group);
        match step {
            Step::Stop => board.stopped = true,
            Step::Done | Step::Again if known => {}
            Step::Done => {
                board.settle(ticket.piece);
                board.progressed = Instant::now();
            }
            Step::Again => {
                let other = board
                    .flying
                    .iter_mut()
                    .find(|flight| flight.piece == ticket.piece);
                if let Some(other) = other {
                    // Вторая такая же ещё в пути: ждать её — и, если отстанет,
                    // догонять снова.
                    other.doubled = false;
                } else if ticket.last && !swapped {
                    match lost() {
                        Step::Done => board.settle(ticket.piece),
                        Step::Again | Step::Stop => board.stopped = true,
                    }
                } else {
                    let more = u32::from(!swapped);
                    let again = (ticket.piece, ticket.tries.saturating_add(more));
                    if number == 0 {
                        board.waiting.push_back(again);
                    } else {
                        board.waiting.push_front(again);
                    }
                }
            }
        }
        let mut needless = board.needless();
        needless.extend(board.laggards());
        drop(board);
        self.changed.notify_all();
        needless
    }
}

/// Дорожки, занятые файлами этого клиента.
#[derive(Default)]
pub(super) struct LanesInUse(AtomicUsize);

impl LanesInUse {
    /// Занимает до `wanted` дорожек — сколько есть, но не меньше
    /// [`LANES_AT_LEAST`].
    fn take(&self, wanted: usize) -> LanesTaken<'_> {
        let mut granted = 0;
        let _ = self
            .0
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |busy| {
                let free = LANES_IN_ALL.saturating_sub(busy).max(LANES_AT_LEAST);
                granted = wanted.min(free);
                Some(busy.saturating_add(granted))
            });
        LanesTaken { all: self, granted }
    }
}

struct LanesTaken<'a> {
    all: &'a LanesInUse,
    granted: usize,
}

impl Drop for LanesTaken<'_> {
    fn drop(&mut self) {
        self.all.0.fetch_sub(self.granted, Ordering::AcqRel);
    }
}

/// Что дорожке нести.
struct Ticket {
    piece: usize,
    tries: u32,
    group: u32,
    last: bool,
}

/// Выполняет `jobs` на дорожках транспорта; `true` — ясно со всеми.
///
/// У каждой — длина в байтах: по ней сравнивается темп цепочек. `0` — не
/// торопить: копий и смены цепочки не будет.
/// `lost` — что делать, когда одна потеряна окончательно ([`Crew::land`]).
fn run<T: Transport, J: Copy + Send + Sync>(
    transport: &T,
    in_use: &LanesInUse,
    label: &str,
    jobs: &[(J, usize)],
    work: &(dyn Fn(J, &Attempt<'_>) -> Step + Sync),
    lost: &(dyn Fn(J) -> Step + Sync),
) -> bool {
    let crew = Crew {
        board: Mutex::new(Board::new(jobs.iter().map(|&(_, size)| size))),
        changed: Condvar::new(),
    };
    let lane = |number: usize, wire: &Wire<'_>| {
        // Вторая дорожка той же цепочки держится первой, пока та не подвела.
        let mut circuit = 0u32;
        loop {
            let mut group = |unfit: &[u32]| loop {
                let name = format!("{label}/{}/{circuit}", number % CIRCUITS);
                let group = Grouping::number(&name);
                if !unfit.contains(&group) {
                    return group;
                }
                circuit = circuit.saturating_add(1);
            };
            let Some(ticket) = crew.next(number, &mut group) else {
                return;
            };
            let Some(&(job, _)) = jobs.get(ticket.piece) else {
                return;
            };
            let step = work(
                job,
                &Attempt {
                    group: ticket.group,
                    execute: wire.execute,
                },
            );
            if matches!(step, Step::Again) {
                circuit = circuit.saturating_add(1);
                if !ticket.last {
                    crew.rest(&ticket);
                }
            }
            for needless in crew.land(number, &ticket, &step, &|| lost(job)) {
                (wire.abandon)(needless);
            }
        }
    };
    let lanes = in_use.take(jobs.len().min(LANES));
    transport.lanes(lanes.granted, &lane);
    drop(lanes);

    crew.board.into_inner().is_ok_and(|board| board.left == 0)
}

/// Кладёт в `slot`, если там пусто: первое найденное и есть ответ.
fn settle<V>(slot: &Mutex<Option<V>>, value: V) {
    if let Ok(mut slot) = slot.lock() {
        slot.get_or_insert(value);
    }
}

fn taken<V>(slot: Mutex<Option<V>>) -> Option<V> {
    slot.into_inner().ok().flatten()
}

/// Части блоба длины `len`: начало и длина, подряд и без пропусков.
/// Пусто — одним запросом.
///
/// Пробные — в начале и одна в конце: нулевая дорожка берёт оттуда.
fn parts_of(len: usize) -> Vec<(usize, usize)> {
    if len < PARTS_FROM {
        return Vec::new();
    }
    let trial = LANES.saturating_mul(MIN_PART);
    let size = len
        .saturating_sub(trial)
        .div_ceil(LANES.saturating_mul(PARTS_PER_LANE))
        .clamp(MIN_PART, MAX_PART);
    let last = len.saturating_sub(MIN_PART);
    let mut parts = Vec::new();
    let mut start = 0usize;
    while start < len {
        let length = if parts.len() < LANES.saturating_sub(1) || start >= last {
            MIN_PART.min(len.saturating_sub(start))
        } else {
            size.min(last.saturating_sub(start))
        };
        parts.push((start, length));
        start = start.saturating_add(length);
    }
    parts
}

/// Кусок загрузки: файл `file` целиком либо его часть `part`.
#[derive(Clone, Copy)]
struct Piece {
    file: usize,
    part: Option<usize>,
}

/// Загружаемый файл: содержимое, его части и то, что о нём узнали.
struct Upload {
    payload: Vec<u8>,
    parts: Vec<(usize, usize)>,
    /// Секрет загрузки, hex, и он же байтами — для proof-of-work.
    id: [u8; 16],
    outcome: Mutex<Option<Result<String>>>,
}

impl Upload {
    fn is_settled(&self) -> bool {
        self.outcome.lock().is_ok_and(|outcome| outcome.is_some())
    }

    /// Запрос с куском и решённой за него работой.
    ///
    /// ⚡ Работа решается здесь, на дорожке, а не до начала загрузки: пока
    /// считается одна часть, соседние уже идут.
    fn request(&self, part: Option<usize>) -> Result<HttpRequest> {
        let mut headers = Vec::with_capacity(4);
        let (path, body, challenge) = match part {
            None => (
                "/v1/attachments/blob",
                self.payload.clone(),
                crate::pow::upload_challenge(&self.payload),
            ),
            Some(index) => {
                let &(start, length) = self.parts.get(index).ok_or(GasAppError::Malformed)?;
                let body = self
                    .payload
                    .get(start..start.saturating_add(length))
                    .ok_or(GasAppError::Malformed)?
                    .to_vec();
                let place = crate::pow::PartPlace {
                    upload: self.id,
                    index: u32::try_from(index).map_err(|_| GasAppError::Malformed)?,
                    count: u32::try_from(self.parts.len()).map_err(|_| GasAppError::Malformed)?,
                    total: self.payload.len() as u64,
                };
                let mut id = String::with_capacity(32);
                for byte in self.id {
                    let _ = write!(id, "{byte:02x}");
                }
                headers.push((UPLOAD_ID_HEADER.to_owned(), id));
                headers.push((
                    UPLOAD_PART_HEADER.to_owned(),
                    format!("{}/{}/{}", place.index, place.count, place.total),
                ));
                let challenge = crate::pow::upload_part_challenge(&place, &body);
                ("/v1/attachments/part", body, challenge)
            }
        };
        let nonce = crate::pow::solve(&challenge, crate::pow::upload_difficulty(body.len()))
            .ok_or(GasAppError::Crypto)?;
        headers.push((UPLOAD_POW_HEADER.to_owned(), nonce.to_string()));

        Ok(HttpRequest {
            method: Method::Post,
            path: path.to_owned(),
            body: None,
            binary_body: Some(body),
            headers,
            anonymous: true,
            group: 0,
        })
    }
}

impl<T: Transport> ApiClient<T> {
    /// Загружает зашифрованные вложения — **без подписи**; ответ на каждое —
    /// его адрес — на своём месте. Большие идут частями (см. модуль).
    ///
    /// `ids` — по 16 случайных байт на вложение: секрет, по которому сервер
    /// складывает части вместе. Живёт одну загрузку.
    ///
    /// # 🔐 Почему анонимно
    ///
    /// Прежде загрузка была подписана устройством, и сервер помнил,
    /// кто и в какой час прислал каждый файл. Теперь право на место
    /// доказывается proof-of-work над самим блобом
    /// (`pow::upload_challenge`), и загрузчик серверу неизвестен.
    ///
    /// # Errors
    ///
    /// На каждое вложение своя: [`GasAppError::Network`] при сбое
    /// соединения; [`GasAppError::Malformed`] — сервер вернул не адрес.
    pub fn upload_attachments(&self, uploads: Vec<(Vec<u8>, [u8; 16])>) -> Vec<Result<String>> {
        let by_parts = self.parts_allowed();
        let files: Vec<Upload> = uploads
            .into_iter()
            .map(|(payload, id)| Upload {
                parts: if by_parts {
                    parts_of(payload.len())
                } else {
                    Vec::new()
                },
                payload,
                id,
                outcome: Mutex::new(None),
            })
            .collect();
        let refused = AtomicBool::new(false);
        run(
            &self.transport,
            &self.lanes_in_use,
            &upload_label(&files),
            &pieces_of(&files, |_| true),
            &|piece, attempt| upload_piece(&files, piece, attempt, &refused),
            &|piece| lose_upload(&files, piece),
        );

        // Частей сервер не принял (прежняя версия) — эти файлы целиком.
        if refused.into_inner() {
            self.refuse_parts();
            let whole: Vec<Upload> = files
                .into_iter()
                .map(|upload| Upload {
                    parts: Vec::new(),
                    ..upload
                })
                .collect();
            run(
                &self.transport,
                &self.lanes_in_use,
                &upload_label(&whole),
                &pieces_of(&whole, |upload| !upload.is_settled()),
                &|piece, attempt| upload_piece(&whole, piece, attempt, &AtomicBool::new(false)),
                &|piece| lose_upload(&whole, piece),
            );
            return outcomes(whole);
        }

        outcomes(files)
    }

    /// Принимает ли сервер части: не отвечал «не знаю» последние
    /// [`SERIES_RETRY_AFTER`].
    fn parts_allowed(&self) -> bool {
        self.parts_refused_at.lock().map_or(true, |refused| {
            refused.is_none_or(|at| at.elapsed() >= SERIES_RETRY_AFTER)
        })
    }

    fn refuse_parts(&self) {
        if let Ok(mut refused) = self.parts_refused_at.lock() {
            *refused = Some(Instant::now());
        }
    }

    /// Скачивает вложение известной длины: большое — частями (`Range`)
    /// по нескольким цепочкам Tor сразу (см. модуль). Сервер без `Range`
    /// отвечает блобом целиком (`200`) — он и принимается.
    ///
    /// 🔐 Части — анонимные запросы, как и целый блоб. Подменённую или
    /// переставленную часть выдаст проверка тегов (`open_file`): номер
    /// чанка — в его nonce.
    ///
    /// # Errors
    ///
    /// [`GasAppError::Network`] — вложения нет, оно истекло, либо часть
    /// не дошла и после повторов; [`GasAppError::Malformed`] — сервер
    /// отдал часть не той длины.
    pub fn download_attachment_sized(
        &self,
        attachment_id: &str,
        expected_len: usize,
    ) -> Result<Vec<u8>> {
        let parts = parts_of(expected_len);
        if parts.len() < 2 {
            return self.download_attachment(attachment_id);
        }
        let attachment_id = canonical_attachment_id(attachment_id)?;
        let download = Download {
            path: format!("/v1/attachments/blob/{attachment_id}"),
            received: parts.iter().map(|_| Mutex::new(None)).collect(),
            outcome: Mutex::new(None),
        };

        let pieces: Vec<_> = parts
            .iter()
            .enumerate()
            .map(|(index, &range)| ((index, range), range.1))
            .collect();
        let complete = run(
            &self.transport,
            &self.lanes_in_use,
            &format!("download{attachment_id}"),
            &pieces,
            &|(index, range), attempt| download.piece(index, range, attempt),
            // Без любой части блоба нет.
            &|_| Step::Stop,
        );
        if let Some(outcome) = taken(download.outcome) {
            return outcome;
        }
        if !complete {
            return Err(GasAppError::Network);
        }

        let mut blob = Vec::with_capacity(expected_len);
        for part in download.received {
            blob.extend_from_slice(&taken(part).ok_or(GasAppError::Network)?);
        }
        Ok(blob)
    }
}

/// Скачиваемый блоб.
struct Download {
    path: String,
    received: Vec<Mutex<Option<Vec<u8>>>>,
    /// Ответ, полученный раньше всех частей: отказ либо блоб целиком.
    outcome: Mutex<Option<Result<Vec<u8>>>>,
}

impl Download {
    fn piece(&self, index: usize, (start, length): (usize, usize), attempt: &Attempt<'_>) -> Step {
        let end = start.saturating_add(length).saturating_sub(1);
        let answer = attempt.send(HttpRequest {
            method: Method::Get,
            path: self.path.clone(),
            body: None,
            binary_body: None,
            headers: vec![("range".to_owned(), format!("bytes={start}-{end}"))],
            anonymous: true,
            group: 0,
        });
        let refusal = match answer {
            Ok(response) if response.status == 206 && response.binary_body.len() == length => {
                if let Some(slot) = self.received.get(index) {
                    settle(slot, response.binary_body);
                }
                return Step::Done;
            }
            // Сервер без `Range` — блоб целиком: он и есть ответ.
            Ok(response) if response.status == 200 => Ok(response.binary_body),
            Ok(response) => Err(check_status(&response)
                .err()
                .unwrap_or(GasAppError::Malformed)),
            Err(error) => Err(error),
        };
        // Не дошла либо узел занят — повторится.
        if matches!(refusal, Err(GasAppError::Network)) {
            return Step::Again;
        }
        settle(&self.outcome, refusal);
        Step::Stop
    }
}

/// Кусок загрузки `piece` из `files`. `refused` — частей сервер не знает.
fn upload_piece(
    files: &[Upload],
    piece: Piece,
    attempt: &Attempt<'_>,
    refused: &AtomicBool,
) -> Step {
    let Some(upload) = files.get(piece.file) else {
        return Step::Stop;
    };
    // Судьба файла уже решена (одна из частей получила отказ) — его
    // остальные части не нужны, а соседние файлы идут дальше.
    if upload.is_settled() {
        return Step::Done;
    }
    let answer = upload
        .request(piece.part)
        .and_then(|request| attempt.send(request));
    let outcome = match answer {
        Ok(response) if (200..300).contains(&response.status) => {
            if piece.part.is_none() {
                parse::<String>(&response)
            } else {
                match parse::<Option<String>>(&response) {
                    Ok(Some(location)) => Ok(location),
                    // Часть легла, файл ещё не собран.
                    Ok(None) => return Step::Done,
                    Err(error) => Err(error),
                }
            }
        }
        // Места на сервере нет либо файл велик: целиком будет то же самое.
        Ok(response)
            if piece.part.is_some() && !matches!(response.status, 413 | 429 | 500..=599) =>
        {
            refused.store(true, Ordering::Relaxed);
            return Step::Stop;
        }
        Ok(response) if response.status == 507 => Err(GasAppError::Network),
        Ok(response) => match check_status(&response) {
            Err(GasAppError::Network) => return Step::Again,
            Err(error) => Err(error),
            Ok(()) => Err(GasAppError::Malformed),
        },
        Err(GasAppError::Network) => return Step::Again,
        Err(error) => Err(error),
    };
    settle(&upload.outcome, outcome);
    Step::Done
}

/// Часть не дошла окончательно: её файл не загружен, а соседние идут дальше.
fn lose_upload(files: &[Upload], piece: Piece) -> Step {
    if let Some(upload) = files.get(piece.file) {
        settle(&upload.outcome, Err(GasAppError::Network));
    }
    Step::Done
}

/// Что делать с файлами: каждый целиком либо по его частям.
///
/// Целый файл не торопят: копия на медленной сети заняла бы её вдвое.
fn pieces_of(files: &[Upload], wanted: impl Fn(&Upload) -> bool) -> Vec<(Piece, usize)> {
    files
        .iter()
        .enumerate()
        .filter(|(_, upload)| wanted(upload))
        .flat_map(|(file, upload)| {
            let parts = upload.parts.len();
            (0..parts.max(1)).map(move |part| {
                let piece = Piece {
                    file,
                    part: (parts > 0).then_some(part),
                };
                let size = upload.parts.get(part).map_or(0, |&(_, length)| length);
                (piece, size)
            })
        })
        .collect()
}

fn outcomes(files: Vec<Upload>) -> Vec<Result<String>> {
    files
        .into_iter()
        .map(|upload| taken(upload.outcome).unwrap_or(Err(GasAppError::Network)))
        .collect()
}

fn upload_label(files: &[Upload]) -> String {
    let mut label = "upload".to_owned();
    for byte in files.iter().flat_map(|upload| upload.id) {
        let _ = write!(label, "{byte:02x}");
    }
    label
}

#[cfg(test)]
// `manual_assert_eq`: блобы по мегабайту, и `assert_eq!` печатал бы их целиком.
#[allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::manual_assert_eq,
    clippy::too_many_lines,
    clippy::unnecessary_wraps,
    clippy::unwrap_used
)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    const ID: &str = "3f2504e0-4f89-11d3-9a0c-0305e82c3301";

    fn bytes(len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| u8::try_from(i.rem_euclid(251)).unwrap_or(0))
            .collect()
    }

    fn header<'a>(request: &'a HttpRequest, name: &str) -> Option<&'a str> {
        request
            .headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    fn answer(status: u16, body: String, binary_body: Vec<u8>) -> Result<HttpResponse> {
        Ok(HttpResponse {
            status,
            body,
            binary_body,
        })
    }

    /// Чем сервер-двойник отличается от исправного.
    #[derive(Default)]
    struct Quirks {
        /// Частей и `Range` не знает (прежняя версия).
        old: bool,
        /// Столько первых запросов оборвётся.
        cut: usize,
        /// Отказ на блоб целиком такой длины.
        refuse_whole: Option<(usize, u16)>,
        /// Отказ на любую часть.
        refuse_part: Option<u16>,
        /// Первая встреченная цепочка медленная: не отвечает, пока не
        /// спросят столько частей.
        first_circuit_waits_for: usize,
        /// Первая встреченная цепочка молчит, пока её не оборвут.
        first_circuit_hangs: bool,
        /// Первая встреченная цепочка отвечает только после того, как
        /// вдогонку пришла копия её части, — а копия срывается.
        copies_fail: bool,
    }

    /// Сервер вложений: дорожки ходят к нему одновременно.
    #[derive(Default)]
    struct Blobs {
        quirks: Quirks,
        blob: Vec<u8>,
        cut: AtomicUsize,
        /// Путь и цепочка каждого запроса.
        seen: Mutex<Vec<(String, u32)>>,
        parts: Mutex<HashMap<String, BTreeMap<u32, Vec<u8>>>>,
        whole: Mutex<Vec<Vec<u8>>>,
        /// Сколько раз присылали каждую часть.
        places: Mutex<HashMap<String, usize>>,
        /// Группы, запросов которых больше не ждут.
        dropped: Mutex<Vec<u32>>,
        bell: Condvar,
    }

    impl Blobs {
        fn with(quirks: Quirks) -> Self {
            Self {
                quirks,
                ..Self::default()
            }
        }

        fn paths(&self, path: &str) -> usize {
            let seen = self.seen.lock().unwrap();
            seen.iter().filter(|(seen, _)| seen == path).count()
        }

        /// Собранные из частей файлы.
        fn assembled(&self) -> Vec<Vec<u8>> {
            let parts = self.parts.lock().unwrap();
            parts
                .values()
                .map(|parts| parts.values().flatten().copied().collect())
                .collect()
        }
    }

    impl Transport for Blobs {
        fn execute(&self, request: &HttpRequest) -> Result<HttpResponse> {
            assert!(request.anonymous, "вложения — без подписи");
            assert_ne!(request.group, 0, "у дорожки своя цепочка");
            assert!(header(request, super::super::PROTOCOL_HEADER).is_some());
            let first = {
                let mut seen = self.seen.lock().unwrap();
                seen.push((request.path.clone(), request.group));
                seen[0].1
            };
            self.bell.notify_all();
            // Дольше ждать нечего: событие, которого ждут, не наступило.
            let hung = Duration::from_mins(1);
            if request.group == first {
                let enough = self.quirks.first_circuit_waits_for;
                let seen = self.seen.lock().unwrap();
                let (seen, _) = self
                    .bell
                    .wait_timeout_while(seen, hung, |seen| seen.len() < enough)
                    .unwrap();
                assert!(seen.len() >= enough, "быстрые дорожки остановились");
            }
            if self.quirks.first_circuit_hangs && request.group == first {
                let dropped = self.dropped.lock().unwrap();
                let (dropped, _) = self
                    .bell
                    .wait_timeout_while(dropped, hung, |dropped| !dropped.contains(&first))
                    .unwrap();
                assert!(dropped.contains(&first), "зависший запрос не оборван");
                return Err(GasAppError::Network);
            }
            if self.cut.fetch_add(1, Ordering::Relaxed) < self.quirks.cut {
                return Err(GasAppError::Network);
            }
            if request.method == Method::Get {
                if self.quirks.old {
                    return answer(200, String::new(), self.blob.clone());
                }
                let range = header(request, "range").expect("заголовок Range");
                let (start, end) = range
                    .strip_prefix("bytes=")
                    .and_then(|range| range.split_once('-'))
                    .expect("bytes=a-b");
                let (start, end): (usize, usize) = (start.parse().unwrap(), end.parse().unwrap());
                return answer(206, String::new(), self.blob[start..=end].to_vec());
            }

            let body = request.binary_body.clone().expect("тело");
            let nonce: u64 = header(request, UPLOAD_POW_HEADER).unwrap().parse().unwrap();
            let paid = |challenge: &[u8]| {
                let hash = crate::pow::hash(challenge, nonce);
                let zeros = u128::from_be_bytes(hash[..16].try_into().unwrap()).leading_zeros();
                zeros >= crate::pow::upload_difficulty(body.len())
            };
            if request.path == "/v1/attachments/blob" {
                assert!(paid(&crate::pow::upload_challenge(&body)), "работа");
                if let Some((len, status)) = self.quirks.refuse_whole {
                    if len == body.len() {
                        return answer(status, String::new(), Vec::new());
                    }
                }
                self.whole.lock().unwrap().push(body);
                return answer(200, format!("\"{ID}\""), Vec::new());
            }
            if self.quirks.old {
                return answer(404, String::new(), Vec::new());
            }
            if let Some(status) = self.quirks.refuse_part {
                return answer(status, String::new(), Vec::new());
            }
            if self.quirks.copies_fail {
                let place = header(request, UPLOAD_PART_HEADER).unwrap().to_owned();
                let mut places = self.places.lock().unwrap();
                let times = places.entry(place.clone()).or_insert(0);
                *times += 1;
                if *times == 2 {
                    self.bell.notify_all();
                    return Err(GasAppError::Network);
                }
                if request.group == first {
                    let (places, _) = self
                        .bell
                        .wait_timeout_while(places, hung, |places| places[&place] < 2)
                        .unwrap();
                    assert!(places[&place] >= 2, "копии вдогонку не было");
                }
            }
            let id = header(request, UPLOAD_ID_HEADER).unwrap().to_owned();
            let place: Vec<u64> = header(request, UPLOAD_PART_HEADER)
                .unwrap()
                .split('/')
                .map(|field| field.parse().unwrap())
                .collect();
            let (index, count) = (
                u32::try_from(place[0]).unwrap(),
                u32::try_from(place[1]).unwrap(),
            );
            let place = crate::pow::PartPlace {
                upload: std::array::from_fn(|i| {
                    u8::from_str_radix(&id[i * 2..i * 2 + 2], 16).unwrap()
                }),
                index,
                count,
                total: place[2],
            };
            assert!(
                paid(&crate::pow::upload_part_challenge(&place, &body)),
                "работа"
            );
            let mut parts = self.parts.lock().unwrap();
            let parts = parts.entry(id).or_default();
            parts.insert(index, body);
            let complete = parts.len() == usize::try_from(count).unwrap();
            let body = if complete {
                assert_eq!(
                    parts.values().map(Vec::len).sum::<usize>() as u64,
                    place.total
                );
                format!("\"{ID}\"")
            } else {
                "null".to_owned()
            };
            answer(200, body, Vec::new())
        }

        fn lanes(&self, count: usize, lane: &(dyn Fn(usize, &Wire<'_>) + Sync)) {
            threaded_lanes(count, lane, &|request| self.execute(request), &|group| {
                self.dropped.lock().unwrap().push(group);
                self.bell.notify_all();
            });
        }
    }

    /// Части покрывают блоб подряд, без пропусков, не больше предела
    /// балансировщика; маленькое идёт целиком.
    #[test]
    fn parts_cover_the_blob() {
        assert!(parts_of(PARTS_FROM.saturating_sub(1)).is_empty());
        for len in [PARTS_FROM, 3_145_745, 10 << 20, 64 << 20, 105_906_181] {
            let parts = parts_of(len);
            assert!((2..=128).contains(&parts.len()), "{len}: {parts:?}");
            let mut next = 0;
            for &(start, length) in &parts {
                assert_eq!(start, next, "{len}: {parts:?}");
                assert!(length > 0 && length <= MAX_PART, "{len}: {parts:?}");
                next = start.saturating_add(length);
            }
            assert_eq!(next, len);
        }
    }

    /// ⚡ Быстрая цепочка перехватывает часть у медленной сразу, не дожидаясь,
    /// пока та отстанет; у равной не перехватывает, а копия — одна.
    #[test]
    fn a_fast_circuit_overtakes_a_slow_one_at_once() {
        const FAST: u32 = 1;
        const SLOW: u32 = 2;
        const NEW: u32 = 3;
        const PART: usize = 1 << 20;
        let mut board = Board::new([PART; 4].into_iter());
        for (piece, group) in [(0, SLOW), (1, SLOW), (2, FAST), (3, NEW)] {
            board.flying.push(Flight {
                piece,
                tries: 1,
                group,
                since: Instant::now(),
                doubled: false,
            });
        }
        // О темпе ещё ничего не известно — перехватывать не у кого.
        assert!(board.overtaken(FAST).is_none());
        board.pace.insert(FAST, Duration::from_millis(20));
        board.pace.insert(SLOW, Duration::from_millis(120));

        assert!(board.overtaken(SLOW).is_none(), "медленной незачем");
        assert!(board.overtaken(NEW).is_none(), "свой темп неизвестен");
        for _ in 0..2 {
            let flight = board.straggler(FAST).expect("есть что перехватить");
            assert_eq!(flight.group, SLOW);
            flight.doubled = true;
        }
        assert!(board.overtaken(FAST).is_none(), "копия уже послана");

        board.pace.insert(SLOW, Duration::from_millis(22));
        board.flying[0].doubled = false;
        assert!(board.overtaken(FAST).is_none(), "разница невелика");
    }

    /// ⚡ Явно медленная цепочка меняется, пока работы ещё много; под конец —
    /// нет, и не больше отведённого числа раз. Целый файл не торопят.
    #[test]
    fn a_slow_circuit_is_swapped_while_there_is_work() {
        const PART: usize = 1 << 20;
        let long_ago = Instant::now()
            .checked_sub(Duration::from_secs(30))
            .expect("часы идут давно");
        let mut board = Board::new([PART, PART, PART, PART, 0].into_iter());
        board.waiting.truncate(1);
        for (piece, group, since) in [(1, 7, long_ago), (2, 7, long_ago), (3, 8, Instant::now())] {
            board.flying.push(Flight {
                piece,
                tries: 1,
                group,
                since,
                doubled: false,
            });
        }
        assert!(board.laggards().is_empty(), "сравнивать ещё не с чем");
        // Обычная часть идёт десять секунд: тридцать — вдвое дольше.
        board.paces = vec![Duration::from_millis(10); 3];
        assert_eq!(board.laggards(), [7], "две части — одна цепочка");
        assert!(board.laggards().is_empty(), "уже сменена");
        assert_eq!(board.swaps, SWAPS - 1);

        board.flying[0].group = 9;
        let waiting = std::mem::take(&mut board.waiting);
        assert!(board.laggards().is_empty(), "под конец — копия, не смена");
        board.waiting = waiting;
        board.flying[0].piece = 4;
        assert!(board.laggards().is_empty(), "целый файл не торопят");
        board.flying[0].piece = 1;
        board.swaps = 0;
        assert!(board.laggards().is_empty(), "смены кончились");
    }

    /// Несколько файлов делят дорожки: первый берёт своё, следующим —
    /// остаток, но не меньше двух; закончил — вернул.
    #[test]
    fn files_share_the_lanes() {
        let all = LanesInUse::default();
        let first = all.take(LANES);
        assert_eq!(first.granted, LANES);
        let second = all.take(LANES);
        assert_eq!(second.granted, LANES_IN_ALL - LANES);
        let third = all.take(LANES);
        assert_eq!(third.granted, LANES_AT_LEAST);
        assert_eq!(all.take(1).granted, 1, "малому файлу хватает одной");
        drop((first, second, third));
        assert_eq!(all.take(LANES).granted, LANES);
    }

    /// Файл уходит частями, оборвавшиеся повторяются по новой цепочке, а
    /// превью рядом — одним запросом.
    #[test]
    fn a_file_goes_in_parts_and_a_preview_whole() {
        let api = ApiClient::new(Blobs::with(Quirks {
            cut: 3,
            ..Quirks::default()
        }));
        let file = bytes(5_242_883);
        let sent = api.upload_attachments(vec![(bytes(900), [1; 16]), (file.clone(), [2; 16])]);

        assert!(
            matches!(&sent[..], [Ok(a), Ok(b)] if a == ID && b == ID),
            "{sent:?}"
        );
        assert!(api.transport.assembled() == [file], "файл собран не тот");
        let whole = api.transport.whole.lock().unwrap().clone();
        assert!(!whole.is_empty() && whole.iter().all(|sent| *sent == bytes(900)));
        let circuits: std::collections::HashSet<u32> = {
            let seen = api.transport.seen.lock().unwrap();
            seen.iter().map(|&(_, group)| group).collect()
        };
        assert!(
            circuits.len() > CIRCUITS && circuits.len() <= LANES + 3,
            "цепочек четыре, после обрыва — новая: {}",
            circuits.len()
        );
    }

    /// Прежний сервер частей не знает: файл уходит целиком, а следующий —
    /// сразу целиком, без пробы.
    #[test]
    fn an_older_server_gets_the_file_whole() {
        let api = ApiClient::new(Blobs::with(Quirks {
            old: true,
            ..Quirks::default()
        }));
        let file = bytes(1_500_000);

        let sent = api.upload_attachments(vec![(bytes(900), [1; 16]), (file.clone(), [2; 16])]);
        assert!(matches!(&sent[..], [Ok(_), Ok(_)]), "{sent:?}");
        let tried = api.transport.paths("/v1/attachments/part");
        assert!((1..=LANES).contains(&tried), "проб: {tried}");
        assert_eq!(
            api.transport
                .whole
                .lock()
                .unwrap()
                .iter()
                .filter(|whole| **whole == file)
                .count(),
            1
        );

        assert!(api.upload_attachments(vec![(file, [3; 16])])[0].is_ok());
        assert_eq!(api.transport.paths("/v1/attachments/part"), tried);
    }

    /// Сбой одного файла соседнему не мешает; отказ «места нет» целиком не
    /// повторяется.
    #[test]
    fn one_file_does_not_stop_another() {
        let api = ApiClient::new(Blobs::with(Quirks {
            refuse_whole: Some((900, 503)),
            ..Quirks::default()
        }));
        let sent = api.upload_attachments(vec![(bytes(900), [1; 16]), (bytes(1 << 20), [2; 16])]);
        assert!(
            matches!(&sent[..], [Err(GasAppError::Network), Ok(_)]),
            "{sent:?}"
        );
        assert!(api.transport.paths("/v1/attachments/blob") >= usize::try_from(ATTEMPTS).unwrap());

        let api = ApiClient::new(Blobs::with(Quirks {
            refuse_part: Some(507),
            ..Quirks::default()
        }));
        let sent = api.upload_attachments(vec![(bytes(3 << 20), [2; 16])]);
        assert!(matches!(&sent[..], [Err(GasAppError::Network)]), "{sent:?}");
        assert_eq!(api.transport.paths("/v1/attachments/blob"), 0);
        assert!(api.transport.paths("/v1/attachments/part") <= LANES);
    }

    /// ⚡ Быстрые дорожки забирают работу у медленной, а не ждут её.
    #[test]
    fn fast_circuits_take_work_from_a_slow_one() {
        let parts = parts_of(6 << 20).len();
        let api = ApiClient::new(Blobs {
            blob: bytes(6 << 20),
            quirks: Quirks {
                first_circuit_waits_for: parts,
                ..Quirks::default()
            },
            ..Blobs::default()
        });
        let got = api.download_attachment_sized(ID, 6 << 20).expect("собран");
        assert!(got == api.transport.blob, "части сложены не по порядку");

        let seen = api.transport.seen.lock().unwrap();
        let slow = seen.iter().filter(|(_, group)| *group == seen[0].1).count();
        let fair = parts.div_euclid(CIRCUITS);
        assert!(slow < fair, "медленной досталось {slow} из {parts}");
    }

    /// ⚡ Замолчавшую цепочку не ждут: её части доносят соседи, а её запросы
    /// обрываются — и при скачивании, и при загрузке.
    #[test]
    fn a_silent_circuit_does_not_hold_the_file() {
        let hung = || Blobs {
            blob: bytes(6 << 20),
            quirks: Quirks {
                first_circuit_hangs: true,
                ..Quirks::default()
            },
            ..Blobs::default()
        };
        let api = ApiClient::new(hung());
        let got = api.download_attachment_sized(ID, 6 << 20).expect("собран");
        assert!(got == api.transport.blob);

        let api = ApiClient::new(hung());
        let file = bytes(3 << 20);
        let sent = api.upload_attachments(vec![(file.clone(), [2; 16])]);
        assert!(matches!(&sent[..], [Ok(_)]), "{sent:?}");
        assert!(api.transport.assembled() == [file]);
    }

    /// 🔴 Сорвавшаяся копия — не провал файла: отставшая часть ещё в пути и
    /// доходит (живой замер через Tor, 2026-12-29).
    #[test]
    fn a_failed_copy_does_not_fail_the_file() {
        let api = ApiClient::new(Blobs::with(Quirks {
            copies_fail: true,
            ..Quirks::default()
        }));
        let file = bytes(6 << 20);
        let sent = api.upload_attachments(vec![(file.clone(), [2; 16])]);
        assert!(matches!(&sent[..], [Ok(_)]), "{sent:?}");
        assert!(api.transport.assembled() == [file]);
    }

    /// Блоб из `Range`-ответов: обрывы повторяются; сервер без `Range`
    /// отдаёт блоб целиком; сеть, которой нет, — ошибка, а не вечность.
    #[test]
    fn a_sized_download_assembles_ranges() {
        let blob = bytes(5_242_883);
        let run = |quirks: Quirks| {
            let api = ApiClient::new(Blobs {
                blob: blob.clone(),
                quirks,
                ..Blobs::default()
            });
            let got = api.download_attachment_sized(ID, blob.len());
            let asked = api.transport.seen.lock().unwrap().len();
            (got, asked)
        };

        let (got, asked) = run(Quirks {
            cut: 2,
            ..Quirks::default()
        });
        assert!(got.expect("собран") == blob);
        let expected = parts_of(blob.len()).len() + 2;
        // Сверх повторов — разве что копии отставших, по одной на дорожку.
        assert!((expected..=expected + LANES).contains(&asked), "{asked}");

        let (got, _) = run(Quirks {
            old: true,
            ..Quirks::default()
        });
        assert!(got.expect("целиком") == blob);

        let (got, asked) = run(Quirks {
            cut: usize::MAX,
            ..Quirks::default()
        });
        assert!(matches!(got, Err(GasAppError::Network)));
        assert!(asked <= LANES * usize::try_from(ATTEMPTS).unwrap());
    }
}

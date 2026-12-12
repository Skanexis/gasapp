// SPDX-License-Identifier: AGPL-3.0-only

//! WebSocket-хаб: уведомления о новых конвертах.
//!
//! # Что делает хаб
//!
//! Держит соединения устройств и сообщает им, что в очереди появился
//! конверт. Клиент, попросивший об этом при подключении (заголовок
//! [`PUSH_HEADER`], приложение с 1.3), получает сами конверты — тот же
//! шифр, что отдал бы `GET /v1/messages/{device}`; прежний клиент — одно
//! слово [`NOTIFY`] и забирает очередь запросом.
//!
//! # Почему теперь доставка, а не только уведомление
//!
//! Прежде конверт по сокету не передавался: считалось, что момент
//! доставки выдаёт серверу присутствие получателя. Но клиент по
//! уведомлению забирает очередь **сразу** — за доли секунды, — и сервер
//! видел то же время по запросу `GET`. Доставка по сокету не сообщает ему
//! ничего нового (сокет и так подписан устройством, сервер и так знает,
//! что оно подключено), а убирает круг запроса — через Tor это 0,3–1 с
//! на каждое входящее. Конверт — тот же шифр: сервер, Apple и Google
//! содержимого не видят, и в системные уведомления он не попадает.
//!
//! # Чего хаб не хранит
//!
//! Списка «кто онлайн» за пределами времени жизни соединения. Карта
//! очищается при разрыве, и после перезапуска сервера от неё не
//! остаётся ничего — присутствие пользователей не должно переживать
//! процесс, который его наблюдает.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::Response;
use tokio::sync::{broadcast, mpsc, Mutex};
use uuid::Uuid;

/// Сообщение, уходящее клиенту по сокету.
///
/// Ровно одно слово: конверт ждёт. Ни идентификатора конверта, ни
/// отправителя, ни количества — всё это сервер знает, но передавать
/// по сокету не обязан, а значит не передаёт.
const NOTIFY: &str = "envelope";

/// Заголовок подключения: «присылай конверты, а не только уведомление».
pub const PUSH_HEADER: &str = "x-gasapp-ws";

/// Значение [`PUSH_HEADER`] для доставки конвертов.
const PUSH_ENVELOPES: &str = "envelopes";

/// Сколько конвертов за одно сообщение сокета.
// Окно — сотня: выборка берёт самые старые конверты очереди, и уже
// переданные по сокету, но ещё не подтверждённые пропускаются. При окне
// в 25 серия входящих, обогнавшая подтверждения на 25, переставала
// приходить по сокету (новое не попадало в выборку), и клиент забирал её
// запросом — через Tor плюс круг. Объём пачки по-прежнему ограничен
// `PUSH_MAX_BYTES`; пропущенные в него не входят.
const PUSH_LIMIT: i64 = 100;

/// Предел одного сообщения сокета: больше — остальное клиент заберёт
/// запросом (`more`).
const PUSH_MAX_BYTES: usize = 768 * 1024;

/// Сколько уже переданных по этому соединению конвертов помнить, чтобы
/// не слать их снова, пока клиент не подтвердил.
const PUSHED_MEMORY: usize = 2048;

/// Как часто сервер пингует сокет. Без этого простаивающее соединение
/// кончалось по таймауту чтения клиента (90 с) и открывалось заново через
/// Tor — секунды, пока новое не доходит; ping держит и цепочку Tor, и
/// промежуточные узлы, а мёртвое соединение клиент замечает по его
/// отсутствию.
const KEEPALIVE: std::time::Duration = std::time::Duration::from_secs(25);

/// Размер очереди уведомлений на устройство.
///
/// Уведомления неразличимы между собой, поэтому копить их незачем:
/// клиент, получивший одно, заберёт из очереди всё, что там есть.
/// Единица означает «сообщи один раз и не накапливай».
const NOTIFY_QUEUE: usize = 1;

/// Сколько звонков помнит общая рассылка ([`Hub::bell`]). Ждущий,
/// отставший от неё, просто перечитывает очередь: пропущенный звонок
/// значит «посмотри ещё раз», и посмотреть лишний раз безвредно.
const BELL_QUEUE: usize = 256;

/// Карта подключённых устройств.
pub struct Hub {
    /// Отправители уведомлений по устройствам.
    ///
    /// `Mutex`, а не `RwLock`: операции короткие, а запись происходит
    /// при каждом подключении и отключении — то есть не реже чтения.
    connections: Mutex<HashMap<Uuid, Connection>>,

    /// Счётчик соединений: даёт каждому подключению свой номер.
    ///
    /// Нужен, чтобы отключение убирало **своё** соединение, а не то,
    /// что лежит в карте сейчас. Подробности — в [`Hub::disconnect`].
    next_connection: AtomicU64,

    /// Общий звонок: тот же сигнал, что уходит в сокет, но для тех, кто
    /// ждёт ответа на запрос очереди ([`Hub::bell`]). Один канал на узел,
    /// а не запись на устройство: ждущие сами отбирают свой номер, и
    /// карте нечего чистить за теми, кто ушёл по таймауту.
    bell: broadcast::Sender<Uuid>,
}

impl Default for Hub {
    fn default() -> Self {
        Self {
            connections: Mutex::new(HashMap::new()),
            next_connection: AtomicU64::new(0),
            bell: broadcast::channel(BELL_QUEUE).0,
        }
    }
}

/// Одно зарегистрированное соединение.
#[derive(Debug)]
struct Connection {
    /// Номер, выданный при подключении.
    id: u64,

    /// Куда слать уведомления.
    sender: mpsc::Sender<()>,
}

impl Hub {
    /// Создаёт пустой хаб.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Сообщает устройству, что для него есть конверт.
    ///
    /// Молча ничего не делает, если устройство не подключено: это
    /// штатный случай, а не ошибка — конверт останется в очереди
    /// до следующего запроса клиента.
    pub async fn notify(&self, device_id: Uuid) {
        // Ждущим ответа на запрос очереди — тот же звонок. Ошибка значит
        // «никто не ждёт»: это штатный случай.
        let _ = self.bell.send(device_id);

        let connections = self.connections.lock().await;

        if let Some(connection) = connections.get(&device_id) {
            // `try_send`, а не `send`: очередь размером в одно
            // уведомление уже полна, значит клиент ещё не забрал
            // предыдущее, и второе ничего не добавит. Ждать здесь
            // означало бы задержать ответ отправителю из-за того,
            // что получатель читает медленно.
            let _ = connection.sender.try_send(());
        }
    }

    /// Приёмник общего звонка: по нему ждёт долгий опрос очереди
    /// (`GET /v1/messages/{device}?wait=…`).
    ///
    /// 🔐 Звонок несёт только номер устройства, и ждущий отбирает свой:
    /// подписаться на чужой сигнал нельзя — запрос очереди проверяет
    /// подпись устройства, а номер берётся из её результата.
    ///
    /// Подписываться нужно **до** первого чтения очереди: конверт,
    /// пришедший между чтением и подпиской, иначе дождался бы таймаута.
    #[must_use]
    pub fn bell(&self) -> broadcast::Receiver<Uuid> {
        self.bell.subscribe()
    }

    /// Регистрирует устройство и возвращает приёмник уведомлений
    /// вместе с номером соединения.
    async fn connect(&self, device_id: Uuid) -> (u64, mpsc::Receiver<()>) {
        let (sender, receiver) = mpsc::channel(NOTIFY_QUEUE);
        let id = self.next_connection.fetch_add(1, Ordering::Relaxed);
        let mut connections = self.connections.lock().await;

        // Повторное подключение вытесняет прежнее: устройство одно,
        // и два сокета к нему означают, что старый уже мёртв, просто
        // разрыв ещё не заметили.
        connections.insert(device_id, Connection { id, sender });

        (id, receiver)
    }

    /// Подключает устройство — для интеграционных тестов.
    ///
    /// Отдельный метод, а не публичный `connect`: соединение обязано
    /// заводиться только обработчиком сокета, который снимает его при
    /// разрыве. Публичный `connect` позволил бы оставить в карте
    /// запись, которую никто не уберёт.
    #[cfg(feature = "test-hub")]
    pub async fn connect_for_test(&self, device_id: Uuid) -> mpsc::Receiver<()> {
        self.connect(device_id).await.1
    }
    /// Убирает **своё** соединение из карты.
    ///
    /// # Почему номер, а не просто удаление по ключу
    ///
    /// Прежде здесь стоял `connections.remove(&device_id)`, и это
    /// давало бесплатный отказ в обслуживании (находка внутреннего
    /// пентеста, раздел 23.6):
    ///
    /// 1. жертва держит сокет, в карте лежит её отправитель;
    /// 2. чужак открывает сокет на тот же `device_id` и вытесняет её
    ///    запись — до появления подписи выше это мог сделать любой;
    /// 3. отправитель жертвы уничтожается, её `recv()` возвращает
    ///    `None`, цикл завершается и вызывает `disconnect`;
    /// 4. `disconnect` удаляет по ключу — то есть стирает запись
    ///    **чужака**.
    ///
    /// В карте не остаётся никого. Жертва переподключается, и цикл
    /// повторяется; уведомления не приходят ни ей, ни кому-либо ещё.
    ///
    /// Подпись на сокете закрывает шаг 2, но не сам дефект: те же
    /// четыре шага разыгрываются без всякого злого умысла, когда
    /// клиент переподключается раньше, чем заметил разрыв старого
    /// соединения. Поэтому удаление сверяется с номером.
    async fn disconnect(&self, device_id: Uuid, connection_id: u64) {
        let mut connections = self.connections.lock().await;

        if connections
            .get(&device_id)
            .is_some_and(|connection| connection.id == connection_id)
        {
            connections.remove(&device_id);
        }
    }

    /// Закрывает сокет удалённого устройства.
    ///
    /// 🔐 Вызывается после удаления аккаунта, отключения устройства и
    /// перепривязки аккаунта, а по каналу [`EVICT_CHANNEL`] — и после
    /// заморозки или блокировки в админ-центре (аудит 2026-11-28; через
    /// [`evict_everywhere`] — на всех узлах). Без этого сокет,
    /// открытый до удаления, продолжал бы жить: подпись проверяется
    /// один раз, при апгрейде, и переставшее существовать устройство
    /// так и получало бы уведомления — то есть удаление аккаунта
    /// не прекращало бы поток метаданных о нём.
    ///
    /// В отличие от `Hub::disconnect` удаляет безусловно: здесь
    /// закрывается любое соединение по этому идентификатору, потому
    /// что права на него больше нет ни у кого.
    ///
    /// Сам цикл сокета завершится сам: отправитель уничтожается
    /// вместе с записью, и `recv()` на той стороне вернёт `None`.
    pub async fn evict(&self, device_id: Uuid) {
        self.connections.lock().await.remove(&device_id);
    }

    /// Сколько устройств подключено.
    ///
    /// Только для тестов и метрик процесса: наружу это число не
    /// отдаётся — оно говорит о том, сколько людей сейчас в сети.
    #[must_use]
    pub async fn connected(&self) -> usize {
        self.connections.lock().await.len()
    }
}

/// Обработчик апгрейда до WebSocket.
///
/// # 🔐 Требует подпись устройства
///
/// Прежде её здесь не было, и довод в комментарии звучал так: по сокету
/// не уходит ничего, кроме слова «envelope», поэтому чужак узнает лишь
/// то, что кому-то пришёл конверт. Довод неверен, и раздел 15 плана
/// объясняет, почему: **метаданные — это и есть время**.
///
/// Уведомление в секунду `t` сообщает наблюдателю, что **вот этот**
/// человек получил сообщение в секунду `t`. За сутки такой поток даёт
/// распорядок дня; за двумя аккаунтами сразу — ещё и то, переписываются
/// ли они между собой (приход коррелирует с отправкой). Содержимое для
/// этого не нужно.
///
/// Атака стоила ровно два анонимных запроса:
///
/// 1. `GET /v1/discovery/username/{имя}` отдаёт `device_ids` без всякой
///    аутентификации;
/// 2. `GET /v1/ws/{device_id}` открывает поток уведомлений этого
///    устройства кому угодно.
///
/// Тот же самый риск уже был описан на соседнем маршруте — у
/// `register_push_token` стоит: «без подписи любой мог бы привязать свой
/// токен к чужому устройству и получать сигнал о каждом входящем
/// сообщении, то есть наблюдать активность собеседника, не читая
/// переписки». Сокет давал ровно это, только без возни с токеном.
///
/// Подпись — та же, что на остальных маршрутах ([`crate::authz`]):
/// апгрейд начинается обычным `GET`, поэтому заголовки
/// `x-gasapp-signature` и `x-gasapp-issued-at` ставятся как везде.
pub async fn websocket_handler(
    upgrade: WebSocketUpgrade,
    State(state): State<Arc<crate::routes::AppState>>,
    device: crate::authz::AuthenticatedDevice,
    headers: HeaderMap,
) -> Response {
    let push = headers
        .get(PUSH_HEADER)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.trim() == PUSH_ENVELOPES)
        // Конверты — только клиенту, прошедшему проверку версии (сам
        // сокет от неё освобождён: прежние приложения открывают его без
        // заголовка версии).
        && crate::upgrade::protocol_ok(&headers, state.min_client_protocol);
    // Идентификатор берётся из результата проверки, а не из пути.
    // Значения совпадают по построению (экстрактор читает путь), но
    // источником обязан быть проверенный: иначе будущая правка
    // экстрактора разошлась бы с этим обработчиком молча.
    let device_id = device.device_id;

    // 🔐 Клиент по сокету присылает только управляющие кадры (pong, close)
    // и подтверждения приёма ([`SocketAck`]): предел — на них, а не
    // умолчания (сообщение до 64 МБ, кадр до 16 МБ), с которыми любой
    // бесплатный аккаунт заставлял узел буферизовать их в память.
    upgrade
        .max_message_size(MAX_CLIENT_FRAME_BYTES)
        .max_frame_size(MAX_CLIENT_FRAME_BYTES)
        .on_upgrade(move |socket| handle_socket(socket, state, device_id, push))
}

/// Наибольший кадр от клиента: подтверждение [`MAX_SOCKET_ACKS`]
/// конвертов — около 4 КБ, управляющим кадрам хватает 125 байт.
const MAX_CLIENT_FRAME_BYTES: usize = 8192;

/// Сколько конвертов подтверждается одним кадром сокета: пачка доставки
/// ([`PUSH_LIMIT`]).
const MAX_SOCKET_ACKS: usize = 100;

/// Подтверждение приёма кадром сокета: `{"ack":["uuid",…]}`.
///
/// Прежде клиент подтверждал отдельным запросом — через Tor это круг до
/// того, как уйдут две галочки собеседнику. По открытому сокету — без
/// запроса. 🔐 Сокет подписан устройством ([`websocket_handler`]): удаляются
/// только его конверты, как у `POST /v1/messages/{устройство}/ack`.
#[derive(Debug, serde::Deserialize)]
struct SocketAck {
    ack: Vec<Uuid>,
}

/// Ведёт одно соединение.
async fn handle_socket(
    mut socket: WebSocket,
    state: Arc<crate::routes::AppState>,
    device_id: Uuid,
    push: bool,
) {
    let (connection_id, mut notifications) = state.hub.connect(device_id).await;
    let mut pushed = std::collections::HashSet::new();

    // Доставка конвертами: сразу при подключении — то, что ждало, пока
    // приложение было закрыто, приходит без отдельного запроса.
    if push
        && send_envelopes(&mut socket, &state, device_id, &mut pushed, true)
            .await
            .is_err()
    {
        state.hub.disconnect(device_id, connection_id).await;
        return;
    }

    let mut keepalive = tokio::time::interval(KEEPALIVE);
    // Первый ping — через период, а не сразу.
    keepalive.reset();
    keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            // Поддержание соединения.
            _ = keepalive.tick() => {
                if socket.send(Message::Ping(Vec::new())).await.is_err() {
                    break;
                }
            }

            // Уведомление о конверте.
            notify = notifications.recv() => {
                if notify.is_none() {
                    break;
                }

                let sent = if push {
                    send_envelopes(&mut socket, &state, device_id, &mut pushed, false).await
                } else {
                    socket.send(Message::Text(NOTIFY.to_owned())).await.map_err(|_| ())
                };
                if sent.is_err() {
                    break;
                }
            }

            // Входящие кадры от клиента: подтверждения приёма
            // ([`SocketAck`]), остальное — управляющие кадры. Читать их
            // нужно и ради закрытия соединения и пингов.
            incoming = socket.recv() => {
                match incoming {
                    // Закрытие, ошибка или конец потока — соединение
                    // кончилось, дальше слушать нечего.
                    None | Some(Err(_) | Ok(Message::Close(_))) => break,
                    Some(Ok(Message::Text(text))) if push => {
                        acknowledge(&state, device_id, &text, &mut pushed).await;
                    }
                    Some(Ok(_)) => {}
                }
            }
        }
    }

    state.hub.disconnect(device_id, connection_id).await;
}

/// Подтверждение кадром сокета: разобрать и удалить подтверждённые
/// конверты устройства. Негодный кадр и сбой базы — молча: не
/// подтверждённое придёт снова и будет подтверждено повторно.
async fn acknowledge(
    state: &crate::routes::AppState,
    device_id: Uuid,
    text: &str,
    pushed: &mut std::collections::HashSet<Uuid>,
) {
    let Some(ids) = parse_ack(text) else {
        return;
    };
    if gasapp_server_db::repo::acknowledge_envelopes(&state.pool, device_id, &ids)
        .await
        .is_ok()
    {
        // Удалённые больше не придут — помнить их незачем.
        for id in &ids {
            pushed.remove(id);
        }
    }
}

/// Конверты из кадра подтверждения; `None` — не подтверждение, пусто либо
/// больше [`MAX_SOCKET_ACKS`].
fn parse_ack(text: &str) -> Option<Vec<Uuid>> {
    let frame = serde_json::from_str::<SocketAck>(text).ok()?;
    (!frame.ack.is_empty() && frame.ack.len() <= MAX_SOCKET_ACKS).then_some(frame.ack)
}

/// Отправляет клиенту ждущие конверты одним сообщением сокета:
/// `{"envelopes":[…],"more":bool}`. Уже переданные по этому соединению
/// не повторяются; не уложились в предел — `more`, остальное клиент
/// заберёт запросом. Сбой базы — прежнее слово-уведомление. `always` —
/// при подключении: и пустая пачка, по ней клиент знает, что забрал всё,
/// и не спрашивает очередь запросом.
async fn send_envelopes(
    socket: &mut WebSocket,
    state: &crate::routes::AppState,
    device_id: Uuid,
    pushed: &mut std::collections::HashSet<Uuid>,
    always: bool,
) -> Result<(), ()> {
    if pushed.len() > PUSHED_MEMORY {
        pushed.clear();
    }
    // Уже переданные по этому соединению база не читает вовсе.
    let except: Vec<Uuid> = pushed.iter().copied().collect();
    let Ok(envelopes) =
        gasapp_server_db::repo::fetch_envelopes_except(&state.pool, device_id, PUSH_LIMIT, &except)
            .await
    else {
        return socket
            .send(Message::Text(NOTIFY.to_owned()))
            .await
            .map_err(|_| ());
    };
    let full = i64::try_from(envelopes.len()).unwrap_or(i64::MAX) >= PUSH_LIMIT;
    let mut items = Vec::new();
    let mut size = 0usize;
    let mut truncated = false;
    for envelope in envelopes {
        if pushed.contains(&envelope.envelope_id) {
            continue;
        }
        let ciphertext = hex::encode(&envelope.ciphertext);
        size = size.saturating_add(ciphertext.len()).saturating_add(96);
        if !items.is_empty() && size > PUSH_MAX_BYTES {
            truncated = true;
            break;
        }
        pushed.insert(envelope.envelope_id);
        items.push(crate::routes::EnvelopeResponse {
            envelope_id: envelope.envelope_id,
            ciphertext,
            queued_at_bucketed: envelope.queued_at_bucketed,
        });
    }
    if items.is_empty() && !truncated && !full && !always {
        return Ok(());
    }
    // `ack` — узел принимает подтверждения кадром сокета ([`SocketAck`]):
    // клиент подтверждает по сокету, только увидев его (прежний узел кадр
    // проигнорировал бы, и конверты приходили бы снова).
    let body = serde_json::json!({ "envelopes": items, "more": truncated || full, "ack": true });
    socket
        .send(Message::Text(body.to_string()))
        .await
        .map_err(|_| ())
}

/// Канал `LISTEN/NOTIFY`, по которому узлы обмениваются уведомлениями.
///
/// Имя фиксировано и общее для всех узлов: они слушают один канал
/// и рассылают в него же.
pub const NOTIFY_CHANNEL: &str = "gasapp_envelope";

/// Рассылает уведомление всем узлам кластера.
///
/// # Зачем это нужно
///
/// Хаб держит соединения только своего процесса. Когда узлов больше
/// одного, отправитель и получатель почти всегда оказываются на
/// разных: Алиса подключена к узлу A, Боб отправляет через узел B.
/// Без рассылки уведомление не дошло бы, и сообщение появилось бы
/// только при следующем открытии чата.
///
/// # Почему через базу, а не через Redis
///
/// База уже есть и уже является точкой отказа: сообщение всё равно
/// не примут, если она недоступна. Redis добавил бы второй сервис,
/// который надо поднимать, обновлять и защищать — а он по умолчанию
/// слушает без пароля, и это типовая причина утечек.
///
/// # Что уходит в канал
///
/// Только идентификатор устройства. Ни отправителя, ни содержимого:
/// полезная нагрузка `NOTIFY` попадает в журналы Postgres при
/// отладочном уровне логирования, и класть туда что-либо ещё значит
/// готовить утечку.
///
/// # Errors
///
/// Ошибка рассылки **не** должна отменять отправку: конверт уже
/// в очереди, и получатель заберёт его при следующем запросе.
/// Вызывающая сторона обязана залогировать и продолжить.
pub async fn broadcast(pool: &sqlx::PgPool, device_id: Uuid) -> Result<(), sqlx::Error> {
    // `pg_notify`, а не `NOTIFY`: второй не принимает параметры,
    // и идентификатор пришлось бы вставлять в текст запроса —
    // то есть строить SQL конкатенацией.
    sqlx::query("SELECT pg_notify($1, $2)")
        .bind(NOTIFY_CHANNEL)
        .bind(device_id.to_string())
        .execute(pool)
        .await
        .map(|_| ())
}

/// Канал служебных конвертов (квитанции, «печатает»): узлы будят сокеты
/// получателей так же, а отправщик пушей его **не** слушает — служебное не
/// показывает на телефоне «Новое сообщение», которого нет.
///
/// Отдельным каналом, а не пометкой в нагрузке: прежние узлы и отправщик
/// разбирают нагрузку как идентификатор устройства, и пометка сломала бы
/// им разбор, пока обновляются узлы по одному.
pub const QUIET_CHANNEL: &str = "gasapp_envelope_quiet";

/// [`broadcast`] для служебного конверта: сокеты — да, пуш — нет.
///
/// # Errors
///
/// Как у [`broadcast`]: отправку не отменяет.
pub async fn broadcast_quiet(pool: &sqlx::PgPool, device_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_notify($1, $2)")
        .bind(QUIET_CHANNEL)
        .bind(device_id.to_string())
        .execute(pool)
        .await
        .map(|_| ())
}

/// Слушает канал и раздаёт уведомления локальным соединениям.
///
/// Запускается один раз при старте узла и работает до остановки
/// процесса. При обрыве соединения с базой переподключается: без
/// этого узел молча перестал бы получать уведомления от соседей,
/// продолжая при этом обслуживать клиентов.
pub async fn listen(pool: sqlx::PgPool, hub: Arc<Hub>, health: Arc<crate::health::HealthState>) {
    loop {
        match run_listener(&pool, &hub, &health).await {
            Ok(()) => {
                // Слушатель завершился без ошибки — соединение закрыли
                // штатно. Такое случается при перезапуске базы.
                tracing::warn!("слушатель уведомлений завершился, переподключение");
            }
            Err(error) => {
                tracing::warn!(%error, "слушатель уведомлений оборвался");
            }
        }

        // 🔐 Отметка об обрыве обязательна: без неё узел выглядел бы
        // здоровым, молча перестав будить клиентов, и балансировщик
        // продолжал бы слать на него подключения.
        health.listener_lost();

        tokio::time::sleep(LISTEN_RETRY).await;
    }
}

/// Одна сессия слушателя: до первой ошибки.
async fn run_listener(
    pool: &sqlx::PgPool,
    hub: &Hub,
    health: &crate::health::HealthState,
) -> Result<(), sqlx::Error> {
    let mut listener = sqlx::postgres::PgListener::connect_with(pool).await?;
    listener
        .listen_all([NOTIFY_CHANNEL, QUIET_CHANNEL, EVICT_CHANNEL])
        .await?;

    health.listener_connected();
    tracing::info!(channel = NOTIFY_CHANNEL, "слушатель уведомлений запущен");

    loop {
        let notification = listener.recv().await?;

        // Чужой формат полезной нагрузки — не повод падать: канал
        // общий, и в него мог написать кто-то ещё.
        let Ok(device_id) = Uuid::parse_str(notification.payload()) else {
            continue;
        };

        if notification.channel() == EVICT_CHANNEL {
            hub.evict(device_id).await;
        } else {
            hub.notify(device_id).await;
        }
    }
}

/// Канал `LISTEN/NOTIFY`, по которому узлы и админ-центр просят закрыть
/// сокет устройства (см. [`Hub::evict`]).
///
/// 🔐 Хаб держит соединения только своего процесса: устройство,
/// отключённое через узел A, держало бы сокет на узле B, а заморозка в
/// админ-центре — отдельном процессе — не закрывала бы ни одного
/// (аудит 2026-11-28). Подпись проверяется один раз, при апгрейде,
/// поэтому без выселения поток уведомлений жил бы до разрыва связи.
///
/// ⚠️ Имя продублировано в админ-центре (`gasapp-server-admin`,
/// `moderation::EVICT_CHANNEL`): общий крейт ради одной строки не нужен.
pub const EVICT_CHANNEL: &str = "gasapp_evict";

/// Просит все узлы кластера закрыть сокет устройства.
///
/// # Errors
///
/// Ошибка рассылки. Вызывающий журналирует её и продолжает: устройство
/// уже удалено или ограничено, и новый сокет оно не откроет.
pub async fn broadcast_evict(pool: &sqlx::PgPool, device_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_notify($1, $2)")
        .bind(EVICT_CHANNEL)
        .bind(device_id.to_string())
        .execute(pool)
        .await
        .map(|_| ())
}

/// Закрывает сокеты устройств на этом узле и просит о том же остальные.
pub async fn evict_everywhere(hub: &Hub, pool: &sqlx::PgPool, devices: &[Uuid]) {
    for device_id in devices {
        hub.evict(*device_id).await;

        if let Err(error) = broadcast_evict(pool, *device_id).await {
            tracing::warn!(%error, "не удалось разослать закрытие сокета");
        }
    }
}

/// Пауза перед переподключением слушателя.
///
/// Секунда: слушатель один на узел, и частые попытки не создают
/// нагрузки, а задержка дольше означала бы, что после перезапуска
/// базы узел заметно долго не получает уведомлений.
const LISTEN_RETRY: std::time::Duration = std::time::Duration::from_secs(1);
#[cfg(test)]
mod tests {
    use super::*;

    /// Кадр подтверждения: идентификаторы конвертов; пустой, слишком
    /// большой и посторонний кадр — не подтверждение.
    #[test]
    fn socket_acks_are_parsed_and_bounded() {
        let one = Uuid::from_u128(7);
        assert_eq!(
            parse_ack(&format!(r#"{{"ack":["{one}"]}}"#)),
            Some(vec![one])
        );
        assert_eq!(parse_ack(r#"{"ack":[]}"#), None);
        assert_eq!(parse_ack(r#"{"ack":["не uuid"]}"#), None);
        assert_eq!(parse_ack("envelope"), None);

        let many: Vec<String> = (0u128..)
            .take(MAX_SOCKET_ACKS + 1)
            .map(|n| format!("\"{}\"", Uuid::from_u128(n)))
            .collect();
        assert_eq!(
            parse_ack(&format!(r#"{{"ack":[{}]}}"#, many.join(","))),
            None
        );

        // Полная пачка укладывается в предел кадра.
        let full: Vec<String> = (0u128..)
            .take(MAX_SOCKET_ACKS)
            .map(|n| format!("\"{}\"", Uuid::from_u128(n)))
            .collect();
        let frame = format!(r#"{{"ack":[{}]}}"#, full.join(","));
        assert!(frame.len() <= MAX_CLIENT_FRAME_BYTES);
        assert_eq!(
            parse_ack(&frame).map(|ids| ids.len()),
            Some(MAX_SOCKET_ACKS)
        );
    }

    #[tokio::test]
    async fn notify_reaches_connected_device() {
        let hub = Hub::new();
        let device = Uuid::from_u128(1);

        let (_id, mut receiver) = hub.connect(device).await;
        hub.notify(device).await;

        assert!(receiver.recv().await.is_some(), "уведомление не дошло");
    }

    /// Уведомление отключённому устройству не является ошибкой.
    ///
    /// Получатель офлайн — обычное дело: конверт ждёт его в очереди,
    /// и отправитель не должен об этом узнавать.
    #[tokio::test]
    async fn notify_to_absent_device_is_silent() {
        let hub = Hub::new();

        hub.notify(Uuid::from_u128(42)).await;

        assert_eq!(hub.connected().await, 0);
    }

    #[tokio::test]
    async fn disconnect_removes_device() {
        let hub = Hub::new();
        let device = Uuid::from_u128(7);

        let (id, _receiver) = hub.connect(device).await;
        assert_eq!(hub.connected().await, 1);

        hub.disconnect(device, id).await;
        assert_eq!(hub.connected().await, 0);
    }

    /// Повторное подключение вытесняет прежнее соединение.
    ///
    /// Устройство одно; два сокета означают, что старый уже мёртв,
    /// просто разрыв ещё не заметили. Держать оба — значит слать
    /// уведомления в никуда.
    #[tokio::test]
    async fn reconnect_replaces_previous_connection() {
        let hub = Hub::new();
        let device = Uuid::from_u128(3);

        let (_first_id, mut first) = hub.connect(device).await;
        let (_second_id, mut second) = hub.connect(device).await;

        hub.notify(device).await;

        assert_eq!(hub.connected().await, 1, "устройство должно быть одно");
        assert!(
            second.recv().await.is_some(),
            "новое соединение не получило"
        );

        // Прежний приёмник закрыт вместе с вытесненным отправителем.
        assert!(
            first.recv().await.is_none(),
            "старое соединение осталось живым"
        );
    }

    /// Второе уведомление не копится, пока не забрано первое.
    #[tokio::test]
    async fn notifications_do_not_pile_up() {
        let hub = Hub::new();
        let device = Uuid::from_u128(9);

        let (_id, mut receiver) = hub.connect(device).await;

        hub.notify(device).await;
        hub.notify(device).await;
        hub.notify(device).await;

        assert!(receiver.recv().await.is_some());

        // Очередь опустела: уведомления неразличимы, и клиент,
        // получивший одно, заберёт из очереди всё сразу.
        assert!(receiver.try_recv().is_err(), "уведомления накопились");
    }

    /// 🔐 Отключение вытесненного соединения не уносит с собой то,
    /// которое его вытеснило.
    ///
    /// Находка внутреннего пентеста (раздел 23.6). Прежде `disconnect`
    /// удалял по ключу, и порядок событий давал бесплатный отказ
    /// в обслуживании:
    ///
    /// 1. жертва подключена, в карте её отправитель;
    /// 2. второе подключение вытесняет её запись;
    /// 3. отправитель жертвы уничтожен, её `recv()` даёт `None`,
    ///    цикл сокета завершается и зовёт `disconnect`;
    /// 4. `disconnect` стирает запись **второго** соединения.
    ///
    /// В карте не остаётся никого, и уведомления не приходят ни одному
    /// из двух. Повторяя шаг 2, атакующий держал устройство без
    /// уведомлений неограниченно долго.
    ///
    /// Подпись на сокете закрывает доступ постороннему, но не сам
    /// дефект: те же четыре шага случаются при обычном переподключении
    /// клиента, не заметившего разрыв.
    #[tokio::test]
    async fn stale_disconnect_does_not_evict_the_live_connection() {
        let hub = Hub::new();
        let device = Uuid::from_u128(11);

        let (first_id, _first) = hub.connect(device).await;
        let (_second_id, mut second) = hub.connect(device).await;

        // Первое соединение замечает разрыв и отключается — позже,
        // чем появилось второе. Именно этот порядок и ломал всё.
        hub.disconnect(device, first_id).await;

        assert_eq!(
            hub.connected().await,
            1,
            "отключение вытесненного соединения убрало живое"
        );

        hub.notify(device).await;

        assert!(
            second.recv().await.is_some(),
            "живое соединение перестало получать уведомления"
        );
    }

    /// Своё отключение по-прежнему убирает запись.
    ///
    /// Парный к предыдущему: сверка по номеру не должна превратиться
    /// в «никогда не удалять», иначе карта растёт до конца жизни
    /// процесса — утечка памяти вместо отказа в обслуживании.
    #[tokio::test]
    async fn own_disconnect_still_removes_the_entry() {
        let hub = Hub::new();
        let device = Uuid::from_u128(12);

        let (id, _receiver) = hub.connect(device).await;
        hub.disconnect(device, id).await;

        assert_eq!(hub.connected().await, 0, "запись осталась в карте");
    }
}

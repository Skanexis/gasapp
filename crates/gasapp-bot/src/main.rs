// SPDX-License-Identifier: Apache-2.0

//! `gasapp-bot` — движок бота GasApp.
//!
//! ```text
//! gasapp-bot init --server https://gasapp.example --data ./mybot --token gasapp-bot:news_bot:…
//! gasapp-bot run  --data ./mybot
//! ```
//!
//! `init` регистрирует бота по токену из приложения владельца и кладёт
//! его ключи в каталог `--data`. `run` читает команды со стандартного
//! ввода и пишет ответы и события в стандартный вывод — по строке JSON
//! (см. `docs/bots.md`).

use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::mpsc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use gasapp_bot::api::{self, Webhook};
use gasapp_bot::{HttpTransport, Runtime};
use gasapp_core::client::Client;
use gasapp_storage::Storage;
use gasapp_types::Timestamp;
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

/// Файл базы бота в каталоге данных.
const DATABASE_FILE: &str = "bot.db";

/// Файл с ключом базы.
const KEY_FILE: &str = "bot.key";

/// Файл с адресом сервера.
const SERVER_FILE: &str = "server";

/// Как часто движок обходит сервер, если не сказано иначе, секунды.
const DEFAULT_POLL_SECS: u64 = 5;

/// Чаще этого обходить сервер нельзя: он ограничивает частоту запросов.
const MIN_POLL_SECS: u64 = 2;

const USAGE: &str = "\
gasapp-bot — движок бота GasApp

  gasapp-bot init --server <https://адрес> --data <каталог> --token <gasapp-bot:имя:токен>
  gasapp-bot run  --data <каталог> [--poll <секунды>]
                  [--listen <адрес:порт>] [--webhook <адрес>] [--secret <секрет>]

  без --listen   команды — строками JSON со стандартного ввода, ответы и
                 события — в стандартный вывод
  --listen       команды по HTTP: POST /<команда>, параметры — JSON в теле;
                 GET /getUpdates отдаёт накопившиеся события
  --webhook      события отправляются POST-запросом на этот адрес
  --secret       требовать Authorization: Bearer <секрет> у команд и слать
                 его веб-хуку в X-GasApp-Bot-Secret; без него движок
                 слушает только адрес своей машины
  --allow-http   разрешить открытый HTTP к чужой машине (только для стенда)

Секрет и токен лучше передавать переменными окружения GASAPP_BOT_SECRET
и GASAPP_BOT_TOKEN: командную строку видят другие пользователи машины.

Токен берут в приложении: Каналы → Создать → Мои боты → Создать бота.
Команды и события — в docs/bots.md.";

/// Разобранная командная строка.
struct Options {
    command: String,
    server: Option<String>,
    data: Option<PathBuf>,
    token: Option<String>,
    poll: u64,
    allow_http: bool,
    listen: Option<String>,
    webhook: Option<String>,
    secret: Option<String>,
}

fn parse_options() -> Option<Options> {
    let mut arguments = std::env::args().skip(1);
    let mut options = Options {
        command: arguments.next()?,
        server: None,
        data: None,
        token: None,
        poll: DEFAULT_POLL_SECS,
        allow_http: false,
        listen: None,
        webhook: None,
        secret: None,
    };

    while let Some(flag) = arguments.next() {
        match flag.as_str() {
            "--server" => options.server = Some(arguments.next()?),
            "--data" => options.data = Some(PathBuf::from(arguments.next()?)),
            "--token" => options.token = Some(arguments.next()?),
            "--poll" => options.poll = arguments.next()?.parse().ok()?,
            "--allow-http" => options.allow_http = true,
            "--listen" => options.listen = Some(arguments.next()?),
            "--webhook" => options.webhook = Some(arguments.next()?),
            "--secret" => options.secret = Some(arguments.next()?),
            _ => return None,
        }
    }

    // 🔐 Командную строку процесса видят другие пользователи машины
    // (`ps`, `/proc`), окружение — только владелец процесса.
    options.secret = options
        .secret
        .or_else(|| from_environment("GASAPP_BOT_SECRET"));
    options.token = options
        .token
        .or_else(|| from_environment("GASAPP_BOT_TOKEN"));

    Some(options)
}

/// Непустое значение переменной окружения.
fn from_environment(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

/// Заводит каталог бота; на Unix — доступный только владельцу (`0700`):
/// в нём лежат база и её ключ.
fn create_private_dir(path: &Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;

        builder.mode(0o700);
    }

    builder.create(path)
}

fn now() -> Timestamp {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_millis());

    Timestamp::from_millis(i64::try_from(millis).unwrap_or(i64::MAX))
}

/// Ключ базы из файла; `create` — завести, если файла нет.
///
/// ⚠️ Ключ лежит рядом с базой: её защищают права на каталог, а не
/// этот файл (см. описание крейта).
fn storage_key(data: &Path, create: bool) -> Result<Zeroizing<[u8; 32]>, String> {
    let path = data.join(KEY_FILE);
    let mut key = Zeroizing::new([0u8; 32]);

    if let Ok(saved) = std::fs::read_to_string(&path) {
        let saved = Zeroizing::new(saved);

        hex::decode_to_slice(saved.trim(), key.as_mut_slice())
            .map_err(|_| format!("{}: это не ключ базы", path.display()))?;

        return Ok(key);
    }

    if !create {
        return Err(format!("{}: ключа базы нет — сначала init", path.display()));
    }

    OsRng.fill_bytes(key.as_mut_slice());
    let encoded = Zeroizing::new(hex::encode(key.as_slice()));

    write_private(&path, encoded.as_bytes())
        .map_err(|error| format!("{}: {error}", path.display()))?;

    Ok(key)
}

/// Пишет файл, который читает только владелец (на Unix — `0600`).
fn write_private(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;

        options.mode(0o600);
    }

    options.open(path)?.write_all(contents)
}

fn open_client(
    data: &Path,
    server: &str,
    allow_http: bool,
    create: bool,
) -> Result<Client<HttpTransport>, String> {
    let transport = HttpTransport::new(server, allow_http)
        .map_err(|_| format!("{server}: это не адрес сервера (нужен https://…)"))?;
    let key = storage_key(data, create)?;
    let database = data.join(DATABASE_FILE);
    let storage = Storage::new(
        database
            .to_str()
            .ok_or("путь к каталогу данных не читается")?,
        &key,
    )
    .map_err(|_| format!("{}: база не открывается", database.display()))?;

    Ok(Client::new(transport, storage))
}

fn init(options: &Options) -> Result<(), String> {
    let data = options.data.as_deref().ok_or("нужен --data")?;
    let server = options.server.as_deref().ok_or("нужен --server")?;
    let token = options
        .token
        .as_deref()
        .ok_or("нужен --token или GASAPP_BOT_TOKEN")?;

    create_private_dir(data).map_err(|error| format!("{}: {error}", data.display()))?;

    if data.join(DATABASE_FILE).exists() {
        return Err(format!(
            "{}: здесь уже есть бот. Новому боту — новый каталог",
            data.display()
        ));
    }

    let client = open_client(data, server, options.allow_http, true)?;
    let account = client
        .register_bot(token, now(), &mut OsRng)
        .map_err(|error| {
            // Недорегистрированный бот не должен мешать повторить.
            let _ = std::fs::remove_file(data.join(DATABASE_FILE));
            let _ = std::fs::remove_file(data.join(KEY_FILE));

            format!(
                "бот не зарегистрирован ({error}). Токен действует час и годится один раз: \
                 возьмите новый в приложении"
            )
        })?;

    std::fs::write(data.join(SERVER_FILE), server.trim())
        .map_err(|error| format!("{}: {error}", data.display()))?;

    eprintln!("бот @{} зарегистрирован", account.username);

    Ok(())
}

fn run(options: &Options) -> Result<(), String> {
    let data = options.data.as_deref().ok_or("нужен --data")?;
    let server = match &options.server {
        Some(server) => server.clone(),
        None => std::fs::read_to_string(data.join(SERVER_FILE))
            .map_err(|_| format!("{}: бота здесь нет — сначала init", data.display()))?,
    };

    let client = open_client(data, &server, options.allow_http, false)?;
    let mut runtime =
        Runtime::new(client).map_err(|_| "бот не зарегистрирован — сначала init".to_owned())?;
    let poll = Duration::from_secs(options.poll.max(MIN_POLL_SECS));

    if options.listen.is_some() || options.webhook.is_some() {
        return serve(&mut runtime, options, poll);
    }

    // Ввод читается отдельным потоком: движок обязан обходить сервер и
    // тогда, когда программа бота молчит.
    let (input, commands) = mpsc::channel::<Input>();
    let from_stdin = input.clone();
    std::thread::spawn(move || {
        for line in std::io::stdin().lock().lines() {
            let Ok(line) = line else { break };

            if from_stdin.send(Input::Line(line)).is_err() {
                return;
            }
        }

        let _ = from_stdin.send(Input::Closed);
    });

    // ⚡ Конверт пришёл — обойти очередь сразу, а не через круг (5 с по
    // умолчанию): бот отвечал с задержкой до круга. Прежде так было
    // только в режиме HTTP. Пока обход не начался, новые звонки
    // сливаются в один (`rung`).
    let rung = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    if let Some(wake) = waiting_thread(&runtime) {
        let rung = std::sync::Arc::clone(&rung);
        std::thread::spawn(move || {
            while wake.recv().is_ok() {
                if !rung.swap(true, std::sync::atomic::Ordering::AcqRel)
                    && input.send(Input::Wake).is_err()
                {
                    return;
                }
            }
        });
    } else {
        drop(input);
    }

    let stdout = std::io::stdout();
    let emit = |line: &str| -> bool {
        let mut out = stdout.lock();

        writeln!(out, "{line}").and_then(|()| out.flush()).is_ok()
    };

    let mut next_poll = std::time::Instant::now();

    loop {
        let wait = next_poll.saturating_duration_since(std::time::Instant::now());

        match commands.recv_timeout(wait) {
            Ok(Input::Line(line)) => {
                if !line.trim().is_empty() && !emit(&runtime.handle(&line, now())) {
                    return Ok(());
                }
            }
            Ok(Input::Wake) => {
                // Звонок узла — только сообщения: событие не ждёт сетевых
                // запросов о каналах и заявках (они — на своём круге).
                for event in runtime.poll_incoming(now()) {
                    if !emit(&event) {
                        return Ok(());
                    }
                }

                // После обхода: пришедшее за время обхода поток ожидания
                // увидит снова (конверт в очереди до подтверждения) и
                // позвонит ещё раз.
                rung.store(false, std::sync::atomic::Ordering::Release);
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                for event in runtime.poll(now()) {
                    if !emit(&event) {
                        return Ok(());
                    }
                }

                rung.store(false, std::sync::atomic::Ordering::Release);
                next_poll = std::time::Instant::now()
                    .checked_add(poll)
                    .unwrap_or_else(std::time::Instant::now);
            }
            // Программа бота закрыла ввод — работа окончена.
            Ok(Input::Closed) | Err(mpsc::RecvTimeoutError::Disconnected) => return Ok(()),
        }
    }
}

/// Сколько событий ждёт, пока программа бота их не забрала: старые
/// сверх предела отбрасываются.
const MAX_QUEUED_EVENTS: usize = 1000;

/// Как часто движок заглядывает в очередь соединений.
const ACCEPT_PAUSE: Duration = Duration::from_millis(25);

/// Что будит круг стандартного ввода.
enum Input {
    /// Строка команды от программы бота.
    Line(String),
    /// Программа бота закрыла ввод.
    Closed,
    /// Узел сказал, что конверт пришёл (`waiting_thread`).
    Wake,
}

/// Режим HTTP: команды — запросами, события — веб-хуком либо
/// `GET /getUpdates`.
///
/// Движок однопоточный намеренно: ядро одно, и команды к нему идут по
/// очереди, как и со стандартного ввода.
fn serve(
    runtime: &mut Runtime<HttpTransport>,
    options: &Options,
    poll: Duration,
) -> Result<(), String> {
    let webhook = options
        .webhook
        .as_deref()
        .map(|url| Webhook::new(url, options.secret.clone(), options.allow_http))
        .transpose()
        .map_err(|_| "--webhook: это не адрес (нужен https://… либо http:// к своей машине)")?;

    let listener = match &options.listen {
        Some(address) => {
            let listener = std::net::TcpListener::bind(address)
                .map_err(|error| format!("--listen {address}: {error}"))?;
            let local = listener
                .local_addr()
                .map_err(|error| format!("--listen {address}: {error}"))?;

            // 🔐 Кто шлёт команды, тот управляет ботом.
            if !local.ip().is_loopback() && options.secret.is_none() {
                return Err(
                    "--listen не на адресе своей машины требует --secret: иначе ботом управляет \
                     любой, кто достучится до порта"
                        .to_owned(),
                );
            }

            listener
                .set_nonblocking(true)
                .map_err(|error| format!("--listen {address}: {error}"))?;
            eprintln!("gasapp-bot: команды принимаются на http://{local}");

            Some((listener, local))
        }
        None => None,
    };

    let mut events: std::collections::VecDeque<String> = std::collections::VecDeque::new();
    let mut next_poll = std::time::Instant::now();
    // Ожидание конверта на стороне узла: отдельный поток, потому что
    // команды движку приходят в тот же круг, и блокирующее ожидание в нём
    // задержало бы ответ магазину на все свои секунды.
    let wake = waiting_thread(runtime);

    loop {
        if let Some((listener, local)) = &listener {
            while let Ok((mut stream, _)) = listener.accept() {
                // Принятое соединение читается обычным, блокирующим чтением.
                let _ = stream.set_nonblocking(false);
                answer(
                    runtime,
                    options,
                    local,
                    webhook.is_some(),
                    &mut events,
                    &mut stream,
                );
            }
        }

        // Узел сказал, что конверт пришёл — обойти очередь сразу, не
        // дожидаясь своего круга.
        let rung = wake.as_ref().is_some_and(|wake| wake.try_recv().is_ok());

        let due = std::time::Instant::now() >= next_poll;

        if rung || due {
            // Звонок узла — только сообщения: событие не ждёт сетевых
            // запросов о каналах и заявках (они — на своём круге).
            let fresh = if due {
                runtime.poll(now())
            } else {
                runtime.poll_incoming(now())
            };

            for event in fresh {
                if events.len() >= MAX_QUEUED_EVENTS {
                    events.pop_front();
                }
                events.push_back(event);
            }

            // Веб-хук: по порядку; не принял — это и следующие события
            // ждут до следующего обхода.
            if let Some(webhook) = &webhook {
                while let Some(event) = events.front() {
                    if !webhook.deliver(event) {
                        break;
                    }
                    events.pop_front();
                }
            }

            // Звонки за время обхода — о том, что он уже забрал: лишние
            // обходы ни к чему. Пришедшее после поток ожидания увидит
            // снова (конверт в очереди до подтверждения) и позвонит ещё.
            if let Some(wake) = &wake {
                while wake.try_recv().is_ok() {}
            }
            if due {
                next_poll = std::time::Instant::now()
                    .checked_add(poll)
                    .unwrap_or_else(std::time::Instant::now);
            }
        }

        std::thread::sleep(ACCEPT_PAUSE);
    }
}

/// Сколько секунд движок просит узел держать пустую очередь. Узел не
/// держит дольше своего предела (25 с) и отвечает пустой очередью; поток
/// спрашивает снова, так что ожидание непрерывно.
const WAIT_SECS: u32 = 20;

/// Пауза потока ожидания после сбоя: узел недоступен — не долбить его.
const WAIT_RETRY: Duration = Duration::from_secs(2);

/// Пауза потока ожидания после звонка: основной круг забирает очередь.
const WAKE_PAUSE: Duration = Duration::from_millis(200);

/// Поднимает поток, который ждёт конверта на стороне узла и будит
/// основной круг. `None` — устройство неизвестно (бот не зарегистрирован)
/// либо поток не создался: тогда движок обходит очередь кругами, как
/// прежде.
///
/// Поток не обрабатывает конверты и не трогает состояние движка: он
/// только ждёт ответа узла. Конверты остаются в очереди до подтверждения,
/// и основной круг забирает их обычным запросом — лишний запрос по
/// открытой сети дешевле, чем разбор входящего из двух потоков сразу.
fn waiting_thread(runtime: &Runtime<HttpTransport>) -> Option<mpsc::Receiver<()>> {
    let device_id = runtime.shared_client().own_device_id().ok().flatten()?;
    let client = runtime.shared_client();
    let (sender, receiver) = mpsc::channel();

    std::thread::Builder::new()
        .name("gasapp-bot-wait".to_owned())
        .spawn(move || loop {
            let began = std::time::Instant::now();
            let waited = client.fetch_incoming_waiting(&device_id, WAIT_SECS, now());
            // Прежний узел параметра ожидания не знает и отвечает сразу:
            // без паузы поток бил бы в него без остановки. Ответ быстрее
            // секунды на пустой очереди значит «здесь не ждут».
            let answered_at_once = began.elapsed() < WAIT_RETRY;

            match waited {
                // Конверт есть — разбудить основной круг. Он забирает
                // очередь сам; здесь ничего не обрабатывается.
                Ok(envelopes) if !envelopes.is_empty() => {
                    if sender.send(()).is_err() {
                        return;
                    }
                    // Дать основному кругу забрать очередь: до его
                    // подтверждения узел отдаёт те же конверты сразу, и
                    // поток спрашивал бы о них без остановки.
                    std::thread::sleep(WAKE_PAUSE);
                }
                // Пусто — узел отдал управление по своему пределу
                // ожидания: спросить снова. Ответил сразу — ждать он не
                // умеет, и пауза здесь обязательна.
                Ok(_) => {
                    if answered_at_once {
                        std::thread::sleep(WAIT_RETRY);
                    }
                }
                // Узел недоступен либо параметра ожидания не знает:
                // короткая пауза, и снова. Основной круг при этом
                // продолжает обходить очередь сам.
                Err(_) => std::thread::sleep(WAIT_RETRY),
            }
        })
        .ok()?;

    Some(receiver)
}

/// Отвечает на один запрос к движку.
fn answer(
    runtime: &mut Runtime<HttpTransport>,
    options: &Options,
    listening: &std::net::SocketAddr,
    has_webhook: bool,
    events: &mut std::collections::VecDeque<String>,
    stream: &mut std::net::TcpStream,
) {
    const REFUSED: &str = r#"{"ok":false,"error":"bad_request"}"#;
    const FORBIDDEN: &str = r#"{"ok":false,"error":"forbidden"}"#;

    let Ok(request) = api::read_request(stream) else {
        api::write_response(stream, 400, REFUSED);
        return;
    };

    // 🔐 Запросы из браузера и по чужому имени не принимаются — раньше
    // всего остального: страница, открытая на машине бота, не должна
    // ни управлять им, ни вычерпывать его события.
    if request.from_browser || !request.host_allowed(listening) {
        api::write_response(stream, 403, FORBIDDEN);
        return;
    }

    if let Some(secret) = &options.secret {
        if !api::secrets_match(secret, request.bearer.as_deref()) {
            api::write_response(stream, 401, r#"{"ok":false,"error":"forbidden"}"#);
            return;
        }
    }

    // События забирают запросом, только если их не шлёт веб-хук.
    if request.command == "getUpdates" {
        if has_webhook {
            api::write_response(stream, 400, REFUSED);
            return;
        }

        let body = format!(
            r#"{{"ok":true,"result":[{}]}}"#,
            events.drain(..).collect::<Vec<_>>().join(",")
        );
        api::write_response(stream, 200, &body);
        return;
    }

    // Команда — `POST` с JSON: «простую» форму, которую браузер шлёт
    // без предварительной проверки, движок не принимает (тело без
    // параметров — исключение: в нём нечего подделывать).
    let empty = request.body.iter().all(u8::is_ascii_whitespace);
    if request.method != "POST" || !(request.json || empty) {
        api::write_response(stream, 400, REFUSED);
        return;
    }

    // Тело — параметры команды; пустое — без параметров.
    let params = if empty {
        "{}".to_owned()
    } else {
        String::from_utf8_lossy(&request.body).into_owned()
    };
    let command = format!(
        r#"{{"id":null,"method":"{}","params":{params}}}"#,
        request.command
    );

    api::write_response(stream, 200, &runtime.handle(&command, now()));
}

fn main() -> ExitCode {
    let Some(options) = parse_options() else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };

    let outcome = match options.command.as_str() {
        "init" => init(&options),
        "run" => run(&options),
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };

    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("gasapp-bot: {message}");
            ExitCode::FAILURE
        }
    }
}

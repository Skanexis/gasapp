// SPDX-License-Identifier: AGPL-3.0-only

//! Точка входа сервера GasApp.
//!
//! # Что делает сервер
//!
//! Раздаёт prekey bundle и переносит запечатанные конверты между
//! устройствами. Содержимого сообщений он не видит и видеть не может:
//! ключи никогда не покидают устройств.
//!
//! # Настройка
//!
//! Через переменные окружения, а не файл конфигурации: в контейнере
//! это единственный способ, работающий одинаково везде.
//!
//! * `DATABASE_URL` — строка подключения к Postgres. Обязательна.
//! * `GASAPP_BIND` — адрес прослушивания, по умолчанию `0.0.0.0:8443`.
//! * `GASAPP_TLS_CERT`, `GASAPP_TLS_KEY` — пути к сертификату и ключу.
//!   🔐 Обязательны: без них переписка идёт открытым текстом.
//! * `GASAPP_CERTIFICATE_KEY` — 32 байта hex, которыми подписываются
//!   сертификаты отправителя. 🔐 Обязателен: без него берётся ключ
//!   из нулей, а он публично известен, и сертификат подделывает кто
//!   угодно (`openssl rand -hex 32`).
//! * `GASAPP_ALLOW_INSECURE=1` — разрешает запуск без двух предыдущих.
//!   Только для локальной проверки и тестов; см. `config`.
//!
//! # Про логи
//!
//! Адреса клиентов не пишутся никуда, включая логи доступа. Это не
//! упущение, а требование: журнал с адресами превращает сервер
//! в инструмент слежки за собственными пользователями, доступный
//! любому, кто получит к нему доступ (раздел 14.4 плана).

use std::net::SocketAddr;
use std::sync::Arc;

use gasapp_server_api::config;
use gasapp_server_api::routes::{router, AppState};
use rand::RngCore as _;
use sqlx::postgres::PgPoolOptions;

/// Адрес прослушивания по умолчанию.
///
/// `0.0.0.0`, а не `127.0.0.1`: сервер должен быть доступен телефонам
/// в локальной сети, иначе проверить обмен между двумя устройствами
/// невозможно.
const DEFAULT_BIND: &str = "0.0.0.0:8443";

/// Максимум соединений с базой.
const MAX_DB_CONNECTIONS: u32 = 16;

/// Задан ли ключ подписи сертификатов **и применим ли он**.
///
/// ⚠️ Проверяется не наличие переменной, а то, что из неё получился
/// ключ. `GASAPP_CERTIFICATE_KEY=не-hex` и отсутствие переменной дают
/// один и тот же результат — нули, — и отличать их по факту наличия
/// значило бы пропустить опечатку в секрете.
fn certificate_key_is_configured() -> bool {
    let Some(encoded) = gasapp_server_db::runtime::secret("GASAPP_CERTIFICATE_KEY") else {
        return false;
    };

    let Ok(bytes) = hex::decode(&encoded) else {
        return false;
    };

    // Ключ из нулей запрещён и явно заданный: он публично известен,
    // и записать его руками — то же самое, что не задать.
    bytes.len() == 32 && bytes.iter().any(|byte| *byte != 0)
}

/// Сколько ждать заголовков запроса, в том числе следующего запроса
/// на соединении, оставленном открытым.
const HEADER_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

/// Настраивает подтверждение почты: чем отправлять письма и — только
/// для тестов — постоянный код.
/// Обязательное обновление: клиенты старше `GASAPP_MIN_CLIENT_PROTOCOL`
/// получают 426. По умолчанию выключено (0): включают в день, когда новая
/// версия уже в App Store и Google Play, — иначе прежним приложениям не на
/// что обновиться (ОБНОВЛЕНИЕ-1.3.md).
fn configure_update_gate(state: &mut AppState) {
    state.min_client_protocol = std::env::var("GASAPP_MIN_CLIENT_PROTOCOL")
        .ok()
        .and_then(|value| value.trim().parse().ok())
        .unwrap_or(0);
    tracing::info!(
        min_client_protocol = state.min_client_protocol,
        "наименьшая версия протокола клиента"
    );
}

fn configure_email(state: &mut AppState, mailer: Option<gasapp_server_api::email::CommandMailer>) {
    // Боевой отправитель писем. Без него (только при явном
    // GASAPP_ALLOW_INSECURE) остаётся отправитель по умолчанию,
    // который пишет код в журнал.
    if let Some(mailer) = mailer {
        state.mailer = Arc::new(mailer);
    }

    // ⚠️ Постоянный код подтверждения — только в явно небезопасном
    // запуске: в боевом он не читается, даже если переменная задана.
    if std::env::var(config::ALLOW_INSECURE).is_ok() {
        if let Some(code) = gasapp_server_api::email::dev_code_from_env() {
            tracing::warn!(
                "{}: код подтверждения почты постоянный — адреса НЕ подтверждаются",
                gasapp_server_api::email::DEV_EMAIL_CODE
            );
            state.fixed_email_code = Some(code);
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "gasapp_server_api=info,tower_http=warn".into()),
        )
        .init();

    // Секреты — из файла (`*_FILE`, учётные данные systemd) или окружения:
    // см. `gasapp_server_db::runtime::secret`.
    let database_url = gasapp_server_db::runtime::secret("DATABASE_URL")
        .ok_or("не задан DATABASE_URL (или DATABASE_URL_FILE)")?;

    // 🔐 Небезопасная настройка не запускается молча.
    //
    // Проверяется до подключения к базе: отказ должен быть быстрым
    // и не оставлять за собой половину поднятого сервера.
    //
    // Подробности и обоснование — в `config`.
    let tls = (
        std::env::var("GASAPP_TLS_CERT").ok(),
        std::env::var("GASAPP_TLS_KEY").ok(),
    );

    let has_tls = matches!(&tls, (Some(cert), Some(key)) if !cert.is_empty() && !key.is_empty());

    // Ключ считается заданным, только если он **применился**:
    // переменная из неверного hex даёт те же нули, что и её
    // отсутствие, и различать их здесь нельзя.
    let has_certificate_key = certificate_key_is_configured();

    let mut gaps = config::missing(has_tls, has_certificate_key);
    gaps.extend(config::environment_gaps(
        &database_url,
        gasapp_server_db::runtime::running_as_root(),
    ));

    let mailer = gasapp_server_api::email::CommandMailer::from_env();
    gaps.extend(config::email_gaps(
        mailer.is_some(),
        gasapp_server_api::email::key_from_env().is_some(),
    ));

    if !gaps.is_empty() {
        if std::env::var(config::ALLOW_INSECURE).is_ok() {
            tracing::warn!(
                "{}=1: сервер поднят без части защиты — так делать можно только \
                 в тестах",
                config::ALLOW_INSECURE
            );
        } else {
            // ⚠️ Печатается здесь, а не возвращается ошибкой.
            //
            // `Box<dyn Error>` из строки выводится через `Debug`,
            // то есть многострочная подсказка превращается в одну
            // строку с экранированными переносами — ровно то, что
            // читать нельзя. А она и существует ради чтения.
            eprintln!("{}", config::refusal(&gaps));

            std::process::exit(1);
        }
    }

    let bind: SocketAddr = std::env::var("GASAPP_BIND")
        .unwrap_or_else(|_| DEFAULT_BIND.to_owned())
        .parse()?;

    let pool = PgPoolOptions::new()
        .max_connections(MAX_DB_CONNECTIONS)
        .connect(&database_url)
        .await?;

    // Схема — до первого запроса: расхождение с кодом проявилось бы как
    // отказ произвольных запросов в бою, а не как внятная ошибка запуска.
    // 🔐 В бою узел (роль `gasapp_api`) схему не меняет, а только
    // сверяет (`GASAPP_DB_MIGRATIONS=check`): миграции применяет владелец
    // на машине базы (аудит 2026-11-28, S-10).
    gasapp_server_db::schema::prepare(&pool, &sqlx::migrate!("../migrations")).await?;

    // Соль ограничителя частоты живёт только в памяти процесса.
    // После перезапуска счётчики нельзя сопоставить с адресами даже
    // по дампу памяти — сервер и не должен уметь этого делать.
    let mut limiter_salt = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut limiter_salt);

    // Число узлов кластера: на него делятся лимиты частоты.
    //
    // 🔐 Без этого значения лимиты применяются целиком на каждом узле,
    // и заявленные 20 запросов в минуту превращаются в 60 на трёх
    // узлах. Значение по умолчанию — 1: одиночный запуск не должен
    // требовать настройки, а кластер обязан объявить себя явно.
    let cluster_nodes: u32 = std::env::var("GASAPP_CLUSTER_NODES")
        .ok()
        .and_then(|raw| raw.parse().ok())
        .unwrap_or(gasapp_server_api::rate_limit::DEFAULT_CLUSTER_NODES);

    if cluster_nodes > 1 {
        tracing::info!(
            nodes = cluster_nodes,
            "лимиты частоты поделены на число узлов кластера"
        );
    }

    let mut state = AppState::with_nodes(pool.clone(), limiter_salt, cluster_nodes);

    configure_update_gate(&mut state);

    configure_email(&mut state, mailer);

    let state = Arc::new(state);

    // Слушатель уведомлений от других узлов.
    //
    // Запускается до старта сервера: узел, начавший принимать запросы
    // раньше, чем слушать канал, пропустил бы уведомления о конвертах,
    // отправленных в этот промежуток.
    //
    // Отдельная задача, а не часть обработчика: она живёт всё время
    // работы процесса и переподключается сама при обрыве связи с базой.
    // 🔐 Сроки хранения исполняются здесь, а не на словах: до этого
    // `purge_expired` не вызывал никто, и истёкшее лежало в базе
    // навсегда (см. `retention`).
    tokio::spawn(gasapp_server_api::retention::run(pool.clone()));
    // Эпохи журнала ключей (§9.7): строит один узел, остальные находят
    // эпоху готовой.
    tokio::spawn(gasapp_server_api::kt::run(pool.clone()));

    tokio::spawn(gasapp_server_api::hub::listen(
        pool,
        Arc::clone(&state.hub),
        Arc::clone(&state.health),
    ));

    let app = router(state);

    // TLS обязателен: клиент запрещает открытый трафик через
    // network_security_config.xml. Сертификат и ключ задаются путями
    // в окружении — самоподписанный для локальной проверки,
    // выданный удостоверяющим центром в бою.
    if let (Ok(cert), Ok(key)) = (
        std::env::var("GASAPP_TLS_CERT"),
        std::env::var("GASAPP_TLS_KEY"),
    ) {
        serve_tls(bind, app, &cert, &key).await?;
    } else {
        // Открытый HTTP оставлен только для интеграционных тестов,
        // где сертификат не нужен, и сопровождается предупреждением:
        // молчаливый откат к незашифрованному каналу — худший вид
        // отказа защиты.
        tracing::warn!(
            address = %bind,
            "GASAPP_TLS_CERT и GASAPP_TLS_KEY не заданы: сервер слушает БЕЗ ШИФРОВАНИЯ"
        );

        let listener = tokio::net::TcpListener::bind(bind).await?;
        axum::serve(listener, app).tcp_nodelay(true).await?;
    }

    Ok(())
}

/// Слушает по TLS: сертификат и ключ — пути к файлам.
async fn serve_tls(
    bind: SocketAddr,
    app: axum::Router,
    cert: &str,
    key: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    // 🔐 Только TLS 1.3 — список версий задан явно
    // (`tls::config_from_pem`), а не оставлен умолчаниям rustls:
    // умолчание зависит от набора возможностей в графе зависимостей
    // и могло бы вернуть TLS 1.2 при любом обновлении.
    let certificate = tokio::fs::read(cert)
        .await
        .map_err(|error| format!("не читается сертификат {cert}: {error}"))?;
    let private_key = tokio::fs::read(key)
        .await
        .map_err(|error| format!("не читается ключ {key}: {error}"))?;

    let config = axum_server::tls_rustls::RustlsConfig::from_config(
        gasapp_server_api::tls::config_from_pem(&certificate, &private_key)
            .map_err(|error| format!("не удалось настроить TLS: {error}"))?,
    );

    tracing::info!(address = %bind, "сервер GasApp слушает по TLS");

    // ⚡ Без алгоритма Нейгла: второй короткий кадр подряд (сообщения в
    // сокет уведомлений, ответ вслед за заголовками) иначе ждёт, пока
    // балансировщик подтвердит первый, — до 40 мс.
    let acceptor = axum_server::tls_rustls::RustlsAcceptor::new(config)
        .acceptor(axum_server::accept::NoDelayAcceptor::new());
    let mut server = axum_server::bind(bind).acceptor(acceptor);

    // 🔐 Медленные соединения (slowloris). Рукопожатие TLS axum-server
    // ограничивает сам, а дальше соединение жило сколько угодно:
    // проверено — заголовок по строке раз в пять секунд держал его
    // больше полутора минут. Тысяча таких с одной машины занимает
    // дескрипторы и память сервера. Умолчание hyper в 30 секунд
    // не действовало: без таймера оно выключено.
    server
        .http_builder()
        .http1()
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(HEADER_READ_TIMEOUT);

    server.serve(app.into_make_service()).await?;

    Ok(())
}

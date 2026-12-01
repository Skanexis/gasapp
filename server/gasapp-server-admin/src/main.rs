// SPDX-License-Identifier: AGPL-3.0-only

//! `gasapp-server-admin` — админ-центр оператора.
//!
//! ```text
//! gasapp-server-admin hash-token     # токен со stdin → SHA-256 для окружения
//! gasapp-server-admin serve          # веб-интерфейс (по умолчанию)
//! gasapp-server-admin watch-reports  # для cron: уведомить о новых жалобах
//! gasapp-server-admin migrate        # владелец схемы: миграции и права ролей
//! gasapp-server-admin evidence-public-key  # открытый ключ улик → release.conf
//! ```
//!
//! Окружение:
//!
//! * `DATABASE_URL` — база сервера GasApp;
//! * `GASAPP_ADMIN_TOKEN_SHA256` — SHA-256 токена оператора (`hash-token`);
//! * `GASAPP_ADMIN_BIND` — адрес, по умолчанию `127.0.0.1:8480`.
//!   🔐 Только петля: другой адрес — отказ запуска;
//! * `GASAPP_NOTIFY_CMD` — команда уведомления (текст — на stdin), как у
//!   `deploy/check-nodes.sh`; без неё `watch-reports` печатает в stdout.

use std::error::Error;
use std::net::SocketAddr;
use std::sync::Arc;

use gasapp_server_admin::auth::{token_hash_hex, Auth};
use gasapp_server_admin::{queries, router, AdminState};
use sqlx::postgres::PgPoolOptions;
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _};

/// Адрес по умолчанию — петля.
const DEFAULT_BIND: &str = "127.0.0.1:8480";

/// Соединений с базой: админ-центр — один оператор.
const MAX_DB_CONNECTIONS: u32 = 4;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "gasapp_server_admin=info".into()),
        )
        .init();

    match std::env::args().nth(1).as_deref().unwrap_or("serve") {
        "hash-token" => hash_token().await,
        "serve" => serve().await,
        "watch-reports" => watch_reports().await,
        "premium" => premium().await,
        "push" => push().await,
        "announce-update" => announce_update().await,
        "migrate" => migrate().await,
        "evidence-public-key" => evidence_public_key(),
        other => {
            eprintln!(
                "неизвестная команда «{other}»: hash-token | serve | watch-reports | push | \
                 announce-update | migrate | evidence-public-key | premium grant|revoke <имя>"
            );
            std::process::exit(2);
        }
    }
}

/// Токен со stdin → SHA-256 в hex.
async fn hash_token() -> Result<(), Box<dyn Error>> {
    let mut line = String::new();
    tokio::io::BufReader::new(tokio::io::stdin())
        .read_line(&mut line)
        .await?;

    if line.trim().len() < 32 {
        return Err("токен короче 32 знаков — сгенерируйте: openssl rand -hex 32".into());
    }
    println!("{}", token_hash_hex(&line));

    Ok(())
}

async fn pool() -> Result<sqlx::PgPool, Box<dyn Error>> {
    // Секреты — из файла (`*_FILE`, учётные данные systemd) или окружения.
    let url = gasapp_server_db::runtime::secret("DATABASE_URL")
        .ok_or("не задан DATABASE_URL (или DATABASE_URL_FILE)")?;

    // 🔐 Те же правила, что у узла: удалённая база — только по TLS
    // с проверкой её сертификата, и никогда — от root.
    if !gasapp_server_db::runtime::database_link_protected(&url) {
        return Err("DATABASE_URL ведёт на другую машину без sslmode=verify-full                     (или verify-ca): связь с базой видна во внутренней сети"
            .into());
    }
    if gasapp_server_db::runtime::running_as_root() {
        return Err("админ-центр запущен от root — запускайте от отдельного пользователя".into());
    }

    Ok(PgPoolOptions::new()
        .max_connections(MAX_DB_CONNECTIONS)
        .connect(&url)
        .await?)
}

async fn serve() -> Result<(), Box<dyn Error>> {
    let bind: SocketAddr = std::env::var("GASAPP_ADMIN_BIND")
        .unwrap_or_else(|_| DEFAULT_BIND.to_owned())
        .parse()?;

    // 🔐 Наружу админ-центр не выставляется никогда: снаружи — только
    // через SSH-туннель или onion-сервис, которые ведут на петлю.
    if !bind.ip().is_loopback() {
        return Err(format!(
            "GASAPP_ADMIN_BIND={bind}: админ-центр слушает только петлю (127.0.0.1 или ::1)"
        )
        .into());
    }

    let auth = gasapp_server_db::runtime::secret("GASAPP_ADMIN_TOKEN_SHA256")
        .and_then(|hash| Auth::from_hash_hex(&hash))
        .ok_or("не задан или негоден GASAPP_ADMIN_TOKEN_SHA256 (gasapp-server-admin hash-token)")?;

    let pool = pool().await?;
    // Схема та же, что у сервера. 🔐 В бою админ-центр (роль
    // `gasapp_admin`) её не меняет, а сверяет (`GASAPP_DB_MIGRATIONS=check`):
    // миграции — `gasapp-server-admin migrate` под владельцем (аудит
    // 2026-11-28, S-10).
    gasapp_server_db::schema::prepare(&pool, &sqlx::migrate!("../migrations")).await?;

    // 🔐 Ключ улик к жалобам — в учётных данных службы; в базу уходит
    // только открытый. Нет ключа — узлы улик не принимают.
    let evidence = gasapp_server_db::runtime::secret("GASAPP_EVIDENCE_KEY")
        .and_then(|hex| gasapp_server_admin::cases::EvidenceKey::from_hex(&hex));
    if evidence.is_none() {
        tracing::warn!("GASAPP_EVIDENCE_KEY не задан: улики к жалобам не принимаются");
    }
    gasapp_server_admin::cases::publish_key(&pool, evidence.as_ref()).await?;
    // 🔐 Ключ в базе сверяется со своим и дальше: подменённый (узел,
    // база) — тревога в журнале и возврат своего (аудит 2026-11-28, S-4).
    tokio::spawn(gasapp_server_admin::cases::guard_key(
        pool.clone(),
        evidence.as_ref().map(|key| *key.public()),
    ));

    let app = router(Arc::new(AdminState {
        pool,
        auth,
        evidence,
    }));
    let listener = tokio::net::TcpListener::bind(bind).await?;
    tracing::info!(address = %bind, "админ-центр GasApp слушает петлю");
    axum::serve(listener, app).await?;

    Ok(())
}

/// Миграции и права ролей — под владельцем схемы (`gasapp-migrate.service`).
///
/// 🔐 Аудит 2026-11-28, S-10: службы работают под ролями без права менять
/// схему; миграции применяет только этот шаг, с машины базы. Права ролей
/// (`deploy/postgres/roles.sql`) раздаются тем же проходом — таблицы
/// новых миграций получают их сразу.
async fn migrate() -> Result<(), Box<dyn Error>> {
    let pool = pool().await?;
    sqlx::migrate!("../migrations").run(&pool).await?;
    if gasapp_server_db::schema::apply_role_grants(&pool).await? {
        println!("миграции применены, права ролей розданы");
    } else {
        println!(
            "миграции применены; роли gasapp_api, gasapp_admin, gasapp_push не заведены — \
             права не раздавались (deploy/postgres/create-roles.sh)"
        );
    }
    Ok(())
}

/// Открытый ключ улик в hex — для `EVIDENCE_KEY` в `tools/release.conf`.
/// Закрытый — из учётных данных службы; наружу не печатается.
fn evidence_public_key() -> Result<(), Box<dyn Error>> {
    let key = gasapp_server_db::runtime::secret("GASAPP_EVIDENCE_KEY")
        .and_then(|hex| gasapp_server_admin::cases::EvidenceKey::from_hex(&hex))
        .ok_or("не задан или негоден GASAPP_EVIDENCE_KEY (GASAPP_EVIDENCE_KEY_FILE)")?;
    println!("{}", hex::encode(key.public()));
    Ok(())
}

/// Выдаёт или снимает премиум: `premium grant <имя>` / `premium revoke <имя>`.
///
/// Премиум — право создавать каналы. Выдаётся вручную; то же делает
/// кнопка на странице «Аккаунт» админ-центра.
async fn premium() -> Result<(), Box<dyn Error>> {
    let usage = "использование: gasapp-server-admin premium grant|revoke <имя>";

    let grant = match std::env::args().nth(2).as_deref() {
        Some("grant") => true,
        Some("revoke") => false,
        _ => return Err(usage.into()),
    };

    let username = std::env::args()
        .nth(3)
        .map(|raw| raw.trim().trim_start_matches('@').to_lowercase())
        .filter(|name| !name.is_empty())
        .ok_or(usage)?;

    let pool = pool().await?;

    if gasapp_server_db::channels::set_premium(&pool, &username, grant).await? {
        println!(
            "@{username}: премиум {}",
            if grant { "выдан" } else { "снят" }
        );
        Ok(())
    } else {
        Err(format!("аккаунта @{username} нет").into())
    }
}

/// Отправщик пустых пушей (`gasapp-push.service`): слушает канал
/// конвертов и будит устройства через Apple и Google.
///
/// Ключи — учётными данными systemd (`GASAPP_APNS_KEY` — `.p8`,
/// `GASAPP_FCM_SERVICE_ACCOUNT` — JSON); несекретное — окружением:
/// `GASAPP_APNS_KEY_ID`, `GASAPP_APNS_TEAM_ID`, `GASAPP_APNS_TOPIC`.
/// Провайдер без ключа просто не используется.
async fn push() -> Result<(), Box<dyn Error>> {
    let pusher = pusher()?;
    let pool = pool().await?;
    pusher.run(pool).await;

    Ok(())
}

/// Текст объявления об обновлении по умолчанию — на двух языках: язык
/// устройства серверу неизвестен.
const UPDATE_TITLE: &str = "GasApp: обновите приложение · Update required";
const UPDATE_BODY: &str =
    "Установите GasApp 1.3 из App Store или Google Play — без неё сообщения не приходят. \
     Install GasApp 1.3 from the App Store or Google Play to keep receiving messages.";

/// Одно объявление всем устройствам: «обновите приложение». Показывает
/// его сама система телефона — так его увидят и прежние версии, которые
/// сами об обновлении сказать не умеют. Текст — из `GASAPP_ANNOUNCE_TITLE`
/// и `GASAPP_ANNOUNCE_BODY`, иначе по умолчанию.
async fn announce_update() -> Result<(), Box<dyn Error>> {
    let pusher = pusher()?;
    let pool = pool().await?;
    let title = std::env::var("GASAPP_ANNOUNCE_TITLE").unwrap_or_else(|_| UPDATE_TITLE.to_owned());
    let body = std::env::var("GASAPP_ANNOUNCE_BODY").unwrap_or_else(|_| UPDATE_BODY.to_owned());
    let (sent, failed) = pusher.announce(&pool, &title, &body).await;
    println!("объявление отправлено: {sent}, не дошло: {failed}");

    Ok(())
}

fn pusher() -> Result<gasapp_server_admin::push::Pusher, Box<dyn Error>> {
    use gasapp_server_admin::push::{Apns, Fcm, Pusher};

    let env = |name: &str| std::env::var(name).unwrap_or_default();

    let apns = gasapp_server_db::runtime::secret("GASAPP_APNS_KEY")
        .map(|key| {
            let topic = std::env::var("GASAPP_APNS_TOPIC")
                .unwrap_or_else(|_| "org.gasapp.messenger".to_owned());
            Apns::new(
                &key,
                &env("GASAPP_APNS_KEY_ID"),
                &env("GASAPP_APNS_TEAM_ID"),
                &topic,
            )
        })
        .transpose()?;
    let fcm = gasapp_server_db::runtime::secret("GASAPP_FCM_SERVICE_ACCOUNT")
        .map(|json| Fcm::new(&json))
        .transpose()?;

    if apns.is_none() && fcm.is_none() {
        return Err(
            "не задан ни GASAPP_APNS_KEY, ни GASAPP_FCM_SERVICE_ACCOUNT — будить нечем".into(),
        );
    }
    tracing::info!(
        apns = apns.is_some(),
        fcm = fcm.is_some(),
        "отправщик пушей запускается"
    );

    Ok(Pusher { apns, fcm })
}

/// Уведомляет оператора о новых жалобах — для cron.
///
/// 🔐 В тексте уведомления только число: имена и прочее — в самом
/// админ-центре. Канал уведомлений (Telegram, почта) — чужая служба.
async fn watch_reports() -> Result<(), Box<dyn Error>> {
    let pool = pool().await?;
    let fresh = queries::take_new_reports(&pool).await?;

    if fresh == 0 {
        return Ok(());
    }

    let text = format!("⚠️ {fresh} new report(s). Open GasApp Control → Reports.\n");

    match std::env::var("GASAPP_NOTIFY_CMD") {
        Ok(command) if !command.trim().is_empty() => {
            let mut child = tokio::process::Command::new("sh")
                .arg("-c")
                .arg(command)
                .stdin(std::process::Stdio::piped())
                .spawn()?;
            if let Some(mut stdin) = child.stdin.take() {
                stdin.write_all(text.as_bytes()).await?;
            }
            child.wait().await?;
        }
        _ => print!("{text}"),
    }

    Ok(())
}

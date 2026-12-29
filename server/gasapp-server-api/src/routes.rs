// SPDX-License-Identifier: AGPL-3.0-only

//! HTTP-эндпоинты по разделу 14.2 плана.
//!
//! # Что сервер отвечает и чего не отвечает
//!
//! Каждый обработчик здесь построен так, чтобы **ответ не сообщал
//! лишнего**. Это не стилистика: разница в ответах — оракул, по которому
//! перебором выясняется то, что сервер не должен раскрывать.
//!
//! * несуществующее имя и ошибка базы дают один и тот же `404`;
//! * неверная подпись и неизвестное устройство дают один и тот же `401`;
//! * исчерпанный пул предключей — не ошибка, а bundle без одноразового
//!   ключа: отказ позволил бы атакующему, вычерпав чужой пул, лишить
//!   контакт возможности принимать сообщения.
//!
//! # Про порядок проверок
//!
//! Rate limit проверяется **до** обращения к базе, proof-of-work — **до**
//! записи аккаунта. Обратный порядок означал бы, что дешёвый для
//! атакующего запрос заставляет сервер выполнять дорогую работу.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    routing::{get, post, put},
    Json, Router,
};
use gasapp_server_db::{
    repo::{self, RepoError},
    ATTACHMENT_TTL, ENVELOPE_TTL, MAX_ATTACHMENT_BYTES,
};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use tokio::sync::broadcast;
use uuid::Uuid;

use crate::{
    auth, certificate, pow,
    rate_limit::{self, RateLimiter},
};

/// Состояние, разделяемое обработчиками.
pub struct AppState {
    /// Наименьшая версия протокола клиента (`x-gasapp-protocol`); старшим
    /// клиентам — `426 Upgrade Required` (обязательное обновление, см.
    /// [`crate::upgrade`]). 0 — не проверять (тесты, прежние узлы).
    pub min_client_protocol: u8,
    /// Пул соединений с Postgres.
    pub pool: PgPool,
    /// Ограничитель discovery — против перебора username.
    pub discovery_limiter: Mutex<RateLimiter>,
    /// Последние ответы discovery по имени — их получает запрашивающий
    /// сверх бюджета имени (см. `discovery`).
    pub discovery_cache: Mutex<HashMap<String, (i64, DiscoveryResponse)>>,
    /// Ограничитель запечатанной отправки — по получателю.
    ///
    /// Считаются только принятые конверты: мусор без ключа доступа
    /// и без работы идёт в [`AppState::sealed_rejected_limiter`].
    pub sealed_limiter: Mutex<RateLimiter>,
    /// Ограничитель первых контактов (по proof-of-work) — по получателю;
    /// свой, чтобы незнакомцы не тратили бюджет собеседников.
    pub sealed_first_contact_limiter: Mutex<RateLimiter>,
    /// Ограничитель отвергнутых запечатанных попыток — по получателю.
    ///
    /// Попытки без верного ключа доступа считаются здесь, а не в бюджете
    /// получателя: чужой мусор не должен тратить то, что принадлежит
    /// его собеседникам.
    pub sealed_rejected_limiter: Mutex<RateLimiter>,
    /// Ограничитель выдачи prekey bundle.
    ///
    /// 🔐 Отдельный от остальных: выдача расходует одноразовый предключ,
    /// то есть тратит ресурс получателя, а не пропускную способность.
    pub bundle_limiter: Mutex<RateLimiter>,
    /// Неудачные попытки перепривязки аккаунта, по имени.
    ///
    /// 🔐 Считаются **только отказы**: верная подпись ключа
    /// восстановления проходит всегда. Прежде перепривязка делила
    /// ограничитель с discovery, и посторонний, зная имя, двадцатью
    /// бесплатными запросами в минуту не давал владельцу вернуть
    /// аккаунт — а подделать подпись ключа восстановления нельзя,
    /// так что ограничитель ничего не защищал, только мешал.
    pub recovery_failures_limiter: Mutex<RateLimiter>,
    /// Соль для ключей ограничителя.
    ///
    /// Живёт только в памяти процесса: после перезапуска счётчики нельзя
    /// сопоставить с адресами даже по дампу (раздел 14.4 — IP не хранится).
    pub limiter_salt: [u8; 32],
    /// Сложность proof-of-work при регистрации.
    pub pow_difficulty: u32,
    /// Хаб уведомлений о новых конвертах.
    ///
    /// Живёт в состоянии, а не глобально: тесты поднимают несколько
    /// экземпляров сервера в одном процессе, и общий хаб связал бы
    /// их между собой.
    pub hub: Arc<crate::hub::Hub>,
    /// Отправитель push-уведомлений.
    ///
    /// По умолчанию не делает ничего: сервер обязан работать без
    /// ключей Apple и Google. Разворачивающий инстанс для друзей
    /// не должен ради этого регистрироваться в Firebase.
    pub push: Arc<dyn crate::push::PushProvider>,
    /// Состояние узла для наблюдения.
    ///
    /// 🔐 Здесь только про сам процесс: доступность базы, жив ли
    /// слушатель, время работы. Ничего про пользователей — см.
    /// пояснение в модуле `health`.
    pub health: Arc<crate::health::HealthState>,

    /// Приватный ключ, которым сервер подписывает сертификаты
    /// отправителя (раздел 15.2).
    ///
    /// 🔐 Ключ узла, а не пользователя: им подписывается утверждение
    /// «этот identity-ключ принадлежит этому аккаунту». Утечка ключа
    /// позволяет выписывать поддельные сертификаты — то есть выдавать
    /// чужие сообщения за сообщения другого аккаунта. От этого
    /// защищает не он, а safety number, но менять его при подозрении
    /// всё равно нужно.
    ///
    /// В кластере ключ обязан быть одним на все узлы: сертификат,
    /// выданный одним узлом, проверяется клиентом независимо от того,
    /// через какой узел пришло сообщение. Задаётся переменной
    /// окружения, а не генерируется при старте.
    pub certificate_key: [u8; 32],

    /// Бюджет памяти одновременных загрузок (см. `limit_uploads`): место —
    /// мегабайт тела.
    pub upload_slots: Arc<tokio::sync::Semaphore>,
    /// Бюджет памяти одновременных скачиваний вложений и медиа каналов:
    /// место — мегабайт; блоб целиком занимает `FULL_DOWNLOAD_PERMITS`,
    /// часть по `Range` — свои мегабайты.
    pub download_slots: Arc<tokio::sync::Semaphore>,
    /// Места для ждущих вопросов «дошло ли» ([`crate::reached`]).
    pub status_waits: Arc<tokio::sync::Semaphore>,

    /// Отправитель писем с кодом подтверждения (см. [`crate::email`]).
    ///
    /// По умолчанию — [`crate::email::LogMailer`]: код уходит в журнал.
    /// Боевой отправитель ставит `main` по `GASAPP_EMAIL_CMD`.
    pub mailer: Arc<dyn crate::email::Mailer>,
    /// Ключ хеширования адресов почты.
    ///
    /// 🔐 В кластере обязан быть одним на все узлы: иначе один адрес
    /// давал бы на разных узлах разные хеши, и правило «один адрес —
    /// один аккаунт» перестало бы действовать.
    pub email_key: [u8; 32],
    /// Постоянный код подтверждения — только для тестов.
    ///
    /// ⚠️ `main` ставит его лишь при `GASAPP_ALLOW_INSECURE` (переменная
    /// `GASAPP_DEV_EMAIL_CODE`): с ним почту никто не подтверждает,
    /// код известен заранее. Нужен, чтобы проверять приложение и
    /// живые тесты ядра без почтовой службы.
    pub fixed_email_code: Option<String>,
    /// Общий предел писем с кодом в минуту (см.
    /// [`crate::email::CODES_PER_MINUTE`]).
    pub email_code_limiter: Mutex<RateLimiter>,
    /// Ограничитель публикаций — по каналу.
    pub channel_post_limiter: Mutex<RateLimiter>,
    /// Ограничитель действий читателя канала — по жетону подписчика.
    pub channel_reader_limiter: Mutex<RateLimiter>,
    /// Ограничитель проверок очереди по токену уведомлений — по
    /// устройству (см. [`crate::notify`]). Тратится только верным токеном.
    pub notify_limiter: Mutex<RateLimiter>,
    /// Ограничитель отвергнутых проверок очереди (неверный токен) — по
    /// устройству. 🔐 Отдельный: чужой мусор не тратит бюджет владельца
    /// (аудит 2026-11-28).
    pub notify_failures_limiter: Mutex<RateLimiter>,
    /// Ограничитель выборок конвертов по токену уведомлений — по
    /// устройству (см. [`crate::notify::fetch`]). Тратится только верным
    /// токеном; неверный — в [`AppState::notify_failures_limiter`].
    pub notify_fetch_limiter: Mutex<RateLimiter>,
    /// Ограничитель вопросов «дошло ли до телефона» — по первому номеру
    /// вопроса (см. [`crate::reached`]).
    pub sealed_status_limiter: Mutex<RateLimiter>,
}

/// Сколько предельных вложений узел принимает одновременно.
///
/// 🔐 Тело загрузки буферизуется целиком (до 101 МБ): работа считается
/// над всем блобом. Без предела десяток медленных загрузок через
/// onion-сервис — где нет ни nginx, ни ограничения по адресу — занимал
/// бы гигабайт памяти узла (аудит 2026-10-02, S-3).
pub const MAX_CONCURRENT_UPLOADS: usize = 8;

/// Весь бюджет загрузок: место — мегабайт тела.
///
/// ⚡ Прежде место было «на загрузку»: восемь фотографий по полмегабайта
/// занимали узел так же, как восемь стомегабайтных видео, и девятая
/// получала `429`. Память та же, а фотографий помещаются сотни.
const UPLOAD_BUDGET: usize = MAX_CONCURRENT_UPLOADS * FULL_UPLOAD_PERMITS as usize;

/// Мест на вложение предельной длины — и на тело, длина которого не названа.
const FULL_UPLOAD_PERMITS: u32 = 101;

/// Сколько мест бюджета загрузок занимает тело: по `Content-Length`, больше
/// которого HTTP-слой не прочитает, и не больше `limit` — предела маршрута.
pub(crate) fn upload_permits(headers: &axum::http::HeaderMap, limit: usize) -> u32 {
    const MIB: usize = 1024 * 1024;

    let named = headers
        .get(axum::http::header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(limit);
    u32::try_from(named.min(limit).div_ceil(MIB))
        .unwrap_or(FULL_UPLOAD_PERMITS)
        .clamp(1, FULL_UPLOAD_PERMITS)
}

/// Сколько вложений и медиа каналов узел отдаёт одновременно.
///
/// 🔐 Скачивание анонимно, а блоб перед отдачей целиком лежит в памяти
/// (до ста мегабайт). Без предела сотня одновременных запросов заняла
/// бы десять гигабайт, и узел убило бы ядро. Шестнадцать мест — это
/// не больше 1,6 ГБ в худшем случае.
pub const MAX_CONCURRENT_DOWNLOADS: usize = 16;

/// Сколько мест бюджета скачиваний ([`AppState::download_slots`]) занимает
/// блоб целиком: место — мегабайт, блоб — до 101 МБ.
const FULL_DOWNLOAD_PERMITS: u32 = 101;

/// Весь бюджет скачиваний: столько блобов целиком одновременно.
const DOWNLOAD_BUDGET: usize = MAX_CONCURRENT_DOWNLOADS * FULL_DOWNLOAD_PERMITS as usize;

/// Наибольшая часть вложения по `Range` (`attachment_range`). Часть
/// занимает в памяти и в бюджете скачиваний только свои мегабайты:
/// клиент качает большой файл несколькими частями одновременно — через
/// Tor каждая идёт своей цепочкой, — не забирая у других мест на весь блоб.
pub const MAX_RANGE_BYTES: u64 = 16 * 1024 * 1024;

/// Часть, запрошенная заголовком `Range: bytes=начало-конец`: начало и
/// длина. Только одна часть с обоими краями и не больше
/// [`MAX_RANGE_BYTES`]; иное — `None`, и отдаётся блоб целиком (RFC 9110
/// разрешает заголовок не исполнять).
pub(crate) fn attachment_range(headers: &axum::http::HeaderMap) -> Option<(u64, u64)> {
    let value = headers.get(axum::http::header::RANGE)?.to_str().ok()?;
    let (start, end) = value.trim().strip_prefix("bytes=")?.split_once('-')?;
    let start: u64 = start.trim().parse().ok()?;
    let end: u64 = end.trim().parse().ok()?;
    let length = end.checked_sub(start)?.checked_add(1)?;
    (length <= MAX_RANGE_BYTES).then_some((start, length))
}

/// Сколько может длиться одна загрузка вложения.
///
/// Сто мегабайт через Tor — десять-пятнадцать минут; дольше место
/// держит уже не человек, а тот, кто занимает его нарочно.
pub const UPLOAD_DEADLINE: std::time::Duration = std::time::Duration::from_mins(20);

impl AppState {
    /// Собирает состояние с лимитами из плана.
    #[must_use]
    /// Собирает состояние для одиночного узла.
    ///
    /// Лимиты применяются целиком: узел один, делить не на что.
    pub fn new(pool: PgPool, limiter_salt: [u8; 32]) -> Self {
        Self::with_nodes(pool, limiter_salt, rate_limit::DEFAULT_CLUSTER_NODES)
    }

    /// Собирает состояние с учётом числа узлов кластера.
    ///
    /// 🔐 Лимиты делятся на `nodes`: счётчики живут в памяти процесса,
    /// и без деления заявленные 20 запросов в минуту превратились бы
    /// в 60 на трёх узлах — то есть заявление перестало бы быть
    /// правдой.
    ///
    /// Число узлов задаётся конфигурацией, а не определяется само:
    /// автоопределение потребовало бы, чтобы узлы знали друг о друге,
    /// то есть ещё одного механизма, который может сломаться молча.
    #[must_use]
    pub fn with_nodes(pool: PgPool, limiter_salt: [u8; 32], nodes: u32) -> Self {
        Self::with_certificate_key(pool, limiter_salt, nodes, certificate_key_from_env())
    }

    /// Собирает состояние с явно заданным ключом подписи сертификатов.
    ///
    /// Нужен тестам: они поднимают сервер в процессе и должны знать
    /// ключ, чтобы проверять выданные сертификаты.
    #[must_use]
    pub fn with_certificate_key(
        pool: PgPool,
        limiter_salt: [u8; 32],
        nodes: u32,
        certificate_key: [u8; 32],
    ) -> Self {
        Self {
            certificate_key,
            min_client_protocol: 0,
            pool,
            discovery_limiter: Mutex::new(RateLimiter::new(rate_limit::per_node(
                rate_limit::DISCOVERY_PER_MINUTE,
                nodes,
            ))),
            discovery_cache: Mutex::new(HashMap::new()),
            bundle_limiter: Mutex::new(RateLimiter::new(rate_limit::per_node(
                rate_limit::BUNDLE_PER_MINUTE,
                nodes,
            ))),
            recovery_failures_limiter: Mutex::new(RateLimiter::new(rate_limit::per_node(
                rate_limit::DISCOVERY_PER_MINUTE,
                nodes,
            ))),
            sealed_limiter: Mutex::new(RateLimiter::new(rate_limit::per_node(
                rate_limit::KEYED_MESSAGES_PER_MINUTE,
                nodes,
            ))),
            sealed_rejected_limiter: Mutex::new(RateLimiter::new(rate_limit::per_node(
                rate_limit::MESSAGES_PER_MINUTE,
                nodes,
            ))),
            sealed_first_contact_limiter: Mutex::new(RateLimiter::new(rate_limit::per_node(
                rate_limit::FIRST_CONTACTS_PER_MINUTE,
                nodes,
            ))),
            limiter_salt,
            pow_difficulty: pow::DEFAULT_DIFFICULTY,
            hub: Arc::new(crate::hub::Hub::new()),
            push: Arc::new(crate::push::NoPush),
            health: Arc::new(crate::health::HealthState::new()),
            upload_slots: Arc::new(tokio::sync::Semaphore::new(UPLOAD_BUDGET)),
            download_slots: Arc::new(tokio::sync::Semaphore::new(DOWNLOAD_BUDGET)),
            status_waits: Arc::new(tokio::sync::Semaphore::new(
                crate::reached::MAX_STATUS_WAITS,
            )),
            mailer: Arc::new(crate::email::LogMailer),
            email_key: crate::email::key_from_env().unwrap_or([0u8; 32]),
            fixed_email_code: None,
            email_code_limiter: Mutex::new(RateLimiter::new(rate_limit::per_node(
                crate::email::CODES_PER_MINUTE,
                nodes,
            ))),
            channel_post_limiter: Mutex::new(RateLimiter::new(rate_limit::per_node(
                crate::channels::POSTS_PER_MINUTE,
                nodes,
            ))),
            channel_reader_limiter: Mutex::new(RateLimiter::new(rate_limit::per_node(
                crate::channels::READER_ACTIONS_PER_MINUTE,
                nodes,
            ))),
            notify_limiter: Mutex::new(RateLimiter::new(rate_limit::per_node(
                crate::notify::NOTIFY_CHECKS_PER_MINUTE,
                nodes,
            ))),
            notify_failures_limiter: Mutex::new(RateLimiter::new(rate_limit::per_node(
                crate::notify::NOTIFY_FAILURES_PER_MINUTE,
                nodes,
            ))),
            notify_fetch_limiter: Mutex::new(RateLimiter::new(rate_limit::per_node(
                crate::notify::NOTIFY_FETCHES_PER_MINUTE,
                nodes,
            ))),
            sealed_status_limiter: Mutex::new(RateLimiter::new(rate_limit::per_node(
                crate::reached::STATUS_PER_MINUTE,
                nodes,
            ))),
        }
    }
}

/// 🔐 Ограничивает одновременные загрузки вложений и их длительность.
///
/// Место занимается до чтения тела: тело и есть то, что занимает память.
/// Мест нет — `429`, клиент повторит через очередь. Загрузка дольше
/// [`UPLOAD_DEADLINE`] обрывается, и место освобождается.
async fn limit_uploads(
    State(state): State<Arc<AppState>>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    hold_upload(&state, MAX_ATTACHMENT_BYTES, request, next).await
}

/// Как [`limit_uploads`], но для части вложения (`uploads`).
async fn limit_part_uploads(
    State(state): State<Arc<AppState>>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    hold_upload(&state, crate::uploads::MAX_PART_BYTES, request, next).await
}

/// Держит места бюджета загрузок, пока запрос с телом до `limit` байт не
/// обработан.
async fn hold_upload(
    state: &AppState,
    limit: usize,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse as _;

    let permits = upload_permits(request.headers(), limit);
    let Ok(_slot) = Arc::clone(&state.upload_slots).try_acquire_many_owned(permits) else {
        return ApiError::TooManyRequests.into_response();
    };

    tokio::time::timeout(UPLOAD_DEADLINE, next.run(request))
        .await
        .unwrap_or_else(|_| ApiError::TooManyRequests.into_response())
}

/// 🔐 Ограничивает одновременные скачивания блобов.
///
/// Место держится, пока тело ответа не отдано целиком либо соединение
/// не оборвано: память занята именно это время, а не время обработчика.
/// Мест нет — `429`. Медленного читателя обрывает балансировщик
/// (таймаут отдачи): узел сам срок здесь не считает.
async fn limit_downloads(
    State(state): State<Arc<AppState>>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    hold_download(&state, FULL_DOWNLOAD_PERMITS, request, next).await
}

/// Как [`limit_downloads`], но для вложений, которые отдаются частями: часть
/// по `Range` ([`attachment_range`]) занимает в бюджете свои мегабайты, а не
/// весь блоб.
async fn limit_attachment_downloads(
    State(state): State<Arc<AppState>>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let permits =
        attachment_range(request.headers()).map_or(FULL_DOWNLOAD_PERMITS, |(_, length)| {
            u32::try_from(length.div_ceil(1024 * 1024))
                .unwrap_or(FULL_DOWNLOAD_PERMITS)
                .clamp(1, FULL_DOWNLOAD_PERMITS)
        });
    hold_download(&state, permits, request, next).await
}

/// Как [`limit_downloads`], но для звена резервной копии: оно не больше
/// 32 МиБ и занимает в бюджете столько мегабайт, а не место целого
/// вложения.
async fn limit_backup_downloads(
    State(state): State<Arc<AppState>>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    hold_download(&state, BACKUP_DOWNLOAD_PERMITS, request, next).await
}

/// Мест бюджета скачиваний на звено копии: его предел в мегабайтах.
const BACKUP_DOWNLOAD_PERMITS: u32 = 32;

/// Держит `permits` мест бюджета скачиваний, пока тело ответа не отдано.
async fn hold_download(
    state: &AppState,
    permits: u32,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::body::HttpBody as _;
    use axum::response::IntoResponse as _;
    use futures_util::StreamExt as _;

    let Ok(slot) = Arc::clone(&state.download_slots).try_acquire_many_owned(permits) else {
        return ApiError::TooManyRequests.into_response();
    };

    let (mut parts, body) = next.run(request).await.into_parts();

    // Длина известна заранее — блоб целиком в памяти; без заголовка
    // ответ ушёл бы кусками, и клиент не узнал бы размер до конца.
    if let Some(length) = body.size_hint().exact() {
        parts.headers.insert(
            axum::http::header::CONTENT_LENGTH,
            axum::http::HeaderValue::from(length),
        );
    }

    let held = body.into_data_stream().map(move |chunk| {
        // Место живёт вместе с потоком тела.
        let _slot = &slot;
        chunk
    });

    axum::response::Response::from_parts(parts, axum::body::Body::from_stream(held))
}

/// Ошибка API в терминах HTTP.
///
/// Тела ответов намеренно скупы: детали помогали бы атакующему
/// и не помогают добросовестному клиенту, который знает контракт.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApiError {
    /// Запрос некорректен.
    BadRequest,
    /// Аутентификация не прошла.
    Unauthorized,
    /// Запрос понятен, но права на него нет: неверный код из письма
    /// или создание канала без премиума.
    Forbidden,
    /// На этот адрес почты уже есть аккаунт.
    EmailTaken,
    /// Письмо с кодом не удалось отправить.
    Unavailable,
    /// Запрошенного не существует.
    NotFound,
    /// Имя занято.
    Conflict,
    /// Превышен лимит частоты.
    TooManyRequests,
    /// Полезная нагрузка слишком велика.
    PayloadTooLarge,
    /// Место, отведённое устройству, исчерпано.
    InsufficientStorage,
    /// Аккаунт заморожен либо заблокирован оператором. Подробности —
    /// в `/v1/accounts/{device}/status`, единственном открытом ему
    /// запросе.
    Locked,
    /// Внутренний сбой.
    Internal,
}

impl ApiError {
    /// Код ответа.
    #[must_use]
    pub const fn status(self) -> StatusCode {
        match self {
            Self::BadRequest => StatusCode::BAD_REQUEST,
            Self::Unauthorized => StatusCode::UNAUTHORIZED,
            Self::Forbidden => StatusCode::FORBIDDEN,
            Self::EmailTaken => StatusCode::UNPROCESSABLE_ENTITY,
            Self::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
            Self::NotFound => StatusCode::NOT_FOUND,
            Self::Conflict => StatusCode::CONFLICT,
            Self::TooManyRequests => StatusCode::TOO_MANY_REQUESTS,
            Self::PayloadTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            Self::InsufficientStorage => StatusCode::INSUFFICIENT_STORAGE,
            Self::Locked => StatusCode::LOCKED,
            Self::Internal => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

impl From<RepoError> for ApiError {
    fn from(error: RepoError) -> Self {
        match error {
            RepoError::NotFound => Self::NotFound,
            RepoError::UsernameTaken => Self::Conflict,
            RepoError::EmailTaken => Self::EmailTaken,
            // Повтор перепривязки — отказ авторизации, а не «конфликт»:
            // отличать их вслух незачем.
            RepoError::Conflict => Self::Unauthorized,
            // Чужой ключ identity — испорченный запрос, а не «имя занято»:
            // настоящему владельцу свежего ключа сюда не попасть.
            RepoError::IdentityInUse => Self::BadRequest,
            RepoError::EnvelopeTooLarge | RepoError::AttachmentTooLarge => Self::PayloadTooLarge,
            // Исчерпанная квота — не «слишком большой файл»: тот же
            // файл пройдёт, когда прежние вложения истекут. 507 говорит
            // именно это, а 413 заставил бы клиента сжимать заново
            // и упереться снова.
            RepoError::QuotaExceeded => Self::InsufficientStorage,
            RepoError::Database => Self::Internal,
        }
    }
}

impl axum::response::IntoResponse for ApiError {
    fn into_response(self) -> axum::response::Response {
        // Тело пустое: код ответа уже всё сказал, а текст ошибки
        // мог бы раскрыть внутреннее устройство.
        self.status().into_response()
    }
}

/// Запрос регистрации.
#[derive(Debug, Deserialize)]
pub struct RegisterRequest {
    /// Желаемое имя.
    pub username: String,
    /// Публичный identity-ключ аккаунта, hex.
    pub identity_key: String,
    /// Публичный identity-ключ первого устройства, hex.
    pub device_identity_key: String,
    /// 🔐 Пост-квантовая половина identity — ключ ML-DSA-65, hex.
    #[serde(default)]
    pub pq_identity_key: Option<String>,
    /// Гибридная привязка половин identity, hex.
    #[serde(default)]
    pub identity_binding: Option<String>,
    /// Ключ восстановления аккаунта — классическая половина, hex.
    #[serde(default)]
    pub recovery_key: Option<String>,
    /// Ключ восстановления аккаунта — ML-DSA-65, hex.
    #[serde(default)]
    pub recovery_pq_key: Option<String>,
    /// Адрес почты, подтверждённый кодом.
    pub email: String,
    /// Код из письма (см. `/v1/accounts/email/code`).
    pub email_code: String,
    /// Челлендж proof-of-work, hex.
    pub pow_challenge: String,
    /// Решение proof-of-work.
    pub pow_nonce: u64,
}

/// Ответ на регистрацию.
#[derive(Debug, Serialize)]
pub struct RegisterResponse {
    /// Идентификатор аккаунта.
    pub account_id: Uuid,
    /// Идентификатор первого устройства.
    pub device_id: Uuid,
}

/// Сколько живёт снимок ответа discovery, отдаваемый сверх бюджета имени.
const DISCOVERY_SNAPSHOT_MILLIS: i64 = 5 * 60 * 1000;

/// Предел числа снимков discovery в памяти узла.
const DISCOVERY_CACHE_ENTRIES: usize = 1024;

/// Ответ discovery.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveryResponse {
    /// Идентификатор аккаунта.
    pub account_id: Uuid,
    /// Публичный identity-ключ, hex.
    pub identity_key: String,
    /// Устройства аккаунта.
    ///
    /// Без них клиент не может ни забрать prekey bundle, ни отправить
    /// сообщение: и то и другое адресуется по устройству, а discovery
    /// раньше отдавал только аккаунт — узнать устройство было неоткуда.
    ///
    /// Список, а не одно устройство: у аккаунта их несколько, и
    /// сообщение доставляется каждому (раздел 13.1).
    pub device_ids: Vec<Uuid>,
    /// Ключ ML-KEM-1024 sealed sender первого устройства, hex.
    ///
    /// 🔐 Без него отправитель не может запечатать конверт гибридно,
    /// и имя отправителя защищала бы одна кривая X25519. Подписан
    /// identity-ключом владельца — подпись проверяет отправитель.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sealed_kem_public: Option<String>,
    /// Подпись ключа ML-KEM sealed sender, hex.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sealed_kem_signature: Option<String>,
    /// Пост-квантовая половина identity, hex.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pq_identity_key: Option<String>,
    /// Гибридная привязка половин identity, hex.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity_binding: Option<String>,
    /// Подписанный ключом аккаунта список устройств, hex
    /// (`docs/protocol/MULTI-DEVICE.md`). Нет — у аккаунта одно
    /// устройство. 🔐 Подпись проверяет клиент.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_list: Option<String>,
    /// Ключи sealed sender каждого устройства — когда устройств больше
    /// одного. 🔐 Подписаны ключом своего устройства, проверяет клиент.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub devices: Vec<DiscoveredDevice>,
    /// Узел сверяет отпечаток этого ответа при отправке
    /// (`SealedSendRequest::discovery`, [`crate::discovery_digest`]):
    /// клиент может слать по запомненному ответу, не спрашивая discovery
    /// перед каждым сообщением, — изменившееся вернёт `409`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub send_check: bool,
}

/// Устройство в ответе discovery.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredDevice {
    /// Устройство.
    pub device_id: Uuid,
    /// Ключ ML-KEM-1024 sealed sender, hex.
    pub sealed_kem_public: String,
    /// Его подпись, hex.
    pub sealed_kem_signature: String,
    /// Подпись членства в аккаунте ключом устройства, hex.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub membership: Option<String>,
}

/// Регистрация токена push-уведомлений.
#[derive(Debug, Deserialize)]
pub struct PushTokenRequest {
    /// Провайдер: `fcm`, `apns` или `unified`.
    pub provider: String,
    /// Токен, выданный провайдером.
    pub token: String,
}
/// Публикация предключей.
#[derive(Debug, Deserialize)]
pub struct PublishKeysRequest {
    /// Идентификатор подписанного предключа.
    pub signed_key_id: i32,
    /// Публичная часть подписанного предключа, hex.
    pub signed_public: String,
    /// Подпись подписанного предключа, hex.
    pub signed_signature: String,
    /// Идентификатор пост-квантового предключа.
    pub kem_key_id: i32,
    /// Публичная часть пост-квантового предключа, hex.
    pub kem_public: String,
    /// Подпись пост-квантового предключа, hex.
    pub kem_signature: String,
    /// Одноразовые предключи: идентификатор и публичная часть.
    #[serde(default)]
    pub one_time: Vec<(i32, String)>,
    /// Одноразовые пост-квантовые: идентификатор, ключ, подпись.
    #[serde(default)]
    pub one_time_kem: Vec<(i32, String, String)>,
    /// Ключ ML-KEM-1024 sealed sender устройства, hex.
    #[serde(default)]
    pub sealed_kem_public: Option<String>,
    /// Подпись ключа ML-KEM sealed sender identity-ключом, hex.
    #[serde(default)]
    pub sealed_kem_signature: Option<String>,
    /// Пост-квантовая половина identity — у аккаунтов, заведённых без неё.
    #[serde(default)]
    pub pq_identity_key: Option<String>,
    /// Гибридная привязка половин identity.
    #[serde(default)]
    pub identity_binding: Option<String>,
}

/// Выдаваемый prekey bundle.
#[derive(Debug, Serialize)]
pub struct BundleResponse {
    /// Устройство, которому принадлежит набор.
    pub device_id: Uuid,
    /// Ключ ML-KEM-1024 sealed sender **этого** устройства, hex
    /// (`docs/protocol/MULTI-DEVICE.md`: у каждого устройства свой).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sealed_kem_public: Option<String>,
    /// Его подпись ключом устройства, hex.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sealed_kem_signature: Option<String>,
    /// Identity-ключ устройства, hex.
    pub identity_key: String,
    /// Пост-квантовая половина identity владельца, hex.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pq_identity_key: Option<String>,
    /// Гибридная привязка половин identity, hex.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity_binding: Option<String>,
    /// Идентификатор подписанного предключа.
    pub signed_key_id: i32,
    /// Публичная часть подписанного предключа, hex.
    pub signed_public: String,
    /// Подпись, hex.
    pub signed_signature: String,
    /// Идентификатор пост-квантового предключа.
    pub kem_key_id: i32,
    /// Публичная часть пост-квантового предключа, hex.
    pub kem_public: String,
    /// Подпись пост-квантового предключа, hex.
    pub kem_signature: String,
    /// Одноразовый предключ, если пул не исчерпан.
    pub one_time: Option<(i32, String)>,
    /// Одноразовый пост-квантовый предключ.
    pub one_time_kem: Option<(i32, String, String)>,
    /// Ослаблена ли forward secrecy первого сообщения.
    ///
    /// Клиент обязан показать это в Security Center: систематическое
    /// исчерпание пула может означать, что кто-то намеренно вычерпывает
    /// предключи собеседника.
    pub degraded: bool,
}

/// Конверт, отдаваемый получателю.
#[derive(Debug, Serialize)]
pub struct EnvelopeResponse {
    /// Идентификатор конверта.
    pub envelope_id: Uuid,
    /// Шифротекст, hex.
    pub ciphertext: String,
    /// Время постановки в очередь, округлённое до часа.
    pub queued_at_bucketed: i64,
}

/// Запрос проверки подписи челленджа.
#[derive(Debug, Deserialize)]
pub struct VerifyRequest {
    /// Устройство, которое аутентифицируется.
    pub device_id: Uuid,
    /// Челлендж, выданный сервером, hex.
    pub challenge: String,
    /// Когда челлендж был выпущен, миллисекунды Unix.
    pub issued_at: i64,
    /// Подпись челленджа ключом устройства, hex.
    pub signature: String,
}

/// Смена ключа закрытого канала: ключи доставки участников, новая
/// эпоха и звенья цепочки.
fn channel_key_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/v1/channels/own/:device_id/:channel_id/keys",
            get(crate::channels::member_keys).post(crate::channels::rekey),
        )
        .route(
            "/v1/channels/reader/:device_id/:channel_id/key",
            post(crate::channels::set_member_key),
        )
        .route(
            "/v1/channels/reader/:device_id/:channel_id/epochs",
            get(crate::channels::epochs),
        )
        // Жалоба на канал — от любого аккаунта.
        .route(
            "/v1/channels/reader/:device_id/:channel_id/report",
            post(crate::channels::report),
        )
}

/// Маршруты премиума и каналов (см. `channels`).
fn channel_routes(state: &Arc<AppState>) -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/v1/accounts/:device_id/status",
            get(crate::channels::account_status),
        )
        .route("/v1/channels/own/:device_id", post(crate::channels::create))
        .route(
            "/v1/channels/own/:device_id/:channel_id",
            put(crate::channels::update).delete(crate::channels::delete),
        )
        // Запись: POST — новая, PUT — правка или удаление (номер записи
        // в теле: проверка подписи знает пути с одним и двумя UUID).
        .route(
            "/v1/channels/own/:device_id/:channel_id/posts",
            post(crate::channels::publish).put(crate::channels::replace),
        )
        // Закрытый канал: приглашения, заявки и участники — для тех,
        // кто канал ведёт.
        .route(
            "/v1/channels/own/:device_id/:channel_id/invites",
            post(crate::channels::add_invite).delete(crate::channels::revoke_invite),
        )
        .route(
            "/v1/channels/own/:device_id/:channel_id/requests",
            get(crate::channels::list_requests).post(crate::channels::answer_request),
        )
        .route(
            "/v1/channels/own/:device_id/:channel_id/subscribers",
            get(crate::channels::list_subscribers).delete(crate::channels::remove_subscriber),
        )
        .route(
            "/v1/channels/own/:device_id/:channel_id/bans",
            get(crate::channels::list_bans).delete(crate::channels::unban),
        )
        // Заявка на вход и её состояние — от имени заявителя.
        .route(
            "/v1/channels/reader/:device_id/:channel_id/join",
            get(crate::channels::join_status).post(crate::channels::request_join),
        )
        // 🔐 Чтение закрытого канала — только участникам, за подписью.
        .route(
            "/v1/channels/reader/:device_id/:channel_id/info",
            get(crate::channels::member_info),
        )
        .route(
            "/v1/channels/reader/:device_id/:channel_id/posts",
            get(crate::channels::member_posts),
        )
        .route(
            "/v1/channels/reader/:device_id/:channel_id/media/:media_id",
            get(crate::channels::member_media).layer(axum::middleware::from_fn_with_state(
                state.clone(),
                limit_downloads,
            )),
        )
        // Подписчик канала — аккаунт: подписка, отметка «дочитал»
        // и реакция идут за подписью устройства.
        .route(
            "/v1/channels/reader/:device_id/:channel_id/subscribe",
            post(crate::channels::subscribe),
        )
        .route(
            "/v1/channels/reader/:device_id/:channel_id/unsubscribe",
            post(crate::channels::unsubscribe),
        )
        .route(
            "/v1/channels/reader/:device_id/:channel_id/seen",
            post(crate::channels::seen),
        )
        .route(
            "/v1/channels/reader/:device_id/:channel_id/react",
            post(crate::channels::react),
        )
        // Администраторы канала: назначает и снимает только владелец.
        .route(
            "/v1/channels/own/:device_id/:channel_id/admins",
            post(crate::channels::add_admin).delete(crate::channels::remove_admin),
        )
        // Медиа канала: шифроблоб сырыми байтами. Предел тела поднят
        // только здесь. Место загрузки (общее с вложениями) занимает
        // слой проверки подписи — он читает тело раньше любого слоя
        // маршрута, и ограничивать после него было бы поздно.
        .route(
            "/v1/channels/own/:device_id/:channel_id/media",
            post(crate::channels::upload_media)
                .delete(crate::channels::delete_media)
                .layer(axum::extract::DefaultBodyLimit::max(
                    crate::authz::MAX_CHANNEL_MEDIA_BODY_BYTES,
                )),
        )
        // 🔐 Чтение — без подписи: по ссылке канал читается анонимно.
        // Подписчик — аккаунт, его маршруты выше (миграция 0019).
        .route("/v1/channels/feed/:channel_id", get(crate::channels::info))
        .route(
            "/v1/channels/feed/:channel_id/posts",
            get(crate::channels::posts),
        )
        .route(
            "/v1/channels/feed/:channel_id/media/:media_id",
            get(crate::channels::media).layer(axum::middleware::from_fn_with_state(
                state.clone(),
                limit_downloads,
            )),
        )
        // Публичные каналы: по точному имени и поиском по его началу.
        .route(
            "/v1/channels/handle/:handle",
            get(crate::channels::by_handle),
        )
        .route("/v1/channels/search", get(crate::channels::search))
}

/// Собирает маршрутизатор.
#[allow(
    clippy::too_many_lines,
    reason = "список маршрутов с пояснениями: разбивка по частям только спрятала бы его"
)]
pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/v1/accounts/register", post(register))
        // Боты: токен берёт владелец (за подписью), регистрируется по
        // нему программа бота (без подписи — аккаунта у неё ещё нет).
        .route("/v1/bots/register", post(crate::bots::register))
        .route(
            "/v1/bots/own/:device_id",
            get(crate::bots::list)
                .post(crate::bots::create)
                .delete(crate::bots::delete),
        )
        // Письмо с кодом подтверждения адреса — шаг перед регистрацией.
        .route("/v1/accounts/email/code", post(crate::email::request_code))
        // Условия запроса письма: окно времени и текущая цена.
        .route("/v1/accounts/email/challenge", get(crate::email::challenge))
        .merge(channel_routes(&state))
        .merge(channel_key_routes())
        // 🔐 Перепривязка аккаунта к новой identity — без подписи
        // устройства (старых устройств у человека уже нет): право
        // доказывает подпись ключа восстановления (см. `recovery`).
        .route("/v1/accounts/recover", post(recover_account))
        // 🔐 Удаление аккаунта (MASVS PRIVACY-3.2).
        //
        // Адресуется устройством, а не аккаунтом: право доказывается
        // подписью, а подписывает устройство. Аккаунт сервер находит
        // сам — иначе клиент назвал бы чужой.
        .route(
            "/v1/accounts/:device_id",
            axum::routing::delete(delete_account),
        )
        .route("/v1/auth/verify", post(verify_auth))
        .route("/v1/discovery/username/:username", get(discovery))
        // Несколько устройств (docs/protocol/MULTI-DEVICE.md): ящик
        // связывания — без подписи (nonce из QR), грант и отключение —
        // за подписью основного устройства.
        .route("/v1/link/:nonce", post(crate::linking::open))
        // Цена ящика растёт с заполнением; клиент спрашивает её перед
        // работой. Отдельный путь: рядом с `/v1/link/:nonce` он совпал
        // бы с параметром.
        .route("/v1/linking/challenge", get(crate::linking::challenge))
        // Список устройств по аккаунту из сертификата отправителя: так
        // получатель узнаёт, чьё это новое устройство.
        .route(
            "/v1/accounts/by-id/:account_id/device-list",
            get(crate::linking::device_list_of),
        )
        .route("/v1/link/:nonce/request", get(crate::linking::request))
        .route("/v1/link/:nonce/grant", get(crate::linking::take_grant))
        .route("/v1/link/:nonce/complete", post(crate::linking::complete))
        .route(
            "/v1/devices/:device_id/link/:nonce",
            put(crate::linking::grant),
        )
        .route(
            "/v1/devices/:device_id/linked/:target",
            axum::routing::delete(crate::linking::unlink),
        )
        .route(
            "/v1/devices/:device_id/device-list",
            put(crate::linking::refresh),
        )
        // 🔐 Журнал ключей (§9.7): без аутентификации — сервер не должен
        // знать, кто проверяет, иначе показал бы проверяющему своё дерево.
        .route("/v1/kt/heads", get(crate::kt::heads_all))
        .route("/v1/kt/heads/:from", get(crate::kt::heads_from))
        .route("/v1/kt/proofs", post(crate::kt::proofs))
        .route("/v1/keys/:device_id", put(publish_keys))
        .route("/v1/keys/:device_id/bundle", get(take_bundle))
        .route("/v1/keys/:device_id/count", get(count_keys))
        // Очередь устройства: только чтение, за подписью владельца.
        //
        // 🔐 Отправки здесь нет. Прежде `POST` принимал конверт за
        // подписью отправителя — для первого сообщения, пока ключа
        // доступа ещё нет. Первый контакт давно запечатан (proof-of-work),
        // клиент маршрутом не пользовался, а сервер, который его держит,
        // мог бы принять подписанный конверт от изменённого клиента —
        // и узнать, кто кому пишет. Единственный путь отправки —
        // `/v1/sealed/messages`.
        .route("/v1/messages/:device_id", get(fetch_messages))
        // Sealed sender (раздел 15.2).
        //
        // 🔐 Отправка идёт по отдельному маршруту без аутентификации
        // отправителя: подпись и была бы той меткой, которую sealed
        // sender убирает. Право на отправку доказывается ключом
        // доступа получателя, а не личностью отправителя.
        .route("/v1/sealed/messages", post(send_sealed_message))
        // Серия одному устройству одним запросом (`send_sealed_batch`).
        .route("/v1/sealed/messages/batch", post(send_sealed_batch))
        .route("/v1/sealed/access/:device_id", put(publish_sealed_access))
        .route("/v1/sealed/certificate/:device_id", get(issue_certificate))
        .route("/v1/sealed/report/:device_id", post(report_sealed_sender))
        .route("/v1/sealed/report-key", get(report_evidence_key))
        // «Дошло до телефона» — анонимный вопрос отправителя по номерам
        // своих конвертов (`crate::reached`).
        .route("/v1/sealed/status", post(crate::reached::status))
        // Замеры скорости приложений — мониторинг (`crate::perf`): без
        // подписи и без устройства.
        .route(
            "/v1/perf",
            post(crate::perf::receive).layer(axum::extract::DefaultBodyLimit::max(
                crate::perf::MAX_BODY_BYTES,
            )),
        )
        // Уведомления о новых конвертах.
        //
        // По сокету уходит только слово «envelope» — сам конверт
        // забирается обычным GET. Доставка прямо в сокет связала бы
        // момент отправки с присутствием получателя, а это ровно та
        // корреляция, которую собирают при наблюдении за трафиком.
        //
        // 🔐 Маршрут требует подпись устройства. Без неё та же
        // корреляция раздавалась даром: `discovery` отдаёт `device_ids`
        // по имени пользователя без аутентификации, а сокет открывал
        // по этому идентификатору поток уведомлений кому угодно.
        // Время прихода «envelope» и есть метаданные — см. `hub`.
        .route("/v1/ws/:device_id", get(crate::hub::websocket_handler))
        // Токен push: клиент присылает его после регистрации
        // и при каждой смене — провайдеры их отзывают.
        .route(
            "/v1/push/:device_id",
            put(register_push_token).delete(unregister_push_token),
        )
        // Уведомления без провайдера (ADR-040): токен регистрируется за
        // подписью, очередь по нему проверяется без неё — в фоне
        // приложение заперто и подписывать ему нечем.
        .route(
            "/v1/notify/:device_id",
            put(crate::notify::register).delete(crate::notify::unregister),
        )
        .route("/v1/notify/check", post(crate::notify::check))
        // Конверты по тому же токену — шифротекст, без права подтвердить
        // приём: пуш будит запертое приложение, и оно скачивает пришедшее,
        // расшифровка — при входе (`crate::notify::fetch`).
        .route("/v1/notify/fetch", post(crate::notify::fetch))
        // Проверка готовности узла.
        //
        // 🔐 Не должна торчать в интернет: версия подсказывает
        // атакующему, какие уязвимости пробовать. Балансировщик
        // отдаёт её только внутренней сети.
        .route("/health", get(crate::health::health))
        .route(
            "/v1/messages/:device_id/:envelope_id",
            axum::routing::delete(ack_message),
        )
        .route("/v1/messages/:device_id/ack", post(ack_messages))
        // Вложения: шифроблоб внутрь, шифроблоб наружу.
        //
        // 🔐 Тело — сырые байты, а не JSON с hex: hex удваивает объём,
        // и стомегабайтный файл занял бы двести мегабайт трафика
        // и памяти на разбор.
        //
        // Предел тела поднят отдельно для этих двух маршрутов:
        // умолчание axum в 2 МБ отвергло бы любое вложение крупнее
        // короткого голосового, а поднимать его для всего сервера
        // значило бы разрешить стомегабайтную регистрацию.
        // 🔐 Загрузка и скачивание — без подписи: сервер не знает ни
        // загрузчика, ни получателя (см. `upload_attachment`).
        .route(
            "/v1/attachments/blob",
            post(upload_attachment)
                .layer(axum::extract::DefaultBodyLimit::max(MAX_ATTACHMENT_BYTES))
                .layer(axum::middleware::from_fn_with_state(
                    state.clone(),
                    limit_uploads,
                )),
        )
        // ⚡ То же вложение частями: каждая — своей цепочкой Tor (`uploads`).
        .route(
            "/v1/attachments/part",
            post(crate::uploads::upload_part)
                .layer(axum::extract::DefaultBodyLimit::max(
                    crate::uploads::MAX_PART_BYTES,
                ))
                .layer(axum::middleware::from_fn_with_state(
                    state.clone(),
                    limit_part_uploads,
                )),
        )
        .route(
            "/v1/attachments/blob/:attachment_id",
            get(download_attachment).layer(axum::middleware::from_fn_with_state(
                state.clone(),
                limit_attachment_downloads,
            )),
        )
        // Автоматические резервные копии (`backups`): ячейка по секрету
        // из recovery key, без подписи и без аккаунта.
        .route(
            "/v1/backups",
            get(crate::backups::list).delete(crate::backups::delete),
        )
        .route(
            "/v1/backups/:generation",
            put(crate::backups::put)
                .layer(axum::extract::DefaultBodyLimit::max(
                    crate::backups::MAX_BACKUP_BODY,
                ))
                .layer(axum::middleware::from_fn_with_state(
                    state.clone(),
                    limit_uploads,
                ))
                .merge(
                    get(crate::backups::get).layer(axum::middleware::from_fn_with_state(
                        state.clone(),
                        limit_backup_downloads,
                    )),
                ),
        )
        // 🔐 Подписанные запросы — через проверку подписи и тела
        // (`authz::verify_signed_request`). `route_layer`, а не `layer`:
        // слой работает после маршрутизации, когда устройство из пути
        // известно. Надет на все маршруты выше — неподписанные проходят
        // его насквозь.
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            crate::authz::verify_signed_request,
        ))
        // Обязательное обновление: старым клиентам — 426 (`upgrade`).
        // `layer` — снаружи всего, до подписи и разбора тела.
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            crate::upgrade::require_protocol,
        ))
        // ⚡ Каждый ответ говорит мосту приложения, что повтор конверта
        // узнаётся ([`ONCE_HEADER`]): только тогда он копирует отправку.
        .layer(axum::middleware::map_response(advertise_once))
        .with_state(state)
}

/// Заголовок ответа: узел узнаёт повтор запечатанного конверта
/// (`repo::enqueue_sealed`). По нему мост приложения (`gasapp-tor`,
/// `hedge`) решает, можно ли слать копию медленной отправки запасной
/// цепочкой: без него копия легла бы вторым конвертом. Есть в каждом
/// ответе — мост узнаёт это с первого же запроса.
pub const ONCE_HEADER: &str = "x-gasapp-once";

async fn advertise_once(mut response: axum::response::Response) -> axum::response::Response {
    response.headers_mut().insert(
        axum::http::HeaderName::from_static(ONCE_HEADER),
        axum::http::HeaderValue::from_static("1"),
    );
    response
}

/// Регистрация аккаунта.
///
/// Proof-of-work проверяется **до** обращения к базе: иначе дешёвый
/// запрос заставлял бы сервер выполнять дорогую работу.
async fn register(
    State(state): State<Arc<AppState>>,
    Json(request): Json<RegisterRequest>,
) -> Result<Json<RegisterResponse>, ApiError> {
    let challenge = decode_hex(&request.pow_challenge)?;
    let identity = decode_hex(&request.identity_key)?;
    let device_identity = decode_hex(&request.device_identity_key)?;

    // 🔐 Ключи — ровно 32 байта, как при перепривязке. Прежде длина
    // не проверялась: сервер хранил и раздавал ключ любой длины, а журнал
    // ключей такой аккаунт молча пропускал.
    if identity.len() != 32 || device_identity.len() != 32 {
        return Err(ApiError::BadRequest);
    }

    // 🔐 Челлендж обязан быть выведен из этой самой регистрации.
    //
    // Прежде сервер проверял работу над любым челленджем, который
    // прислал клиент, и одно решение регистрировало сколько угодно
    // аккаунтов. Теперь решение привязано к имени и ключам: для нового
    // имени его надо искать заново (см. `pow::registration_challenge`).
    if challenge != pow::registration_challenge(&request.username, &identity, &device_identity) {
        return Err(ApiError::Unauthorized);
    }

    pow::verify(&challenge, request.pow_nonce, state.pow_difficulty)
        .map_err(|_| ApiError::Unauthorized)?;

    // 🔐 Только каноничное имя: иначе «alice» и «аlice» с кириллической
    // «а» были бы разными аккаунтами с одинаковым видом.
    if !gasapp_server_db::is_canonical_username(&request.username) {
        return Err(ApiError::BadRequest);
    }

    // 🔐 Имя на `bot` — только у ботов (`/v1/bots/register`): иначе
    // человек назвался бы ботом, а суффикс ничего бы не значил.
    if gasapp_server_db::bots::is_bot_username(&request.username) {
        return Err(ApiError::BadRequest);
    }

    // 🔐 Пост-квантовая половина identity обязательна: без неё гибридные
    // подписи клиентов не проверить. Сервер проверяет только длины —
    // подлинность проверяют клиенты.
    let (pq_public, binding) = decode_pq_identity(
        request.pq_identity_key.as_deref(),
        request.identity_binding.as_deref(),
    )?
    .ok_or(ApiError::BadRequest)?;

    // Ключ восстановления аккаунта: без него имя не пережило бы
    // переустановку. Необязателен для запроса — клиенты прежних
    // сборок его не присылают.
    //
    // 🔐 Разбирается до записи аккаунта, как и всё остальное в запросе.
    // Прежде негодный ключ отвергался уже после неё: запрос получал
    // `400`, а аккаунт оставался — с занятым именем и адресом почты, без
    // ключа восстановления и без устройства у человека, которое о нём
    // знало бы. Повторить регистрацию он уже не мог.
    let recovery = match (&request.recovery_key, &request.recovery_pq_key) {
        (Some(public), Some(pq_public)) => {
            let public = decode_hex(public)?;
            let pq_public = decode_hex(pq_public)?;

            if public.len() != 32 || pq_public.len() != PQ_IDENTITY_KEY_LEN {
                return Err(ApiError::BadRequest);
            }

            Some((public, pq_public))
        }
        _ => None,
    };

    // 🔐 Адрес почты подтверждён кодом из письма. Проверка — после
    // proof-of-work (перебор кодов стоит работы) и до записи аккаунта.
    // Неверный, истёкший и сгоревший код дают один и тот же `403`.
    let email = crate::email::normalize(&request.email).ok_or(ApiError::BadRequest)?;
    let email_hash = crate::email::hash_email(&state.email_key, &email);
    let code_hash = crate::email::hash_code(&email_hash, &request.email_code);

    gasapp_server_db::email::check_code(&state.pool, &email_hash, &code_hash)
        .await
        .map_err(|error| match error {
            RepoError::NotFound => ApiError::Forbidden,
            other => other.into(),
        })?;

    let (account_id, device_id) = repo::register_account(
        &state.pool,
        &request.username,
        &identity,
        &device_identity,
        &email_hash,
    )
    .await?;

    // 🔐 Аккаунт либо готов целиком, либо его нет. Пост-квантовая
    // половина и ключ восстановления дописываются отдельными запросами,
    // и сбой базы между ними прежде оставлял аккаунт без них: имя и
    // адрес заняты, а писать такому аккаунту нельзя и вернуть его нечем.
    // Теперь недописанный аккаунт удаляется, и человек повторяет запрос.
    let completed: Result<(), RepoError> = async {
        repo::set_pq_identity(&state.pool, account_id, &pq_public, &binding).await?;

        if let Some((public, pq_public)) = &recovery {
            repo::set_recovery_key(&state.pool, account_id, public, pq_public).await?;
        }

        Ok(())
    }
    .await;

    if let Err(error) = completed {
        if repo::delete_account(&state.pool, device_id).await.is_err() {
            tracing::error!("недописанный аккаунт не удалён после сбоя регистрации");
        }

        return Err(error.into());
    }

    // Код израсходован только теперь: ни занятое имя, ни сбой выше его
    // не сжигают.
    gasapp_server_db::email::consume_code(&state.pool, &email_hash).await?;

    Ok(Json(RegisterResponse {
        account_id,
        device_id,
    }))
}

/// Проверка подписи челленджа — аутентификация устройства.
///
/// # Почему одна ошибка на все случаи
///
/// Неизвестное устройство, просроченный челлендж и неверная подпись дают
/// один и тот же `401`. Различать их значило бы отвечать на вопрос
/// «существует ли такое устройство» тому, кто не смог подписать челлендж.
///
/// # Про свежесть
///
/// Челлендж проверяется на возраст **до** проверки подписи: проверка
/// подписи дороже, и незачем выполнять её для заведомо просроченного
/// запроса.
async fn verify_auth(
    State(state): State<Arc<AppState>>,
    Json(request): Json<VerifyRequest>,
) -> Result<StatusCode, ApiError> {
    auth::check_freshness(request.issued_at, now_millis()).map_err(|_| ApiError::Unauthorized)?;

    let challenge = decode_hex(&request.challenge)?;
    let signature = decode_hex(&request.signature)?;

    // Публичный ключ берётся из базы: клиент не может подсунуть свой,
    // иначе подписал бы челлендж чем угодно.
    let devices = repo::list_devices_by_id(&state.pool, request.device_id)
        .await
        .map_err(|_| ApiError::Unauthorized)?;

    let identity: [u8; 32] = devices
        .identity_key
        .try_into()
        .map_err(|_| ApiError::Unauthorized)?;

    auth::verify_challenge_signature(&identity, &challenge, &signature)
        .map_err(|_| ApiError::Unauthorized)?;

    Ok(StatusCode::NO_CONTENT)
}

/// Ответ discovery аккаунта — для маршрута discovery и для сверки
/// отпечатка при отправке ([`crate::discovery_digest`]).
async fn discovery_of(
    pool: &sqlx::PgPool,
    account: &repo::Account,
) -> Result<DiscoveryResponse, ApiError> {
    // Устройства запрашиваются здесь же: отдельный маршрут означал бы
    // второй round-trip перед каждой первой отправкой.
    let devices = repo::list_devices(pool, account.account_id).await?;

    // Ключ sealed sender аккаунта — только основного устройства: ключи
    // подключённых подписаны их собственными ключами, а клиент проверяет
    // этот ключом аккаунта.
    // Аккаунт с одним устройством, зарегистрированным под другим ключом
    // (так регистрировали прежние клиенты), — как раньше: его устройство.
    let primary = devices
        .iter()
        .find(|device| device.identity_key == account.identity_key)
        .or(match devices.as_slice() {
            [only] => Some(only),
            _ => None,
        });
    let sealed_kem = match primary {
        Some(primary) => repo::sealed_kem_of(pool, primary.device_id).await?,
        None => None,
    };
    let pq = repo::pq_identity_of(pool, account.account_id).await?;
    let device_list = gasapp_server_db::devices::device_list(pool, account.account_id).await?;
    let mut discovered = Vec::new();
    if devices.len() > 1 {
        for device in &devices {
            if let Some((public, signature)) = repo::sealed_kem_of(pool, device.device_id).await? {
                discovered.push(DiscoveredDevice {
                    device_id: device.device_id,
                    sealed_kem_public: hex::encode(public),
                    sealed_kem_signature: hex::encode(signature),
                    membership: gasapp_server_db::devices::membership_of(pool, device.device_id)
                        .await?
                        .map(hex::encode),
                });
            }
        }
    }

    Ok(DiscoveryResponse {
        account_id: account.account_id,
        identity_key: hex::encode(&account.identity_key),
        device_ids: devices.into_iter().map(|device| device.device_id).collect(),
        sealed_kem_public: sealed_kem.as_ref().map(|(public, _)| hex::encode(public)),
        sealed_kem_signature: sealed_kem
            .as_ref()
            .map(|(_, signature)| hex::encode(signature)),
        pq_identity_key: pq.as_ref().map(|(public, _)| hex::encode(public)),
        identity_binding: pq.as_ref().map(|(_, binding)| hex::encode(binding)),
        device_list: device_list.map(hex::encode),
        devices: discovered,
        send_check: true,
    })
}

/// Поиск аккаунта по имени.
///
/// Ограничение частоты — 20 запросов в минуту: без него перебором
/// составляется список всех зарегистрированных имён.
async fn discovery(
    State(state): State<Arc<AppState>>,
    Path(username): Path<String>,
) -> Result<Json<DiscoveryResponse>, ApiError> {
    // ⚠️ Ключ ограничителя строится по **искомому имени**, а не по
    // тому, кто спрашивает. Адрес сюда не передаётся намеренно:
    // сервер его не хранит и не использует (раздел 14.4).
    //
    // Отсюда прямое следствие, которое надо понимать: этот
    // ограничитель **не мешает перебору**. Каждое новое имя — новый
    // ключ со своим бюджетом, и словарь из тысячи имён проходит
    // тысячей запросов, ни один из которых не будет отклонён.
    // Измерено: шестьдесят запросов к разным именам — ноль отказов;
    // шестьдесят к одному имени — сорок отказов.
    //
    // Он защищает от другого: от долбёжки по одному имени, то есть
    // от попытки следить за конкретным человеком — появился ли,
    // сменил ли устройства.
    //
    // 🔐 От перебора защищает ограничение **по клиенту**, и ему
    // место на балансировщике: там адрес уже есть, там он никуда
    // не пишется и дальше не передаётся. Настройка `limit_req` —
    // в `deploy/РАЗВЁРТЫВАНИЕ.md`. Прежде здесь стояло «в боевой
    // конфигурации ключ приходит из прокси-слоя», и это было
    // неправдой: ни механизма приёма такого ключа, ни настройки
    // в руководстве не существовало.
    // Неканоничного имени нет и быть не может — тот же ответ, что
    // у отсутствующего, и до ограничителя: бюджет им не тратится.
    if !gasapp_server_db::is_canonical_username(&username) {
        return Err(ApiError::NotFound);
    }

    let key = rate_limit::key_from_addr(&state.limiter_salt, &username);
    let now = now_millis();

    let within_budget = {
        let mut limiter = state
            .discovery_limiter
            .lock()
            .map_err(|_| ApiError::Internal)?;

        limiter.allow(key, now)
    };

    // 🔐 Сверх бюджета имени — недавний снимок, а не отказ.
    //
    // Отправка идёт через discovery на каждое сообщение, и прежде
    // посторонний, бесплатно выбирая двадцать запросов в минуту по имени,
    // не давал **никому** писать этому человеку (429 на каждую отправку).
    // Снимок сохраняет то, ради чего ограничитель стоит: за человеком
    // нельзя следить частыми запросами — сверх бюджета ответ не меняется
    // пять минут.
    if !within_budget {
        let cache = state
            .discovery_cache
            .lock()
            .map_err(|_| ApiError::Internal)?;

        return match cache.get(&username) {
            Some((at, cached)) if now.saturating_sub(*at) <= DISCOVERY_SNAPSHOT_MILLIS => {
                // Снимок может отставать от базы: его отпечаток не сошёлся
                // бы при отправке, и каждая упиралась бы в `409`, пока он
                // не устареет. Без `send_check` клиент его не запоминает и
                // шлёт без сверки — как прежде.
                let mut snapshot = cached.clone();
                snapshot.send_check = false;
                Ok(Json(snapshot))
            }
            _ => Err(ApiError::TooManyRequests),
        };
    }

    let account = repo::find_by_username(&state.pool, &username).await?;
    let response = discovery_of(&state.pool, &account).await?;

    {
        let mut cache = state
            .discovery_cache
            .lock()
            .map_err(|_| ApiError::Internal)?;
        if cache.len() >= DISCOVERY_CACHE_ENTRIES {
            // Вытесняется самый старый снимок: предел держит память,
            // а не полноту.
            if let Some(oldest) = cache
                .iter()
                .min_by_key(|(_, (at, _))| *at)
                .map(|(name, _)| name.clone())
            {
                cache.remove(&oldest);
            }
        }
        cache.insert(username, (now, response.clone()));
    }

    Ok(Json(response))
}

/// Запрос перепривязки аккаунта к новой identity.
#[derive(Debug, Deserialize)]
pub struct RecoverRequest {
    /// Имя аккаунта.
    pub username: String,
    /// Новый identity-ключ, hex.
    pub identity_key: String,
    /// Identity-ключ нового устройства, hex.
    pub device_identity_key: String,
    /// Пост-квантовая половина новой identity, hex.
    pub pq_identity_key: String,
    /// Её привязка, hex.
    pub identity_binding: String,
    /// Момент подписи, мс.
    pub issued_at: i64,
    /// Гибридная подпись ключа восстановления, hex.
    pub signature: String,
}

/// Перепривязывает аккаунт к новой identity (см. модуль `recovery`).
///
/// # 🔐 Что проверяется
///
/// * имя каноническое и аккаунт существует;
/// * у аккаунта есть ключ восстановления, и гибридная подпись запроса
///   сходится обеими половинами;
/// * момент подписи — в пределах пяти минут от часов сервера и новее
///   прошлой перепривязки: перехваченный запрос не повторить.
///
/// Любой отказ — `401`, одинаково: «нет такого имени», «нет ключа»
/// и «подпись не та» наружу не различаются.
async fn recover_account(
    State(state): State<Arc<AppState>>,
    Json(request): Json<RecoverRequest>,
) -> Result<Json<RegisterResponse>, ApiError> {
    if !gasapp_server_db::is_canonical_username(&request.username) {
        return Err(ApiError::Unauthorized);
    }

    // Отказ считается в бюджет имени; сверх бюджета — 429 вместо 401.
    // Верную подпись бюджет не задерживает (см. `recovery_failures_limiter`).
    let refuse = |state: &AppState| -> ApiError {
        let key = rate_limit::key_from_addr(&state.limiter_salt, &request.username);
        match state.recovery_failures_limiter.lock() {
            Ok(mut limiter) => {
                if limiter.allow(key, now_millis()) {
                    ApiError::Unauthorized
                } else {
                    ApiError::TooManyRequests
                }
            }
            Err(_) => ApiError::Internal,
        }
    };

    let identity = decode_hex(&request.identity_key)?;
    let device_identity = decode_hex(&request.device_identity_key)?;
    let signature = decode_hex(&request.signature)?;
    let (pq_public, binding) = decode_pq_identity(
        Some(&request.pq_identity_key),
        Some(&request.identity_binding),
    )?
    .ok_or(ApiError::BadRequest)?;

    if identity.len() != 32 || device_identity.len() != 32 {
        return Err(ApiError::BadRequest);
    }

    if now_millis().abs_diff(request.issued_at) > crate::recovery::MAX_SKEW_MILLIS.unsigned_abs() {
        return Err(refuse(&state));
    }

    let Ok(account) = repo::find_by_username(&state.pool, &request.username).await else {
        return Err(refuse(&state));
    };
    let Some((recovery_key, recovery_pq_key)) =
        repo::recovery_key_of(&state.pool, account.account_id).await?
    else {
        return Err(refuse(&state));
    };

    let message = crate::recovery::message(
        &request.username,
        &identity,
        &device_identity,
        &pq_public,
        &binding,
        request.issued_at,
    );

    if !crate::recovery::verify(&recovery_key, &recovery_pq_key, &message, &signature) {
        return Err(refuse(&state));
    }

    // 🔐 Прежние устройства перепривязка удаляет — их сокеты закрываются
    // (аудит 2026-11-28): иначе потерянный или украденный телефон, ради
    // которого аккаунт и восстанавливают, получал бы уведомления дальше.
    let previous: Vec<Uuid> = repo::list_devices(&state.pool, account.account_id)
        .await?
        .into_iter()
        .map(|device| device.device_id)
        .collect();

    let device_id = repo::rebind_account(
        &state.pool,
        account.account_id,
        repo::Rebind {
            identity_key: &identity,
            device_identity_key: &device_identity,
            pq_identity_key: &pq_public,
            identity_binding: &binding,
            issued_at_millis: request.issued_at,
        },
    )
    .await?;

    crate::hub::evict_everywhere(&state.hub, &state.pool, &previous).await;

    Ok(Json(RegisterResponse {
        account_id: account.account_id,
        device_id,
    }))
}

/// Длина ключа ML-DSA-65.
const PQ_IDENTITY_KEY_LEN: usize = 1952;

/// Наибольшая длина токена push: у FCM и APNs — сотни символов.
const MAX_PUSH_TOKEN_CHARS: usize = 4096;

/// Наибольшая длина открытого предключа: ML-KEM-1024 (1568) с запасом.
const MAX_PREKEY_PUBLIC_BYTES: usize = 2048;

/// Наибольшая длина подписи предключа: гибридная (3373) с запасом.
const MAX_PREKEY_SIGNATURE_BYTES: usize = 4096;

/// Разбирает hex с пределом длины: сверх предела — отказ, а не запись.
fn decode_key(hex_text: &str, max_bytes: usize) -> Result<Vec<u8>, ApiError> {
    if hex_text.len() > max_bytes.saturating_mul(2) {
        return Err(ApiError::BadRequest);
    }

    decode_hex(hex_text)
}

/// Длина гибридной подписи: XEdDSA (64) ‖ ML-DSA-65 (3309).
const HYBRID_SIGNATURE_LEN: usize = 3373;

/// Разбирает пост-квантовую половину identity; `None` — не прислана.
///
/// Прислана наполовину или не той длины — отказ: неполная половина
/// выглядела бы у клиентов подменой.
pub(crate) fn decode_pq_identity(
    public: Option<&str>,
    binding: Option<&str>,
) -> Result<Option<(Vec<u8>, Vec<u8>)>, ApiError> {
    match (public, binding) {
        (None, None) => Ok(None),
        (Some(public), Some(binding)) => {
            let public = decode_hex(public)?;
            let binding = decode_hex(binding)?;

            if public.len() != PQ_IDENTITY_KEY_LEN || binding.len() != HYBRID_SIGNATURE_LEN {
                return Err(ApiError::BadRequest);
            }

            Ok(Some((public, binding)))
        }
        _ => Err(ApiError::BadRequest),
    }
}

/// Длина открытого ключа ML-KEM-1024.
const SEALED_KEM_PUBLIC_LEN: usize = 1568;

/// Длина подписи XEdDSA.
const SEALED_KEM_SIGNATURE_LEN: usize = HYBRID_SIGNATURE_LEN;

/// Публикация предключей устройства.
///
/// 🔐 Требует подпись устройства: без неё любой мог бы заменить чужие
/// предключи своими и получать адресованные другому сообщения.
async fn publish_keys(
    State(state): State<Arc<AppState>>,
    device: crate::authz::AuthenticatedDevice,
    Path(device_id): Path<Uuid>,
    Json(request): Json<PublishKeysRequest>,
) -> Result<StatusCode, ApiError> {
    // 🔐 Подписавший обязан быть тем, о чьих ключах речь.
    //
    // Извлекатель берёт устройство из того же пути, поэтому
    // расхождение здесь невозможно — проверка стоит как защита
    // от будущей правки, которая возьмёт идентификатор откуда-то
    // ещё и незаметно откроет подмену чужих предключей.
    if device.device_id != device_id {
        return Err(ApiError::Unauthorized);
    }

    // 🔐 Пределы до разбора: число ключей и длина каждого. Прежде
    // сервер хранил и раздавал другим ключи любой длины — мегабайт
    // на ключ, — и загрузка ничем не ограничивалась.
    let max_keys = usize::try_from(repo::MAX_ONE_TIME_PREKEYS).unwrap_or(usize::MAX);
    if request.one_time.len() > max_keys || request.one_time_kem.len() > max_keys {
        return Err(ApiError::BadRequest);
    }

    let signed_public = decode_key(&request.signed_public, MAX_PREKEY_PUBLIC_BYTES)?;
    let signed_signature = decode_key(&request.signed_signature, MAX_PREKEY_SIGNATURE_BYTES)?;
    let kem_public = decode_key(&request.kem_public, MAX_PREKEY_PUBLIC_BYTES)?;
    let kem_signature = decode_key(&request.kem_signature, MAX_PREKEY_SIGNATURE_BYTES)?;

    let one_time = request
        .one_time
        .iter()
        .map(|(id, key)| decode_key(key, MAX_PREKEY_PUBLIC_BYTES).map(|bytes| (*id, bytes)))
        .collect::<Result<Vec<_>, _>>()?;

    let one_time_kem = request
        .one_time_kem
        .iter()
        .map(|(id, key, signature)| {
            Ok((
                *id,
                decode_key(key, MAX_PREKEY_PUBLIC_BYTES)?,
                decode_key(signature, MAX_PREKEY_SIGNATURE_BYTES)?,
            ))
        })
        .collect::<Result<Vec<_>, ApiError>>()?;

    // Ключ sealed sender: длины проверяются до базы — неверная длина
    // означает испорченный запрос, а не сбой сервера.
    let sealed_kem = match (&request.sealed_kem_public, &request.sealed_kem_signature) {
        (Some(public), Some(signature)) => {
            let public = decode_hex(public)?;
            let signature = decode_hex(signature)?;

            if public.len() != SEALED_KEM_PUBLIC_LEN || signature.len() != SEALED_KEM_SIGNATURE_LEN
            {
                return Err(ApiError::BadRequest);
            }

            Some((public, signature))
        }
        (None, None) => None,
        _ => return Err(ApiError::BadRequest),
    };

    // Разбирается до записи: неверная половина не должна оставить
    // опубликованными предключи без неё.
    let pq_update = decode_pq_identity(
        request.pq_identity_key.as_deref(),
        request.identity_binding.as_deref(),
    )?;

    repo::publish_prekeys(
        &state.pool,
        device_id,
        (request.signed_key_id, &signed_public, &signed_signature),
        (request.kem_key_id, &kem_public, &kem_signature),
        &one_time,
        &one_time_kem,
    )
    .await?;

    if let Some((public, signature)) = sealed_kem {
        repo::set_sealed_kem(&state.pool, device_id, &public, &signature).await?;
    }

    // Пост-квантовая половина identity — у аккаунтов, заведённых без неё.
    // 🔐 Половину аккаунта меняет только основное устройство; у
    // подключённого она своя (docs/protocol/MULTI-DEVICE.md).
    if let Some((public, binding)) = pq_update {
        if gasapp_server_db::devices::is_primary(&state.pool, device_id).await? {
            let account = repo::account_of_device(&state.pool, device_id).await?;
            repo::set_pq_identity(&state.pool, account, &public, &binding).await?;
        } else {
            gasapp_server_db::devices::set_device_pq(&state.pool, device_id, &public, &binding)
                .await?;
        }
    }

    Ok(StatusCode::NO_CONTENT)
}

/// Выдача prekey bundle с расходом одноразового ключа.
///
/// # Почему без подписи
///
/// Bundle берёт тот, кто хочет **начать** переписку, — то есть, как
/// правило, человек, которого получатель ещё не знает. Требовать здесь
/// подпись значило бы разрешать первый контакт только знакомым.
///
/// # 🔐 Почему с ограничителем
///
/// Каждый вызов **расходует** одноразовый предключ. Без ограничителя
/// любой желающий вычерпывал запас жертвы в один цикл запросов
/// (находка внутреннего пентеста, раздел 23.6): маршрут был единственным
/// из расходующих ресурс, где ограничителя не стояло вовсе, при том что
/// он стоял на поиске по имени и на отправке.
///
/// Последствие не отказ, а тихое ухудшение: `take_prekey_bundle`
/// отдаёт bundle с `degraded = true`, и все новые сессии с жертвой
/// заводятся **без** одноразового предключа. Пострадавшая при этом
/// сторона ничего не замечает — у неё просто «кто-то написал».
///
/// Ключ ограничителя — устройство-получатель, а не адрес: адрес сервер
/// не хранит.
///
/// 🔐 Ограничитель бережёт **пул**, а не закрывает дверь: сверх бюджета
/// выдаётся bundle без одноразовых предключей (`degraded = true`), а не
/// 429. Прежде был отказ — и посторонний, бесплатно выбирая десять
/// запросов в минуту, не давал никому новому начать переписку с жертвой.
/// Сессия на подписанных предключах остаётся стойкой; одноразовый ключ
/// добавляет только прямую секретность первого сообщения.
async fn take_bundle(
    State(state): State<Arc<AppState>>,
    Path(device_id): Path<Uuid>,
) -> Result<Json<BundleResponse>, ApiError> {
    let key = rate_limit::key_from_addr(&state.limiter_salt, &device_id.to_string());
    let now = now_millis();

    let within_budget = {
        let mut limiter = state
            .bundle_limiter
            .lock()
            .map_err(|_| ApiError::Internal)?;

        limiter.allow(key, now)
    };

    let bundle = if within_budget {
        repo::take_prekey_bundle(&state.pool, device_id).await?
    } else {
        repo::signed_prekey_bundle(&state.pool, device_id).await?
    };
    let degraded = bundle.one_time.is_none() || bundle.one_time_kem.is_none();

    let account = repo::account_of_device(&state.pool, bundle.device_id).await?;
    // Подключённое устройство — со своей половиной, основное — с половиной
    // аккаунта.
    let pq = match gasapp_server_db::devices::device_pq(&state.pool, bundle.device_id).await? {
        Some(own) => Some(own),
        None => repo::pq_identity_of(&state.pool, account).await?,
    };
    let sealed_kem = repo::sealed_kem_of(&state.pool, bundle.device_id).await?;

    Ok(Json(BundleResponse {
        device_id: bundle.device_id,
        sealed_kem_public: sealed_kem.as_ref().map(|(public, _)| hex::encode(public)),
        sealed_kem_signature: sealed_kem
            .as_ref()
            .map(|(_, signature)| hex::encode(signature)),
        identity_key: hex::encode(bundle.identity_key),
        pq_identity_key: pq.as_ref().map(|(public, _)| hex::encode(public)),
        identity_binding: pq.as_ref().map(|(_, binding)| hex::encode(binding)),
        signed_key_id: bundle.signed_key_id,
        signed_public: hex::encode(bundle.signed_public),
        signed_signature: hex::encode(bundle.signed_signature),
        kem_key_id: bundle.kem_key_id,
        kem_public: hex::encode(bundle.kem_public),
        kem_signature: hex::encode(bundle.kem_signature),
        one_time: bundle.one_time.map(|(id, key)| (id, hex::encode(key))),
        one_time_kem: bundle
            .one_time_kem
            .map(|(id, key, signature)| (id, hex::encode(key), hex::encode(signature))),
        degraded,
    }))
}

/// Сколько одноразовых предключей осталось.
///
/// 🔐 Требует подпись устройства. Прежде маршрут был открыт, и это
/// был оракул использования (находка внутреннего пентеста, раздел 23.6):
/// расход одноразовых предключей равен числу новых сессий, начатых
/// с этим устройством. Опрашивая счётчик раз в минуту, посторонний
/// строил график того, как часто с человеком начинают переписку —
/// не читая ни одного сообщения.
///
/// Ограничение никому не мешает: число нужно самому устройству, чтобы
/// решить, когда пополнять запас. Отправителю оно не нужно — он берёт
/// bundle и получает `degraded`, если одноразового ключа не нашлось.
async fn count_keys(
    State(state): State<Arc<AppState>>,
    device: crate::authz::AuthenticatedDevice,
    Path(device_id): Path<Uuid>,
) -> Result<Json<i64>, ApiError> {
    if device.device_id != device_id {
        return Err(ApiError::Unauthorized);
    }

    let count = repo::count_one_time_prekeys(&state.pool, device_id).await?;

    Ok(Json(count))
}

/// Регистрация токена push-уведомлений.
///
/// 🔐 Требует подпись устройства: без неё любой мог бы привязать свой
/// токен к чужому устройству и получать сигнал о каждом входящем
/// сообщении — то есть наблюдать активность собеседника, не читая
/// переписки.
async fn register_push_token(
    State(state): State<Arc<AppState>>,
    device: crate::authz::AuthenticatedDevice,
    Path(device_id): Path<Uuid>,
    Json(request): Json<PushTokenRequest>,
) -> Result<StatusCode, ApiError> {
    if device.device_id != device_id {
        return Err(ApiError::Unauthorized);
    }

    // 🔐 Только известные провайдеры и токен разумной длины из печатных
    // ASCII. Прежде принималось что угодно до двух мегабайт. Особенно
    // важно для будущего UnifiedPush: там токен — адрес, куда сервер
    // сам пойдёт запросом, и без списка разрешённых адресов это был бы
    // запрос во внутреннюю сеть оператора по указке клиента (SSRF).
    // Поэтому UnifiedPush здесь не принимается, пока такой защиты нет.
    if !push_token_valid(&request.provider, &request.token) {
        return Err(ApiError::BadRequest);
    }

    repo::save_push_token(&state.pool, device_id, &request.provider, &request.token).await?;

    Ok(StatusCode::NO_CONTENT)
}

/// Похож ли токен на токен провайдера.
///
/// * `fcm` — непустой, до `MAX_PUSH_TOKEN_CHARS`, печатный ASCII;
/// * `apns`, `apns-sandbox` (отладочная сборка iOS), они же с `-quiet`
///   (уведомления выключены: будить без показа) и с `-hidden` (то же, но
///   через расширение уведомлений: смахнутое приложение) — hex из 32 байт
///   и больше. 🔐 Строже, чем FCM: токен Apple встаёт в путь запроса
///   (`/3/device/<токен>`), и без проверки устройство подставило бы
///   туда путь или параметр.
#[must_use]
pub fn push_token_valid(provider: &str, token: &str) -> bool {
    match provider {
        "fcm" => {
            !token.is_empty()
                && token.len() <= MAX_PUSH_TOKEN_CHARS
                && token.bytes().all(|byte| byte.is_ascii_graphic())
        }
        "apns"
        | "apns-sandbox"
        | "apns-quiet"
        | "apns-sandbox-quiet"
        | "apns-hidden"
        | "apns-sandbox-hidden" => {
            (64..=200).contains(&token.len())
                && token.len().is_multiple_of(2)
                && token.bytes().all(|byte| byte.is_ascii_hexdigit())
        }
        _ => false,
    }
}

/// Отзыв токена push: человек выключил уведомления или удалил
/// приложение с этого телефона.
///
/// 🔐 Требует подпись устройства — иначе любой отключил бы чужие
/// уведомления.
async fn unregister_push_token(
    State(state): State<Arc<AppState>>,
    device: crate::authz::AuthenticatedDevice,
    Path(device_id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    if device.device_id != device_id {
        return Err(ApiError::Unauthorized);
    }

    repo::delete_push_token(&state.pool, device_id).await?;

    Ok(StatusCode::NO_CONTENT)
}
/// Выдача ожидающих конвертов.
///
/// 🔐 Требует подпись устройства: конверты зашифрованы, но их выдача
/// удаляет их из очереди — без проверки любой лишал бы адресата
/// переписки, просто запросив её первым.
/// Устройства, чья активность уже отмечена в базе за текущие сутки.
///
/// Только в памяти процесса и только на сутки (UTC): после перезапуска
/// или смены суток отметка ставится заново — запрос в базу сам ничего
/// не меняет, если месяц уже отмечен. Второй узел ведёт свой набор.
type ActivityDay = (u64, std::collections::HashSet<Uuid>);

static ACTIVITY_NOTED: std::sync::OnceLock<Mutex<ActivityDay>> = std::sync::OnceLock::new();

/// Номер текущих суток от начала эпохи (UTC).
fn activity_day() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| {
            elapsed.as_secs().checked_div(86_400).unwrap_or(0)
        })
}

/// Отмечена ли уже активность устройства за сегодня.
fn activity_noted_today(device_id: Uuid) -> bool {
    let today = activity_day();

    ACTIVITY_NOTED
        .get_or_init(|| Mutex::new((today, std::collections::HashSet::new())))
        .lock()
        // Отравленный замок — считаем, что не отмечена: лишний запрос
        // в базу безвреден, пропущенная отметка — нет.
        .is_ok_and(|noted| noted.0 == today && noted.1.contains(&device_id))
}

/// Запоминает, что активность устройства за сегодня отмечена в базе.
fn note_activity_today(device_id: Uuid) {
    let today = activity_day();

    let Ok(mut noted) = ACTIVITY_NOTED
        .get_or_init(|| Mutex::new((today, std::collections::HashSet::new())))
        .lock()
    else {
        return;
    };

    // Новые сутки — набор начинается заново: он не растёт без конца.
    if noted.0 != today {
        *noted = (today, std::collections::HashSet::new());
    }

    noted.1.insert(device_id);
}

/// Сколько узел держит пустой запрос очереди, если клиент просит ждать
/// (`?wait=`). Полминуты: дольше — и промежуточные сети рвут соединение
/// как зависшее, короче — и ожидание не отличается от опроса.
pub(crate) const MAX_FETCH_WAIT: Duration = Duration::from_secs(25);

/// Параметры запроса очереди.
#[derive(Debug, Default, Deserialize)]
pub struct FetchQuery {
    /// Сколько секунд ждать конверта, если очередь пуста. 0 либо нет —
    /// ответить сразу, как раньше.
    #[serde(default)]
    pub wait: u64,
}

async fn fetch_messages(
    State(state): State<Arc<AppState>>,
    device: crate::authz::AuthenticatedDevice,
    Path(device_id): Path<Uuid>,
    Query(query): Query<FetchQuery>,
) -> Result<Json<Vec<EnvelopeResponse>>, ApiError> {
    if device.device_id != device_id {
        return Err(ApiError::Unauthorized);
    }

    // Активность аккаунта — месяцем (миграция 0011): год без входа
    // удаляет аккаунт и освобождает имя. Приложение забирает очередь
    // при каждом открытии, так что этого места достаточно.
    //
    // Раз в сутки на устройство, а не на каждый запрос: клиент
    // опрашивает очередь каждые несколько секунд, и отметка, которая
    // меняется раз в месяц, стоила базе отдельного запроса на каждый
    // такой опрос.
    if !activity_noted_today(device_id) {
        repo::touch_account_activity(&state.pool, device_id).await?;
        note_activity_today(device_id);
    }

    // 🔐 Звонок слушается до первого чтения: конверт, пришедший между
    // чтением и подпиской, иначе дождался бы конца ожидания.
    let mut bell = (query.wait > 0).then(|| state.hub.bell());

    let mut envelopes = repo::fetch_envelopes(&state.pool, device_id, 100).await?;

    // Долгий опрос: пустую очередь узел держит до звонка о конверте для
    // этого устройства. Движок бота и клиент без сокета получают
    // входящее сразу, а не кругом опроса — и запросов при этом меньше.
    if envelopes.is_empty() {
        if let Some(bell) = bell.as_mut() {
            let wait = MAX_FETCH_WAIT.min(Duration::from_secs(query.wait));
            let began = std::time::Instant::now();
            // Звонок был, а очередь снова пуста — конверт уже забрал соседний
            // приём того же устройства (открытие чата, возврат на экран):
            // ждать остаток, а не отвечать пустой досрочно. Клиент принимал
            // ранний пустой ответ за узел, который ждать не умеет, и
            // замолкал на 10 с.
            while envelopes.is_empty() {
                loop {
                    // Остаток ожидания: чужие звонки не продлевают его.
                    let left = wait.checked_sub(began.elapsed()).unwrap_or_default();
                    if left.is_zero() {
                        return Ok(Json(vec![]));
                    }
                    match tokio::time::timeout(left, bell.recv()).await {
                        // Звонок своему устройству — перечитать очередь.
                        Ok(Ok(rung)) if rung == device_id => break,
                        // Чужой звонок — ждать дальше, своего.
                        Ok(Ok(_)) => {}
                        // Отставший приёмник: звонки могли пропасть — тоже
                        // перечитать, лишнее чтение безвредно.
                        Ok(Err(broadcast::error::RecvError::Lagged(_))) => break,
                        // Канал закрыт (узел останавливается) либо вышло
                        // время — ответить пустой очередью.
                        Ok(Err(broadcast::error::RecvError::Closed)) | Err(_) => {
                            return Ok(Json(vec![]))
                        }
                    }
                }
                envelopes = repo::fetch_envelopes(&state.pool, device_id, 100).await?;
            }
        }
    }

    Ok(Json(
        envelopes
            .into_iter()
            .map(|envelope| EnvelopeResponse {
                envelope_id: envelope.envelope_id,
                ciphertext: hex::encode(envelope.ciphertext),
                queued_at_bucketed: envelope.queued_at_bucketed,
            })
            .collect(),
    ))
}

/// Ответ на удаление аккаунта: что именно исчезло.
#[derive(Debug, Serialize)]
pub struct AccountDeletedResponse {
    /// Сколько устройств удалено.
    pub devices: u64,
    /// Сколько недоставленных конвертов удалено.
    pub envelopes: u64,
    /// Сколько загруженных вложений удалено.
    pub attachments: u64,
}

/// 🔐 Удаление аккаунта (MASVS PRIVACY-3.2).
///
/// # Почему это отдельный маршрут, а не «перестань пользоваться»
///
/// До его появления политика приватности была вынуждена признавать,
/// что права на удаление у пользователя нет: снос приложения убирал
/// локальные данные, а на сервере оставались имя, identity-ключ,
/// предключи и недоставленные конверты. Обещанное право без ручки,
/// которая его исполняет, — это то самое расхождение документа
/// со сборкой, ради которого заведено правило 0.1.
///
/// # Что делает
///
/// Удаляет строку аккаунта; всё остальное уносят каскады схемы
/// ([`repo::delete_account`]). Затем закрывает сокет устройства:
/// подпись проверяется один раз, при апгрейде, и открытое соединение
/// пережило бы удаление.
///
/// # Почему ответ сообщает числа
///
/// «Готово» без чисел неотличимо от «готово» при пустом запросе.
/// Всё, что здесь названо, — данные самого запрашивающего.
///
/// # ⚠️ Чего этот маршрут не делает
///
/// Не удаляет сообщения, уже доставленные собеседникам: они лежат
/// на их устройствах, и сервер до них не дотянется. Не удаляет
/// присланные этому аккаунту вложения — сервер не знает, кому они
/// предназначались, и узнать это значило бы хранить граф отправок
/// (`0003_attachments.sql`). Они исчезают по сроку в тридцать суток.
async fn delete_account(
    State(state): State<Arc<AppState>>,
    device: crate::authz::AuthenticatedDevice,
    Path(device_id): Path<Uuid>,
) -> Result<Json<AccountDeletedResponse>, ApiError> {
    if device.device_id != device_id {
        return Err(ApiError::Unauthorized);
    }

    // 🔐 Аккаунт удаляет только основное устройство (аудит 2026-11-28,
    // docs/protocol/MULTI-DEVICE.md §2). Подключённое — второй телефон;
    // потерянный или украденный, он уносил аккаунт вместе с каналами и
    // ботами. Отключить его может основное; само оно получает `403`.
    if gasapp_server_db::devices::is_linked(&state.pool, device_id).await? {
        return Err(ApiError::Forbidden);
    }

    // Сокеты закрываются у всех устройств аккаунта и его ботов, не только
    // у подписавшего: остальные тоже перестали существовать.
    let account = repo::account_of_device(&state.pool, device_id).await?;
    let devices = gasapp_server_db::devices::account_and_bot_devices(&state.pool, account).await?;

    let report = repo::delete_account(&state.pool, device_id).await?;

    crate::hub::evict_everywhere(&state.hub, &state.pool, &devices).await;

    Ok(Json(AccountDeletedResponse {
        devices: report.devices,
        envelopes: report.envelopes,
        attachments: report.attachments,
    }))
}

/// Подтверждение доставки: конверт удаляется немедленно.
///
/// 🔐 Требует подпись устройства: без неё любой мог бы удалять чужие
/// неполученные сообщения, зная только идентификаторы.
async fn ack_message(
    State(state): State<Arc<AppState>>,
    device: crate::authz::AuthenticatedDevice,
    Path((device_id, envelope_id)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    if device.device_id != device_id {
        return Err(ApiError::Unauthorized);
    }

    repo::acknowledge_envelope(&state.pool, device_id, envelope_id).await?;

    Ok(StatusCode::NO_CONTENT)
}

/// Сколько конвертов подтверждается одним запросом.
const MAX_ACK_BATCH: usize = 200;

/// Подтверждение доставки пачкой.
#[derive(Debug, Deserialize)]
pub struct AckBatch {
    /// Конверты, которые устройство приняло.
    pub envelope_ids: Vec<Uuid>,
}

/// Подтверждение доставки пачкой: все конверты приёма — одним запросом.
///
/// 🔐 Как и по одному: подпись устройства, и удаляются только его конверты.
async fn ack_messages(
    State(state): State<Arc<AppState>>,
    device: crate::authz::AuthenticatedDevice,
    Path(device_id): Path<Uuid>,
    Json(body): Json<AckBatch>,
) -> Result<StatusCode, ApiError> {
    if device.device_id != device_id {
        return Err(ApiError::Unauthorized);
    }
    if body.envelope_ids.len() > MAX_ACK_BATCH {
        return Err(ApiError::PayloadTooLarge);
    }

    repo::acknowledge_envelopes(&state.pool, device_id, &body.envelope_ids).await?;

    Ok(StatusCode::NO_CONTENT)
}

/// Разбирает hex, отвергая мусор.
pub(crate) fn decode_hex(input: &str) -> Result<Vec<u8>, ApiError> {
    hex::decode(input).map_err(|_| ApiError::BadRequest)
}

/// Текущее время в миллисекундах.
///
/// Единственное место, где серверный слой берёт системные часы:
/// ограничителю нужно текущее время, а протаскивать его через HTTP-слой
/// значило бы усложнить каждый обработчик ради одной величины.
pub(crate) fn now_millis() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};

    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_millis()).unwrap_or(i64::MAX)
        })
}

/// Загружает зашифрованное вложение.
///
/// # 🔐 Что сервер получает и чего не узнаёт
///
/// Получает: непрозрачные байты. Не узнаёт: кто их прислал, кому
/// файл предназначен, как он называется, что в нём.
///
/// Прежде загрузка была подписана устройством, и сервер помнил, кто
/// и в какой час прислал каждый файл. Теперь право на место — работа
/// над самим блобом (`pow::upload_challenge`), растущая с размером.
/// Описание вложения — имя, тип, ключ, превью — уходит получателю
/// **внутри сообщения**, под сквозным шифрованием.
///
/// Получателя ручка не принимает намеренно. Знай сервер, кому
/// адресован файл, оператор строил бы граф «кто кому шлёт файлы»,
/// не расшифровав ни байта.
///
/// # Ограничение объёма
///
/// Квоты на устройство больше нет — считать по загрузчику нечего.
/// Её заменяют работа, растущая с размером, общий потолок хранилища
/// (`repo::store_attachment`) и лимит частоты на балансировщике.
///
/// # Errors
///
/// * [`ApiError::PayloadTooLarge`] — блоб больше предела.
/// * [`ApiError::Unauthorized`] — нет решения proof-of-work или оно неверно.
/// * [`ApiError::InsufficientStorage`] — общий потолок хранилища исчерпан.
/// * [`ApiError::TooManyRequests`] — превышена частота.
/// * [`ApiError::Internal`] — сбой базы.
async fn upload_attachment(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    payload: axum::body::Bytes,
) -> Result<Json<Uuid>, ApiError> {
    // Пустое вложение — ошибка вызывающего, а не файл нулевой длины:
    // описание, ссылающееся на пустой блоб, у получателя всё равно
    // не откроется.
    if payload.is_empty() {
        return Err(ApiError::BadRequest);
    }

    // 🔐 Работа над этим блобом — вместо подписи устройства.
    let nonce = crate::uploads::nonce_of(&headers)?;
    let payload_hash: [u8; 32] = <sha2::Sha256 as sha2::Digest>::digest(&payload).into();

    crate::pow::verify(
        &crate::pow::upload_challenge_of(&payload_hash),
        nonce,
        crate::pow::upload_difficulty(payload.len()),
    )
    .map_err(|_| ApiError::Unauthorized)?;

    let attachment_id = crate::uploads::whole_blob_id(&payload_hash);
    repo::store_attachment(
        &state.pool,
        attachment_id,
        &payload,
        i64::try_from(ATTACHMENT_TTL.as_secs()).unwrap_or(i64::MAX),
    )
    .await?;

    Ok(Json(attachment_id))
}

/// Заголовок с решением proof-of-work загрузки.
pub(crate) const UPLOAD_POW_HEADER: &str = "x-gasapp-upload-pow";

/// Отдаёт зашифрованное вложение.
///
/// # 🔐 Почему нет проверки прав
///
/// Проверить право на скачивание нельзя, не зная, кому файл
/// предназначен, — а этого сервер не знает намеренно. Защита здесь
/// не в проверке доступа, а в том, что адрес — случайный UUID
/// (122 бита), а содержимое зашифровано ключом, которого у сервера нет.
/// Угадавший адрес получит шифроблоб без ключа.
///
/// # 🔐 Почему без подписи
///
/// Прежде скачивание требовало подписи устройства. Загружает вложение
/// отправитель за своей подписью, и подпись скачивающего по тому же
/// адресу давала серверу пару «кто кому прислал файл» — при том что
/// sealed sender прятал отправителя самого сообщения. Перебор адресов
/// подпись не останавливала (адрес — 122 случайных бита), а от объёма
/// трафика защищает ограничитель на балансировщике.
///
/// # Errors
///
/// * [`ApiError::NotFound`] — вложения нет либо срок истёк.
/// * [`ApiError::Internal`] — сбой базы.
async fn download_attachment(
    State(state): State<Arc<AppState>>,
    Path(attachment_id): Path<Uuid>,
    headers: axum::http::HeaderMap,
) -> Result<axum::response::Response, ApiError> {
    use axum::response::IntoResponse as _;

    // Часть блоба (`Range`): клиент качает большой файл частями
    // одновременно. Узел читает из базы только её.
    if let Some((start, length)) = attachment_range(&headers) {
        let (part, total) =
            repo::fetch_attachment_range(&state.pool, attachment_id, start, length).await?;
        if part.is_empty() {
            return Ok((
                StatusCode::RANGE_NOT_SATISFIABLE,
                [(
                    axum::http::header::CONTENT_RANGE,
                    format!("bytes */{total}"),
                )],
            )
                .into_response());
        }
        let end = start.saturating_add(part.len() as u64).saturating_sub(1);
        return Ok((
            StatusCode::PARTIAL_CONTENT,
            [(
                axum::http::header::CONTENT_RANGE,
                format!("bytes {start}-{end}/{total}"),
            )],
            part,
        )
            .into_response());
    }

    let payload = repo::fetch_attachment(&state.pool, attachment_id).await?;

    Ok(payload.into_response())
}

// --- Sealed sender (раздел 15.2) ---

/// Запрос на публикацию ключа доступа sealed sender.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealedAccessRequest {
    /// SHA-256 от ключа доступа, hex.
    ///
    /// 🔐 Именно хеш: сам ключ сервер знать не должен. Иначе утечка
    /// дампа позволила бы писать анонимно любому пользователю.
    pub access_key_hash: String,
    /// Принимать ли анонимные конверты вообще без ключа.
    pub allow_from_anyone: bool,
}

/// Ответ с сертификатом отправителя.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertificateResponse {
    /// Сертификат целиком, hex.
    pub certificate: String,
    /// Момент истечения, миллисекунды.
    pub expires_at_millis: i64,
    /// Публичный ключ сервера, hex — им клиент проверяет подпись.
    pub server_key: String,
}

/// Запрос на анонимную отправку.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealedSendRequest {
    /// Устройство-получатель.
    pub destination_device_id: Uuid,
    /// Запечатанный конверт, hex. Сервер его не разбирает.
    pub sealed: String,
    /// Ключ доступа получателя, hex.
    ///
    /// Получатель раздаёт его своим собеседникам внутри E2EE-переписки.
    /// Сервер сверяет его с хешем, не узнавая, кто предъявил.
    pub access_key: Option<String>,
    /// Решение proof-of-work первого контакта — вместо ключа доступа,
    /// которого у отправителя ещё нет (`pow::first_contact_challenge`).
    #[serde(default)]
    pub pow_nonce: Option<u64>,
    /// Отпечаток ответа discovery, по которому отправитель выбрал устройства
    /// и ключи ([`crate::discovery_digest`]), hex. Есть — узел сверяет его с
    /// нынешним ответом и на несовпадение отвечает `409`: устройства или
    /// ключи получателя изменились, отправителю — спросить discovery заново.
    /// Только при ключе доступа: незнакомец (proof-of-work) спрашивает
    /// discovery сам и сверять ему нечего.
    #[serde(default)]
    pub discovery: Option<String>,
    /// Служебный конверт (квитанция, «печатает», правка): получатель
    /// будится сокетом, но не пушем «Новое сообщение» — иначе телефон
    /// показывал уведомление, а нового сообщения не было. Так же у Signal
    /// (`urgent: false`). Прежние клиенты поля не шлют — пуш, как раньше.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub quiet: bool,
}

/// Жалоба на спам, отправленный через sealed sender.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealedReportRequest {
    /// Сертификат отправителя, извлечённый получателем из конверта, hex.
    pub certificate: String,
    /// Причина, 1–6 (миграция 0030).
    #[serde(default)]
    pub reason: Option<u8>,
    /// Улики, запечатанные ключом админ-центра, hex.
    #[serde(default)]
    pub evidence: Option<String>,
}

/// Ключ админ-центра для улик к жалобам.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportKeyResponse {
    /// X25519, hex; `None` — улики не принимаются.
    pub key: Option<String>,
}

/// Предел запечатанных улик (`gasapp_protocol::report_evidence`).
const MAX_REPORT_EVIDENCE_BYTES: usize = 1_900 * 1024;

/// Ответ на жалобу.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealedReportResponse {
    /// Учтена ли жалоба (повторная от того же жалобщика — нет).
    pub recorded: bool,
    /// Приняты ли улики.
    pub evidence_stored: bool,
    /// Сколько разных людей пожаловались на этот аккаунт.
    pub total_reporters: i64,
}

/// Выдаёт сертификат отправителя.
///
/// 🔐 Требует подпись устройства: сертификат утверждает, кому
/// принадлежит ключ, и выдавать его кому попало значит позволить
/// выписать его на чужой аккаунт.
async fn issue_certificate(
    State(state): State<Arc<AppState>>,
    device: crate::authz::AuthenticatedDevice,
    Path(device_id): Path<Uuid>,
) -> Result<Json<CertificateResponse>, ApiError> {
    if device.device_id != device_id {
        return Err(ApiError::Unauthorized);
    }

    let subject = repo::device_subject(&state.pool, device_id)
        .await
        .map_err(|_| ApiError::NotFound)?;

    let identity: [u8; certificate::KEY_LEN] = subject
        .identity_key
        .try_into()
        .map_err(|_| ApiError::Internal)?;

    let expires_at_millis = now_millis().saturating_add(certificate::VALIDITY_MILLIS);

    let payload = certificate::signed_payload(
        subject.account_id.as_bytes(),
        device_id.as_bytes(),
        &identity,
        expires_at_millis,
    );
    let signature = certificate::sign(&state.certificate_key, &payload);

    Ok(Json(CertificateResponse {
        certificate: hex::encode(certificate::encode(&payload, &signature)),
        expires_at_millis,
        server_key: hex::encode(certificate::public_key(&state.certificate_key)),
    }))
}

/// Публикует ключ доступа sealed sender.
///
/// 🔐 Требует подпись устройства: иначе посторонний заменил бы чужой
/// ключ доступа своим и открыл бы себе анонимную отправку.
async fn publish_sealed_access(
    State(state): State<Arc<AppState>>,
    device: crate::authz::AuthenticatedDevice,
    Path(device_id): Path<Uuid>,
    Json(request): Json<SealedAccessRequest>,
) -> Result<StatusCode, ApiError> {
    if device.device_id != device_id {
        return Err(ApiError::Unauthorized);
    }

    let hash = decode_hex(&request.access_key_hash)?;

    // Длина проверяется здесь, а не только схемой: ошибка клиента
    // должна давать понятный 400, а не нарушение CHECK.
    if hash.len() != 32 {
        return Err(ApiError::BadRequest);
    }

    repo::set_sealed_sender_access(&state.pool, device_id, &hash, request.allow_from_anyone)
        .await?;

    Ok(StatusCode::NO_CONTENT)
}

/// Принимает запечатанный конверт без аутентификации отправителя.
///
/// # 🔐 Что сервер знает и чего не знает
///
/// Знает: кому доставить, размер конверта, время и IP. Не знает:
/// кто отправитель. Подписи здесь нет и быть не может — она и была бы
/// той самой меткой, которую sealed sender убирает.
///
/// # Чем это не открытая дверь для спама
///
/// Отправитель обязан предъявить **ключ доступа получателя**.
/// Получатель раздаёт его только тем, с кем согласен переписываться,
/// и делает это внутри E2EE-переписки — сервер раздачу не видит.
/// Итог: писать анонимно можно, писать анонимно кому угодно — нет.
///
/// Плюс к этому действует общий ограничитель частоты по получателю:
/// он не различает отправителей и потому не даёт им признака.
async fn send_sealed_message(
    State(state): State<Arc<AppState>>,
    Json(request): Json<SealedSendRequest>,
) -> Result<Json<Uuid>, ApiError> {
    let admitted = admit_sealed(
        &state,
        &request,
        &mut HashMap::new(),
        &mut None,
        now_millis(),
    )
    .await?;

    // Повтор того же конверта (копия запасным путём, повтор потерянного
    // ответа) — тот же номер, второй конверт не ставится
    // (`repo::enqueue_sealed`).
    let queued = repo::enqueue_sealed(
        &state.pool,
        request.destination_device_id,
        std::slice::from_ref(&admitted.sealed),
        &[admitted.reportable],
        i64::try_from(ENVELOPE_TTL.as_secs()).unwrap_or(i64::MAX),
    )
    .await?;
    let envelope_id = queued.ids.first().copied().ok_or(ApiError::Internal)?;

    // Повтор не будит: получатель уже разбужен первым.
    if queued.fresh > 0 {
        wake_recipient(&state, request.destination_device_id, request.quiet);
    }

    Ok(Json(envelope_id))
}

/// Сколько конвертов принимает одна серия (`/v1/sealed/messages/batch`).
const MAX_SEALED_BATCH: usize = 32;

/// Серия запечатанных конвертов **одному** устройству.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealedBatchRequest {
    /// Конверты по порядку написания.
    pub messages: Vec<SealedSendRequest>,
}

/// Итог серии.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealedBatchResponse {
    /// Принятые конверты — первые по порядку, столько, сколько принято.
    pub ids: Vec<Uuid>,
    /// Код отказа первому непринятому; следующие за ним не ставились.
    /// Нет — приняты все.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refused: Option<u16>,
}

/// Принимает серию конвертов одному устройству одним запросом.
///
/// ⚡ Через Tor каждый запрос — круг до сервера в секунду и больше: серия
/// из десяти сообщений прежде шла десятью кругами подряд (порядок
/// требовал ждать каждое). Теперь — одним, и получатель будится один раз.
///
/// # 🔐 Что сервер узнаёт сверх одиночной отправки
///
/// Что конверты серии — от одного отправителя. Кто он, по-прежнему не
/// знает. Серия — только одному устройству: иначе она связала бы
/// адресатов одного отправителя (кому ещё он пишет). Каждый конверт
/// проверяется и тратит бюджет получателя так же, как одиночный
/// ([`admit_sealed`]).
///
/// # Порядок
///
/// Конверты ложатся подряд, одной транзакцией. Первый отвергнутый
/// останавливает серию: следующие не ставятся, иначе получатель увидел бы
/// их раньше отвергнутого, когда отправитель его повторит.
async fn send_sealed_batch(
    State(state): State<Arc<AppState>>,
    Json(batch): Json<SealedBatchRequest>,
) -> Result<Json<SealedBatchResponse>, ApiError> {
    let destination = batch
        .messages
        .first()
        .map(|request| request.destination_device_id)
        .ok_or(ApiError::BadRequest)?;
    if batch.messages.len() > MAX_SEALED_BATCH
        || batch
            .messages
            .iter()
            .any(|request| request.destination_device_id != destination)
    {
        return Err(ApiError::BadRequest);
    }

    let now = now_millis();
    let mut known_keys = HashMap::new();
    // Отпечаток discovery получателя — один на серию (устройство одно).
    let mut current = None;
    let mut admitted = Vec::with_capacity(batch.messages.len());
    let mut reportable = Vec::with_capacity(batch.messages.len());
    let mut refused = None;
    for request in &batch.messages {
        match admit_sealed(&state, request, &mut known_keys, &mut current, now).await {
            Ok(accepted) => {
                admitted.push(accepted.sealed);
                reportable.push(accepted.reportable);
            }
            Err(error) => {
                refused = Some(error);
                break;
            }
        }
    }
    if admitted.is_empty() {
        return Err(refused.unwrap_or(ApiError::BadRequest));
    }

    let queued = repo::enqueue_sealed(
        &state.pool,
        destination,
        &admitted,
        &reportable,
        i64::try_from(ENVELOPE_TTL.as_secs()).unwrap_or(i64::MAX),
    )
    .await?;
    let ids = queued.ids;

    // Пуш — если в серии есть хоть одно не служебное (среди принятых).
    // Серия из одних повторов не будит: получатель уже разбужен.
    if queued.fresh > 0 {
        let quiet = batch
            .messages
            .iter()
            .take(ids.len())
            .all(|request| request.quiet);
        wake_recipient(&state, destination, quiet);
    }

    Ok(Json(SealedBatchResponse {
        ids,
        refused: refused.map(|error| error.status().as_u16()),
    }))
}

/// Новое в очереди: сокет получателя и push — один раз на постановку.
/// `quiet` — только сокет: служебное не будит телефон пушем
/// ([`SealedSendRequest::quiet`]).
///
/// Не задерживает ответ отправителю: конверт уже в очереди, а уведомление
/// и запрос push-токена — ещё два обращения к базе. 🔐 Заодно время ответа
/// анонимной отправке больше не зависит от того, есть ли у получателя
/// push-токен: прежде по нему отправитель мог это различить.
fn wake_recipient(state: &Arc<AppState>, device_id: Uuid, quiet: bool) {
    let state = Arc::clone(state);
    tokio::spawn(async move {
        let broadcast = if quiet {
            crate::hub::broadcast_quiet(&state.pool, device_id).await
        } else {
            crate::hub::broadcast(&state.pool, device_id).await
        };
        if let Err(error) = broadcast {
            tracing::warn!(%error, "не удалось разослать уведомление");
        }

        if !quiet {
            crate::push::wake_device(&state.pool, state.push.as_ref(), device_id).await;
        }
    });
}

/// Принятый конверт ([`admit_sealed`]).
struct Admitted {
    /// Конверт, готовый в очередь.
    sealed: Vec<u8>,
    /// Отправитель предъявил ключ доступа получателя — собеседник: ему
    /// можно сообщать, что конверт дошёл до телефона (`crate::reached`).
    /// Незнакомцу по работе первого контакта и отправке «от всех» без
    /// ключа — нет.
    reportable: bool,
}

/// Право на анонимную отправку одного конверта: ключ доступа получателя
/// либо работа первого контакта; тратит бюджет получателя. Возвращает
/// конверт, готовый в очередь.
///
/// `known_keys` — уже проверенные в этом запросе ключи доступа (у серии
/// он один на все конверты): база спрашивается один раз.
async fn admit_sealed(
    state: &AppState,
    request: &SealedSendRequest,
    known_keys: &mut HashMap<Option<Vec<u8>>, repo::SealedAccess>,
    current: &mut Option<String>,
    now: i64,
) -> Result<Admitted, ApiError> {
    let key = rate_limit::key_from_addr(
        &state.limiter_salt,
        &request.destination_device_id.to_string(),
    );

    let access_key = match &request.access_key {
        None => None,
        Some(encoded) => Some(decode_hex(encoded)?),
    };

    let sealed = decode_hex(&request.sealed)?;

    let access = if let Some(known) = known_keys.get(&access_key) {
        *known
    } else {
        let checked = repo::check_sealed_sender_access(
            &state.pool,
            request.destination_device_id,
            access_key.as_deref(),
        )
        .await?;
        known_keys.insert(access_key, checked);
        checked
    };
    // Право по ключу — и ключом доступа, и правилом получателя «от всех».
    let by_key = access.allowed();

    // 🔐 Первый контакт: ключа доступа у отправителя ещё нет, и право
    // на анонимную отправку доказывается работой над этим конвертом
    // этому получателю. Прежде такое сообщение шло за подписью
    // отправителя. Устройство проверяется на существование: очередь
    // несуществующего дала бы сбой базы, отличимый от отказа, — оракул
    // «кто зарегистрирован».
    let by_work = !by_key
        && match request.pow_nonce {
            None => false,
            Some(nonce) => {
                let challenge = crate::pow::first_contact_challenge(
                    &request.destination_device_id.to_string(),
                    &sealed,
                );

                crate::pow::verify(&challenge, nonce, crate::pow::FIRST_CONTACT_DIFFICULTY).is_ok()
                    && repo::device_subject(&state.pool, request.destination_device_id)
                        .await
                        .is_ok()
            }
        };

    // 🔐 Ключ проверяется до расхода бюджета получателя.
    //
    // Прежде бюджет тратился первым, и мусор без ключа выжигал его:
    // собеседник с верным ключом доступа получал 429. Отказы теперь
    // считаются отдельно — ограничены, но чужого не тратят.
    let allowed = by_key || by_work;

    // 🔐 Три бюджета: собеседники с ключом, незнакомцы с работой и отказы.
    // Работа первого контакта дешёвая, и общий бюджет с собеседниками
    // позволял постороннему выбрать его и отрезать получателя от своих.
    let limiter = if by_key {
        &state.sealed_limiter
    } else if by_work {
        &state.sealed_first_contact_limiter
    } else {
        &state.sealed_rejected_limiter
    };

    {
        let mut limiter = limiter.lock().map_err(|_| ApiError::Internal)?;

        if !limiter.allow(key, now) {
            return Err(ApiError::TooManyRequests);
        }
    }

    if !allowed {
        // 🔐 Тот же код, что у неверной подписи, и по той же причине:
        // разница между «получателя нет» и «ключ не тот» — оракул,
        // по которому перебором выясняется, кто зарегистрирован.
        return Err(ApiError::Unauthorized);
    }

    // ⚡🔐 Отправка по запомненному ответу discovery: устройства и ключи
    // получателя с тех пор не изменились? Иначе — `409`, и отправитель
    // спросит discovery заново (`crate::discovery_digest`). Только тому,
    // кто предъявил ключ доступа: собеседнику, которому discovery и так
    // открыт, — оракула здесь нет.
    if by_key {
        if let Some(expected) = &request.discovery {
            if current.is_none() {
                // Пусто — по имени не найти (удалён, заблокирован): не
                // совпадёт ни с каким отпечатком.
                *current = Some(
                    current_discovery_digest(&state.pool, request.destination_device_id)
                        .await?
                        .unwrap_or_default(),
                );
            }
            let now_digest = current.as_deref().unwrap_or_default();
            if now_digest.is_empty() || now_digest != expected.to_ascii_lowercase() {
                return Err(ApiError::Conflict);
            }
        }
    }

    Ok(Admitted {
        sealed,
        reportable: access.by_key(),
    })
}

/// Отпечаток того, что discovery ответил бы сейчас на имя владельца
/// устройства; `None` — по имени его не найти (удалён, заблокирован).
async fn current_discovery_digest(
    pool: &sqlx::PgPool,
    device_id: Uuid,
) -> Result<Option<String>, ApiError> {
    let (account, username) = match repo::account_of_destination(pool, device_id).await {
        Ok(found) => found,
        Err(gasapp_server_db::repo::RepoError::NotFound) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let response = discovery_of(pool, &account).await?;
    Ok(Some(crate::discovery_digest::digest(&username, &response)))
}

/// Принимает жалобу на отправителя, раскрытого получателем.
///
/// # Как жалоба доказывает то, что утверждает
///
/// Сервер при доставке отправителя не знает. Узнать его он может
/// только от получателя: тот расшифровывает конверт, достаёт оттуда
/// сертификат — подписанный самим же сервером — и предъявляет его.
///
/// 🔐 Подпись проверяется здесь. Без неё жалоба была бы просто
/// утверждением жалобщика, и любой мог бы навесить спам на неугодного.
async fn report_sealed_sender(
    State(state): State<Arc<AppState>>,
    device: crate::authz::AuthenticatedDevice,
    Path(device_id): Path<Uuid>,
    Json(request): Json<SealedReportRequest>,
) -> Result<Json<SealedReportResponse>, ApiError> {
    if device.device_id != device_id {
        return Err(ApiError::Unauthorized);
    }

    let raw = decode_hex(&request.certificate)?;

    let (payload, signature) = certificate::split(&raw).ok_or(ApiError::BadRequest)?;

    // 🔐 Проверка подписи — до того, как из сертификата что-либо
    // прочитано. До неё это байты жалобщика, а не утверждение сервера.
    let server_public = certificate::public_key(&state.certificate_key);
    if !certificate::verify(&server_public, payload, &signature) {
        return Err(ApiError::BadRequest);
    }

    let (account_bytes, device_bytes) =
        certificate::subject(payload).ok_or(ApiError::BadRequest)?;

    let reported_account = Uuid::from_bytes(account_bytes);
    let reported_device = Uuid::from_bytes(device_bytes);

    // Жалоба на себя — либо ошибка клиента, либо попытка накрутить
    // счётчик. И то и другое не должно попадать в статистику. «На себя» —
    // и на своё другое устройство: жалобы считаются по аккаунтам.
    if reported_device == device_id
        || reported_account == repo::account_of_device(&state.pool, device_id).await?
    {
        return Err(ApiError::BadRequest);
    }

    // 🔐 Каким сертификатом доказана жалоба: он предъявительский, и
    // десяток жалоб с одним сертификатом — скорее один человек с десятком
    // аккаунтов, чем десять пострадавших (аудит 2026-10-02, S-4).
    let certificate_hash: [u8; 32] = {
        use sha2::Digest as _;
        sha2::Sha256::digest(&raw).into()
    };

    let reason = match request.reason {
        None => None,
        Some(code @ 1..=6) => Some(i16::from(code)),
        Some(_) => return Err(ApiError::BadRequest),
    };

    // 🔐 Улики сервер прочитать не может: это шифр для админ-центра.
    // Проверяется только форма — заголовок и размер, — и то, что ключ
    // админ-центра вообще заведён (без него вскрыть их некому).
    let evidence = match request.evidence.as_deref() {
        None => None,
        Some(encoded) => {
            if encoded.len() > MAX_REPORT_EVIDENCE_BYTES.saturating_mul(2) {
                return Err(ApiError::BadRequest);
            }
            let sealed = decode_hex(encoded)?;
            if sealed.len() < 64 || !sealed.starts_with(b"GRE1") {
                return Err(ApiError::BadRequest);
            }
            Some(sealed)
        }
    };

    let recorded = repo::record_sealed_sender_report(
        &state.pool,
        reported_account,
        reported_device,
        device_id,
        &certificate_hash,
        reason,
    )
    .await?;

    // Потолок улик исчерпан — жалоба учтена, улики нет: так и сказано в
    // ответе (`evidence_stored`), а не отказом всей жалобы.
    let evidence_stored = match evidence {
        Some(sealed) if repo::report_evidence_key(&state.pool).await?.is_some() => {
            match repo::store_report_evidence(&state.pool, reported_account, device_id, &sealed)
                .await
            {
                Ok(()) => true,
                Err(RepoError::QuotaExceeded) => {
                    tracing::warn!("потолок улик исчерпан, улики не приняты");
                    false
                }
                Err(other) => return Err(other.into()),
            }
        }
        _ => false,
    };

    let total_reporters = repo::sealed_sender_report_count(&state.pool, reported_account).await?;

    Ok(Json(SealedReportResponse {
        recorded,
        evidence_stored,
        total_reporters,
    }))
}

/// Открытый ключ админ-центра для улик к жалобам.
///
/// Без аутентификации: ключ открытый, а спрашивать его будет только
/// тот, кто жалуется, — подпись связала бы запрос с устройством.
async fn report_evidence_key(
    State(state): State<Arc<AppState>>,
) -> Result<Json<ReportKeyResponse>, ApiError> {
    let key = repo::report_evidence_key(&state.pool).await?;

    Ok(Json(ReportKeyResponse {
        key: key.map(hex::encode),
    }))
}

/// Читает ключ подписи сертификатов из окружения.
///
/// # Почему из окружения, а не генерируется при старте
///
/// 🔐 Сгенерированный при старте ключ менялся бы при каждом
/// перезапуске, и все выданные сертификаты разом переставали бы
/// проверяться. В кластере было бы хуже: узлы выдавали бы
/// сертификаты, которые не проверяются клиентами, сходившими
/// к другому узлу.
///
/// # Что происходит, если переменной нет
///
/// Берётся ключ из нулей и пишется предупреждение. Это осознанно:
/// сервер обязан подниматься без настройки, иначе разворачивающий
/// инстанс для друзей упрётся в неё на первом же шаге. Но такой
/// ключ **публично известен**, то есть сертификаты подделывает кто
/// угодно, — и предупреждение об этом обязано быть громким.
#[must_use]
pub fn certificate_key_from_env() -> [u8; 32] {
    let Some(encoded) = gasapp_server_db::runtime::secret("GASAPP_CERTIFICATE_KEY") else {
        tracing::warn!(
            "GASAPP_CERTIFICATE_KEY не задан: сертификаты отправителя \
             подписываются известным ключом и подделываются кем угодно"
        );

        return [0u8; 32];
    };

    let Ok(bytes) = hex::decode(&encoded) else {
        tracing::warn!("GASAPP_CERTIFICATE_KEY не является hex — ключ не применён");

        return [0u8; 32];
    };

    <[u8; 32]>::try_from(bytes.as_slice()).unwrap_or_else(|_| {
        tracing::warn!("GASAPP_CERTIFICATE_KEY не 32 байта — ключ не применён");

        [0u8; 32]
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn range(value: &str) -> Option<(u64, u64)> {
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(axum::http::header::RANGE, value.parse().expect("заголовок"));
        attachment_range(&headers)
    }

    /// `Range` вложения: одна часть с обоими краями и не больше предела;
    /// иное не исполняется — отдаётся блоб целиком.
    #[test]
    fn attachment_ranges_are_single_bounded_parts() {
        assert_eq!(range("bytes=0-1023"), Some((0, 1024)));
        assert_eq!(range("bytes=1048576-2097151"), Some((1_048_576, 1_048_576)));
        assert_eq!(range("bytes=5-5"), Some((5, 1)));
        assert_eq!(range("bytes=10-5"), None, "конец раньше начала");
        assert_eq!(range("bytes=100-"), None, "без конца");
        assert_eq!(range("bytes=-100"), None, "с конца");
        assert_eq!(range("bytes=0-1,5-9"), None, "несколько частей");
        assert_eq!(range("items=0-9"), None);
        let limit = MAX_RANGE_BYTES;
        assert_eq!(range(&format!("bytes=0-{}", limit - 1)), Some((0, limit)));
        assert_eq!(range(&format!("bytes=0-{limit}")), None, "больше предела");
        assert_eq!(attachment_range(&axum::http::HeaderMap::new()), None);
    }

    /// Коды ответов соответствуют смыслу ошибок.
    #[test]
    fn error_codes_match_semantics() {
        assert_eq!(ApiError::BadRequest.status(), StatusCode::BAD_REQUEST);
        assert_eq!(ApiError::Unauthorized.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(ApiError::NotFound.status(), StatusCode::NOT_FOUND);
        assert_eq!(ApiError::Conflict.status(), StatusCode::CONFLICT);
        assert_eq!(
            ApiError::TooManyRequests.status(),
            StatusCode::TOO_MANY_REQUESTS
        );
        assert_eq!(
            ApiError::PayloadTooLarge.status(),
            StatusCode::PAYLOAD_TOO_LARGE
        );
    }

    /// 🔐 Ошибка базы не раскрывается наружу.
    ///
    /// `RepoError::Database` содержит причину в журнале, но клиенту
    /// достаётся только код 500 — иначе текст ошибки Postgres
    /// раскрывал бы имена таблиц и фрагменты запросов.
    #[test]
    fn database_errors_become_opaque_internal() {
        assert_eq!(ApiError::from(RepoError::Database), ApiError::Internal);
    }

    /// Ошибки репозитория переводятся в осмысленные коды.
    #[test]
    fn repo_errors_map_to_http() {
        assert_eq!(ApiError::from(RepoError::NotFound), ApiError::NotFound);
        assert_eq!(ApiError::from(RepoError::UsernameTaken), ApiError::Conflict);
        assert_eq!(
            ApiError::from(RepoError::EnvelopeTooLarge),
            ApiError::PayloadTooLarge
        );
    }

    /// Некорректный hex отвергается, а не паникует.
    #[test]
    fn malformed_hex_is_rejected() {
        assert_eq!(decode_hex("zz"), Err(ApiError::BadRequest));
        assert_eq!(decode_hex("abc"), Err(ApiError::BadRequest));
        assert_eq!(decode_hex(""), Ok(Vec::new()));
    }

    /// Время идёт вперёд и укладывается в i64.
    #[test]
    fn clock_is_sane() {
        let now = now_millis();

        assert!(now > 1_700_000_000_000, "часы отстают более чем на годы");
    }
}

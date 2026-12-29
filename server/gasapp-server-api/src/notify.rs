// SPDX-License-Identifier: AGPL-3.0-only

//! Уведомления без провайдера: «есть ли новое» по токену (ADR-040).
//!
//! # Зачем
//!
//! Приложение в фоне заперто PIN: ключ устройства в зашифрованной базе,
//! и подписать запрос ему нечем. Доставка через Firebase решила бы это
//! ценой метаданных у третьей стороны и не работает в сборке без Google.
//! Здесь устройство само, раз в несколько минут, спрашивает сервер одно:
//! непуста ли его очередь.
//!
//! # Что даёт токен
//!
//! Ответ «да» или «нет» ([`check`]) и сами конверты очереди ([`fetch`],
//! 2026-12-19) — шифротекст, который и так лежит на сервере и без ключей
//! устройства не читается. Подтвердить приём (то есть удалить конверты),
//! отправить что-либо или сделать что-либо ещё от имени устройства по
//! токену нельзя — всё это по-прежнему требует подписи. Сервер хранит
//! SHA-256 токена.
//!
//! ⚡ Зачем забирать конверты по токену: пуш будит запертое приложение
//! iOS, и оно скачивает пришедшее, не расшифровывая; расшифровка — при
//! входе по PIN, без ожидания сети. Забранный конверт отмечается
//! «дошёл до телефона» — по этой отметке собеседник видит вторую галочку
//! (`crate::reached`).
//!
//! ⚠️ Честно о цене: по этим запросам сервер видит, что телефон включён
//! и в сети, — как видел бы по открытому сокету. Времени обращений он не
//! записывает. При прямом соединении он видит и адрес.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use uuid::Uuid;

use crate::authz::AuthenticatedDevice;
use crate::rate_limit;
use crate::routes::{decode_hex, now_millis, ApiError, AppState, EnvelopeResponse};

/// Длина токена уведомлений.
const TOKEN_LEN: usize = 32;

/// Сколько проверок очереди устройство делает в минуту.
///
/// Приложение спрашивает раз в четверть часа; запас — на повторы после
/// сбоя сети. Предел не даёт превратить проверку в частый опрос, по
/// которому время прихода сообщения читалось бы с точностью до секунд.
pub const NOTIFY_CHECKS_PER_MINUTE: u32 = 4;

/// Сколько отвергнутых проверок (неверный токен) принимается в минуту на
/// устройство. Свой бюджет, не владельца: сверх него — `429` вместо `401`,
/// а владелец со своим токеном этого не замечает.
pub const NOTIFY_FAILURES_PER_MINUTE: u32 = 20;

/// Сколько выборок конвертов по токену ([`fetch`]) устройство делает в
/// минуту.
///
/// Пуш приходит на каждое сообщение (один на секунду, `gasapp-push`), и
/// каждый будит выборку; запас — на дозабор длинной очереди (`more`).
///
/// Вдвое больше пушей: на iPhone от одного просыпаются и приложение, и расширение
/// уведомлений, и забрать может каждое.
pub const NOTIFY_FETCHES_PER_MINUTE: u32 = 120;

/// Сколько конвертов отдаёт одна выборка — как пачка сокета.
const FETCH_LIMIT: i64 = 100;

/// Предел одного ответа выборки, как у пачки сокета: остальное — следующей
/// выборкой (`more`).
const FETCH_MAX_BYTES: usize = 768 * 1024;

/// Сколько уже забранных номеров принимает выборка (`except`).
pub const MAX_FETCH_EXCEPT: usize = 1000;

/// Запрос на регистрацию токена.
#[derive(Debug, Deserialize)]
pub struct NotifyTokenRequest {
    /// SHA-256 токена, hex.
    pub token_hash: String,
}

/// Проверка очереди.
#[derive(Debug, Deserialize)]
pub struct NotifyCheckRequest {
    /// Устройство.
    pub device_id: Uuid,
    /// Токен уведомлений, hex.
    pub token: String,
}

/// Ответ проверки.
#[derive(Debug, Serialize)]
pub struct NotifyCheckResponse {
    /// Есть ли в очереди недоставленное.
    pub pending: bool,
}

/// Выборка конвертов по токену.
#[derive(Debug, Deserialize)]
pub struct NotifyFetchRequest {
    /// Устройство.
    pub device_id: Uuid,
    /// Токен уведомлений, hex.
    pub token: String,
    /// Уже забранные этим путём и ещё не подтверждённые — не присылать
    /// снова: пуш приходит на каждое сообщение, и без этого каждая
    /// выборка везла бы всю накопившуюся очередь.
    #[serde(default)]
    pub except: Vec<Uuid>,
}

/// Ответ выборки — тот же вид, что у пачки сокета
/// (`{"envelopes":[…],"more":…,"ack":false}`): ядро разбирает его тем же
/// путём (`Client::process_pushed`).
#[derive(Debug, Serialize)]
pub struct NotifyFetchResponse {
    /// Конверты по порядку очереди.
    pub envelopes: Vec<EnvelopeResponse>,
    /// В очереди есть ещё.
    pub more: bool,
    /// Всегда `false`: подтверждение — только подписанным запросом после
    /// входа, кадром сокета его не принять.
    pub ack: bool,
}

/// Запоминает токен уведомлений устройства. За подписью устройства.
pub(crate) async fn register(
    State(state): State<Arc<AppState>>,
    device: AuthenticatedDevice,
    Path(device_id): Path<Uuid>,
    Json(request): Json<NotifyTokenRequest>,
) -> Result<StatusCode, ApiError> {
    if device.device_id != device_id {
        return Err(ApiError::Unauthorized);
    }

    let hash: [u8; 32] = decode_hex(&request.token_hash)?
        .try_into()
        .map_err(|_| ApiError::BadRequest)?;

    gasapp_server_db::notify::set_token(&state.pool, device_id, &hash).await?;

    Ok(StatusCode::NO_CONTENT)
}

/// Забывает токен: уведомления выключены. За подписью устройства.
pub(crate) async fn unregister(
    State(state): State<Arc<AppState>>,
    device: AuthenticatedDevice,
    Path(device_id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    if device.device_id != device_id {
        return Err(ApiError::Unauthorized);
    }

    gasapp_server_db::notify::delete_token(&state.pool, device_id).await?;

    Ok(StatusCode::NO_CONTENT)
}

/// Отвечает, непуста ли очередь, — предъявившему токен.
///
/// 🔐 Без подписи: в фоне подписывать нечем. Неизвестное устройство и
/// неверный токен дают один и тот же отказ.
///
/// # 🔐 Почему токен проверяется раньше предела
///
/// Прежде предел стоял первым и считался по устройству. Идентификатор
/// устройства discovery отдаёт любому по имени, и четыре мусорных запроса
/// в минуту выбирали бюджет владельца: его телефон получал `429` и не
/// узнавал о новых сообщениях (аудит 2026-11-28).
///
/// Теперь верный токен тратит бюджет владельца
/// ([`AppState::notify_limiter`]), а неверный — отдельный бюджет отказов
/// ([`AppState::notify_failures_limiter`]): мусор отнять у владельца
/// нечего. Цена — запрос к базе на каждую попытку; это поиск по ключу,
/// а перебирать 256-битный токен бессмысленно.
pub(crate) async fn check(
    State(state): State<Arc<AppState>>,
    Json(request): Json<NotifyCheckRequest>,
) -> Result<Json<NotifyCheckResponse>, ApiError> {
    let token = decode_hex(&request.token)?;

    if token.len() != TOKEN_LEN {
        return Err(ApiError::BadRequest);
    }

    let hash: [u8; 32] = Sha256::digest(&token).into();
    let answer = gasapp_server_db::notify::pending(&state.pool, request.device_id, &hash).await?;

    let limiter = if answer.is_some() {
        &state.notify_limiter
    } else {
        &state.notify_failures_limiter
    };
    let allowed = {
        let key = rate_limit::key_from_addr(&state.limiter_salt, &request.device_id.to_string());
        let mut limiter = limiter.lock().map_err(|_| ApiError::Internal)?;

        limiter.allow(key, now_millis())
    };

    if !allowed {
        return Err(ApiError::TooManyRequests);
    }

    answer
        .map(|pending| Json(NotifyCheckResponse { pending }))
        .ok_or(ApiError::Unauthorized)
}

/// Отдаёт конверты очереди — предъявившему токен, без подписи.
///
/// ⚡ Пуш будит запертое приложение, и оно забирает пришедшее, не
/// расшифровывая: ключей без PIN у него нет и не будет. Расшифровка — при
/// входе, из уже скачанного, без ожидания сети. Конверты остаются в
/// очереди до подписанного подтверждения после входа: выборка по токену
/// ничего не удаляет.
///
/// Забранные отмечаются «дошли до телефона» (`repo::mark_reached`) — те,
/// о которых можно сообщать отправителю (`crate::reached`).
///
/// 🔐 Неверный токен и неизвестное устройство — один отказ, и бюджет у
/// него свой, как у [`check`]: мусор не тратит бюджет владельца.
/// Шифротекст без ключей устройства не читается; токен лежит у
/// приложения вне базы (связка ключей «только на этом устройстве»).
pub(crate) async fn fetch(
    State(state): State<Arc<AppState>>,
    Json(request): Json<NotifyFetchRequest>,
) -> Result<Json<NotifyFetchResponse>, ApiError> {
    let token = decode_hex(&request.token)?;

    if token.len() != TOKEN_LEN || request.except.len() > MAX_FETCH_EXCEPT {
        return Err(ApiError::BadRequest);
    }

    let hash: [u8; 32] = Sha256::digest(&token).into();
    let valid =
        gasapp_server_db::notify::token_matches(&state.pool, request.device_id, &hash).await?;

    let limiter = if valid {
        &state.notify_fetch_limiter
    } else {
        &state.notify_failures_limiter
    };
    let allowed = {
        let key = rate_limit::key_from_addr(&state.limiter_salt, &request.device_id.to_string());
        let mut limiter = limiter.lock().map_err(|_| ApiError::Internal)?;

        limiter.allow(key, now_millis())
    };

    if !allowed {
        return Err(ApiError::TooManyRequests);
    }
    if !valid {
        return Err(ApiError::Unauthorized);
    }

    let envelopes = gasapp_server_db::repo::fetch_envelopes_except(
        &state.pool,
        request.device_id,
        FETCH_LIMIT,
        &request.except,
    )
    .await?;
    let full = i64::try_from(envelopes.len()).unwrap_or(i64::MAX) >= FETCH_LIMIT;

    let mut items = Vec::with_capacity(envelopes.len());
    let mut size = 0usize;
    let mut truncated = false;
    for envelope in envelopes {
        let ciphertext = hex::encode(&envelope.ciphertext);
        size = size.saturating_add(ciphertext.len()).saturating_add(96);
        if !items.is_empty() && size > FETCH_MAX_BYTES {
            truncated = true;
            break;
        }
        items.push(EnvelopeResponse {
            envelope_id: envelope.envelope_id,
            ciphertext,
            queued_at_bucketed: envelope.queued_at_bucketed,
        });
    }

    // Отметка — не условие выдачи: не записалась — отправитель увидит
    // вторую галочку позже, по квитанции после входа.
    let ids: Vec<Uuid> = items.iter().map(|item| item.envelope_id).collect();
    if let Err(error) =
        gasapp_server_db::repo::mark_reached(&state.pool, request.device_id, &ids).await
    {
        tracing::warn!(%error, "не удалось отметить забранные конверты");
    }

    Ok(Json(NotifyFetchResponse {
        envelopes: items,
        more: truncated || full,
        ack: false,
    }))
}

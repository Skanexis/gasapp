// SPDX-License-Identifier: AGPL-3.0-only

//! «Дошло до телефона»: вторая галочка, пока получатель заперт PIN
//! (2026-12-19, миграция 0037).
//!
//! # Зачем
//!
//! Квитанция «доставлено» шифрована и уходит от получателя, когда его
//! приложение расшифровало сообщение. Свёрнутое приложение iOS через
//! полминуты засыпает и запирается, и квитанция ждала, пока человек его
//! откроет, — у отправителя всё это время была одна галочка, хотя пуш
//! давно пришёл. Теперь пуш будит телефон, и тот забирает свои конверты
//! по токену уведомлений, не расшифровывая (`crate::notify::fetch`). Сервер
//! отмечает забранные, а отправитель спрашивает здесь по номерам своих
//! конвертов — и видит вторую галочку через секунды.
//!
//! # 🔐 Что узнаёт отправитель
//!
//! То же, что узнал бы из квитанции, только раньше: телефон получателя
//! в сети и сообщение у него. Отвечается только «забран» — и только о
//! конвертах, поставленных с ключом доступа получателя
//! (`repo::enqueue_sealed`): незнакомцу, писавшему по работе первого
//! контакта, квитанций нет и отметки тоже. О неизвестном номере, чужом
//! конверте и уже удалённом после подтверждения ответ одинаково молчит.
//!
//! Номер конверта — случайный UUID из ответа на отправку: его знают
//! только отправитель и получатель. Вопрос анонимный — без подписи, своей
//! цепочкой Tor разговора, той же, которой ушли сами конверты: сервер не
//! узнаёт ничего, чего не знал по отправке.

use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Query, State};
use axum::Json;
use gasapp_server_db::repo;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::rate_limit;
use crate::routes::{now_millis, ApiError, AppState, MAX_FETCH_WAIT};

/// Сколько вопросов в минуту принимается об одном и том же первом
/// номере — то есть об одном разговоре.
///
/// Отправитель спрашивает с ожиданием ([`StatusQuery::wait`]) — несколько
/// раз в минуту; запас — на повторы через Tor и разговор, где пишут часто.
pub const STATUS_PER_MINUTE: u32 = 60;

/// Пока вопрос свежий, взгляды в базу частые: телефон получателя отвечает
/// через секунду-другую после пуша, а через Tor — через две-четыре.
///
/// 🔴 Прежде паузы росли до двух секунд уже на третьей секунде вопроса — как
/// раз когда отвечал телефон с Tor, и вторая галочка опаздывала ещё на секунду
/// в среднем и на две в худшем случае.
///
/// Взгляд, а не звонок: отметка ставится на другом узле, чем ждёт
/// отправитель, и звонок об этом шёл бы через базу каждому узлу — на
/// каждую выборку каждого телефона. Взгляд — чтение по ключу, а сколько их
/// может быть разом, держит [`MAX_STATUS_WAITS`].
const FRESH_FOR: Duration = Duration::from_secs(12);
/// Пауза между взглядами у свежего вопроса.
const FRESH_PAUSE: Duration = Duration::from_millis(400);
/// И у давнего: телефон не в сети, спешить некуда.
const STALE_PAUSE: Duration = Duration::from_secs(2);

/// Сколько ждать до следующего взгляда.
const fn pause_after(waited: Duration) -> Duration {
    if waited.as_millis() < FRESH_FOR.as_millis() {
        FRESH_PAUSE
    } else {
        STALE_PAUSE
    }
}

/// Сколько вопросов узел держит одновременно.
///
/// 🔐 Вопрос анонимный, а предел [`STATUS_PER_MINUTE`] считается по номеру
/// конверта, который можно и выдумать: без общего предела тысячи
/// выдуманных вопросов по 25 секунд каждый спрашивали бы базу по несколько
/// раз в секунду. Мест нет — ответ сразу, по тому, что известно сейчас: отправитель
/// переспросит с растущими паузами, а вторая галочка в худшем случае придёт
/// квитанцией.
pub const MAX_STATUS_WAITS: usize = 512;

/// Параметры вопроса.
#[derive(Debug, Default, Deserialize)]
pub struct StatusQuery {
    /// Сколько секунд держать вопрос, пока не дошёл ни один конверт (не
    /// больше [`MAX_FETCH_WAIT`]); `0` — ответить сразу.
    ///
    /// ⚡ Через Tor опрос раз в секунду — это круг на каждый вопрос;
    /// удержанный вопрос отвечает в миг, когда телефон забрал сообщение.
    #[serde(default)]
    pub wait: u64,
}

/// Вопрос отправителя.
#[derive(Debug, Deserialize)]
pub struct StatusRequest {
    /// Номера своих конвертов одного разговора, до
    /// [`repo::MAX_REACHED_QUERY`].
    pub ids: Vec<Uuid>,
}

/// Ответ.
#[derive(Debug, Serialize)]
pub struct StatusResponse {
    /// Какие из названных забраны телефоном получателя.
    pub reached: Vec<Uuid>,
}

/// Какие из конвертов уже у телефона получателя.
///
/// 🔐 Предел — по первому номеру вопроса: номера знает только
/// отправитель, и чужой их бюджет не выберет. Перебор случайных номеров
/// ничего не находит: UUID из 122 случайных бит.
///
/// 🔐 Удалённый после подтверждения конверт ожидания не прерывает: ранний
/// пустой ответ сказал бы «человек открыл приложение» раньше квитанции.
pub(crate) async fn status(
    State(state): State<Arc<AppState>>,
    Query(query): Query<StatusQuery>,
    Json(request): Json<StatusRequest>,
) -> Result<Json<StatusResponse>, ApiError> {
    let first = request.ids.first().ok_or(ApiError::BadRequest)?;
    if request.ids.len() > repo::MAX_REACHED_QUERY {
        return Err(ApiError::BadRequest);
    }

    let allowed = {
        let key = rate_limit::key_from_addr(&state.limiter_salt, &format!("reached:{first}"));
        let mut limiter = state
            .sealed_status_limiter
            .lock()
            .map_err(|_| ApiError::Internal)?;

        limiter.allow(key, now_millis())
    };
    if !allowed {
        return Err(ApiError::TooManyRequests);
    }

    let place = state.status_waits.try_acquire();
    let wait = if place.is_ok() {
        MAX_FETCH_WAIT.min(Duration::from_secs(query.wait))
    } else {
        Duration::ZERO
    };
    let began = std::time::Instant::now();
    loop {
        // Соединение с базой на время ожидания не занимается.
        let reached = repo::reached_among(&state.pool, &request.ids).await?;
        let left = wait.checked_sub(began.elapsed()).unwrap_or_default();
        if !reached.is_empty() || left.is_zero() {
            return Ok(Json(StatusResponse { reached }));
        }
        tokio::time::sleep(pause_after(began.elapsed()).min(left)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Вторая галочка опаздывает из-за паузы меньше чем на полсекунды всё
    /// время, за которое успевает ответить и телефон с Tor.
    #[test]
    fn a_fresh_question_looks_often_and_an_old_one_does_not() {
        for seconds in 0..12 {
            assert!(pause_after(Duration::from_secs(seconds)) < Duration::from_millis(500));
        }
        assert_eq!(pause_after(Duration::from_secs(20)), STALE_PAUSE);
    }
}

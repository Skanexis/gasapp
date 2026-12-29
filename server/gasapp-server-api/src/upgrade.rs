// SPDX-License-Identifier: AGPL-3.0-only

//! Обязательное обновление клиентов.
//!
//! Клиент называет версию своего протокола заголовком
//! [`PROTOCOL_HEADER`]. Узел с заданной наименьшей версией
//! ([`crate::routes::AppState::min_client_protocol`]) отвечает старшим
//! клиентам `426 Upgrade Required`: такое приложение не забирает очередь
//! и не отправляет — сообщения, которые ему шлют новые клиенты, ждут на
//! сервере, пока человек не обновится, а не теряются в приложении,
//! которое их не разберёт.
//!
//! Не проверяются: `/health`, сокет уведомлений и `/v1/notify/check` —
//! они не несут содержимого, а прежние приложения открывают их своим
//! кодом, без заголовка. Конверты по сокету (`crate::hub::PUSH_HEADER`)
//! сокет отдаёт только клиенту, прошедшему ту же проверку
//! ([`protocol_ok`]); прочим — прежнее слово-уведомление. Конверты по
//! токену (`/v1/notify/fetch`) проверяются как обычная очередь: их
//! забирает ядро, а оно версию называет.

use std::sync::Arc;

use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

use crate::routes::AppState;

/// Заголовок с версией протокола клиента.
pub const PROTOCOL_HEADER: &str = "x-gasapp-protocol";

/// Версия протокола, которую требует эта сборка узла (постквантовый
/// храповик в сессиях, конверт версии 3).
pub const CURRENT_CLIENT_PROTOCOL: u8 = 3;

/// Пропускает запрос, если клиент не старше требуемого.
pub async fn require_protocol(
    State(state): State<Arc<AppState>>,
    request: Request,
    next: Next,
) -> Response {
    if exempt(request.uri().path()) || protocol_ok(request.headers(), state.min_client_protocol) {
        return next.run(request).await;
    }
    (
        StatusCode::UPGRADE_REQUIRED,
        [("content-type", "application/json")],
        r#"{"error":"update_required"}"#,
    )
        .into_response()
}

/// Клиент не старше требуемого (`minimum` 0 — проверка выключена).
#[must_use]
pub fn protocol_ok(headers: &axum::http::HeaderMap, minimum: u8) -> bool {
    minimum == 0
        || headers
            .get(PROTOCOL_HEADER)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.trim().parse::<u8>().ok())
            .unwrap_or(0)
            >= minimum
}

/// Пути без проверки версии.
fn exempt(path: &str) -> bool {
    path == "/health" || path.starts_with("/v1/ws/") || path == "/v1/notify/check"
}

#[cfg(test)]
mod tests {
    use super::exempt;

    #[test]
    fn only_contentless_paths_are_exempt() {
        assert!(exempt("/health"));
        assert!(exempt("/v1/ws/00000000-0000-0000-0000-000000000000"));
        assert!(exempt("/v1/notify/check"));
        assert!(!exempt("/v1/messages/x"));
        assert!(!exempt("/v1/notify/fetch"));
        assert!(!exempt("/v1/sealed/send"));
        assert!(!exempt("/v1/register"));
    }
}

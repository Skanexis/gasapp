// SPDX-License-Identifier: AGPL-3.0-only

//! Аутентификация запросов подписью устройства.
//!
//! # Что защищается
//!
//! Три маршрута, где отсутствие проверки означало прямую атаку:
//!
//! * `PUT /v1/keys/{device}` — без подписи любой мог заменить чужие
//!   предключи своими и получать сообщения, адресованные другому;
//! * `GET /v1/messages/{device}` — без подписи любой мог вычитать
//!   чужую очередь. Конверты зашифрованы, но их получение удаляет
//!   их с сервера, то есть лишает адресата переписки;
//! * `DELETE /v1/messages/{device}/{envelope}` — без подписи любой
//!   мог удалять чужие неполученные сообщения.
//!
//! # Что подписывается
//!
//! Не произвольный челлендж, а **сам запрос**: метод, путь и время
//! выпуска. Подпись под свободным челленджем годилась бы для любого
//! действия — перехватив её у запроса на чтение очереди, атакующий
//! предъявил бы её при подмене предключей.
//!
//! ```text
//! GASAPP_AUTH_v1 ‖ METHOD ‖ '\n' ‖ PATH ‖ '\n' ‖ issued_at
//! ```
//!
//! Домен-разделитель в начале не даёт засчитать здесь подпись,
//! сделанную в другом контексте — например, подпись предключа.
//!
//! # Защита от повтора
//!
//! Окно свежести — пять минут ([`crate::auth::CHALLENGE_TTL_MILLIS`]).
//! Внутри него подпись можно предъявить повторно, и это осознанный
//! размен: список использованных подписей означал бы состояние,
//! которое сервер обязан хранить для каждого гостя, то есть мишень
//! для исчерпания памяти. Повтор запроса на чтение собственной
//! очереди ничего атакующему не даёт — он всё равно не расшифрует
//! конверты, а окно в пять минут закрывает перехват «на потом».

use std::sync::Arc;

use axum::extract::{FromRequestParts, Path};
use axum::http::request::Parts;
use uuid::Uuid;

use crate::auth;
use crate::routes::{ApiError, AppState};

/// Домен-разделитель подписи запроса.
const AUTH_DOMAIN: &[u8] = b"GASAPP_AUTH_v2";

/// Заголовок с подписью, hex.
const SIGNATURE_HEADER: &str = "x-gasapp-signature";

/// Заголовок с временем выпуска подписи, миллисекунды.
const ISSUED_AT_HEADER: &str = "x-gasapp-issued-at";

/// Заголовок с SHA-256 тела запроса, hex.
///
/// 🔐 Хеш тела входит в подпись (`GASAPP_AUTH_v2`). В v1 его не было,
/// и тот, кто видел запрос открытым (прокси, завершающий TLS, его
/// журнал), пять минут мог предъявлять подпись с **другим** телом —
/// например, к `PUT` предключей подложить свои. Заголовком он едет,
/// чтобы подпись проверялась до чтения тела: тела тех, кто не доказал,
/// кто он, сервер не буферизует.
const BODY_SHA256_HEADER: &str = "x-gasapp-body-sha256";

/// Предел тела подписанного запроса.
///
/// Тело читается целиком, чтобы сверить хеш, — уже после проверки
/// подписи. Наибольшее подписанное тело — публикация двухсот
/// пост-квантовых предключей, около 2 МБ в hex.
///
/// 🔐 Прежде предел был от вложений — 101 МБ на **любой** подписанный
/// маршрут, хотя ни один из них вложений не принимает (загрузка идёт
/// без подписи). Аккаунт стоит секунды работы, и десяток таких тел
/// через onion-сервис, мимо nginx, занимал гигабайт памяти узла
/// (аудит 2026-10-02, S-3). Значение совпадает с `client_max_body_size`
/// руководства по развёртыванию.
const MAX_SIGNED_BODY_BYTES: usize = 4 * 1024 * 1024;

/// Предел тела загрузки медиа канала: блоб 32 МБ и запас.
///
/// Единственный подписанный маршрут с большим телом. Подпись
/// проверяется **до** чтения тела, и до него же занимается место
/// загрузки (см. [`verify_signed_request`]): память одновременных
/// загрузок ограничена общим с вложениями бюджетом (`upload_permits`).
pub const MAX_CHANNEL_MEDIA_BODY_BYTES: usize = 33 * 1024 * 1024;

/// Предел тела подписанного запроса по его пути.
fn signed_body_limit(method: &axum::http::Method, path: &str) -> usize {
    if method == axum::http::Method::POST
        && path.starts_with("/v1/channels/own/")
        && path.ends_with("/media")
    {
        MAX_CHANNEL_MEDIA_BODY_BYTES
    } else {
        MAX_SIGNED_BODY_BYTES
    }
}

/// Устройство, чья подпись проверена.
///
/// Наличие этого типа в аргументах обработчика означает, что запрос
/// пришёл от владельца устройства. Тип пустой снаружи: единственное,
/// что он несёт, — сам факт проверки и идентификатор.
#[derive(Debug, Clone, Copy)]
pub struct AuthenticatedDevice {
    /// Устройство, подпись которого проверена.
    pub device_id: Uuid,
}

/// Извлекатель отдаёт устройство, подпись которого проверил
/// [`verify_signed_request`].
///
/// 🔐 Сам он ничего не проверяет и без отметки промежуточного слоя
/// отвечает отказом. Так маршрут, на который слой почему-то не надет,
/// закрыт, а не открыт: забытая проверка тела не превращается в запрос,
/// принятый без неё.
///
/// Извлекатель привязан к конкретному состоянию `Arc<AppState>`.
///
/// Обобщение по `S` выглядит аккуратнее, но требует, чтобы состояние
/// умело отдавать `Arc<AppState>` — а это ровно то же самое, только
/// выраженное через границу типа, которую компилятор не может вывести
/// для роутера. Конкретный тип честнее: у сервера одно состояние.
#[axum::async_trait]
impl FromRequestParts<Arc<AppState>> for AuthenticatedDevice {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        _state: &Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<Self>()
            .copied()
            .ok_or(ApiError::Unauthorized)
    }
}

/// Проверяет подпись по заголовкам и возвращает устройство и хеш тела,
/// под которым она сделана.
async fn verify_parts(
    parts: &mut Parts,
    state: &Arc<AppState>,
) -> Result<(AuthenticatedDevice, [u8; 32]), ApiError> {
    // Устройство берётся из пути: подписывающий обязан быть тем,
    // о чьих данных идёт речь. Идентификатор из заголовка позволил
    // бы подписать своим ключом запрос к чужой очереди.
    //
    // Путь бывает трёх форм — `/…/{device}`, `/…/{device}/{второй}`
    // и `/…/{device}/{канал}/…/{блоб}`, — поэтому пробуется одиночный
    // параметр, затем пара, затем тройка. Устройство всегда первое.
    // Брать «первый параметр» вслепую нельзя: порядок в кортеже
    // задаётся маршрутом, и молчаливая опора на него сломалась бы
    // при добавлении маршрута с другим порядком.
    let device_id = if let Ok(Path(id)) = Path::<Uuid>::from_request_parts(parts, state).await {
        id
    } else if let Ok(Path((id, _))) = Path::<(Uuid, Uuid)>::from_request_parts(parts, state).await {
        id
    } else {
        let Path((id, _, _)) = Path::<(Uuid, Uuid, Uuid)>::from_request_parts(parts, state)
            .await
            .map_err(|_| ApiError::Unauthorized)?;

        id
    };

    let signature = header_bytes(parts, SIGNATURE_HEADER)?;
    let issued_at = header_i64(parts, ISSUED_AT_HEADER)?;
    let body_sha256: [u8; 32] = header_bytes(parts, BODY_SHA256_HEADER)?
        .try_into()
        .map_err(|_| ApiError::Unauthorized)?;

    auth::check_freshness(issued_at, crate::routes::now_millis())
        .map_err(|_| ApiError::Unauthorized)?;

    // Публичный ключ берётся из базы, а не из запроса: иначе
    // клиент подсунул бы свой и подписал что угодно.
    let device = gasapp_server_db::repo::device_for_auth(&state.pool, device_id)
        .await
        .map_err(|_| ApiError::Unauthorized)?;
    let restricted = device.restriction.is_some();

    let identity: [u8; 32] = device
        .identity_key
        .try_into()
        .map_err(|_| ApiError::Unauthorized)?;

    // 🔐 Подписан путь вместе со строкой запроса. Прежде параметры после
    // `?` в подпись не входили, и тот, кто видел запрос открытым, пять
    // минут мог предъявлять его с другими параметрами — листать чужую
    // выдачу дальше, чем просил владелец (аудит 2026-10-10, N-2).
    let target = parts
        .uri
        .path_and_query()
        .map_or_else(|| parts.uri.path(), axum::http::uri::PathAndQuery::as_str);

    let message = signed_message(parts.method.as_str(), target, issued_at, &body_sha256);

    auth::verify_challenge_signature(&identity, &message, &signature)
        .map_err(|_| ApiError::Unauthorized)?;

    // 🔐 Замороженному и заблокированному аккаунту (и ботам такого
    // владельца) открыт только вопрос о статусе. Проверка — после
    // подписи: чужой не узнает по ответу, ограничен ли аккаунт.
    if restricted && !is_status_request(parts, device_id) {
        return Err(ApiError::Locked);
    }

    Ok((AuthenticatedDevice { device_id }, body_sha256))
}

/// Вопрос о статусе своего аккаунта — открыт и ограниченному аккаунту.
fn is_status_request(parts: &Parts, device_id: Uuid) -> bool {
    parts.method == axum::http::Method::GET
        && parts.uri.path() == format!("/v1/accounts/{device_id}/status")
}

/// Промежуточный слой подписанных запросов.
///
/// Запрос без подписи проходит как есть: его маршрут либо не требует
/// подписи, либо откажет сам — извлекатель [`AuthenticatedDevice`]
/// без отметки этого слоя не пропускает. Подписанный запрос:
///
/// 1. подпись проверяется **по заголовкам**, до чтения тела;
/// 2. тело читается и сверяется с хешем, под которым сделана подпись;
/// 3. устройство отмечается в запросе, и тело возвращается на место.
///
/// Надевается через `route_layer`: после маршрутизации устройство из
/// пути уже известно.
pub async fn verify_signed_request(
    axum::extract::State(state): axum::extract::State<Arc<AppState>>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse as _;
    use sha2::{Digest as _, Sha256};

    if !request.headers().contains_key(SIGNATURE_HEADER) {
        return next.run(request).await;
    }

    let (mut parts, body) = request.into_parts();

    let (device, body_sha256) = match verify_parts(&mut parts, &state).await {
        Ok(verified) => verified,
        Err(error) => return error.into_response(),
    };

    let limit = signed_body_limit(&parts.method, parts.uri.path());

    // 🔐 Большое тело (медиа канала) — только с местом загрузки, и место
    // занимается до чтения тела. Подпись доказывает лишь то, что это
    // зарегистрированное устройство; владеет ли оно каналом, выяснится
    // позже, в обработчике. Без места любой аккаунт параллельными
    // запросами заставил бы узел держать в памяти десятки тел по 33 МБ.
    // Место держится до конца обработки — блоб всё это время в памяти.
    let _slot = if limit > MAX_SIGNED_BODY_BYTES {
        let permits = crate::routes::upload_permits(&parts.headers, limit);
        match Arc::clone(&state.upload_slots).try_acquire_many_owned(permits) {
            Ok(slot) => Some(slot),
            Err(_) => return ApiError::TooManyRequests.into_response(),
        }
    } else {
        None
    };

    // Срок — на чтение тела: медленная загрузка не держит место вечно.
    let read = tokio::time::timeout(
        crate::routes::UPLOAD_DEADLINE,
        axum::body::to_bytes(body, limit),
    )
    .await;

    let bytes = match read {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(_)) => return ApiError::PayloadTooLarge.into_response(),
        Err(_) => return ApiError::TooManyRequests.into_response(),
    };

    if Sha256::digest(&bytes).as_slice() != body_sha256.as_slice() {
        return ApiError::Unauthorized.into_response();
    }

    parts.extensions.insert(device);

    next.run(axum::extract::Request::from_parts(
        parts,
        axum::body::Body::from(bytes),
    ))
    .await
}

/// Собирает сообщение, которое подписывает клиент.
///
/// Публична, потому что её обязан воспроизвести клиент: расхождение
/// хотя бы в одном байте отвергнет все запросы, и причину такого
/// отказа искать долго.
#[must_use]
pub fn signed_message(method: &str, path: &str, issued_at: i64, body_sha256: &[u8; 32]) -> Vec<u8> {
    let mut message = Vec::with_capacity(
        AUTH_DOMAIN
            .len()
            .saturating_add(method.len())
            .saturating_add(path.len())
            .saturating_add(32 + 64),
    );

    message.extend_from_slice(AUTH_DOMAIN);
    message.push(b'\n');
    message.extend_from_slice(method.as_bytes());
    message.push(b'\n');
    message.extend_from_slice(path.as_bytes());
    message.push(b'\n');
    message.extend_from_slice(issued_at.to_string().as_bytes());
    message.push(b'\n');
    message.extend_from_slice(hex::encode(body_sha256).as_bytes());

    message
}

/// Читает заголовок с hex-значением.
fn header_bytes(parts: &Parts, name: &str) -> Result<Vec<u8>, ApiError> {
    let raw = parts
        .headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .ok_or(ApiError::Unauthorized)?;

    crate::routes::decode_hex(raw).map_err(|_| ApiError::Unauthorized)
}

/// Читает числовой заголовок.
fn header_i64(parts: &Parts, name: &str) -> Result<i64, ApiError> {
    parts
        .headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .and_then(|text| text.parse().ok())
        .ok_or(ApiError::Unauthorized)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Подпись привязана к методу.
    ///
    /// Иначе подпись запроса на чтение очереди годилась бы для замены
    /// предключей — а это подмена личности.
    /// 🔐 Подпись привязана к телу: в v1 его в подписи не было.
    #[test]
    fn message_depends_on_body() {
        assert_ne!(
            signed_message("PUT", "/v1/keys/abc", 1, &[1; 32]),
            signed_message("PUT", "/v1/keys/abc", 1, &[2; 32])
        );
    }

    #[test]
    fn message_depends_on_method() {
        let read = signed_message("GET", "/v1/messages/abc", 1, &[0; 32]);
        let write = signed_message("PUT", "/v1/messages/abc", 1, &[0; 32]);

        assert_ne!(read, write);
    }

    /// Подпись привязана к пути.
    ///
    /// Иначе подпись запроса к своей очереди годилась бы для чужой.
    #[test]
    fn message_depends_on_path() {
        let mine = signed_message("GET", "/v1/messages/mine", 1, &[0; 32]);
        let theirs = signed_message("GET", "/v1/messages/theirs", 1, &[0; 32]);

        assert_ne!(mine, theirs);
    }

    /// Подпись привязана ко времени выпуска.
    #[test]
    fn message_depends_on_time() {
        let first = signed_message("GET", "/v1/messages/abc", 1, &[0; 32]);
        let second = signed_message("GET", "/v1/messages/abc", 2, &[0; 32]);

        assert_ne!(first, second);
    }

    /// Домен-разделитель стоит первым.
    ///
    /// Без него подпись, сделанную в другом контексте — например,
    /// подпись предключа, — можно было бы предъявить здесь.
    #[test]
    fn message_starts_with_domain() {
        let message = signed_message("GET", "/v1/messages/abc", 1, &[0; 32]);

        assert!(message.starts_with(AUTH_DOMAIN));
    }

    /// Разделители не дают склеить поля.
    ///
    /// Без них путь `/a` с методом `bc` и путь `/abc` с пустым методом
    /// давали бы одну и ту же подпись.
    #[test]
    fn fields_cannot_be_confused() {
        let first = signed_message("GET", "/ab", 1, &[0; 32]);
        let second = signed_message("GETA", "/b", 1, &[0; 32]);

        assert_ne!(first, second);
    }
}

// SPDX-License-Identifier: Apache-2.0

//! ⚡ Приём, пока приложение заперто: конверты забираются и ждут входа.
//!
//! # Зачем
//!
//! Забрать очередь подписанным запросом может только открытое приложение:
//! ключ устройства — в базе, запертой PIN. Поэтому сообщения, пришедшие
//! свёрнутому или запертому, ждали на сервере, и после PIN человек смотрел
//! на старый список, пока через Tor не придёт новое. А собеседник видел
//! одну галочку, хотя телефон был в сети.
//!
//! Чтобы **принять** конверт, расшифровывать его не нужно (решение
//! владельца, 2026-12-19). По пушу и на экране PIN приложение забирает
//! очередь по токену уведомлений ([`notify_fetch`]) и складывает шифротекст
//! в каталог-копилку, а сервер отмечает конверты дошедшими до телефона —
//! собеседник видит вторую галочку. После PIN копилка разбирается первой
//! ([`Messenger::receive_spooled`]), без сети: новое — на экране сразу.
//!
//! # 🔐 Что лежит в копилке
//!
//! Запечатанные конверты — ровно то, что лежит на сервере: ни отправителя,
//! ни текста без ключей устройства из них не узнать. Имена файлов — номер
//! по порядку и случайный номер конверта. Разобранное удаляется, а с
//! аккаунтом исчезает и каталог. Подтвердить приём токеном нельзя:
//! конверты удаляются с сервера подписанным запросом после входа, и
//! пропавшая копилка не теряет ничего.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use gasapp_net::api::{EnvelopeResponse, NotifyFetchRequest};
use gasapp_net::client::ApiClient;
use gasapp_types::{GasAppError, Timestamp};

use crate::core_lock::CoreLock;
use crate::messenger::{FfiReceived, ForeignTransport, HttpTransport, Messenger};
use crate::{guard, FfiError};

/// Расширение файла конверта; недописанный зовётся иначе и не читается.
const READY: &str = "env";
/// Расширение недописанного файла.
const PARTIAL: &str = "part";

/// Конвертов в копилке не больше: дальше очередь заберёт вход. Столько же
/// номеров сервер принимает в `except`.
const MAX_SPOOLED: usize = 1000;

/// Байт в копилке не больше.
const MAX_SPOOLED_BYTES: u64 = 64 * 1024 * 1024;

/// Выборок за одно пробуждение: iOS даёт ему секунды.
const MAX_ROUNDS: usize = 8;

/// Конвертов за один приём ядра (предел `Client::process_pushed`).
const CHUNK: usize = 100;

/// Итог выборки по токену.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct FfiSpooled {
    /// Сколько конвертов забрано сейчас.
    pub fetched: u32,
    /// Сколько всего ждёт входа.
    pub waiting: u32,
}

/// Файл конверта в копилке.
struct Entry {
    path: PathBuf,
    order: u64,
    envelope: String,
    size: u64,
}

/// Имя файла: порядок прихода и номер конверта.
fn file_name(order: u64, envelope: &str, extension: &str) -> String {
    format!("{order:020}-{envelope}.{extension}")
}

/// Номер конверта — UUID и ничего больше: он становится именем файла.
fn envelope_id(raw: &str) -> Option<String> {
    uuid::Uuid::parse_str(raw).ok().map(|id| id.to_string())
}

/// Что лежит в копилке, по порядку прихода. Чужие файлы не в счёт;
/// каталога нет — пусто. Содержимое не читается: запертому телефону оно
/// закрыто, а имена — нет.
fn entries(dir: &Path) -> Vec<Entry> {
    let Ok(listing) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut found: Vec<Entry> = listing
        .filter_map(std::result::Result::ok)
        .filter_map(|file| {
            let path = file.path();
            if path.extension()?.to_str()? != READY {
                return None;
            }
            let (order, envelope) = path.file_stem()?.to_str()?.split_once('-')?;
            Some(Entry {
                order: order.parse().ok()?,
                envelope: envelope_id(envelope)?,
                size: file.metadata().map_or(0, |meta| meta.len()),
                path,
            })
        })
        .collect();
    found.sort_by(|a, b| (a.order, &a.envelope).cmp(&(b.order, &b.envelope)));
    found
}

/// Кладёт конверт: сначала недописанный файл, потом имя. Оборванная
/// запись (iOS усыпила приложение) не остаётся половиной конверта.
fn store(dir: &Path, order: u64, envelope: &EnvelopeResponse) -> std::io::Result<u64> {
    let id = envelope_id(&envelope.envelope_id)
        .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidData))?;
    let body = serde_json::to_vec(envelope)?;
    let partial = dir.join(file_name(order, &id, PARTIAL));
    std::fs::write(&partial, &body)?;
    std::fs::rename(&partial, dir.join(file_name(order, &id, READY)))?;
    Ok(u64::try_from(body.len()).unwrap_or(u64::MAX))
}

/// Забирает конверты очереди по токену уведомлений и складывает их в
/// каталог `spool_dir` — без базы и без PIN. Сетевой вызов.
///
/// Уже лежащие второй раз не едут. Каталог создаёт платформа — с защитой,
/// при которой запертый телефон может в него писать
/// (`NSFileProtectionCompleteUnlessOpen`).
///
/// # Errors
///
/// * [`FfiError::InvalidArgument`] — токен не той длины;
/// * [`FfiError::Core`] — сервер недоступен, токена не знает либо
///   выборку ещё не умеет.
#[uniffi::export]
pub fn notify_fetch(
    transport: Arc<dyn HttpTransport>,
    device_id: String,
    token: Vec<u8>,
    spool_dir: String,
) -> Result<FfiSpooled, FfiError> {
    if token.len() != gasapp_core::client::NOTIFY_TOKEN_LEN {
        return Err(FfiError::InvalidArgument);
    }
    let api = ApiClient::new(ForeignTransport::new(
        transport,
        Arc::new(CoreLock::default()),
    ));
    let token = hex(&token);
    let dir = PathBuf::from(spool_dir);
    let mut held = entries(&dir);
    let mut bytes = held
        .iter()
        .fold(0u64, |sum, entry| sum.saturating_add(entry.size));
    let mut order = held.last().map_or(0, |entry| entry.order);
    let mut known: Vec<String> = held.drain(..).map(|entry| entry.envelope).collect();
    let mut fetched = 0u32;
    for _ in 0..MAX_ROUNDS {
        if known.len() >= MAX_SPOOLED || bytes >= MAX_SPOOLED_BYTES {
            break;
        }
        let answer = crate::perf::time("receive spool fetch", || {
            guard(|| {
                api.notify_fetch(&NotifyFetchRequest {
                    device_id: device_id.clone(),
                    token: token.clone(),
                    except: known.clone(),
                })
            })
        });
        let answer = match answer {
            Ok(answer) => answer,
            // Забранное прежними кругами уже лежит — это не сбой.
            Err(_) if fetched > 0 => break,
            Err(error) => return Err(error),
        };
        let mut fresh = 0usize;
        for envelope in &answer.envelopes {
            let Some(id) = envelope_id(&envelope.envelope_id) else {
                continue;
            };
            if known.contains(&id) || known.len() >= MAX_SPOOLED {
                continue;
            }
            order = order.saturating_add(1);
            match store(&dir, order, envelope) {
                Ok(size) => bytes = bytes.saturating_add(size),
                // Место кончилось либо каталог закрыт: конверты остаются на
                // сервере, их заберёт вход.
                Err(_) => return Err(FfiError::Core(GasAppError::Storage)),
            }
            known.push(id);
            fresh = fresh.saturating_add(1);
            fetched = fetched.saturating_add(1);
        }
        if !answer.more || fresh == 0 {
            break;
        }
    }
    Ok(FfiSpooled {
        fetched,
        waiting: u32::try_from(known.len()).unwrap_or(u32::MAX),
    })
}

/// Сколько конвертов ждёт входа в копилке. Без сети и базы.
#[uniffi::export]
#[must_use]
pub fn spooled_count(spool_dir: String) -> u32 {
    u32::try_from(entries(Path::new(&spool_dir)).len()).unwrap_or(u32::MAX)
}

#[uniffi::export]
impl Messenger {
    /// Разбирает копилку: расшифровка и сохранение того, что забрано,
    /// пока приложение было заперто. Без сети; подтверждения серверу и
    /// квитанции — следом, как после обычного приёма
    /// ([`Messenger::flush_acknowledgements`]).
    ///
    /// Файл удаляется, когда его конверт сохранён в базе. Негодный файл
    /// удаляется тоже: сам конверт цел на сервере и придёт обычной
    /// очередью.
    ///
    /// # Errors
    ///
    /// [`FfiError::Core`] — сбой базы; неразобранное остаётся в копилке.
    pub fn receive_spooled(
        &self,
        device_id: String,
        spool_dir: String,
        now_millis: i64,
    ) -> Result<FfiReceived, FfiError> {
        let mut total = FfiReceived {
            accepted: 0,
            envelopes: 0,
        };
        let waiting = entries(Path::new(&spool_dir));
        for chunk in waiting.chunks(CHUNK) {
            let envelopes: Vec<EnvelopeResponse> = chunk
                .iter()
                .filter_map(|entry| {
                    let body = std::fs::read(&entry.path).ok()?;
                    serde_json::from_slice::<EnvelopeResponse>(&body)
                        .ok()
                        .filter(|envelope| {
                            envelope_id(&envelope.envelope_id).as_deref() == Some(&entry.envelope)
                        })
                })
                .collect();
            let count = envelopes.len();
            if count > 0 {
                // Как обычный приём: раньше фоновой работы.
                let client = self.client_for_send()?;
                let accepted = crate::perf::time("receive spool process", || {
                    guard(|| {
                        client.process_incoming(
                            &device_id,
                            envelopes,
                            Timestamp::from_millis(now_millis),
                        )
                    })
                })?;
                total.accepted = total
                    .accepted
                    .saturating_add(u32::try_from(accepted).unwrap_or(u32::MAX));
                total.envelopes = total
                    .envelopes
                    .saturating_add(u32::try_from(count).unwrap_or(u32::MAX));
            }
            for entry in chunk {
                let _ = std::fs::remove_file(&entry.path);
            }
        }
        Ok(total)
    }
}

/// Байты строкой hex.
fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(
        String::with_capacity(bytes.len().saturating_mul(2)),
        |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::messenger::{FfiHeader, FfiHttpResponse, FfiTransportError};
    use std::sync::Mutex;

    /// Узел с очередью: отдаёт до двух конвертов за раз, кроме `except`.
    struct Queue {
        envelopes: Vec<(String, String)>,
        asked: Mutex<Vec<serde_json::Value>>,
        offline_after: usize,
    }

    impl HttpTransport for Queue {
        fn execute(
            &self,
            method: String,
            path: String,
            body: Option<String>,
            _binary_body: Option<Vec<u8>>,
            headers: Vec<FfiHeader>,
            anonymous: bool,
            group: u32,
        ) -> Result<FfiHttpResponse, FfiTransportError> {
            assert_eq!(
                (method.as_str(), path.as_str()),
                ("POST", "/v1/notify/fetch")
            );
            assert!(
                !anonymous && group == 0,
                "выборка идёт общей цепочкой, которую построил пуш"
            );
            assert!(headers.iter().any(|h| h.name == "x-gasapp-protocol"));
            let mut asked = self.asked.lock().unwrap();
            if asked.len() >= self.offline_after {
                return Err(FfiTransportError::Network);
            }
            let request: serde_json::Value = serde_json::from_str(&body.unwrap()).unwrap();
            let except: Vec<String> = serde_json::from_value(request["except"].clone()).unwrap();
            asked.push(request);
            let left: Vec<_> = self
                .envelopes
                .iter()
                .filter(|(id, _)| !except.contains(id))
                .collect();
            let page: Vec<_> = left
                .iter()
                .take(2)
                .map(|(id, text)| {
                    serde_json::json!({
                        "envelope_id": id, "ciphertext": text, "queued_at_bucketed": 7
                    })
                })
                .collect();
            Ok(FfiHttpResponse {
                status: 200,
                body: serde_json::json!({
                    "envelopes": page, "more": left.len() > 2, "ack": false
                })
                .to_string(),
                binary_body: Vec::new(),
            })
        }
    }

    fn id(n: u128) -> String {
        uuid::Uuid::from_u128(n).to_string()
    }

    fn queue(count: u128, offline_after: usize) -> Arc<Queue> {
        Arc::new(Queue {
            // Номера убывают: порядок держит копилка, а не номер конверта.
            envelopes: (0..count)
                .map(|n| (id(100 - n), format!("{n:02x}")))
                .collect(),
            asked: Mutex::new(Vec::new()),
            offline_after,
        })
    }

    fn fetch(queue: &Arc<Queue>, dir: &Path) -> Result<FfiSpooled, FfiError> {
        notify_fetch(
            Arc::clone(queue) as Arc<dyn HttpTransport>,
            id(1),
            vec![7; 32],
            dir.to_string_lossy().into_owned(),
        )
    }

    #[test]
    fn the_queue_is_taken_in_order_and_only_once() {
        let dir = tempfile::tempdir().unwrap();
        let server = queue(5, usize::MAX);
        let first = fetch(&server, dir.path()).unwrap();
        assert_eq!((first.fetched, first.waiting), (5, 5));
        let texts: Vec<String> = entries(dir.path())
            .iter()
            .map(|entry| {
                serde_json::from_slice::<EnvelopeResponse>(&std::fs::read(&entry.path).unwrap())
                    .unwrap()
                    .ciphertext
            })
            .collect();
        assert_eq!(texts, ["00", "01", "02", "03", "04"]);

        // Второй пуш: лежащее не едет снова.
        let again = fetch(&server, dir.path()).unwrap();
        assert_eq!((again.fetched, again.waiting), (0, 5));
        let asked = server.asked.lock().unwrap();
        assert_eq!(asked.last().unwrap()["except"].as_array().unwrap().len(), 5);
        assert_eq!(asked[0]["token"], "07".repeat(32));
        assert_eq!(spooled_count(dir.path().to_string_lossy().into_owned()), 5);
    }

    #[test]
    fn a_break_midway_keeps_what_has_arrived() {
        let dir = tempfile::tempdir().unwrap();
        let taken = fetch(&queue(5, 1), dir.path()).unwrap();
        assert_eq!((taken.fetched, taken.waiting), (2, 2));
        assert!(fetch(&queue(5, 0), dir.path()).is_err(), "сети нет вовсе");
        assert_eq!(entries(dir.path()).len(), 2);
    }

    /// 🔐 Имя файла приходит от сервера: не UUID — не файл. Чужое и
    /// недописанное в копилке не читается.
    #[test]
    fn only_well_named_files_count() {
        let dir = tempfile::tempdir().unwrap();
        let evil = Arc::new(Queue {
            envelopes: vec![("../../gasapp".to_owned(), "00".to_owned())],
            asked: Mutex::new(Vec::new()),
            offline_after: usize::MAX,
        });
        assert_eq!(fetch(&evil, dir.path()).unwrap().fetched, 0);
        std::fs::write(dir.path().join("note.txt"), b"x").unwrap();
        std::fs::write(dir.path().join(file_name(1, &id(3), PARTIAL)), b"{").unwrap();
        std::fs::write(dir.path().join("7-nonsense.env"), b"{}").unwrap();
        assert!(entries(dir.path()).is_empty());
        assert!(entries(&dir.path().join("missing")).is_empty());

        assert!(matches!(
            notify_fetch(
                evil as Arc<dyn HttpTransport>,
                id(1),
                vec![7; 5],
                String::new()
            ),
            Err(FfiError::InvalidArgument)
        ));
    }
}

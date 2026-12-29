// SPDX-License-Identifier: Apache-2.0

//! Копилка: конверты, забранные без ключей, ждут входа по PIN.
//!
//! Кладут в неё двое: запертое приложение (`gasapp-ffi`, `spool.rs`) и
//! расширение уведомлений iOS (`gasapp-notify`), которое работает, когда
//! приложение смахнуто. Разбирает одно приложение, после PIN.
//!
//! # 🔐 Что лежит в копилке
//!
//! Запечатанные конверты — ровно то, что лежит на сервере: ни отправителя,
//! ни текста без ключей устройства из них не узнать. Имена файлов — номер
//! по порядку и случайный номер конверта. Подтвердить приём токеном нельзя:
//! конверты удаляются с сервера подписанным запросом после входа, и
//! пропавшая копилка не теряет ничего.
//!
//! # Двое сразу
//!
//! Пуш может разбудить и приложение, и расширение. Замка между ними нет
//! нарочно: iOS снимает процесс, уснувший с замком на общем файле. Поэтому
//! лежащее сверяется перед каждой записью, а если оба успели положить один
//! конверт, ядро примет его один раз (`envelope_processed`).

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use gasapp_net::api::{EnvelopeResponse, NotifyFetchRequest, NotifyFetchResponse};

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

/// Файл конверта в копилке.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Где лежит.
    pub path: PathBuf,
    /// Номер конверта.
    pub envelope: String,
    order: u64,
    size: u64,
}

impl Entry {
    /// Читает конверт. `None` — файл негоден либо в нём другой конверт.
    #[must_use]
    pub fn read(&self) -> Option<EnvelopeResponse> {
        let body = std::fs::read(&self.path).ok()?;
        serde_json::from_slice::<EnvelopeResponse>(&body)
            .ok()
            .filter(|envelope| {
                envelope_id(&envelope.envelope_id).as_deref() == Some(&self.envelope)
            })
    }
}

/// Итог выборки.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Taken {
    /// Сколько конвертов забрано сейчас.
    pub fetched: u32,
    /// Сколько всего ждёт входа.
    pub waiting: u32,
}

/// Почему выборка не удалась.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stop<E> {
    /// Сервер недоступен или отказал.
    Asked(E),
    /// Место кончилось либо каталог закрыт: конверты остаются на сервере.
    Disk,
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
#[must_use]
pub fn entries(dir: &Path) -> Vec<Entry> {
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
/// запись (iOS усыпила процесс) не остаётся половиной конверта.
fn store(dir: &Path, order: u64, envelope: &EnvelopeResponse) -> std::io::Result<u64> {
    let id = envelope_id(&envelope.envelope_id)
        .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidData))?;
    let body = serde_json::to_vec(envelope)?;
    let partial = dir.join(file_name(order, &id, PARTIAL));
    std::fs::write(&partial, &body)?;
    std::fs::rename(&partial, dir.join(file_name(order, &id, READY)))?;
    Ok(u64::try_from(body.len()).unwrap_or(u64::MAX))
}

/// Забирает очередь устройства по токену уведомлений (`token` — hex) и
/// складывает её в `dir`. Уже лежащее второй раз не едет.
///
/// `ask` — один запрос `POST /v1/notify/fetch`; дорогу к серверу выбирает
/// вызывающий. Каталог создаёт платформа — с защитой, при которой запертый
/// телефон может в него писать (`NSFileProtectionCompleteUnlessOpen`).
///
/// # Errors
///
/// [`Stop`]; забранное прежними кругами остаётся в копилке, и тогда сбой
/// сети — не ошибка.
pub fn fetch<E>(
    dir: &Path,
    device_id: &str,
    token: &str,
    mut ask: impl FnMut(&NotifyFetchRequest) -> Result<NotifyFetchResponse, E>,
) -> Result<Taken, Stop<E>> {
    let mut fetched = 0u32;
    for _ in 0..MAX_ROUNDS {
        let held = entries(dir);
        if is_full(&held) {
            break;
        }
        let request = NotifyFetchRequest {
            device_id: device_id.to_owned(),
            token: token.to_owned(),
            except: held.into_iter().map(|entry| entry.envelope).collect(),
        };
        let answer = match ask(&request) {
            Ok(answer) => answer,
            Err(_) if fetched > 0 => break,
            Err(error) => return Err(Stop::Asked(error)),
        };
        // Пока ждали ответа, положить мог и второй процесс.
        let held = entries(dir);
        let mut order = held.last().map_or(0, |entry| entry.order);
        let mut bytes = total(&held);
        let mut known: HashSet<String> = held.into_iter().map(|entry| entry.envelope).collect();
        let mut fresh = false;
        for envelope in &answer.envelopes {
            let Some(id) = envelope_id(&envelope.envelope_id) else {
                continue;
            };
            if known.len() >= MAX_SPOOLED || bytes >= MAX_SPOOLED_BYTES || !known.insert(id) {
                continue;
            }
            order = order.saturating_add(1);
            let size = store(dir, order, envelope).map_err(|_| Stop::Disk)?;
            bytes = bytes.saturating_add(size);
            fresh = true;
            fetched = fetched.saturating_add(1);
        }
        if !answer.more || !fresh {
            break;
        }
    }
    Ok(Taken {
        fetched,
        waiting: count(dir),
    })
}

/// Сколько конвертов ждёт входа.
#[must_use]
pub fn count(dir: &Path) -> u32 {
    u32::try_from(entries(dir).len()).unwrap_or(u32::MAX)
}

fn total(held: &[Entry]) -> u64 {
    held.iter()
        .fold(0u64, |sum, entry| sum.saturating_add(entry.size))
}

fn is_full(held: &[Entry]) -> bool {
    held.len() >= MAX_SPOOLED || total(held) >= MAX_SPOOLED_BYTES
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u128) -> String {
        uuid::Uuid::from_u128(n).to_string()
    }

    fn envelope(n: u128) -> EnvelopeResponse {
        EnvelopeResponse {
            envelope_id: id(n),
            ciphertext: format!("{n:02x}"),
            queued_at_bucketed: 7,
        }
    }

    /// Узел: отдаёт до двух конвертов за раз, кроме `except`.
    fn page(queue: &[u128], request: &NotifyFetchRequest) -> NotifyFetchResponse {
        let left: Vec<u128> = queue
            .iter()
            .copied()
            .filter(|n| !request.except.contains(&id(*n)))
            .collect();
        NotifyFetchResponse {
            envelopes: left.iter().take(2).map(|n| envelope(*n)).collect(),
            more: left.len() > 2,
        }
    }

    #[test]
    fn the_queue_is_taken_in_order_and_read_back() {
        let dir = tempfile::tempdir().unwrap();
        let queue = [9, 8, 7, 6, 5];
        let taken = fetch(dir.path(), &id(1), "07", |request| {
            Ok::<_, ()>(page(&queue, request))
        })
        .unwrap();
        assert_eq!((taken.fetched, taken.waiting), (5, 5));
        let texts: Vec<String> = entries(dir.path())
            .iter()
            .map(|entry| entry.read().unwrap().ciphertext)
            .collect();
        assert_eq!(texts, ["09", "08", "07", "06", "05"]);
        assert_eq!(count(dir.path()), 5);
    }

    /// Приложение и расширение проснулись от одного пуша: пока один ждал
    /// ответа, второй уже положил тот же конверт.
    #[test]
    fn two_at_once_keep_one_copy() {
        let dir = tempfile::tempdir().unwrap();
        let taken = fetch(dir.path(), &id(1), "07", |_| {
            store(dir.path(), 1, &envelope(5)).unwrap();
            Ok::<_, ()>(NotifyFetchResponse {
                envelopes: vec![envelope(5), envelope(6)],
                more: false,
            })
        })
        .unwrap();
        assert_eq!((taken.fetched, taken.waiting), (1, 2));
        let held: Vec<String> = entries(dir.path())
            .into_iter()
            .map(|entry| entry.envelope)
            .collect();
        assert_eq!(held, [id(5), id(6)], "порядок прихода сохранён");
    }

    #[test]
    fn a_closed_directory_is_an_error_and_not_a_loss() {
        let dir = tempfile::tempdir().unwrap();
        let gone = dir.path().join("missing");
        let got = fetch(&gone, &id(1), "07", |request| {
            Ok::<_, ()>(page(&[1], request))
        });
        assert_eq!(got, Err(Stop::Disk));
        let got = fetch(dir.path(), &id(1), "07", |_| Err("нет сети"));
        assert_eq!(got, Err(Stop::Asked("нет сети")));
    }

    #[test]
    fn a_swapped_file_is_not_read() {
        let dir = tempfile::tempdir().unwrap();
        let body = serde_json::to_vec(&envelope(2)).unwrap();
        std::fs::write(dir.path().join(file_name(1, &id(1), READY)), body).unwrap();
        std::fs::write(dir.path().join(file_name(2, &id(3), PARTIAL)), b"{").unwrap();
        std::fs::write(dir.path().join("7-nonsense.env"), b"{}").unwrap();
        let held = entries(dir.path());
        assert_eq!(held.len(), 1);
        assert!(held[0].read().is_none(), "в файле другой конверт");
    }
}

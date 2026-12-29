// SPDX-License-Identifier: Apache-2.0

//! Выдержка из каталога Tor — для расширения уведомлений iOS (`small.rs`).
//!
//! # Зачем
//!
//! Смахнутое приложение iOS не запускает, и ответить серверу «сообщение на
//! телефоне» может только расширение уведомлений. Памяти ему дано около
//! 24 МБ, а полный каталог Tor — это девять тысяч узлов: их одних хватило бы,
//! чтобы iOS его сняла. Поэтому приложение, пока оно открыто, заранее
//! выбирает несколько десятков узлов и кладёт их рядом; расширение строит
//! цепочки только из них.
//!
//! # 🔐 Что это меняет для анонимности
//!
//! * Узлы выбраны так же, как их выбрал бы сам Tor: случайно, с весом по
//!   пропускной способности. Выбор просто сделан раньше. Внутри выдержки
//!   веса равны — иначе вес сработал бы дважды.
//! * Охранные узлы — те же, что у приложения: второго набора, а с ним и
//!   лишнего шанса попасть на чужой узел, не появляется.
//! * Выдержка своя у каждого телефона и никуда не уходит. Ни адресов
//!   собеседников, ни имени в ней нет: только публичные узлы Tor.
//! * Узлы одной семьи и одной подсети в выдержку вместе не попадают.

use std::collections::HashSet;
use std::time::UNIX_EPOCH;

use serde_json::{json, Value};
use tor_hscrypto::pk::{HsId, HsIdKey};
use tor_linkspec::{CircTarget as _, HasAddrs as _, HasRelayIds as _};
use tor_llcrypto::pk::ed25519::Ed25519Identity;
use tor_netdir::{NetDir, Relay, SubnetConfig, WeightRole};

/// Версия вида выдержки: чужую расширение не читает.
pub(crate) const VERSION: u64 = 1;

/// Средних узлов в выдержке. На один ответ их нужно четыре-пять; запас — на
/// узлы, что успеют выключиться, и на медленные постройки.
const MIDDLES: usize = 48;

/// Охранных узлов в выдержке — не больше: первые в списке приложения и есть
/// те, которыми оно ходит.
const GUARDS: usize = 20;

/// Имена охранных узлов из состояния Arti (`guards.json`), по порядку.
fn guard_ids(state: &Value) -> Vec<Ed25519Identity> {
    state
        .pointer("/default/guards")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        // Отключённый Arti узел и здесь не нужен.
        .filter(|guard| guard.get("disabled").is_none_or(Value::is_null))
        .filter_map(|guard| guard.pointer("/id/ed25519")?.as_str())
        .filter_map(Ed25519Identity::from_base64)
        .take(GUARDS)
        .collect()
}

/// Узел — то, без чего до него не достроить цепочку.
fn describe(relay: &Relay<'_>, guard: bool, hsdir: bool) -> Option<Value> {
    let addresses: Vec<String> = relay.addrs().map(|addr| addr.to_string()).collect();
    if addresses.is_empty() {
        return None;
    }
    Some(json!({
        "e": relay.ed_identity()?.to_string(),
        "r": crate::hex(relay.rsa_identity()?.as_bytes()),
        "n": crate::hex(relay.ntor_onion_key().as_bytes()),
        "a": addresses,
        "p": relay.protovers().to_string(),
        "g": guard,
        "h": hsdir,
    }))
}

/// Где лежит дескриптор сервера в текущие сутки Tor.
pub(crate) fn hsdirs<'a>(netdir: &'a NetDir, onion: &str) -> Vec<Relay<'a>> {
    let period = netdir.hs_time_period();
    onion
        .parse::<HsId>()
        .ok()
        .and_then(|id| HsIdKey::try_from(id).ok())
        .and_then(|key| key.compute_blinded_key(period).ok())
        .and_then(|(blind, _)| {
            netdir
                .hs_dirs_download(blind.id(), period, &mut rand::rng())
                .ok()
        })
        .unwrap_or_default()
}

/// Собирает выдержку. `guards` — содержимое `guards.json` работающего Tor,
/// `descriptors` — сохранённые дескрипторы сервера (имя и текст),
/// `hsdirs` — узлы, где лежит нынешний. `bridged` — вход через мосты: они и
/// есть охранные узлы, и в каталоге их нет.
///
/// `None` — каталог ещё неполон либо охранные узлы не выбраны.
pub(crate) fn excerpt(
    netdir: &NetDir,
    guards: &str,
    descriptors: &[(String, String)],
    hsdirs: &[Relay<'_>],
    bridged: bool,
) -> Option<String> {
    let state: Value = serde_json::from_str(guards).ok()?;
    let guards: Vec<Relay<'_>> = guard_ids(&state)
        .iter()
        .filter_map(|id| netdir.by_id(id))
        .collect();
    if guards.is_empty() && !bridged {
        return None;
    }

    let mut taken: HashSet<Ed25519Identity> = HashSet::new();
    let mut relays = Vec::new();
    for guard in &guards {
        if taken.insert(*guard.id()) {
            relays.extend(describe(guard, true, false));
        }
    }
    for hsdir in hsdirs {
        if taken.insert(*hsdir.id()) {
            relays.extend(describe(hsdir, false, true));
        }
    }

    let subnets = SubnetConfig::default();
    let families = netdir.params().into();
    let related = |one: &Relay<'_>, other: &Relay<'_>| {
        let one = one.low_level_details();
        one.in_same_subnet(other, &subnets) || one.in_same_family(other, families)
    };
    let mut middles: Vec<Relay<'_>> = Vec::with_capacity(MIDDLES);
    // С запасом: родственные отсеются.
    let candidates = netdir.pick_n_relays(
        &mut rand::rng(),
        MIDDLES.saturating_mul(3),
        WeightRole::Middle,
        |relay| {
            let details = relay.low_level_details();
            details.is_flagged_fast()
                && details.is_flagged_stable()
                && details.is_hs_rend_point()
                && !taken.contains(relay.id())
        },
    );
    for candidate in candidates {
        if middles.len() >= MIDDLES {
            break;
        }
        if guards
            .iter()
            .chain(&middles)
            .any(|other| related(&candidate, other))
        {
            continue;
        }
        relays.extend(describe(&candidate, false, false));
        middles.push(candidate);
    }
    if middles.len() < MIDDLES.checked_div(2)? {
        return None;
    }

    let seconds = |time: std::time::SystemTime| {
        time.duration_since(UNIX_EPOCH)
            .map(|since| since.as_secs())
            .ok()
    };
    let lifetime = netdir.lifetime();
    Some(
        json!({
            "v": VERSION,
            "after": seconds(lifetime.valid_after())?,
            "fresh": seconds(lifetime.fresh_until())?,
            "until": seconds(lifetime.valid_until())?,
            "relays": relays,
            "guards": state,
            "descriptors": descriptors
                .iter()
                .map(|(name, text)| json!({ "name": name, "text": text }))
                .collect::<Vec<_>>(),
        })
        .to_string(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guards_are_read_in_order_and_disabled_ones_are_skipped() {
        let one = Ed25519Identity::from([1; 32]);
        let two = Ed25519Identity::from([2; 32]);
        let three = Ed25519Identity::from([3; 32]);
        let guard = |id: &Ed25519Identity, disabled: Value| json!({ "id": { "ed25519": id.to_string() }, "disabled": disabled });
        let state = json!({ "default": { "guards": [
            guard(&two, Value::Null),
            guard(&three, json!("TooManyIndeterminateFailures")),
            guard(&one, Value::Null),
        ] } });
        assert_eq!(guard_ids(&state), vec![two, one]);
        assert!(guard_ids(&json!({})).is_empty());
    }
}

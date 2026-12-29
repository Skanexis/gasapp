// SPDX-License-Identifier: Apache-2.0

//! Дескрипторы onion-сервисов — между запусками приложения.
//!
//! Чтобы дойти до onion-сервиса, клиент сначала скачивает его дескриптор: где
//! сейчас точки знакомства. Это отдельная цепочка и запрос — секунда на каждом
//! холодном старте, а iOS выгружает приложение по много раз в день. Дескриптор
//! же действует около двух суток.
//!
//! 🔐 Он публичен, подписан ключом сервиса, и прочитанный с диска проверяется
//! так же, как скачанный (`vendor/tor-hsclient`): подменить его нельзя,
//! устаревший не подойдёт и скачается заново. Лежит в кеше Tor рядом с
//! каталогом сети; о том, чем занят человек, ничего не говорит — адрес сервера
//! вшит в приложение.

use std::path::PathBuf;

/// Больше дескриптор не бывает (`HSV3MaxDescriptorSize` — 50 000 байт).
const MAX_BYTES: u64 = 64 * 1024;

/// Каталог с дескрипторами.
pub(crate) struct Descriptors {
    dir: PathBuf,
}

impl Descriptors {
    pub(crate) const fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    /// Все сохранённые: имя и текст. Для выдержки (`excerpt.rs`).
    pub(crate) fn all(&self) -> Vec<(String, String)> {
        let Ok(listing) = std::fs::read_dir(&self.dir) else {
            return Vec::new();
        };
        listing
            .filter_map(Result::ok)
            .filter_map(|file| {
                let name = file.file_name();
                let name = name.to_str()?.strip_prefix("hsdesc-")?;
                let text = tor_hsclient::DescStore::load(self, name)?;
                Some((name.to_owned(), text))
            })
            .collect()
    }

    fn path(&self, name: &str) -> Option<PathBuf> {
        // Имя даёт Arti (шестнадцатеричное), но путь из чужих символов не
        // собирается.
        name.bytes()
            .all(|byte| byte.is_ascii_hexdigit())
            .then(|| self.dir.join(format!("hsdesc-{name}")))
    }
}

impl tor_hsclient::DescStore for Descriptors {
    fn load(&self, name: &str) -> Option<String> {
        let path = self.path(name)?;
        if std::fs::metadata(&path).ok()?.len() > MAX_BYTES {
            return None;
        }
        std::fs::read_to_string(path).ok()
    }

    fn save(&self, name: &str, text: &str) {
        let Some(path) = self.path(name) else {
            return;
        };
        // Через временный: оборванная запись не оставит половины.
        let draft = path.with_extension("new");
        let written = std::fs::create_dir_all(&self.dir)
            .and_then(|()| std::fs::write(&draft, text))
            .and_then(|()| std::fs::rename(&draft, &path));
        if written.is_err() {
            tracing::debug!("tor: descriptor was not saved");
        }
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use tor_hsclient::DescStore as _;

    use super::*;

    #[test]
    fn a_descriptor_survives_a_restart() {
        let dir = tempfile::tempdir().expect("каталог");
        let cache = dir.path().join("cache");
        let store = Descriptors::new(cache.clone());
        assert_eq!(store.load("0a1b"), None);
        store.save("0a1b", "hs-descriptor 3\n");
        store.save("0a1b", "hs-descriptor 3 новее\n");
        let again = Descriptors::new(cache);
        assert_eq!(
            again.load("0a1b").as_deref(),
            Some("hs-descriptor 3 новее\n")
        );
        assert_eq!(again.load("ffff"), None, "у каждого сервиса — свой");
    }

    #[test]
    fn strange_names_and_oversized_files_are_refused() {
        let dir = tempfile::tempdir().expect("каталог");
        let store = Descriptors::new(dir.path().to_path_buf());
        store.save("../../etc", "x");
        assert_eq!(store.load("../../etc"), None);
        assert_eq!(std::fs::read_dir(dir.path()).expect("список").count(), 0);

        let long = "a".repeat(usize::try_from(MAX_BYTES).expect("предел") + 1);
        store.save("aa", &long);
        assert_eq!(store.load("aa"), None);
    }
}

// SPDX-License-Identifier: Apache-2.0

import Foundation

/// Черновики переписок: недописанный текст ждёт в чате, пока человек
/// отвечал в другом, и виден в списке чатов («Черновик: …»).
///
/// 🔐 Только в памяти процесса и стираются при запирании
/// (`CoreStore.close`): недописанное — тоже переписка, и на диске вне
/// зашифрованной базы ему не место.
enum ChatDrafts {
    private static let lock = NSLock()
    private static var texts: [String: String] = [:]

    /// Черновик чата; пусто — нет.
    static func get(_ key: String) -> String {
        lock.lock(); defer { lock.unlock() }
        return texts[key] ?? ""
    }

    /// Запоминает черновик; пустой (или из пробелов) — стирает.
    ///
    /// 🔐 Запертому — ничего: экран чата исчезает уже после запирания, и
    /// его `onDisappear` вернул бы недописанное в память запертого
    /// приложения. Проверка — и после записи: `CoreStore.close` сначала
    /// забывает мессенджер, потом стирает черновики, так что запирание,
    /// проскочившее между ними, сотрёт и этот.
    static func put(_ key: String, _ text: String) {
        guard !key.isEmpty else { return }
        let blank = text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        guard !blank, CoreStore.shared.isUnlocked else {
            remove(key)
            return
        }
        lock.lock()
        texts[key] = text
        lock.unlock()
        if !CoreStore.shared.isUnlocked { remove(key) }
    }

    private static func remove(_ key: String) {
        lock.lock(); defer { lock.unlock() }
        texts[key] = nil
    }

    /// Стирает все черновики: хранилище заперто.
    static func clear() {
        lock.lock(); defer { lock.unlock() }
        texts.removeAll()
    }
}

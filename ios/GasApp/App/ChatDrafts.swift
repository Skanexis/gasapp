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
    static func put(_ key: String, _ text: String) {
        guard !key.isEmpty else { return }
        lock.lock(); defer { lock.unlock() }
        if text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            texts[key] = nil
        } else {
            texts[key] = text
        }
    }

    /// Стирает все черновики: хранилище заперто.
    static func clear() {
        lock.lock(); defer { lock.unlock() }
        texts.removeAll()
    }
}

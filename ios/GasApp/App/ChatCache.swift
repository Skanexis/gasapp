// SPDX-License-Identifier: Apache-2.0

import Foundation

/// Последний показанный вид переписок — в памяти.
///
/// Экран чата открывается с того, что было на нём в прошлый раз, и лишь
/// потом сверяется с базой. Прежде он каждый раз начинал с пустого
/// списка: вышел на пару секунд, вернулся — сообщений нет, потом они
/// «появляются».
///
/// 🔐 Тот же открытый текст, что и на экране открытого чата: живёт, пока
/// приложение не заперто ([AppModel.lock] очищает), и только для
/// нескольких последних чатов.
@MainActor
final class ChatCache {
    static let shared = ChatCache()

    struct Entry: Sendable {
        var rows: [MessageRow]
        var pinnedId: String?
        var mode: SendMode
        var blocked: Bool
        var chatId: String
    }

    /// Сколько чатов помнить.
    private static let limit = 8

    private var entries: [String: Entry] = [:]
    /// От давних к свежим: что вытеснять.
    private var order: [String] = []

    private init() {}

    /// Ключ: чат, а пока его нет (первое сообщение) — имя собеседника.
    static func key(chatId: String, peer: String) -> String {
        chatId.isEmpty ? "@" + peer : chatId
    }

    func entry(chatId: String, peer: String) -> Entry? {
        if !chatId.isEmpty, let found = entries[chatId] { return found }
        return entries["@" + peer]
    }

    func store(_ entry: Entry, peer: String) {
        let key = Self.key(chatId: entry.chatId, peer: peer)
        entries[key] = entry
        order.removeAll { $0 == key }
        order.append(key)
        // Чат нашёлся — запись по имени больше не нужна.
        if !entry.chatId.isEmpty, entries.removeValue(forKey: "@" + peer) != nil {
            order.removeAll { $0 == "@" + peer }
        }
        while order.count > Self.limit {
            entries.removeValue(forKey: order.removeFirst())
        }
    }

    /// 🔐 Забыть всё: приложение заперто или аккаунт стёрт.
    func clear() {
        entries.removeAll()
        order.removeAll()
    }
}

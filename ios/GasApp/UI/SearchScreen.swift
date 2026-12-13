// SPDX-License-Identifier: Apache-2.0

import SwiftUI

/// Поиск по переписке — аналог `SearchActivity`.
///
/// 🔐 Ищет ядро в локальной зашифрованной базе: запрос не уходит
/// на сервер и не сохраняется.
///
/// Ищется по мере набора (пауза 0,25 с после последней буквы), поле — в
/// фокусе сразу, найденное слово подсвечено. Прежде поиск шёл только по
/// «Найти» на клавиатуре, а до него экран был пустым (видео 2026-12-13).
struct SearchScreen: View {
    @State private var query = ""
    @State private var hits: [FfiSearchHit] = []
    @State private var names: [String: String] = [:]
    /// По какому запросу показаны `hits`: «ничего не найдено» — только
    /// когда поиск по этому тексту действительно прошёл.
    @State private var searchedFor = ""
    @State private var fieldShown = false
    @State private var photos = PhotoStore.shared

    private var trimmed: String { query.trimmingCharacters(in: .whitespacesAndNewlines) }

    var body: some View {
        List {
            if trimmed.count < 2 {
                QuietEmpty(icon: "magnifyingglass",
                           title: L10n.t("Поиск по сообщениям", "Search your messages", "Cerca nei messaggi"),
                           text: L10n.t("Ищется только на этом телефоне: запрос не уходит на сервер.",
                                        "Search runs on this phone only: nothing is sent to the server.",
                                        "La ricerca avviene solo su questo telefono: nulla viene inviato al server."))
                    .listRowBackground(Color.clear)
                    .listRowSeparator(.hidden)
            } else if hits.isEmpty && searchedFor == trimmed {
                QuietEmpty(icon: "text.magnifyingglass",
                           title: L10n.t("Ничего не найдено", "Nothing found", "Nessun risultato"),
                           text: L10n.t("Нет сообщений со словом «\(trimmed)».",
                                        "No messages contain “\(trimmed)”.",
                                        "Nessun messaggio contiene «\(trimmed)»."))
                    .listRowBackground(Color.clear)
                    .listRowSeparator(.hidden)
            }
            ForEach(hits, id: \.message.messageId) { hit in
                let name = names[hit.chatId] ?? ""
                NavigationLink {
                    ChatScreen(chatId: hit.chatId, peerUsername: name, title: name.isEmpty ? String(hit.chatId.prefix(8)) : name)
                } label: {
                    HStack(alignment: .top, spacing: 12) {
                        Avatar(name: name.isEmpty ? hit.chatId : name, size: 40, image: photos.chats[hit.chatId])
                        VStack(alignment: .leading, spacing: 3) {
                            HStack(alignment: .firstTextBaseline) {
                                Text(name.isEmpty ? String(hit.chatId.prefix(8)) : name)
                                    .font(GasFont.text(15, .semibold)).foregroundStyle(GasAppColor.textPrimary)
                                    .lineLimit(1)
                                Spacer(minLength: 8)
                                Text(formatChatTime(hit.message.timestamp))
                                    .font(GasFont.text(12)).foregroundStyle(GasAppColor.textTertiary)
                            }
                            Text(Self.snippet(hit.message.text, around: searchedFor))
                                .font(GasFont.text(15)).foregroundStyle(GasAppColor.textSecondary)
                                .lineLimit(2)
                        }
                    }
                    .padding(.vertical, 4)
                }
                .listRowBackground(GasAppColor.bgBase)
                .listRowSeparatorTint(GasAppColor.line.opacity(0.55))
                .alignmentGuide(.listRowSeparatorLeading) { d in d[.leading] + 52 }
            }
        }
        .listStyle(.plain)
        .scrollContentBackground(.hidden)
        .scrollDismissesKeyboard(.immediately)
        .searchable(text: $query, isPresented: $fieldShown,
                    placement: .navigationBarDrawer(displayMode: .always),
                    prompt: L10n.t("Слово из переписки", "A word from your messages", "Una parola dai tuoi messaggi"))
        .autocorrectionDisabled()
        .textInputAutocapitalization(.never)
        .task(id: trimmed) {
            let text = trimmed
            guard text.count >= 2 else {
                if !hits.isEmpty { hits = [] }
                searchedFor = ""
                return
            }
            // Пауза после буквы: на каждую букву база не перечитывается.
            try? await Task.sleep(for: .milliseconds(250))
            guard !Task.isCancelled else { return }
            await run(text)
        }
        .task {
            // Поле — в фокусе, как только экран въехал: человек пришёл искать.
            try? await Task.sleep(for: .milliseconds(350))
            fieldShown = true
        }
        .navigationTitle(L10n.t("Поиск", "Search", "Cerca"))
        .gasScreen()
        .gasPushed()
    }

    private func run(_ text: String) async {
        guard let messenger = try? CoreStore.shared.current() else { return }
        let result = try? await Background.run { () -> ([FfiSearchHit], [String: String]) in
            var byChat: [String: String] = [:]
            for contact in try messenger.contacts() {
                if let chat = contact.chatId, let name = contact.username { byChat[chat] = name }
            }
            return (try messenger.search(query: text, limit: 100), byChat)
        }
        // Пока искали, запрос сменился — это уже не ответ на него.
        guard text == trimmed else { return }
        withAnimation(.easeOut(duration: 0.15)) {
            hits = result?.0 ?? []
            names = result?.1 ?? [:]
            searchedFor = text
        }
    }

    /// Отрывок вокруг найденного: длинное сообщение начинается с «…» за
    /// несколько слов до совпадения, а не с начала (иначе в две строки
    /// оно могло не попасть). Совпадения — золотом и жирнее.
    static func snippet(_ text: String, around query: String) -> AttributedString {
        let flat = text.replacingOccurrences(of: "\n", with: " ")
        let options: String.CompareOptions = [.caseInsensitive, .diacriticInsensitive]
        var start = flat.startIndex
        if !query.isEmpty, let hit = flat.range(of: query, options: options),
           flat.distance(from: flat.startIndex, to: hit.lowerBound) > 40 {
            start = flat.index(hit.lowerBound, offsetBy: -30)
        }
        var attributed = AttributedString((start == flat.startIndex ? "" : "…") + String(flat[start...]))
        guard !query.isEmpty else { return attributed }
        var rest = attributed.startIndex..<attributed.endIndex
        while let found = attributed[rest].range(of: query, options: options) {
            attributed[found].foregroundColor = GasAppColor.accent
            attributed[found].font = GasFont.text(15, .semibold)
            rest = found.upperBound..<attributed.endIndex
        }
        return attributed
    }
}

// SPDX-License-Identifier: Apache-2.0

import SwiftUI

/// Строка списка чатов.
struct ChatRowModel: Identifiable, Hashable {
    let id: String
    let name: String
    let preview: String
    let time: String
    let verified: Bool
    let isRequest: Bool
    let peerUsername: String
    /// Непрочитанных входящих.
    var unread: Int = 0
    /// Статус последнего сообщения, если оно своё (галочки в списке).
    var lastOutgoing: FfiDeliveryStatus?
    /// Закреплён наверху (когда, мс; 0 — нет).
    var pinnedAt: Int64 = 0
    /// Без звука.
    var muted = false
    /// Срок исчезающих сообщений, секунды; 0 — не исчезают.
    var timer: UInt32 = 0
    /// Недописанный текст в этом чате; пусто — нет.
    var draft = ""
}

/// Список переписок — аналог `ChatListActivity`.
struct ChatListScreen: View {
    @Environment(AppModel.self) private var model
    @State private var inbox = Inbox.shared
    @State private var rows: [ChatRowModel] = []
    /// Перечитывания по сигналам входящих — по одному за раз.
    @State private var reloads = Coalescer()
    @State private var loaded = false
    /// Когда исчезнет ближайшее сообщение (мс Unix) — тогда список перечитается.
    @State private var nextExpiry: Int64?
    @State private var path: [Route] = []
    /// Ссылка на контакт, которую человек должен подтвердить.
    @State private var incomingLink: String?
    @State private var incomingName: String?
    @State private var linkError: String?
    /// «Все» или «Непрочитанные».
    @State private var onlyUnread = false
    /// Чат, который просят удалить, — ждёт подтверждения.
    @State private var deleting: ChatRowModel?

    private var shown: [ChatRowModel] { onlyUnread ? rows.filter { $0.unread > 0 || $0.isRequest } : rows }
    private var unreadChats: Int { rows.filter { $0.unread > 0 && !$0.muted }.count }

    enum Route: Hashable {
        case chat(ChatRowModel)
        case addContact
        case search
    }

    var body: some View {
        NavigationStack(path: $path) {
            List {
                if !rows.isEmpty {
                    // Все чаты или только с новым — как в Telegram.
                    // Чипы, а не системный серый переключатель: выбранный —
                    // золотом, число непрочитанных — прямо на чипе.
                    HStack(spacing: 8) {
                        FilterChip(title: L10n.t("Все", "All", "Tutte"), count: nil, selected: !onlyUnread) {
                            onlyUnread = false
                        }
                        FilterChip(title: L10n.t("Непрочитанные", "Unread", "Non lette"),
                                   count: unreadChats > 0 ? unreadChats : nil, selected: onlyUnread) {
                            onlyUnread = true
                        }
                        Spacer(minLength: 0)
                    }
                    .animation(.snappy(duration: 0.2), value: onlyUnread)
                    .listRowInsets(EdgeInsets(top: 4, leading: 16, bottom: 4, trailing: 16))
                    .listRowBackground(GasAppColor.bgBase)
                    .listRowSeparator(.hidden)
                }
                if loaded && rows.isEmpty {
                    emptyState
                        .listRowBackground(GasAppColor.bgBase)
                        .listRowSeparator(.hidden)
                }
                if onlyUnread && shown.isEmpty && !rows.isEmpty {
                    QuietEmpty(icon: "checkmark.circle.fill",
                               title: L10n.t("Всё прочитано", "All caught up", "Tutto letto"),
                               text: L10n.t("Новые сообщения появятся здесь.", "New messages will show up here.",
                                            "I nuovi messaggi compariranno qui."),
                               tint: GasAppColor.accent)
                        .listRowBackground(GasAppColor.bgBase)
                        .listRowSeparator(.hidden)
                        .transition(.opacity)
                }
                ForEach(shown) { row in
                    // Строка без системной стрелки справа: ссылка — под ней,
                    // невидимая (стрелка отнимала место у времени и счётчика).
                    ZStack {
                        NavigationLink(value: Route.chat(row)) { EmptyView() }.opacity(0)
                        ChatRowView(row: row)
                    }
                    // Высоту держит сама строка: системные поля сверху и снизу
                    // добавляли к ней ещё 22 точки, и на экран помещалось
                    // на полтора чата меньше.
                    .listRowInsets(EdgeInsets(top: 0, leading: 16, bottom: 0, trailing: 16))
                    // Разделитель — от текста, а не от края аватара.
                    .alignmentGuide(.listRowSeparatorLeading) { d in d[.leading] + 64 }
                        .listRowBackground(row.pinnedAt > 0 ? GasAppColor.bgRaised : GasAppColor.bgBase)
                        .listRowSeparatorTint(GasAppColor.line.opacity(0.55))
                        // Свайп вправо — прочитано и закрепить, влево — звук
                        // и удалить: как в Telegram.
                        .swipeActions(edge: .leading, allowsFullSwipe: true) {
                            if row.unread > 0 {
                                Button { markRead(row) } label: {
                                    Label(L10n.t("Прочитано", "Read", "Letto"), systemImage: "checkmark.message.fill")
                                }
                                .tint(GasAppColor.info)
                            }
                            Button { setPinned(row, !(row.pinnedAt > 0)) } label: {
                                Label(row.pinnedAt > 0 ? L10n.t("Открепить", "Unpin", "Sblocca")
                                                       : L10n.t("Закрепить", "Pin", "Fissa"),
                                      systemImage: row.pinnedAt > 0 ? "pin.slash.fill" : "pin.fill")
                            }
                            .tint(GasAppColor.ok)
                        }
                        .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                            Button(role: .destructive) { deleting = row } label: {
                                Label(L10n.t("Удалить", "Delete", "Elimina"), systemImage: "trash.fill")
                            }
                            Button { setMuted(row, !row.muted) } label: {
                                Label(row.muted ? L10n.t("Со звуком", "Unmute", "Riattiva") : L10n.t("Без звука", "Mute", "Silenzia"),
                                      systemImage: row.muted ? "bell.fill" : "bell.slash.fill")
                            }
                            .tint(GasAppColor.warn)
                        }
                }
            }
            .listStyle(.plain)
            .scrollContentBackground(.hidden)
            // Состояние подключения — полосой под заголовком (DESIGN.md).
            .safeAreaInset(edge: .top, spacing: 0) { ConnectionStrip() }
            .refreshable {
                // Потянул вниз при «Нет связи» — это та же просьба, что
                // «Повторить»: связь заново, а не тот же мёртвый путь.
                if ConnectionStatus.shared.state == .offline {
                    NetworkController.shared.healNow()
                }
                await inbox.receiveOnce()
                await reload()
            }
            .navigationTitle(L10n.t("Чаты", "Chats", "Chat"))
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button { path.append(.search) } label: { Image(systemName: "magnifyingglass") }
                        .accessibilityLabel(L10n.t("Поиск", "Search", "Cerca"))
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Button { path.append(.addContact) } label: { Image(systemName: "square.and.pencil") }
                        .accessibilityLabel(L10n.t("Новый чат", "New chat", "Nuova chat"))
                }
            }
            .navigationDestination(for: Route.self) { route in
                switch route {
                // Своя идентичность у каждого чата: другой чат на том же
                // месте стека — новый экран, а не прежний с чужими
                // сообщениями в состоянии.
                case let .chat(row): ChatScreen(chatId: row.id, peerUsername: row.peerUsername, title: row.name)
                    .id(row.id.isEmpty ? "@" + row.peerUsername.lowercased() : row.id)
                case .addContact: AddContactScreen { username, chatId in
                    path.removeLast()
                    path.append(.chat(ChatRowModel(id: chatId ?? "", name: username, preview: "", time: "",
                                                   verified: false, isRequest: false, peerUsername: username)))
                }
                case .search: SearchScreen()
                }
            }
            .gasScreen()
        }
        .task {
            inbox.start()
            // ⚡ Сколько ждался список — в мониторинг (без замера о скорости
            // интерфейса можно только гадать).
            let openedAt = perfMark()
            await reload()
            perfAppEvent(event: .chatsOpened, value: elapsedMillis(since: openedAt))
        }
        // Исчезло последнее сообщение чата — превью сменится сразу, а не
        // при следующем входящем.
        .task(id: nextExpiry) {
            guard let at = nextExpiry else { return }
            let delay = max(0, at - CoreStore.nowMillis) + 500
            try? await Task.sleep(for: .milliseconds(delay))
            guard !Task.isCancelled else { return }
            await reload()
        }
        .onChange(of: model.pendingContactLink, initial: true) { _, link in
            guard let link else { return }
            model.pendingContactLink = nil
            if let parsed = try? parseContactLink(uri: link) {
                incomingName = parsed.displayName
                incomingLink = link
            } else {
                linkError = L10n.t("Ссылка повреждена или неполная.", "The link is damaged or incomplete.",
                                   "Il link è danneggiato o incompleto.")
            }
        }
        // Нажали @имя в записи или сообщении — сразу чат с ним.
        .onChange(of: model.pendingMention, initial: true) { _, name in
            guard let name else { return }
            model.pendingMention = nil
            openMention(name)
        }
        // 🔐 Ссылка ничего не добавляет сама: сначала — вопрос. Имя в
        // ссылке предложил её автор, оно ничем не подтверждено.
        .alert(L10n.t("Добавить контакт?", "Add this contact?", "Aggiungere il contatto?"),
               isPresented: Binding(get: { incomingLink != nil }, set: { if !$0 { incomingLink = nil } })) {
            Button(L10n.t("Добавить", "Add", "Aggiungi")) {
                if let link = incomingLink { addIncoming(link) }
                incomingLink = nil
            }
            Button(L10n.t("Отмена", "Cancel", "Annulla"), role: .cancel) { incomingLink = nil }
        } message: {
            Text(incomingMessage)
        }
        .alert(L10n.t("Не получилось", "Didn’t work", "Non ha funzionato"),
               isPresented: Binding(get: { linkError != nil }, set: { if !$0 { linkError = nil } })) {
            Button("OK", role: .cancel) { linkError = nil }
        } message: {
            Text(linkError ?? "")
        }
        // ⚡ Открыт чат — сперва его переписка: список под ним не виден, и
        // его перечитывание (чтение ядра у них общее) идёт следом, а не
        // перед показом нового сообщения. Отметка «прочитано» — тем же
        // порядком: прежде она перечитывала список прямо во время въезда
        // чата.
        .onChange(of: inbox.revision) { _, _ in reloads.run { await reloadAfterChat() } }
        .onChange(of: inbox.readRevision) { _, _ in reloads.run { await reloadAfterChat() } }
        .confirmationDialog(L10n.t("Удалить переписку?", "Delete this chat?", "Eliminare la chat?"),
                            isPresented: Binding(get: { deleting != nil }, set: { if !$0 { deleting = nil } }),
                            titleVisibility: .visible) {
            Button(L10n.t("Удалить у меня", "Delete for me", "Elimina per me"), role: .destructive) {
                if let row = deleting { clearChat(row) }
                deleting = nil
            }
        } message: {
            Text(L10n.t("Сообщения и файлы удалятся с этого телефона. У собеседника всё останется, и написать ему можно будет сразу.",
                        "Messages and files are removed from this phone. Nothing changes for them, and you can write again any time.",
                        "Messaggi e file vengono eliminati da questo telefono. Per l’altra persona non cambia nulla e puoi riscrivere subito."))
        }
    }

    /// Свайпы — на экране сразу, в базу — следом: список не ждёт ядра.
    private func update(_ row: ChatRowModel, _ change: (inout ChatRowModel) -> Void) {
        guard let index = rows.firstIndex(where: { $0.id == row.id }) else { return }
        withAnimation(.snappy(duration: 0.25)) {
            change(&rows[index])
            // Закреплённые — наверху, как отдаёт `reload`.
            let pinned = rows.filter { $0.pinnedAt > 0 }.sorted { $0.pinnedAt > $1.pinnedAt }
            let rest = rows.filter { $0.pinnedAt == 0 }
            rows = pinned + rest
        }
    }

    private func markRead(_ row: ChatRowModel) {
        guard let messenger = try? CoreStore.shared.current() else { return }
        UIImpactFeedbackGenerator(style: .light).impactOccurred()
        update(row) { $0.unread = 0 }
        Task {
            _ = try? await Background.run { try messenger.markChatRead(chatId: row.id, nowMillis: CoreStore.nowMillis) }
            inbox.readChanged()
            await reload()
        }
    }

    private func setPinned(_ row: ChatRowModel, _ pinned: Bool) {
        guard let messenger = try? CoreStore.shared.current() else { return }
        UIImpactFeedbackGenerator(style: .light).impactOccurred()
        update(row) { $0.pinnedAt = pinned ? CoreStore.nowMillis : 0 }
        Task {
            _ = try? await Background.run {
                try messenger.setChatPinned(chatId: row.id, pinned: pinned, nowMillis: CoreStore.nowMillis)
            }
            await reload()
        }
    }

    private func setMuted(_ row: ChatRowModel, _ muted: Bool) {
        guard let messenger = try? CoreStore.shared.current() else { return }
        UIImpactFeedbackGenerator(style: .light).impactOccurred()
        update(row) { $0.muted = muted }
        Task {
            _ = try? await Background.run { try messenger.setChatMuted(chatId: row.id, muted: muted) }
            inbox.readChanged()
            await reload()
        }
    }

    private func clearChat(_ row: ChatRowModel) {
        guard let messenger = try? CoreStore.shared.current() else { return }
        UINotificationFeedbackGenerator().notificationOccurred(.warning)
        withAnimation(.snappy(duration: 0.25)) { rows.removeAll { $0.id == row.id } }
        Task {
            _ = try? await Background.run { try messenger.clearChat(chatId: row.id, nowMillis: CoreStore.nowMillis) }
            inbox.readChanged()
            await reload()
        }
    }

    private var incomingMessage: String {
        let named = incomingName.map { L10n.t("Ссылка называет: \($0).\n\n", "The link says: \($0).\n\n", "Il link indica: \($0).\n\n") } ?? ""
        return named + L10n.t(
            "В ссылке ключ этого человека: писать можно сразу, без доверия серверу. Добавляйте, только если ссылку прислал тот, кого вы знаете.",
            "The link carries this person’s key, so you can write right away without trusting the server. Add it only if someone you know sent it.",
            "Il link contiene la chiave di questa persona: puoi scrivere subito senza fidarti del server. Aggiungilo solo se te l’ha inviato qualcuno che conosci.")
    }

    private func openMention(_ name: String) {
        // Чат с этим именем уже есть — сразу он, без сети: прежде касание
        // ждало круга через Tor и несколько секунд ничего не показывало.
        // Ключ такого контакта уже закреплён — сервер здесь не нужен.
        let wanted = name.lowercased()
        // Чат с ним уже открыт где-то в стеке — назад к нему, а не второй
        // такой же сверху. Открыт он сам — лёгкий отклик (профиль по его
        // `@имя` открывает экран чата, `ChatScreen`).
        if let index = path.lastIndex(where: { route in
            if case let .chat(open) = route { return open.peerUsername.lowercased() == wanted }
            return false
        }) {
            if index == path.count - 1 {
                UIImpactFeedbackGenerator(style: .light).impactOccurred()
            } else {
                path.removeSubrange((index + 1)...)
            }
            return
        }
        if let row = rows.first(where: { $0.peerUsername.lowercased() == wanted }) {
            showOnTop(.chat(row))
            return
        }
        guard let messenger = try? CoreStore.shared.current() else { return }
        model.mentionOpening = name
        Task {
            defer { model.mentionOpening = nil }
            // Tor ещё подключается (вернулись из фона, открыли ссылку) —
            // дождаться, а не отвечать «нет такого имени» сразу.
            await NetworkController.shared.awaitRoute(upTo: 30)
            do {
                let contact = try await Background.run {
                    try messenger.addContactByMention(username: name, nowMillis: CoreStore.nowMillis)
                }
                let username = contact.username ?? name
                showOnTop(.chat(ChatRowModel(id: contact.chatId ?? "", name: username, preview: "", time: "",
                                             verified: contact.verified, isRequest: false, peerUsername: username)))
                await reload()
            } catch {
                linkError = L10n.t("Не удалось открыть чат с @\(name): такого имени нет или нет связи.",
                                   "Couldn’t open a chat with @\(name): no such name, or no connection.",
                                   "Impossibile aprire una chat con @\(name): nome inesistente o nessuna connessione.")
            }
        }
    }

    /// Чат по нажатому `@имя` — поверх открытого, как в Telegram: «назад»
    /// вернёт в переписку, где имя нажали.
    ///
    /// 🔴 Прежде путь заменялся (`path = [.chat(row)]`): открытый чат
    /// сменялся другим на той же глубине стека, без перехода и без своей
    /// идентичности экрана, — `@имя` в чужом чате нажималось, а ничего не
    /// открывалось (владелец, 1.3.7). Новая глубина — всегда новый экран и
    /// переход.
    private func showOnTop(_ route: Route) {
        path.append(route)
    }

    private func addIncoming(_ uri: String) {
        guard let messenger = try? CoreStore.shared.current() else { return }
        Task {
            do {
                // Сразу, без сети — чат открывается тут же; имя сверяется
                // с сервером следом, в фоне.
                let contact = try await Background.run {
                    try messenger.addContactFromLinkLocal(uri: uri, nowMillis: CoreStore.nowMillis)
                }
                verifyLinkInBackground(uri, name: contact.username ?? "", model: model)
                let name = contact.username ?? ""
                path = [.chat(ChatRowModel(id: contact.chatId ?? "", name: name, preview: "", time: "",
                                           verified: false, isRequest: false, peerUsername: name))]
                await reload()
            } catch {
                linkError = L10n.t("Контакт не добавлен: ссылка не подошла или нет связи с сервером.",
                                   "The contact was not added: the link didn’t work or there is no connection.",
                                   "Contatto non aggiunto: il link non ha funzionato o non c’è connessione.")
            }
        }
    }

    private var emptyState: some View {
        EmptyScene(icon: "bubble.left.and.bubble.right.fill",
                   title: L10n.t("Пока нет переписок", "No chats yet", "Ancora nessuna chat"),
                   text: L10n.t("Добавьте контакт по имени, ссылке или QR-коду.",
                                "Add a contact by username, link or QR code.", "Aggiungi un contatto tramite nome utente, link o codice QR."),
                   action: L10n.t("Новый чат", "New chat", "Nuova chat")) { path.append(.addContact) }
    }

    private func reloadAfterChat() async {
        if !path.isEmpty { try? await Task.sleep(nanoseconds: 700_000_000) }
        await reload()
    }

    private func reload() async {
        // Хранилище закрыто (галерея снимков без аккаунта) — пустой список,
        // а не пустой экран без единого слова.
        guard let messenger = try? CoreStore.shared.current() else { loaded = true; return }
        let loadedRows: [ChatRowModel] = (try? await Background.run {
            // Собеседник чата — по контакту: имя и отметка сверки.
            let contacts = try messenger.contacts()
            var unread: [String: Int] = [:]
            for item in (try? messenger.chatUnreadCounts()) ?? [] { unread[item.chatId] = Int(item.count) }
            var byChat: [String: FfiContact] = [:]
            for contact in contacts { if let chat = contact.chatId { byChat[chat] = contact } }
            var prefs: [String: FfiChatPrefs] = [:]
            for item in (try? messenger.chatPrefs()) ?? [] { prefs[item.chatId] = item }
            // Сроки исчезающих — одним вызовом на весь список.
            var timers: [String: UInt32] = [:]
            for item in (try? messenger.chatTimers()) ?? [] { timers[item.chatId] = item.seconds }

            // Все чаты с последним сообщением — одним вызовом
            // (`chatPreviews`), а не по два-три обращения к базе на чат.
            let list = try messenger.chatPreviews().map { item in
                let chatId = item.chatId
                let last = item.last
                let contact = byChat[chatId]
                let username = contact?.username ?? ""
                return ChatRowModel(
                    id: chatId,
                    name: username.isEmpty ? String(chatId.prefix(8)) : username,
                    // Чат без сообщений (добавили по ссылке или QR) — подсказка;
                    // сообщение без текста — фото или файл.
                    preview: last.map { $0.text.isEmpty ? L10n.t("📎 Вложение", "📎 Attachment", "📎 Allegato") : $0.text }
                        ?? L10n.t("Напишите первое сообщение", "Say hello", "Scrivi il primo messaggio"),
                    time: last.map { formatChatTime($0.timestamp) } ?? "",
                    verified: contact?.verified == true,
                    isRequest: item.request == .incoming,
                    peerUsername: username,
                    unread: unread[chatId] ?? 0,
                    lastOutgoing: last.flatMap { $0.outgoing ? $0.status : nil },
                    pinnedAt: prefs[chatId]?.pinnedAt ?? 0,
                    muted: prefs[chatId]?.muted ?? false,
                    timer: timers[chatId] ?? 0,
                    draft: ChatDrafts.get(chatId)
                )
            }
            // Закреплённые — наверху (позже закреплённый — выше), остальные —
            // по последней активности, как отдало ядро.
            let pinned = list.filter { $0.pinnedAt > 0 }.sorted { $0.pinnedAt > $1.pinnedAt }
            return pinned + list.filter { $0.pinnedAt == 0 }
        }) ?? rows
        // Только изменившееся: присваивание — перерисовка списка.
        if rows != loadedRows {
            // Чат с новым сообщением поднимается наверх плавно, как в Telegram.
            if rows.isEmpty { rows = loadedRows } else { withAnimation(.snappy(duration: 0.3)) { rows = loadedRows } }
        }
        if !loaded { loaded = true }
        let next = (try? await Background.run { try messenger.nextMessageExpiry() }) ?? nil
        if nextExpiry != next { nextExpiry = next }
    }
}

/// Время сообщения: сегодня — часы, раньше — дата. Свободная функция,
/// а не член экрана: зовётся и из фонового потока (сборка списка).
func formatChatTime(_ millis: Int64) -> String {
    let date = Date(timeIntervalSince1970: TimeInterval(millis) / 1000)
    return Calendar.current.isDateInToday(date)
        ? date.formatted(date: .omitted, time: .shortened)
        : date.formatted(.dateTime.day().month(.abbreviated))
}

/// Чип фильтра списка: выбранный — золотой, с числом справа.
struct FilterChip: View {
    let title: String
    let count: Int?
    let selected: Bool
    let action: () -> Void

    var body: some View {
        Button {
            UISelectionFeedbackGenerator().selectionChanged()
            action()
        } label: {
            HStack(spacing: 6) {
                Text(title).font(GasFont.text(14, .semibold)).lineLimit(1)
                if let count {
                    Text("\(count)")
                        .font(GasFont.text(12, .bold))
                        .padding(.horizontal, 6).padding(.vertical, 1)
                        .background(Capsule().fill(selected ? GasAppColor.accentOn.opacity(0.18) : GasAppColor.accent))
                        .foregroundStyle(selected ? GasAppColor.accentOn : GasAppColor.accentOn)
                        .contentTransition(.numericText())
                }
            }
            .foregroundStyle(selected ? GasAppColor.accentOn : GasAppColor.textSecondary)
            .padding(.horizontal, 14)
            .frame(minHeight: 36)
            .background(Capsule().fill(selected ? GasAppColor.accent : GasAppColor.bgHover))
            .overlay(Capsule().strokeBorder(selected ? .clear : Color.white.opacity(0.06), lineWidth: 1))
        }
        .buttonStyle(PressScale())
        .accessibilityAddTraits(selected ? .isSelected : [])
    }
}

struct ChatRowView: View {
    let row: ChatRowModel
    @State private var photos = PhotoStore.shared

    var body: some View {
        HStack(spacing: 12) {
            Avatar(name: row.peerUsername.isEmpty ? row.name : row.peerUsername, size: 52, image: photos.chats[row.id])
                // Исчезающие сообщения — значком на аватаре: иначе понять,
                // где переписка стирается, можно было только из меню чата.
                .overlay(alignment: .bottomLeading) {
                    if row.timer > 0 { TimerBadge(seconds: row.timer).offset(x: -3, y: 2) }
                }
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 6) {
                    Text(row.name).font(GasFont.text(16, .semibold)).foregroundStyle(GasAppColor.textPrimary)
                        .lineLimit(1)
                    if row.muted {
                        Image(systemName: "bell.slash.fill").font(.system(size: 11)).foregroundStyle(GasAppColor.textTertiary)
                            .accessibilityLabel(L10n.t("Без звука", "Muted", "Silenziato"))
                    }
                    // 🔐 Зелёная отметка — только у лично сверенных.
                    if row.verified {
                        Image(systemName: "checkmark.seal.fill").foregroundStyle(GasAppColor.ok).font(.system(size: 13))
                            .accessibilityLabel(L10n.t("Сверен", "Verified", "Verificato"))
                    }
                    Spacer()
                    Text(row.time).font(GasFont.text(13, row.unread > 0 ? .semibold : .regular))
                        .foregroundStyle(row.unread > 0 ? GasAppColor.accent : GasAppColor.textTertiary)
                }
                HStack(spacing: 6) {
                    if let status = row.lastOutgoing, !row.isRequest {
                        ChatListStatus(status: status)
                    }
                    // Черновик — вместо превью, с акцентной меткой, как в Telegram.
                    if !row.draft.isEmpty && !row.isRequest {
                        Text(L10n.t("Черновик:", "Draft:", "Bozza:"))
                            .font(GasFont.text(15, .semibold))
                            .foregroundStyle(GasAppColor.accent)
                        Text(row.draft.replacingOccurrences(of: "\n", with: " "))
                            .font(GasFont.text(15, .regular))
                            .foregroundStyle(GasAppColor.textSecondary)
                            .lineLimit(1)
                    } else {
                        Text(row.isRequest ? L10n.t("Запрос на переписку", "Message request", "Richiesta di messaggio") : row.preview)
                            .font(GasFont.text(15, row.isRequest || row.unread > 0 ? .semibold : .regular))
                            .foregroundStyle(row.isRequest ? GasAppColor.warn
                                             : row.unread > 0 ? GasAppColor.textPrimary : GasAppColor.textSecondary)
                            .lineLimit(1)
                    }
                    Spacer(minLength: 0)
                    // Новое — значком с числом, как в Telegram.
                    if row.unread > 0 {
                        Text(row.unread > 99 ? "99+" : "\(row.unread)")
                            .font(GasFont.text(13, .bold))
                            .monospacedDigit()
                            .foregroundStyle(GasAppColor.accentOn)
                            .padding(.horizontal, 7)
                            .frame(minWidth: 22, minHeight: 22)
                            .background(Capsule().fill(row.muted ? GasAppColor.textTertiary : GasAppColor.accent))
                            .accessibilityLabel(L10n.t("Новых: \(row.unread)", "\(row.unread) new", "\(row.unread) nuovi"))
                    } else if row.pinnedAt > 0 {
                        Image(systemName: "pin.fill").font(.system(size: 12)).foregroundStyle(GasAppColor.textTertiary)
                            .rotationEffect(.degrees(45))
                            .accessibilityLabel(L10n.t("Закреплён", "Pinned", "Fissato"))
                    }
                }
            }
        }
        .padding(.vertical, 10)
        .contentShape(Rectangle())
        .accessibilityElement(children: .combine)
    }
}

/// Статус своего последнего сообщения в списке чатов — теми же знаками,
/// что в переписке.
struct ChatListStatus: View {
    let status: FfiDeliveryStatus

    var body: some View {
        Group {
            switch status {
            case .pending: Image(systemName: "clock")
            case .sent: Image(systemName: "checkmark")
            case .delivered: DoubleCheck()
            case .read: DoubleCheck().foregroundStyle(GasAppColor.accent)
            case .failed: Image(systemName: "exclamationmark.circle.fill").foregroundStyle(GasAppColor.error)
            }
        }
        .font(.system(size: 12, weight: .bold))
        .foregroundStyle(GasAppColor.textTertiary)
        .accessibilityLabel(MessageBubble.statusText(status))
    }
}

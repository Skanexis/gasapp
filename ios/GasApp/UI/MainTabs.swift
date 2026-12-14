// SPDX-License-Identifier: Apache-2.0

import SwiftUI

/// Главный экран: вкладки — как нижняя панель Android (`BottomNav`).
struct MainTabs: View {
    @Environment(AppModel.self) private var model
    @State private var tab: Tab
    /// Непрочитанные записи каналов — число на вкладке, как на Android.
    @State private var unreadPosts: Int = 0
    /// Чатов с непрочитанным — значок вкладки «Чаты».
    @State private var unreadChats: Int = 0
    /// Заморозка либо блокировка оператором — тогда экран объяснения
    /// поверх всего.
    @State private var restriction: FfiAccountRestriction?
    @State private var ownName = ""
    @Environment(\.scenePhase) private var scenePhase

    enum Tab: Hashable { case chats, channels, contacts, settings }

    /// Экран, уже открытый внутри стартовой вкладки (настройки или
    /// контакты); в приложении — nil.
    private let pushed: AnyView?
    @State private var pushedShown = false

    init(start: Tab = .chats, pushed: AnyView? = nil) {
        _tab = State(initialValue: start)
        self.pushed = pushed
    }

    var body: some View {
        TabView(selection: $tab) {
            ChatListScreen()
                .tabItem { Label(L10n.t("Чаты", "Chats", "Chat"), systemImage: "bubble.left.and.bubble.right.fill") }
                .badge(unreadChats)
                .tag(Tab.chats)
            ChannelsScreen()
                .tabItem { Label(L10n.t("Каналы", "Channels", "Canali"), systemImage: "megaphone.fill") }
                .badge(unreadPosts)
                .tag(Tab.channels)
            NavigationStack {
                ContactsScreen()
                    .navigationDestination(isPresented: binding(for: .contacts)) { pushed }
            }
                .tabItem { Label(L10n.t("Контакты", "Contacts", "Contatti"), systemImage: "person.2.fill") }
                .tag(Tab.contacts)
            NavigationStack {
                SettingsRoot()
                    .navigationDestination(isPresented: binding(for: .settings)) { pushed }
            }
                .tabItem { Label(L10n.t("Настройки", "Settings", "Impostazioni"), systemImage: "gearshape.fill") }
                .tag(Tab.settings)
        }
        .toolbarBackground(GasAppColor.bgRaised, for: .tabBar)
        .toolbarBackground(.visible, for: .tabBar)
        .toolbarColorScheme(.dark, for: .tabBar)
        // Смена вкладки — лёгким щелчком, как в системных приложениях.
        .sensoryFeedback(.selection, trigger: tab)
        // ⚡ Значки считает отдельный невидимый вид. Прежде за приёмом
        // следила сама панель вкладок и перерисовывалась на каждое новое
        // сообщение — а с ней заново создавались все четыре вкладки
        // (настройки при этом каждый раз читали Keychain).
        .background { UnreadCounter(tab: tab, chats: $unreadChats, posts: $unreadPosts) }
        // Открыли по ссылке на контакт — к чатам: там подтверждение.
        .onChange(of: model.pendingContactLink, initial: true) { _, link in
            if link != nil { tab = .chats }
        }
        .onChange(of: model.pendingMention, initial: true) { _, name in
            if name != nil { tab = .chats }
        }
        // Нажатое `@имя` ищется через сеть — видно сразу, поверх любого
        // экрана, а не через несколько секунд тишины.
        .overlay(alignment: .top) {
            if let name = model.mentionOpening {
                HStack(spacing: 8) {
                    ProgressView().controlSize(.small).tint(GasAppColor.accent)
                    Text(L10n.t("Открываем @\(name)…", "Opening @\(name)…", "Apertura di @\(name)…"))
                        .font(GasFont.text(14, .semibold))
                        .foregroundStyle(GasAppColor.textPrimary)
                        .lineLimit(1)
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 9)
                .background(Capsule().fill(GasAppColor.bgRaised))
                .overlay(Capsule().stroke(GasAppColor.line, lineWidth: 0.6))
                .padding(.top, 4)
                .transition(.move(edge: .top).combined(with: .opacity))
                .allowsHitTesting(false)
            }
        }
        .animation(.snappy(duration: 0.22), value: model.mentionOpening)
        // Ссылка на канал — к каналам: там вход или заявка.
        .onChange(of: model.pendingChannelLink, initial: true) { _, link in
            if link != nil { tab = .channels }
        }
        // 🔐 Имя из ссылки сервер связывает с другим ключом — возможна подмена.
        .alert(L10n.t("Ссылка не подтвердилась", "The link didn’t check out", "Il link non è stato confermato"),
               isPresented: Binding(get: { model.linkWarning != nil }, set: { if !$0 { model.linkWarning = nil } })) {
            Button("OK", role: .cancel) { model.linkWarning = nil }
        } message: {
            Text(L10n.t("Сервер называет для «\(model.linkWarning ?? "")» другой ключ. Ссылку могли подделать: не пишите важного, пока не сверите код безопасности лично.",
                        "The server names a different key for “\(model.linkWarning ?? "")”. The link may be forged: don’t send anything important until you compare the safety number in person.",
                        "Il server indica una chiave diversa per «\(model.linkWarning ?? "")». Il link potrebbe essere falso: non inviare nulla di importante finché non confronti il numero di sicurezza di persona."))
        }
        .onAppear { if pushed != nil { pushedShown = true } }
        .task { await checkRestriction() }
        .onChange(of: scenePhase) { _, phase in
            if phase == .active { Task { await checkRestriction() } }
        }
        .overlay {
            if let restriction {
                RestrictedScreen(restriction: restriction, username: ownName) { await checkRestriction() }
                    .transition(.opacity)
            }
        }
        .animation(.easeInOut(duration: 0.25), value: restriction == nil)
    }

    /// Спрашивает сервер, не ограничен ли аккаунт. Без сети прежний
    /// ответ остаётся: экран не мигает от обрыва связи.
    private func checkRestriction() async {
        guard let messenger = try? CoreStore.shared.current() else { return }
        do {
            let found = try await Background.run { try messenger.accountRestriction(nowMillis: CoreStore.nowMillis) }
            if found != nil, ownName.isEmpty {
                ownName = ((try? await Background.run { try messenger.ownUsername() }) ?? nil) ?? ""
            }
            restriction = found
        } catch {
            // Нет связи или сервер старый — оставляем как было.
        }
    }

    private func binding(for owner: Tab) -> Binding<Bool> {
        Binding(get: { pushedShown && tab == owner && pushed != nil }, set: { pushedShown = $0 })
    }
}

/// ⚡ Настройки — через обёртку без входных данных: панель вкладок
/// перерисовывается при каждой смене вкладки и значка, и прежде с ней
/// заново создавался экран настроек — а его начальные значения это
/// семь чтений Keychain (PIN, Face ID, автоблокировка, защита…), и
/// вкладки переключались с запинкой. Обёртку SwiftUI сравнивает (она
/// всегда та же) и экран не пересоздаёт.
private struct SettingsRoot: View {
    var body: some View { SettingsScreen() }
}

/// Непрочитанное для значков вкладок: перечитывается при смене вкладки,
/// новом сообщении и прочтении; панель меняется, только когда число
/// сменилось.
private struct UnreadCounter: View {
    let tab: MainTabs.Tab
    @Binding var chats: Int
    @Binding var posts: Int
    @State private var inbox = Inbox.shared
    /// Подсчёт по сигналам — по одному за раз.
    @State private var counts = Coalescer()

    var body: some View {
        Color.clear
            .allowsHitTesting(false)
            .accessibilityHidden(true)
            .task(id: tab) { await countUnread() }
            // Пришло новое или чат прочитан — значок без смены вкладки, но
            // после открытого чата: его переписка читает ядро первой.
            .onChange(of: inbox.revision) { _, _ in counts.run { await countUnreadSoon() } }
            .onChange(of: inbox.readRevision) { _, _ in counts.run { await countUnreadSoon() } }
    }

    private func countUnreadSoon() async {
        try? await Task.sleep(nanoseconds: 400_000_000)
        await countUnread()
    }

    private func countUnread() async {
        guard let messenger = try? CoreStore.shared.current() else { return }
        // Одним заходом в фон, а не тремя (с возвратом на главный поток
        // между ними) — на каждое новое сообщение.
        guard let counted = try? await Background.run({ () -> (Int, Int) in
            let newPosts = Int(min((try? messenger.unreadChannelPosts()) ?? 0, 999))
            // Чаты с новым — числом чатов, а не сообщений (как в Telegram).
            let muted = Set(((try? messenger.chatPrefs()) ?? []).filter(\.muted).map(\.chatId))
            let newChats = ((try? messenger.chatUnreadCounts()) ?? []).filter { $0.count > 0 && !muted.contains($0.chatId) }.count
            return (newPosts, newChats)
        }) else { return }
        // Только изменившееся: значок — перерисовка панели вкладок.
        if posts != counted.0 { posts = counted.0 }
        if chats != counted.1 { chats = counted.1 }
    }
}

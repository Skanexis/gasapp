// SPDX-License-Identifier: Apache-2.0

import SwiftUI

/// Контакты — аналог `ContactsActivity` и `ProfileActivity`: свой
/// профиль (имя, ссылка, QR), контакты с отметкой сверки, заблокированные.
struct ContactsScreen: View {
    @State private var inbox = Inbox.shared
    @State private var username = ""
    @State private var contacts: [FfiContact] = []
    @State private var blocked: [FfiBlockedChat] = []
    @State private var showProfile = false
    @State private var photos = PhotoStore.shared
    /// Перечитывания по сигналам входящих — по одному за раз.
    @State private var reloads = Coalescer()

    var body: some View {
        List {
            Section {
                Button { showProfile = true } label: {
                    HStack(spacing: 14) {
                        ZStack(alignment: .bottomTrailing) {
                            Avatar(name: username.isEmpty ? "?" : username, size: 52, image: photos.own)
                            Image(systemName: "qrcode")
                                .font(.system(size: 10, weight: .bold))
                                .foregroundStyle(GasAppColor.accentOn)
                                .frame(width: 22, height: 22)
                                .background(Circle().fill(GasAppColor.accent))
                                .overlay(Circle().stroke(GasAppColor.bgCard, lineWidth: 2))
                                .offset(x: 3, y: 3)
                        }
                        VStack(alignment: .leading, spacing: 3) {
                            Text(username.isEmpty ? "—" : "@\(username)")
                                .font(GasFont.text(17, .bold)).foregroundStyle(GasAppColor.textPrimary)
                            Text(L10n.t("Моя ссылка и QR-код", "My link and QR code", "Il mio link e codice QR"))
                                .font(GasFont.text(13)).foregroundStyle(GasAppColor.textTertiary)
                        }
                        Spacer(minLength: 0)
                        Image(systemName: "chevron.right")
                            .font(.system(size: 13, weight: .bold))
                            .foregroundStyle(GasAppColor.textQuaternary)
                    }
                    .padding(.vertical, 4)
                }
                .buttonStyle(.plain)
            }
            .listRowBackground(GasAppColor.bgCard)

            Section(L10n.t("Контакты", "Contacts", "Contatti")) {
                if contacts.isEmpty {
                    Text(L10n.t("Пока никого", "No one yet", "Ancora nessuno")).foregroundStyle(GasAppColor.textTertiary)
                }
                ForEach(contacts, id: \.accountId) { contact in
                    let name = contact.username ?? String(contact.accountId.prefix(8))
                    NavigationLink {
                        ChatScreen(chatId: contact.chatId ?? "", peerUsername: contact.username ?? "", title: name)
                    } label: {
                        HStack(spacing: 12) {
                            Avatar(name: name, size: 44, image: contact.chatId.flatMap { photos.chats[$0] })
                            VStack(alignment: .leading, spacing: 2) {
                                Text(name)
                                    .font(GasFont.text(16, .semibold))
                                    .foregroundStyle(GasAppColor.textPrimary)
                                    .lineLimit(1)
                                // 🔐 Зелёный — только у лично сверенных.
                                if contact.verified {
                                    Label(L10n.t("Сверен лично", "Verified in person", "Verificato di persona"), systemImage: "checkmark.seal.fill")
                                        .font(GasFont.text(12, .medium)).foregroundStyle(GasAppColor.ok)
                                } else if contact.keyChanged {
                                    Label(L10n.t("Ключ сменился", "Key changed", "Chiave cambiata"), systemImage: "exclamationmark.triangle.fill")
                                        .font(GasFont.text(12, .medium)).foregroundStyle(GasAppColor.error)
                                } else {
                                    Text(L10n.t("Не сверен", "Not verified", "Non verificato"))
                                        .font(GasFont.text(12)).foregroundStyle(GasAppColor.textTertiary)
                                }
                            }
                        }
                        .padding(.vertical, 2)
                    }
                }
            }
            .listRowBackground(GasAppColor.bgCard)

            if !blocked.isEmpty {
                Section(L10n.t("Заблокированные", "Blocked", "Bloccati")) {
                    ForEach(blocked, id: \.chatId) { chat in
                        HStack {
                            Text(chat.username ?? String(chat.chatId.prefix(8))).foregroundStyle(GasAppColor.textSecondary)
                            Spacer()
                            Button(L10n.t("Разблокировать", "Unblock", "Sblocca")) { unblock(chat.chatId) }
                                .font(GasFont.text(14, .semibold))
                        }
                    }
                }
                .listRowBackground(GasAppColor.bgCard)
            }
        }
        .gasGrouped()
        .scrollContentBackground(.hidden)
        .background(GasAppColor.bgBase.ignoresSafeArea())
        .navigationTitle(L10n.t("Контакты", "Contacts", "Contatti"))
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                NavigationLink {
                    AddContactScreen { _, _ in Task { await reload() } }
                } label: { Image(systemName: "person.badge.plus") }
                .accessibilityLabel(L10n.t("Добавить контакт", "Add contact", "Aggiungi contatto"))
            }
        }
        .sheet(isPresented: $showProfile) { NavigationStack { ProfileSheet(username: username) } }
        .task { await reload(); await photos.reloadChats() }
        // ⚡ Сигнал — на каждое сообщение и квитанцию, а контакты меняются
        // редко: по одному перечитыванию за раз и после переписки, а не
        // вперёд неё (чтение ядра общее). Прежде вкладка, открытая хоть
        // раз, перечитывала все контакты на каждое входящее.
        .onChange(of: inbox.revision) { _, _ in
            reloads.run {
                try? await Task.sleep(nanoseconds: 800_000_000)
                await reload()
            }
        }
    }

    private func reload() async {
        guard let messenger = try? CoreStore.shared.current() else { return }
        let state = try? await Background.run { () -> (String?, [FfiContact], [FfiBlockedChat]) in
            (try messenger.ownUsername(),
             try messenger.contacts().filter { !$0.replaced },
             try messenger.blockedChats())
        }
        // Только изменившееся: присваивание — перерисовка списка.
        guard let state else { return }
        let name = state.0 ?? ""
        let sorted = state.1.sorted { ($0.username ?? "") < ($1.username ?? "") }
        if username != name { username = name }
        if contacts != sorted { contacts = sorted }
        if blocked != state.2 { blocked = state.2 }
    }

    private func unblock(_ chatId: String) {
        guard let messenger = try? CoreStore.shared.current() else { return }
        Task {
            _ = try? await Background.run { try messenger.unblockChat(chatId: chatId) }
            await reload()
        }
    }
}

/// Свой профиль: ссылка и QR — чтобы вас добавили надёжно (с ключом).
struct ProfileSheet: View {
    let username: String
    @State private var link: String?
    @State private var qr: FfiQrMatrix?
    @Environment(\.dismiss) private var dismiss

    init(username: String) { self.username = username }

    /// Текст «поделиться»: не голая ссылка `gasapp://…`, которую
    /// мессенджеры не делают кликабельной и не объясняют, а короткая
    /// инструкция для того, у кого GasApp ещё нет.
    static func shareText(username: String?, link: String) -> String {
        let name = username.map { "@\($0)" } ?? ""
        let shared = ContactLinks.webLink(from: link)
        return L10n.t(
            "Пишите мне в GasApp \(name)\n\nОткройте ссылку — и я в ваших контактах:\n\(shared)\n\nНет GasApp? По ссылке будет, где его скачать.",
            "Message me on GasApp \(name)\n\nOpen this link to add me:\n\(shared)\n\nNo GasApp yet? The link shows where to get it.",
            "Scrivimi su GasApp \(name)\n\nApri questo link per aggiungermi:\n\(shared)\n\nNon hai GasApp? Il link ti mostra dove scaricarla.")
    }

    var body: some View {
        ScrollView {
            VStack(spacing: 18) {
                // Карточка-визитка: логотип, QR в белой рамке, имя.
                VStack(spacing: 14) {
                    Image("Logo").resizable().scaledToFit().frame(width: 110)
                        .accessibilityHidden(true)
                    QRPanel(matrix: qr, side: 270)
                    Text("@\(username)").font(GasFont.display(24))
                        .foregroundStyle(GasAppColor.textPrimary)
                    Text(L10n.t("Сканируйте в GasApp", "Scan in GasApp", "Scansiona in GasApp"))
                        .font(GasFont.text(13, .semibold)).foregroundStyle(GasAppColor.textTertiary)
                }
                .padding(.vertical, 22).padding(.horizontal, 18)
                .frame(maxWidth: .infinity)
                .background(RoundedRectangle(cornerRadius: 28).fill(GasAppColor.bgCard))
                .overlay(RoundedRectangle(cornerRadius: 28).stroke(GasAppColor.accent.opacity(0.6), lineWidth: 2))

                Text(L10n.t("Покажите этот код собеседнику: по нему он добавит вас вместе с вашим ключом — без доверия серверу.",
                            "Show this code: it adds you together with your key — without trusting the server.", "Mostra questo codice: ti aggiunge insieme alla tua chiave, senza doversi fidare del server."))
                    .font(GasFont.text(14)).foregroundStyle(GasAppColor.textSecondary).multilineTextAlignment(.center)
                if let link {
                    ShareLink(item: Self.shareText(username: username, link: link)) {
                        Label(L10n.t("Поделиться ссылкой", "Share link", "Condividi link"), systemImage: "square.and.arrow.up")
                            .font(GasFont.text(16, .bold)).foregroundStyle(GasAppColor.accent)
                    }
                }
            }
            .padding(24)
        }
        .gasScreen()
        .toolbar { ToolbarItem(placement: .confirmationAction) { Button(L10n.t("Готово", "Done", "Fatto")) { dismiss() } } }
        .task {
            guard let messenger = try? CoreStore.shared.current() else { return }
            if let own = try? await Background.run({ () -> (String, FfiQrMatrix) in
                let uri = try messenger.ownContactLink()
                return (uri, try contactLinkQr(uri: uri))
            }) {
                link = own.0
                qr = own.1
            }
        }
    }
}

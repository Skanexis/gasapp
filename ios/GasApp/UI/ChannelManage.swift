// SPDX-License-Identifier: Apache-2.0

import PhotosUI
import SwiftUI
import UniformTypeIdentifiers
import UIKit

/// Управление своим каналом — то же, что у владельца на Android
/// (`ChannelActivity`, `ChannelForm`, `ChannelGate`): название и описание,
/// аватар, публичное имя, закрытый режим и заявки, приглашения,
/// администраторы, подписчики.
///
/// 🔐 Всё здесь — сетевые вызовы, которые сервер разрешает только
/// владельцу (иначе `PremiumRequired`); экран лишь не предлагает их
/// другим.
struct ChannelManageScreen: View {
    let channelId: String
    let onChanged: () -> Void

    @State private var channel: FfiChannel?
    @State private var title = ""
    @State private var about = ""
    @State private var handle = ""
    @State private var requests: [FfiChannelJoinRequest] = []
    @State private var invites: [String] = []
    @State private var admins: [FfiChannelAdmin] = []
    @State private var subscribers: [FfiChannelMember] = []
    @State private var banned: [FfiChannelMember] = []
    /// Выбор собеседника в администраторы.
    @State private var choosingAdmin = false
    @State private var avatarItem: PhotosPickerItem?
    @State private var confirmPublic = false
    @State private var confirmClose = false
    @State private var link: String?
    /// Ошибка действия — всплывающим окном: строка вверху формы была
    /// за пределами экрана, и казалось, что кнопка не работает.
    @State private var failure: String?
    @State private var removing: FfiChannelMember?
    @State private var note: String?
    @State private var working = false

    init(channelId: String, onChanged: @escaping () -> Void) {
        self.channelId = channelId
        self.onChanged = onChanged
    }

    var body: some View {
        Form {
            // Шапка: как канал видят читатели, и главное о нём одной строкой.
            Section {
                VStack(spacing: 10) {
                    PhotosPicker(selection: $avatarItem, matching: .images) {
                        ZStack(alignment: .bottomTrailing) {
                            if let channel {
                                ChannelAvatar(channel: channel, size: 84)
                            } else {
                                Avatar(name: title, size: 84)
                            }
                            Image(systemName: "camera.fill")
                                .font(.system(size: 13, weight: .bold))
                                .foregroundStyle(GasAppColor.accentOn)
                                .frame(width: 28, height: 28)
                                .background(Circle().fill(GasAppColor.accent))
                                .overlay(Circle().stroke(GasAppColor.bgCard, lineWidth: 2))
                        }
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel(L10n.t("Выбрать фото", "Choose photo", "Scegli foto"))
                    Text(channel?.title ?? title)
                        .font(GasFont.display(22)).foregroundStyle(GasAppColor.textPrimary)
                        .multilineTextAlignment(.center)
                    HStack(spacing: 8) {
                        modePill
                        Text(subscribersLabel).font(GasFont.text(13)).foregroundStyle(GasAppColor.textTertiary)
                    }
                    if channel?.avatar != nil {
                        Button(L10n.t("Убрать аватар", "Remove avatar", "Rimuovi avatar"), role: .destructive) { setAvatar(nil) }
                            .font(GasFont.text(14)).buttonStyle(.borderless)
                    }
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 6)
            }
            .listRowBackground(GasAppColor.bgCard)

            Group {
                // Сначала — то, что ждёт решения владельца.
                if channel?.closed == true, !requests.isEmpty {
                    Section {
                        ForEach(requests, id: \.accountId) { request in
                            HStack(spacing: 12) {
                                Avatar(name: request.username, size: 40)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text("@\(request.username)").font(GasFont.text(16, .semibold)).foregroundStyle(GasAppColor.textPrimary)
                                    Text(requestHint(request)).font(GasFont.text(12))
                                        .foregroundStyle(request.knownContact ? GasAppColor.ok : GasAppColor.textTertiary)
                                }
                                Spacer()
                                Button { answer(request, approve: false) } label: {
                                    Image(systemName: "xmark").font(.system(size: 14, weight: .bold))
                                        .foregroundStyle(GasAppColor.error)
                                        .frame(width: 36, height: 36)
                                        .background(Circle().fill(GasAppColor.error.opacity(0.14)))
                                }
                                .buttonStyle(.borderless)
                                .accessibilityLabel(L10n.t("Отклонить", "Decline", "Rifiuta"))
                                Button { answer(request, approve: true) } label: {
                                    Image(systemName: "checkmark").font(.system(size: 14, weight: .bold))
                                        .foregroundStyle(GasAppColor.accentOn)
                                        .frame(width: 36, height: 36)
                                        .background(Circle().fill(GasAppColor.ok))
                                }
                                .buttonStyle(.borderless)
                                .accessibilityLabel(L10n.t("Принять", "Approve", "Approva"))
                            }
                        }
                    } header: {
                        Text(L10n.t("Заявки ждут: \(requests.count)", "Requests waiting: \(requests.count)", "Richieste in attesa: \(requests.count)")).gasLabel()
                    } footer: {
                        Text(L10n.t("Принятый получает ключ чтения канала — забрать его обратно нельзя.",
                                    "Whoever you approve gets the channel read key — it cannot be taken back.",
                                    "Chi approvi riceve la chiave di lettura del canale e non si può revocare."))
                            .font(GasFont.caption).foregroundStyle(GasAppColor.textTertiary)
                    }
                }

                Section {
                    TextField(L10n.t("Название", "Title", "Titolo"), text: $title)
                        .font(GasFont.text(17, .semibold))
                    TextField(L10n.t("Описание", "Description", "Descrizione"), text: $about, axis: .vertical)
                        .lineLimit(2...6)
                    if infoChanged {
                        Button {
                            saveInfo()
                        } label: {
                            Label(L10n.t("Сохранить", "Save", "Salva"), systemImage: "checkmark")
                                .font(GasFont.text(16, .semibold))
                        }
                        .disabled(working || title.trimmingCharacters(in: .whitespaces).isEmpty)
                        .transition(.opacity)
                    }
                } header: {
                    Text(L10n.t("Канал", "Channel", "Canale")).gasLabel()
                }

                // Доступ: текущее состояние — и только подходящие к нему действия.
                Section {
                    if let current = channel?.handle {
                        LabeledContent(L10n.t("Публичное имя", "Public name", "Nome pubblico"), value: "@\(current)")
                        Button(L10n.t("Убрать публичное имя", "Remove the public name", "Rimuovi il nome pubblico")) { setHandle(nil) }
                    } else if channel?.closed == true {
                        Label(L10n.t("Вступление — по заявке", "Joining is by request", "Si entra su richiesta"), systemImage: "lock.fill")
                            .foregroundStyle(GasAppColor.ok)
                    } else {
                        if let link {
                            HStack {
                                Label(L10n.t("Ссылка канала", "Channel link", "Link del canale"), systemImage: "link")
                                Spacer()
                                ShareLink(item: ChannelLinks.webLink(from: link)) { Image(systemName: "square.and.arrow.up") }.buttonStyle(.borderless)
                            }
                        }
                        HStack(spacing: 4) {
                            Text("@").foregroundStyle(GasAppColor.textTertiary)
                            TextField(L10n.t("имя_канала", "channel_name", "nome_canale"), text: $handle)
                                .textInputAutocapitalization(.never).autocorrectionDisabled()
                            if !handle.isEmpty {
                                Button(L10n.t("Сделать публичным", "Make it public", "Rendilo pubblico")) { confirmPublic = true }
                                    .font(GasFont.text(14, .semibold))
                                    .buttonStyle(.borderless)
                                    .disabled(canonicalChannelHandle(text: handle) == nil)
                            }
                        }
                        Button {
                            confirmClose = true
                        } label: {
                            Label(L10n.t("Сделать вступление по заявке", "Make joining by request", "Rendi l’ingresso su richiesta"),
                                  systemImage: "lock")
                        }
                        .disabled(working || channel == nil)
                    }
                } header: {
                    Text(L10n.t("Доступ", "Access", "Accesso")).gasLabel()
                } footer: {
                    Text(accessFooter)
                        .font(GasFont.caption).foregroundStyle(GasAppColor.textTertiary)
                }

                if channel?.closed == true {
                    Section {
                        // Приглашение — «Приглашение 1 · …a97c», а не сырая
                        // ссылка gasapp://: хвост различает их между собой.
                        ForEach(Array(invites.enumerated()), id: \.element) { index, link in
                            HStack(spacing: 12) {
                                Image(systemName: "link")
                                    .font(.system(size: 14, weight: .bold))
                                    .foregroundStyle(GasAppColor.accentOn)
                                    .frame(width: 32, height: 32)
                                    .background(RoundedRectangle(cornerRadius: 9, style: .continuous).fill(GasAppColor.accent))
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(L10n.t("Приглашение \(index + 1)", "Invite \(index + 1)", "Invito \(index + 1)"))
                                        .font(GasFont.text(15, .semibold))
                                        .foregroundStyle(GasAppColor.textPrimary)
                                    Text("…" + String(link.suffix(6)))
                                        .font(.system(size: 12, design: .monospaced))
                                        .foregroundStyle(GasAppColor.textTertiary)
                                }
                                Spacer()
                                Button {
                                    // 🔐 Как всюду в приложении: только на этом устройстве (без
                                    // «Универсального буфера») и на минуту.
                                    UIPasteboard.general.setItems([[UTType.plainText.identifier: ChannelLinks.webLink(from: link)]],
                                                                  options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(60)])
                                    UINotificationFeedbackGenerator().notificationOccurred(.success)
                                } label: {
                                    Image(systemName: "doc.on.doc").font(.system(size: 15, weight: .semibold))
                                }
                                .buttonStyle(.borderless)
                                .accessibilityLabel(L10n.t("Скопировать", "Copy", "Copia"))
                                ShareLink(item: ChannelLinks.webLink(from: link)) {
                                    Image(systemName: "square.and.arrow.up").font(.system(size: 15, weight: .semibold))
                                }
                                .buttonStyle(.borderless)
                                .padding(.leading, 8)
                            }
                            .foregroundStyle(GasAppColor.accent)
                            .padding(.vertical, 2)
                            .swipeActions(edge: .trailing) {
                                Button(L10n.t("Отозвать", "Revoke", "Revoca"), role: .destructive) { revoke(link) }
                            }
                        }
                        Button { createInvite() } label: {
                            Label(L10n.t("Новое приглашение", "New invite", "Nuovo invito"), systemImage: "plus")
                        }
                    } header: {
                        Text(L10n.t("Приглашения", "Invites", "Inviti")).gasLabel()
                    } footer: {
                        Text(L10n.t("По ссылке-приглашению человек присылает заявку, а вступает — когда вы её примете. Свайп влево — отозвать.",
                                    "With an invite link a person sends a request and joins once you approve it. Swipe left to revoke.",
                                    "Con un link di invito una persona invia una richiesta ed entra quando la approvi. Scorri a sinistra per revocare."))
                            .font(GasFont.caption).foregroundStyle(GasAppColor.textTertiary)
                    }
                }

                Section {
                    ForEach(admins, id: \.verifyKey) { admin in
                        HStack(spacing: 12) {
                            Avatar(name: admin.label.isEmpty ? "A" : admin.label, size: 36)
                            Text(admin.label.isEmpty ? L10n.t("Администратор", "Admin", "Admin") : admin.label)
                            if !admin.active {
                                Text(L10n.t("ждёт", "pending", "in attesa")).font(GasFont.text(12)).foregroundStyle(GasAppColor.warn)
                            }
                            Spacer()
                        }
                        .swipeActions(edge: .trailing) {
                            Button(L10n.t("Снять", "Remove", "Rimuovi"), role: .destructive) { removeAdmin(admin) }
                        }
                    }
                    Button { choosingAdmin = true } label: {
                        Label(L10n.t("Назначить администратора", "Appoint an admin", "Nomina un admin"), systemImage: "person.badge.plus")
                            .font(GasFont.text(16, .semibold))
                    }
                } header: {
                    Text(L10n.t("Администраторы", "Admins", "Admin")).gasLabel()
                } footer: {
                    Text(L10n.t("Администратор публикует, правит и удаляет записи. Выберите собеседника — канал появится у него сам, уже с правом писать. Свайп влево — снять.",
                                "An admin publishes, edits and deletes posts. Pick a contact — the channel appears for them with posting rights. Swipe left to remove.",
                                "Un admin pubblica, modifica ed elimina i post. Scegli un contatto: il canale gli apparirà già con i permessi di pubblicazione. Scorri a sinistra per rimuoverlo."))
                        .font(GasFont.caption).foregroundStyle(GasAppColor.textTertiary)
                }

                Section {
                    if subscribers.isEmpty {
                        Text(L10n.t("Пока никого", "No one yet", "Ancora nessuno")).foregroundStyle(GasAppColor.textTertiary)
                    }
                    ForEach(subscribers, id: \.accountId) { member in
                        HStack(spacing: 12) {
                            Avatar(name: member.username, size: 36)
                            Text("@\(member.username)")
                            Spacer()
                        }
                        .swipeActions(edge: .trailing) {
                            Button(L10n.t("Удалить", "Remove", "Rimuovi"), role: .destructive) { removing = member }
                        }
                    }
                } header: {
                    Text(L10n.t("Подписчики", "Subscribers", "Iscritti") + (subscribers.isEmpty ? "" : " · \(subscribers.count)")).gasLabel()
                } footer: {
                    if !subscribers.isEmpty {
                        Text(L10n.t("Свайп влево — удалить подписчика.", "Swipe left to remove a subscriber.", "Scorri a sinistra per rimuovere un iscritto."))
                    }
                }

                if !banned.isEmpty {
                    Section(L10n.t("Удалённые", "Removed", "Rimosso")) {
                        ForEach(banned, id: \.accountId) { member in
                            HStack {
                                Text("@\(member.username)")
                                Spacer()
                                Button(L10n.t("Разрешить заявку", "Allow requests", "Consenti richieste")) { restore(member) }
                                    .buttonStyle(.borderless)
                            }
                        }
                    }
                }
            }
            .listRowBackground(GasAppColor.bgCard)
        }
        .gasGrouped()
        .scrollContentBackground(.hidden)
        .background(GasAppColor.bgBase.ignoresSafeArea())
        // Итог действия — плашкой снизу, сама исчезает: видна, где бы ни
        // была прокрутка.
        .overlay(alignment: .bottom) {
            if let note {
                Label(note, systemImage: "checkmark.circle.fill")
                    .font(GasFont.text(15, .semibold))
                    .foregroundStyle(GasAppColor.textPrimary)
                    .padding(.horizontal, 18).padding(.vertical, 12)
                    .background(Capsule().fill(GasAppColor.bgRaised))
                    .overlay(Capsule().stroke(GasAppColor.ok.opacity(0.6), lineWidth: 1))
                    .padding(.bottom, 20)
                    .transition(.move(edge: .bottom).combined(with: .opacity))
            }
        }
        .overlay {
            if working {
                ProgressView().tint(GasAppColor.accent)
                    .padding(18)
                    .background(RoundedRectangle(cornerRadius: 16).fill(GasAppColor.bgRaised.opacity(0.95)))
            }
        }
        .animation(.easeInOut(duration: 0.25), value: note)
        .animation(.easeInOut(duration: 0.2), value: infoChanged)
        .animation(.easeInOut(duration: 0.2), value: requests.count)
        .animation(.easeInOut(duration: 0.2), value: working)
        .navigationTitle(L10n.t("Управление", "Manage", "Gestisci"))
        .navigationBarTitleDisplayMode(.inline)
        .confirmationDialog(L10n.t("Сделать канал публичным?", "Make the channel public?", "Rendere pubblico il canale?"),
                            isPresented: $confirmPublic, titleVisibility: .visible) {
            Button(L10n.t("Сделать публичным", "Make it public", "Rendilo pubblico")) { setHandle(handle) }
        } message: {
            Text(L10n.t("Сервер получит ключ чтения и сможет читать этот канал, его записи и файлы. Вернуть канал в закрытые можно, но знание сервера назад не забрать.",
                        "The server receives the read key and will be able to read this channel, its posts and files. You can make it private again, but that knowledge cannot be taken back.", "Il server riceve la chiave di lettura e potrà leggere questo canale, i suoi post e i file. Puoi renderlo di nuovo privato, ma ciò che il server ha visto non si può cancellare."))
        }
        .confirmationDialog(L10n.t("Закрыть канал?", "Close the channel?", "Chiudere il canale?"),
                            isPresented: $confirmClose, titleVisibility: .visible) {
            Button(L10n.t("Закрыть", "Close", "Chiudi"), role: .destructive) { setClosed(true) }
        } message: {
            Text(L10n.t("В закрытый канал вступают по заявке: вы одобряете каждого. Ключ канала сразу сменится — по старой ссылке новые записи не откроются; нынешние подписчики остаются. Сделать канал снова открытым нельзя.",
                        "A closed channel is joined by request: you approve each person. The channel key changes at once, so the old link no longer opens new posts; current subscribers stay. A closed channel cannot be made open again.",
                        "In un canale chiuso si entra su richiesta: approvi ogni persona. La chiave del canale cambia subito, quindi il vecchio link non apre più i nuovi post; gli iscritti attuali restano. Un canale chiuso non può tornare aperto."))
        }
        .alert(L10n.t("Не получилось", "Didn’t work", "Non ha funzionato"),
               isPresented: Binding(get: { failure != nil }, set: { if !$0 { failure = nil } })) {
            Button("OK", role: .cancel) { failure = nil }
        } message: {
            Text(failure ?? "")
        }
        .confirmationDialog(L10n.t("Удалить подписчика?", "Remove the subscriber?", "Rimuovere l’iscritto?"), isPresented: Binding(
            get: { removing != nil }, set: { if !$0 { removing = nil } }
        ), titleVisibility: .visible) {
            Button(L10n.t("Удалить", "Remove", "Rimuovi"), role: .destructive) { if let removing { remove(removing) } }
        } message: {
            Text(L10n.t("Ключ канала сменится: новые записи удалённый не прочтёт. То, что вышло раньше, он уже читал.",
                        "The channel key changes: they will not read new posts. What was published before, they have already read.", "La chiave del canale cambia: non leggerà i nuovi post. Ciò che è stato pubblicato prima l’ha già letto."))
        }
        .sheet(isPresented: $choosingAdmin) {
            NavigationStack {
                ContactPickerSheet(
                    title: L10n.t("Кого назначить", "Appoint whom", "Chi nominare"),
                    exclude: Set(admins.filter(\.active).map(\.label))
                ) { name in
                    choosingAdmin = false
                    appoint(name)
                }
            }
            .presentationDetents([.medium, .large])
        }
        .onChange(of: avatarItem) { _, item in
            guard let item else { return }
            Task {
                // Аватар — квадрат 512 точек: в списке он кружок, а исходный
                // снимок каждый читатель качал бы целиком.
                if let raw = try? await item.loadTransferable(type: Data.self),
                   let clean = PhotoStore.squareJPEG(raw, side: 512, limit: 250_000) {
                    setAvatar(clean)
                }
                avatarItem = nil
            }
        }
        .task { await load() }
    }

    private var infoChanged: Bool {
        guard let channel else { return false }
        return title.trimmingCharacters(in: .whitespacesAndNewlines) != channel.title
            || about.trimmingCharacters(in: .whitespacesAndNewlines) != channel.description
    }

    private var subscribersLabel: String {
        let count = channel?.subscribers ?? UInt64(subscribers.count)
        return L10n.t("подписчиков: \(count)", "subscribers: \(count)", "iscritti: \(count)")
    }

    @ViewBuilder
    private var modePill: some View {
        let (text, icon, color): (String, String, Color) = {
            if channel?.handle != nil { return (L10n.t("Публичный", "Public", "Pubblico"), "at", GasAppColor.info) }
            if channel?.closed == true { return (L10n.t("По заявке", "By request", "Su richiesta"), "lock.fill", GasAppColor.ok) }
            return (L10n.t("По ссылке", "By link", "Tramite link"), "link", GasAppColor.accent)
        }()
        Label(text, systemImage: icon)
            .font(GasFont.text(12, .semibold))
            .foregroundStyle(color)
            .padding(.horizontal, 10).padding(.vertical, 4)
            .background(Capsule().fill(color.opacity(0.14)))
    }

    private var accessFooter: String {
        if channel?.handle != nil {
            return L10n.t("Публичный канал находят по @имени. Сервер получил ключ чтения и может читать записи — но не подделать их. Закрыть такой канал можно, только убрав имя.",
                          "A public channel is found by its @name. The server has the read key and can read posts — but not forge them. To close it, remove the name first.",
                          "Un canale pubblico si trova tramite il suo @nome. Il server ha la chiave di lettura e può leggere i post, ma non falsificarli. Per chiuderlo, rimuovi prima il nome.")
        }
        if channel?.closed == true {
            return L10n.t("Закрытый канал: вступают по заявке, сервер отдаёт записи только участникам. Открытым его уже не сделать.",
                          "Closed channel: people join by request, and the server gives posts only to members. It can’t be made open again.",
                          "Canale chiuso: si entra su richiesta e il server fornisce i post solo ai membri. Non può tornare aperto.")
        }
        return L10n.t("Сейчас канал читает любой, у кого есть ссылка. Можно дать ему @имя для поиска или сделать вступление по заявке — но не то и другое сразу.",
                      "Right now anyone with the link can read the channel. You can give it an @name for search or make joining by request — but not both.",
                      "Ora chiunque abbia il link può leggere il canale. Puoi dargli un @nome per la ricerca o rendere l’ingresso su richiesta, ma non entrambe le cose.")
    }

    private func requestHint(_ request: FfiChannelJoinRequest) -> String {
        if request.knownContact { return L10n.t("в ваших контактах", "in your contacts", "nei tuoi contatti") }
        if request.inKeyLog { return L10n.t("ключ в журнале ключей", "key is in the key log", "la chiave è nel registro delle chiavi") }
        return L10n.t("незнакомый аккаунт", "unknown account", "account sconosciuto")
    }

    // MARK: - Ядро

    private func load() async {
        guard let messenger = try? CoreStore.shared.current() else { return }
        let id = channelId
        let now = CoreStore.nowMillis
        if let fresh = try? await Background.run({ try messenger.channel(channelId: id) }) {
            channel = fresh
            title = fresh.title
            about = fresh.description
        }
        invites = (try? await Background.run { try messenger.channelInvites(channelId: id) }) ?? []
        link = try? await Background.run { try messenger.channelLink(channelId: id) }
        admins = (try? await Background.run { try messenger.channelAdmins(channelId: id) }) ?? []
        if channel?.closed == true {
            requests = (try? await Background.run { try messenger.channelJoinRequests(channelId: id, nowMillis: now) }) ?? []
        } else {
            requests = []
        }
        subscribers = (try? await Background.run { try messenger.channelSubscribers(channelId: id, after: nil, nowMillis: now) }) ?? []
        banned = (try? await Background.run { try messenger.channelBanned(channelId: id, nowMillis: now) }) ?? []
    }

    /// Общий путь: сетевой вызов, сообщение об итоге, перечитывание.
    private func run(_ done: String, _ action: @escaping @Sendable (Messenger) throws -> Void) {
        guard let messenger = try? CoreStore.shared.current() else { return }
        working = true
        Task {
            // Tor ещё подключается (вернулись из фона) — дождаться, а не
            // отказать сразу: при закрытом маршруте запрос не уходит вовсе.
            await NetworkController.shared.awaitRoute(upTo: 30)
            do {
                try await Background.run { try action(messenger) }
                note = done
                onChanged()
                Task {
                    try? await Task.sleep(nanoseconds: 2_500_000_000)
                    if note == done { note = nil }
                }
            } catch let error as FfiError {
                failure = Self.explain(error)
            } catch {
                failure = L10n.t("Не получилось. Попробуйте ещё раз.", "That didn’t work. Try again.", "Non ha funzionato. Riprova.")
            }
            working = false
            await load()
        }
    }

    static func explain(_ error: FfiError) -> String {
        switch error {
        case .PeerUnconfirmed, .IdentityChanged:
            return L10n.t("Ключ собеседника не сверен. Напишите ему или сверьте код безопасности — и назначьте снова.",
                          "This contact’s key isn’t verified. Message them or compare the safety number, then try again.",
                          "La chiave del contatto non è verificata. Scrivigli o confronta il numero di sicurezza, poi riprova.")
        case .UsernameTaken:
            return L10n.t("Это имя уже занято.", "That name is taken.", "Questo nome è già in uso.")
        case .InvalidArgument:
            return L10n.t("Проверьте введённое: так не получится.", "Check what you entered: that won’t work.", "Controlla cosa hai inserito: così non funziona.")
        case .PremiumRequired:
            return L10n.t("Это может только владелец канала.", "Only the channel owner can do this.", "Solo il proprietario del canale può farlo.")
        default:
            return L10n.t("Нет связи с сервером. Попробуйте ещё раз.", "No connection to the server. Try again.", "Nessuna connessione al server. Riprova.")
        }
    }

    private func saveInfo() {
        let id = channelId
        let newTitle = title.trimmingCharacters(in: .whitespacesAndNewlines)
        let newAbout = about.trimmingCharacters(in: .whitespacesAndNewlines)
        run(L10n.t("Сохранено", "Saved", "Salvato")) {
            _ = try $0.updateChannel(channelId: id, title: newTitle, description: newAbout, nowMillis: CoreStore.nowMillis)
        }
    }

    private func setAvatar(_ image: Data?) {
        let id = channelId
        run(image == nil ? L10n.t("Аватар убран", "Avatar removed", "Avatar rimosso") : L10n.t("Аватар обновлён", "Avatar updated", "Avatar aggiornato")) {
            _ = try $0.setChannelAvatar(channelId: id, image: image, nowMillis: CoreStore.nowMillis)
            Task { @MainActor in PhotoStore.shared.channelAvatarChanged(id, image: image) }
        }
    }

    private func setHandle(_ value: String?) {
        let id = channelId
        let name = value?.trimmingCharacters(in: .whitespaces).lowercased()
        run(name == nil ? L10n.t("Канал больше не публичный", "The channel is no longer public", "Il canale non è più pubblico")
                        : L10n.t("Канал публичный", "The channel is public", "Il canale è pubblico")) {
            _ = try $0.setChannelHandle(channelId: id, handle: name, nowMillis: CoreStore.nowMillis)
        }
        handle = ""
    }

    private func setClosed(_ closed: Bool) {
        let id = channelId
        run(closed ? L10n.t("Вступление — по заявке", "Joining is by request", "Si entra su richiesta")
                   : L10n.t("Вступление — по ссылке", "Joining is by link", "Si entra tramite link")) {
            _ = try $0.setChannelClosed(channelId: id, closed: closed, nowMillis: CoreStore.nowMillis)
        }
    }

    private func answer(_ request: FfiChannelJoinRequest, approve: Bool) {
        let id = channelId
        let account = request.accountId
        run(approve ? L10n.t("Заявка принята", "Request approved", "Richiesta approvata") : L10n.t("Заявка отклонена", "Request declined", "Richiesta rifiutata")) {
            try $0.answerChannelJoin(channelId: id, accountId: account, approve: approve, nowMillis: CoreStore.nowMillis)
        }
    }

    private func createInvite() {
        let id = channelId
        run(L10n.t("Приглашение создано", "Invite created", "Invito creato")) {
            _ = try $0.createChannelInvite(channelId: id, nowMillis: CoreStore.nowMillis)
        }
    }

    private func revoke(_ link: String) {
        let id = channelId
        run(L10n.t("Приглашение отозвано", "Invite revoked", "Invito revocato")) {
            try $0.revokeChannelInvite(channelId: id, link: link, nowMillis: CoreStore.nowMillis)
        }
    }

    /// Назначить собеседника — без заявки (`appointChannelAdmin`): ключ
    /// уходит ему в переписке, канал у него появляется сам.
    private func appoint(_ username: String) {
        let id = channelId
        run(L10n.t("@\(username) — администратор", "@\(username) is now an admin", "@\(username) è ora admin")) {
            _ = try $0.appointChannelAdmin(channelId: id, peerUsername: username, nowMillis: CoreStore.nowMillis)
        }
    }

    private func removeAdmin(_ admin: FfiChannelAdmin) {
        let id = channelId
        let key = admin.verifyKey
        run(L10n.t("Администратор снят", "Admin removed", "Admin rimosso")) {
            _ = try $0.removeChannelAdmin(channelId: id, verifyKey: key, nowMillis: CoreStore.nowMillis)
        }
    }

    private func remove(_ member: FfiChannelMember) {
        let id = channelId
        let account = member.accountId
        removing = nil
        run(L10n.t("Подписчик удалён, ключ канала сменится", "Subscriber removed; the channel key will change", "Iscritto rimosso; la chiave del canale cambierà")) {
            try $0.removeChannelSubscriber(channelId: id, accountId: account, restore: false, nowMillis: CoreStore.nowMillis)
        }
    }

    private func restore(_ member: FfiChannelMember) {
        let id = channelId
        let account = member.accountId
        run(L10n.t("Заявка снова разрешена", "Requests allowed again", "Richieste di nuovo consentite")) {
            try $0.removeChannelSubscriber(channelId: id, accountId: account, restore: true, nowMillis: CoreStore.nowMillis)
        }
    }
}

/// Выбор собеседника из своих контактов — для назначения администратором.
struct ContactPickerSheet: View {
    let title: String
    /// Кого не предлагать (уже назначенные — по имени).
    let exclude: Set<String>
    let onPick: (String) -> Void

    @State private var contacts: [FfiContact] = []
    @State private var query = ""
    @State private var loaded = false
    @Environment(\.dismiss) private var dismiss

    private var shown: [FfiContact] {
        let needle = query.trimmingCharacters(in: .whitespaces).lowercased()
        return contacts.filter { contact in
            guard let name = contact.username, !exclude.contains(name) else { return false }
            return needle.isEmpty || name.contains(needle)
        }
    }

    var body: some View {
        List {
            if loaded && shown.isEmpty {
                Group {
                    if contacts.isEmpty {
                        QuietEmpty(icon: "person.2",
                                   title: L10n.t("Контактов пока нет", "No contacts yet", "Ancora nessun contatto"),
                                   text: L10n.t("Добавьте человека по ссылке или QR.", "Add someone by link or QR.",
                                                "Aggiungi qualcuno tramite link o QR."))
                    } else {
                        QuietEmpty(icon: "magnifyingglass",
                                   title: L10n.t("Никого не нашлось", "No one found", "Nessuno trovato"))
                    }
                }
                .listRowBackground(Color.clear)
                .listRowSeparator(.hidden)
            }
            ForEach(shown, id: \.accountId) { contact in
                let name = contact.username ?? ""
                Button { onPick(name) } label: {
                    HStack(spacing: 12) {
                        Avatar(name: name, size: 40)
                        VStack(alignment: .leading, spacing: 2) {
                            Text("@\(name)").font(GasFont.text(16, .semibold)).foregroundStyle(GasAppColor.textPrimary)
                            if contact.verified {
                                Label(L10n.t("ключ сверен", "key verified", "chiave verificata"), systemImage: "checkmark.seal.fill")
                                    .font(GasFont.text(12)).foregroundStyle(GasAppColor.ok)
                            }
                        }
                        Spacer()
                        Image(systemName: "person.badge.plus").foregroundStyle(GasAppColor.accent)
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .listRowBackground(GasAppColor.bgCard)
            }
        }
        .gasGrouped()
        .scrollContentBackground(.hidden)
        .background(GasAppColor.bgBase.ignoresSafeArea())
        .searchable(text: $query, prompt: L10n.t("Имя", "Name", "Nome"))
        .navigationTitle(title)
        .navigationBarTitleDisplayMode(.inline)
        // Панель с фоном: без него список уезжал под заголовок и текст
        // наезжал на текст (как в профиле собеседника, видео 2026-12-13).
        .toolbarBackground(GasAppColor.bgBase, for: .navigationBar)
        .toolbarColorScheme(.dark, for: .navigationBar)
        .presentationBackground(GasAppColor.bgBase)
        .toolbar {
            ToolbarItem(placement: .cancellationAction) {
                Button(L10n.t("Отмена", "Cancel", "Annulla")) { dismiss() }
            }
        }
        .task {
            guard let messenger = try? CoreStore.shared.current() else { return }
            let all = (try? await Background.run { try messenger.contacts() }) ?? []
            contacts = all.filter { !$0.replaced && !$0.keyChanged && $0.username != nil }
                .sorted { ($0.username ?? "") < ($1.username ?? "") }
            loaded = true
        }
    }
}

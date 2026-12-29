// SPDX-License-Identifier: Apache-2.0

import PhotosUI
import SwiftUI
import UniformTypeIdentifiers

/// Канал — аналог `ChannelActivity`: лента записей, реакции, медиа;
/// владелец и админы публикуют.
struct ChannelScreen: View {
    @Environment(AppModel.self) private var model
    let channelId: String
    let title: String

    @State private var channel: FfiChannel?
    @State private var posts: [FfiChannelPost] = []
    @State private var draft = ""
    /// Идущий поиск: новый отменяет прежний.
    @State private var searchTask: Task<Void, Never>?
    @State private var sending = false
    @State private var showInfo = false
    @State private var showManage = false
    /// Заявки на вступление в закрытый канал — владельцу, прямо в канале.
    @State private var joinRequests = 0
    @State private var message: String?
    /// Поиск по сохранённым записям — без сети (`searchChannelPosts`).
    @State private var query = ""
    @State private var found: [FfiChannelPost]?
    @State private var loadingOlder = false
    @State private var historyEnded = false
    @State private var editing: FfiChannelPost?
    @State private var editText = ""
    /// Чужая ссылка из записи — откроется в браузере после вопроса.
    @State private var pendingLink: String?
    @State private var deleting: FfiChannelPost?
    @State private var pickingPhotos = false
    @State private var picked: [PhotosPickerItem] = []
    /// Камера или правка выбранных фото.
    @State private var attach: AttachFlow?
    @State private var attached: [Data] = []
    /// Запись, к которой прокрутили (закреплённая): подсвечена на миг.
    @State private var highlighted: UInt64?
    /// Первое чтение из базы прошло — «Записей пока нет» не мигает.
    @State private var loaded = false
    /// Свои реакции в пути: ядро запишет их только после ответа сервера,
    /// и до того перечитывание вернуло бы прежние.
    @State private var pendingReactions: [UInt64: PendingChannelReaction] = [:]
    @State private var reactionTurn = 0
    @State private var pinTurn = 0
    @Environment(\.dismiss) private var dismiss

    init(channelId: String, title: String) {
        self.channelId = channelId
        self.title = title
    }

    private var canPost: Bool { channel?.role == .owner || channel?.role == .admin }
    /// Править, закреплять и удалять записи сервер разрешает только владельцу.
    private var isOwner: Bool { channel?.role == .owner }
    private var shown: [FfiChannelPost] { found ?? posts }

    /// Лента по порядку публикации: старые сверху, новые снизу — у поля
    /// ввода, как в переписке; «Показать раньше» — над самой старой.
    /// По дням, с разделителем «Сегодня» / «Вчера» / дата: у записи
    /// тогда только часы, и «2  2 dic» (просмотры рядом с датой) больше
    /// не читается как одно число.
    private var feed: [FeedDay] {
        let calendar = Calendar.current
        var days: [FeedDay] = []
        for post in shown.sorted(by: { $0.seq < $1.seq }) {
            let day = calendar.startOfDay(for: Date(timeIntervalSince1970: TimeInterval(post.createdAtMillis) / 1000))
            if let last = days.last, last.day == day {
                days[days.count - 1].posts.append(post)
            } else {
                days.append(FeedDay(day: day, posts: [post]))
            }
        }
        return days
    }

    struct FeedDay: Identifiable {
        let day: Date
        var posts: [FfiChannelPost]
        var id: Date { day }
    }

    private var pinnedPost: FfiChannelPost? {
        guard let seq = channel?.pinnedSeq, seq != 0 else { return nil }
        return posts.first { $0.seq == seq }
    }

    private static let bottomId = "channel-bottom"

    var body: some View {
        VStack(spacing: 0) {
            // Заявки ждут решения — видно сразу, а не только в «Управлении».
            if isOwner && joinRequests > 0 {
                Button { showManage = true } label: {
                    HStack(spacing: 10) {
                        Image(systemName: "person.crop.circle.badge.questionmark")
                            .font(.system(size: 18, weight: .semibold))
                        Text(L10n.t("Заявки на вступление: \(joinRequests)", "Join requests: \(joinRequests)", "Richieste di accesso: \(joinRequests)"))
                            .font(GasFont.text(15, .semibold))
                        Spacer()
                        Text(L10n.t("Открыть", "Open", "Apri")).font(GasFont.text(14, .semibold))
                        Image(systemName: "chevron.right").font(.system(size: 12, weight: .bold))
                    }
                    .foregroundStyle(GasAppColor.accentOn)
                    .padding(.horizontal, 16).padding(.vertical, 12)
                    .background(GasAppColor.accent)
                }
                .buttonStyle(.plain)
            }
            ScrollViewReader { proxy in
                VStack(spacing: 0) {
                    // Закреплённая — полоской сверху, как в Telegram:
                    // нажать — прокрутить к ней.
                    if let pinned = pinnedPost, found == nil {
                        PinnedStrip(post: pinned) {
                            withAnimation(.easeInOut(duration: 0.3)) { proxy.scrollTo(pinned.seq, anchor: .center) }
                            highlighted = pinned.seq
                        }
                        .transition(.move(edge: .top).combined(with: .opacity))
                    }
                    ScrollView {
                        LazyVStack(spacing: 10) {
                            if found == nil && !posts.isEmpty && !historyEnded {
                                Button { loadOlder() } label: {
                                    HStack(spacing: 8) {
                                        if loadingOlder {
                                            ProgressView().tint(GasAppColor.accent).controlSize(.small)
                                        } else {
                                            Image(systemName: "arrow.up").font(.system(size: 12, weight: .bold))
                                        }
                                        Text(L10n.t("Показать раньше", "Show earlier", "Mostra precedenti"))
                                            .font(GasFont.text(14, .semibold))
                                    }
                                    .foregroundStyle(GasAppColor.accent)
                                    .padding(.horizontal, 16).padding(.vertical, 9)
                                    .background(Capsule().fill(GasAppColor.bgHover))
                                    .overlay(Capsule().strokeBorder(Color.white.opacity(0.08), lineWidth: 1))
                                }
                                .buttonStyle(PressScale())
                                .disabled(loadingOlder)
                                .padding(.top, 4)
                            }
                            if shown.isEmpty && loaded {
                                VStack(spacing: 12) {
                                    Image(systemName: found == nil ? "megaphone.fill" : "magnifyingglass")
                                        .font(.system(size: 26, weight: .semibold))
                                        .foregroundStyle(GasAppColor.accentOn)
                                        .frame(width: 60, height: 60)
                                        .background(Circle().fill(GasAppColor.accent))
                                    Text(found == nil ? L10n.t("Записей пока нет", "No posts yet", "Ancora nessun post")
                                                      : L10n.t("Ничего не нашлось", "Nothing found", "Nessun risultato"))
                                        .font(GasFont.text(17, .bold)).foregroundStyle(GasAppColor.textPrimary)
                                    if found == nil && canPost {
                                        Text(L10n.t("Первая запись — в поле ниже. Подписчики увидят её сразу.",
                                                    "Write the first post below. Subscribers will see it right away.",
                                                    "Scrivi il primo post qui sotto. Gli iscritti lo vedranno subito."))
                                            .font(GasFont.text(14)).foregroundStyle(GasAppColor.textTertiary)
                                            .multilineTextAlignment(.center)
                                    }
                                }
                                .padding(.top, 48).padding(.horizontal, 24)
                            }
                            ForEach(feed) { day in
                                DaySeparator(date: day.day)
                                ForEach(day.posts, id: \.seq) { post in
                                    ChannelPostView(channelId: channelId, post: post, channel: channel, title: title,
                                                    pinned: channel?.pinnedSeq == post.seq,
                                                    highlighted: highlighted == post.seq) { emoji in
                                        react(post, emoji)
                                    }
                                    // Запись перерисовывается, только когда
                                    // изменилось то, что она показывает (как
                                    // пузырь в переписке).
                                    .equatable()
                                    .id(post.seq)
                                    .contextMenu { postMenu(post) }
                                    .transition(.asymmetric(insertion: .move(edge: .bottom).combined(with: .opacity),
                                                            removal: .opacity))
                                }
                            }
                            Color.clear.frame(height: 1).id(Self.bottomId)
                        }
                        .padding(.horizontal, 12).padding(.vertical, 8)
                    }
                    .defaultScrollAnchor(.bottom)
                    .scrollDismissesKeyboard(.interactively)
                    .refreshable { await sync() }
                    // Новая запись — вниз, к ней.
                    .onChange(of: posts.last?.seq) { old, new in
                        guard found == nil, let new, new != old else { return }
                        withAnimation(.snappy(duration: 0.3)) { proxy.scrollTo(Self.bottomId, anchor: .bottom) }
                    }
                }
                .animation(.snappy(duration: 0.25), value: pinnedPost?.seq)
            }
            .onChange(of: highlighted) { _, seq in
                guard seq != nil else { return }
                Task {
                    try? await Task.sleep(nanoseconds: 1_400_000_000)
                    withAnimation(.easeOut(duration: 0.4)) { highlighted = nil }
                }
            }

            if let message {
                HStack(spacing: 8) {
                    Image(systemName: "exclamationmark.circle.fill")
                    Text(message).font(GasFont.text(13, .semibold))
                    Spacer(minLength: 0)
                    Button { self.message = nil } label: { Image(systemName: "xmark").font(.system(size: 11, weight: .bold)) }
                        .accessibilityLabel(L10n.t("Закрыть", "Close", "Chiudi"))
                }
                .foregroundStyle(GasAppColor.warn)
                .padding(.horizontal, 14).padding(.vertical, 8)
                .background(GasAppColor.warn.opacity(0.12))
                .transition(.move(edge: .bottom).combined(with: .opacity))
            }
            if channel?.keyMissing == true {
                Banner(title: L10n.t("Нет ключа канала", "Channel key missing", "Manca la chiave del canale"),
                       message: L10n.t("Новые записи не прочитать: попросите у владельца новую ссылку.",
                                       "New posts can’t be read: ask the owner for a new link.", "I nuovi post non si possono leggere: chiedi un nuovo link al proprietario."), tone: .warn)
                    .padding(12)
            }
            if canPost { composer }
        }
        .animation(.snappy(duration: 0.25), value: message)
        // Ночное небо за сообщениями (`ChatWallpaper`).
        .background { ChatWallpaper().ignoresSafeArea() }
        .gasScreen()
        .gasPushed()
        .navigationTitle(title)
        // Ссылка в записи: GasApp — в приложении, чужая — браузер после
        // вопроса с адресом целиком (аудит 2026-11-28, как в чате).
        .environment(\.openURL, OpenURLAction { url in
            if model.route(url) { return .handled }
            guard WebLink.isWeb(url) else { return .discarded }
            pendingLink = url.absoluteString
            return .handled
        })
        .confirmationDialog(L10n.t("Открыть ссылку?", "Open the link?", "Aprire il link?"), isPresented: Binding(
            get: { pendingLink != nil }, set: { if !$0 { pendingLink = nil } }
        ), titleVisibility: .visible) {
            Button(L10n.t("Открыть", "Open", "Apri")) {
                if let link = pendingLink, let url = URL(string: link), WebLink.isWeb(url) {
                    UIApplication.shared.open(url)
                }
                pendingLink = nil
            }
        } message: {
            Text(pendingLink ?? "")
        }
        .navigationBarTitleDisplayMode(.inline)
        .searchable(text: $query, prompt: L10n.t("Поиск по каналу", "Search the channel", "Cerca nel canale"))
        .onChange(of: query) { _, text in search(text) }
        .toolbar {
            // Шапка канала: аватар, имя и подписчики — нажать, сведения.
            ToolbarItem(placement: .principal) {
                Button { showInfo = true } label: {
                    HStack(spacing: 8) {
                        if let channel {
                            ChannelAvatar(channel: channel, size: 30)
                        } else {
                            Avatar(name: title, size: 30)
                        }
                        VStack(alignment: .leading, spacing: 0) {
                            HStack(spacing: 4) {
                                Text(channel?.title ?? title)
                                    .font(GasFont.text(16, .bold))
                                    .foregroundStyle(GasAppColor.textPrimary)
                                    .lineLimit(1)
                                if channel?.closed == true {
                                    Image(systemName: "lock.fill").font(.system(size: 10, weight: .bold))
                                        .foregroundStyle(GasAppColor.textTertiary)
                                }
                            }
                            if let channel {
                                Text(L10n.t("подписчиков: \(channel.subscribers)", "\(channel.subscribers) subscribers",
                                            "\(channel.subscribers) iscritti"))
                                    .font(GasFont.text(12))
                                    .foregroundStyle(GasAppColor.textTertiary)
                                    .lineLimit(1)
                                    .contentTransition(.numericText())
                            }
                        }
                    }
                }
                .buttonStyle(.plain)
                .accessibilityLabel(channel?.title ?? title)
            }
            if isOwner {
                ToolbarItem(placement: .topBarTrailing) {
                    Button { showManage = true } label: { Image(systemName: "slider.horizontal.3") }
                        .accessibilityLabel(L10n.t("Управление каналом", "Manage the channel", "Gestisci il canale"))
                }
            }
            ToolbarItem(placement: .topBarTrailing) {
                Button { showInfo = true } label: { Image(systemName: "info.circle") }
            }
        }
        .sheet(isPresented: $showManage, onDismiss: { Task { await reload(); await loadJoinRequests() } }) {
            NavigationStack {
                ChannelManageScreen(channelId: channelId) { Task { await reload() } }
                    .toolbar { ToolbarItem(placement: .confirmationAction) { Button(L10n.t("Готово", "Done", "Fatto")) { showManage = false } } }
            }
        }
        .alert(L10n.t("Править запись", "Edit post", "Modifica post"), isPresented: Binding(
            get: { editing != nil }, set: { if !$0 { editing = nil } }
        )) {
            TextField(L10n.t("Текст", "Text", "Testo"), text: $editText, axis: .vertical)
            Button(L10n.t("Сохранить", "Save", "Salva")) { saveEdit() }
            Button(L10n.t("Отмена", "Cancel", "Annulla"), role: .cancel) { editing = nil }
        }
        .confirmationDialog(L10n.t("Удалить запись?", "Delete the post?", "Eliminare il post?"), isPresented: Binding(
            get: { deleting != nil }, set: { if !$0 { deleting = nil } }
        ), titleVisibility: .visible) {
            Button(L10n.t("Удалить у всех", "Delete for everyone", "Elimina per tutti"), role: .destructive) { deletePost() }
        } message: {
            Text(L10n.t("Запись и её файлы удалятся с сервера. У тех, кто уже открыл канал, копия может остаться.",
                        "The post and its files are deleted from the server. People who already opened the channel may still have a copy.", "Il post e i suoi file vengono eliminati dal server. Chi ha già aperto il canale potrebbe averne ancora una copia."))
        }
        .sheet(isPresented: $showInfo) {
            NavigationStack {
                ChannelInfoSheet(channelId: channelId) { left in
                    if left { dismiss() } else { Task { await reload() } }
                }
            }
        }
        .task { await sync() }
    }

    @ViewBuilder
    private func postMenu(_ post: FfiChannelPost) -> some View {
        if !post.text.isEmpty {
            Button {
                // 🔐 Только на этом устройстве и на минуту, как в переписке.
                UIPasteboard.general.setItems([[UTType.plainText.identifier: post.text]],
                                              options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(60)])
            } label: {
                Label(L10n.t("Скопировать текст", "Copy text", "Copia testo"), systemImage: "doc.on.doc")
            }
        }
        if isOwner {
            Button { editText = post.text; editing = post } label: { Label(L10n.t("Править", "Edit", "Modifica"), systemImage: "pencil") }
            if channel?.pinnedSeq == post.seq {
                Button { pin(0) } label: { Label(L10n.t("Открепить", "Unpin", "Sblocca"), systemImage: "pin.slash") }
            } else {
                Button { pin(post.seq) } label: { Label(L10n.t("Закрепить", "Pin", "Fissa"), systemImage: "pin") }
            }
            Button(role: .destructive) { deleting = post } label: { Label(L10n.t("Удалить", "Delete", "Elimina"), systemImage: "trash") }
        }
    }

    private var canPublish: Bool {
        !sending && !(draft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && attached.isEmpty)
    }

    /// Поле новой записи — того же вида, что в переписке.
    private var composer: some View {
        VStack(spacing: 8) {
            if !attached.isEmpty {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 8) {
                        ForEach(Array(attached.enumerated()), id: \.offset) { index, data in
                            ZStack(alignment: .topTrailing) {
                                if let image = DataThumbnails.shared.image(data) {
                                    Image(uiImage: image).resizable().scaledToFill()
                                        .frame(width: 64, height: 64)
                                        .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                                }
                                Button { attached.remove(at: index) } label: {
                                    Image(systemName: "xmark")
                                        .font(.system(size: 9, weight: .heavy))
                                        .foregroundStyle(.white)
                                        .frame(width: 20, height: 20)
                                        .background(Circle().fill(.black.opacity(0.6)))
                                }
                                .padding(3)
                                .accessibilityLabel(L10n.t("Убрать", "Remove", "Rimuovi"))
                            }
                        }
                    }
                    .padding(.horizontal, 12)
                }
                .transition(.move(edge: .bottom).combined(with: .opacity))
            }
            HStack(alignment: .bottom, spacing: 8) {
                Menu {
                    Button { pickingPhotos = true } label: {
                        Label(L10n.t("Галерея", "Photo library", "Galleria"), systemImage: "photo.on.rectangle.angled")
                    }
                    Button { attach = .camera } label: {
                        Label(L10n.t("Камера", "Camera", "Fotocamera"), systemImage: "camera")
                    }
                } label: {
                    Image(systemName: "photo.on.rectangle.angled")
                        .font(.system(size: 18, weight: .semibold))
                        .foregroundStyle(GasAppColor.textSecondary)
                        .frame(width: 40, height: 40)
                        .background(Circle().fill(GasAppColor.bgCard))
                }
                .disabled(photoRoom == 0)
                .photosPicker(isPresented: $pickingPhotos, selection: $picked, maxSelectionCount: max(photoRoom, 1),
                              selectionBehavior: .ordered, matching: .images, preferredItemEncoding: .current)
                .onChange(of: picked) { _, items in
                    guard !items.isEmpty else { return }
                    picked = []
                    let drafts = items.map { MediaDraft($0, quality: .p720) }
                    Task {
                        // Галерея ещё уезжает: обложка поверх неё не показалась бы.
                        try? await Task.sleep(for: .milliseconds(450))
                        attach = .media(drafts)
                    }
                }
                .fullScreenCover(item: $attach) { flow in
                    MediaFlowScreen(drafts: flow.drafts, purpose: .post(limit: max(photoRoom, 1)), onSend: { uploads in
                        attach = nil
                        take(uploads)
                    }, onClose: { attach = nil })
                    .screenshotProtected()
                }
                .accessibilityLabel(L10n.t("Фото в запись", "Add photos", "Aggiungi foto"))
                TextField(L10n.t("Новая запись", "New post", "Nuovo post"), text: $draft, axis: .vertical)
                    .font(GasFont.text(16))
                    .lineLimit(1...8)
                    .padding(.horizontal, 14).padding(.vertical, 10)
                    .background(RoundedRectangle(cornerRadius: 20, style: .continuous).fill(GasAppColor.bgCard))
                    .overlay(RoundedRectangle(cornerRadius: 20, style: .continuous).strokeBorder(GasAppColor.line.opacity(0.5), lineWidth: 1))
                    .foregroundStyle(GasAppColor.textPrimary)
                Button {
                    UIImpactFeedbackGenerator(style: .light).impactOccurred()
                    publish()
                } label: {
                    ZStack {
                        if sending {
                            ProgressView().tint(GasAppColor.accentOn)
                        } else {
                            Image(systemName: "arrow.up").font(.system(size: 17, weight: .bold))
                        }
                    }
                    .foregroundStyle(GasAppColor.accentOn)
                    .frame(width: 40, height: 40)
                    .background(Circle().fill(canPublish || sending ? GasAppColor.accent : GasAppColor.bgHover))
                }
                .disabled(!canPublish)
                .animation(.snappy(duration: 0.2), value: canPublish)
                .accessibilityLabel(L10n.t("Опубликовать", "Publish", "Pubblica"))
            }
            .padding(.horizontal, 10)
        }
        .padding(.vertical, 8)
        .background(GasAppColor.bgRaised.ignoresSafeArea(edges: .bottom))
        .animation(.snappy(duration: 0.25), value: attached.count)
    }

    /// Сколько фото ещё помещается в запись.
    private var photoRoom: Int { max(0, Int(channelPostAttachmentLimit()) - attached.count) }

    /// Готовые фото — без метаданных (рисуются заново, как в чате) и не
    /// больше предела записи (`channelMediaLimit`).
    private func take(_ uploads: [PendingUpload]) {
        let limit = Int(channelMediaLimit())
        Task {
            for upload in uploads {
                guard let job = upload.photo else { continue }
                let ready = (try? await Background.run {
                    PhotoRenderer.jpeg(job.data, edits: job.edits, quality: job.quality)
                }) ?? nil
                guard let ready, ready.count <= limit else {
                    message = L10n.t("Фото больше предела записи — пропущено", "A photo is over the post limit — skipped", "Una foto supera il limite del post: saltata")
                    continue
                }
                if photoRoom > 0 { attached.append(ready) }
            }
        }
    }

    private func search(_ text: String) {
        let query = text.trimmingCharacters(in: .whitespaces)
        searchTask?.cancel()
        guard !query.isEmpty, let messenger = try? CoreStore.shared.current() else { found = nil; return }
        let id = channelId
        // Поиск — после паузы в наборе и один за раз. Прежде каждая буква
        // запускала свой проход по всем записям канала: они шли друг за
        // другом в ядре, задерживали остальные чтения экрана, а ответы
        // приходили не по порядку.
        searchTask = Task {
            try? await Task.sleep(nanoseconds: 250_000_000)
            guard !Task.isCancelled else { return }
            let hits = (try? await Background.run { try messenger.searchChannelPosts(channelId: id, query: query, limit: 100) }) ?? []
            guard !Task.isCancelled else { return }
            found = hits
        }
    }

    private func loadOlder() {
        guard let messenger = try? CoreStore.shared.current() else { return }
        let id = channelId
        loadingOlder = true
        Task {
            let added = (try? await Background.run { try messenger.loadOlderChannelPosts(channelId: id, nowMillis: CoreStore.nowMillis) }) ?? 0
            historyEnded = added == 0
            loadingOlder = false
            await reload()
        }
    }

    private func pin(_ seq: UInt64) {
        guard let messenger = try? CoreStore.shared.current() else { return }
        let id = channelId
        pinTurn &+= 1
        let turn = pinTurn
        Task {
            let done = await Reach.settle(while: { pinTurn == turn }) {
                _ = try messenger.pinChannelPost(channelId: id, seq: seq, nowMillis: CoreStore.nowMillis)
            }
            if !done, pinTurn == turn {
                message = L10n.t("Не удалось. Проверьте связь.", "That didn't work. Check the connection.", "Non ha funzionato. Controlla la connessione.")
            }
            await reload()
        }
    }

    private func saveEdit() {
        guard let post = editing, let messenger = try? CoreStore.shared.current() else { return }
        let id = channelId
        let seq = post.seq
        let text = editText.trimmingCharacters(in: .whitespacesAndNewlines)
        editing = nil
        Task {
            await NetworkController.shared.awaitRoute(upTo: 30)
            do {
                _ = try await Background.run { try messenger.editChannelPost(channelId: id, seq: seq, text: text, nowMillis: CoreStore.nowMillis) }
                await reload()
            } catch let error as FfiError {
                message = ChannelManageScreen.explain(error)
            } catch {
                message = L10n.t("Не удалось. Проверьте связь.", "That didn't work. Check the connection.", "Non ha funzionato. Controlla la connessione.")
            }
        }
    }

    private func deletePost() {
        guard let post = deleting, let messenger = try? CoreStore.shared.current() else { return }
        let id = channelId
        let seq = post.seq
        deleting = nil
        Task {
            await NetworkController.shared.awaitRoute(upTo: 30)
            do {
                try await Background.run { try messenger.deleteChannelPost(channelId: id, seq: seq, nowMillis: CoreStore.nowMillis) }
                await reload()
            } catch {
                message = L10n.t("Не удалось удалить. Проверьте связь.", "Couldn't delete. Check the connection.", "Impossibile eliminare. Controlla la connessione.")
            }
        }
    }

    private func reload() async {
        guard let messenger = try? CoreStore.shared.current() else { return }
        let id = channelId
        let state = try? await Background.run { () -> (FfiChannel, [FfiChannelPost]) in
            (try messenger.channel(channelId: id), try messenger.channelPosts(channelId: id, limit: 200))
        }
        // Только изменившееся: каждое присваивание — перерисовка всей
        // ленты, а перечитывание (их два на каждую сверку с сервером)
        // чаще всего ничего не меняет.
        if let state {
            if channel != state.0 { channel = state.0 }
            var sorted = state.1.sorted { $0.seq < $1.seq }
            // Своя реакция в пути — поверх базы, иначе она мигала бы.
            if !pendingReactions.isEmpty {
                for index in sorted.indices {
                    if let pending = pendingReactions[sorted[index].seq], sorted[index].myReaction != pending.emoji {
                        sorted[index] = Self.reacted(sorted[index], pending.emoji)
                    }
                }
            }
            if posts != sorted {
                // Анимацией — только новая запись внизу и удалённая. Прежде
                // анимация висела на всей ленте: при открытии канала все
                // записи въезжали снизу, а «Показать раньше» двигало всю
                // ленту — как было в переписке (видео владельца 2026-12-13).
                let appended = !posts.isEmpty && (sorted.last?.seq ?? 0) > (posts.last?.seq ?? 0)
                let removed = !posts.isEmpty && sorted.count < posts.count
                if appended || removed {
                    withAnimation(.snappy(duration: 0.3)) { posts = sorted }
                } else {
                    posts = sorted
                }
            }
        }
        loaded = true
    }

    private func sync() async {
        guard let messenger = try? CoreStore.shared.current() else { return }
        let id = channelId
        await reload()
        _ = try? await Background.run { try messenger.syncChannel(channelId: id, nowMillis: CoreStore.nowMillis) }
        _ = try? await Background.run { try messenger.markChannelRead(channelId: id) }
        // Просмотры — общим числом, без того, кто смотрел.
        _ = try? await Background.run { try messenger.reportChannelSeen(channelId: id, nowMillis: CoreStore.nowMillis) }
        await reload()
        await loadJoinRequests()
    }

    private func loadJoinRequests() async {
        guard isOwner, channel?.closed == true, let messenger = try? CoreStore.shared.current() else {
            joinRequests = 0
            return
        }
        let id = channelId
        joinRequests = (try? await Background.run {
            try messenger.channelJoinRequests(channelId: id, nowMillis: CoreStore.nowMillis).count
        }) ?? joinRequests
    }

    private func publish() {
        guard canPublish, let messenger = try? CoreStore.shared.current() else { return }
        let text = draft.trimmingCharacters(in: .whitespacesAndNewlines)
        let id = channelId
        let images = attached
        let files = images.map {
            FfiAttachmentFile(kind: .image, bytes: $0, name: "photo.jpg", description: nil, durationMillis: nil, waveform: nil)
        }
        // Поле — пустое сразу: можно писать дальше. Не ушло — текст и фото
        // возвращаются в поле, ничего не теряется.
        draft = ""
        attached = []
        message = nil
        sending = true
        Task {
            // Tor ещё подключается (вернулись из фона) — дождаться, а не
            // отказать сразу: при закрытом маршруте запрос не уходит вовсе.
            await NetworkController.shared.awaitRoute(upTo: 30)
            do {
                _ = try await Background.run {
                    try messenger.publishChannelPost(channelId: id, text: text, files: files, nowMillis: CoreStore.nowMillis)
                }
                UINotificationFeedbackGenerator().notificationOccurred(.success)
                await reload()
            } catch {
                if draft.isEmpty { draft = text }
                if attached.isEmpty { attached = images }
                message = L10n.t("Не опубликовано — проверьте связь и нажмите ещё раз",
                                 "Not published — check the connection and tap again",
                                 "Non pubblicato: controlla la connessione e riprova")
                UINotificationFeedbackGenerator().notificationOccurred(.error)
            }
            sending = false
        }
    }

    private func react(_ post: FfiChannelPost, _ emoji: String?) {
        guard let messenger = try? CoreStore.shared.current() else { return }
        let id = channelId
        let seq = post.seq
        // Та же реакция ещё раз — снять.
        let choice = post.myReaction == emoji ? nil : emoji
        // На экране — сразу; сервер подтвердит перечитыванием.
        if let index = posts.firstIndex(where: { $0.seq == seq }) {
            withAnimation(.snappy(duration: 0.25)) { posts[index] = Self.reacted(posts[index], choice) }
        }
        reactionTurn &+= 1
        let intent = PendingChannelReaction(emoji: choice, turn: reactionTurn)
        pendingReactions[seq] = intent
        Task {
            let done = await Reach.settle(while: { pendingReactions[seq] == intent }) {
                _ = try messenger.reactToChannelPost(channelId: id, seq: seq, emoji: choice, nowMillis: CoreStore.nowMillis)
            }
            // Снимается только своё: новое нажатие поставило другое.
            let latest = pendingReactions[seq] == intent
            if latest { pendingReactions[seq] = nil }
            if !done, latest {
                message = L10n.t("Реакция не ушла. Проверьте связь.", "The reaction didn't go through. Check the connection.",
                                 "La reazione non è stata inviata. Controlla la connessione.")
            }
            // Не ушла — перечитывание вернёт как было.
            await reload()
        }
    }

    /// Запись с новой своей реакцией (или без неё) — счётчики тоже.
    static func reacted(_ post: FfiChannelPost, _ emoji: String?) -> FfiChannelPost {
        var post = post
        var reactions = post.reactions
        if let old = post.myReaction, let index = reactions.firstIndex(where: { $0.emoji == old }) {
            if reactions[index].count <= 1 {
                reactions.remove(at: index)
            } else {
                reactions[index].count -= 1
            }
        }
        if let emoji {
            if let index = reactions.firstIndex(where: { $0.emoji == emoji }) {
                reactions[index].count += 1
            } else {
                reactions.append(FfiChannelReaction(emoji: emoji, count: 1))
            }
        }
        post.reactions = reactions
        post.myReaction = emoji
        return post
    }
}

/// Своя реакция на запись канала в пути: выбор (`nil` — снять) и номер
/// нажатия — чтобы отличить её от следующей с тем же значком.
struct PendingChannelReaction: Equatable {
    let emoji: String?
    let turn: Int
}

/// Закреплённая запись — полоской над лентой.
struct PinnedStrip: View {
    let post: FfiChannelPost
    let onTap: () -> Void

    var body: some View {
        Button(action: onTap) {
            HStack(spacing: 10) {
                RoundedRectangle(cornerRadius: 1.5).fill(GasAppColor.accent).frame(width: 3, height: 32)
                VStack(alignment: .leading, spacing: 2) {
                    Text(L10n.t("Закреплённая запись", "Pinned post", "Post fissato"))
                        .font(GasFont.text(12, .bold)).foregroundStyle(GasAppColor.accent)
                    Text(post.text.isEmpty ? L10n.t("Фото", "Photo", "Foto") : post.text)
                        .font(GasFont.text(14)).foregroundStyle(GasAppColor.textSecondary)
                        .lineLimit(1)
                }
                Spacer(minLength: 0)
                Image(systemName: "pin.fill").font(.system(size: 13, weight: .semibold))
                    .foregroundStyle(GasAppColor.textTertiary)
                    .rotationEffect(.degrees(45))
            }
            .padding(.horizontal, 14).padding(.vertical, 8)
            .frame(maxWidth: .infinity)
            .background(GasAppColor.bgRaised)
            .overlay(alignment: .bottom) { Rectangle().fill(GasAppColor.line.opacity(0.5)).frame(height: 0.5) }
        }
        .buttonStyle(.plain)
    }
}

/// Запись канала: шапка канала, медиа, текст, реакции, а внизу справа —
/// «изм.», просмотры и время, как в Telegram. Дата — у разделителя дня.
struct ChannelPostView: View, Equatable {
    let channelId: String
    let post: FfiChannelPost
    let channel: FfiChannel?
    let title: String
    let pinned: Bool
    let highlighted: Bool
    let onReact: (String?) -> Void
    @State private var picking = false

    init(channelId: String, post: FfiChannelPost, channel: FfiChannel?, title: String, pinned: Bool,
         highlighted: Bool = false, onReact: @escaping (String?) -> Void) {
        self.channelId = channelId
        self.post = post
        self.channel = channel
        self.title = title
        self.pinned = pinned
        self.highlighted = highlighted
        self.onReact = onReact
    }

    /// Обработчик реакции не сравнивается: он зовёт экран канала с той же
    /// записью, что и сравнивается (`post`).
    static func == (lhs: ChannelPostView, rhs: ChannelPostView) -> Bool {
        lhs.channelId == rhs.channelId && lhs.post == rhs.post && lhs.channel == rhs.channel
            && lhs.title == rhs.title && lhs.pinned == rhs.pinned && lhs.highlighted == rhs.highlighted
    }

    private var date: Date { Date(timeIntervalSince1970: TimeInterval(post.createdAtMillis) / 1000) }
    private var images: [FfiChannelAttachment] { post.attachments.filter { $0.kind == .image } }
    private var files: [FfiChannelAttachment] { post.attachments.filter { $0.kind != .image } }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            header
                .padding(.horizontal, 16).padding(.top, 14).padding(.bottom, 12)
            if !images.isEmpty {
                ChannelGallery(channelId: channelId, images: images)
                    .padding(.horizontal, 4)
                    .padding(.bottom, post.text.isEmpty ? 4 : 12)
            }
            ForEach(Array(files.enumerated()), id: \.offset) { _, file in
                ChannelMediaView(channelId: channelId, attachment: file)
                    .padding(.horizontal, 16).padding(.bottom, 10)
            }
            if !post.text.isEmpty {
                Text(LinkText.attributed(post.text, link: GasAppColor.accent,
                                         font: GasFont.text(16), linkFont: GasFont.text(16, .semibold)))
                    .font(GasFont.text(16))
                    .lineSpacing(4)
                    .foregroundStyle(GasAppColor.textPrimary)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, 16)
            }
            footer
                .padding(.horizontal, 12).padding(.top, 12).padding(.bottom, 12)
            if picking {
                picker
                    .padding(.horizontal, 10).padding(.bottom, 12)
                    .transition(.move(edge: .top).combined(with: .opacity))
            }
        }
        // Запись — лист на ступень светлее фона, с тонким светом по
        // кромке, а не рамкой: прежняя обводка цвета линии делала ленту
        // похожей на таблицу.
        .background(
            RoundedRectangle(cornerRadius: 22, style: .continuous)
                .fill(highlighted ? GasAppColor.bgHover : GasAppColor.bgCard)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 22, style: .continuous)
                .strokeBorder(highlighted ? GasAppColor.accent.opacity(0.7) : Color.white.opacity(0.06), lineWidth: 1)
        )
        .contentShape(.contextMenuPreview, RoundedRectangle(cornerRadius: 22, style: .continuous))
        .animation(.snappy(duration: 0.25), value: picking)
        .animation(.easeOut(duration: 0.3), value: highlighted)
    }

    /// Шапка — как в лентах: аватар, имя, под ним время и отметка правки.
    /// Время переехало сюда из нижней строки: там оно спорило с реакциями.
    private var header: some View {
        HStack(spacing: 11) {
            if let channel {
                ChannelAvatar(channel: channel, size: 38)
            } else {
                Avatar(name: title, size: 38)
            }
            VStack(alignment: .leading, spacing: 2) {
                Text(channel?.title ?? title)
                    .font(GasFont.text(15, .bold))
                    .foregroundStyle(GasAppColor.textPrimary)
                    .lineLimit(1)
                HStack(spacing: 4) {
                    Text(date.formatted(date: .omitted, time: .shortened))
                    if post.editedAtMillis != nil {
                        Text("·")
                        Text(L10n.t("изменено", "edited", "modificato"))
                    }
                }
                .font(GasFont.text(12, .medium))
                .foregroundStyle(GasAppColor.textTertiary)
                .lineLimit(1)
            }
            Spacer(minLength: 0)
            if pinned {
                Image(systemName: "pin.fill")
                    .font(.system(size: 12, weight: .semibold))
                    .rotationEffect(.degrees(45))
                    .foregroundStyle(GasAppColor.accent)
                    .frame(width: 28, height: 28)
                    .background(Circle().fill(GasAppColor.accentDim))
                    .accessibilityLabel(L10n.t("Закреплено", "Pinned", "Fissato"))
            }
        }
    }

    private var footer: some View {
        HStack(alignment: .center, spacing: 6) {
            // Реакции — в ряд, не помещаются — прокрутка вбок.
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 6) {
                    ForEach(post.reactions, id: \.emoji) { reaction in
                        let mine = post.myReaction == reaction.emoji
                        Button {
                            UIImpactFeedbackGenerator(style: .light).impactOccurred()
                            onReact(reaction.emoji)
                        } label: {
                            HStack(spacing: 5) {
                                Text(reaction.emoji).font(.system(size: 15))
                                Text(Self.compact(reaction.count))
                                    .font(GasFont.text(13, .semibold))
                                    .foregroundStyle(mine ? GasAppColor.accent : GasAppColor.textSecondary)
                                    .contentTransition(.numericText())
                            }
                            .padding(.horizontal, 10).frame(minHeight: 32)
                            .background(Capsule().fill(mine ? GasAppColor.accentDim : GasAppColor.bgHover))
                            .overlay(Capsule().strokeBorder(mine ? GasAppColor.accent.opacity(0.8) : Color.white.opacity(0.05), lineWidth: 1))
                        }
                        .buttonStyle(PressScale())
                    }
                    Button { picking.toggle() } label: {
                        Image(systemName: picking ? "xmark" : "face.smiling")
                            .font(.system(size: picking ? 12 : 16, weight: .semibold))
                            .foregroundStyle(GasAppColor.textSecondary)
                            .frame(width: 38, height: 32)
                            .background(Capsule().fill(GasAppColor.bgHover))
                    }
                    .buttonStyle(PressScale())
                    .accessibilityLabel(L10n.t("Реакция", "React", "Reagisci"))
                }
            }
            .fixedSize(horizontal: false, vertical: true)
            HStack(spacing: 4) {
                Image(systemName: "eye").font(.system(size: 11, weight: .semibold))
                Text(Self.compact(post.views))
            }
            .font(GasFont.text(12, .medium))
            .foregroundStyle(GasAppColor.textTertiary)
            .lineLimit(1)
            .fixedSize()
            .accessibilityElement(children: .ignore)
            .accessibilityLabel(L10n.t("Просмотров: \(post.views), \(date.formatted(date: .omitted, time: .shortened))",
                                       "\(post.views) views, \(date.formatted(date: .omitted, time: .shortened))",
                                       "\(post.views) visualizzazioni, \(date.formatted(date: .omitted, time: .shortened))"))
        }
    }

    /// Выбор реакции — рядом под записью, а не системным списком.
    private var picker: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 4) {
                ForEach(channelReactions(), id: \.self) { emoji in
                    Button {
                        UIImpactFeedbackGenerator(style: .light).impactOccurred()
                        picking = false
                        onReact(emoji)
                    } label: {
                        Text(emoji).font(.system(size: 24))
                            .frame(width: 42, height: 42)
                            .background(Circle().fill(post.myReaction == emoji ? GasAppColor.accentDim : .clear))
                    }
                    .buttonStyle(PressScale())
                }
            }
            .padding(.horizontal, 6).padding(.vertical, 2)
        }
        .background(Capsule().fill(GasAppColor.bgHover))
    }

    /// 1234 → «1,2K»: просмотры не распирают строку.
    static func compact(_ value: UInt64) -> String {
        Int(clamping: value).formatted(.number.notation(.compactName))
    }
}

/// Фото записи: одно — во всю ширину, несколько — сеткой квадратов.
struct ChannelGallery: View {
    let channelId: String
    let images: [FfiChannelAttachment]

    var body: some View {
        if images.count == 1, let only = images.first {
            ChannelMediaView(channelId: channelId, attachment: only)
        } else {
            LazyVGrid(columns: [GridItem(.flexible(), spacing: 4), GridItem(.flexible(), spacing: 4)], spacing: 4) {
                ForEach(Array(images.enumerated()), id: \.offset) { _, image in
                    Color.clear
                        .aspectRatio(1, contentMode: .fit)
                        .overlay { ChannelMediaView(channelId: channelId, attachment: image, fill: true) }
                        .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                }
            }
        }
    }
}

/// Медиа записи канала: качается и расшифровывается при показе, в памяти.
/// Нажать — во весь экран.
struct ChannelMediaView: View {
    let channelId: String
    let attachment: FfiChannelAttachment
    var fill = false
    @State private var image: UIImage?
    @State private var failed = false
    @State private var fullScreen = false

    init(channelId: String, attachment: FfiChannelAttachment, fill: Bool = false) {
        self.channelId = channelId
        self.attachment = attachment
        self.fill = fill
    }

    var body: some View {
        Group {
            if let image {
                Button { fullScreen = true } label: {
                    if fill {
                        Image(uiImage: image).resizable().scaledToFill()
                    } else {
                        Image(uiImage: image).resizable().scaledToFit()
                            .frame(maxWidth: .infinity, maxHeight: 460)
                            .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
                    }
                }
                .buttonStyle(.plain)
                .transition(.opacity)
            } else if failed || attachment.kind != .image {
                HStack(spacing: 10) {
                    Image(systemName: failed && attachment.kind == .image ? "photo.badge.exclamationmark" : "doc.fill")
                        .font(.system(size: 18))
                        .foregroundStyle(GasAppColor.accentOn)
                        .frame(width: 38, height: 38)
                        .background(RoundedRectangle(cornerRadius: 10).fill(GasAppColor.accent))
                    Text(attachment.name ?? L10n.t("Вложение", "Attachment", "Allegato"))
                        .font(GasFont.text(14, .semibold))
                        .foregroundStyle(GasAppColor.textSecondary)
                        .lineLimit(1)
                    Spacer(minLength: 0)
                }
            } else {
                RoundedRectangle(cornerRadius: 14, style: .continuous)
                    .fill(GasAppColor.bgRaised)
                    .frame(height: fill ? nil : 200)
                    .overlay(ProgressView().tint(GasAppColor.accent))
            }
        }
        .animation(.easeOut(duration: 0.2), value: image != nil)
        .fullScreenCover(isPresented: $fullScreen) {
            ZStack(alignment: .topTrailing) {
                Color.black.ignoresSafeArea()
                if let image {
                    Image(uiImage: image).resizable().scaledToFit()
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                }
                Button { fullScreen = false } label: {
                    Image(systemName: "xmark")
                        .font(.system(size: 17, weight: .bold))
                        .foregroundStyle(.white)
                        .frame(width: 44, height: 44)
                        .background(Circle().fill(.white.opacity(0.18)))
                }
                .padding(16)
                .accessibilityLabel(L10n.t("Закрыть", "Close", "Chiudi"))
            }
            .onTapGesture { fullScreen = false }
            // 🔐 Фото во весь экран — тоже вне снимков экрана.
            .screenshotProtected()
        }
        .task {
            guard attachment.kind == .image else { return }
            // Декодирование — в фоне и один раз: лента не дёргается на
            // картинках (см. AttachmentCache.prepared).
            if let ready = AttachmentCache.shared.image(attachment.descriptor) {
                image = ready
                return
            }
            if let cached = AttachmentCache.shared.get(attachment.descriptor) {
                image = await AttachmentCache.shared.prepared(attachment.descriptor, from: cached)
                failed = image == nil
                return
            }
            guard let messenger = try? CoreStore.shared.current() else { failed = true; return }
            let id = channelId
            let descriptor = attachment.descriptor
            if let bytes = try? await Background.run({
                try messenger.fetchChannelMedia(channelId: id, descriptor: descriptor, nowMillis: CoreStore.nowMillis)
            }) {
                AttachmentCache.shared.put(descriptor, bytes)
                image = await AttachmentCache.shared.prepared(descriptor, from: bytes)
                failed = image == nil
            } else {
                failed = true
            }
        }
    }
}

/// Сведения о канале: ссылка и QR, отключение уведомлений, выход.
struct ChannelInfoSheet: View {
    let channelId: String
    let onDone: (Bool) -> Void
    @State private var channel: FfiChannel?
    @State private var link: String?
    @State private var qr: FfiQrMatrix?
    @State private var confirmLeave = false
    @State private var reportReason: UInt8?
    @State private var reportNote: String?
    @Environment(\.dismiss) private var dismiss

    init(channelId: String, onDone: @escaping (Bool) -> Void) {
        self.channelId = channelId
        self.onDone = onDone
    }

    var body: some View {
        Form {
            // Строки — цветом карточек GasApp, а не системным серым.
            Group {
                if let channel {
                    Section {
                        Text(channel.title).font(GasFont.text(20, .bold))
                        if !channel.description.isEmpty { Text(channel.description).foregroundStyle(GasAppColor.textSecondary) }
                        LabeledContent(L10n.t("Подписчиков", "Subscribers", "Iscritti"), value: "\(channel.subscribers)")
                        if let handle = channel.handle { LabeledContent(L10n.t("Имя", "Handle", "Nome"), value: "@\(handle)") }
                    }
                    Section(L10n.t("Пригласить", "Invite", "Invita")) {
                        if let qr { QRView(matrix: qr).frame(maxWidth: 220).frame(maxWidth: .infinity) }
                        if let link {
                            ShareLink(item: ChannelLinks.webLink(from: link)) { Label(L10n.t("Поделиться ссылкой", "Share link", "Condividi link"), systemImage: "square.and.arrow.up") }
                        }
                    }
                    Section {
                        Toggle(L10n.t("Без уведомлений", "Muted", "Silenziato"), isOn: Binding(
                            get: { channel.muted }, set: { mute($0) }
                        ))
                        // Администратором назначает владелец сам (без заявки):
                        // канал тогда приходит с правом писать.
                        if channel.role == .adminPending {
                            Text(L10n.t("Ждём, когда владелец подтвердит вас администратором.",
                                        "Waiting for the owner to confirm you as an admin.", "In attesa che il proprietario ti confermi come admin."))
                                .font(GasFont.text(13)).foregroundStyle(GasAppColor.textSecondary)
                        }
                        if channel.role != .owner {
                            // Причины — те же номера, что знает сервер (как на Android).
                            Menu {
                                ForEach(ChannelReport.reasons, id: \.0) { reason in
                                    Button(reason.1) { reportReason = reason.0 }
                                }
                            } label: {
                                Label(L10n.t("Пожаловаться на канал", "Report channel", "Segnala canale"), systemImage: "exclamationmark.bubble")
                            }
                            .foregroundStyle(GasAppColor.error)
                            Button(L10n.t("Покинуть канал", "Leave channel", "Lascia il canale"), role: .destructive) { confirmLeave = true }
                        }
                        if let reportNote {
                            Text(reportNote).font(GasFont.text(13)).foregroundStyle(GasAppColor.textSecondary)
                        }
                    }
                }
            }
            .listRowBackground(GasAppColor.bgCard)
        }
        .navigationTitle(L10n.t("Канал", "Channel", "Canale"))
        .toolbar { ToolbarItem(placement: .confirmationAction) { Button(L10n.t("Готово", "Done", "Fatto")) { onDone(false); dismiss() } } }
        .confirmationDialog(L10n.t("Покинуть канал?", "Leave the channel?", "Lasciare il canale?"), isPresented: $confirmLeave, titleVisibility: .visible) {
            Button(L10n.t("Покинуть", "Leave", "Lascia"), role: .destructive) { leave() }
        }
        // 🔐 Записи канала без публичного имени оператор прочитать не может:
        // дать ли ему ключ чтения, решает человек, и что получит оператор,
        // сказано до кнопок (ChannelActivity.confirmReport на Android).
        .confirmationDialog(L10n.t("Пожаловаться на канал", "Report channel", "Segnala canale"), isPresented: Binding(
            get: { reportReason != nil }, set: { if !$0 { reportReason = nil } }
        ), titleVisibility: .visible) {
            Button(L10n.t("Отправить с доступом", "Send with access", "Invia con accesso")) { sendReport(shareKey: true) }
            Button(L10n.t("Только жалоба", "Report only", "Solo segnalazione")) { sendReport(shareKey: false) }
            Button(L10n.t("Отмена", "Cancel", "Annulla"), role: .cancel) { reportReason = nil }
        } message: {
            Text(L10n.t("Жалоба уйдёт оператору сервера вместе с именем вашего аккаунта. Записи этого канала оператор прочитать не может — если не дать ему доступ. «Отправить с доступом» приложит к жалобе ссылку канала: оператор сможет открыть его и увидеть, на что вы жалуетесь.",
                        "The report goes to the server operator together with your account name. The operator cannot read this channel's posts unless you give access. “Send with access” attaches the channel link to the report, so the operator can open the channel and see what you are reporting.", "La segnalazione arriva all’operatore del server insieme al nome del tuo account. L’operatore non può leggere i post di questo canale se non gli dai accesso. «Invia con accesso» allega il link del canale alla segnalazione, così l’operatore può aprire il canale e vedere cosa segnali."))
        }
        .task { await load() }
    }

    private func load() async {
        guard let messenger = try? CoreStore.shared.current() else { return }
        let id = channelId
        channel = try? await Background.run { try messenger.channel(channelId: id) }
        if let uri = try? await Background.run({ try messenger.channelLink(channelId: id) }) {
            link = uri
            qr = try? channelLinkQr(uri: uri)
        }
    }

    private func mute(_ value: Bool) {
        guard let messenger = try? CoreStore.shared.current() else { return }
        let id = channelId
        Task {
            channel = (try? await Background.run { try messenger.setChannelMuted(channelId: id, muted: value) }) ?? channel
        }
    }

    private func sendReport(shareKey: Bool) {
        guard let reason = reportReason, let messenger = try? CoreStore.shared.current() else { return }
        reportReason = nil
        let id = channelId
        Task {
            let sent = (try? await Background.run {
                try messenger.reportChannel(channelId: id, reason: reason, shareKey: shareKey, nowMillis: CoreStore.nowMillis)
            }) != nil
            reportNote = sent
                ? L10n.t("Жалоба отправлена", "Report sent", "Segnalazione inviata")
                : L10n.t("Нет связи с сервером. Попробуйте ещё раз.", "No connection to the server. Try again.", "Nessuna connessione al server. Riprova.")
        }
    }

    private func leave() {
        guard let messenger = try? CoreStore.shared.current() else { return }
        let id = channelId
        Task {
            _ = try? await Background.run { try messenger.leaveChannel(channelId: id, nowMillis: CoreStore.nowMillis) }
            onDone(true)
            dismiss()
        }
    }
}

/// Причины жалобы на канал: номер, как его знает сервер, и подпись.
enum ChannelReport {
    static let reasons: [(UInt8, String)] = [
        (1, L10n.t("Спам или обман", "Spam or scam", "Spam o truffa")),
        (2, L10n.t("Незаконное содержимое", "Illegal content", "Contenuti illegali")),
        (3, L10n.t("Угроза безопасности детей", "Child safety concern", "Sicurezza dei minori")),
        (4, L10n.t("Насилие или ненависть", "Violence or hate", "Violenza o odio")),
        (5, L10n.t("Другое", "Something else", "Altro")),
    ]
}

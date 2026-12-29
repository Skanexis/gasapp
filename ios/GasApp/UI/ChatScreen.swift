// SPDX-License-Identifier: Apache-2.0

import ImageIO
import PhotosUI
import SwiftUI
import UIKit
import UniformTypeIdentifiers

/// Сообщение на экране: из ядра или только что набранное (ещё не ушло).
/// Закреп в пути: `target` — сообщение, `nil` — открепить.
struct PendingPin: Equatable {
    let target: String?
}

struct MessageRow: Identifiable, Equatable {
    let id: String
    /// Меняется до ответа сети — правка видна сразу (`saveEdit`).
    var text: String
    let timestamp: Int64
    let outgoing: Bool
    var status: FfiDeliveryStatus
    /// Описания вложений (адрес, ключ — под сквозным шифрованием).
    var attachments: [Data] = []
    /// Кнопки бота под сообщением: ряды подписей (`messageButtons`).
    var buttons: [[ButtonCell]] = []
    /// Время для показа. Считается один раз, при чтении переписки, а не
    /// при каждой отрисовке пузыря; пусто — пузырь посчитает сам.
    var time = ""
    /// С этого сообщения начинается день: над ним — плашка с датой.
    var startsDay = false
    /// На какое сообщение отвечает (цитата).
    var replyTo: String?
    /// Реакции: своя и собеседника.
    var reactions: [ReactionCell] = []
    /// Своё вложение, которое ещё уходит: показывается сразу, до сети.
    var upload: PendingUpload?
    /// Приложены только фото и видео: пузырь — рамкой вокруг снимка.
    /// Считается при чтении переписки, не при отрисовке.
    var pictures = false

    var showsPictures: Bool { pictures || upload?.kind == .photo || upload?.kind == .video }
}

/// Реакция под сообщением.
struct ReactionCell: Equatable, Hashable {
    let emoji: String
    let mine: Bool
}

/// Быстрые реакции — по долгому нажатию, как в Telegram.
enum QuickReactions {
    static let all = ["👍", "❤️", "😂", "😮", "😢", "🔥", "🙏", "👎"]
}

/// Кнопка бота: подпись и признак ссылки — ссылка не открывается сама.
struct ButtonCell: Equatable, Hashable {
    let label: String
    let isLink: Bool
    /// Открывает мини-приложение внутри GasApp.
    var isWebApp = false
}

/// Переписка — аналог `ChatActivity`.
///
/// 🔐 Можно ли писать, решает ядро: отправку с неподтверждённым или
/// сменившимся ключом оно отвергает. Экран лишь заранее показывает
/// почему ([SendMode]) и ведёт к сверке кода безопасности.
struct ChatScreen: View {
    @Environment(AppModel.self) private var model
    let chatId: String
    let peerUsername: String
    let title: String

    // Явный инициализатор: у синтезированного уровень доступа понизился
    // бы до private из-за приватных @State, и экран не создавался бы
    // из других файлов.
    init(chatId: String, peerUsername: String, title: String) {
        self.chatId = chatId
        self.peerUsername = peerUsername
        self.title = title
        // С того, что было на экране в прошлый раз (`ChatCache`): чат
        // открывается сразу с перепиской, а не с пустого места.
        let cached = MainActor.assumeIsolated { ChatCache.shared.entry(chatId: chatId, peer: peerUsername) }
        if let cached {
            _messages = State(initialValue: cached.rows)
            _pinnedId = State(initialValue: cached.pinnedId)
            _mode = State(initialValue: cached.mode)
            _blocked = State(initialValue: cached.blocked)
            _resolvedChatId = State(initialValue: cached.chatId)
        }
    }

    @State private var inbox = Inbox.shared
    @State private var resolvedChatId = ""
    @State private var messages: [MessageRow] = []
    /// Отправляемые, которых ещё нет в базе: обновление списка (приём,
    /// квитанция) их не стирает — прежде сообщение мигало и пропадало.
    @State private var inFlight: [MessageRow] = []
    /// Текст в поле ввода — в своём объекте, который читает только поле.
    /// Прежде это было состояние всего экрана, и каждая буква заново
    /// собирала экран целиком — с перепиской до 500 сообщений: в длинном
    /// чате набор запаздывал.
    @State private var composer = ComposerDraft()
    /// Перечитывания по сигналам входящих — по одному за раз.
    @State private var refreshes = Coalescer()
    /// Квитанция «прочитано» в пути и следующая, ждущая её (`sendReadReceipt`).
    @State private var receiptInFlight = false
    @State private var receiptPending: String?
    /// На что отвечаем (свайп вправо или «Ответить»).
    @State private var replying: MessageRow?
    @State private var mode: SendMode = .open
    @State private var contact: FfiContact?
    @State private var blocked = false
    /// Таймер исчезающих в этом чате (для меню).
    @State private var timer: FfiChatTimer?
    /// Когда исчезнет ближайшее сообщение (мс Unix) — тогда переписка перечитается.
    @State private var nextExpiry: Int64?
    /// Когда последний раз заранее спрашивали discovery собеседника.
    @State private var lastPrefetch = Date.distantPast
    @State private var showSafety = false
    @State private var showProfile = false
    @State private var showMedia = false
    /// Открытое мини-приложение бота.
    @State private var webApp: WebAppTarget?
    @State private var showReport = false
    /// Ссылка из кнопки бота — ждёт решения человека.
    @State private var pendingLink: String?
    @State private var confirmDecline = false
    @State private var toast: String?
    @State private var receiptSentFor: String?
    /// До какого входящего чат уже отмечен прочитанным (`markChatRead`).
    @State private var readMarkedFor: String?
    /// Внизу ли переписка: новое сообщение прокручивает к себе, только
    /// если человек и так внизу, — иначе кнопка «вниз» со счётчиком, а
    /// читаемое место не уезжает.
    ///
    /// Снимает отметку только рука человека (`BottomWatch`), а не выросшая
    /// лента: 🔴 прежде новое сообщение само уводило низ за край раньше, чем
    /// к нему прокручивали, — «человек читает выше», — и чат оставался
    /// висеть на полпути.
    @State private var atBottom = true
    /// Низ переписки сейчас на экране — просто положение, чем бы его ни
    /// сменило.
    @State private var nearBottom = true
    /// Доводка к низу после прокрутки (`toBottom`).
    @State private var settling: Task<Void, Never>? = nil
    @State private var unseen = 0
    /// Сверху подгрузилось старое, а человек внизу — вернуть к последнему
    /// (iOS 17: якоря прокрутки при смене размера там нет).
    @State private var bottomPin = 0
    /// Подсветка сообщения, к которому перешли по цитате или закрепу.
    @State private var flashed: String?
    /// Камера, экран перед отправкой или выбор места.
    @State private var attach: AttachFlow?
    @State private var videoQuality: VideoQuality = .p720
    /// Отправленное, пузырь которого вот-вот придёт из базы, — по времени.
    @State private var sentMedia: [Int64: SentMedia] = [:]
    /// Выбор файла.
    @State private var pickingFile = false
    /// Файл, у которого свойства документа очистить нельзя, — ждёт «да».
    @State private var pendingFile: (data: Data, name: String)?
    /// Что пересылаем.
    @State private var forwarding: MessageRow?
    /// Поиск по переписке: строка, найденные (старые → новые) и текущее.
    @State private var searching = false
    @State private var searchText = ""
    @State private var hits: [String] = []
    @State private var hitIndex = 0
    @FocusState private var searchFocused: Bool
    /// Закреплённое сообщение чата (у обоих).
    @State private var pinnedId: String?
    /// Закреп, что ещё в пути (ждёт Tor): ядро запишет его у себя только
    /// после отправки, и до того обновление экрана вернуло бы прежний.
    @State private var pendingPin: PendingPin?
    /// Свои реакции в пути: сообщение → значок (`""` — снята). Поверх
    /// базы, по той же причине.
    @State private var pendingReactions: [String: String] = [:]
    /// Куда прокрутить (нажали на закреп).
    @State private var scrollTarget: String?
    @State private var editing: MessageRow?
    @State private var editText = ""
    @Environment(\.dismiss) private var dismiss
    /// Приложение на экране: «прочитано» — только тогда (`refresh`).
    @Environment(\.scenePhase) private var scenePhase

    var body: some View {
        VStack(spacing: 0) {
            ScrollViewReader { proxy in
              GeometryReader { viewport in
                ScrollView {
                    LazyVStack(spacing: 0) {
                        // Цитаты — по словарю, один проход на перерисовку:
                        // прежде каждый видимый ответ искал исходное
                        // перебором всей переписки.
                        let byId = Self.quoted(messages)
                        ForEach(Array(messages.enumerated()), id: \.element.id) { index, message in
                            // Начало дня посчитано при чтении переписки:
                            // календарь в отрисовке — работа на каждый кадр.
                            if message.startsDay {
                                DaySeparator(date: Self.date(of: message))
                            }
                            let joinsPrevious = index > 0 && Self.grouped(messages[index - 1], message)
                            let joinsNext = index + 1 < messages.count && Self.grouped(message, messages[index + 1])
                            // Подряд несколько неотправленных — подпись
                            // «нажмите, чтобы повторить» одна, под последним.
                            let failedNext = index + 1 < messages.count && Self.failedOwn(messages[index + 1])
                            MessageBubble(message: message,
                                          quote: message.replyTo.flatMap { byId[$0] },
                                          peerName: title,
                                          joinsPrevious: joinsPrevious,
                                          joinsNext: joinsNext,
                                          showsFailedNote: !failedNext,
                                          onReaction: { react(message, $0) },
                                          onQuote: { if let id = message.replyTo { jump(to: id) } })
                                // Пузырь перерисовывается, только когда изменилось
                                // то, что он показывает. Прежде любое изменение
                                // экрана (низ ленты показался или скрылся при
                                // прокрутке, пришла отметка о прочтении) заново
                                // строило все видимые пузыри: обработчики в них —
                                // замыкания, и сравнить пузыри SwiftUI не мог.
                                .equatable()
                                .id(message.id)
                                .overlay {
                                    if flashed == message.id || (searching && hits.indices.contains(hitIndex) && hits[hitIndex] == message.id) {
                                        RoundedRectangle(cornerRadius: 18).stroke(GasAppColor.accent, lineWidth: 2)
                                            .padding(-3)
                                            .allowsHitTesting(false)
                                            .transition(.opacity)
                                    }
                                }
                                .modifier(SwipeToReply(enabled: mode == .open && !message.id.hasPrefix("local-")) {
                                    withAnimation(.snappy(duration: 0.2)) { replying = message }
                                })
                                .contextMenu { messageMenu(message) }
                                // 🔴 Прежде `.onTapGesture` на всём пузыре забирал касание
                                // у ссылок в тексте: `@имя` и адреса не нажимались. Повтор
                                // по касанию — только у неотправленного, и одновременно со
                                // ссылкой; у прочих жест выключен (`.subviews`).
                                .simultaneousGesture(TapGesture().onEnded { if message.status == .failed { retry(message) } },
                                                     including: message.status == .failed ? .all : .subviews)
                                // Сообщения одного человека подряд — плотнее,
                                // между собеседниками — воздух (как в Telegram).
                                .padding(.bottom, joinsNext ? 2 : 8)
                                // Новое въезжает снизу; записанное в базе своё
                                // сменяет строку «отправляется» растворением, на
                                // том же месте, без прыжка.
                                .transition(message.outgoing && !message.id.hasPrefix("local-")
                                    ? .opacity
                                    : .move(edge: .bottom).combined(with: .opacity))
                            if !message.buttons.isEmpty {
                                MessageButtons(rows: message.buttons) { row, column in press(message, row: row, column: column) }
                                    .padding(.bottom, 8)
                            }
                        }
                        // Низ переписки: сюда прокручивает новое.
                        Color.clear.frame(height: 1)
                            .id(Self.bottomId)
                            .modifier(BottomSentinel { near in bottomMoved(near, byHand: true) })
                    }
                    .padding(.horizontal, 10)
                    .padding(.vertical, 8)
                    // Короткая переписка стоит у поля ввода, как в любом
                    // мессенджере, — рамкой высотой с экран, а не смещением
                    // прокрутки. Прежде одно сообщение «плавало»: прокрутка
                    // к низу уводила его под поле ввода и возвращала
                    // (видео владельца 2026-12-13).
                    .frame(minHeight: viewport.size.height, alignment: .bottom)
                }
                // Переписка открывается на последнем сообщении, а не сверху,
                // и не прыгает, когда подгружается старое (`ChatScrollAnchor`).
                .modifier(ChatScrollAnchor(atBottom: atBottom))
                .modifier(BottomWatch { near, byHand in bottomMoved(near, byHand: byHand) })
                .scrollDismissesKeyboard(.interactively)
                .overlay(alignment: .bottomTrailing) {
                  ZStack {
                    if !atBottom && !messages.isEmpty {
                        Button {
                            toBottom(proxy, animated: true)
                        } label: {
                            Image(systemName: "chevron.down")
                                .font(.system(size: 16, weight: .bold))
                                .foregroundStyle(GasAppColor.textPrimary)
                                .frame(width: 42, height: 42)
                                .background(Circle().fill(GasAppColor.bgRaised))
                                .overlay(Circle().stroke(GasAppColor.line, lineWidth: 1))
                                .overlay(alignment: .top) {
                                    if unseen > 0 {
                                        Text("\(unseen)")
                                            .font(GasFont.text(11, .bold)).monospacedDigit()
                                            .foregroundStyle(GasAppColor.accentOn)
                                            .padding(.horizontal, 6).padding(.vertical, 2)
                                            .background(Capsule().fill(GasAppColor.accent))
                                            .offset(y: -10)
                                    }
                                }
                        }
                        .padding(.trailing, 12).padding(.bottom, 12)
                        .transition(.scale(scale: 0.6).combined(with: .opacity))
                        .accessibilityLabel(L10n.t("К последним сообщениям", "Jump to latest", "Vai agli ultimi"))
                    }
                  }
                  // Анимация — только у кнопки. Прежде она висела на всей
                  // ленте: «внизу / не внизу» меняется от самой прокрутки, и
                  // лента анимировала собственный сдвиг — по кругу.
                  .animation(.snappy(duration: 0.2), value: atBottom)
                }
                .onChange(of: bottomPin) { _, _ in toBottom(proxy, animated: false) }
                // Поле ввода выросло, открылась клавиатура, появилась полоса
                // «ответ на…» — лента стала ниже: человек внизу — остаться у
                // последнего сообщения, а не потерять его под полем. Стала выше
                // — не трогать: клавиатуру, может быть, уводит палец по ленте.
                .onChange(of: viewport.size.height) { before, now in
                    if now < before, atBottom { toBottom(proxy, animated: false) }
                }
                .onChange(of: scrollTarget) { _, target in
                    guard let target else { return }
                    leaveBottom()
                    withAnimation(.easeInOut(duration: 0.3)) { proxy.scrollTo(target, anchor: .center) }
                    scrollTarget = nil
                }
                .onChange(of: hitIndex) { _, index in
                    guard searching, hits.indices.contains(index) else { return }
                    leaveBottom()
                    withAnimation(.easeInOut(duration: 0.25)) { proxy.scrollTo(hits[index], anchor: .center) }
                }
                .onChange(of: hits) { _, found in
                    guard let last = found.indices.last else { return }
                    hitIndex = last
                    leaveBottom()
                    withAnimation(.easeInOut(duration: 0.25)) { proxy.scrollTo(found[last], anchor: .center) }
                }
                .onChange(of: messages.last?.id) { before, _ in
                    guard let last = messages.last else { return }
                    // Открытие чата — сразу на месте, без проезда по всей
                    // переписке. Новое: своё или человек внизу — плавно к
                    // нему; читает выше — не дёргать, а считать на кнопке.
                    if before == nil {
                        toBottom(proxy, animated: false)
                    } else if atBottom || (last.outgoing && last.status == .pending) {
                        // Своё, только что написанное, — к нему и из середины
                        // переписки: человек ждёт увидеть, что написал.
                        toBottom(proxy, animated: true)
                    } else if !last.outgoing {
                        unseen += 1
                    }
                }
              }
            }

            if let toast {
                Text(toast).font(GasFont.text(13, .semibold)).foregroundStyle(GasAppColor.warn)
                    .padding(.vertical, 6)
            }

            guardPanel
            // Поле ввода — отдельным видом, и текст сюда идёт привязкой:
            // этот экран набираемого не читает, поэтому нажатие клавиши
            // перерисовывает одно поле, а не всю переписку.
            if let replying {
                ReplyBar(message: replying, peer: peerUsername.isEmpty ? title : peerUsername) {
                    withAnimation(.snappy(duration: 0.2)) { self.replying = nil }
                }
                .transition(.move(edge: .bottom).combined(with: .opacity))
            }
            ChatComposer(draft: Bindable(composer).text, enabled: mode == .open,
                         onSend: { send() },
                         onMedia: { pickMedia($0) },
                         onCamera: { attach = .camera },
                         onLocation: { attach = .location },
                         onVoice: { sendVoice($0, duration: $1, waveform: $2) },
                         onFile: { pickingFile = true },
                         // Печатают — discovery собеседника заранее (и потоки
                         // Tor открыты): отправка будет одним запросом вместо
                         // двух. Не чаще раза в 12 секунд (`prefetch`).
                         onTyping: { prefetch(force: false) })
                .fileImporter(isPresented: $pickingFile, allowedContentTypes: [.item]) { result in
                    if case let .success(url) = result { pickFile(url) }
                }
                .confirmationDialog(L10n.t("Отправить как есть?", "Send as is?", "Inviare così?"),
                                    isPresented: Binding(get: { pendingFile != nil }, set: { if !$0 { pendingFile = nil } }),
                                    titleVisibility: .visible) {
                    Button(L10n.t("Отправить", "Send", "Invia")) {
                        if let file = pendingFile { sendFile(file.data, name: file.name) }
                        pendingFile = nil
                    }
                } message: {
                    Text(L10n.t("Из фото, видео и звука GasApp удаляет метаданные сам. В этом файле свойства документа (автор, компания, программа) могут остаться — их видит собеседник.",
                                "GasApp strips metadata from photos, video and audio itself. This file may keep document properties (author, company, app) that the recipient can see.",
                                "GasApp rimuove da solo i metadati da foto, video e audio. Questo file può conservare le proprietà del documento (autore, azienda, app) visibili al destinatario."))
                }
                .sheet(item: $forwarding) { message in
                    NavigationStack {
                        ContactPickerSheet(title: L10n.t("Переслать", "Forward", "Inoltra"), exclude: []) { name in
                            forwarding = nil
                            forward(message, to: name)
                        }
                    }
                    .presentationDetents([.medium, .large])
                }
        }
        .safeAreaInset(edge: .top, spacing: 0) {
            if searching {
                searchBar.transition(.move(edge: .top).combined(with: .opacity))
            } else if let pinned = pinnedId.flatMap({ id in messages.first { $0.id == id } }) {
                pinnedBar(pinned).transition(.move(edge: .top).combined(with: .opacity))
            }
        }
        .animation(.snappy(duration: 0.2), value: pinnedId)
        .animation(.snappy(duration: 0.2), value: searching)
        .onChange(of: searchText) { _, text in findHits(text) }
        // Ночное небо за сообщениями (`ChatWallpaper`).
        .background { ChatWallpaper().ignoresSafeArea() }
        .gasScreen()
        .gasPushed()
        .navigationTitle(title)
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .principal) {
                // Нажатие на имя — профиль собеседника, как в любом мессенджере.
                Button { showProfile = true } label: {
                    HStack(spacing: 8) {
                        Avatar(name: peerUsername.isEmpty ? title : peerUsername, size: 30,
                               image: PhotoStore.shared.chats[resolvedChatId])
                        VStack(alignment: .leading, spacing: 0) {
                            Text(title).font(GasFont.text(16, .bold)).foregroundStyle(GasAppColor.textPrimary)
                            HStack(spacing: 6) {
                                Text(verificationLabel.0).font(GasFont.text(11, .semibold)).foregroundStyle(verificationLabel.1)
                                    .lineLimit(1)
                                    .fixedSize(horizontal: true, vertical: false)
                                // Срок исчезающих — рядом, чтобы он был виден
                                // всё время, пока пишешь, а не только в меню.
                                if let seconds = timer?.seconds, seconds > 0 {
                                    TimerBadge(seconds: seconds, compact: false)
                                        .transition(.scale.combined(with: .opacity))
                                }
                            }
                            .animation(.snappy(duration: 0.25), value: timer?.seconds)
                        }
                    }
                }
                .buttonStyle(.plain)
                .accessibilityHint(L10n.t("Открыть профиль", "Open profile", "Apri il profilo"))
            }
            ToolbarItem(placement: .topBarTrailing) {
                // Меню чата: у каждого пункта значок, пункты — группами
                // (найти · безопасность · опасное), как в Telegram.
                Menu {
                    Section {
                        Button { showProfile = true } label: {
                            Label(L10n.t("Профиль", "Profile", "Profilo"), systemImage: "person.crop.circle")
                        }
                        Button {
                            searching = true
                            searchFocused = true
                        } label: { Label(L10n.t("Поиск в чате", "Search in chat", "Cerca nella chat"), systemImage: "magnifyingglass") }
                        Button { showMedia = true } label: {
                            Label(L10n.t("Медиа и файлы", "Media and files", "Media e file"), systemImage: "photo.on.rectangle.angled")
                        }
                    }
                    Section {
                        if contact != nil {
                            Button { showSafety = true } label: {
                                Label(L10n.t("Код безопасности", "Safety number", "Numero di sicurezza"),
                                      systemImage: contact?.verified == true ? "checkmark.shield.fill" : "checkmark.shield")
                            }
                        }
                        if !resolvedChatId.isEmpty {
                            // Исчезающие сообщения: ядро стирает их у обоих по сроку.
                            Menu {
                                timerChoices
                            } label: {
                                Label {
                                    Text(L10n.t("Исчезающие сообщения", "Disappearing messages", "Messaggi effimeri"))
                                    // Текущий срок — второй строкой, без захода в подменю.
                                    Text(timerSummary)
                                } icon: { Image(systemName: "timer") }
                            }
                        }
                    }
                    if !resolvedChatId.isEmpty {
                        Section {
                            Button(role: .destructive) { startReport() } label: {
                                Label(L10n.t("Пожаловаться", "Report", "Segnala"), systemImage: "flag")
                            }
                            if blocked {
                                Button { toggleBlock() } label: {
                                    Label(L10n.t("Разблокировать", "Unblock", "Sblocca"), systemImage: "hand.raised.slash")
                                }
                            } else {
                                Button(role: .destructive) { toggleBlock() } label: {
                                    Label(L10n.t("Заблокировать", "Block", "Blocca"), systemImage: "hand.raised")
                                }
                            }
                        }
                    }
                } label: {
                    Image(systemName: "ellipsis")
                        .font(.system(size: 17, weight: .bold))
                        .foregroundStyle(GasAppColor.textPrimary)
                        .frame(width: 32, height: 32)
                        .contentShape(Rectangle())
                }
                .accessibilityLabel(L10n.t("Меню чата", "Chat menu", "Menu della chat"))
            }
        }
        // Ссылка из кнопки — только https (ядро отвергает иные схемы, данные
        // входа в адресе и подменные буквы); открыть её решает человек,
        // видя адрес целиком (как на Android).
        // Ссылка в сообщении: контакт — добавить и открыть чат, канал —
        // вступить; чужая — браузер, но тоже после вопроса с адресом
        // целиком (аудит 2026-11-28): текст ссылки собеседник выбирает сам,
        // и одно касание не должно уводить в Safari.
        .environment(\.openURL, OpenURLAction { url in
            // `@имя` того, с кем этот чат и так открыт, — его профиль.
            // Прежде переход «в этот же чат» оставлял касание с одной
            // вибрацией: «клик и отдача есть, но ничего не происходит»
            // (владелец, 1.3.7).
            if case let .mention(name)? = AppLink(url), !peerUsername.isEmpty,
               name.lowercased() == peerUsername.lowercased() {
                UIImpactFeedbackGenerator(style: .light).impactOccurred()
                showProfile = true
                return .handled
            }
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
        .sheet(isPresented: $showProfile) { profileSheet }
        .navigationDestination(isPresented: $showMedia) { ChatMediaScreen(messages: messages) }
        .fullScreenCover(item: $webApp) { target in WebAppScreen(target: target) }
        // 🔐 Снимок до отправки — такая же переписка: вне снимков экрана.
        .fullScreenCover(item: $attach) { flow in attachScreen(flow).screenshotProtected() }
        .sheet(isPresented: $showReport) {
            ReportSheet(username: peerUsername.isEmpty ? title : peerUsername,
                        theirMessages: messages.filter { !$0.outgoing && !$0.text.isEmpty }.suffix(5).map { $0 }) { report in
                showReport = false
                sendReport(report)
            }
        }
        .sheet(isPresented: $showSafety, onDismiss: { Task { await refresh() } }) {
            // 🔴 2026-12-18: лист был пустым серым — у собеседника, который
            // написал первым, контакт без чата не находился, а `if let`
            // без ветки «иначе» не рисовал ничего, и закрыть было нечем,
            // кроме смахивания. Ядро теперь выводит чат такому контакту;
            // а если контакта всё же нет — объяснение и «Закрыть», не пустота.
            if let contact {
                NavigationStack { SafetyNumberScreen(contact: contact) }
            } else {
                VStack(spacing: 16) {
                    ProgressView().tint(GasAppColor.accent)
                    Text(L10n.t("Загружаем ключ собеседника…", "Loading their key…", "Caricamento della sua chiave…"))
                        .font(GasFont.body)
                        .foregroundStyle(GasAppColor.textSecondary)
                        .multilineTextAlignment(.center)
                    OutlineButton(title: L10n.t("Закрыть", "Close", "Chiudi")) { showSafety = false }
                }
                .padding(24)
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(GasAppColor.bgBase)
                .task { await refresh() }
            }
        }
        .confirmationDialog(L10n.t("Отклонить запрос?", "Decline request?", "Rifiutare la richiesta?"), isPresented: $confirmDecline,
                            titleVisibility: .visible) {
            Button(L10n.t("Отклонить и удалить", "Decline and delete", "Rifiuta ed elimina"), role: .destructive) { decline() }
        } message: {
            Text(L10n.t("Переписка удалится. Собеседник не узнает даже того, что вы её видели.",
                        "The chat is deleted. The sender won’t even learn you saw it.", "La chat viene eliminata. Il mittente non saprà nemmeno che l’hai vista."))
        }
        .alert(L10n.t("Изменить сообщение", "Edit message", "Modifica messaggio"), isPresented: Binding(
            get: { editing != nil }, set: { if !$0 { editing = nil } }
        )) {
            TextField(L10n.t("Текст", "Text", "Testo"), text: $editText)
            Button(L10n.t("Сохранить", "Save", "Salva")) { saveEdit() }
            Button(L10n.t("Отмена", "Cancel", "Annulla"), role: .cancel) { editing = nil }
        }
        .task {
            // ⚡ Сколько человек ждёт переписку после касания — в мониторинг:
            // до 1.3.5 сводка знала сеть и замок ядра, а ждание интерфейса
            // не измерялось нигде.
            let openedAt = perfMark()
            if resolvedChatId.isEmpty { resolvedChatId = chatId }
            // Открыли чат — скорее всего, будут писать: discovery заранее.
            // Вне замка ядра и своей цепочкой Tor — приёму не мешает.
            prefetch(force: false)
            // Сначала — то, что уже лежит на телефоне: это мгновенно.
            // Длинный чат без прошлого вида — сперва последние сообщения
            // (их хватает на экран), затем вся загружаемая переписка.
            if messages.isEmpty { await refresh(limit: 60) }
            perfAppEvent(event: .chatOpened, value: elapsedMillis(since: openedAt))
            await refresh()
            await loadTimer()
            await loadQuality()
            await inbox.receiveOnce()
            await refresh()
        }
        // Новое где угодно (в этом чате или в другом) — перечитать только
        // хвост переписки: с тремя-четырьмя живыми чатами это зов на каждое
        // сообщение, и 500 сообщений с вложениями каждый раз стояли перед
        // показом нового — и перед списком чатов (база одна).
        .background(InboxSignal {
            // Срок меняет и собеседник: его сообщение о таймере приходит, как обычное.
            refreshes.run {
                await refresh(tail: true)
                // ⚡ Конверт пришёл по сокету и теперь на экране — сколько это заняло.
                if let arrived = inbox.takeArrival() {
                    perfAppEvent(event: .messageShown, value: elapsedMillis(since: arrived))
                }
                await loadTimer()
            }
            // Пришло сообщение — скорее всего, сейчас ответят: discovery и
            // потоки к серверу — заранее (не чаще раза в 12 с).
            prefetch(force: false)
        })
        // Снова на экране: пришедшее, пока приложение было свёрнуто, лежит
        // в базе, но прочитанным не отмечено (`refresh`) — отметить сейчас,
        // когда человек его видит.
        .onChange(of: scenePhase) { _, phase in
            guard phase == .active else { return }
            refreshes.run { await refresh(tail: true) }
        }
        // Истёк срок ближайшего — перечитать целиком: исчезнувшее может
        // лежать и старее хвоста, а склейка оставила бы его на экране.
        .task(id: nextExpiry) {
            guard let at = nextExpiry else { return }
            let delay = max(0, at - CoreStore.nowMillis) + 500
            try? await Task.sleep(for: .milliseconds(delay))
            guard !Task.isCancelled else { return }
            await refresh()
            await loadTimer()
        }
        // Пока чат открыт — новые сообщения забираются каждые 3 секунды.
        .onAppear {
            inbox.chatOpened()
            // Недописанное в этом чате — на место (`ChatDrafts`, только в памяти).
            if composer.text.isEmpty { composer.text = ChatDrafts.get(draftKey) }
        }
        .onDisappear {
            inbox.chatClosed()
            // Недописанное — в черновик: вернётся, когда человек вернётся в чат.
            ChatDrafts.put(draftKey, composer.text)
        }
    }

    // MARK: - Состояние

    private var verificationLabel: (String, Color) {
        if contact?.verified == true { return (L10n.t("сверен лично", "verified in person", "verificato di persona"), GasAppColor.ok) }
        if contact?.ktConfirmed == true { return (L10n.t("ключ подтверждён журналом", "key confirmed by log", "chiave confermata dal registro"), GasAppColor.accent) }
        // Бот — программа: «не сверен» здесь было бы упрёком в том,
        // чего сделать нельзя (сверять цифры не с кем).
        if contact?.isBot == true { return (L10n.t("бот · ключ из журнала", "bot · key from the log", "bot · chiave dal registro"), GasAppColor.accent) }
        return (L10n.t("не сверен", "not verified", "non verificato"), GasAppColor.textTertiary)
    }

    @ViewBuilder
    private var guardPanel: some View {
        switch mode {
        case .open:
            EmptyView()
        case .blocked:
            panel(Banner(title: L10n.t("\(title) заблокирован", "\(title) is blocked", "\(title) è bloccato"),
                         message: L10n.t("Вы не получаете его сообщений.", "You don’t receive their messages.", "Non ricevi i suoi messaggi."), tone: .info)) {
                OutlineButton(title: L10n.t("Разблокировать", "Unblock", "Sblocca")) { toggleBlock() }
            }
        case .chooseKey:
            panel(Banner(title: L10n.t("Ключ собеседника сменился", "Their key changed", "La sua chiave è cambiata"),
                         message: L10n.t("Новый телефон — или кто-то выдаёт себя за \(title). Сверьте код безопасности.",
                                         "A new phone — or someone pretending to be \(title). Compare the safety number.", "Un nuovo telefono, oppure qualcuno che si spaccia per \(title). Confronta il numero di sicurezza."),
                         tone: .error)) {
                GoldButton(title: L10n.t("Сверить код", "Compare safety number", "Confronta il numero di sicurezza")) { showSafety = true }
            }
        case .confirmKey:
            panel(Banner(title: L10n.t("Ключ ещё не подтверждён", "Key not confirmed yet", "Chiave non ancora confermata"),
                         message: L10n.t("Его назвал только сервер. Сверьте код безопасности с \(title) или добавьте по его ссылке/QR.",
                                         "Only the server named it. Compare the safety number with \(title) or add them by their link/QR.", "L’ha indicata solo il server. Confronta il numero di sicurezza con \(title) o aggiungilo tramite il suo link/QR."))) {
                GoldButton(title: L10n.t("Сверить код", "Compare safety number", "Confronta il numero di sicurezza")) { showSafety = true }
            }
        case .request:
            panel(Banner(title: L10n.t("\(title) хочет написать вам", "\(title) wants to message you", "\(title) vuole scriverti"),
                         message: L10n.t("Пока вы не примете запрос, собеседник не узнает, что вы прочли.",
                                         "Until you accept, they won’t know you read it.", "Finché non accetti, non saprà che hai letto."), tone: .info)) {
                HStack(spacing: 10) {
                    OutlineButton(title: L10n.t("Отклонить", "Decline", "Rifiuta"), tone: GasAppColor.error) { confirmDecline = true }
                    GoldButton(title: L10n.t("Принять", "Accept", "Accetta")) { accept() }
                }
            }
        case .replaced:
            panel(Banner(title: L10n.t("Аккаунт заменён", "Account replaced", "Account sostituito"),
                         message: L10n.t("Это имя теперь у другого аккаунта. Писать сюда нельзя.",
                                         "This username now belongs to another account.", "Questo nome utente ora appartiene a un altro account."), tone: .error)) { EmptyView() }
        }
    }

    private func panel<Actions: View>(_ banner: Banner, @ViewBuilder actions: () -> Actions) -> some View {
        VStack(spacing: 10) {
            banner
            actions()
        }
        .padding(12)
        .background(GasAppColor.bgRaised)
    }

    static func date(of message: MessageRow) -> Date {
        Date(timeIntervalSince1970: TimeInterval(message.timestamp) / 1000)
    }

    /// Варианты срока: «Как в настройках» — чат следует общему таймеру;
    /// остальное — своё для этого чата, оно сильнее. Выбранный — с галочкой.
    @ViewBuilder private var timerChoices: some View {
        Button { followDefaultTimer() } label: {
            if timer?.followsDefault == true {
                Label(L10n.t("Как в настройках", "As in Settings", "Come nelle impostazioni"), systemImage: "checkmark")
            } else {
                Text(L10n.t("Как в настройках", "As in Settings", "Come nelle impostazioni"))
            }
        }
        ForEach(TimerChoice.all, id: \.seconds) { choice in
            Button { setTimer(choice.seconds) } label: {
                if timer?.followsDefault == false && timer?.seconds == choice.seconds {
                    Label(choice.title, systemImage: "checkmark")
                } else {
                    Text(choice.title)
                }
            }
        }
    }

    /// Ключ черновика: чат, а у нового, ещё без чата, — имя собеседника.
    private var draftKey: String {
        chatId.isEmpty ? (peerUsername.isEmpty ? "" : "@" + peerUsername) : chatId
    }

    /// Срок исчезающих — подписью в меню чата.
    private var timerSummary: String {
        guard let timer else { return "" }
        let title = TimerChoice.title(timer.seconds)
        return timer.followsDefault
            ? L10n.t("Как в настройках · \(title.lowercased())", "As in Settings · \(title.lowercased())",
                     "Come nelle impostazioni · \(title.lowercased())")
            : title
    }

    /// Якорь низа переписки.
    static let bottomId = "chat-bottom"

    /// К последнему сообщению — и довести до самого низа.
    ///
    /// 🔴 Лента ленивая: высоты строк, которых ещё не было на экране, она
    /// прикидывает. Прокрутка в тот же миг, когда строка добавлена, целится в
    /// прикидку и останавливается, не доехав («пишешь новое сообщение, и чат
    /// может остаться висеть»). Поэтому следом — ещё два взгляда, когда
    /// строка уже измерена: стоит у самого низа — они не двигают ничего.
    private func toBottom(_ proxy: ScrollViewProxy, animated: Bool) {
        atBottom = true
        unseen = 0
        if animated {
            withAnimation(.smooth(duration: 0.25)) { proxy.scrollTo(Self.bottomId, anchor: .bottom) }
        } else {
            proxy.scrollTo(Self.bottomId, anchor: .bottom)
        }
        settling?.cancel()
        settling = Task { @MainActor in
            for pause in [80, 260] {
                try? await Task.sleep(for: .milliseconds(pause))
                // Человек уже листает — не отнимать.
                guard !Task.isCancelled, atBottom else { return }
                withAnimation(.smooth(duration: 0.15)) { proxy.scrollTo(Self.bottomId, anchor: .bottom) }
            }
        }
    }

    /// Низ показался или скрылся; `byHand` — ленту двигает человек. Скрылся
    /// не от руки — это выросла лента: человек по-прежнему «внизу».
    private func bottomMoved(_ near: Bool, byHand: Bool) {
        if nearBottom != near { nearBottom = near }
        guard near || byHand, near != atBottom else { return }
        atBottom = near
        if near { unseen = 0 } else { settling?.cancel() }
    }

    /// Переход к сообщению (цитата, закреп, поиск): читают его, и новое к
    /// себе не утягивает. Оно у самого низа — отметка вернётся сама.
    private func leaveBottom() {
        settling?.cancel()
        atBottom = false
        settling = Task { @MainActor in
            try? await Task.sleep(for: .milliseconds(500))
            guard !Task.isCancelled, nearBottom else { return }
            atBottom = true
        }
    }

    /// Своё и не отправлено.
    static func failedOwn(_ message: MessageRow) -> Bool {
        message.outgoing && message.status == .failed
    }

    /// Процитированные сообщения по id — один проход по переписке на
    /// перерисовку. Без ответов в переписке — пусто и почти даром.
    static func quoted(_ messages: [MessageRow]) -> [String: MessageRow] {
        let wanted = Set(messages.compactMap { $0.replyTo })
        guard !wanted.isEmpty else { return [:] }
        var found: [String: MessageRow] = [:]
        for message in messages where wanted.contains(message.id) && found[message.id] == nil {
            found[message.id] = message
        }
        return found
    }

    /// Два сообщения подряд — одна «пачка»: тот же человек, тот же день,
    /// не дальше трёх минут, без кнопок бота между ними.
    static func grouped(_ first: MessageRow, _ second: MessageRow) -> Bool {
        // Реакция пачку не рвёт: она внутри пузыря, и углы соседей от
        // нажатия не меняются.
        first.outgoing == second.outgoing && !second.startsDay && first.buttons.isEmpty
            && (second.timestamp - first.timestamp) < 3 * 60_000
    }

    /// Перейти к сообщению (цитата, закреп) и коротко подсветить его.
    private func jump(to id: String) {
        guard messages.contains(where: { $0.id == id }) else {
            toast = L10n.t("Сообщение уже удалено", "The message was deleted", "Il messaggio è stato eliminato")
            return
        }
        UISelectionFeedbackGenerator().selectionChanged()
        scrollTarget = id
        withAnimation(.easeOut(duration: 0.2)) { flashed = id }
        Task {
            try? await Task.sleep(for: .milliseconds(1200))
            if flashed == id { withAnimation(.easeOut(duration: 0.4)) { flashed = nil } }
        }
    }

    // MARK: - Действия с сообщением

    @ViewBuilder
    private func messageMenu(_ message: MessageRow) -> some View {
        let live = mode == .open && !message.id.hasPrefix("local-") && message.status != .failed
        if live {
            // Реакции — первым рядом, как в Telegram.
            ControlGroup {
                ForEach(QuickReactions.all.prefix(4), id: \.self) { emoji in
                    Button(emoji) { react(message, emoji) }
                }
            }
            .controlGroupStyle(.compactMenu)
            Menu {
                ForEach(QuickReactions.all.dropFirst(4), id: \.self) { emoji in
                    Button(emoji) { react(message, emoji) }
                }
            } label: { Label(L10n.t("Ещё реакции", "More reactions", "Altre reazioni"), systemImage: "face.smiling") }
        }
        if message.status == .failed {
            Section {
                Button { retry(message) } label: {
                    Label(L10n.t("Отправить ещё раз", "Send again", "Invia di nuovo"), systemImage: "arrow.clockwise")
                }
                Button(role: .destructive) {
                    message.upload?.cleanUp()
                    discard(message)
                } label: {
                    Label(L10n.t("Убрать", "Remove", "Rimuovi"), systemImage: "trash")
                }
            }
        }
        Section {
            if live {
                Button {
                    withAnimation(.snappy(duration: 0.2)) { replying = message }
                } label: { Label(L10n.t("Ответить", "Reply", "Rispondi"), systemImage: "arrowshape.turn.up.left") }
            }
            if !message.text.isEmpty {
                Button {
                    // 🔐 Только локально и с истечением: буфер обмена видят
                    // другие приложения.
                    UIPasteboard.general.setItems([["public.utf8-plain-text": message.text]],
                                                  options: [.localOnly: true,
                                                            .expirationDate: Date().addingTimeInterval(60)])
                    UINotificationFeedbackGenerator().notificationOccurred(.success)
                } label: { Label(L10n.t("Копировать", "Copy", "Copia"), systemImage: "doc.on.doc") }
            }
            if live && (!message.text.isEmpty || !message.attachments.isEmpty) {
                Button { forwarding = message } label: {
                    Label(L10n.t("Переслать", "Forward", "Inoltra"), systemImage: "arrowshape.turn.up.right")
                }
            }
            if live {
                Button { pin(pinnedId == message.id ? nil : message.id) } label: {
                    Label(pinnedId == message.id ? L10n.t("Открепить", "Unpin", "Sblocca") : L10n.t("Закрепить", "Pin", "Fissa"),
                          systemImage: pinnedId == message.id ? "pin.slash" : "pin")
                }
            }
            // Правится только текст: место на карте — не слова.
            if live && message.outgoing && !message.text.isEmpty && LocationMessage(text: message.text) == nil {
                Button {
                    editing = message
                    editText = message.text
                } label: { Label(L10n.t("Изменить", "Edit", "Modifica"), systemImage: "pencil") }
            }
        }
        if live && message.outgoing {
            Section {
                Button(role: .destructive) { deleteForEveryone(message) } label: {
                    Label(L10n.t("Удалить у всех", "Delete for everyone", "Elimina per tutti"), systemImage: "trash")
                }
            }
        }
        if message.outgoing {
            // Статус словами — то, что значки говорят знаками.
            Section { Text(MessageBubble.statusText(message.status)) }
        }
    }

    /// Discovery собеседника заранее (`prefetchDiscovery`): ядро возьмёт его
    /// для следующей отправки один раз и не старше 20 секунд, проверив как
    /// свежий. Не чаще раза в 12 секунд. Сервер сверяет отпечаток ответа
    /// при отправке (`send_check`) — ядро шлёт по запомненному и сюда
    /// отвечает сразу, без сети.
    private func prefetch(force: Bool) {
        guard !peerUsername.isEmpty, mode == .open,
              // Заранее запрошенный живёт 20 секунд (ядро): обновлять
              // раньше, чем истечёт, пока человек печатает.
              force || Date().timeIntervalSince(lastPrefetch) > 12,
              let messenger = try? CoreStore.shared.current() else { return }
        lastPrefetch = Date()
        let peer = peerUsername
        Task {
            // Чат открыли сразу после входа — Tor ещё подключается: запрос
            // отвергся бы мгновенно, а следующий — не раньше чем через 12 с,
            // и первое сообщение шло бы через Tor двумя кругами. Дождаться.
            await NetworkController.shared.awaitRoute(upTo: 30)
            Background.detach { _ = try? messenger.prefetchDiscovery(peerUsername: peer, nowMillis: CoreStore.nowMillis) }
        }
    }

    private func loadTimer() async {
        guard let messenger = try? CoreStore.shared.current(), !resolvedChatId.isEmpty else { return }
        let chat = resolvedChatId
        // Одним заходом в фон: зовётся на каждое входящее.
        guard let state = try? await Background.run({ () -> (FfiChatTimer?, Int64?) in
            (try? messenger.chatDisappearingTimer(chatId: chat), (try? messenger.nextMessageExpiry()) ?? nil)
        }) else { return }
        if timer != state.0 { timer = state.0 }
        if nextExpiry != state.1 { nextExpiry = state.1 }
    }

    private func followDefaultTimer() {
        guard let messenger = try? CoreStore.shared.current() else { return }
        let peer = peerUsername
        Task {
            let done = (try? await Background.run {
                try messenger.followDefaultDisappearingTimer(peerUsername: peer, nowMillis: CoreStore.nowMillis)
            }) != nil
            await loadTimer()
            toast = done
                ? L10n.t("Как в настройках: \(TimerChoice.title(timer?.seconds ?? 0).lowercased())",
                         "As in Settings: \(TimerChoice.title(timer?.seconds ?? 0).lowercased())",
                         "Come nelle impostazioni: \(TimerChoice.title(timer?.seconds ?? 0).lowercased())")
                : L10n.t("Не удалось изменить", "Could not change it", "Impossibile modificarlo")
        }
    }

    private func setTimer(_ seconds: UInt32) {
        guard let messenger = try? CoreStore.shared.current() else { return }
        let peer = peerUsername
        Task {
            // Таймер общий: уходит собеседнику, и сообщения исчезают у обоих.
            let done = (try? await Background.run {
                try messenger.setDisappearingTimer(peerUsername: peer, seconds: seconds, nowMillis: CoreStore.nowMillis)
            }) != nil
            await loadTimer()
            toast = done
                ? (seconds == 0 ? L10n.t("Исчезающие сообщения выключены", "Disappearing messages off", "Messaggi effimeri disattivati")
                                : L10n.t("Новые сообщения будут исчезать у вас обоих. Прежние останутся.",
                         "New messages will disappear for both of you. Earlier ones stay.",
                         "I nuovi messaggi spariranno per entrambi. Quelli precedenti restano."))
                : L10n.t("Не удалось изменить", "Could not change it", "Impossibile modificarlo")
        }
    }

    private func saveEdit() {
        guard let target = editing, let messenger = try? CoreStore.shared.current() else { return }
        let text = editText.trimmingCharacters(in: .whitespacesAndNewlines)
        editing = nil
        guard !text.isEmpty, text != target.text else { return }
        // На экране — сразу, собеседнику — следом: круг через Tor не
        // ждёт человек. Не ушла — обновление вернёт как было.
        if let index = messages.firstIndex(where: { $0.id == target.id }) {
            messages[index].text = text
        }
        let peer = peerUsername
        let targetId = target.id
        Task {
            let done = await Reach.settle(while: { true }) {
                try messenger.editMessage(peerUsername: peer, targetMessageId: targetId, text: text,
                                          nowMillis: CoreStore.nowMillis)
            }
            if !done {
                toast = L10n.t("Не удалось изменить", "Could not edit", "Impossibile modificare")
            }
            await refresh()
        }
    }

    private func deleteForEveryone(_ message: MessageRow) {
        guard let messenger = try? CoreStore.shared.current() else { return }
        let peer = peerUsername
        // Убрать с экрана сразу; не ушло — обновление вернёт сообщение.
        withAnimation(.snappy(duration: 0.2)) {
            messages.removeAll { $0.id == message.id }
        }
        Task {
            // У себя ядро удаляет сразу, до сети: не дойти может только
            // просьба собеседнику. Прежде её отказ показывался «не удалось
            // удалить», хотя сообщение уже исчезло (владелец, 1.3.7).
            // Повтор безопасен: удалённое повторно ничего не меняет.
            var reached = false
            // Tor ещё подключается (возврат из фона) — дождаться, а не
            // отказать сразу.
            await NetworkController.shared.awaitRoute(upTo: 30)
            for attempt in 0..<3 {
                if attempt > 0 { try? await Task.sleep(for: .seconds(attempt == 1 ? 2 : 6)) }
                do {
                    try await Background.run {
                        try messenger.deleteForEveryone(peerUsername: peer, targetMessageId: message.id,
                                                        nowMillis: CoreStore.nowMillis)
                    }
                    reached = true
                    break
                } catch {
                    if !Reach.mayRetry(error) { break }
                }
            }
            if !reached {
                toast = L10n.t("Удалено у вас. До собеседника просьба не дошла",
                               "Deleted for you. The request didn’t reach the other person",
                               "Eliminato per te. La richiesta non ha raggiunto l’altra persona")
            }
            await refresh()
        }
    }

    /// Выбрали в галерее: до десяти фото и видео вместе — на экран перед
    /// отправкой.
    private func pickMedia(_ items: [PhotosPickerItem]) {
        guard !items.isEmpty else { return }
        let quality = videoQuality
        // Читаются сразу, пока галерея ещё уезжает с экрана: обложка поверх
        // неё не показалась бы.
        let drafts = items.map { MediaDraft($0, quality: quality) }
        Task {
            try? await Task.sleep(for: .milliseconds(450))
            attach = .media(drafts)
        }
    }

    /// Качество видео, выбранное в прошлый раз, — из базы, не на главном
    /// потоке: чтение ждёт своей очереди за остальными.
    private func loadQuality() async {
        guard let messenger = try? CoreStore.shared.current(),
              let saved = try? await Background.run({ try messenger.settingInt(key: "video_quality", fallback: 720) }),
              let quality = VideoQuality(rawValue: Int(saved)) else { return }
        videoQuality = quality
    }

    private func rememberQuality(_ quality: VideoQuality) {
        videoQuality = quality
        guard let messenger = try? CoreStore.shared.current() else { return }
        Background.detach { _ = try? messenger.setSettingInt(key: "video_quality", value: Int64(quality.rawValue)) }
    }

    @ViewBuilder
    private func attachScreen(_ flow: AttachFlow) -> some View {
        switch flow {
        case .camera, .media:
            MediaFlowScreen(drafts: flow.drafts, videoQuality: videoQuality, onSend: { uploads in
                attach = nil
                sendUploads(uploads)
            }, onQuality: rememberQuality, onClose: { attach = nil })
        case .location:
            LocationPicker(hidesAddress: NetworkRoute.current != .direct, onSend: { parcel in
                attach = nil
                sendLocation(parcel)
            }, onClose: { attach = nil })
        }
    }

    /// Место с картинкой карты — вложением, без неё — обычным сообщением.
    private func sendLocation(_ parcel: LocationParcel) {
        guard let picture = parcel.picture else {
            send(text: parcel.message.text)
            return
        }
        sendUpload(PendingUpload(kind: .photo, data: picture, name: "photo.jpg", caption: parcel.message.text,
                                 thumbnail: picture))
    }

    private func sendUpload(_ upload: PendingUpload) { sendUploads([upload]) }

    /// Вложения — в переписке сразу, с кольцом загрузки, как в Telegram; в
    /// сеть — следом. Готовятся по одному, загружаются по нескольку сразу
    /// (`UploadGate`), а сообщения встают в очередь отправки в том порядке, в
    /// каком их выбрали. Не ушло — крест и повтор по нажатию (файл живёт в
    /// строке, пока экран открыт).
    private func sendUploads(_ uploads: [PendingUpload]) {
        guard !uploads.isEmpty, let messenger = try? CoreStore.shared.current(),
              let device = CoreStore.shared.deviceId else { return }
        let now = CoreStore.nowMillis
        toast = nil
        var startsDay = messages.last.map {
            !Calendar.current.isDate(Self.date(of: $0), inSameDayAs: Date(timeIntervalSince1970: TimeInterval(now) / 1000))
        } ?? true
        var rows: [MessageRow] = []
        for upload in uploads {
            let row = MessageRow(id: "local-\(upload.id.uuidString)", text: upload.caption, timestamp: now, outgoing: true,
                                 status: .pending, time: formatBubbleTime(now), startsDay: startsDay, upload: upload)
            startsDay = false
            rows.append(row)
            upload.ticket.restart {
                withAnimation(.snappy(duration: 0.2)) { discard(row) }
                upload.cleanUp()
            }
        }
        UIImpactFeedbackGenerator(style: .light).impactOccurred()
        withAnimation(.smooth(duration: 0.25)) { messages.append(contentsOf: rows) }
        inFlight.append(contentsOf: rows)
        Task {
            var previous: Task<Void, Never>?
            for (row, upload) in zip(rows, uploads) {
                guard let file = await readied(upload, row: row.id) else { continue }
                let size = file.bytes.count
                await UploadGate.shared.enter(size)
                let loading = Task { () -> Data? in
                    defer { UploadGate.shared.leave(size) }
                    return await load(file, of: upload, row: row.id, messenger: messenger, device: device)
                }
                let before = previous
                previous = Task {
                    let descriptor = await loading.value
                    await before?.value
                    guard let descriptor else { return }
                    await post(descriptor, file: file, of: upload, row: row.id, messenger: messenger)
                }
            }
        }
    }

    /// Обработать вложение; `nil` — не вышло или отменили.
    private func readied(_ upload: PendingUpload, row: String) async -> FfiAttachmentFile? {
        let ticket = upload.ticket
        guard !ticket.cancelled else { return nil }
        let file: FfiAttachmentFile
        do {
            file = try await prepared(upload)
        } catch {
            if !ticket.cancelled { giveUp(row, unreadable(upload.kind)) }
            return nil
        }
        guard Int64(file.bytes.count) <= VideoPlan.maxBytes else {
            giveUp(row, L10n.t("Больше 100 МБ — не отправить", "Over 100 MB — cannot be sent", "Oltre 100 MB: non si può inviare"))
            return nil
        }
        return file
    }

    /// Загрузить файл и вернуть его описание; `nil` — не вышло или отменили.
    private func load(
        _ file: FfiAttachmentFile, of upload: PendingUpload, row: String, messenger: Messenger, device: String
    ) async -> Data? {
        let ticket = upload.ticket
        if let ready = ticket.uploaded { return ready }
        // Tor ещё подключается (возврат из фона) — дождаться с кольцом
        // загрузки, а не показать крест сразу.
        await NetworkController.shared.awaitRoute(upTo: 30)
        let began = Date()
        while !ticket.cancelled {
            let sink = ticket.startSending(file.bytes.count)
            do {
                let descriptor = try await Background.run {
                    try sink.uploading {
                        try messenger.uploadAttachment(deviceId: device, file: file, nowMillis: CoreStore.nowMillis)
                    }
                }
                ticket.uploaded = descriptor
                return descriptor
            } catch {
                guard !ticket.cancelled else { return nil }
                // Повтор молча: человек видит кольцо, а не крест. Собеседнику
                // ещё ничего не ушло, и двух фото повтор не даст.
                if Date().timeIntervalSince(began) < 45, Reach.mayRetry(error) {
                    try? await Task.sleep(for: .seconds(2))
                    continue
                }
                giveUp(row, uploadFailure(upload.kind, error: error))
            }
            return nil
        }
        return nil
    }

    /// Загруженное — в очередь отправки, как текст: дальше ему не страшны ни
    /// обрыв связи, ни выход из чата, ни блокировка.
    private func post(
        _ descriptor: Data, file: FfiAttachmentFile, of upload: PendingUpload, row: String, messenger: Messenger
    ) async {
        let ticket = upload.ticket
        guard !ticket.cancelled else { return }
        // Пока файл шёл, приложение могли запереть и открыть: ядро уже другое.
        let messenger = (try? CoreStore.shared.current()) ?? messenger
        let (peer, caption, now) = (peerUsername, upload.caption, ticket.post())
        let queued: Bool
        do {
            queued = try await Background.run {
                if try messenger.queueAttachment(peerUsername: peer, descriptor: descriptor, body: caption,
                                                 nowMillis: now) != nil { return true }
                // Чата ещё нет (первое сообщение новому собеседнику) — прямо.
                try messenger.sendUploadedAttachment(peerUsername: peer, descriptor: descriptor, body: caption,
                                                     nowMillis: now)
                return false
            }
        } catch {
            if !ticket.cancelled { giveUp(row, uploadFailure(upload.kind, error: error)) }
            return
        }
        if queued { Outbox.shared.kick() }
        inFlight.removeAll { $0.id == row }
        // Своё — уже здесь: качать отправленное обратно незачем.
        sentMedia[now] = SentMedia(kind: upload.kind, bytes: file.bytes, thumbnail: upload.thumbnail)
        // Свой пузырь сменяется записанным в базу тем же обновлением: прежде
        // он сначала пропадал, и лента дёргалась вверх и обратно.
        await refresh()
        messages.removeAll { $0.id == row }
        sentMedia[now] = nil
        upload.cleanUp()
        if queued {
            inbox.outboxChanged()
        } else {
            inbox.touch()
            ReachWatcher.shared.kick()
        }
    }

    /// Не ушло: крест на пузыре и причина.
    private func giveUp(_ row: String, _ reason: String) {
        inFlight.removeAll { $0.id == row }
        if let index = messages.firstIndex(where: { $0.id == row }) { messages[index].status = .failed }
        toast = reason
    }

    /// Готовый к шифрованию файл: снимок с правками, сжатое видео или то, что
    /// уже готово.
    ///
    /// 🔐 Снимок и видео пишутся заново — места съёмки, модели телефона и
    /// времени в них нет: отправитель не отдаёт собеседнику того, чего не
    /// видит на самом снимке.
    private func prepared(_ upload: PendingUpload) async throws -> FfiAttachmentFile {
        switch upload.kind {
        case .photo:
            var bytes = upload.data
            if let job = upload.photo {
                guard let made = try await Background.run({
                    PhotoRenderer.jpeg(job.data, edits: job.edits, quality: job.quality)
                }) else { throw VideoExporter.Failure.unreadable }
                bytes = made
            }
            return FfiAttachmentFile(kind: .image, bytes: bytes, name: "photo.jpg", description: nil,
                                     durationMillis: nil, waveform: nil)
        case .video:
            guard let job = upload.video else { throw VideoExporter.Failure.unreadable }
            let url = try await upload.ticket.prepare(job)
            let limit = Int(attachmentPreviewLimit())
            let poster = upload.thumbnail
            let (bytes, preview) = try await Background.run {
                // Целиком в память, а не отображением: файл защищён, и у
                // запертого телефона чтение страницы, которой в памяти ещё
                // нет, закрыло бы приложение.
                (try Data(contentsOf: url),
                 poster.flatMap(UIImage.init(data:)).flatMap { VideoExporter.preview(from: $0, limit: limit) })
            }
            return FfiAttachmentFile(kind: .video, bytes: bytes, name: "video.mp4", description: nil,
                                     durationMillis: upload.duration, waveform: nil, preview: preview)
        case .voice:
            return FfiAttachmentFile(kind: .voice, bytes: upload.data, name: "voice.m4a", description: nil,
                                     durationMillis: upload.duration, waveform: Data(upload.waveform))
        case .file:
            return FfiAttachmentFile(kind: .document, bytes: upload.data, name: upload.name, description: nil,
                                     durationMillis: nil, waveform: nil)
        }
    }

    private func unreadable(_ kind: PendingUpload.Kind) -> String {
        kind == .video
            ? L10n.t("Видео не удалось сжать. Нажмите, чтобы повторить", "Could not compress the video. Tap to retry",
                     "Impossibile comprimere il video. Tocca per riprovare")
            : L10n.t("Фото не открылось", "Could not open the photo", "Impossibile aprire la foto")
    }

    /// Только что отправленное: пузырь из базы покажет его сразу.
    private struct SentMedia {
        let kind: PendingUpload.Kind
        let bytes: Data
        let thumbnail: Data?
    }

    /// Положить отправленное в память под описанием, которое дало ему ядро, —
    /// до того, как пузырь появится и начнёт качать своё же с сервера.
    private func seedSent(_ rows: [MessageRow]) {
        guard !sentMedia.isEmpty else { return }
        for row in rows.suffix(20) where row.outgoing {
            guard let sent = sentMedia[row.timestamp], let descriptor = row.attachments.first else { continue }
            switch sent.kind {
            case .video:
                AttachmentLoads.shared.put(descriptor, sent.bytes)
                if let image = sent.thumbnail.flatMap({ DataThumbnails.shared.image($0) }) {
                    AttachmentCache.shared.putImage(descriptor, image)
                }
            case .photo, .voice, .file:
                AttachmentCache.shared.put(descriptor, sent.bytes)
            }
        }
    }

    /// Почему вложение не ушло — без неправды: «нет связи» — только когда
    /// у телефона и правда нет сети. Прежде так говорилось при любом
    /// отказе, а текст рядом в это время уходил (владелец, 1.3.7).
    private func uploadFailure(_ kind: PendingUpload.Kind, error: Error) -> String {
        switch error as? FfiError {
        case .IdentityChanged, .PeerUnconfirmed:
            return L10n.t("Не отправлено: сначала сверьте код безопасности",
                          "Not sent: compare the safety number first",
                          "Non inviato: prima confronta il numero di sicurezza")
        case .AccountRestricted:
            return L10n.t("Не отправлено: аккаунт ограничен", "Not sent: your account is restricted",
                          "Non inviato: il tuo account è limitato")
        default:
            break
        }
        let offline = !inbox.deviceOnline
        switch kind {
        case .video:
            return offline
                ? L10n.t("Видео не отправлено — нет сети. Нажмите на него, чтобы повторить",
                         "Video not sent — no network. Tap it to retry",
                         "Video non inviato: nessuna rete. Toccalo per riprovare")
                : L10n.t("Видео не отправлено. Нажмите на него, чтобы повторить",
                         "Video not sent. Tap it to retry",
                         "Video non inviato. Toccalo per riprovare")
        case .photo:
            return offline
                ? L10n.t("Фото не отправлено — нет сети. Нажмите на него, чтобы повторить",
                         "Photo not sent — no network. Tap it to retry",
                         "Foto non inviata: nessuna rete. Toccala per riprovare")
                : L10n.t("Фото не отправлено. Нажмите на него, чтобы повторить",
                         "Photo not sent. Tap it to retry",
                         "Foto non inviata. Toccala per riprovare")
        case .voice:
            return offline
                ? L10n.t("Голосовое не отправлено — нет сети. Нажмите, чтобы повторить",
                         "Voice message not sent — no network. Tap to retry",
                         "Vocale non inviato: nessuna rete. Tocca per riprovare")
                : L10n.t("Голосовое не отправлено. Нажмите, чтобы повторить",
                         "Voice message not sent. Tap to retry",
                         "Vocale non inviato. Tocca per riprovare")
        case .file:
            return offline
                ? L10n.t("Файл не отправлен — нет сети. Нажмите, чтобы повторить",
                         "File not sent — no network. Tap to retry",
                         "File non inviato: nessuna rete. Tocca per riprovare")
                : L10n.t("Файл не отправлен. Нажмите, чтобы повторить",
                         "File not sent. Tap to retry",
                         "File non inviato. Tocca per riprovare")
        }
    }

    /// Выбран файл: метаданные известных форматов ядро удалит само; у
    /// прочих (Word, Excel…) свойства документа могут остаться — сначала
    /// спросить.
    ///
    /// 🔐 PDF — тоже с вопросом (аудит 2026-11-28): ядро чистит его лишь
    /// отчасти, сжатые потоки объектов и XMP в них остаются.
    private func pickFile(_ url: URL) {
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        guard let data = try? Data(contentsOf: url, options: .mappedIfSafe) else {
            toast = L10n.t("Файл не открылся", "Could not open the file", "Impossibile aprire il file")
            return
        }
        guard data.count <= 100 * 1024 * 1024 else {
            toast = L10n.t("Файл больше 100 МБ", "The file is over 100 MB", "Il file supera i 100 MB")
            return
        }
        let name = url.lastPathComponent
        let cleaned: Set<String> = ["jpg", "jpeg", "png", "gif", "webp", "mp4", "mov", "m4a", "m4v", "3gp", "mp3"]
        if cleaned.contains(url.pathExtension.lowercased()) {
            sendFile(data, name: name)
        } else {
            pendingFile = (data, name)
        }
    }

    private func sendFile(_ data: Data, name: String) {
        sendUpload(PendingUpload(kind: .file, data: data, name: name))
    }

    /// Переслать другому собеседнику — новым сообщением от себя; вложения
    /// — теми же файлами, без повторной загрузки.
    private func forward(_ message: MessageRow, to name: String) {
        guard let messenger = try? CoreStore.shared.current() else { return }
        let text = message.text
        let id = message.id
        let withFiles = !message.attachments.isEmpty
        Task {
            // Текст — через очередь отправки: записан сразу и уйдёт, как
            // только будет связь. Прежде — прямой отправкой, и сразу после
            // возврата в приложение (Tor ещё подключался) — «Не переслано».
            if !withFiles {
                let now = CoreStore.nowMillis
                let queued = try? await Background.run {
                    try messenger.queueMessage(peerUsername: name, text: text, replyTo: nil, nowMillis: now)
                }
                if queued != nil {
                    Outbox.shared.kick()
                    inbox.outboxChanged()
                    UINotificationFeedbackGenerator().notificationOccurred(.success)
                    toast = L10n.t("Переслано @\(name)", "Forwarded to @\(name)", "Inoltrato a @\(name)")
                    return
                }
            }
            // Вложения (или чата с ним ещё нет) — прямо, дождавшись Tor.
            await NetworkController.shared.awaitRoute(upTo: 30)
            do {
                try await Background.run {
                    if withFiles {
                        try messenger.forwardMessage(peerUsername: name, messageId: id, nowMillis: CoreStore.nowMillis)
                    } else {
                        _ = try messenger.sendMessage(peerUsername: name, text: text, nowMillis: CoreStore.nowMillis)
                    }
                }
                UINotificationFeedbackGenerator().notificationOccurred(.success)
                toast = L10n.t("Переслано @\(name)", "Forwarded to @\(name)", "Inoltrato a @\(name)")
                inbox.touch()
            } catch {
                toast = L10n.t("Не переслано — нет связи", "Not forwarded — no connection", "Non inoltrato: nessuna connessione")
            }
        }
    }

    /// Голосовое — вложением «голос» с длительностью и огибающей.
    private func sendVoice(_ audio: Data, duration: UInt32, waveform: [UInt8]) {
        sendUpload(PendingUpload(kind: .voice, data: audio, name: "voice.m4a", duration: duration, waveform: waveform))
    }

    // MARK: - Ядро

    /// Сколько последних сообщений перечитывается при новом (`tail`).
    private static let tailSize: UInt32 = 80

    /// Перечитать переписку. `tail` — только последние
    /// [`tailSize`](tailSize) сообщений, склеенные с тем, что уже на экране
    /// (правки, реакции и галочки старее хвоста подхватит полное
    /// перечитывание при следующем открытии).
    private func refresh(limit: UInt32 = 500, tail: Bool = false) async {
        guard let messenger = try? CoreStore.shared.current() else { return }
        let count = tail && !messages.isEmpty ? Self.tailSize : limit
        let peer = peerUsername
        let known = resolvedChatId

        struct Snapshot: Sendable {
            var chatId: String
            var contact: FfiContact?
            var rows: [MessageRow]
            var lastIncoming: String?
            var request: FfiChatRequest
            var blocked: Bool
            var pinned: String?
        }

        guard let snap = try? await Background.run({ () -> Snapshot in
            var chat = known
            let contacts = try messenger.contacts()
            let found = contacts.first { contact in
                chat.isEmpty ? (contact.username == peer && !contact.replaced) : contact.chatId == chat
            }
            if chat.isEmpty, let id = found?.chatId { chat = id }
            // Переписка одним вызовом — с вложениями и кнопками (`chatPage`).
            // Прежде здесь было по два обращения к базе на сообщение, и
            // открытие длинного чата ждало сотни их.
            let page = chat.isEmpty ? [] : try messenger.chatPage(chatId: chat, limit: count)
            let request = chat.isEmpty ? FfiChatRequest.settled : (try? messenger.chatRequest(chatId: chat)) ?? .settled
            let blocked = chat.isEmpty ? false : (try? messenger.isChatBlocked(chatId: chat)) ?? false
            let pinned = chat.isEmpty ? nil : (try? messenger.pinnedMessage(chatId: chat)) ?? nil
            var rows: [MessageRow] = []
            rows.reserveCapacity(page.count)
            let calendar = Calendar.current
            var previousDay: Date?
            for item in page {
                let message = item.message
                // Время и начало дня — здесь, в фоне, один раз на сообщение.
                let date = Date(timeIntervalSince1970: TimeInterval(message.timestamp) / 1000)
                let startsDay = previousDay.map { !calendar.isDate(date, inSameDayAs: $0) } ?? true
                previousDay = date
                rows.append(MessageRow(id: message.messageId, text: message.text, timestamp: message.timestamp,
                                       outgoing: message.outgoing, status: message.status,
                                       attachments: item.attachments,
                                       buttons: item.buttons.map { $0.map { ButtonCell(label: $0.label, isLink: $0.isLink, isWebApp: $0.isWebApp) } },
                                       time: formatBubbleTime(message.timestamp), startsDay: startsDay,
                                       replyTo: message.replyTo,
                                       reactions: message.reactions.map { ReactionCell(emoji: $0.emoji, mine: $0.mine) },
                                       pictures: AttachmentLabel.arePictures(item.attachments)))
            }
            // ⚡ В переписке кнопка мини-приложения: Tor заранее прогревает
            // onion-сайты из сборки, и окно откроется на готовой цепочке.
            if page.contains(where: { $0.buttons.contains(where: { $0.contains(where: { $0.isWebApp }) }) }) {
                torWarmSites()
            }
            return Snapshot(chatId: chat, contact: found, rows: rows,
                            lastIncoming: page.last(where: { !$0.message.outgoing })?.message.messageId,
                            request: request, blocked: blocked, pinned: pinned)
        }) else { return }

        let shownPin: String? = pendingPin.map { $0.target } ?? snap.pinned
        if pinnedId != shownPin { pinnedId = shownPin }
        // Присваивается только изменившееся: каждое присваивание —
        // перерисовка экрана, а перечитывание чаще всего ничего не меняет.
        if resolvedChatId != snap.chatId { resolvedChatId = snap.chatId }
        if contact != snap.contact { contact = snap.contact }
        if blocked != snap.blocked { blocked = snap.blocked }
        // Отправляемые, которых в базе ещё нет, остаются на экране.
        var rows = snap.rows
        // Хвост — к тому, что старее его, из уже показанного. Не сошлось
        // (пока читали, ушло больше хвоста) — перечитать целиком.
        if count == Self.tailSize, tail, rows.count >= Int(count), let first = rows.first {
            guard let start = messages.firstIndex(where: { $0.id == first.id }) else {
                await refresh()
                return
            }
            if start > 0 {
                let previous = messages[start - 1]
                rows[0].startsDay = !Calendar.current.isDate(
                    Date(timeIntervalSince1970: TimeInterval(rows[0].timestamp) / 1000),
                    inSameDayAs: Date(timeIntervalSince1970: TimeInterval(previous.timestamp) / 1000))
                rows = Array(messages[..<start]).filter { !$0.id.hasPrefix("local-") } + rows
            }
        }
        // Вложение узнаётся по времени, с которым ушло: у трёх фото подряд
        // текст один — пустой, и по нему первое дошедшее скрывало бы остальные.
        for local in inFlight where !rows.contains(where: { row in
            guard row.outgoing else { return false }
            if let upload = local.upload { return row.timestamp == upload.ticket.sentAt }
            return row.text == local.text && row.timestamp >= local.timestamp - 5_000
        }) {
            rows.append(local)
        }
        // Неудачные из этого экрана (первое сообщение, базы ещё нет) — тоже.
        for failed in messages where failed.id.hasPrefix("local-") && failed.status == .failed
            && !rows.contains(where: { $0.id == failed.id }) {
            rows.append(failed)
        }
        // Своя реакция в пути — поверх базы: иначе пришедшее сообщение,
        // пока ждём Tor, на секунды вернуло бы прежнюю, и она мигала бы.
        if !pendingReactions.isEmpty {
            for index in rows.indices {
                guard let emoji = pendingReactions[rows[index].id] else { continue }
                var cells = rows[index].reactions.filter { !$0.mine }
                if !emoji.isEmpty { cells.append(ReactionCell(emoji: emoji, mine: true)) }
                rows[index].reactions = cells
            }
        }
        seedSent(rows)
        if messages != rows {
            // Анимацией — только новое внизу: оно въезжает. Остальное
            // (галочки, правки, подгрузка старого сверху) — без неё:
            // анимированная перестройка всей ленты сдвигала прокрутку, и
            // сообщения прыгали. Галочки анимирует сам пузырь.
            let appended = !messages.isEmpty && rows.count > messages.count
                && rows.last?.id != messages.last?.id
                && rows.contains { $0.id == messages.last?.id }
            let prepended = !messages.isEmpty && rows.first?.id != messages.first?.id
                && rows.last?.id == messages.last?.id
            if appended {
                withAnimation(.smooth(duration: 0.25)) { messages = rows }
            } else {
                messages = rows
            }
            if prepended && atBottom { bottomPin &+= 1 }
        }
        // Контакта нет или он не прочитался — ключ не подтверждён:
        // отправку это не откроет, её всё равно решает ядро.
        let decided = SendMode.decide(
            keyChanged: snap.contact?.keyChanged == true,
            replaced: snap.contact?.replaced == true,
            keyConfirmed: snap.contact?.keyConfirmed == true,
            isBot: snap.contact?.isBot == true,
            request: snap.request == .incoming,
            blocked: snap.blocked
        )
        if mode != decided { mode = decided }
        // Следующее открытие — сразу с этим видом (`ChatCache`).
        ChatCache.shared.store(.init(rows: messages, pinnedId: pinnedId, mode: mode, blocked: blocked,
                                     chatId: resolvedChatId), peer: peerUsername)

        // Отметка «прочитано» — до последнего входящего, и только после
        // принятия запроса: незнакомец не должен узнать, что прочли.
        // Одна отметка на новое входящее, а не на каждое обновление экрана.
        // Чат на экране — его входящие прочитаны (значок в списке гаснет).
        // Только когда пришло новое входящее: прежде отметка (запись в базу
        // и перечитывание списка чатов) шла на каждое обновление экрана.
        // 🔐 Только когда приложение на экране. Свёрнутое ещё до полуминуты
        // принимает (до автоблокировки), и открытый чат отмечал пришедшее
        // прочитанным, а собеседник получал «прочитано» за сообщение,
        // которого никто не видел. Вернётся на экран — отметка сразу
        // (`scenePhase` выше).
        guard UIApplication.shared.applicationState == .active else { return }
        if !snap.chatId.isEmpty, readMarkedFor != (snap.lastIncoming ?? "") {
            readMarkedFor = snap.lastIncoming ?? ""
            let chat = snap.chatId
            Background.detach {
                _ = try? messenger.markChatRead(chatId: chat, nowMillis: CoreStore.nowMillis)
                Task { @MainActor in Inbox.shared.readChanged() }
            }
        }
        if mode == .open, let id = snap.lastIncoming, id != receiptSentFor {
            sendReadReceipt(messenger: messenger, peer: peer, until: id)
        }
    }

    /// «Прочитано» до `until` — в фоне, без ожидания: обновление экрана (и
    /// отправка, которая его ждёт) не стоит за квитанцией.
    ///
    /// Одна квитанция за раз, и следующая — сразу до самого нового: серия
    /// из сотен входящих прежде давала квитанцию на каждое обновление, то
    /// есть сотни запросов через Tor; квитанция «до» накрывает все прежние.
    private func sendReadReceipt(messenger: Messenger, peer: String, until id: String) {
        receiptSentFor = id
        if receiptInFlight {
            receiptPending = id
            return
        }
        receiptInFlight = true
        Task {
            var next: String? = id
            while let current = next {
                let sent = (try? await Background.run {
                    try messenger.sendReadReceipt(peerUsername: peer, untilMessageId: current, nowMillis: CoreStore.nowMillis)
                }) != nil
                // Не ушла — следующее обновление попробует снова.
                if !sent, receiptSentFor == current { receiptSentFor = nil }
                next = receiptPending
                receiptPending = nil
            }
            receiptInFlight = false
        }
    }

    /// Реакция: та же своя — снять, иная — поставить. На экране сразу,
    /// собеседнику — следом; не ушла — вернуть как было.
    private func react(_ message: MessageRow, _ emoji: String) {
        guard let messenger = try? CoreStore.shared.current() else { return }
        let current = message.reactions.first { $0.mine }?.emoji
        let next = current == emoji ? "" : emoji
        UIImpactFeedbackGenerator(style: .light).impactOccurred()
        if let index = messages.firstIndex(where: { $0.id == message.id }) {
            var updated = messages[index].reactions.filter { !$0.mine }
            if !next.isEmpty { updated.append(ReactionCell(emoji: next, mine: true)) }
            withAnimation(.snappy(duration: 0.22)) { messages[index].reactions = updated }
        }
        let peer = peerUsername
        let target = message.id
        pendingReactions[target] = next
        Task {
            let done = await Reach.settle(while: { pendingReactions[target] == next }) {
                try messenger.sendReaction(peerUsername: peer, targetMessageId: target, emoji: next,
                                           nowMillis: CoreStore.nowMillis)
            }
            // Снимается только своё: новое нажатие поставило другое.
            if pendingReactions[target] == next { pendingReactions[target] = nil }
            if !done {
                toast = L10n.t("Реакция не ушла — нет связи", "Reaction not sent — no connection", "Reazione non inviata: nessuna connessione")
            }
            await refresh()
        }
    }

    /// Не ушедшее — ещё раз: повтор — новая отправка того же текста, а
    /// неудачное убирается из базы (`discardFailedMessage`), без дублей.
    private func retry(_ message: MessageRow) {
        guard message.status == .failed else { return }
        if let upload = message.upload {
            UIImpactFeedbackGenerator(style: .light).impactOccurred()
            discard(message)
            sendUpload(upload)
            return
        }
        guard !message.text.isEmpty || !message.attachments.isEmpty else { return }
        UIImpactFeedbackGenerator(style: .light).impactOccurred()
        // Записанное в базу — то же сообщение снова в очередь: у
        // собеседника оно будет одно, без дубля.
        if !message.id.hasPrefix("local-"), let messenger = try? CoreStore.shared.current() {
            let id = message.id
            toast = nil
            if let index = messages.firstIndex(where: { $0.id == id }) {
                withAnimation(.snappy(duration: 0.2)) { messages[index].status = .pending }
            }
            Task {
                let queued = (try? await Background.run {
                    try messenger.retryMessage(messageId: id, nowMillis: CoreStore.nowMillis)
                }) ?? false
                await refresh()
                if queued { Outbox.shared.kick() }
            }
            return
        }
        guard !message.text.isEmpty else { return }
        discard(message)
        send(text: message.text)
    }

    /// Убрать неотправленное — и с экрана, и из базы.
    private func discard(_ message: MessageRow) {
        messages.removeAll { $0.id == message.id }
        inFlight.removeAll { $0.id == message.id }
        guard !message.id.hasPrefix("local-"), let messenger = try? CoreStore.shared.current() else { return }
        let id = message.id
        Background.detach {
            _ = try? messenger.discardFailedMessage(messageId: id, nowMillis: CoreStore.nowMillis)
        }
    }

    private func send() {
        let text = composer.text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty else { return }
        composer.text = ""
        send(text: text)
    }

    private func send(text: String) {
        guard let messenger = try? CoreStore.shared.current() else { return }
        toast = nil
        let reply = replying?.id
        if replying != nil { withAnimation(.snappy(duration: 0.2)) { replying = nil } }
        UIImpactFeedbackGenerator(style: .light).impactOccurred()
        let peer = peerUsername
        let now = CoreStore.nowMillis
        // Заранее запрошенный discovery этой отправкой израсходован: для
        // следующего сообщения — новый, как только начнут печатать. Прежде
        // ограничение «раз в 15 секунд» оставляло второе сообщение без него,
        // и оно ждало ещё один запрос через Tor (5 секунд — первое, 10 —
        // остальные).
        lastPrefetch = .distantPast
        Task {
            // ⚡ В очередь отправки: запись в базу — миллисекунды, без сети и
            // без замка ядра. Сообщение уже не пропадёт — ни при выходе из
            // чата, ни при выгрузке приложения; доставка — `Outbox`.
            let queued = try? await Background.run {
                try messenger.queueMessage(peerUsername: peer, text: text, replyTo: reply, nowMillis: now)
            }
            if let id = queued {
                let startsDay = messages.last.map {
                    !Calendar.current.isDate(Self.date(of: $0), inSameDayAs: Date(timeIntervalSince1970: TimeInterval(now) / 1000))
                } ?? true
                let row = MessageRow(id: id, text: text, timestamp: now, outgoing: true, status: .pending,
                                     time: formatBubbleTime(now), startsDay: startsDay, replyTo: reply)
                if !messages.contains(where: { $0.id == id }) {
                    withAnimation(.smooth(duration: 0.25)) { messages.append(row) }
                }
                Outbox.shared.kick()
                // Список чатов — сразу с этим сообщением. Приём не
                // торопится: лишний запрос через Tor отправке ни к чему.
                inbox.outboxChanged()
                return
            }
            // Чата ещё нет (первое сообщение новому собеседнику) — прямо.
            sendDirect(text: text, reply: reply)
        }
    }

    /// Первое сообщение новому собеседнику: его ключ узнаётся из сети,
    /// очереди без чата писать некуда.
    private func sendDirect(text: String, reply: String?) {
        guard let messenger = try? CoreStore.shared.current() else { return }

        // «Отправляется», а не «отправлено»: на сервер оно ещё не ушло.
        let now = CoreStore.nowMillis
        let startsDay = messages.last.map {
            !Calendar.current.isDate(Self.date(of: $0), inSameDayAs: Date(timeIntervalSince1970: TimeInterval(now) / 1000))
        } ?? true
        let local = MessageRow(id: "local-\(UUID().uuidString)", text: text, timestamp: now,
                               outgoing: true, status: .pending, time: formatBubbleTime(now), startsDay: startsDay,
                               replyTo: reply)
        withAnimation(.smooth(duration: 0.25)) { messages.append(local) }
        inFlight.append(local)
        let peer = peerUsername
        Task {
            // Новый собеседник часто приходит по ссылке из другого
            // приложения — Tor ещё подключается: дождаться, а не ставить
            // крест сразу (при закрытом маршруте запрос не уходит вовсе).
            await NetworkController.shared.awaitRoute(upTo: 30)
            do {
                _ = try await Background.run {
                    if let reply {
                        try messenger.sendReply(peerUsername: peer, text: text, replyTo: reply, nowMillis: CoreStore.nowMillis)
                    } else {
                        try messenger.sendMessage(peerUsername: peer, text: text, nowMillis: CoreStore.nowMillis)
                    }
                }
                inFlight.removeAll { $0.id == local.id }
                ReachWatcher.shared.kick()
                inbox.touch()
                await refresh()
                // Копии своим устройствам и сверка журнала — уже после
                // галочки: сообщение их не ждёт.
                Background.detach { _ = try? messenger.runPostSend(nowMillis: CoreStore.nowMillis) }
                // Следующее сообщение — одним запросом вместо двух.
                prefetch(force: true)
            } catch {
                inFlight.removeAll { $0.id == local.id }
                switch error as? FfiError {
                case .IdentityChanged, .PeerUnconfirmed:
                    // 🔐 Ядро отвергло ключ: текст возвращается в поле —
                    // он не ушёл никуда (ядро его и не хранит).
                    messages.removeAll { $0.id == local.id }
                    composer.text = text
                    toast = L10n.t("Сначала сверьте код безопасности", "Compare the safety number first", "Prima confronta il numero di sicurezza")
                    await refresh()
                default:
                    // Крест, а не молчание: «отправленное», но не ушедшее
                    // сообщение — худший исход. Ядро уже записало его «не
                    // отправлено»; нет в базе (первое сообщение) — крест здесь.
                    await refresh()
                    if !messages.contains(where: { $0.outgoing && $0.text == text && $0.status == .failed }) {
                        var failed = local
                        failed.status = .failed
                        messages.removeAll { $0.id == local.id }
                        messages.append(failed)
                    }
                    toast = L10n.t("Не отправлено — нет связи. Нажмите на сообщение, чтобы повторить",
                                   "Not sent — no connection. Tap the message to retry",
                                   "Non inviato: nessuna connessione. Tocca il messaggio per riprovare")
                }
            }
        }
    }

    private func accept() {
        guard let messenger = try? CoreStore.shared.current() else { return }
        let chat = resolvedChatId
        Task {
            _ = try? await Background.run { try messenger.acceptChat(chatId: chat, nowMillis: CoreStore.nowMillis) }
            await refresh()
        }
    }

    private func decline() {
        guard let messenger = try? CoreStore.shared.current() else { return }
        let chat = resolvedChatId
        Task {
            _ = try? await Background.run { try messenger.declineChat(chatId: chat, nowMillis: CoreStore.nowMillis) }
            inbox.touch()
            dismiss()
        }
    }

    /// 🔐 Жалоба доказывается сертификатом отправителя с его конверта:
    /// пока собеседник ничего не прислал, доказать нечем (`canReportChat`).
    /// Новое окно — после того как закроется профиль: SwiftUI не
    /// показывает второе окно, пока первое ещё уезжает.
    private func presentAfterSheet(_ show: @escaping () -> Void) async {
        if showProfile {
            showProfile = false
            try? await Task.sleep(for: .milliseconds(450))
        }
        show()
    }

    private func startReport() {
        guard let messenger = try? CoreStore.shared.current() else { return }
        let chat = resolvedChatId
        Task {
            let can = (try? await Background.run { try messenger.canReportChat(chatId: chat) }) ?? false
            if can {
                await presentAfterSheet { showReport = true }
            } else {
                toast = L10n.t("Пожаловаться можно, когда собеседник вам что-нибудь напишет.",
                               "You can report once they have sent you a message.", "Puoi segnalare dopo che ti ha inviato un messaggio.")
            }
        }
    }

    /// 🔐 Жалоба уходит с сертификатом отправителя (доказательство, что
    /// он вам писал), причиной и — если человек так решил — уликами,
    /// которые ядро шифрует здесь ключом админ-центра.
    private func sendReport(_ report: ReportDraft) {
        guard let messenger = try? CoreStore.shared.current() else { return }
        let chat = resolvedChatId
        let peer = peerUsername
        let alsoBlock = report.alsoBlock
        toast = L10n.t("Отправляем жалобу…", "Sending the report…", "Invio della segnalazione…")
        Task {
            do {
                let outcome = try await Background.run {
                    try messenger.reportChatWithEvidence(chatId: chat, reason: report.reason, quotes: report.quotes,
                                                         images: report.images, nowMillis: CoreStore.nowMillis)
                }
                let recorded = outcome.recorded
                let evidenceLost = report.hasEvidence && !outcome.evidenceStored
                if alsoBlock {
                    _ = try? await Background.run {
                        try messenger.blockChat(chatId: chat, username: peer.isEmpty ? nil : peer, nowMillis: CoreStore.nowMillis)
                    }
                    await refresh()
                }
                UINotificationFeedbackGenerator().notificationOccurred(.success)
                if evidenceLost {
                    toast = L10n.t("Жалоба отправлена, но сервер сейчас не принимает вложения.",
                                   "Report sent, but the server is not accepting attachments right now.",
                                   "Segnalazione inviata, ma ora il server non accetta allegati.")
                } else if recorded {
                    toast = L10n.t("Жалоба отправлена. Спасибо.", "Report sent. Thank you.", "Segnalazione inviata. Grazie.")
                } else {
                    toast = report.hasEvidence
                        ? L10n.t("Вы уже жаловались — вложения добавлены к жалобе.", "You had already reported — the attachments were added.", "Avevi già segnalato: gli allegati sono stati aggiunti.")
                        : L10n.t("Вы уже жаловались на этот аккаунт.", "You have already reported this account.", "Hai già segnalato questo account.")
                }
            } catch {
                toast = L10n.t("Жалобу отправить не удалось. Проверьте связь и попробуйте ещё раз.",
                               "Could not send the report. Check the connection and try again.", "Impossibile inviare la segnalazione. Controlla la connessione e riprova.")
            }
        }
    }

    /// Кнопка со ссылкой возвращает ссылку и ничего не отправляет; кнопка
    /// с данными отправляет их автору сообщения. 🔐 Нажатие сообщает боту,
    /// что человек сейчас у телефона, — как любой ответ.
    private func press(_ message: MessageRow, row: Int, column: Int) {
        guard let messenger = try? CoreStore.shared.current() else { return }
        let id = message.id
        // Мини-приложение — внутри GasApp, с подписанными данными запуска.
        if message.buttons.indices.contains(row), message.buttons[row].indices.contains(column),
           message.buttons[row][column].isWebApp {
            UIImpactFeedbackGenerator(style: .light).impactOccurred()
            Task {
                do {
                    let launch = try await Background.run {
                        try messenger.webAppLaunch(messageIdText: id, row: UInt32(row), column: UInt32(column),
                                                   nowMillis: CoreStore.nowMillis)
                    }
                    guard let url = URL(string: launch.url), url.scheme == "https" else { return }
                    webApp = WebAppTarget(url: url, initData: launch.initData, botUsername: launch.botUsername,
                                          messageId: id)
                } catch {
                    toast = L10n.t("Мини-приложение не открылось", "The mini app did not open", "La mini app non si è aperta")
                }
            }
            return
        }
        Task {
            do {
                let link = try await Background.run {
                    try messenger.pressMessageButton(messageIdText: id, row: UInt32(row), column: UInt32(column),
                                                     nowMillis: CoreStore.nowMillis)
                }
                if let link {
                    pendingLink = link
                } else {
                    toast = L10n.t("Отправлено", "Sent", "Inviato")
                }
            } catch {
                toast = L10n.t("Кнопка не сработала", "The button didn’t work", "Il pulsante non ha funzionato")
            }
        }
    }

    // MARK: - Закреп

    private func pinnedBar(_ message: MessageRow) -> some View {
        HStack(spacing: 10) {
            RoundedRectangle(cornerRadius: 2).fill(GasAppColor.accent).frame(width: 3, height: 32)
            VStack(alignment: .leading, spacing: 1) {
                Text(L10n.t("Закреплённое", "Pinned", "Fissato"))
                    .font(GasFont.text(12, .bold)).foregroundStyle(GasAppColor.accent)
                Text(AttachmentLabel.summary(message))
                    .font(GasFont.text(14)).foregroundStyle(GasAppColor.textPrimary).lineLimit(1)
            }
            Spacer()
            Button { pin(nil) } label: {
                Image(systemName: "xmark").font(.system(size: 13, weight: .bold))
                    .foregroundStyle(GasAppColor.textTertiary)
                    .frame(width: 30, height: 30)
            }
            .accessibilityLabel(L10n.t("Открепить", "Unpin", "Sblocca"))
        }
        .padding(.horizontal, 14).padding(.vertical, 6)
        .background(GasAppColor.bgRaised)
        .overlay(alignment: .bottom) { Rectangle().fill(GasAppColor.line).frame(height: 1) }
        .contentShape(Rectangle())
        .onTapGesture { jump(to: message.id) }
    }

    /// Закрепить у обоих (`nil` — открепить): на экране сразу.
    private func pin(_ id: String?) {
        guard let messenger = try? CoreStore.shared.current() else { return }
        let previous = pinnedId
        UIImpactFeedbackGenerator(style: .light).impactOccurred()
        pinnedId = id
        let intent = PendingPin(target: id)
        pendingPin = intent
        let peer = peerUsername
        Task {
            let done = await Reach.settle(while: { pendingPin == intent }) {
                try messenger.pinMessage(peerUsername: peer, messageId: id, nowMillis: CoreStore.nowMillis)
            }
            let latest = pendingPin == intent
            if latest { pendingPin = nil }
            if !done, latest {
                pinnedId = previous
                toast = L10n.t("Не закреплено — нет связи", "Not pinned — no connection", "Non fissato: nessuna connessione")
            }
        }
    }

    // MARK: - Поиск в чате

    private var searchBar: some View {
        HStack(spacing: 10) {
            HStack(spacing: 6) {
                Image(systemName: "magnifyingglass").foregroundStyle(GasAppColor.textTertiary)
                TextField(L10n.t("Поиск в чате", "Search in chat", "Cerca nella chat"), text: $searchText)
                    .focused($searchFocused)
                    .textInputAutocapitalization(.never)
                    .submitLabel(.search)
                    .onSubmit { step(-1) }
            }
            .padding(.horizontal, 10).padding(.vertical, 8)
            .background(RoundedRectangle(cornerRadius: 12).fill(GasAppColor.bgCard))
            if !searchText.isEmpty {
                Text(hits.isEmpty ? L10n.t("нет", "none", "nessuno") : "\(hitIndex + 1)/\(hits.count)")
                    .font(GasFont.text(13, .semibold)).monospacedDigit()
                    .foregroundStyle(GasAppColor.textSecondary)
                Button { step(-1) } label: { Image(systemName: "chevron.up") }
                    .disabled(hitIndex <= 0)
                    .accessibilityLabel(L10n.t("Раньше", "Earlier", "Precedente"))
                Button { step(1) } label: { Image(systemName: "chevron.down") }
                    .disabled(hitIndex >= hits.count - 1)
                    .accessibilityLabel(L10n.t("Позже", "Later", "Successivo"))
            }
            Button(L10n.t("Готово", "Done", "Fine")) {
                searching = false
                searchText = ""
                hits = []
            }
            .font(GasFont.text(15, .semibold))
        }
        .foregroundStyle(GasAppColor.accent)
        .padding(.horizontal, 12).padding(.vertical, 8)
        .background(GasAppColor.bgRaised)
    }

    /// Найденное — по загруженной переписке, сразу, без сети и ядра.
    private func findHits(_ text: String) {
        let needle = text.trimmingCharacters(in: .whitespaces)
        guard !needle.isEmpty else {
            hits = []
            return
        }
        hits = messages.filter { $0.text.localizedCaseInsensitiveContains(needle) }.map(\.id)
    }

    private func step(_ delta: Int) {
        let next = hitIndex + delta
        guard hits.indices.contains(next) else { return }
        UISelectionFeedbackGenerator().selectionChanged()
        hitIndex = next
    }

    /// Сколько вложений — под строкой «Медиа и файлы».
    private var mediaSummary: String {
        let count = messages.reduce(0) { $0 + $1.attachments.count }
        return count == 0 ? L10n.t("Пока ничего", "Nothing yet", "Ancora niente")
                          : L10n.t("Вложений: \(count)", "Attachments: \(count)", "Allegati: \(count)")
    }

    // MARK: - Профиль собеседника

    private var profileSheet: some View {
        NavigationStack {
            List {
                Section {
                    VStack(spacing: 10) {
                        Avatar(name: peerUsername.isEmpty ? title : peerUsername, size: 92,
                               image: PhotoStore.shared.chats[resolvedChatId])
                        Text(peerUsername.isEmpty ? title : "@\(peerUsername)")
                            .font(GasFont.display(24)).foregroundStyle(GasAppColor.textPrimary)
                        Label(verificationLabel.0, systemImage: contact?.verified == true ? "checkmark.seal.fill" : "key.fill")
                            .font(GasFont.text(13, .semibold)).foregroundStyle(verificationLabel.1)
                            .padding(.horizontal, 12).padding(.vertical, 5)
                            .background(Capsule().fill(verificationLabel.1.opacity(0.14)))
                        if blocked {
                            Label(L10n.t("Заблокирован", "Blocked", "Bloccato"), systemImage: "hand.raised.fill")
                                .font(GasFont.text(13, .semibold)).foregroundStyle(GasAppColor.error)
                        }
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 8)
                    .listRowBackground(Color.clear)
                }

                Section {
                    NavigationLink {
                        ChatMediaScreen(messages: messages)
                    } label: {
                        SettingRow(icon: "photo.on.rectangle.angled", tone: .pink,
                                   title: L10n.t("Медиа и файлы", "Media and files", "Media e file"),
                                   detail: mediaSummary)
                    }
                }

                Section {
                    Button { Task { await presentAfterSheet { showSafety = true } } } label: {
                        SettingRow(icon: "checkmark.shield.fill", tone: .sky,
                                   title: L10n.t("Код безопасности", "Safety number", "Numero di sicurezza"),
                                   detail: L10n.t("Сверьте лично — и никто не встанет между вами",
                                                  "Compare in person — then nobody can stand in between",
                                                  "Confrontalo di persona: nessuno potrà mettersi in mezzo"))
                    }
                    .disabled(contact == nil)
                    Menu {
                        timerChoices
                    } label: {
                        SettingRow(icon: "timer", tone: .peach,
                                   title: L10n.t("Исчезающие сообщения", "Disappearing messages", "Messaggi effimeri"),
                                   detail: timerSummary)
                    }
                    .disabled(resolvedChatId.isEmpty)
                }

                Section {
                    Button { toggleBlock() } label: {
                        SettingRow(icon: blocked ? "hand.raised.slash.fill" : "hand.raised.fill", tone: .danger,
                                   title: blocked ? L10n.t("Разблокировать", "Unblock", "Sblocca")
                                                  : L10n.t("Заблокировать", "Block", "Blocca"))
                    }
                    Button { startReport() } label: {
                        SettingRow(icon: "flag.fill", tone: .danger,
                                   title: L10n.t("Пожаловаться", "Report", "Segnala"),
                                   detail: L10n.t("Можно приложить скриншоты", "You can attach screenshots", "Puoi allegare screenshot"))
                    }
                } footer: {
                    Text(L10n.t("Собеседник не узнает о блокировке и жалобе.",
                                "They are not told about a block or a report.",
                                "Non viene avvisato di blocchi o segnalazioni."))
                        .font(GasFont.caption).foregroundStyle(GasAppColor.textTertiary)
                }
                .disabled(resolvedChatId.isEmpty)
            }
            .listRowBackground(GasAppColor.bgCard)
            // Без пустоты над фото и между карточками: на записи экрана
            // владельца (2026-12-13) фото стояло на палец ниже заголовка, а
            // половина листа «на половину экрана» уходила на промежутки.
            .contentMargins(.top, 4, for: .scrollContent)
            .listSectionSpacing(.compact)
            .scrollContentBackground(.hidden)
            .background(GasAppColor.bgBase.ignoresSafeArea())
            .navigationTitle(L10n.t("Профиль", "Profile", "Profilo"))
            .navigationBarTitleDisplayMode(.inline)
            // Панель заголовка — с фоном: прежде она была прозрачной, и
            // «@имя» при прокрутке наезжало на «Профиль» (видео 2026-12-13).
            .toolbarBackground(GasAppColor.bgBase, for: .navigationBar)
            .toolbarColorScheme(.dark, for: .navigationBar)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button(L10n.t("Готово", "Done", "Fatto")) { showProfile = false }
                        .fontWeight(.semibold)
                }
            }
        }
        .presentationDetents([.medium, .large])
        .presentationBackground(GasAppColor.bgBase)
    }

    private func toggleBlock() {
        guard let messenger = try? CoreStore.shared.current() else { return }
        let chat = resolvedChatId
        let peer = peerUsername
        let unblock = blocked
        Task {
            _ = try? await Background.run {
                if unblock {
                    try messenger.unblockChat(chatId: chat)
                } else {
                    try messenger.blockChat(chatId: chat, username: peer.isEmpty ? nil : peer, nowMillis: CoreStore.nowMillis)
                }
            }
            await refresh()
        }
    }
}

/// Время в пузыре: только часы и минуты — день стоит плашкой над
/// сообщениями. Прежде старые сообщения подписывались датой («27 нояб.»),
/// и под каждым была одна и та же дата вместо времени.
func formatBubbleTime(_ millis: Int64) -> String {
    Date(timeIntervalSince1970: TimeInterval(millis) / 1000).formatted(date: .omitted, time: .shortened)
}

/// Колонка пузыря: ширина — по самому широкому содержимому (не больше
/// предложенной), и эту ширину получают все части. Цитата тянется до
/// ширины ответа, но сама пузырь не раздувает: прежде она занимала все
/// 320 точек, и короткий ответ «Test» стоял в огромном пустом пузыре.
struct BubbleColumn: Layout {
    /// Сколько часть может требовать для себя: длинная цитата к короткому
    /// ответу берёт не больше этого и обрезается многоточием.
    struct WidthCap: LayoutValueKey {
        static let defaultValue: CGFloat = .infinity
    }

    var spacing: CGFloat = 4

    private func width(_ proposal: ProposedViewSize, _ subviews: Subviews) -> CGFloat {
        let limit = proposal.width ?? .infinity
        let widest = subviews.map { min($0.sizeThatFits(.unspecified).width, $0[WidthCap.self]) }.max() ?? 0
        return min(widest, limit)
    }

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        let width = width(proposal, subviews)
        let heights = subviews.map { $0.sizeThatFits(ProposedViewSize(width: width, height: nil)).height }
        let gaps = CGFloat(max(subviews.count - 1, 0)) * spacing
        return CGSize(width: width, height: heights.reduce(0, +) + gaps)
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        let width = bounds.width
        var y = bounds.minY
        for subview in subviews {
            let proposed = ProposedViewSize(width: width, height: nil)
            let height = subview.sizeThatFits(proposed).height
            subview.place(at: CGPoint(x: bounds.minX, y: y), anchor: .topLeading, proposal: proposed)
            y += height + spacing
        }
    }
}

struct MessageBubble: View, Equatable {
    let message: MessageRow
    /// Сообщение, на которое этот ответ (если оно в загруженной переписке).
    var quote: MessageRow?
    /// Имя собеседника — для подписи цитаты.
    var peerName = ""
    /// Сообщение того же человека прямо выше / ниже — одна «пачка»:
    /// углы со стороны говорящего мельче, хвостик только у последнего.
    var joinsPrevious = false
    var joinsNext = false
    /// Подпись «не отправлено · нажмите» под пузырём. Несколько
    /// неотправленных подряд — подпись только у последнего, у остальных —
    /// значок повтора: прежде красная строка стояла под каждым.
    var showsFailedNote = true
    /// Нажали на реакцию под сообщением.
    var onReaction: (String) -> Void = { _ in }
    /// Нажали на цитату — перейти к исходному.
    var onQuote: () -> Void = {}

    /// Обработчики не сравниваются: они зовут экран переписки с тем же
    /// сообщением, что и сравнивается (`message`).
    static func == (lhs: MessageBubble, rhs: MessageBubble) -> Bool {
        lhs.message == rhs.message && lhs.quote == rhs.quote && lhs.peerName == rhs.peerName
            && lhs.joinsPrevious == rhs.joinsPrevious && lhs.joinsNext == rhs.joinsNext
            && lhs.showsFailedNote == rhs.showsFailedNote
    }

    /// Время пузыря: посчитанное при чтении переписки, иначе — здесь.
    private var time: String {
        message.time.isEmpty ? formatBubbleTime(message.timestamp) : message.time
    }

    private var textColor: Color {
        message.outgoing ? GasAppColor.bubbleOutgoingText : GasAppColor.textPrimary
    }

    private var metaColor: Color {
        message.outgoing ? GasAppColor.bubbleOutgoingMeta : GasAppColor.textTertiary
    }

    var body: some View {
        HStack(alignment: .bottom, spacing: 0) {
            if message.outgoing { Spacer(minLength: 52) }
            if message.status == .failed {
                // Значок повтора — у края пузыря, как в iMessage: видно,
                // какое именно не ушло, без строки текста под каждым.
                Image(systemName: "exclamationmark.arrow.circlepath")
                    .font(.system(size: 17, weight: .semibold))
                    .foregroundStyle(GasAppColor.error)
                    .frame(width: 28, height: 28)
                    .padding(.trailing, 4)
                    .padding(.bottom, showsFailedNote ? 18 : 0)
                    .transition(.scale(scale: 0.5).combined(with: .opacity))
                    .accessibilityHidden(true)
            }
            bubble
            if !message.outgoing { Spacer(minLength: 52) }
        }
        .animation(.snappy(duration: 0.22), value: message.status == .failed)
    }

    private var bubble: some View {
        // Место на карте — карточкой, а не текстом с адресом сайта.
        let place = LocationMessage(text: message.text)
        // Снимок — до краёв пузыря, без полей; один, без подписи — и время
        // поверх него, а не пустой строкой под ним (как в Telegram).
        let framed = place == nil && message.showsPictures
        let bare = framed && message.text.isEmpty && message.reactions.isEmpty
        let inset: CGFloat = framed ? 8 : 0
        return BubbleColumn(spacing: 4) {
            if message.replyTo != nil {
                QuoteView(quote: quote, peerName: peerName, onOutgoing: message.outgoing)
                    .contentShape(Rectangle())
                    .onTapGesture(perform: onQuote)
                    // Последним: значение читает колонка у прямого потомка.
                    .layoutValue(key: BubbleColumn.WidthCap.self, value: 220)
            }
            if let place {
                LocationBubble(place: place, outgoing: message.outgoing, descriptor: message.attachments.first,
                               upload: message.upload, sending: message.status == .pending)
            } else {
                ForEach(Array(message.attachments.enumerated()), id: \.offset) { _, descriptor in
                    AttachmentView(descriptor: descriptor)
                }
                if let upload = message.upload {
                    LocalUpload(upload: upload, sending: message.status == .pending)
                }
            }
            if bare {
                EmptyView()
            } else if message.reactions.isEmpty {
                if message.text.isEmpty || place != nil {
                    // Только вложение: время — строкой под ним, справа.
                    HStack { Spacer(minLength: 0); meta }
                } else {
                    textWithMeta
                        .padding(.horizontal, inset).padding(.bottom, inset / 3)
                        // Подпись переносится по ширине снимка, а не
                        // растягивает пузырь шире него.
                        .layoutValue(key: BubbleColumn.WidthCap.self, value: framed ? 240 : .infinity)
                }
            } else {
                // С реакциями: текст, а под ним — реакции слева и время
                // справа, одной строкой, как в Telegram.
                if !message.text.isEmpty, place == nil {
                    plainText
                        .padding(.horizontal, inset)
                        .layoutValue(key: BubbleColumn.WidthCap.self, value: framed ? 240 : .infinity)
                }
                HStack(alignment: .bottom, spacing: 8) {
                    ReactionChips(reactions: message.reactions, onOutgoing: message.outgoing, onTap: onReaction)
                    Spacer(minLength: 0)
                    meta
                }
                .padding(.top, 1)
                .padding(.horizontal, inset).padding(.bottom, inset / 3)
                .transition(.opacity)
            }
        }
        .overlay(alignment: .bottomTrailing) {
            if bare {
                meta
                    .padding(.horizontal, 7).padding(.vertical, 3)
                    .background(Capsule().fill(.black.opacity(0.5)))
                    .padding(6)
                    .allowsHitTesting(false)
            }
        }
        .padding(.horizontal, framed ? 3 : 11)
        .padding(.top, framed && message.replyTo == nil ? 3 : 7)
        .padding(.bottom, framed ? 3 : 6)
        .background(bubbleShape.fill(message.outgoing ? Self.outgoingFill : AnyShapeStyle(GasAppColor.bgCard)))
        // Входящий — тонкой кромкой: на звёздном фоне край пузыря читается.
        .overlay {
            if !message.outgoing {
                bubbleShape.stroke(GasAppColor.line.opacity(0.45), lineWidth: 0.6)
            }
        }
        .contentShape(.contextMenuPreview, bubbleShape)
        // Пузырь — не шире 340 точек; на узком экране его держит отступ 52.
        .frame(maxWidth: Self.maxWidth, alignment: message.outgoing ? .trailing : .leading)
        .overlay(alignment: .bottomTrailing) {
            if message.status == .failed && showsFailedNote {
                Text(L10n.t("Не отправлено · нажмите, чтобы повторить", "Not sent · tap to retry", "Non inviato · tocca per riprovare"))
                    .font(GasFont.text(11, .semibold)).foregroundStyle(GasAppColor.error)
                    .fixedSize()
                    .offset(y: 18)
            }
        }
        .padding(.bottom, message.status == .failed && showsFailedNote ? 18 : 0)
    }

    static let maxWidth: CGFloat = 340

    /// Свой пузырь — мягким градиентом сверху вниз, а не плоской заливкой.
    private static let outgoingFill = AnyShapeStyle(LinearGradient(
        colors: [Color(hex: 0x4A56D0), GasAppColor.bubbleOutgoing],
        startPoint: .top, endPoint: .bottom))

    /// Углы: со стороны говорящего внутри «пачки» — мелкие, у последнего
    /// в пачке — хвостик (DESIGN.md: угол 6 со стороны говорящего).
    private var bubbleShape: UnevenRoundedRectangle {
        let big: CGFloat = 17
        let small: CGFloat = 6
        let sideTop = joinsPrevious ? small : big
        let sideBottom = small
        return UnevenRoundedRectangle(
            topLeadingRadius: message.outgoing ? big : sideTop,
            bottomLeadingRadius: message.outgoing ? big : sideBottom,
            bottomTrailingRadius: message.outgoing ? sideBottom : big,
            topTrailingRadius: message.outgoing ? sideTop : big,
            style: .continuous
        )
    }

    /// Текст и время в одной строке, как в Telegram: к тексту дописан
    /// невидимый «заполнитель» шириной со время и галочки, а настоящие
    /// время и галочки лежат поверх, в правом нижнем углу. Короткое
    /// сообщение — одна строка; длинное — время в конце последней строки,
    /// если там есть место, иначе строкой ниже.
    private var textWithMeta: some View {
        // Ссылки — нажимаются: GasApp (контакт, канал, `@имя`) — в
        // приложении, остальные — в браузере (`AppModel.route`).
        // Одной строкой с атрибутами, а не склейкой двух `Text` через `+`:
        // ссылка — в том же `Text`, что получает касание.
        Text(textWithPlaceholder)
            .foregroundStyle(textColor)
            .multilineTextAlignment(.leading)
            .fixedSize(horizontal: false, vertical: true)
            .overlay(alignment: .bottomTrailing) {
                meta.offset(y: 3)
            }
    }

    /// Текст без места под время: оно стоит в строке реакций.
    private var plainText: some View {
        Text(linkedText)
            .foregroundStyle(textColor)
            .multilineTextAlignment(.leading)
            .fixedSize(horizontal: false, vertical: true)
    }

    /// Текст сообщения; `@имя` и ссылки — полужирные, в своём пузыре ещё и
    /// подчёркнутые: цвет ссылки там тот же, что у текста.
    private var linkedText: AttributedString {
        LinkText.attributed(message.text,
                            link: message.outgoing ? GasAppColor.bubbleOutgoingText : GasAppColor.accent,
                            font: GasFont.text(16),
                            linkFont: GasFont.text(16, .semibold),
                            underline: message.outgoing)
    }

    /// Текст сообщения и невидимое место под время — одной строкой.
    private var textWithPlaceholder: AttributedString {
        var placeholder = AttributedString(metaPlaceholder)
        placeholder.font = GasFont.text(11)
        placeholder.foregroundColor = Color.clear
        return linkedText + placeholder
    }

    /// Невидимое место под время: неразрывные пробелы, чтобы оно не
    /// переносилось по частям.
    private var metaPlaceholder: String {
        let gap = "\u{2002}\u{2002}"
        let clock = time.replacingOccurrences(of: " ", with: "\u{00A0}")
        let ticks = message.outgoing ? "\u{2003}\u{2003}" : ""
        return gap + clock + ticks
    }

    /// Время лежит поверх снимка, а не на пузыре.
    private var onPicture: Bool {
        message.showsPictures && message.text.isEmpty && message.reactions.isEmpty
    }

    private var meta: some View {
        HStack(spacing: 3) {
            Text(time)
            if message.outgoing {
                // Смена статуса — коротко: видно, что галочка появилась.
                statusIcon
                    .font(.system(size: 11, weight: .bold))
                    .id(message.status)
                    .transition(.scale(scale: 0.7).combined(with: .opacity))
            }
        }
        .animation(.snappy(duration: 0.2), value: message.status)
        .font(GasFont.text(11))
        .foregroundStyle(onPicture ? .white : metaColor)
        .fixedSize()
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(message.outgoing
            ? "\(time), \(Self.statusText(message.status))"
            : time)
    }

    /// Статус значком: часы — уходит; одна галочка — на сервере; две —
    /// дошло до телефона; две золотые — прочитано; красный — не ушло.
    @ViewBuilder
    private var statusIcon: some View {
        switch message.status {
        case .pending:
            Image(systemName: "clock").symbolEffect(.pulse, options: .repeating)
        case .sent:
            Image(systemName: "checkmark")
        case .delivered:
            DoubleCheck()
        case .read:
            DoubleCheck().foregroundStyle(GasAppColor.accent)
        case .failed:
            Image(systemName: "exclamationmark.circle.fill").foregroundStyle(GasAppColor.error)
        }
    }

    static func statusText(_ status: FfiDeliveryStatus) -> String {
        switch status {
        case .pending: L10n.t("Отправляется…", "Sending…", "Invio…")
        case .sent: L10n.t("Отправлено, ещё не доставлено", "Sent, not delivered yet", "Inviato, non ancora consegnato")
        case .delivered: L10n.t("Доставлено на телефон собеседника", "Delivered to their phone", "Consegnato al suo telefono")
        case .read: L10n.t("Прочитано", "Read", "Letto")
        case .failed: L10n.t("Не отправлено", "Not sent", "Non inviato")
        }
    }
}

// Поле ввода переписки: фото, текст, кнопка отправки.
///
/// Отдельный вид ради отклика: набираемый текст читает только он.
/// Пока поле было частью экрана переписки, каждая буква перерисовывала
/// экран целиком — вместе с лентой сообщений.
/// Текст поля ввода переписки (см. `ChatScreen.composer`).
@Observable
final class ComposerDraft {
    var text = ""
}

struct ChatComposer: View {
    @Binding var draft: String
    /// Можно ли писать (решает ядро; экран лишь показывает).
    let enabled: Bool
    let onSend: () -> Void
    /// Выбрали фото и видео в галерее.
    let onMedia: ([PhotosPickerItem]) -> Void
    let onCamera: () -> Void
    let onLocation: () -> Void
    /// Записали голосовое: звук, длительность, огибающая.
    var onVoice: (Data, UInt32, [UInt8]) -> Void = { _, _, _ in }
    /// Выбрать файл.
    var onFile: () -> Void = {}
    /// В поле набирают текст (каждое изменение непустого поля).
    var onTyping: () -> Void = {}
    @State private var pickingMedia = false
    @State private var picked: [PhotosPickerItem] = []

    @State private var recorder = VoiceRecorder.shared
    /// Поле в фокусе — золотая кромка (DESIGN.md, «Inputs»).
    @FocusState private var typing: Bool
    /// Палец уехал влево — отпустить значит отменить.
    @State private var cancelArmed = false
    @State private var micDenied = false
    @State private var starting = false

    private var canSend: Bool {
        enabled && !draft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    var body: some View {
        HStack(spacing: 10) {
            if recorder.recording {
                recordingPanel
            } else {
                inputs
            }
            // Пусто — микрофон, есть текст — «отправить», как в Telegram.
            if canSend {
                sendButton
            } else {
                micButton
            }
        }
        .padding(.horizontal, 8).padding(.vertical, 8)
        // Панель — до самого края экрана: прежде под ней, у полоски «домой»,
        // просвечивало небо, и поле висело в воздухе.
        .background(GasAppColor.bgRaised.ignoresSafeArea(edges: .bottom))
        .onChange(of: draft) { _, new in
            if !new.isEmpty { onTyping() }
        }
        .overlay(alignment: .top) { Rectangle().fill(GasAppColor.line).frame(height: 1) }
        .disabled(!enabled)
        .opacity(enabled ? 1 : 0.4)
        .animation(.snappy(duration: 0.2), value: recorder.recording)
        .animation(.snappy(duration: 0.2), value: canSend)
        .alert(L10n.t("Нет доступа к микрофону", "No microphone access", "Nessun accesso al microfono"), isPresented: $micDenied) {
            Button(L10n.t("Настройки", "Settings", "Impostazioni")) {
                if let url = URL(string: UIApplication.openSettingsURLString) { UIApplication.shared.open(url) }
            }
            Button("OK", role: .cancel) {}
        } message: {
            Text(L10n.t("Разрешите микрофон для GasApp в настройках iPhone, чтобы записывать голосовые.",
                        "Allow the microphone for GasApp in iPhone Settings to record voice messages.",
                        "Consenti il microfono a GasApp nelle Impostazioni dell\u{2019}iPhone per registrare i vocali."))
        }
    }

    /// Фото и поле ввода.
    @ViewBuilder
    private var inputs: some View {
        // «Скрепка»: всё, что можно приложить, как в Telegram.
        Menu {
            Button { pickingMedia = true } label: {
                Label(L10n.t("Фото и видео", "Photos and videos", "Foto e video"), systemImage: "photo.on.rectangle.angled")
            }
            Button(action: onCamera) {
                Label(L10n.t("Камера", "Camera", "Fotocamera"), systemImage: "camera")
            }
            Button(action: onLocation) {
                Label(L10n.t("Геопозиция", "Location", "Posizione"), systemImage: "mappin.and.ellipse")
            }
            Button(action: onFile) {
                Label(L10n.t("Файл", "File", "File"), systemImage: "doc")
            }
        } label: {
            // Цель нажатия — 40 точек, как у кнопки справа (прежде 30).
            Image(systemName: "paperclip").font(.system(size: 21, weight: .semibold))
                .foregroundStyle(GasAppColor.accent)
                .frame(width: 40, height: 40)
                .contentShape(Circle())
        }
        .accessibilityLabel(L10n.t("Вложение", "Attach", "Allega"))
        // Видео — как снято: сожмёт его свой экран, и пересжатие галереей
        // только отняло бы время и качество.
        .photosPicker(isPresented: $pickingMedia, selection: $picked, maxSelectionCount: MediaComposer.limit,
                      selectionBehavior: .ordered, matching: .any(of: [.images, .videos]),
                      preferredItemEncoding: .current)
        .onChange(of: picked) { _, items in
            guard !items.isEmpty else { return }
            picked = []
            onMedia(items)
        }
        TextField(L10n.t("Сообщение", "Message", "Messaggio"), text: $draft,
                  prompt: Text(L10n.t("Сообщение", "Message", "Messaggio")).foregroundStyle(GasAppColor.textTertiary),
                  axis: .vertical)
            .focused($typing)
            .font(GasFont.text(16))
            .tint(GasAppColor.accent)
            .lineLimit(1...6)
            .padding(.leading, 14).padding(.trailing, draft.isEmpty ? 44 : 14).padding(.vertical, 10)
            .frame(minHeight: 40)
            // Камера — прямо в пустом поле, как в WhatsApp: снять и отправить
            // — одно касание, а не меню.
            .overlay(alignment: .trailing) {
                if draft.isEmpty {
                    Button(action: onCamera) {
                        Image(systemName: "camera").font(.system(size: 18, weight: .semibold))
                            .foregroundStyle(GasAppColor.textTertiary)
                            .frame(width: 44, height: 40)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(PressScale())
                    .transition(.opacity)
                    .accessibilityLabel(L10n.t("Камера", "Camera", "Fotocamera"))
                }
            }
            .background(RoundedRectangle(cornerRadius: GasRadius.composer, style: .continuous).fill(GasAppColor.bgCard))
            .overlay(RoundedRectangle(cornerRadius: GasRadius.composer, style: .continuous)
                .strokeBorder(typing ? GasAppColor.accent.opacity(0.45) : GasAppColor.line.opacity(0.8),
                              lineWidth: typing ? 1.5 : 1))
            .foregroundStyle(GasAppColor.textPrimary)
            .animation(.easeOut(duration: 0.15), value: typing)
    }

    /// Идёт запись: красная точка в такт голосу, время, «влево — отмена».
    private var recordingPanel: some View {
        HStack(spacing: 10) {
            Circle().fill(GasAppColor.error)
                .frame(width: 10, height: 10)
                .scaleEffect(1 + recorder.level * 0.6)
                .animation(.easeOut(duration: 0.08), value: recorder.level)
            Text(String(format: "%d:%02d", Int(recorder.elapsed) / 60, Int(recorder.elapsed) % 60))
                .font(GasFont.text(16, .semibold)).monospacedDigit()
                .foregroundStyle(GasAppColor.textPrimary)
            Spacer()
            Label(cancelArmed ? L10n.t("Отпустите — отмена", "Release to cancel", "Rilascia per annullare")
                              : L10n.t("Влево — отмена", "Slide left to cancel", "Scorri a sinistra per annullare"),
                  systemImage: "chevron.left")
                .font(GasFont.text(14, .semibold))
                .foregroundStyle(cancelArmed ? GasAppColor.error : GasAppColor.textTertiary)
            Spacer()
        }
        .frame(height: 40)
        .transition(.move(edge: .leading).combined(with: .opacity))
    }

    /// Микрофон: держать — запись, отпустить — отправить, увести влево —
    /// отменить.
    private var micButton: some View {
        Image(systemName: "mic.fill")
            .font(.system(size: 18, weight: .bold))
            .foregroundStyle(recorder.recording ? GasAppColor.accentOn : GasAppColor.accent)
            .frame(width: 40, height: 40)
            .background(Circle().fill(recorder.recording ? GasAppColor.error : GasAppColor.bgCard))
            .scaleEffect(recorder.recording ? 1.35 : 1)
            .offset(x: recorder.recording ? -8 : 0)
            .animation(.spring(response: 0.25, dampingFraction: 0.6), value: recorder.recording)
            .gesture(
                DragGesture(minimumDistance: 0)
                    .onChanged { value in
                        if !recorder.recording && !starting {
                            starting = true
                            Task {
                                let started = await recorder.start()
                                starting = false
                                if !started { micDenied = true }
                            }
                        }
                        cancelArmed = value.translation.width < -90
                    }
                    .onEnded { _ in
                        let cancel = cancelArmed
                        cancelArmed = false
                        guard recorder.recording else { return }
                        if cancel {
                            recorder.cancel()
                        } else if let voice = recorder.finish() {
                            onVoice(voice.0, voice.1, voice.2)
                        }
                    }
            )
            .transition(.scale.combined(with: .opacity))
            .accessibilityLabel(L10n.t("Голосовое: удерживайте, чтобы записать", "Voice message: hold to record",
                                       "Vocale: tieni premuto per registrare"))
    }

    private var sendButton: some View {
        Button {
            UIImpactFeedbackGenerator(style: .light).impactOccurred()
            onSend()
        } label: {
            Image(systemName: "arrow.up")
                .font(.system(size: 17, weight: .bold))
                .foregroundStyle(GasAppColor.accentOn)
                .frame(width: 40, height: 40)
                .background(Circle().fill(GasAppColor.accent))
        }
        .buttonStyle(PressScale())
        .transition(.scale(scale: 0.5).combined(with: .opacity))
        .accessibilityLabel(L10n.t("Отправить", "Send", "Invia"))
    }
}

/// Якоря прокрутки переписки.
///
/// Открывается на последнем сообщении. С iOS 18 — и держится его, когда
/// содержимое меняет размер (сверху подгрузилось старое, пузырь вырос),
/// пока человек внизу; читает выше — держится верха, и новое внизу не
/// сдвигает читаемое. Прежде после подгрузки 500 сообщений вместо 60
/// экран прыгал к старым (видео владельца 2026-12-13). На iOS 17 такого
/// якоря нет — там переписку возвращает вниз `bottomPin`.
struct ChatScrollAnchor: ViewModifier {
    let atBottom: Bool

    func body(content: Content) -> some View {
        if #available(iOS 18.0, *) {
            content
                .defaultScrollAnchor(.bottom, for: .initialOffset)
                .defaultScrollAnchor(.bottom, for: .alignment)
                .defaultScrollAnchor(atBottom ? .bottom : .top, for: .sizeChanges)
        } else {
            content.defaultScrollAnchor(.bottom)
        }
    }
}

/// Ближе этого к концу переписки — «внизу»: полтора сообщения.
private let chatBottomSlack: CGFloat = 72

/// Внизу ли человек — точно, по положению прокрутки (iOS 18).
///
/// «Ушёл читать выше» — только если ленту двигает рука (или её разгон):
/// выросшее содержимое, клавиатура и прокрутка программой отметку не
/// снимают. «Вернулся вниз» — как бы он туда ни попал.
struct BottomWatch: ViewModifier {
    /// Виден ли низ и двигает ли ленту человек.
    let moved: (Bool, Bool) -> Void
    /// Ленту двигает человек.
    @State private var byHand = false
    @State private var near = true

    func body(content: Content) -> some View {
        if #available(iOS 18.0, *) {
            content
                .onScrollPhaseChange { _, phase in
                    byHand = phase == .tracking || phase == .interacting || phase == .decelerating
                    if byHand { moved(near, true) }
                }
                .onScrollGeometryChange(for: Bool.self) { geometry in
                    let end = geometry.contentSize.height + geometry.contentInsets.bottom
                    return geometry.contentOffset.y + geometry.containerSize.height >= end - chatBottomSlack
                } action: { _, isNear in
                    near = isNear
                    moved(isNear, byHand)
                }
        } else {
            content
        }
    }
}

/// То же для iOS 17, где положения прокрутки не узнать: последняя строка
/// видна — человек внизу. Скрылась — подождать: её могло увести новое
/// сообщение, и доводка (`ChatScreen.toBottom`) тут же вернёт её.
struct BottomSentinel: ViewModifier {
    let visible: (Bool) -> Void
    @State private var leaving: Task<Void, Never>? = nil

    func body(content: Content) -> some View {
        if #available(iOS 18.0, *) {
            content
        } else {
            content
                .onAppear {
                    leaving?.cancel()
                    visible(true)
                }
                .onDisappear {
                    leaving?.cancel()
                    leaving = Task { @MainActor in
                        try? await Task.sleep(for: .milliseconds(450))
                        guard !Task.isCancelled else { return }
                        visible(false)
                    }
                }
        }
    }
}

/// Разделитель дней в переписке: «Сегодня», «Вчера» или дата.
struct DaySeparator: View {
    let date: Date

    var body: some View {
        Text(label)
            .font(GasFont.text(12, .semibold))
            .foregroundStyle(GasAppColor.textSecondary)
            .padding(.horizontal, 12).padding(.vertical, 5)
            .background(Capsule().fill(GasAppColor.bgRaised))
            .frame(maxWidth: .infinity)
            .padding(.vertical, 8)
            .accessibilityAddTraits(.isHeader)
    }

    private var label: String {
        let calendar = Calendar.current
        if calendar.isDateInToday(date) { return L10n.t("Сегодня", "Today", "Oggi") }
        if calendar.isDateInYesterday(date) { return L10n.t("Вчера", "Yesterday", "Ieri") }
        return date.formatted(.dateTime.day().month(.wide))
    }
}

/// Ряды кнопок бота под сообщением.
struct MessageButtons: View {
    let rows: [[ButtonCell]]
    let onPress: (Int, Int) -> Void

    var body: some View {
        VStack(spacing: 6) {
            ForEach(Array(rows.enumerated()), id: \.offset) { rowIndex, row in
                HStack(spacing: 6) {
                    ForEach(Array(row.enumerated()), id: \.offset) { columnIndex, cell in
                        Button {
                            UIImpactFeedbackGenerator(style: .light).impactOccurred()
                            onPress(rowIndex, columnIndex)
                        } label: {
                            HStack(spacing: 6) {
                                Text(cell.label).lineLimit(1)
                                if cell.isWebApp {
                                    Image(systemName: "square.grid.2x2.fill").font(.system(size: 12, weight: .semibold))
                                } else if cell.isLink {
                                    Image(systemName: "arrow.up.right").font(.system(size: 12, weight: .bold))
                                }
                            }
                            .font(GasFont.text(15, .semibold))
                            .foregroundStyle(GasAppColor.accent)
                            .padding(.horizontal, 12)
                            .frame(maxWidth: .infinity, minHeight: 44)
                        }
                        // Кнопка — ступенью «управление» (DESIGN.md, Three Steps):
                        // светлее пузыря, со светлой кромкой сверху, а не
                        // цветом входящего пузыря, с которым она сливалась.
                        .buttonStyle(ControlButtonStyle())
                    }
                }
            }
        }
        .frame(maxWidth: MessageBubble.maxWidth - 40, alignment: .leading)
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.trailing, 52)
    }
}

/// Две галочки — «дошло до телефона».
struct DoubleCheck: View {
    var body: some View {
        ZStack(alignment: .leading) {
            Image(systemName: "checkmark")
            Image(systemName: "checkmark").offset(x: 5)
        }
        .padding(.trailing, 5)
    }
}

// MARK: - Жалоба с уликами

/// Что человек решил отправить с жалобой.
struct ReportDraft {
    let reason: UInt8
    let alsoBlock: Bool
    let quotes: [FfiReportQuote]
    let images: [Data]

    var hasEvidence: Bool { !quotes.isEmpty || !images.isEmpty }
}

/// Жалоба: причина, «заодно заблокировать», последние сообщения
/// обидчика и скриншоты.
///
/// 🔐 Сервер получает сертификат отправителя (что этот аккаунт вам
/// писал) и причину. Сообщения и скриншоты — только если человек их
/// оставил: ядро шифрует их на телефоне ключом админ-центра
/// (`report_evidence`), узлы и база видят шифр. Метаданные снимков
/// стираются (`evidenceJPEG`), снимки ужимаются.
struct ReportSheet: View {
    let username: String
    let theirMessages: [MessageRow]
    let onSend: (ReportDraft) -> Void

    @State private var reason: UInt8 = 1
    @State private var alsoBlock = true
    @State private var attachMessages = true
    @State private var picks: [PhotosPickerItem] = []
    @State private var images: [Data] = []
    @State private var loading = false
    @Environment(\.dismiss) private var dismiss

    struct Reason: Identifiable {
        let id: UInt8
        let icon: String
        let label: String
    }

    /// Коды — как у сервера (миграция 0030).
    private var reasons: [Reason] {
        [(1, "exclamationmark.bubble", L10n.t("Спам или мошенничество", "Spam or scam", "Spam o truffa")),
         (4, "hand.raised", L10n.t("Травля или угрозы", "Harassment or threats", "Molestie o minacce")),
         (6, "person.crop.circle.badge.questionmark", L10n.t("Выдаёт себя за другого", "Impersonation", "Furto d’identità")),
         (2, "exclamationmark.triangle", L10n.t("Незаконное содержимое", "Illegal content", "Contenuti illegali")),
         (3, "figure.and.child.holdinghands", L10n.t("Безопасность детей", "Child safety", "Sicurezza dei minori")),
         (5, "ellipsis.circle", L10n.t("Другое", "Something else", "Altro"))]
            .map { Reason(id: $0.0, icon: $0.1, label: $0.2) }
    }

    var body: some View {
        NavigationStack {
            List {
                Section {
                    ForEach(reasons) { item in
                        let code = item.id
                        Button {
                            UISelectionFeedbackGenerator().selectionChanged()
                            reason = code
                        } label: {
                            HStack(spacing: 12) {
                                Image(systemName: item.icon).frame(width: 24)
                                    .foregroundStyle(code == 3 ? GasAppColor.error : GasAppColor.accent)
                                Text(item.label).foregroundStyle(GasAppColor.textPrimary)
                                Spacer()
                                if reason == code {
                                    Image(systemName: "checkmark.circle.fill").foregroundStyle(GasAppColor.accent)
                                }
                            }
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                    }
                } header: {
                    Text(L10n.t("Что случилось", "What happened", "Cosa è successo")).gasLabel()
                }

                Section {
                    Toggle(isOn: $attachMessages) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(L10n.t("Приложить его сообщения", "Attach their messages", "Allega i suoi messaggi"))
                            Text(theirMessages.isEmpty
                                 ? L10n.t("Сообщений от него нет", "No messages from them", "Nessun messaggio da lui")
                                 : L10n.t("Последние: \(theirMessages.count)", "Latest: \(theirMessages.count)", "Ultimi: \(theirMessages.count)"))
                                .font(GasFont.text(12)).foregroundStyle(GasAppColor.textTertiary)
                        }
                    }
                    .tint(GasAppColor.accent)
                    .disabled(theirMessages.isEmpty)

                    PhotosPicker(selection: $picks, maxSelectionCount: 5, matching: .images) {
                        HStack {
                            Label(images.isEmpty ? L10n.t("Приложить скриншоты", "Attach screenshots", "Allega screenshot")
                                                 : L10n.t("Скриншотов: \(images.count)", "Screenshots: \(images.count)", "Screenshot: \(images.count)"),
                                  systemImage: "photo.on.rectangle.angled")
                            Spacer()
                            if loading { ProgressView() }
                        }
                    }
                    if !images.isEmpty {
                        ScrollView(.horizontal, showsIndicators: false) {
                            HStack(spacing: 8) {
                                ForEach(images.indices, id: \.self) { index in
                                    if let image = DataThumbnails.shared.image(images[index]) {
                                        Image(uiImage: image).resizable().scaledToFill()
                                            .frame(width: 64, height: 110)
                                            .clipShape(RoundedRectangle(cornerRadius: 10))
                                            .overlay(alignment: .topTrailing) {
                                                Button {
                                                    images.remove(at: index)
                                                } label: {
                                                    Image(systemName: "xmark.circle.fill").symbolRenderingMode(.palette)
                                                        .foregroundStyle(.white, .black.opacity(0.6))
                                                }
                                                .padding(3)
                                                .accessibilityLabel(L10n.t("Убрать", "Remove", "Rimuovi"))
                                            }
                                    }
                                }
                            }
                            .padding(.vertical, 4)
                        }
                    }
                } header: {
                    Text(L10n.t("Доказательства", "Evidence", "Prove")).gasLabel()
                } footer: {
                    Label(L10n.t("Шифруются на этом телефоне так, что открыть их может только модератор GasApp. Сервер и его база видят лишь шифр. Удаляются после решения или через 30 дней. Место съёмки и модель телефона из снимков стираются.",
                                 "Encrypted on this phone so that only the GasApp moderator can open them. The server and its database see only ciphertext. Deleted after a decision or within 30 days. Location and device details are removed from screenshots.",
                                 "Cifrate su questo telefono: solo il moderatore di GasApp può aprirle. Il server e il suo database vedono solo dati cifrati. Eliminate dopo la decisione o entro 30 giorni. Posizione e dati del telefono vengono rimossi dagli screenshot."),
                          systemImage: "lock.fill")
                        .font(GasFont.text(12))
                }

                Section {
                    Toggle(L10n.t("Заодно заблокировать", "Also block", "Blocca anche"), isOn: $alsoBlock)
                        .tint(GasAppColor.accent)
                } footer: {
                    Text(L10n.t("Сервер получит доказательство, что @\(username) вам писал. @\(username) о жалобе не узнает.",
                                "The server gets proof that @\(username) wrote to you. @\(username) is not told about the report.",
                                "Il server riceve la prova che @\(username) ti ha scritto. @\(username) non viene avvisato."))
                        .font(GasFont.caption).foregroundStyle(GasAppColor.textTertiary)
                }
            }
            .listRowBackground(GasAppColor.bgCard)
            .gasGrouped()
            .scrollContentBackground(.hidden)
            .background(GasAppColor.bgBase.ignoresSafeArea())
            .navigationTitle(L10n.t("Жалоба на @\(username)", "Report @\(username)", "Segnala @\(username)"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(L10n.t("Отмена", "Cancel", "Annulla")) { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(L10n.t("Отправить", "Send", "Invia")) { send() }
                        .fontWeight(.bold)
                        .disabled(loading)
                }
            }
            .onChange(of: picks) { _, items in
                loading = true
                Task {
                    var loaded: [Data] = []
                    for item in items {
                        if let raw = try? await item.loadTransferable(type: Data.self),
                           let small = Self.evidenceJPEG(raw) {
                            loaded.append(small)
                        }
                    }
                    images = loaded
                    loading = false
                }
            }
        }
    }

    private func send() {
        let quotes = attachMessages
            ? theirMessages.map { FfiReportQuote(sentAtMillis: $0.timestamp, text: Self.clipped($0.text)) }
            : []
        onSend(ReportDraft(reason: reason, alsoBlock: alsoBlock, quotes: quotes, images: images))
    }

    /// Не длиннее 4096 байт UTF-8 — предел ядра.
    static func clipped(_ text: String) -> String {
        var out = ""
        for character in text {
            if out.utf8.count + String(character).utf8.count > 4000 { break }
            out.append(character)
        }
        return out
    }

    /// Скриншот для улик: без метаданных, до 1280 точек и до 380 КБ —
    /// пять штук помещаются в одну жалобу.
    static func evidenceJPEG(_ data: Data) -> Data? {
        guard let image = UIImage(data: data) else { return nil }
        let longest = max(image.size.width, image.size.height)
        let scale = longest > 1280 ? 1280 / longest : 1
        let size = CGSize(width: image.size.width * scale, height: image.size.height * scale)
        let format = UIGraphicsImageRendererFormat()
        format.scale = 1
        let redrawn = UIGraphicsImageRenderer(size: size, format: format).image { _ in
            image.draw(in: CGRect(origin: .zero, size: size))
        }
        for quality in [0.7, 0.55, 0.4, 0.3] {
            if let jpeg = redrawn.jpegData(compressionQuality: quality), jpeg.count <= 380 * 1024 {
                return jpeg
            }
        }
        return nil
    }
}


/// Своё вложение, пока оно уходит: фото и видео — сам снимок с кольцом,
/// голосовое и файл — строкой.
struct LocalUpload: View {
    let upload: PendingUpload
    let sending: Bool

    var body: some View {
        switch upload.kind {
        case .photo:
            // Эскиз — один раз и из кэша: прежде снимок в несколько мегабайт
            // разворачивался заново на главном потоке при каждой перерисовке
            // чата, пока фото уходит, — лента дёргалась ровно при отправке.
            if let image = DataThumbnails.shared.image(upload.thumbnail ?? upload.data) {
                Image(uiImage: image)
                    .resizable()
                    .scaledToFit()
                    .frame(maxWidth: 260, maxHeight: 320)
                    .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
                    .overlay { if sending { UploadRing(ticket: upload.ticket) } }
                    .accessibilityLabel(L10n.t("Фото", "Photo", "Foto"))
            }
        case .video:
            VideoPoster(image: upload.thumbnail.flatMap { DataThumbnails.shared.image($0) },
                        duration: upload.duration, bytes: upload.ticket.bytes > 0 ? UInt64(upload.ticket.bytes) : nil) {
                if sending { UploadRing(ticket: upload.ticket) }
            }
            .overlay(alignment: .bottom) {
                if sending, upload.ticket.stage == .preparing {
                    Text(L10n.t("Сжимаем…", "Compressing…", "Compressione…"))
                        .font(GasFont.text(12, .semibold)).foregroundStyle(.white)
                        .padding(.horizontal, 9).padding(.vertical, 4)
                        .background(Capsule().fill(.black.opacity(0.55)))
                        .padding(8)
                        .transition(.opacity)
                }
            }
            .animation(.easeOut(duration: 0.2), value: upload.ticket.stage)
            .accessibilityLabel(L10n.t("Видео", "Video", "Video"))
        case .voice:
            row(icon: "waveform",
                title: L10n.t("Голосовое", "Voice message", "Vocale"),
                detail: String(format: "%d:%02d", Int(upload.duration / 1000) / 60, Int(upload.duration / 1000) % 60))
        case .file:
            row(icon: "doc.fill", title: upload.name, detail: formatBytes(Int64(upload.data.count)))
        }
    }

    private func row(icon: String, title: String, detail: String) -> some View {
        HStack(spacing: 10) {
            if sending {
                UploadRing(ticket: upload.ticket, size: 40)
            } else {
                Image(systemName: icon).font(.system(size: 18, weight: .semibold))
                    .foregroundStyle(GasAppColor.accentOn)
                    .frame(width: 40, height: 40)
                    .background(Circle().fill(GasAppColor.accent))
            }
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(GasFont.text(15, .semibold)).foregroundStyle(GasAppColor.bubbleOutgoingText)
                    .lineLimit(1)
                Text(detail).font(GasFont.text(12)).foregroundStyle(GasAppColor.bubbleOutgoingMeta)
            }
        }
        .frame(maxWidth: 240, alignment: .leading)
        .accessibilityElement(children: .combine)
    }
}

/// Кольцо уходящего вложения. Отдельным видом: ход меняется много раз в
/// секунду, и перерисовывается только оно, а не пузырь с картинкой.
struct UploadRing: View {
    let ticket: UploadTicket
    var size: CGFloat = 48

    var body: some View {
        ProgressDisc(fraction: ticket.stage == .waiting || ticket.fraction <= 0 ? nil : ticket.fraction, size: size) {
            UIImpactFeedbackGenerator(style: .light).impactOccurred()
            ticket.cancel()
        }
    }
}

/// Цитата в пузыре ответа: кто написал и начало текста. Ширина — по
/// пузырю ([BubbleColumn]); нажатие ведёт к исходному сообщению.
struct QuoteView: View {
    let quote: MessageRow?
    var peerName = ""
    let onOutgoing: Bool

    private var author: String {
        guard let quote else { return L10n.t("Ответ", "Reply", "Risposta") }
        if quote.outgoing { return L10n.t("Вы", "You", "Tu") }
        return peerName.isEmpty ? L10n.t("Собеседник", "Them", "Contatto") : peerName
    }

    private var snippet: String {
        guard let quote else {
            return L10n.t("Сообщение недоступно", "Message unavailable", "Messaggio non disponibile")
        }
        return quote.text.isEmpty && quote.attachments.isEmpty ? "…" : AttachmentLabel.summary(quote)
    }

    var body: some View {
        HStack(spacing: 7) {
            RoundedRectangle(cornerRadius: 1.5)
                .fill(onOutgoing ? GasAppColor.bubbleOutgoingText.opacity(0.9) : GasAppColor.accent)
                .frame(width: 3)
            VStack(alignment: .leading, spacing: 0) {
                Text(author)
                    .font(GasFont.text(13, .bold))
                    .foregroundStyle(onOutgoing ? GasAppColor.bubbleOutgoingText : GasAppColor.accent)
                    .lineLimit(1)
                Text(snippet)
                    .font(GasFont.text(13))
                    .foregroundStyle(onOutgoing ? GasAppColor.bubbleOutgoingText.opacity(0.8) : GasAppColor.textSecondary)
                    .lineLimit(1)
            }
            Spacer(minLength: 0)
        }
        .padding(.vertical, 4).padding(.leading, 0).padding(.trailing, 8)
        .background(
            RoundedRectangle(cornerRadius: 6, style: .continuous)
                .fill((onOutgoing ? Color.white : GasAppColor.accent).opacity(onOutgoing ? 0.12 : 0.1))
        )
        .clipShape(RoundedRectangle(cornerRadius: 6, style: .continuous))
        .fixedSize(horizontal: false, vertical: true)
        .accessibilityElement(children: .combine)
        .accessibilityHint(L10n.t("Показать исходное сообщение", "Show the original message", "Mostra il messaggio originale"))
    }
}

/// Реакции в пузыре: одинаковые — одной плашкой с числом; своя — залита
/// акцентом, чужая — полутоном пузыря; нажатие снимает или ставит такую же.
/// Без обводок: прежде рамка цветом фона и золотая рамка у своей висели
/// под краем пузыря и читались как посторонний значок.
struct ReactionChips: View {
    let reactions: [ReactionCell]
    var onOutgoing = false
    let onTap: (String) -> Void

    struct Chip: Identifiable {
        let emoji: String
        var count: Int
        var mine: Bool
        var id: String { emoji }
    }

    private var grouped: [Chip] {
        var groups: [Chip] = []
        for reaction in reactions {
            if let index = groups.firstIndex(where: { $0.emoji == reaction.emoji }) {
                groups[index].count += 1
                groups[index].mine = groups[index].mine || reaction.mine
            } else {
                groups.append(Chip(emoji: reaction.emoji, count: 1, mine: reaction.mine))
            }
        }
        return groups
    }

    private var numberColor: Color {
        onOutgoing ? GasAppColor.bubbleOutgoingText : GasAppColor.textPrimary
    }

    private func fill(_ item: Chip) -> Color {
        if item.mine { return GasAppColor.accent }
        return onOutgoing ? Color.white.opacity(0.18) : GasAppColor.textPrimary.opacity(0.1)
    }

    var body: some View {
        HStack(spacing: 4) {
            ForEach(grouped) { item in
                Button { onTap(item.emoji) } label: {
                    HStack(spacing: 4) {
                        Text(item.emoji).font(.system(size: 15))
                        if item.count > 1 {
                            Text("\(item.count)")
                                .font(GasFont.text(12, .bold)).monospacedDigit()
                                .foregroundStyle(item.mine ? GasAppColor.accentOn : numberColor)
                        }
                    }
                    .padding(.horizontal, 8)
                    .frame(height: 26)
                    .background(Capsule().fill(fill(item)))
                    // Касание — шире плашки: 26 точек пальцу мало.
                    .contentShape(Rectangle().inset(by: -6))
                }
                .buttonStyle(.plain)
                .transition(.scale(scale: 0.8).combined(with: .opacity))
                .accessibilityLabel(item.mine
                    ? L10n.t("Ваша реакция \(item.emoji)", "Your reaction \(item.emoji)", "La tua reazione \(item.emoji)")
                    : L10n.t("Реакция \(item.emoji)", "Reaction \(item.emoji)", "Reazione \(item.emoji)"))
            }
        }
    }
}

/// Полоска «ответ на…» над полем ввода.
struct ReplyBar: View {
    let message: MessageRow
    let peer: String
    let onCancel: () -> Void

    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: "arrowshape.turn.up.left.fill").foregroundStyle(GasAppColor.accent)
            RoundedRectangle(cornerRadius: 2).fill(GasAppColor.accent).frame(width: 3, height: 34)
            VStack(alignment: .leading, spacing: 1) {
                Text(message.outgoing ? L10n.t("Ответ себе", "Replying to yourself", "Rispondi a te")
                                      : L10n.t("Ответ @\(peer)", "Reply to @\(peer)", "Rispondi a @\(peer)"))
                    .font(GasFont.text(13, .bold)).foregroundStyle(GasAppColor.accent)
                Text(AttachmentLabel.summary(message))
                    .font(GasFont.text(14)).foregroundStyle(GasAppColor.textSecondary).lineLimit(1)
            }
            Spacer()
            Button(action: onCancel) {
                Image(systemName: "xmark.circle.fill").font(.system(size: 20)).foregroundStyle(GasAppColor.textTertiary)
            }
            .accessibilityLabel(L10n.t("Не отвечать", "Cancel reply", "Annulla risposta"))
        }
        .padding(.horizontal, 14).padding(.vertical, 8)
        .background(GasAppColor.bgRaised)
    }
}

/// Свайп вправо по сообщению — ответить, как в Telegram и WhatsApp.
/// Только горизонтальный жест: прокрутка ленты им не перехватывается.
struct SwipeToReply: ViewModifier {
    let enabled: Bool
    let onReply: () -> Void
    @State private var offset: CGFloat = 0
    @State private var armed = false

    private static let trigger: CGFloat = 56

    func body(content: Content) -> some View {
        content
            .offset(x: offset)
            .background(alignment: .leading) {
                Image(systemName: "arrowshape.turn.up.left.circle.fill")
                    .font(.system(size: 26))
                    .foregroundStyle(GasAppColor.accent)
                    .opacity(Double(min(offset / Self.trigger, 1)))
                    .scaleEffect(armed ? 1.15 : 0.8)
                    .padding(.leading, 4)
            }
            .simultaneousGesture(
                DragGesture(minimumDistance: 18)
                    .onChanged { value in
                        guard enabled, value.translation.width > 0,
                              abs(value.translation.width) > abs(value.translation.height) * 1.6 else { return }
                        offset = min(value.translation.width * 0.6, Self.trigger + 14)
                        let nowArmed = offset >= Self.trigger
                        if nowArmed != armed {
                            armed = nowArmed
                            if nowArmed { UIImpactFeedbackGenerator(style: .medium).impactOccurred() }
                        }
                    }
                    .onEnded { _ in
                        if armed { onReply() }
                        armed = false
                        withAnimation(.spring(response: 0.3, dampingFraction: 0.7)) { offset = 0 }
                    }
            )
    }
}

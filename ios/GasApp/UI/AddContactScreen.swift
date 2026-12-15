// SPDX-License-Identifier: Apache-2.0

import SwiftUI

/// Новый чат — по @имени (человек или бот), QR или ссылке собеседника.
/// Здесь же — свой QR и своя ссылка, чтобы показать или отправить их.
///
/// Поиск по имени — решение владельца 2026-12-13 (прежде, с 2026-11-26,
/// его не было): как у нажатого `@имя` (`addContactByMention`), ключ
/// называет сервер — доверие при первом использовании, событие в журнале
/// безопасности, дальше ключ сторожит журнал ключей, а смена ключа
/// известного имени запрещает отправку до решения человека. QR и ссылка
/// по-прежнему надёжнее: ключ в них — от самого собеседника. Отдельного
/// «Написать боту» больше нет: бот находится по имени так же.
struct AddContactScreen: View {
    @Environment(AppModel.self) private var model
    /// Контакт добавлен: имя и чат (если уже есть).
    let onAdded: (String, String?) -> Void

    init(onAdded: @escaping (String, String?) -> Void) {
        self.onAdded = onAdded
    }

    @State private var link = ""
    @State private var name = ""
    @State private var nameError: String?
    @State private var addingName = false
    @State private var error: String?
    @State private var working = false
    @State private var ownLink: String?
    @State private var ownQR: FfiQrMatrix?
    @State private var ownName: String?
    @State private var scanning = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 28) {
                // По @имени — первым: так ищут чаще всего (человека или бота).
                VStack(alignment: .leading, spacing: 10) {
                    Text(L10n.t("По имени", "By username", "Per nome")).gasLabel()
                    UsernameField(text: $name) { if !name.isEmpty, !addingName { addByName() } }
                    if let nameError {
                        Label(nameError, systemImage: "exclamationmark.circle.fill")
                            .font(GasFont.caption).foregroundStyle(GasAppColor.error)
                            .fixedSize(horizontal: false, vertical: true)
                            .transition(.opacity)
                    }
                    GoldButton(title: L10n.t("Написать", "Message", "Scrivi"), isLoading: addingName,
                               isEnabled: !name.trimmingCharacters(in: .whitespaces).isEmpty) {
                        if !name.isEmpty, !addingName { addByName() }
                    }
                    Text(L10n.t("Человек или бот. Ключ назовёт сервер, а журнал ключей будет его сторожить: сменится — приложение предупредит.",
                                "A person or a bot. The server names the key and the key log watches it: if it changes, the app warns you.",
                                "Una persona o un bot. La chiave la indica il server e il registro delle chiavi la sorveglia: se cambia, l’app ti avvisa."))
                        .font(GasFont.caption).foregroundStyle(GasAppColor.textTertiary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .animation(.easeOut(duration: 0.16), value: nameError)

                // QR и ссылка — двумя большими плитками, а не полем ссылки с
                // двумя кнопками под ним.
                VStack(alignment: .leading, spacing: 10) {
                    Text(L10n.t("QR или ссылка", "QR or link", "QR o link")).gasLabel()
                    HStack(spacing: 10) {
                        Button { scanning = true } label: {
                            AddTile(icon: "qrcode.viewfinder", title: L10n.t("Сканировать QR", "Scan QR", "Scansiona QR"))
                        }
                        .buttonStyle(ControlButtonStyle())
                        Button { pasteLink() } label: {
                            AddTile(icon: "doc.on.clipboard", title: L10n.t("Вставить ссылку", "Paste link", "Incolla link"),
                                    busy: working)
                        }
                        .buttonStyle(ControlButtonStyle())
                    }
                    .disabled(working)
                    Text(L10n.t("Надёжнее всего: ключ в QR и ссылке — от самого собеседника.",
                                "The strongest way: the key in a QR or link comes from the person themselves.",
                                "Il modo più sicuro: la chiave nel QR o nel link viene dalla persona stessa."))
                        .font(GasFont.caption).foregroundStyle(GasAppColor.textTertiary)
                        .fixedSize(horizontal: false, vertical: true)
                    if let error {
                        Banner(title: L10n.t("Не получилось", "Didn’t work", "Non ha funzionato"), message: error, tone: .error)
                            .transition(.opacity)
                    }
                }
                .animation(.easeOut(duration: 0.16), value: error)

                // Свой QR — чтобы показать или отправить.
                VStack(spacing: 14) {
                    Text(L10n.t("Ваш QR", "Your QR", "Il tuo QR")).gasLabel()
                        .frame(maxWidth: .infinity, alignment: .leading)
                    QRPanel(matrix: ownQR, side: 230)
                    Text(L10n.t("Покажите его собеседнику или отправьте ссылку — и он сможет написать вам сразу.",
                                "Show it to the other person or send the link — they can message you right away.",
                                "Mostralo all’altra persona o invia il link: potrà scriverti subito."))
                        .font(GasFont.text(14)).foregroundStyle(GasAppColor.textSecondary)
                        .multilineTextAlignment(.center)
                        .fixedSize(horizontal: false, vertical: true)
                    if let ownLink {
                        ShareLink(item: ProfileSheet.shareText(username: ownName, link: ownLink)) {
                            Label(L10n.t("Отправить свою ссылку", "Send my link", "Invia il mio link"), systemImage: "square.and.arrow.up")
                                .font(GasFont.sign(16))
                                .foregroundStyle(GasAppColor.accent)
                                .frame(maxWidth: .infinity, minHeight: 44)
                        }
                    }
                }
                .padding(18)
                .background(RoundedRectangle(cornerRadius: GasRadius.card, style: .continuous).fill(GasAppColor.bgCard))
                .overlay(RoundedRectangle(cornerRadius: GasRadius.card, style: .continuous)
                    .strokeBorder(Color.white.opacity(0.06), lineWidth: 1))
            }
            .padding(16)
        }
        .scrollDismissesKeyboard(.interactively)
        .gasScreen()
        .navigationTitle(L10n.t("Новый чат", "New chat", "Nuova chat"))
        .gasPushed()
        .sheet(isPresented: $scanning) {
            QRScanner { code in link = code; addFromLink(code) }
        }
        .task { await loadOwn() }
    }

    /// «Вставить ссылку»: сразу добавить из буфера; не ссылка — сказать.
    private func pasteLink() {
        guard let pasted = UIPasteboard.general.string?.trimmingCharacters(in: .whitespacesAndNewlines),
              !pasted.isEmpty else {
            error = L10n.t("В буфере нет ссылки. Скопируйте ссылку собеседника и нажмите ещё раз.",
                           "There’s no link on the clipboard. Copy their link and tap again.",
                           "Negli appunti non c’è un link. Copia il link dell’altra persona e tocca di nuovo.")
            return
        }
        link = pasted
        addFromLink(pasted)
    }

    private func loadOwn() async {
        guard let messenger = try? CoreStore.shared.current() else { return }
        ownName = (try? await Background.run { try messenger.ownUsername() }) ?? nil
        if let own = try? await Background.run({ () -> (String, FfiQrMatrix) in
            let uri = try messenger.ownContactLink()
            return (uri, try contactLinkQr(uri: uri))
        }) {
            ownLink = ContactLinks.webLink(from: own.0)
            ownQR = own.1
        }
    }

    /// По @имени — человек или бот: контакт, чат и право писать — сразу
    /// (`Messenger.addContactByMention`). Сетевой вызов: ключ называет сервер.
    private func addByName() {
        guard let messenger = try? CoreStore.shared.current() else { return }
        let wanted = name.trimmingCharacters(in: .whitespacesAndNewlines)
            .replacingOccurrences(of: "@", with: "")
            .lowercased()
        addingName = true
        nameError = nil
        Task {
            defer { addingName = false }
            // Tor ещё подключается (вернулись из фона, открыли ссылку) —
            // дождаться, а не отвечать «нет такого имени» сразу.
            await NetworkController.shared.awaitRoute(upTo: 30)
            do {
                let contact = try await Background.run {
                    try messenger.addContactByMention(username: wanted, nowMillis: CoreStore.nowMillis)
                }
                Inbox.shared.touch()
                onAdded(contact.username ?? wanted, contact.chatId)
            } catch FfiError.InvalidArgument {
                nameError = L10n.t("Имя — от 3 до 32 латинских букв, цифр и _, и не ваше собственное.",
                                   "A username is 3–32 Latin letters, digits and _, and not your own.",
                                   "Un nome è di 3–32 lettere latine, cifre e _, e non il tuo.")
            } catch FfiError.IdentityChanged {
                nameError = L10n.t("Сервер называет для этого имени другой ключ. Откройте переписку и выберите ключ.",
                                   "The server names a different key for this name. Open the chat and choose the key.",
                                   "Il server indica una chiave diversa per questo nome. Apri la chat e scegli la chiave.")
            } catch {
                nameError = L10n.t("Такого имени нет — или нет связи с сервером.",
                                   "No such username — or no connection to the server.",
                                   "Nessun utente con questo nome, oppure manca la connessione al server.")
            }
        }
    }

    private func addFromLink(_ uri: String) {
        guard let messenger = try? CoreStore.shared.current() else { return }
        // Вставили https://gasapp.eu/add/#… — ядру нужен вид gasapp://contact/….
        let text = ContactLinks.appLink(from: uri) ?? uri.trimmingCharacters(in: .whitespacesAndNewlines)
        working = true
        error = nil
        Task {
            do {
                // Сразу, без сети: ключ — из QR; сверка имени с сервером —
                // следом, в фоне (через Tor она занимает секунды).
                let contact = try await Background.run {
                    try messenger.addContactFromLinkLocal(uri: text, nowMillis: CoreStore.nowMillis)
                }
                verifyLinkInBackground(text, name: contact.username ?? "", model: model)
                working = false
                onAdded(contact.username ?? "", contact.chatId)
            } catch {
                working = false
                self.error = L10n.t("Это не ссылка или QR GasApp — либо это ваш собственный.",
                                    "That isn’t a GasApp link or QR — or it’s your own.",
                                    "Non è un link o un QR di GasApp, oppure è il tuo.")
            }
        }
    }
}

/// Плитка действия «Новый чат»: значок над подписью, вся плитка — кнопка.
private struct AddTile: View {
    let icon: String
    let title: String
    var busy = false

    var body: some View {
        VStack(spacing: 8) {
            ZStack {
                if busy {
                    ProgressView().tint(GasAppColor.accent)
                } else {
                    Image(systemName: icon).font(.system(size: 24, weight: .semibold))
                }
            }
            .frame(height: 28)
            Text(title)
                .font(GasFont.text(14, .semibold))
                .lineLimit(1)
                .minimumScaleFactor(0.8)
        }
        .foregroundStyle(GasAppColor.accent)
        .frame(maxWidth: .infinity, minHeight: 88)
        .padding(.horizontal, 8)
        .contentShape(Rectangle())
    }
}

/// Поле @имени: «@» — внутри поля, а не отдельной буквой рядом с ним;
/// «Перейти» на клавиатуре — то же, что кнопка «Написать».
private struct UsernameField: View {
    @Binding var text: String
    let onSubmit: () -> Void
    @FocusState private var focused: Bool

    var body: some View {
        HStack(spacing: 2) {
            Text("@")
                .font(GasFont.text(17, .semibold))
                .foregroundStyle(focused ? GasAppColor.accent : GasAppColor.textTertiary)
            TextField("", text: $text,
                      prompt: Text(L10n.t("имя", "username", "nome")).foregroundStyle(GasAppColor.textTertiary))
                .focused($focused)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .keyboardType(.asciiCapable)
                .textContentType(.username)
                .submitLabel(.go)
                .onSubmit(onSubmit)
                .font(GasFont.text(17))
                .foregroundStyle(GasAppColor.textPrimary)
                .tint(GasAppColor.accent)
            if !text.isEmpty {
                Button { text = "" } label: {
                    Image(systemName: "xmark.circle.fill")
                        .font(.system(size: 17))
                        .foregroundStyle(GasAppColor.textTertiary)
                        .frame(width: 32, height: 32)
                }
                .accessibilityLabel(L10n.t("Стереть", "Clear", "Cancella"))
            }
        }
        .padding(.leading, 14).padding(.trailing, 8)
        .frame(minHeight: 50)
        .background(RoundedRectangle(cornerRadius: GasRadius.field, style: .continuous).fill(GasAppColor.bgRaised))
        .overlay(RoundedRectangle(cornerRadius: GasRadius.field, style: .continuous)
            .strokeBorder(focused ? GasAppColor.accent : GasAppColor.line, lineWidth: focused ? 1.5 : 1))
        // Ореол фокуса — снаружи поля, как у `Field`.
        .background(RoundedRectangle(cornerRadius: GasRadius.field + 4, style: .continuous)
            .fill(GasAppColor.accentDim).padding(-4).opacity(focused ? 1 : 0))
        .contentShape(Rectangle())
        .onTapGesture { focused = true }
        .animation(.easeOut(duration: 0.16), value: focused)
    }
}

/// Сверка имени из ссылки с сервером — в фоне, после быстрого добавления.
/// Не совпало (ключ другой) — предупреждение: контакт уже открыт.
@MainActor
func verifyLinkInBackground(_ uri: String, name: String, model: AppModel) {
    guard let messenger = try? CoreStore.shared.current() else { return }
    Task {
        await NetworkController.shared.awaitRoute(upTo: 30)
        do {
            _ = try await Background.run { try messenger.addContactFromLink(uri: uri, nowMillis: CoreStore.nowMillis) }
            Inbox.shared.hurry()
        } catch FfiError.IdentityChanged {
            model.linkWarning = name.isEmpty ? L10n.t("контакт", "contact", "contatto") : "@\(name)"
        } catch {
            // Нет связи — сверится при первой отправке (ключ из ссылки).
        }
    }
}

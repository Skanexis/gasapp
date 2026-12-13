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
            VStack(spacing: 18) {
                Card {
                    Text(L10n.t("Найти по имени", "Find by username", "Cerca per nome"))
                        .font(GasFont.text(17, .bold))
                        .foregroundStyle(GasAppColor.textPrimary)
                    Text(L10n.t("Человека или бота — по @имени. Ключ назовёт сервер, а журнал ключей будет его сторожить: сменится — приложение предупредит. Надёжнее всего — QR при встрече.",
                                "A person or a bot, by @username. The server names the key and the key log watches it: if it changes, the app warns you. Scanning their QR in person is the strongest check.",
                                "Una persona o un bot, con il @nome. La chiave la indica il server e il registro delle chiavi la sorveglia: se cambia, l’app ti avvisa. Il controllo più sicuro è il QR di persona."))
                        .font(GasFont.text(14)).foregroundStyle(GasAppColor.textSecondary)
                    HStack(spacing: 10) {
                        Text("@").foregroundStyle(GasAppColor.textTertiary)
                        Field(title: L10n.t("Имя", "Username", "Nome"), text: $name, placeholder: L10n.t("имя", "username", "nome"))
                    }
                    GoldButton(title: L10n.t("Написать", "Message", "Scrivi"), isLoading: addingName) {
                        if !name.isEmpty, !addingName { addByName() }
                    }
                    if let nameError {
                        Text(nameError).font(GasFont.caption).foregroundStyle(GasAppColor.error)
                    }
                }

                Card {
                    Text(L10n.t("Добавить собеседника", "Add someone", "Aggiungi qualcuno"))
                        .font(GasFont.text(17, .bold))
                        .foregroundStyle(GasAppColor.textPrimary)
                    Text(L10n.t("Отсканируйте QR на его телефоне или вставьте ссылку, которую он прислал.",
                                "Scan the QR on their phone or paste the link they sent you.",
                                "Scansiona il QR sul suo telefono o incolla il link che ti ha inviato."))
                        .font(GasFont.text(14)).foregroundStyle(GasAppColor.textSecondary)
                    OutlineButton(title: L10n.t("Сканировать QR", "Scan QR", "Scansiona QR"), isEnabled: !working) { scanning = true }
                    HStack(spacing: 10) {
                        Field(title: L10n.t("Ссылка", "Link", "Link"), text: $link, placeholder: "https://gasapp.eu/add/#…")
                    }
                    HStack(spacing: 10) {
                        OutlineButton(title: L10n.t("Вставить", "Paste", "Incolla")) {
                            if let pasted = UIPasteboard.general.string {
                                link = pasted
                                addFromLink(pasted)
                            }
                        }
                        OutlineButton(title: L10n.t("Добавить", "Add", "Aggiungi"), isEnabled: !link.isEmpty && !working) {
                            addFromLink(link)
                        }
                    }
                }

                if let error {
                    Banner(title: L10n.t("Не получилось", "Didn’t work", "Non ha funzionato"), message: error, tone: .error)
                }

                Card {
                    Text(L10n.t("Ваш QR", "Your QR", "Il tuo QR")).font(GasFont.text(17, .bold))
                        .foregroundStyle(GasAppColor.textPrimary)
                    Text(L10n.t("Покажите его собеседнику или отправьте ссылку — и он сможет написать вам сразу.",
                                "Show it to the other person or send the link — they can message you right away.",
                                "Mostralo all’altra persona o invia il link: potrà scriverti subito."))
                        .font(GasFont.text(14)).foregroundStyle(GasAppColor.textSecondary)
                    if let ownQR {
                        QRView(matrix: ownQR)
                            .padding(8)
                            .background(RoundedRectangle(cornerRadius: 22).fill(.white))
                            .frame(maxWidth: 240).frame(maxWidth: .infinity)
                    } else {
                        ProgressView().tint(GasAppColor.accent).frame(maxWidth: .infinity).frame(height: 120)
                    }
                    if let ownLink {
                        ShareLink(item: ProfileSheet.shareText(username: ownName, link: ownLink)) {
                            Label(L10n.t("Отправить свою ссылку", "Send my link", "Invia il mio link"), systemImage: "square.and.arrow.up")
                                .font(GasFont.text(16, .bold))
                                .foregroundStyle(GasAppColor.accent)
                                .frame(maxWidth: .infinity)
                        }
                    }
                }
            }
            .padding(16)
        }
        .gasScreen()
        .navigationTitle(L10n.t("Новый чат", "New chat", "Nuova chat"))
        .gasPushed()
        .sheet(isPresented: $scanning) {
            QRScanner { code in link = code; addFromLink(code) }
        }
        .task { await loadOwn() }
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

/// Сверка имени из ссылки с сервером — в фоне, после быстрого добавления.
/// Не совпало (ключ другой) — предупреждение: контакт уже открыт.
@MainActor
func verifyLinkInBackground(_ uri: String, name: String, model: AppModel) {
    guard let messenger = try? CoreStore.shared.current() else { return }
    Task {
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

// SPDX-License-Identifier: Apache-2.0

import SwiftUI

/// Код безопасности (safety number) — аналог `SafetyNumberActivity`.
///
/// 🔐 Единственная защита от оператора сервера: если коды на двух
/// телефонах совпадают, между собеседниками никого нет. Сверка — лично
/// или сканированием QR с телефона собеседника.
struct SafetyNumberScreen: View {
    let contact: FfiContact

    init(contact: FfiContact) {
        self.contact = contact
    }

    @State private var digits = ""
    @State private var qr: FfiQrMatrix?
    @State private var verified = false
    @State private var scanning = false
    @State private var result: (String, Banner.Tone)?
    @State private var loading = true
    @State private var loadError: String?
    /// Поможет ли «Повторить»: при старом приложении у собеседника — нет.
    @State private var retryHelps = true
    @Environment(\.dismiss) private var dismiss

    private var name: String { contact.username ?? L10n.t("собеседник", "contact", "contatto") }

    var body: some View {
        ScrollView {
            VStack(spacing: 16) {
                Text(contact.isBot
                     ? L10n.t("\(name) — бот, программа. Сверить цифры не с кем: его ключ закреплён при первом обращении и дальше сторожится журналом ключей.",
                              "\(name) is a bot — a program. There is nobody to compare digits with: its key is pinned on first contact and watched in the key log.",
                              "\(name) è un bot, un programma. Non c’è nessuno con cui confrontare le cifre: la sua chiave è fissata al primo contatto e sorvegliata dal registro delle chiavi.")
                     : L10n.t("Сравните этот код с кодом на телефоне \(name). Совпадает — между вами никого нет.",
                            "Compare this code with the one on \(name)’s phone. If they match, nobody is in between.", "Confronta questo codice con quello sul telefono di \(name). Se coincidono, non c’è nessuno in mezzo."))
                    .font(GasFont.text(15)).foregroundStyle(GasAppColor.textSecondary)
                    .multilineTextAlignment(.center)
                    .padding(.horizontal, 4)

                // Код — одной карточкой: QR и цифры вместе, это одно и то же.
                VStack(spacing: 18) {
                    if loading {
                        ProgressView().tint(GasAppColor.accent).frame(height: 240)
                    } else if let loadError {
                        Banner(title: L10n.t("Код не получен", "No code yet", "Codice non disponibile"), message: loadError, tone: .warn)
                        if retryHelps {
                            OutlineButton(title: L10n.t("Повторить", "Try again", "Riprova")) { Task { await load() } }
                        }
                    }
                    if let qr {
                        QRView(matrix: qr)
                            .padding(10)
                            .background(RoundedRectangle(cornerRadius: 20, style: .continuous).fill(.white))
                            .frame(maxWidth: 232)
                    }
                    if !digits.isEmpty {
                        Text(grouped)
                            .font(.system(size: 21, weight: .semibold, design: .monospaced))
                            .tracking(0.5)
                            .lineSpacing(6)
                            .foregroundStyle(GasAppColor.textPrimary)
                            .multilineTextAlignment(.center)
                            .textSelection(.disabled)
                            .accessibilityLabel(digits)
                    }
                    if verified {
                        StatusPill(text: L10n.t("Сверен лично", "Verified in person", "Verificato di persona"),
                                   tone: .verified, icon: "checkmark.seal.fill")
                    }
                }
                .padding(.vertical, 22).padding(.horizontal, 16)
                .frame(maxWidth: .infinity)
                .background(RoundedRectangle(cornerRadius: GasRadius.sheet, style: .continuous).fill(GasAppColor.bgCard))
                .overlay(RoundedRectangle(cornerRadius: GasRadius.sheet, style: .continuous)
                    .strokeBorder(Color.white.opacity(0.06), lineWidth: 1))

                if let result {
                    Banner(title: result.1 == .ok ? L10n.t("Совпадает", "Match", "Coincide") : L10n.t("Не совпадает", "Mismatch", "Non coincide"),
                           message: result.0, tone: result.1)
                }

                // Как сверять — по шагам: прежде было непонятно, что
                // делать второму человеку. У бота шагов нет: сверять не с кем.
                if !contact.isBot {
                    VStack(alignment: .leading, spacing: 12) {
                        step(1, L10n.t("Попросите \(name) открыть этот же экран: чат с вами → имя вверху → «Код безопасности».",
                                       "Ask \(name) to open this same screen: the chat with you → name at the top → “Safety number”.",
                                       "Chiedi a \(name) di aprire questa stessa schermata: chat con te → nome in alto → «Numero di sicurezza»."))
                        step(2, L10n.t("Отсканируйте QR на его телефоне — или сравните цифры вслух.",
                                       "Scan the QR on their phone — or compare the digits out loud.",
                                       "Scansiona il QR sul suo telefono, oppure confronta le cifre a voce."))
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, 4)
                }

                // 🔐 Сканировать и отмечать — только когда код есть. Прежде
                // кнопки стояли и при ошибке: «Коды совпадают — отметить»
                // ставило отметку, не показав ни одной цифры, а скан
                // против пустого кода кричал «Это может быть подмена».
                VStack(spacing: 10) {
                    if !digits.isEmpty, !contact.isBot {
                        OutlineButton(title: L10n.t("Сканировать код собеседника", "Scan their code", "Scansiona il suo codice")) { scanning = true }
                    }
                    if verified {
                        OutlineButton(title: L10n.t("Снять отметку", "Clear verification", "Annulla verifica")) { setVerified(false) }
                    } else if !digits.isEmpty, !contact.isBot {
                        GoldButton(title: L10n.t("Коды совпадают — отметить", "Codes match — mark verified", "I codici coincidono: segna come verificato")) { setVerified(true) }
                    }
                }
                .padding(.top, 4)
            }
            .padding(20)
        }
        .gasScreen()
        .navigationTitle(L10n.t("Код безопасности", "Safety number", "Numero di sicurezza"))
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .confirmationAction) { Button(L10n.t("Готово", "Done", "Fatto")) { dismiss() } }
        }
        .sheet(isPresented: $scanning) { QRScanner { compare($0) } }
        .task { await load() }
    }

    /// Шаг сверки: номер в кружке и текст.
    private func step(_ number: Int, _ text: String) -> some View {
        HStack(alignment: .top, spacing: 12) {
            Text("\(number)")
                .font(GasFont.text(13, .bold))
                .foregroundStyle(GasAppColor.textPrimary)
                .frame(width: 24, height: 24)
                .background(Circle().fill(GasAppColor.bgHover))
                .accessibilityHidden(true)
            Text(text)
                .font(GasFont.text(14))
                .foregroundStyle(GasAppColor.textSecondary)
                .fixedSize(horizontal: false, vertical: true)
                .padding(.top, 3)
        }
    }

    /// Двенадцать групп по пять цифр, по три в строке.
    private var grouped: String {
        let clean = digits.filter(\.isNumber)
        var groups: [String] = []
        var index = clean.startIndex
        while index < clean.endIndex {
            let end = clean.index(index, offsetBy: 5, limitedBy: clean.endIndex) ?? clean.endIndex
            groups.append(String(clean[index..<end]))
            index = end
        }
        return stride(from: 0, to: groups.count, by: 3)
            .map { groups[$0..<min($0 + 3, groups.count)].joined(separator: " ") }
            .joined(separator: "\n")
    }

    private func load() async {
        guard let messenger = try? CoreStore.shared.current() else { return }
        let account = contact.accountId
        verified = contact.verified
        loading = true
        loadError = nil
        retryHelps = true
        do {
            let fetch: () async throws -> (String, FfiQrMatrix) = {
                try await Background.run { () -> (String, FfiQrMatrix) in
                    // Ключ собеседника ещё не весь известен — ядро спросит сервер.
                    let number = try messenger.safetyNumberWith(accountId: account)
                    // 🔴 Ядро отдаёт код блоком для показа — с пробелами и
                    // переносами, а QR принимает только цифры. Прежде сюда
                    // шёл блок целиком: QR отказывал всегда, и экран при
                    // любой сети говорил «перебой Tor» (как на Android —
                    // только цифры).
                    return (number, try safetyNumberQr(digits: number.filter(\.isNumber)))
                }
            }
            let loaded: (String, FfiQrMatrix)
            do {
                loaded = try await fetch()
            } catch FfiError.Core {
                // Круг через Tor оборвался — один тихий повтор: обычно
                // второй проходит, и человек ошибки не видит.
                try await Task.sleep(nanoseconds: 1_500_000_000)
                loaded = try await fetch()
            }
            digits = loaded.0
            qr = loaded.1
        } catch FfiError.PeerUnconfirmed {
            loadError = L10n.t("У собеседника ещё нет подтверждённого имени. Попросите его прислать свою ссылку или QR — тогда код появится.",
                               "This contact has no confirmed username yet. Ask them to send their link or QR — then the code appears.",
                               "Questo contatto non ha ancora un nome confermato. Chiedigli di inviarti il suo link o QR: poi il codice apparirà.")
        } catch FfiError.IdentityChanged {
            loadError = L10n.t("Сервер называет для \(name) другой ключ. Не пишите важного, пока не сверитесь лично.",
                               "The server names a different key for \(name). Don’t send anything important until you verify in person.",
                               "Il server indica una chiave diversa per \(name). Non inviare nulla di importante finché non verifichi di persona.")
        } catch FfiError.PeerOutdated {
            // 🔴 Прежде и это выглядело как «перебой сети Tor», и человек
            // жал «Повторить» снова и снова: половины ключа у собеседника
            // нет, и повтор не поможет, пока он не обновится.
            loadError = L10n.t("У \(name) приложение старой версии — в нём ещё нет второй половины ключа, без которой код не посчитать. Попросите обновиться.",
                               "\(name) has an older app version without the second half of the key, which the code needs. Ask them to update.",
                               "\(name) ha una versione dell’app senza la seconda metà della chiave, necessaria per il codice. Chiedigli di aggiornare.")
            retryHelps = false
        } catch FfiError.Network {
            // Сбой сети: повтор здесь и правда помогает.
            loadError = L10n.t("Код пока не удалось получить — сеть через Tor могла ответить с перебоем. Повторите через несколько секунд.",
                               "Couldn’t get the code yet — the Tor network may have hiccupped. Try again in a few seconds.",
                               "Non è stato ancora possibile ottenere il codice: la rete Tor potrebbe aver avuto un intoppo. Riprova tra qualche secondo.")
        } catch {
            // Не сеть — не говорить про Tor: прежде любая ошибка выглядела
            // как перебой сети, и настоящая причина пряталась.
            loadError = L10n.t("Код не удалось посчитать (\(String(describing: error))). Напишите нам, если повторится.",
                               "Couldn’t compute the code (\(String(describing: error))). Tell us if it happens again.",
                               "Impossibile calcolare il codice (\(String(describing: error))). Scrivici se si ripete.")
        }
        loading = false
    }

    private func compare(_ scanned: String) {
        // Сравниваются только цифры: QR несёт тот же код без пробелов.
        if scanned.filter(\.isNumber) == digits.filter(\.isNumber), !digits.isEmpty {
            result = (L10n.t("Коды одинаковые.", "The codes are identical.", "I codici sono identici."), .ok)
            setVerified(true)
        } else {
            // 🔐 Несовпадение — повод не писать, пока не выяснится почему.
            result = (L10n.t("Это может быть подмена. Не пишите важного, пока не выясните.",
                             "This may be an impersonation. Don’t send anything important until you know why.", "Potrebbe essere un furto d’identità. Non inviare nulla di importante finché non sai perché."), .error)
        }
    }

    private func setVerified(_ value: Bool) {
        guard let messenger = try? CoreStore.shared.current() else { return }
        let account = contact.accountId
        Task {
            if (try? await Background.run {
                try messenger.setContactVerified(accountId: account, verified: value, nowMillis: CoreStore.nowMillis)
            }) != nil {
                verified = value
                Inbox.shared.touch()
            }
        }
    }
}

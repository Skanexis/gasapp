// SPDX-License-Identifier: Apache-2.0

import SwiftUI
import UniformTypeIdentifiers

/// Резервная копия — автоматически, на сервер GasApp.
///
/// Человек один раз записывает ключ восстановления (или вводит свой), и
/// дальше копия делается сама, раз в сутки (`AutoBackup`). На новом
/// телефоне — ввести тот же ключ, и переписка вернётся.
///
/// 🔐 Сервер не знает, чья копия, и не может её прочесть: ячейку
/// открывает секрет из ключа, содержимое зашифровано им же. Ключ лежит
/// в Keychain этого телефона и показывается только после PIN.
struct BackupScreen: View {
    @Environment(AppModel.self) private var model
    @State private var auto = AutoBackup.shared

    /// Новый ключ, который человек сейчас записывает.
    @State private var newKey: FfiRecoveryKey?
    @State private var confirmIndex: UInt32 = 0
    @State private var confirmText = ""
    @State private var confirmError: String?

    /// Ввод своего ключа («у меня уже есть ключ»).
    @State private var enteringKey = false
    @State private var keyInput = ""
    @State private var checking = false
    /// Для этого ключа на сервере уже есть копия, а у телефона своей нет.
    @State private var foundElsewhere: (key: String, bytes: UInt64)?

    @State private var askPinForKey = false
    @State private var shownKey: String?
    @State private var confirmOff = false
    @State private var confirmReplace = false
    @State private var message: String?

    var body: some View {
        ScrollView {
            VStack(spacing: 16) {
                statusCard

                if let newKey {
                    RecoveryKeyCard(key: newKey, confirmIndex: confirmIndex, confirmText: $confirmText,
                                    confirmError: confirmError, working: auto.running,
                                    action: L10n.t("Проверить и включить", "Check and turn on", "Verifica e attiva")) {
                        confirmNewKey(newKey)
                    }
                    .transition(.opacity)
                } else if let found = foundElsewhere {
                    foundCard(found)
                } else if auto.enabled {
                    enabledActions
                } else if enteringKey {
                    ownKeyCard
                } else {
                    offActions
                }

                if let message {
                    Banner(title: L10n.t("Копия", "Backup", "Backup"), message: message, tone: .info)
                }

                // Копия файлом и копия на сервер ведут одну цепочку звеньев:
                // вперемешку в файлах остались бы дыры. Файлом — пока
                // автоматическая выключена (как на Android).
                if !auto.enabled {
                    NavigationLink { FileBackupScreen() } label: {
                        HStack(spacing: 12) {
                            Image(systemName: "doc.badge.arrow.up")
                                .font(.system(size: 17, weight: .semibold))
                                .foregroundStyle(GasAppColor.textSecondary)
                                .frame(width: 36, height: 36)
                                .background(Circle().fill(GasAppColor.bgHover))
                            VStack(alignment: .leading, spacing: 2) {
                                Text(L10n.t("Копия файлом", "Backup to a file", "Backup su file"))
                                    .font(GasFont.text(16, .semibold)).foregroundStyle(GasAppColor.textPrimary)
                                Text(L10n.t("Сохранить зашифрованный файл в «Файлы»", "Save an encrypted file to Files", "Salva un file cifrato in File"))
                                    .font(GasFont.text(13)).foregroundStyle(GasAppColor.textSecondary)
                            }
                            // Ширина — сперва тексту, а не поровну с распоркой.
                            .layoutPriority(1)
                            Spacer(minLength: 8)
                            Image(systemName: "chevron.right")
                                .font(.system(size: 13, weight: .semibold))
                                .foregroundStyle(GasAppColor.textTertiary)
                        }
                        .padding(14)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(ControlButtonStyle())
                }

                Text(L10n.t("Копию открывает только ваш ключ восстановления. Сервер GasApp не знает, чья она, и прочесть её не может.",
                            "Only your recovery key opens the backup. The GasApp server doesn’t know whose it is and can’t read it.",
                            "Solo la tua chiave di recupero apre il backup. Il server GasApp non sa di chi sia e non può leggerlo."))
                    .font(GasFont.text(13)).foregroundStyle(GasAppColor.textTertiary)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, 4)
            }
            .padding(16)
            .animation(.snappy(duration: 0.25), value: newKey?.display)
            .animation(.snappy(duration: 0.25), value: enteringKey)
            .animation(.snappy(duration: 0.25), value: auto.enabled)
        }
        .scrollDismissesKeyboard(.interactively)
        .gasScreen()
        .navigationTitle(L10n.t("Резервная копия", "Backup", "Backup"))
        .task { await auto.refreshServerSize() }
        .sheet(isPresented: $askPinForKey) {
            PinConfirmSheet(title: L10n.t("Ключ восстановления", "Recovery key", "Chiave di recupero")) { pin in
                Task {
                    switch await Reauth.verify(pin: pin) {
                    case .ok: shownKey = auto.storedKey
                    case .wiped: model.didWipe()
                    case let .refused(text): message = text
                    }
                }
            }
        }
        .sheet(isPresented: Binding(get: { shownKey != nil }, set: { if !$0 { shownKey = nil } })) {
            if let shownKey { StoredKeySheet(display: shownKey) }
        }
        .alert(L10n.t("Выключить копию?", "Turn off backup?", "Disattivare il backup?"), isPresented: $confirmOff) {
            Button(L10n.t("Выключить и удалить с сервера", "Turn off and delete from server", "Disattiva ed elimina dal server"), role: .destructive) {
                Task {
                    let deleted = await auto.deleteFromServer()
                    message = deleted
                        ? L10n.t("Копия удалена с сервера.", "The backup was deleted from the server.", "Il backup è stato eliminato dal server.")
                        : L10n.t("Нет связи с сервером — копия не удалена.", "No connection — the backup wasn’t deleted.", "Nessuna connessione: il backup non è stato eliminato.")
                }
            }
            Button(L10n.t("Только выключить", "Just turn off", "Disattiva soltanto")) {
                auto.disable()
                message = L10n.t("Копия выключена. Прежняя копия на сервере открывается тем же ключом.",
                                 "Backup is off. The earlier backup on the server still opens with the same key.",
                                 "Backup disattivato. Il backup precedente sul server si apre ancora con la stessa chiave.")
            }
            Button(L10n.t("Отмена", "Cancel", "Annulla"), role: .cancel) {}
        } message: {
            Text(L10n.t("Ключ уйдёт с телефона, ежедневные копии прекратятся.",
                        "The key will be removed from this phone and daily backups will stop.",
                        "La chiave verrà rimossa dal telefono e i backup giornalieri si fermeranno."))
        }
        .alert(L10n.t("Заменить копию на сервере?", "Replace the backup on the server?", "Sostituire il backup sul server?"), isPresented: $confirmReplace) {
            Button(L10n.t("Заменить", "Replace", "Sostituisci"), role: .destructive) { replaceElsewhere() }
            Button(L10n.t("Отмена", "Cancel", "Annulla"), role: .cancel) {}
        } message: {
            Text(L10n.t("Переписка из прежней копии пропадёт: её заменит то, что есть на этом телефоне.",
                        "Messages in the earlier backup will be lost: it will be replaced by what is on this phone.",
                        "I messaggi del backup precedente andranno persi: verrà sostituito da ciò che c’è su questo telefono."))
        }
    }

    // MARK: - Карточки

    private var statusCard: some View {
        Card {
            HStack(spacing: 12) {
                Image(systemName: auto.enabled ? "checkmark.icloud.fill" : "icloud.slash")
                    .font(.system(size: 20, weight: .semibold))
                    .foregroundStyle(auto.enabled ? GasAppColor.ok : GasAppColor.textSecondary)
                    .frame(width: 44, height: 44)
                    .background(Circle().fill((auto.enabled ? GasAppColor.ok : GasAppColor.textSecondary).opacity(0.13)))
                    .contentTransition(.symbolEffect(.replace))
                VStack(alignment: .leading, spacing: 3) {
                    Text(L10n.t("Автоматическая копия", "Automatic backup", "Backup automatico"))
                        .font(GasFont.text(17, .bold)).foregroundStyle(GasAppColor.textPrimary)
                    Text(statusLine)
                        .font(GasFont.text(14)).foregroundStyle(GasAppColor.textSecondary)
                        .contentTransition(.opacity)
                }
                .layoutPriority(1)
                Spacer(minLength: 0)
                if auto.running {
                    ProgressView().tint(GasAppColor.accent)
                }
            }
            if !auto.enabled && newKey == nil && !enteringKey && foundElsewhere == nil {
                Text(L10n.t("Каждый день приложение само сохраняет зашифрованную копию переписки на сервере GasApp. Потеряете телефон — введите ключ на новом, и всё вернётся.",
                            "Every day the app saves an encrypted copy of your chats to the GasApp server by itself. Lose your phone — enter the key on a new one and everything comes back.",
                            "Ogni giorno l’app salva da sola una copia cifrata delle chat sul server GasApp. Se perdi il telefono, inserisci la chiave su quello nuovo e torna tutto."))
                    .font(GasFont.text(15)).foregroundStyle(GasAppColor.textSecondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if auto.enabled, auto.outcome == .failed, !auto.running {
                Text(L10n.t("Последняя попытка не удалась — нет связи с сервером. Повторим позже сами.",
                            "The last attempt failed — no connection to the server. We’ll retry later.",
                            "L’ultimo tentativo non è riuscito: nessuna connessione al server. Riproveremo più tardi."))
                    .font(GasFont.text(13)).foregroundStyle(GasAppColor.warn)
            }
        }
    }

    private var statusLine: String {
        if auto.running { return L10n.t("Сохраняется…", "Saving…", "Salvataggio…") }
        guard auto.enabled else { return L10n.t("Выключена", "Off", "Disattivato") }
        var parts: [String] = []
        if let last = auto.lastSavedMillis {
            parts.append(L10n.t("Последняя: \(formatChatTime(last))", "Last: \(formatChatTime(last))", "Ultimo: \(formatChatTime(last))"))
        } else {
            parts.append(L10n.t("Включена, ещё не сохранялась", "On, not saved yet", "Attivo, non ancora salvato"))
        }
        if let bytes = auto.serverBytes {
            parts.append(formatBytes(Int64(clamping: bytes)))
        }
        return parts.joined(separator: " · ")
    }

    private var offActions: some View {
        VStack(spacing: 10) {
            GoldButton(title: L10n.t("Включить", "Turn on", "Attiva")) { createKey() }
            OutlineButton(title: L10n.t("У меня уже есть ключ", "I already have a key", "Ho già una chiave")) {
                enteringKey = true
            }
        }
    }

    private var ownKeyCard: some View {
        Card {
            Text(L10n.t("Ваш ключ восстановления", "Your recovery key", "La tua chiave di recupero"))
                .font(GasFont.text(17, .bold)).foregroundStyle(GasAppColor.textPrimary)
            RecoveryKeyField(text: $keyInput)
            GoldButton(title: L10n.t("Включить с этим ключом", "Turn on with this key", "Attiva con questa chiave"),
                       isLoading: checking, isEnabled: validateRecoveryKey(text: keyInput)) { useOwnKey() }
            OutlineButton(title: L10n.t("Отмена", "Cancel", "Annulla")) {
                enteringKey = false
                keyInput = ""
            }
        }
    }

    private func foundCard(_ found: (key: String, bytes: UInt64)) -> some View {
        Card {
            Banner(title: L10n.t("Для этого ключа уже есть копия", "This key already has a backup", "Questa chiave ha già un backup"),
                   message: L10n.t("На сервере лежит копия (\(formatBytes(Int64(clamping: found.bytes)))) — скорее всего, с прежнего телефона. Восстановите её, чтобы вернуть переписку.",
                                   "There is a backup on the server (\(formatBytes(Int64(clamping: found.bytes)))), probably from your previous phone. Restore it to get your chats back.",
                                   "Sul server c’è un backup (\(formatBytes(Int64(clamping: found.bytes)))), probabilmente dal telefono precedente. Ripristinalo per riavere le chat."),
                   tone: .info)
            NavigationLink {
                RestoreScreen(recovering: false, presetKey: found.key) {
                    foundElsewhere = nil
                    Inbox.shared.touch()
                }
            } label: {
                Text(L10n.t("Восстановить копию", "Restore the backup", "Ripristina il backup"))
                    .font(GasFont.sign(16)).foregroundStyle(GasAppColor.accentOn)
                    .frame(maxWidth: .infinity, minHeight: 50)
            }
            .buttonStyle(GoldButtonStyle())
            OutlineButton(title: L10n.t("Заменить копией этого телефона", "Replace with this phone’s data", "Sostituisci con i dati di questo telefono"),
                          tone: GasAppColor.error) { confirmReplace = true }
            OutlineButton(title: L10n.t("Отмена", "Cancel", "Annulla")) { foundElsewhere = nil }
        }
    }

    private var enabledActions: some View {
        VStack(spacing: 10) {
            if auto.outcome == .existsElsewhere, let key = auto.storedKey {
                Banner(title: L10n.t("Копия с другого телефона", "Backup from another phone", "Backup da un altro telefono"),
                       message: L10n.t("Для этого ключа на сервере лежит чужая для этого телефона копия. Восстановите её или замените.",
                                       "The server holds a backup for this key made on another phone. Restore it or replace it.",
                                       "Il server contiene un backup di questa chiave fatto su un altro telefono. Ripristinalo o sostituiscilo."),
                       tone: .warn)
                OutlineButton(title: L10n.t("Разобраться", "Sort it out", "Risolvi")) {
                    foundElsewhere = (key, auto.serverBytes ?? 0)
                }
            }
            OutlineButton(title: L10n.t("Сохранить сейчас", "Back up now", "Esegui backup ora"), isEnabled: !auto.running) {
                Task {
                    let outcome = await auto.run(replace: false)
                    if outcome == .saved {
                        message = L10n.t("Копия сохранена.", "Backup saved.", "Backup salvato.")
                    }
                }
            }
            OutlineButton(title: L10n.t("Показать ключ", "Show the key", "Mostra la chiave")) { askPinForKey = true }
            Button {
                confirmOff = true
            } label: {
                Text(L10n.t("Выключить", "Turn off", "Disattiva"))
                    .font(GasFont.text(15, .semibold))
                    .foregroundStyle(GasAppColor.error)
                    .frame(maxWidth: .infinity, minHeight: 44)
            }
            .disabled(auto.running)
        }
    }

    // MARK: - Действия

    private func createKey() {
        guard let key = try? generateRecoveryKey() else { return }
        message = nil
        confirmText = ""
        confirmError = nil
        confirmIndex = key.groupCount > 0 ? UInt32.random(in: 0..<key.groupCount) : 0
        newKey = key
    }

    /// 🔐 Ключ сверяется по случайной группе: «записал» должно значить
    /// «записал», иначе копия окажется под ключом, которого ни у кого нет.
    private func confirmNewKey(_ key: FfiRecoveryKey) {
        guard (try? checkRecoveryKeyGroup(text: key.display, index: confirmIndex, entered: confirmText)) == true else {
            confirmError = L10n.t("Не совпадает — проверьте запись", "Doesn’t match — check what you wrote", "Non corrisponde: controlla cosa hai scritto")
            return
        }
        confirmError = nil
        turnOn(key: key.display, replace: false)
    }

    /// Свой ключ: сначала — нет ли под ним копии с другого телефона.
    private func useOwnKey() {
        guard let messenger = try? CoreStore.shared.current() else { return }
        let key = keyInput
        checking = true
        message = nil
        Task {
            defer { checking = false }
            do {
                let info = try await Background.run { try messenger.serverBackupInfo(recoveryKey: key) }
                // Включение начинает цепочку заново, поэтому любая копия
                // под этим ключом — повод спросить, а не молча заменить.
                if info.links > 0 {
                    foundElsewhere = (key, info.bytes)
                    enteringKey = false
                    return
                }
                turnOn(key: key, replace: false)
                enteringKey = false
                keyInput = ""
            } catch {
                message = L10n.t("Нет связи с сервером — попробуйте ещё раз.", "No connection to the server — try again.", "Nessuna connessione al server: riprova.")
            }
        }
    }

    private func replaceElsewhere() {
        guard let found = foundElsewhere else { return }
        foundElsewhere = nil
        turnOn(key: found.key, replace: true)
    }

    /// Новая цепочка под этим ключом и первая копия сразу.
    private func turnOn(key: String, replace: Bool) {
        guard let messenger = try? CoreStore.shared.current() else { return }
        Task {
            // Прежняя цепочка (копии файлом под другим ключом) — забыта:
            // первое звено на сервере будет полным снимком.
            _ = try? await Background.run { try messenger.forgetBackupChain() }
            auto.enable(key: key, allowReplace: replace)
            newKey = nil
            switch await auto.run(replace: replace) {
            case .saved:
                message = L10n.t("Готово: копия сохранена и дальше будет делаться сама каждый день.",
                                 "Done: the backup is saved and will now run by itself every day.",
                                 "Fatto: il backup è salvato e d’ora in poi si farà da solo ogni giorno.")
            case .existsElsewhere:
                foundElsewhere = (key, auto.serverBytes ?? 0)
            case .failed:
                message = L10n.t("Копия включена, но первая не сохранилась — нет связи. Повторим сами.",
                                 "Backup is on, but the first one didn’t save — no connection. We’ll retry by ourselves.",
                                 "Il backup è attivo, ma il primo non è stato salvato: nessuna connessione. Riproveremo da soli.")
            case .none:
                break
            }
        }
    }
}

/// Ключ восстановления группами с номерами и проверка одной группы.
struct RecoveryKeyCard: View {
    let key: FfiRecoveryKey
    let confirmIndex: UInt32
    @Binding var confirmText: String
    let confirmError: String?
    let working: Bool
    let action: String
    let onConfirm: () -> Void

    var body: some View {
        Card {
            Text(L10n.t("Ваш ключ восстановления", "Your recovery key", "La tua chiave di recupero")).font(GasFont.text(17, .bold))
                .foregroundStyle(GasAppColor.textPrimary)
            Text(L10n.t("1. Перепишите на бумагу все группы по порядку и храните отдельно от телефона. Без ключа копию не открыть никому — и нам тоже.",
                        "1. Copy every group onto paper, in order, and keep it away from the phone. Without the key nobody can open the backup — not even us.",
                        "1. Copia su carta tutti i gruppi, in ordine, e conservala lontano dal telefono. Senza la chiave nessuno può aprire il backup, nemmeno noi."))
                .font(GasFont.text(14)).foregroundStyle(GasAppColor.warn)
                .fixedSize(horizontal: false, vertical: true)
            RecoveryKeyGrid(display: key.display, highlight: Int(confirmIndex))
            Text(L10n.t("2. Проверка: по своей записи введите группу № \(confirmIndex + 1) — она обведена.",
                        "2. Check: from your paper, type group #\(confirmIndex + 1) — the one outlined.",
                        "2. Verifica: dal tuo foglio, digita il gruppo n. \(confirmIndex + 1), quello evidenziato."))
                .font(GasFont.text(14)).foregroundStyle(GasAppColor.textSecondary)
            Field(title: L10n.t("Группа № \(confirmIndex + 1)", "Group #\(confirmIndex + 1)", "Gruppo n. \(confirmIndex + 1)"),
                  text: $confirmText, error: confirmError)
            GoldButton(title: action, isLoading: working) { onConfirm() }
        }
    }
}

/// Группы ключа с номерами: «группа № 7» однозначна. Раньше ключ шёл
/// одной строкой с приставкой GASAPP, и её считали первой группой
/// (снимок с iPhone, 2026-11-12).
struct RecoveryKeyGrid: View {
    let display: String
    var highlight: Int?

    var body: some View {
        let groups = FileBackupScreen.groups(of: display)
        LazyVGrid(columns: [GridItem(.adaptive(minimum: 92), spacing: 8)], spacing: 8) {
            ForEach(Array(groups.enumerated()), id: \.offset) { index, group in
                let asked = index == highlight
                VStack(spacing: 2) {
                    Text("\(index + 1)")
                        .font(GasFont.text(11, .bold))
                        .foregroundStyle(asked ? GasAppColor.accent : GasAppColor.textTertiary)
                    Text(group)
                        .font(.system(size: 18, weight: .semibold, design: .monospaced))
                        .foregroundStyle(GasAppColor.textPrimary)
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 8)
                .background(RoundedRectangle(cornerRadius: 10).fill(GasAppColor.bgBase))
                .overlay(RoundedRectangle(cornerRadius: 10)
                    .stroke(asked ? GasAppColor.accent : GasAppColor.line, lineWidth: asked ? 2 : 1))
            }
        }
        .textSelection(.disabled)
        .accessibilityElement(children: .combine)
    }
}

/// Сохранённый ключ — после PIN, чтобы переписать заново.
private struct StoredKeySheet: View {
    let display: String
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    Text(L10n.t("Перепишите группы по порядку. Не фотографируйте ключ и не делайте снимок экрана.",
                                "Copy the groups in order. Don’t photograph the key or take a screenshot.",
                                "Copia i gruppi in ordine. Non fotografare la chiave e non fare screenshot."))
                        .font(GasFont.text(14)).foregroundStyle(GasAppColor.warn)
                        .fixedSize(horizontal: false, vertical: true)
                    RecoveryKeyGrid(display: display)
                }
                .padding(20)
            }
            .gasScreen()
            .navigationTitle(L10n.t("Ключ восстановления", "Recovery key", "Chiave di recupero"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button(L10n.t("Готово", "Done", "Fatto")) { dismiss() }.fontWeight(.semibold)
                }
            }
        }
        .presentationDetents([.medium, .large])
        .presentationBackground(GasAppColor.bgBase)
    }
}

/// Поле ключа восстановления: моноширинно, заглавными, с подсказкой об
/// опечатке (контрольная сумма ключа проверяется сразу).
struct RecoveryKeyField: View {
    @Binding var text: String
    @FocusState private var focused: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            SecureField("", text: $text,
                        prompt: Text("GASAPP-XXXX-XXXX-…").foregroundStyle(GasAppColor.textTertiary))
                .font(.system(size: 16, weight: .medium, design: .monospaced))
                .textInputAutocapitalization(.characters)
                .autocorrectionDisabled()
                .focused($focused)
                .tint(GasAppColor.accent)
                .foregroundStyle(GasAppColor.textPrimary)
                .padding(.horizontal, 14)
                .frame(minHeight: 50)
                .background(RoundedRectangle(cornerRadius: GasRadius.field, style: .continuous).fill(GasAppColor.bgRaised))
                .overlay(RoundedRectangle(cornerRadius: GasRadius.field, style: .continuous)
                    .strokeBorder(typo ? GasAppColor.error : (focused ? GasAppColor.accent : GasAppColor.line),
                                  lineWidth: focused || typo ? 1.5 : 1))
                .animation(.easeOut(duration: 0.15), value: focused)
            if typo {
                Text(L10n.t("В ключе опечатка", "The key has a typo", "La chiave contiene un errore"))
                    .font(GasFont.text(13)).foregroundStyle(GasAppColor.error)
            }
        }
    }

    /// Ключ набран целиком, а контрольная сумма не сходится.
    private var typo: Bool {
        var symbols = text.uppercased().filter { $0.isLetter || $0.isNumber }
        if symbols.hasPrefix("GASAPP") { symbols.removeFirst(6) }
        return symbols.count >= 52 && !validateRecoveryKey(text: text)
    }
}

/// Копия файлом — вручную, для тех, кто хранит копии сам (флешка, свой
/// облачный диск). Основной путь — автоматическая копия на сервер
/// ([`BackupScreen`]).
///
/// 🔐 Ключ здесь на телефоне не хранится: он вводится при каждой копии.
/// Копии — цепочкой: полный снимок, потом добавки; для восстановления
/// нужны все файлы цепочки.
struct FileBackupScreen: View {
    @Environment(AppModel.self) private var model
    @State private var status: FfiBackupStatus?
    @State private var askPinForNewKey = false
    @State private var confirmNewKey = false
    @State private var newKey: FfiRecoveryKey?
    @State private var confirmIndex: UInt32 = 0
    @State private var confirmText = ""
    @State private var confirmError: String?
    @State private var keyInput = ""
    @State private var working = false
    @State private var message: String?
    @State private var exportFile: BackupDocument?
    @State private var exporting = false

    var body: some View {
        ScrollView {
            VStack(spacing: 16) {
                if let status {
                    Card {
                        Text(status.configured ? L10n.t("Копии включены", "Backups are on", "I backup sono attivi")
                                               : L10n.t("Копий ещё нет", "No backups yet", "Ancora nessun backup"))
                            .font(GasFont.text(17, .bold)).foregroundStyle(GasAppColor.textPrimary)
                        if let last = status.lastBackupAtMillis {
                            Text(L10n.t("Последняя: \(formatChatTime(last))", "Last: \(formatChatTime(last))", "Ultimo: \(formatChatTime(last))"))
                                .font(GasFont.text(14)).foregroundStyle(GasAppColor.textSecondary)
                        }
                    }
                }

                if let newKey {
                    keyCard(newKey)
                } else if status?.configured == true {
                    Card {
                        Text(L10n.t("Ключ восстановления", "Recovery key", "Chiave di recupero")).font(GasFont.text(17, .bold))
                            .foregroundStyle(GasAppColor.textPrimary)
                        SecureField(L10n.t("Введите ключ", "Enter the key", "Inserisci la chiave"), text: $keyInput)
                            .textInputAutocapitalization(.characters).autocorrectionDisabled()
                            .padding(12).background(RoundedRectangle(cornerRadius: 12).fill(GasAppColor.bgRaised))
                            .foregroundStyle(GasAppColor.textPrimary)
                        GoldButton(title: L10n.t("Сделать копию", "Back up now", "Esegui backup ora"), isLoading: working,
                                   isEnabled: validateRecoveryKey(text: keyInput)) { backup(with: keyInput) }
                        // Ключ потерян или мог попасть в чужие руки — новая
                        // цепочка копий под новым ключом (только владельцу).
                        OutlineButton(title: L10n.t("Создать новый ключ", "Create a new key", "Crea una nuova chiave")) { askPinForNewKey = true }
                            .disabled(working)
                    }
                } else {
                    Card {
                        Text(L10n.t("Если телефон потеряется, переписку и аккаунт вернёт копия. Её открывает ключ восстановления — запишите его на бумагу и храните отдельно от телефона.",
                                    "If you lose your phone, a backup brings back your account and messages. It opens with a recovery key — write it on paper and keep it away from the phone.", "Se perdi il telefono, un backup ti restituisce account e messaggi. Si apre con una chiave di recupero: scrivila su carta e conservala lontano dal telefono."))
                            .font(GasFont.text(15)).foregroundStyle(GasAppColor.textSecondary)
                        GoldButton(title: L10n.t("Создать ключ", "Create a key", "Crea una chiave")) { createKey() }
                    }
                }

                if let message {
                    Banner(title: L10n.t("Копия", "Backup", "Backup"), message: message, tone: .info)
                }
            }
            .padding(16)
        }
        .gasScreen()
        .navigationTitle(L10n.t("Копия файлом", "Backup to a file", "Backup su file"))
        .fileExporter(isPresented: $exporting, document: exportFile, contentType: .data,
                      defaultFilename: exportFile?.name) { result in
            if case .success = result {
                message = L10n.t("Файл сохранён. Храните все файлы копий вместе.", "Saved. Keep all backup files together.", "Salvato. Tieni tutti i file di backup insieme.")
            }
            exportFile = nil
        }
        .task { await loadStatus() }
        .sheet(isPresented: $askPinForNewKey) {
            PinConfirmSheet(title: L10n.t("Ключ восстановления", "Recovery key", "Chiave di recupero")) { pin in
                Task {
                    switch await Reauth.verify(pin: pin) {
                    case .ok: confirmNewKey = true
                    case .wiped: model.didWipe()
                    case let .refused(text): message = text
                    }
                }
            }
        }
        // ⚠️ Прежние копии остаются под старым ключом — сказать это надо
        // до, а не после (как на Android).
        .alert(L10n.t("Создать новый ключ", "Create a new key", "Crea una nuova chiave"), isPresented: $confirmNewKey) {
            Button(L10n.t("Создать новый", "Create new", "Crea nuova"), role: .destructive) { startNewKey() }
            Button(L10n.t("Отмена", "Cancel", "Annulla"), role: .cancel) {}
        } message: {
            Text(L10n.t("Прежние копии останутся зашифрованными старым ключом — перешифровать их приложение не может. Сохраните старый ключ, пока эти копии вам нужны.",
                        "Earlier backups stay encrypted with the old key — the app cannot re-encrypt them. Keep the old key for as long as you need those backups.", "I backup precedenti restano cifrati con la vecchia chiave: l’app non può cifrarli di nuovo. Conserva la vecchia chiave finché ti servono quei backup."))
        }
    }

    /// Забыть цепочку копий и начать новую: следующая копия — полная,
    /// под новым ключом.
    private func startNewKey() {
        guard let messenger = try? CoreStore.shared.current() else { return }
        Task {
            do {
                try await Background.run { try messenger.forgetBackupChain() }
                keyInput = ""
                createKey()
                await loadStatus()
            } catch {
                message = L10n.t("Не удалось начать новую цепочку копий", "Could not start a new backup chain", "Impossibile avviare una nuova catena di backup")
            }
        }
    }

    private func keyCard(_ key: FfiRecoveryKey) -> some View {
        RecoveryKeyCard(key: key, confirmIndex: confirmIndex, confirmText: $confirmText,
                        confirmError: confirmError, working: working,
                        action: L10n.t("Проверить и сделать копию", "Check and back up", "Verifica ed esegui backup")) {
            confirm(key)
        }
    }

    /// Группы ключа без приставки `GASAPP-` — в той нумерации, в которой
    /// их сверяет ядро (`checkRecoveryKeyGroup`).
    static func groups(of display: String) -> [String] {
        let parts = display.split(separator: "-").map(String.init)
        if let first = parts.first, first.uppercased() == "GASAPP" { return Array(parts.dropFirst()) }
        return parts
    }

    private func loadStatus() async {
        guard let messenger = try? CoreStore.shared.current() else { return }
        status = try? await Background.run { try messenger.backupStatus() }
    }

    private func createKey() {
        guard let key = try? generateRecoveryKey() else { return }
        newKey = key
        confirmIndex = key.groupCount > 0 ? UInt32.random(in: 0..<key.groupCount) : 0
    }

    /// 🔐 Ключ сверяется по случайной группе: «записал» должно значить
    /// «записал», иначе копия окажется под ключом, которого ни у кого нет.
    private func confirm(_ key: FfiRecoveryKey) {
        guard (try? checkRecoveryKeyGroup(text: key.display, index: confirmIndex, entered: confirmText)) == true else {
            confirmError = L10n.t("Не совпадает — проверьте запись", "Doesn’t match — check what you wrote", "Non corrisponde: controlla cosa hai scritto")
            return
        }
        confirmError = nil
        backup(with: key.display)
    }

    private func backup(with key: String) {
        guard let messenger = try? CoreStore.shared.current() else { return }
        working = true
        message = nil
        Task {
            do {
                // Argon2id с 256 МиБ и чтение всей базы — только в фоне.
                let made = try await Background.run {
                    try messenger.createBackup(recoveryKey: key, deviceLabel: "iPhone", nowMillis: CoreStore.nowMillis)
                }
                newKey = nil
                keyInput = ""
                let stamp = Date().formatted(.iso8601.year().month().day().dateSeparator(.omitted))
                exportFile = BackupDocument(data: made.archive,
                                            name: "gasapp-backup-\(stamp)-\(String(format: "%04u", made.generation)).gasappbk")
                exporting = true
                message = made.isFull
                    ? L10n.t("Полная копия готова — сохраните файл.", "Full backup ready — save the file.", "Backup completo pronto: salva il file.")
                    : L10n.t("Добавка к копии готова — сохраните её рядом с прежними.", "Incremental backup ready — save it next to the earlier ones.", "Backup incrementale pronto: salvalo accanto ai precedenti.")
                await loadStatus()
            } catch {
                message = L10n.t("Копия не сделана: ключ не тот или не хватило места.", "Backup failed: wrong key or not enough space.", "Backup non riuscito: chiave errata o spazio insufficiente.")
            }
            working = false
        }
    }
}

/// Файл копии для «Сохранить в Файлы» — из памяти, без записи в приложение.
struct BackupDocument: FileDocument {
    static var readableContentTypes: [UTType] { [.data] }
    let data: Data
    let name: String

    init(data: Data, name: String) {
        self.data = data
        self.name = name
    }

    init(configuration: ReadConfiguration) throws {
        data = configuration.file.regularFileContents ?? Data()
        name = configuration.file.filename ?? "gasapp-backup.gasappbk"
    }

    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper {
        FileWrapper(regularFileWithContents: data)
    }
}

/// Восстановление из копии — аналог `RestoreActivity`.
///
/// Обычный путь — только ключ: звенья копии скачиваются с сервера GasApp
/// (`fetchServerBackup`). Файлы — для тех, кто хранил копии сам.
///
/// `recovering` — новый телефон: аккаунт возвращается **с прежним
/// именем** на новой identity (ключ восстановления аккаунта из копии
/// подписывает перепривязку). Иначе — данные в уже открытый аккаунт.
struct RestoreScreen: View {
    let recovering: Bool
    let onDone: () -> Void

    @State private var key: String
    @State private var files: [URL] = []
    @State private var picking = false
    @State private var working = false
    @State private var stage: String?
    @State private var result: String?
    @State private var failed = false

    init(recovering: Bool, presetKey: String = "", onDone: @escaping () -> Void) {
        self.recovering = recovering
        self.onDone = onDone
        _key = State(initialValue: presetKey)
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                ScreenTitle(text: recovering ? L10n.t("Вернуть аккаунт", "Restore account", "Ripristina account")
                                             : L10n.t("Восстановить из копии", "Restore from backup", "Ripristina da backup"),
                            subtitle: files.isEmpty
                                ? L10n.t("Введите ключ восстановления — копия скачается с сервера GasApp.",
                                         "Enter your recovery key — the backup downloads from the GasApp server.",
                                         "Inserisci la chiave di recupero: il backup verrà scaricato dal server GasApp.")
                                : L10n.t("Введите ключ восстановления от этих файлов.",
                                         "Enter the recovery key for these files.",
                                         "Inserisci la chiave di recupero di questi file."))
                RecoveryKeyField(text: $key)
                    .disabled(working)
                GoldButton(title: files.isEmpty ? L10n.t("Восстановить", "Restore", "Ripristina")
                                                : L10n.t("Восстановить из файлов (\(files.count))", "Restore from files (\(files.count))", "Ripristina dai file (\(files.count))"),
                           isLoading: working, isEnabled: validateRecoveryKey(text: key)) { restore() }
                if working, let stage {
                    HStack(spacing: 8) {
                        ProgressView().tint(GasAppColor.textSecondary).controlSize(.small)
                        Text(stage).font(GasFont.text(14)).foregroundStyle(GasAppColor.textSecondary)
                    }
                    .transition(.opacity)
                }
                if let result {
                    Banner(title: failed ? L10n.t("Не получилось", "Failed", "Non riuscito") : L10n.t("Готово", "Done", "Fatto"),
                           message: result, tone: failed ? .error : .ok)
                    if !failed { GoldButton(title: L10n.t("Продолжить", "Continue", "Continua")) { onDone() } }
                }
                if result == nil || failed {
                    OutlineButton(title: files.isEmpty ? L10n.t("Копия в файлах…", "Backup in files…", "Backup nei file…")
                                                       : L10n.t("Другие файлы…", "Other files…", "Altri file…")) {
                        picking = true
                    }
                    .disabled(working)
                    if !files.isEmpty {
                        Button(L10n.t("Скачать с сервера вместо файлов", "Download from the server instead", "Scarica dal server invece")) {
                            files = []
                        }
                        .font(GasFont.text(14, .semibold))
                        .foregroundStyle(GasAppColor.textSecondary)
                        .frame(maxWidth: .infinity)
                        .disabled(working)
                    }
                }
            }
            .padding(20)
            .animation(.snappy(duration: 0.2), value: working)
        }
        .scrollDismissesKeyboard(.interactively)
        .gasScreen()
        .fileImporter(isPresented: $picking, allowedContentTypes: [.data], allowsMultipleSelection: true) { picked in
            if case let .success(urls) = picked {
                // Цепочка — по порядку создания: имя файла несёт дату и номер.
                files = urls.sorted { $0.lastPathComponent < $1.lastPathComponent }
            }
        }
    }

    private func restore() {
        guard let messenger = try? CoreStore.shared.current() else { return }
        let entered = key
        let chosen = files
        let fromServer = chosen.isEmpty
        working = true
        result = nil
        stage = fromServer ? L10n.t("Скачиваем копию…", "Downloading the backup…", "Download del backup…")
                           : L10n.t("Читаем файлы…", "Reading the files…", "Lettura dei file…")
        Task {
            defer { working = false }
            let blobs: [Data]
            do {
                if fromServer {
                    blobs = try await Background.run { try messenger.fetchServerBackup(recoveryKey: entered) }
                    if blobs.isEmpty {
                        failed = true
                        result = L10n.t("На сервере нет копии для этого ключа. Если копия сохранялась файлами — выберите их.",
                                        "There is no backup for this key on the server. If you saved it to files, pick them.",
                                        "Sul server non c’è un backup per questa chiave. Se l’hai salvato su file, selezionali.")
                        return
                    }
                } else {
                    var links: [Data] = []
                    for url in chosen {
                        let scoped = url.startAccessingSecurityScopedResource()
                        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
                        links.append(try Data(contentsOf: url))
                    }
                    blobs = links
                }
            } catch {
                failed = true
                result = fromServer
                    ? L10n.t("Нет связи с сервером — попробуйте ещё раз.", "No connection to the server — try again.", "Nessuna connessione al server: riprova.")
                    : L10n.t("Файлы не читаются.", "The files can’t be read.", "Impossibile leggere i file.")
                return
            }
            stage = L10n.t("Восстанавливаем переписку…", "Restoring your chats…", "Ripristino delle chat…")
            do {
                let recover = recovering
                let restored = try await Background.run { () -> FfiRestore in
                    if recover {
                        let back = try messenger.recoverAccount(recoveryKey: entered, links: blobs,
                                                                nowMillis: CoreStore.nowMillis)
                        CoreStore.shared.rememberDevice(back.account.deviceId)
                        return back.restore
                    }
                    return try messenger.restoreBackup(recoveryKey: entered, links: blobs, nowMillis: CoreStore.nowMillis)
                }
                if recover { CoreStore.shared.maintainPrekeysNow() }
                // Копия пришла с сервера — дальше она ведётся с этого
                // телефона тем же ключом, сама.
                if fromServer { AutoBackup.shared.enable(key: entered, allowReplace: true) }
                failed = false
                // 🔐 Смена ключа безопасности — сказать прямо: собеседники
                // увидят её и должны сверить код заново.
                result = L10n.t("Восстановлено записей: \(restored.applied). Ключ безопасности сменился — попросите собеседников сверить код заново.",
                                "Restored \(restored.applied) records. Your safety number changed — ask contacts to verify again.", "Record ripristinati: \(restored.applied). Il tuo numero di sicurezza è cambiato: chiedi ai contatti di verificarlo di nuovo.")
            } catch {
                failed = true
                result = fromServer
                    ? L10n.t("Ключ не подходит к этой копии.", "The key doesn’t open this backup.", "La chiave non apre questo backup.")
                    : L10n.t("Ключ не тот, файлы не по порядку или цепочка неполная.",
                             "Wrong key, files out of order, or the chain is incomplete.", "Chiave errata, file in ordine sbagliato o catena incompleta.")
            }
        }
    }
}

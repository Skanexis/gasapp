// SPDX-License-Identifier: Apache-2.0

import SwiftUI
import UIKit
import UniformTypeIdentifiers

/// Настройки: аккаунт, сеть, защита, документы, удаление аккаунта.
///
/// Удаление аккаунта — из самого приложения: этого требует App Store
/// (Guideline 5.1.1(v)), и того же ждёт Google Play.
struct SettingsScreen: View {
    @Environment(AppModel.self) private var model

    /// Версия сборки, как в App Store: «1.3.7».
    static var appVersion: String {
        Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? ""
    }

    @State private var username = ""
    @State private var wipeAfterTen = PinAttempts.wipeEnabled
    @State private var pushEnabled = Push.shared.enabled
    @State private var pushQuiet = Push.shared.receivesQuietly
    /// Уведомления запрещены в настройках iPhone: тогда iOS не запускает и
    /// расширение, и смахнутому приложению сообщения не приходят.
    @State private var pushDenied = false
    @State private var currentProxy: FfiProxy?
    @State private var biometricOn = Biometric.enabled
    @State private var askPinForBiometric = false
    @State private var autoLock = AppModel.autoLockSeconds
    @State private var presence = false
    @State private var blockScreenshots = ScreenshotGuard.shared.enabled
    @State private var lockOnScreenOff = true
    /// PIN под принуждением: меню (задать/сменить/убрать) и шаги ввода.
    @State private var duressMenu = false
    @State private var duressStep: DuressStep?
    @State private var duressFirst: [UInt8]?
    @State private var duressSet = Duress.isSet
    @State private var maxProtection = EnclaveKey.guarded
    @State private var confirmMax: Bool?

    enum DuressStep: String, Identifiable {
        case enter, repeatPin
        var id: String { rawValue }
    }
    @State private var lockOnUsb = false
    @State private var presenceLoaded = false
    /// Общий таймер исчезающих сообщений, секунды (0 — выключен).
    @State private var defaultTimer: UInt32 = 0
    @State private var exportDocument: BackupDocument?
    @State private var exporting = false
    @State private var torStatus = ""
    @State private var confirmDelete = false
    @State private var deleting = false
    @State private var deletion: FfiAccountDeletion?
    @State private var error: String?
    @State private var reauth: ReauthStep?
    @State private var confirmWipe = false
    @State private var confirmExport = false
    @State private var premium = false
    @State private var photos = PhotoStore.shared
    @State private var photoMenu = false
    @State private var photoSource: AvatarSource?
    @State private var savingPhoto = false
    @State private var showProfile = false

    /// 🔐 Действия только для владельца (аудит 2026-10-02, A-3; как
    /// `Reauth.require` на Android): включать защиту можно сразу,
    /// ослаблять, выгружать переписку и удалять аккаунт — после PIN.
    /// Иначе тот, кому дали подержать открытый телефон, снимал бы
    /// защиту на потом.
    enum ReauthStep: Identifiable {
        case disableWipe
        case duress
        case maxProtection(Bool)
        case disableDeviceLock(String)
        case autoLock(Int)
        case export
        case delete

        var id: String {
            switch self {
            case .disableWipe: return "wipe"
            case .duress: return "duress"
            case let .maxProtection(on): return "max\(on)"
            case let .disableDeviceLock(key): return "device:" + key
            case let .autoLock(seconds): return "lock\(seconds)"
            case .export: return "export"
            case .delete: return "delete"
            }
        }

        var title: String {
            switch self {
            case .disableWipe, .autoLock, .disableDeviceLock: return L10n.t("Отключение защиты", "Turn off a protection", "Disattivare una protezione")
            case .duress: return L10n.t("PIN под принуждением", "PIN under duress", "PIN sotto coercizione")
            case .maxProtection: return L10n.t("Максимальная защита", "Maximum protection", "Protezione massima")
            case .export: return L10n.t("Выгрузка переписки", "Export your messages", "Esporta i tuoi messaggi")
            case .delete: return L10n.t("Удаление аккаунта", "Delete account", "Elimina account")
            }
        }
    }

    /// Своё фото — уже готовый квадрат из редактора; `nil` — убрать.
    private func saveOwnPhoto(_ jpeg: Data?) {
        savingPhoto = true
        Task {
            defer { savingPhoto = false }
            do {
                try await photos.setOwn(jpeg)
                UINotificationFeedbackGenerator().notificationOccurred(.success)
            } catch {
                self.error = L10n.t("Не удалось сохранить фото", "Could not save the photo", "Impossibile salvare la foto")
            }
        }
    }

    /// Запрещены в iPhone: что из этого следует и где разрешить.
    private var deniedRow: some View {
        Button { Push.openSystemSettings() } label: {
            SettingRow(icon: "exclamationmark.triangle.fill", tone: .peach,
                       title: L10n.t("Запрещены в настройках iPhone", "Blocked in iPhone Settings", "Bloccate nelle Impostazioni"),
                       detail: L10n.t("Если смахнуть GasApp, сообщения не придут. Разрешить",
                                      "If you swipe GasApp away, messages won’t arrive. Allow",
                                      "Se chiudi GasApp, i messaggi non arrivano. Consenti"),
                       external: true)
        }
    }

    /// Уведомления выключены: забирать ли сообщения молча (`Push`).
    private var quietToggle: some View {
        Toggle(isOn: $pushQuiet) {
            SettingRow(icon: "arrow.down.circle.fill", tone: .peach,
                       title: L10n.t("Получать в фоне", "Receive in background", "Ricevi in background"),
                       detail: L10n.t("Без звука и показа", "Silently", "In silenzio"))
        }
        .onChange(of: pushQuiet) { _, value in
            guard Push.shared.receivesQuietly != value else { return }
            Push.shared.receivesQuietly = value
            Push.shared.sync()
        }
    }

    var body: some View {
        Form {
            // Профиль — карточкой сверху, как в системных настройках.
            Section {
                VStack(spacing: 12) {
                    // Фото профиля: нажать — сменить или убрать. Видят его
                    // только те, с кем вы переписываетесь.
                    Button { photoMenu = true } label: {
                        ZStack(alignment: .bottomTrailing) {
                            ZStack {
                                if let own = photos.own {
                                    Image(uiImage: own).resizable().scaledToFill()
                                        .transition(.opacity.combined(with: .scale(scale: 0.92)))
                                } else {
                                    Circle()
                                        .fill(LinearGradient(colors: [GasAppColor.accentHover, GasAppColor.accent, GasAppColor.accentPressed],
                                                             startPoint: .topLeading, endPoint: .bottomTrailing))
                                    Text(initials).font(GasFont.display(30))
                                        .foregroundStyle(GasAppColor.accentOn)
                                }
                                if savingPhoto {
                                    Color.black.opacity(0.35)
                                    ProgressView().tint(.white)
                                }
                            }
                            .frame(width: 92, height: 92)
                            .clipShape(Circle())
                            .overlay(Circle().strokeBorder(GasAppColor.accentEdge, lineWidth: 2.5))
                            Image(systemName: "camera.fill")
                                .font(.system(size: 13, weight: .bold))
                                .foregroundStyle(GasAppColor.accentOn)
                                .frame(width: 30, height: 30)
                                .background(Circle().fill(GasAppColor.accent))
                                .overlay(Circle().stroke(GasAppColor.bgCard, lineWidth: 2))
                        }
                        .animation(.easeInOut(duration: 0.25), value: photos.own != nil)
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel(L10n.t("Фото профиля", "Profile photo", "Foto del profilo"))
                    .confirmationDialog(L10n.t("Фото профиля", "Profile photo", "Foto del profilo"), isPresented: $photoMenu) {
                        Button(photos.own == nil ? L10n.t("Выбрать фото", "Choose photo", "Scegli foto")
                                                 : L10n.t("Сменить фото", "Change photo", "Cambia foto")) { photoSource = .library }
                        Button(L10n.t("Снять фото", "Take photo", "Scatta foto")) { photoSource = .camera }
                        if photos.own != nil {
                            Button(L10n.t("Убрать фото", "Remove photo", "Rimuovi foto"), role: .destructive) { saveOwnPhoto(nil) }
                        }
                    } message: {
                        Text(L10n.t("Фото видят только те, с кем вы переписываетесь: оно уходит им зашифрованным, сервер его не видит.",
                                    "Only people you chat with see it: it’s sent to them encrypted, the server never sees it.",
                                    "Lo vedono solo le persone con cui chatti: viene inviata cifrata, il server non la vede."))
                    }
                    Text(username.isEmpty ? "—" : "@\(username)")
                        .font(GasFont.display(24))
                        .foregroundStyle(GasAppColor.textPrimary)
                    if premium {
                        PremiumBadge()
                            .transition(.scale(scale: 0.8).combined(with: .opacity))
                    }
                    // Плитки, а не ссылка списка: у NavigationLink в строке
                    // Form система дорисовывала стрелку снаружи кнопки, а
                    // «Il mio link e QR» переносилось на две строки.
                    HStack(spacing: 10) {
                        Button { showProfile = true } label: {
                            ActionTile(icon: "qrcode",
                                       title: L10n.t("Ссылка и QR", "Link & QR", "Link e QR"))
                        }
                        Button {
                            UIImpactFeedbackGenerator(style: .medium).impactOccurred()
                            model.lock()
                        } label: {
                            ActionTile(icon: "lock.fill", title: L10n.t("Заблокировать", "Lock", "Blocca"))
                        }
                    }
                    .buttonStyle(PressScale())
                    .padding(.top, 4)
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 8)
                .animation(.spring(response: 0.35, dampingFraction: 0.8), value: premium)
            }
            .listRowBackground(GasAppColor.bgCard)

            Group {
                Section {
                    NavigationLink { NetworkScreen() } label: {
                        HStack {
                            SettingRow(icon: "network", tone: .sky, title: L10n.t("Подключение", "Connection", "Connessione"),
                                       detail: proxyName)
                            ConnectionBadge()
                        }
                    }
                    NavigationLink { DevicesScreen() } label: {
                        SettingRow(icon: "ipad.and.iphone", tone: .violet, title: L10n.t("Устройства", "Devices", "Dispositivi"))
                    }
                    Toggle(isOn: $pushEnabled) {
                        SettingRow(icon: "bell.badge.fill", tone: .peach, title: L10n.t("Уведомления", "Notifications", "Notifiche"))
                    }
                    .onChange(of: pushEnabled) { _, value in
                        Push.shared.enabled = value
                        pushQuiet = Push.shared.receivesQuietly
                        Push.shared.sync()
                    }
                    if !pushEnabled { quietToggle }
                    if pushEnabled && pushDenied { deniedRow }
                } header: {
                    Text(L10n.t("Связь", "Connection", "Connessione")).gasLabel()
                } footer: {
                    Text(L10n.t("Уведомление — только «Новые сообщения», без текста и имени. Приём в фоне: сообщения уже на телефоне, когда вы откроете приложение; Apple узнаёт, когда они приходят. Напрямую сервер видит ваш IP-адрес, через Tor — нет.",
                                "A notification only says “New messages” — no text or name. Background receiving puts messages on the phone before you open the app; Apple learns when they arrive. Directly, the server sees your IP address; via Tor it doesn’t.",
                                "La notifica dice solo «Nuovi messaggi», senza testo né nome. Con la ricezione in background i messaggi sono già sul telefono quando apri l’app; Apple sa quando arrivano. In modalità diretta il server vede il tuo indirizzo IP, tramite Tor no."))
                        .font(GasFont.caption).foregroundStyle(GasAppColor.textTertiary)
                }

                Section {
                    if Biometric.available {
                        Toggle(isOn: Binding(
                            get: { biometricOn },
                            set: { value in
                                if value { askPinForBiometric = true } else { Biometric.disable(); biometricOn = false }
                            }
                        )) {
                            SettingRow(icon: "faceid", tone: .teal, title: L10n.t("Вход по \(Biometric.name)", "Unlock with \(Biometric.name)", "Sblocca con \(Biometric.name)"))
                        }
                    }
                    // Дольше — слабее: удлинить срок можно только по PIN.
                    // Срок — меню со значением справа, в той же строке, как в
                    // профиле чата. Системный выбор ставил значение отдельной
                    // строкой под названием, с отступом (запись экрана
                    // владельца 2026-12-13).
                    Menu {
                        Picker(selection: Binding(
                            get: { autoLock },
                            set: { value in
                                if value > autoLock {
                                    reauth = .autoLock(value)
                                } else {
                                    autoLock = value
                                    AppModel.autoLockSeconds = value
                                }
                            }
                        )) {
                            ForEach(Self.autoLockChoices(), id: \.0) { choice in
                                Text(choice.1).tag(choice.0)
                            }
                        } label: { EmptyView() }
                        .pickerStyle(.inline)
                    } label: {
                        SettingRow(icon: "lock.rotation", tone: .violet, title: L10n.t("Автоблокировка", "Auto-lock", "Blocco automatico"),
                                   value: Self.autoLockTitle(autoLock), menu: true)
                    }
                    // Один срок для всех чатов; в самом чате можно задать свой
                    // или выключить — он сильнее этого.
                    Menu {
                        Picker(selection: Binding(
                            get: { defaultTimer },
                            set: { value in setDefaultTimer(value) }
                        )) {
                            ForEach(TimerChoice.all, id: \.seconds) { choice in
                                Text(choice.title).tag(choice.seconds)
                            }
                        } label: { EmptyView() }
                        .pickerStyle(.inline)
                    } label: {
                        SettingRow(icon: "timer", tone: .peach,
                                   title: L10n.t("Исчезающие сообщения", "Disappearing messages", "Messaggi effimeri"),
                                   value: TimerChoice.title(defaultTimer),
                                   detail: L10n.t("Для всех чатов, на новые сообщения. В чате можно поставить своё",
                                                  "For all chats, on new messages. A chat can have its own",
                                                  "Per tutte le chat, sui nuovi messaggi. Una chat può avere il suo"),
                                   menu: true)
                    }
                    Toggle(isOn: Binding(
                        get: { blockScreenshots },
                        set: { value in
                            blockScreenshots = value
                            ScreenshotGuard.shared.setEnabled(value)
                            if let messenger = try? CoreStore.shared.current() {
                                Task { _ = try? await Background.run { try messenger.setSettingBool(key: ScreenshotGuard.settingKey, enabled: value) } }
                            }
                        }
                    )) {
                        SettingRow(icon: "eye.slash.fill", tone: .violet,
                                   title: L10n.t("Запрет снимков экрана", "Block screenshots", "Blocca screenshot"),
                                   detail: L10n.t("Скриншоты, запись экрана и ИИ-ассистенты видят пустой экран",
                                                  "Screenshots, screen recording and AI assistants see a blank screen",
                                                  "Screenshot, registrazione e assistenti IA vedono uno schermo vuoto"))
                    }
                    // 🔐 Запирание по событиям телефона: включить — сразу,
                    // выключить — по PIN (ослабление защиты).
                    Toggle(isOn: Binding(
                        get: { lockOnScreenOff },
                        set: { value in if value { setDeviceLock(AppModel.lockOnScreenOffKey, true) } else { reauth = .disableDeviceLock(AppModel.lockOnScreenOffKey) } }
                    )) {
                        SettingRow(icon: "lock.iphone", tone: .sky,
                                   title: L10n.t("Запирать при блокировке телефона", "Lock when the phone locks", "Blocca quando il telefono si blocca"),
                                   detail: L10n.t("Отобранный телефон не держит переписку открытой", "A seized phone does not keep chats open", "Un telefono sequestrato non tiene le chat aperte"))
                    }
                    Toggle(isOn: Binding(
                        get: { lockOnUsb },
                        set: { value in if value { setDeviceLock(AppModel.lockOnUsbKey, true) } else { reauth = .disableDeviceLock(AppModel.lockOnUsbKey) } }
                    )) {
                        SettingRow(icon: "cable.connector", tone: .teal,
                                   title: L10n.t("Запирать при подключении кабеля", "Lock when a cable is connected", "Blocca quando si collega un cavo"),
                                   detail: L10n.t("Так подключают криминалистические комплексы. iOS не отличает компьютер от зарядки — запирает и зарядка",
                                                  "Forensic tools connect this way. iOS cannot tell a computer from a charger, so charging locks too",
                                                  "Gli strumenti forensi si collegano così. iOS non distingue un computer da un caricatore: blocca anche la ricarica"))
                    }
                    Toggle(isOn: Binding(get: { maxProtection }, set: { confirmMax = $0 })) {
                        SettingRow(icon: "lock.shield.fill", tone: .sky,
                                   title: L10n.t("Максимальная защита", "Maximum protection", "Protezione massima"),
                                   detail: L10n.t("Против Cellebrite, GrayKey: переписка — только после Face ID или пароля iPhone",
                                                  "Against Cellebrite, GrayKey: chats open only after Face ID or the iPhone passcode",
                                                  "Contro Cellebrite, GrayKey: chat solo dopo Face ID o il codice dell’iPhone"))
                    }
                    Button { reauth = .duress } label: {
                        SettingRow(icon: "exclamationmark.lock.fill", tone: .danger,
                                   title: L10n.t("PIN под принуждением", "PIN under duress", "PIN sotto coercizione"),
                                   detail: duressSet ? L10n.t("Задан", "On", "Attivo") : L10n.t("Нет", "Off", "No"))
                    }
                    Toggle(isOn: $presence) {
                        SettingRow(icon: "eye.fill", tone: .teal, title: L10n.t("Показывать, что я в сети", "Show when I’m online", "Mostra quando sono online"))
                    }
                    .onChange(of: presence) { _, value in setPresence(value) }
                    // Включение — через подтверждение, выключение — по PIN:
                    // иначе стирание выключали бы перед подбором PIN.
                    Toggle(isOn: Binding(
                        get: { wipeAfterTen },
                        set: { value in if value { confirmWipe = true } else { reauth = .disableWipe } }
                    )) {
                        SettingRow(icon: "trash.fill", tone: .danger, title: L10n.t("Стереть всё после 10 неверных PIN", "Erase everything after 10 wrong PINs", "Cancella tutto dopo 10 PIN errati"))
                    }
                    NavigationLink { SecurityScreen() } label: {
                        SettingRow(icon: "checkmark.shield.fill", tone: .violet, title: L10n.t("Центр безопасности", "Security center", "Centro sicurezza"))
                    }
                    NavigationLink { VaultScreen() } label: {
                        SettingRow(icon: "lock.square.stack.fill", tone: .pink, title: L10n.t("Хранилище файлов", "File vault", "Cassaforte file"))
                    }
                } header: {
                    Text(L10n.t("Защита", "Security", "Sicurezza")).gasLabel()
                } footer: {
                    Text(L10n.t("Стирание защищает от перебора, но ребёнок, играющий с телефоном, может всё стереть.",
                                "Erasing stops guessing, but a child playing with the phone could erase everything.",
                                "La cancellazione ferma i tentativi, ma un bambino che gioca con il telefono potrebbe cancellare tutto."))
                        .font(GasFont.caption).foregroundStyle(GasAppColor.textTertiary)
                }

                // Боты — только у премиума: без него сервер их не создаст.
                if premium {
                    Section {
                        NavigationLink { BotsScreen() } label: {
                            SettingRow(icon: "cpu.fill", tone: .teal, title: L10n.t("Мои боты", "My bots", "I miei bot"))
                        }
                    } header: {
                        Text(L10n.t("Боты", "Bots", "Bot")).gasLabel()
                    }
                }

                Section {
                    NavigationLink { BackupScreen() } label: {
                        SettingRow(icon: "externaldrive.fill", tone: .sky, title: L10n.t("Резервная копия", "Backup", "Backup"),
                                   value: AutoBackup.shared.enabled ? L10n.t("Авто", "Auto", "Auto")
                                                                    : L10n.t("Выкл", "Off", "Off"))
                    }
                    NavigationLink { RestoreScreen(recovering: false) { Inbox.shared.touch() } } label: {
                        SettingRow(icon: "arrow.counterclockwise", tone: .teal, title: L10n.t("Восстановить из копии", "Restore from backup", "Ripristina da backup"))
                    }
                    NavigationLink { StorageScreen() } label: {
                        SettingRow(icon: "internaldrive.fill", tone: .slate, title: L10n.t("Место на устройстве", "Storage", "Spazio"))
                    }
                    Button { reauth = .export } label: {
                        SettingRow(icon: "square.and.arrow.up.fill", tone: .peach, title: L10n.t("Выгрузить мои данные", "Export my data", "Esporta i miei dati"))
                    }
                } header: {
                    Text(L10n.t("Данные", "Data", "Dati")).gasLabel()
                }

                // Как `DevicesActivity` на Android: только это устройство —
                // честное состояние, а не заглушка «скоро». Модель видна
                // только здесь и на сервер не уходит.
                Section {
                    HStack(spacing: 12) {
                        SettingIcon(name: "iphone", tone: .slate)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(UIDevice.current.model).foregroundStyle(GasAppColor.textPrimary)
                            Text("ID \(CoreStore.shared.deviceId.map { String($0.prefix(8)) } ?? "—")")
                                .font(.system(size: 12, design: .monospaced)).foregroundStyle(GasAppColor.textTertiary)
                        }
                        Spacer()
                        StatusPill(text: L10n.t("Это устройство", "This device", "Questo dispositivo"), tone: .sky)
                    }
                } header: {
                    Text(L10n.t("Связанные устройства", "Linked devices", "Dispositivi collegati")).gasLabel()
                } footer: {
                    Text(L10n.t("Каждое связанное устройство читает переписку целиком. Связывание появится вместе с синхронизацией между устройствами; пока аккаунт доступен только отсюда.",
                                "Every linked device can read all of your messages. Device linking will come with multi-device sync; for now, your account works only on this device.", "Ogni dispositivo collegato può leggere tutti i tuoi messaggi. Il collegamento dei dispositivi arriverà con la sincronizzazione multi-dispositivo; per ora il tuo account funziona solo su questo dispositivo."))
                        .font(GasFont.caption).foregroundStyle(GasAppColor.textTertiary)
                }

                Section {
                    link(icon: "hand.raised.fill", tone: .sky, L10n.t("Политика конфиденциальности", "Privacy policy", "Informativa sulla privacy"), "privacy/")
                    link(icon: "doc.text.fill", tone: .slate, L10n.t("Условия использования", "Terms of use", "Termini d’uso"), "terms/")
                    link(icon: "person.3.fill", tone: .pink, L10n.t("Правила сообщества", "Community guidelines", "Linee guida della community"), "community-guidelines/")
                    link(icon: "questionmark.bubble.fill", tone: .teal, L10n.t("Поддержка", "Support", "Assistenza"), "support/")
                    // Язык приложения выбирается в настройках iOS (как
                    // «Язык приложения» на Android 13+).
                    Button {
                        if let url = URL(string: UIApplication.openSettingsURLString) { UIApplication.shared.open(url) }
                    } label: {
                        SettingRow(icon: "globe", tone: .sky, title: L10n.t("Язык приложения", "App language", "Lingua dell’app"), external: true)
                    }
                } header: {
                    Text(L10n.t("О приложении", "About", "Informazioni")).gasLabel()
                } footer: {
                    // Версия приложения — первой: её спрашивают в поддержке.
                    // Прежде стояло только «ядро 0.1.0», и по нему было не
                    // понять, какая сборка у человека.
                    Text("GasApp \(Self.appVersion) · \(L10n.t("ядро", "core", "core")) \(coreVersion()) · \(L10n.t("протокол", "protocol", "protocollo")) \(protocolVersion())")
                        .font(GasFont.caption).foregroundStyle(GasAppColor.textTertiary)
                }

                Section {
                    Button(role: .destructive) { reauth = .delete } label: {
                        HStack {
                            Spacer()
                            if deleting { ProgressView() } else {
                                Text(L10n.t("Удалить аккаунт", "Delete account", "Elimina account")).fontWeight(.semibold)
                            }
                            Spacer()
                        }
                    }
                    .disabled(deleting)
                    if let error { Text(error).foregroundStyle(GasAppColor.error) }
                } footer: {
                    Text(L10n.t("Аккаунт удаляется на сервере, переписка — с этого телефона. Вернуть нельзя.",
                                "The account is deleted on the server and messages from this phone. This can’t be undone.", "L’account viene eliminato dal server e i messaggi da questo telefono. Non si può annullare."))
                        .font(GasFont.caption).foregroundStyle(GasAppColor.textTertiary)
                }
            }
            .listRowBackground(GasAppColor.bgCard)
        }
        .gasGrouped()
        .scrollContentBackground(.hidden)
        .background(GasAppColor.bgBase.ignoresSafeArea())
        .navigationTitle(L10n.t("Настройки", "Settings", "Impostazioni"))
        .navigationDestination(isPresented: $showProfile) { ProfileSheet(username: username) }
        .confirmationDialog(L10n.t("Удалить аккаунт навсегда?", "Delete the account forever?", "Eliminare l’account per sempre?"),
                            isPresented: $confirmDelete, titleVisibility: .visible) {
            Button(L10n.t("Удалить", "Delete", "Elimina"), role: .destructive) { deleteAccount() }
        } message: {
            Text(L10n.t("С сервера исчезнут имя, ключи и недоставленные сообщения, а с устройства — вся переписка, контакты и файлы.\n\nЧего это не сделает: сообщения, которые уже дошли, останутся у собеседников, а присланные вам файлы пролежат на сервере до конца своего тридцатидневного срока. Имя освободится, и его сможет занять кто угодно — выдать себя за вас он не сможет: ключ будет другим, и ваши собеседники получат предупреждение.", "Your username, keys and any undelivered messages will be removed from the server, and this device will be wiped — every conversation, contact and file.\n\nWhat this does not do: messages already delivered stay on your contacts’ devices, and files sent to you stay on the server until they expire after 30 days. Your username becomes available for anyone else to take — they cannot pose as you, because their key would be different and your contacts would be warned.", "Il tuo nome utente, le chiavi e i messaggi non consegnati verranno rimossi dal server, e questo dispositivo verrà cancellato: ogni conversazione, contatto e file.\n\nCosa non fa: i messaggi già consegnati restano sui dispositivi dei tuoi contatti, e i file inviati a te restano sul server finché non scadono dopo 30 giorni. Il tuo nome utente diventa disponibile per chiunque: non potranno spacciarsi per te, perché la loro chiave sarebbe diversa e i tuoi contatti verrebbero avvisati."))
        }
        .sheet(item: $reauth) { step in
            PinConfirmSheet(title: step.title) { pin in passReauth(step, pin: pin) }
        }
        .alert(L10n.t("Максимальная защита", "Maximum protection", "Protezione massima"),
               isPresented: Binding(get: { confirmMax != nil }, set: { if !$0 { confirmMax = nil } })) {
            Button(confirmMax == true ? L10n.t("Включить", "Turn on", "Attiva") : L10n.t("Выключить", "Turn off", "Disattiva")) {
                if let on = confirmMax { reauth = .maxProtection(on) }
                confirmMax = nil
            }
            Button(L10n.t("Отмена", "Cancel", "Annulla"), role: .cancel) { confirmMax = nil }
        } message: {
            Text(confirmMax == true
                 ? L10n.t("Ключ базы Secure Enclave будет выдавать только после Face ID или пароля iPhone — при каждом входе, вместе с PIN GasApp. Комплекс, проникший в изъятый телефон, больше не подберёт ваш PIN: каждая попытка требует пароля iPhone, а их ограничивает сам Enclave.\n\n⚠️ Если снять с iPhone пароль, ключ уничтожится, и переписка на этом телефоне пропадёт навсегда. Держите ключ восстановления и копию. Пароль iPhone — буквенно-цифровой, а не 4 цифры.",
                          "Secure Enclave will release the database key only after Face ID or the iPhone passcode — on every unlock, in addition to the GasApp PIN. A forensic tool inside a seized phone can no longer guess your PIN: every guess needs the iPhone passcode, and the Enclave limits those.\n\n⚠️ If you remove the iPhone passcode, the key is destroyed and your chats on this phone are lost for good. Keep a recovery key and a backup. Use an alphanumeric iPhone passcode, not 4 digits.",
                          "Il Secure Enclave rilascerà la chiave del database solo dopo Face ID o il codice dell’iPhone, a ogni sblocco, oltre al PIN di GasApp. Uno strumento forense in un telefono sequestrato non potrà più indovinare il PIN: ogni tentativo richiede il codice dell’iPhone, limitato dall’Enclave.\n\n⚠️ Se rimuovi il codice dell’iPhone, la chiave viene distrutta e le chat su questo telefono vanno perse. Conserva la chiave di recupero e un backup. Usa un codice alfanumerico.")
                 : L10n.t("Ключ базы больше не будет требовать Face ID или пароля iPhone.",
                          "The database key will no longer require Face ID or the iPhone passcode.",
                          "La chiave del database non richiederà più Face ID o il codice dell’iPhone."))
        }
        .sheet(item: $duressStep) { step in
            PinConfirmSheet(title: step == .enter
                            ? L10n.t("Новый PIN под принуждением", "New PIN under duress", "Nuovo PIN sotto coercizione")
                            : L10n.t("Повторите PIN", "Repeat the PIN", "Ripeti il PIN")) { pin in duressEntered(step, pin) }
        }
        .confirmationDialog(L10n.t("PIN под принуждением", "PIN under duress", "PIN sotto coercizione"),
                            isPresented: $duressMenu, titleVisibility: .visible) {
            Button(duressSet ? L10n.t("Сменить", "Change", "Cambia") : L10n.t("Задать PIN", "Set a PIN", "Imposta un PIN")) {
                Task { try? await Task.sleep(for: .milliseconds(400)); duressStep = .enter }
            }
            if duressSet {
                Button(L10n.t("Убрать", "Remove", "Rimuovi"), role: .destructive) {
                    Duress.clear()
                    duressSet = false
                }
            }
        } message: {
            Text(L10n.t("Второй PIN на случай, если вас заставляют открыть GasApp. Он тихо стирает переписку, ключи и файлы на этом телефоне, и GasApp открывается как только что установленный. Выберите такой, который не наберёте случайно.",
                        "A second PIN for when you are forced to open GasApp. It silently erases chats, keys and files on this phone, and GasApp opens as if just installed. Choose one you will not type by mistake.",
                        "Un secondo PIN per quando ti costringono ad aprire GasApp. Cancella in silenzio chat, chiavi e file su questo telefono, e GasApp si apre come appena installata. Scegline uno che non digiterai per sbaglio."))
        }
        .alert(L10n.t("Стирать данные после 10 неверных PIN?", "Erase data after 10 wrong PINs?", "Cancellare i dati dopo 10 PIN errati?"), isPresented: $confirmWipe) {
            Button(L10n.t("Включить", "Turn on", "Attiva"), role: .destructive) {
                PinAttempts.wipeEnabled = true
                wipeAfterTen = true
            }
            Button(L10n.t("Отмена", "Cancel", "Annulla"), role: .cancel) {}
        } message: {
            Text(L10n.t("После десяти неверных PIN подряд вся переписка, контакты и файлы хранилища на этом телефоне будут стёрты — в том числе если их наберёт ребёнок или карман. Без ключа восстановления вернуть их не сможет никто, и мы тоже.", "After ten wrong PINs in a row, all messages, contacts and vault files on this phone are erased — including when a child or a pocket types them. Without a recovery key they cannot be brought back, not even by us.", "Dopo dieci PIN errati di fila, tutti i messaggi, i contatti e i file della cassaforte su questo telefono vengono cancellati, anche se a digitarli è un bambino o una tasca. Senza una chiave di recupero non si possono recuperare, nemmeno da noi."))
        }
        // ⚠️ Файл не зашифрован — человек узнаёт это до выбора места.
        .alert(L10n.t("Выгрузить ваши данные?", "Export your data?", "Esportare i tuoi dati?"), isPresented: $confirmExport) {
            Button(L10n.t("Выбрать, куда сохранить", "Choose where to save", "Scegli dove salvare")) { exportData() }
            Button(L10n.t("Отмена", "Cancel", "Annulla"), role: .cancel) {}
        } message: {
            Text(L10n.t("Вы получите файл JSON с именем пользователя, контактами, перепиской и настройками.\n\n⚠️ Файл НЕ зашифрован. Любой, кто его получит, прочтёт всю переписку. Сохраняйте туда, где распоряжаетесь вы, и удаляйте, когда он больше не нужен.\n\nКлючей в файле нет, поэтому восстановить из него аккаунт нельзя — для этого есть резервная копия.", "You will get a JSON file with your username, contacts, conversations and settings.\n\n⚠️ The file is NOT encrypted. Anyone who gets it can read every message in it. Save it somewhere you control, and delete it when you are done.\n\nKeys are never included, so this file cannot restore your account — use a backup for that.", "Otterrai un file JSON con nome utente, contatti, conversazioni e impostazioni.\n\n⚠️ Il file NON è cifrato. Chiunque lo ottenga può leggere ogni messaggio che contiene. Salvalo in un posto che controlli ed eliminalo quando hai finito.\n\nLe chiavi non sono mai incluse, quindi questo file non può ripristinare il tuo account: per quello usa un backup."))
        }
        .alert(L10n.t("Аккаунт удалён", "Account deleted", "Account eliminato"), isPresented: Binding(
            get: { deletion != nil }, set: { if !$0 { finishDeletion() } }
        )) {
            Button("OK") { finishDeletion() }
        } message: {
            // 🔐 Числа, а не просто «готово»: проверить потом уже нечем.
            if let deletion {
                Text(L10n.t("Устройств: \(deletion.devices), недоставленных сообщений: \(deletion.envelopes), вложений: \(deletion.attachments).",
                            "Devices: \(deletion.devices), undelivered messages: \(deletion.envelopes), attachments: \(deletion.attachments).", "Dispositivi: \(deletion.devices), messaggi non consegnati: \(deletion.envelopes), allegati: \(deletion.attachments)."))
            }
        }
        .task { await load() }
        .task { await photos.reloadOwn() }
        .task { pushDenied = await Push.isDenied() }
        .onAppear { Task { await load() } }
        // Ядро принимает до 96 КБ; 90 — с запасом.
        .avatarPicker($photoSource, side: 512, limit: 90_000, onFailure: {
            error = L10n.t("Фото не открылось", "Could not open the photo", "Impossibile aprire la foto")
        }, onReady: { saveOwnPhoto($0) })
        .sheet(isPresented: $askPinForBiometric) {
            PinConfirmSheet(title: L10n.t("PIN для \(Biometric.name)", "PIN for \(Biometric.name)", "PIN per \(Biometric.name)")) { pin in
                enableBiometric(pin: pin)
            }
        }
        .fileExporter(isPresented: $exporting, document: exportDocument, contentType: .json,
                      defaultFilename: "gasapp-my-data.json") { _ in exportDocument = nil }
    }

    /// Сроки автоблокировки: секунды и подпись.
    static func autoLockChoices() -> [(Int, String)] {
        [(0, L10n.t("Сразу", "Immediately", "Subito")),
         (30, L10n.t("Через 30 с", "After 30 s", "Dopo 30 s")),
         (60, L10n.t("Через 1 мин", "After 1 min", "Dopo 1 min")),
         (300, L10n.t("Через 5 мин", "After 5 min", "Dopo 5 min"))]
    }

    static func autoLockTitle(_ seconds: Int) -> String {
        autoLockChoices().first { $0.0 == seconds }?.1 ?? L10n.t("Через \(seconds) с", "After \(seconds) s", "Dopo \(seconds) s")
    }

    private func link(icon: String, tone: GasTone, _ title: String, _ path: String) -> some View {
        Link(destination: AppConfig.docsURL.appendingPathComponent(path)) {
            SettingRow(icon: icon, tone: tone, title: title, external: true)
        }
    }

    private var initials: String {
        let letters = username.filter { $0.isLetter }.prefix(2)
        return letters.isEmpty ? "G" : letters.uppercased()
    }

    private func setDefaultTimer(_ seconds: UInt32) {
        guard let messenger = try? CoreStore.shared.current() else { return }
        let previous = defaultTimer
        defaultTimer = seconds
        Task {
            if (try? await Background.run { try messenger.setDefaultDisappearingTimer(seconds: seconds) }) == nil {
                defaultTimer = previous
            }
        }
    }

    private func load() async {
        guard let messenger = try? CoreStore.shared.current() else { return }
        let state = try? await Background.run { () -> (String?, FfiProxy) in
            (try messenger.ownUsername(), try messenger.proxy())
        }
        username = state?.0 ?? ""
        currentProxy = state?.1
        updateTorStatus()
        presence = (try? await Background.run { try messenger.presenceSharingEnabled() }) ?? false
        lockOnScreenOff = (try? await Background.run { try messenger.settingBool(key: AppModel.lockOnScreenOffKey, fallback: true) }) ?? true
        lockOnUsb = (try? await Background.run { try messenger.settingBool(key: AppModel.lockOnUsbKey, fallback: false) }) ?? false
        defaultTimer = (try? await Background.run { try messenger.defaultDisappearingTimer() }) ?? 0
        presenceLoaded = true
        premium = (try? await Background.run { try messenger.premiumCached() }) ?? false
    }

    private func passReauth(_ step: ReauthStep, pin: [UInt8]) {
        Task {
            switch await Reauth.verify(pin: pin) {
            case .ok:
                error = nil
                switch step {
                case .disableWipe:
                    PinAttempts.wipeEnabled = false
                    wipeAfterTen = false
                case let .disableDeviceLock(key):
                    setDeviceLock(key, false)
                case .duress:
                    duressMenu = true
                case let .maxProtection(on):
                    setMaxProtection(on, pin: pin)
                case let .autoLock(seconds):
                    autoLock = seconds
                    AppModel.autoLockSeconds = seconds
                case .export:
                    confirmExport = true
                case .delete:
                    confirmDelete = true
                }
            case .wiped:
                model.didWipe()
            case let .refused(text):
                error = text
            }
        }
    }

    /// Перешифровка под ключ «Максимальной защиты» (или обратно). Системный
    /// запрос Face ID / пароля iPhone показывает сам Enclave.
    private func setMaxProtection(_ on: Bool, pin: [UInt8]) {
        let copy = pin
        Task {
            do {
                let done = try await Background.run { try CoreStore.shared.setMaximumProtection(pin: copy, on: on) }
                if done {
                    maxProtection = on
                    error = nil
                    UINotificationFeedbackGenerator().notificationOccurred(.success)
                } else {
                    error = L10n.t("PIN не подошёл", "Wrong PIN", "PIN errato")
                }
            } catch {
                self.error = L10n.t("Не удалось сменить защиту — ничего не изменено", "Could not change the protection — nothing was changed",
                                    "Impossibile cambiare la protezione: nulla è stato modificato")
            }
        }
    }

    /// Шаги ввода: новый PIN (не основной), затем повтор.
    private func duressEntered(_ step: DuressStep, _ pin: [UInt8]) {
        var pin = pin
        switch step {
        case .enter:
            let copy = pin
            pin.wipe()
            Task {
                let isMain = (try? await Background.run { () -> Bool in
                    var key = try CoreStore.shared.deriveKey(pin: copy)
                    defer { key.wipe() }
                    return CoreStore.shared.keyOpensStorage(key)
                }) ?? true
                if isMain {
                    error = L10n.t("PIN под принуждением должен отличаться от основного", "It must differ from your main PIN", "Deve essere diverso dal PIN principale")
                    return
                }
                duressFirst = copy
                try? await Task.sleep(for: .milliseconds(400))
                duressStep = .repeatPin
            }
        case .repeatPin:
            defer { pin.wipe(); duressFirst?.wipe(); duressFirst = nil }
            guard let first = duressFirst, first == pin else {
                error = L10n.t("PIN не совпали", "The PINs did not match", "I PIN non coincidono")
                return
            }
            let copy = pin
            Task {
                if let tag = try? await Background.run({ try CoreStore.shared.duressTag(pin: copy) }), Duress.set(tag: tag) {
                    duressSet = true
                    error = nil
                    UINotificationFeedbackGenerator().notificationOccurred(.success)
                }
            }
        }
    }

    private func setDeviceLock(_ key: String, _ value: Bool) {
        if key == AppModel.lockOnScreenOffKey { lockOnScreenOff = value } else { lockOnUsb = value }
        guard let messenger = try? CoreStore.shared.current() else { return }
        Task { _ = try? await Background.run { try messenger.setSettingBool(key: key, enabled: value) } }
    }

    private func setPresence(_ value: Bool) {
        // Значение из базы при открытии — не действие человека.
        guard presenceLoaded, let messenger = try? CoreStore.shared.current() else { return }
        Task { _ = try? await Background.run { try messenger.setPresenceSharing(enabled: value) } }
    }

    /// 🔐 Face ID включается только ключом, который действительно открыл
    /// базу: PIN спрашивается заново и проверяется.
    ///
    /// 🔐 Эта сверка — тоже ответ на «верен ли PIN», поэтому она идёт
    /// через тот же счётчик, что и вход: задержки, запись попытки до
    /// проверки и стирание после десяти (как `Reauth` на Android). Иначе
    /// открытое приложение было бы способом перебирать PIN без задержек.
    private func enableBiometric(pin: [UInt8]) {
        let wait = PinAttempts.waitRemaining()
        guard wait <= 0 else {
            biometricOn = false
            error = L10n.t("Слишком много неверных PIN. Подождите \(Int(wait.rounded(.up))) с.",
                           "Too many wrong PINs. Wait \(Int(wait.rounded(.up))) s.", "Troppi PIN errati. Attendi \(Int(wait.rounded(.up))) s.")
            return
        }
        guard PinAttempts.beginAttempt() else {
            biometricOn = false
            error = L10n.t("Не удалось сохранить попытку. Попробуйте ещё раз.", "Could not save the attempt. Try again.", "Impossibile salvare il tentativo. Riprova.")
            return
        }
        Task {
            // nil — PIN не сверялся (сбой ключа Enclave и т. п.).
            let verdict = try? await Background.run { () -> Bool in
                var key = try CoreStore.shared.deriveKey(pin: pin)
                defer { key.wipe() }
                guard CoreStore.shared.keyOpensStorage(key) else { return false }
                try Biometric.enable(key: key)
                return true
            }
            switch verdict {
            case true?:
                PinAttempts.reset()
                biometricOn = true
            case false?:
                biometricOn = false
                if PinAttempts.shouldWipe {
                    model.didWipe()
                    return
                }
                error = L10n.t("PIN не подошёл — Face ID не включён", "Wrong PIN — Face ID not enabled", "PIN errato: Face ID non attivato")
            case nil:
                PinAttempts.cancelAttempt()
                biometricOn = false
                error = L10n.t("Не удалось включить Face ID", "Could not enable Face ID", "Impossibile attivare Face ID")
            }
        }
    }

    /// Выгрузка своих данных (GDPR, ст. 20): то, что знает о вас этот
    /// телефон, — в файл, который вы сохраняете сами.
    private func exportData() {
        guard let messenger = try? CoreStore.shared.current() else { return }
        Task {
            guard let json = try? await Background.run({ try messenger.exportData(nowMillis: CoreStore.nowMillis) }) else {
                error = L10n.t("Не удалось выгрузить данные", "Could not export data", "Impossibile esportare i dati")
                return
            }
            exportDocument = BackupDocument(data: Data(json.utf8), name: "gasapp-my-data.json")
            exporting = true
        }
    }

    private var proxyName: String {
        switch currentProxy {
        case .tor?: return L10n.t("Через Tor", "Via Tor", "Tramite Tor")
        case .socks5?: return L10n.t("SOCKS5-прокси", "SOCKS5 proxy", "Proxy SOCKS5")
        case .direct?: return L10n.t("Напрямую", "Direct", "Diretta")
        case nil: return "—"
        }
    }

    private func updateTorStatus() {
        let status = NetworkController.shared.torStatus
        torStatus = status.ready
            ? L10n.t("Tor подключён", "Tor connected", "Tor connesso")
            : L10n.t("Tor подключается… \(status.percent)%", "Tor connecting… \(status.percent)%", "Connessione a Tor… \(status.percent)%")
    }

    private func deleteAccount() {
        guard let messenger = try? CoreStore.shared.current() else { return }
        deleting = true
        error = nil
        // Автоматическая копия на сервере с аккаунтом не связана: сервер не
        // знает, чья она, и сам удалить её не может. Удаляет приложение —
        // ключом, пока он есть, и до аккаунта: нет связи — не тронуто ничего.
        let backupKey = AutoBackup.shared.storedKey
        Task {
            do {
                deletion = try await Background.run {
                    if let backupKey { try messenger.deleteServerBackup(recoveryKey: backupKey) }
                    return try messenger.deleteAccount(nowMillis: CoreStore.nowMillis)
                }
            } catch {
                self.error = L10n.t("Нет связи с сервером — аккаунт не удалён.", "No connection — the account was not deleted.", "Nessuna connessione: l’account non è stato eliminato.")
            }
            deleting = false
        }
    }

    /// 🔐 После удаления на сервере — всё локальное: база, ключ Enclave.
    private func finishDeletion() {
        deletion = nil
        model.didWipe()
    }
}

/// Строка настроек: цветной значок, название, значение справа.
struct SettingRow: View {
    let icon: String
    let tone: GasTone
    let title: String
    var value: String?
    var detail: String?
    var external = false
    /// Значение выбирается меню: золотом и со стрелками, как системный выбор.
    var menu = false

    var body: some View {
        HStack(spacing: 12) {
            SettingIcon(name: icon, tone: tone)
            VStack(alignment: .leading, spacing: 2) {
                Text(title).foregroundStyle(GasAppColor.textPrimary)
                if let detail, !detail.isEmpty {
                    Text(detail).font(GasFont.text(12)).foregroundStyle(GasAppColor.textTertiary)
                }
            }
            // Ширина — сперва названию. Прежде распорка делила строку с ним
            // поровну, и «Mostra quando sono online» или «Linee guida della
            // community» переносились, хотя справа было пусто (запись экрана
            // владельца 2026-12-13).
            .layoutPriority(1)
            Spacer(minLength: 0)
            if let value {
                HStack(spacing: 4) {
                    Text(value).foregroundStyle(menu ? GasAppColor.accent : GasAppColor.textTertiary)
                        .lineLimit(1)
                    if menu {
                        Image(systemName: "chevron.up.chevron.down").font(.system(size: 11, weight: .semibold))
                            .foregroundStyle(GasAppColor.accent)
                    }
                }
                .fixedSize()
            }
            if external {
                Image(systemName: "arrow.up.right").font(.system(size: 12, weight: .semibold))
                    .foregroundStyle(GasAppColor.textTertiary)
            }
        }
        .contentShape(Rectangle())
    }
}

/// Значок строки настроек: символ цветом оттенка на плашке того же цвета
/// (16 %, сверху светлее) с тонкой кромкой — как инициалы на аватаре.
/// Прежде — белый символ на системной заливке (`.red`, `.green`):
/// «Уведомления» были красными, Face ID — зелёным, а эти цвета в GasApp
/// означают «опасно» и «сверено» (DESIGN.md, «The Semantic Colours Rule»).
struct SettingIcon: View {
    let name: String
    let tone: GasTone

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: 9, style: .continuous)
        Image(systemName: name)
            .font(.system(size: 14, weight: .semibold))
            .foregroundStyle(tone.ink)
            .frame(width: 30, height: 30)
            .background(shape.fill(LinearGradient(colors: [tone.ink.opacity(0.24), tone.ink.opacity(0.12)],
                                                  startPoint: .top, endPoint: .bottom)))
            .overlay(shape.strokeBorder(tone.ink.opacity(0.22), lineWidth: 1))
            .accessibilityHidden(true)
    }
}

/// Сроки исчезающих сообщений — одни и те же в настройках и в чате.
enum TimerChoice {
    struct Option: Hashable {
        let seconds: UInt32
        let title: String
    }

    static let all: [Option] = [
        Option(seconds: 0, title: L10n.t("Выключены", "Off", "Disattivati")),
        Option(seconds: 3600, title: L10n.t("Через час", "After 1 hour", "Dopo 1 ora")),
        Option(seconds: 86_400, title: L10n.t("Через сутки", "After 1 day", "Dopo 1 giorno")),
        Option(seconds: 604_800, title: L10n.t("Через неделю", "After 1 week", "Dopo 1 settimana")),
    ]

    static func title(_ seconds: UInt32) -> String {
        all.first { $0.seconds == seconds }?.title
            ?? L10n.t("Через \(short(seconds))", "After \(short(seconds))", "Dopo \(short(seconds))")
    }

    /// Короткая метка для значка: «1 ч», «1 д», «1 нед». Срок, кратный
    /// неделе, — неделями, остальное — крупнейшей целой единицей.
    static func short(_ seconds: UInt32) -> String {
        let week: UInt32 = 604_800, day: UInt32 = 86_400, hour: UInt32 = 3600, minute: UInt32 = 60
        if seconds >= week, seconds % week == 0 {
            let n = seconds / week
            return L10n.t("\(n) нед", "\(n)w", "\(n) sett")
        }
        if seconds >= day { let n = seconds / day; return L10n.t("\(n) д", "\(n)d", "\(n) g") }
        if seconds >= hour { let n = seconds / hour; return L10n.t("\(n) ч", "\(n)h", "\(n) h") }
        if seconds >= minute { let n = seconds / minute; return L10n.t("\(n) мин", "\(n)m", "\(n) min") }
        return L10n.t("\(seconds) с", "\(seconds)s", "\(seconds) s")
    }

    /// Для VoiceOver: «Сообщения исчезают через сутки».
    static func spoken(_ seconds: UInt32) -> String {
        let phrase = Self.title(seconds).lowercased()
        return L10n.t("Сообщения исчезают \(phrase)", "Messages disappear \(phrase)", "I messaggi spariscono \(phrase)")
    }
}

/// Значок исчезающих сообщений: часы и срок. На аватаре в списке чатов
/// (обведён цветом фона, как вырезан из круга) и в шапке чата.
struct TimerBadge: View {
    let seconds: UInt32
    /// Маленький — на аватаре; обычный — в шапке.
    var compact = true

    var body: some View {
        HStack(spacing: compact ? 2 : 3) {
            Image(systemName: "timer")
                .font(.system(size: compact ? 8 : 10, weight: .bold))
                .foregroundStyle(GasAppColor.accent)
            Text(TimerChoice.short(seconds))
                .font(GasFont.text(compact ? 10 : 11, .semibold))
                .foregroundStyle(compact ? GasAppColor.textSecondary : GasAppColor.accent)
                .lineLimit(1)
                .fixedSize()
        }
        .padding(.horizontal, compact ? 5 : 7)
        .padding(.vertical, compact ? 2 : 2.5)
        .background(Capsule().fill(compact ? GasAppColor.bgCard : GasAppColor.accent.opacity(0.14)))
        .overlay {
            if compact { Capsule().strokeBorder(GasAppColor.bgBase, lineWidth: 2).padding(-1) }
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(TimerChoice.spoken(seconds))
    }
}

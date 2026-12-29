// SPDX-License-Identifier: Apache-2.0

import SwiftUI

/// Состояние приложения: регистрация → блокировка → работа.
///
/// 🔐 База открыта только в фазе `.unlocked`. Уход в фон дольше
/// [autoLockAfter] закрывает её ([CoreStore.close]): ключ больше не
/// держится в памяти, и вернуться можно только по PIN.
@MainActor
@Observable
final class AppModel {
    enum Phase: Equatable {
        case onboarding
        case locked
        case unlocked
    }

    private(set) var phase: Phase

    /// Ссылка на контакт, с которой открыли приложение (Universal Link
    /// или `gasapp://contact/…`). Ждёт, пока откроется список чатов: там
    /// человек подтверждает, добавлять ли контакт. До PIN и регистрации
    /// она просто лежит здесь.
    var pendingContactLink: String?

    /// Ссылка на канал, с которой открыли приложение или которую нажали
    /// в переписке. Ждёт экрана каналов: там — вход или заявка.
    var pendingChannelLink: String?
    /// [pendingChannelLink] пришла снаружи (сайт, другое приложение):
    /// вступление в открытый канал — только после вопроса (аудит 2026-11-28).
    var pendingChannelLinkExternal = false

    /// Нажатое в приложении `@имя`: чат с этим человеком — сразу.
    var pendingMention: String?

    /// `@имя`, которого ещё нет в чатах: его ищут через сеть (через Tor —
    /// секунды). Пока ищут — плашка поверх всего (`MainTabs`): прежде
    /// касание ничем не отзывалось, и казалось, что имя не нажимается.
    var mentionOpening: String?

    /// Имя в ссылке не подтвердилось сервером (ключ другой) — предупредить:
    /// контакт мог уже открыться по быстрому пути, без сети.
    var linkWarning: String?

    /// Приложение открыли по ссылке (другое приложение, сайт).
    func openURL(_ url: URL) {
        _ = route(url, external: true)
    }

    /// Ссылка GasApp — в приложение (контакт — к чатам, канал — к
    /// каналам); `false` — чужая, её открывает система.
    ///
    /// 🔐 `external` — ссылку открыло не нажатие в самом приложении:
    /// `@имя` тогда не принимается (иначе любой сайт заставил бы доверять
    /// ключу, который назвал сервер, — без участия человека).
    func route(_ url: URL, external: Bool = false) -> Bool {
        switch AppLink(url) {
        case let .contact(link):
            pendingContactLink = link
            return true
        case let .channel(link):
            pendingChannelLinkExternal = external
            pendingChannelLink = link
            return true
        case let .mention(name):
            guard !external else { return false }
            pendingMention = name
            return true
        case nil:
            return false
        }
    }
    /// Шторка поверх содержимого, пока приложение не активно: снимок для
    /// переключателя приложений не покажет переписку.
    var coverVisible = false

    /// Шторка — и в корне, и в своём окне поверх листов и алертов
    /// ([PrivacyShield], аудит 2026-11-28). Окно поднимается сразу, в
    /// том же такте: снимок для переключателя не ждёт перерисовки SwiftUI.
    private func setCover(_ visible: Bool) {
        coverVisible = visible
        PrivacyShield.shared.setInactive(visible)
    }

    /// Сколько можно пробыть в фоне без повторного PIN.
    var autoLockAfter: TimeInterval { TimeInterval(Self.autoLockSeconds) }

    /// Время до автоблокировки в фоне (настройки): 0 — сразу. По умолчанию
    /// 60 секунд — как `Settings.AUTO_LOCK_DEFAULT` на Android. В Keychain значение хранится со сдвигом на 1, чтобы
    /// «не задано» (0) отличалось от «сразу».
    static var autoLockSeconds: Int {
        get {
            let stored = SecureStore.int("autolock.seconds")
            return stored == 0 ? 60 : stored - 1
        }
        set { SecureStore.set(newValue + 1, for: "autolock.seconds") }
    }
    private var backgroundSince: Date?

    init() {
        phase = CoreStore.shared.hasAccount ? .locked : .onboarding
        // 🔐 Недописанные голосовые прошлых сеансов (аудит 2026-11-28).
        VoiceRecorder.sweepLeftovers()
        MediaFiles.wipe()
        watchDevice()
    }

    /// Ключи настроек запирания по событиям телефона — общие с Android.
    nonisolated static let lockOnScreenOffKey = "lock_on_screen_off"
    nonisolated static let lockOnUsbKey = "lock_on_usb"

    private var deviceObservers: [NSObjectProtocol] = []

    /// 🔐 Телефон заблокирован (экран погас с паролем) или подключён
    /// кабель — запереть **сейчас**: изъятый «только что разблокированным»
    /// телефон не держит ключ базы в памяти. Кабелем подключают и
    /// криминалистические комплексы; у iOS нет способа отличить их от
    /// зарядки, поэтому настройка запирает при любом подключении.
    private func watchDevice() {
        let center = NotificationCenter.default
        deviceObservers.append(center.addObserver(
            forName: UIApplication.protectedDataWillBecomeUnavailableNotification, object: nil, queue: .main
        ) { _ in
            MainActor.assumeIsolated { AppModel.lockIfWanted(Self.lockOnScreenOffKey) }
        })
        UIDevice.current.isBatteryMonitoringEnabled = true
        Self.lastPlugged = Self.plugged(UIDevice.current.batteryState)
        deviceObservers.append(center.addObserver(
            forName: UIDevice.batteryStateDidChangeNotification, object: nil, queue: .main
        ) { _ in
            MainActor.assumeIsolated {
                // Только сам момент подключения кабеля: «заряжается ↔
                // заряжен» у полной батареи — не подключение.
                let plugged = Self.plugged(UIDevice.current.batteryState)
                let connected = plugged && !Self.lastPlugged
                Self.lastPlugged = plugged
                // На iOS по умолчанию выключено: зарядку от компьютера не отличить.
                if connected { AppModel.lockIfWanted(Self.lockOnUsbKey, fallback: false) }
            }
        })
    }

    /// Последний созданный экземпляр — для системных уведомлений.
    nonisolated(unsafe) private static weak var current: AppModel?

    nonisolated(unsafe) private static var lastPlugged = false

    private static func plugged(_ state: UIDevice.BatteryState) -> Bool {
        state == .charging || state == .full
    }

    private static func lockIfWanted(_ key: String, fallback: Bool = true) {
        guard let model = current, model.phase == .unlocked,
              let messenger = try? CoreStore.shared.current() else { return }
        if (try? messenger.settingBool(key: key, fallback: fallback)) ?? fallback {
            model.lock()
        }
    }

    /// После успешного PIN или регистрации.
    func didUnlock() {
        Self.current = self
        phase = .unlocked
        // 🔐 Запрет снимков — по настройке из базы (по умолчанию включён).
        ScreenshotGuard.shared.load()
        // Токен пушей подписывается ключом устройства — он доступен
        // только сейчас, при открытой базе.
        Push.shared.sync()
        Push.shared.send()
        Push.shared.clearDelivered()
        // Отправленное до блокировки могло дойти, пока приложение спало.
        ReachWatcher.shared.kick(after: 3)
        // Расширение уведомлений ходит той же дорогой, что приложение: сменили
        // её в настройках — поручение меняется сразу.
        NetworkController.onRouteChosen = { Task { @MainActor in WakeKeeper.shared.refresh() } }
        WakeKeeper.shared.refresh()
        // Автоматическая копия на сервер — раз в сутки, при входе, когда
        // первые экраны уже прочитаны.
        AutoBackup.shared.reload()
        AutoBackup.shared.runIfDue(afterSeconds: 20)
    }

    /// Регистрация, прерванная на шаге кода: база открыта, имя и почта —
    /// в ней. Экран регистрации продолжит с кода.
    private(set) var resume: FfiPendingRegistration?

    func resumeRegistration(_ pending: FfiPendingRegistration) {
        resume = pending
        phase = .onboarding
    }

    func takeResume() -> FfiPendingRegistration? {
        defer { resume = nil }
        return resume
    }

    /// 🔐 Запереть сейчас.
    func lock() {
        // Приём останавливается вместе с базой: без неё ему нечем работать.
        Inbox.shared.stop()
        ReachWatcher.shared.stop()
        LockedInbox.shared.sessionEnded()
        // 🔐 Расшифрованные вложения и показанные переписки — только до
        // блокировки.
        AttachmentCache.shared.clear()
        ChatCache.shared.clear()
        PhotoStore.shared.clear()
        DataThumbnails.shared.clear()
        AttachmentLoads.shared.clear()
        // 🔐 Видео до отправки: снятое, выбранное и сжатое — файлы.
        MediaFiles.wipe()
        // 🔐 Голосовое: запись стирается, проигрыватель замолкает — запертое
        // приложение не пишет и не играет (аудит 2026-11-28).
        VoiceRecorder.shared.discard()
        VoicePlayer.shared.stop()
        // 🔐 Хранилище своих сайтов мини-приложений (магазин в памяти) и
        // вход Tor для сайтов — только до блокировки (`WebAppStores`).
        WebAppStores.forget()
        Background.detach { closeTorWebPort() }
        CoreStore.shared.close()
        phase = CoreStore.shared.hasAccount ? .locked : .onboarding
    }

    /// 🔐 Всё стёрто (удаление аккаунта, стирание после неверных PIN).
    func didWipe() {
        AttachmentCache.shared.clear()
        ChatCache.shared.clear()
        PhotoStore.shared.clear()
        DataThumbnails.shared.clear()
        AttachmentLoads.shared.clear()
        MediaFiles.wipe()
        VoiceRecorder.shared.discard()
        VoicePlayer.shared.stop()
        Inbox.shared.stop()
        ReachWatcher.shared.stop()
        LockedInbox.shared.sessionEnded()
        WebAppStores.forget()
        Background.detach { closeTorWebPort() }
        CoreStore.shared.wipe()
        WakeKeeper.shared.forget()
        phase = .onboarding
    }

    /// Сколько в фоне, чтобы заготовленные цепочки Tor и соединения моста
    /// считать мёртвыми (`scenePhaseChanged`).
    private static let staleNetworkAfter: TimeInterval = 120

    func scenePhaseChanged(_ scene: ScenePhase) {
        switch scene {
        case .active:
            setCover(false)
            // Сторож мостов Tor: отсчёт «не движется» — с этой секунды.
            NetworkController.shared.setForeground(true)
            // Прогон снова на экране: отсюда и до ухода в фон смерть
            // процесса — это сбой, и следующий запуск её назовёт
            // (`gasapp-ffi/src/health.rs`).
            noteRunActive(true)
            if let since = backgroundSince {
                perfAppEvent(event: .resumed,
                             value: UInt64(max(0, Date().timeIntervalSince(since) * 1000)))
            }
            // Соединения не пережили долгий фон — новые при первом запросе.
            // После короткого (ответить в другом приложении и вернуться)
            // тёплое соединение живо: через Tor новое — это новая встреча
            // с onion-сервисом, секунды ожидания на ровном месте.
            if let since = backgroundSince, Date().timeIntervalSince(since) > 20 {
                PlatformTransport.resetConnections()
            }
            // Встроенному Tor — «снова на экране»: запас прогретых цепочек
            // добирается сразу (на iOS этого не было вовсе — только Android).
            torAppForeground(foreground: true)
            // ⚡ После долгого фона заготовленные цепочки Tor и открытые
            // соединения моста мертвы: iOS усыпляет приложение, его сокеты
            // и NAT оператора забывают за минуты. Прежде первые отправки
            // после входа брали мёртвые и ждали по 4–7 с (замеры «Скорости»
            // 2026-12-05) — теперь запас сбрасывается и строится сразу.
            // Общую цепочку минуту назад построил пуш (`PushWake`) — она
            // остаётся: приём после нажатия на уведомление идёт по ней.
            if let since = backgroundSince, Date().timeIntervalSince(since) > Self.staleNetworkAfter {
                if PushWake.shared.sharedChainFresh {
                    torNetworkChangedKeepShared()
                } else {
                    torNetworkChanged()
                }
            }
            if let since = backgroundSince, Date().timeIntervalSince(since) > autoLockAfter, phase == .unlocked {
                lock()
            }
            // ⚡ Экран входа: соединение с сервером — пока вводится PIN
            // (`NetworkController.prewarmDirectIfChosen`). Уже после сброса
            // соединений выше: прогревается новое, а не мёртвое.
            if phase == .locked {
                NetworkController.prewarmDirectIfChosen()
            }
            if let since = backgroundSince {
                // Порт моста Tor не переживает фон — поднять заново сразу, и
                // на экране PIN тоже (NetworkController, «Почему Tor
                // перезапускается после фона»). ⚡ Прежде — только после
                // разблокировки: человек вводил PIN, а Tor стоял, и первый
                // приём после входа ждал его подключения с нуля.
                NetworkController.shared.didReturnToForeground(afterSeconds: Date().timeIntervalSince(since))
            }
            // ⚡ Пока вводится PIN, пришедшее уже едет: после входа оно
            // разбирается с диска, без сети.
            if phase == .locked { LockedInbox.shared.fetchWhileLocked() }
            if backgroundSince != nil, phase == .unlocked {
                // Вернулся без PIN — пришедшее и так на экране.
                Push.shared.clearDelivered()
                // Сокет уведомлений в фоне умирает — открыть заново сразу.
                NotificationSocket.shared.reconnectNow()
                // Отсюда — замер «сколько ждали новое при входе».
                Inbox.shared.noteReturned()
                Inbox.shared.hurry()
                ReachWatcher.shared.kick()
                ConnectionStatus.shared.start()
                AutoBackup.shared.runIfDue(afterSeconds: 20)
            }
            backgroundSince = nil
            PushWake.shared.awaySince = nil
        case .inactive:
            setCover(true)
        case .background:
            setCover(true)
            NetworkController.shared.setForeground(false)
            // Свёрнутое приложение система вправе снять когда угодно, и
            // это не сбой: прогон закрывается здесь.
            noteRunActive(false)
            // 🔋 В фоне полосе подключения обновляться незачем, как и
            // спрашивать о второй галочке.
            ConnectionStatus.shared.stop()
            ReachWatcher.shared.stop()
            // 🔋 Свёрнутому Tor — малый запас цепочек и ни одного открытого
            // потока (как на Android, `AppVisibility`).
            torAppForeground(foreground: false)
            // Приложение могут смахнуть в любой миг: расширению — свежая
            // дорога.
            WakeKeeper.shared.refresh()
            // Накопленные замеры скорости — в мониторинг, пока сеть ещё есть.
            PerfReports.shared.sendNow()
            backgroundSince = backgroundSince ?? Date()
            PushWake.shared.awaySince = backgroundSince
            // 🔐 Хранилище файлов закрывается сразу при уходе в фон, не
            // дожидаясь таймаута (`onBackground`, как на Android).
            // Не из главного потока: вызов ждёт замок ядра, а его может
            // держать сетевой запрос — уход в фон замирал на секунды.
            if let messenger = try? CoreStore.shared.current() {
                Background.detach { _ = try? messenger.onBackground() }
            }
            VaultFiles.clearOpened()
            scheduleBackgroundLock()
        @unknown default:
            setCover(true)
        }
    }

    /// Приложение на экране или свёрнуто — ядру, для мониторинга.
    /// Не из главного потока: пишет в базу.
    private func noteRunActive(_ active: Bool) {
        guard let messenger = try? CoreStore.shared.current() else { return }
        Background.detach { _ = try? messenger.noteAppActive(active: active) }
    }

    private var backgroundTask: UIBackgroundTaskIdentifier = .invalid

    /// 🔐 Запирает базу через [autoLockAfter] в фоне — не дожидаясь
    /// возвращения. Иначе ключ базы жил бы в памяти приостановленного
    /// приложения сколько угодно, в том числе на заблокированном
    /// телефоне. iOS даёт фоновому заданию около 30 секунд; отбирает
    /// раньше — запираем сразу.
    private func scheduleBackgroundLock() {
        // «Сразу» — без ожидания и без фонового задания.
        if phase == .unlocked && autoLockAfter <= 0 {
            lock()
            return
        }
        guard phase == .unlocked, backgroundTask == .invalid else { return }
        // ⚠️ Обработчик истечения обязан закончить задание ДО возврата.
        // Прежде он лишь планировал запирание (`Task { … }`) и возвращался:
        // iOS (~30 с фона, а автоблокировка по умолчанию — 60 с) считала
        // задание брошенным и завершала приложение — при возврате вместо
        // PIN был холодный запуск, будто приложение упало. Обработчик
        // зовётся в главном потоке — запираем прямо в нём.
        backgroundTask = UIApplication.shared.beginBackgroundTask(withName: "gasapp-autolock") { [weak self] in
            MainActor.assumeIsolated { self?.finishBackgroundLock(force: true) }
        }
        Task { [weak self] in
            try? await Task.sleep(nanoseconds: UInt64((self?.autoLockAfter ?? 30) * 1_000_000_000))
            self?.finishBackgroundLock(force: false)
        }
    }

    private func finishBackgroundLock(force: Bool) {
        let stillAway = backgroundSince != nil
        if stillAway && phase == .unlocked && (force || Date().timeIntervalSince(backgroundSince ?? Date()) >= autoLockAfter - 1) {
            lock()
        }
        if backgroundTask != .invalid {
            UIApplication.shared.endBackgroundTask(backgroundTask)
            backgroundTask = .invalid
        }
    }
}

/// Работа с ядром — не в главном потоке: вызовы ядра блокируют
/// (сеть, Argon2id), и главный поток встал бы вместе с интерфейсом.
///
/// # Почему своя очередь, а не `Task.detached`
///
/// У задач Swift общий пул потоков, и он узкий — по числу ядер
/// процессора. Вызов ядра занимает поток целиком: сетевой — на всё
/// время запроса (через Tor это секунды), а любой следующий ждёт замок
/// ядра, тоже стоя в потоке. Приём очереди, загрузка нескольких фото,
/// предключи, пуш-токен — и пул занят весь. Тогда даже мгновенное
/// чтение из базы для экрана, который человек только что открыл, ждало
/// свободного потока: нажатие отзывалось через секунду-две.
///
/// Очередь GCD заводит потоки по мере надобности: ждущий сеть вызов
/// не задерживает чтение для интерфейса.
enum Background {
    private static let queue = DispatchQueue(label: "eu.gasapp.core", qos: .userInitiated, attributes: .concurrent)

    static func run<T: Sendable>(_ work: @escaping @Sendable () throws -> T) async throws -> T {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<T, Error>) in
            queue.async {
                do {
                    continuation.resume(returning: try work())
                } catch {
                    continuation.resume(throwing: error)
                }
            }
        }
    }

    /// То же, но без ожидания результата: работа, которая никому не
    /// отчитывается (обслуживание, закрытие хранилища файлов).
    static func detach(_ work: @escaping @Sendable () -> Void) {
        queue.async(execute: work)
    }
}

/// Действие, задающее состояние, — правка, реакция, закреп, аватар
/// канала: повтор ничего не удваивает. Ждёт Tor (возврат из фона) и до
/// трёх попыток, через 2 и 6 с. Прежде одна попытка, и сразу после
/// возврата в приложение — «нет связи», хотя через секунды Tor готов.
@MainActor
enum Reach {
    /// `true` — дошло либо уже не нужно. `wanted` — перед каждой
    /// попыткой: человек успел передумать (снял реакцию, закрепил другое)
    /// — старое не отправляется, иначе его повтор, позже по времени,
    /// перебил бы новое.
    static func settle(while wanted: () -> Bool,
                       _ work: @escaping @Sendable () throws -> Void) async -> Bool {
        await NetworkController.shared.awaitRoute(upTo: 30)
        for attempt in 0..<3 {
            if attempt > 0 { try? await Task.sleep(for: .seconds(attempt == 1 ? 2 : 6)) }
            guard wanted() else { return true }
            do {
                try await Background.run(work)
                return true
            } catch {
                if !mayRetry(error) { return false }
            }
        }
        return false
    }

    /// Отказ, который повтор может исправить: не ключ собеседника, не
    /// запрет оператора, не чужой канал и не неверный ввод.
    nonisolated static func mayRetry(_ error: Error) -> Bool {
        switch error as? FfiError {
        case .IdentityChanged, .PeerUnconfirmed, .AccountRestricted, .PremiumRequired, .InvalidArgument:
            return false
        default:
            return true
        }
    }
}

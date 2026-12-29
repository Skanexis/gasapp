// SPDX-License-Identifier: Apache-2.0

import Darwin
import Foundation
import Network

/// Применяет выбранный режим сети: напрямую, SOCKS или встроенный Tor
/// (аналог `NetworkProxy` + `EmbeddedTor` на Android).
///
/// 🔐 Пока Tor не готов, маршрут закрыт ([NetworkRoute.closed]): запросы
/// не уходят вовсе, а не уходят напрямую.
///
/// # Почему Tor перезапускается после фона
///
/// Пока приложение приостановлено, iOS забирает у него сокеты, в том
/// числе слушающий порт моста Tor на 127.0.0.1. Arti при этом продолжает
/// говорить «готов», а запросы через порт не проходят: в настройках
/// «Tor подключён», на главной — «Нет связи», и так до перезапуска
/// приложения (снимки с iPhone, 2026-11-12). Поэтому после фона Tor
/// поднимается заново — с кэшем каталога это секунды — и маршрут
/// открывается, когда он снова готов. Сбои подряд при «готовом» Tor
/// лечатся так же ([requestFailed]).
final class NetworkController: @unchecked Sendable {
    static let shared = NetworkController()

    private let lock = NSLock()
    /// Режим, который применён сейчас; nil — ещё не применялся.
    private var mode: FfiProxy?
    private var bridges: [String] = []
    /// Ожидание готовности Tor: одно на запуск, прежнее отменяется.
    private var waiter: Task<Void, Never>?
    private var failuresInRow = 0
    /// Последнее известное состояние Tor. Экраны читают его, а не ядро:
    /// `embeddedTorStatus()` ждёт ту же блокировку, что держит запуск Tor
    /// (секунды), и вызов с главного потока замораживал интерфейс.
    private var cached = NetworkController.stopped
    /// Начало текущей попытки подключения — отсчёт «долго не готов».
    private var attemptStarted = Date()
    /// Когда подключение последний раз продвинулось (процент вырос или
    /// Tor был готов). Блокировка — это «не движется», а не «долго»:
    /// через мосты подключение законно идёт минуту и дольше.
    private var lastProgressAt = Date()
    private var lastPercent: UInt8 = 0
    /// Когда Tor последний раз был готов: короткая потеря готовности
    /// после долгой работы — не блокировка, Tor восстанавливается сам.
    private var lastReadyAt = Date.distantPast
    /// Когда этот процесс последний раз запустил Tor заново: по нему «ещё
    /// подключается» отличается от «мёртв» (`Restart.ifDead`).
    private var torStartedAt = Date.distantPast
    /// Столько после запуска Tor подключается законно: возврат на экран и
    /// разблокировка его не перезапускают. Дольше и всё не готов —
    /// перезапуск, как прежде; застрявший раньше ловит сторож мостов.
    private static let connectingGrace: TimeInterval = 120
    /// Когда последний раз спрашивали мосты у Tor Project.
    private var lastFreshAttempt = Date.distantPast
    /// Идёт запрос свежих мостов — экранам: «Ищем рабочий мост».
    private var searching = false
    /// Сторож подключения: при признаках блокировки — мосты сами.
    private var watcher: Task<Void, Never>?
    /// Есть ли у телефона сеть (NWPathMonitor) и на экране ли приложение.
    /// Без сети и в фоне Tor «не движется» по причинам, к блокировке
    /// отношения не имеющим, — сторож это блокировкой не считает.
    private var online = true
    private var foreground = true
    /// Когда начались сбои подряд при «готовом» Tor; `nil` — сбоев нет.
    private var failingSince: Date?
    /// Последний перезапуск Tor из-за молчания сервера: не чаще
    /// `Auto.restartGap` — иначе плохая сеть гоняла бы его по кругу.
    private var lastHealRestart = Date.distantPast
    /// Последний сбой: сбой много позже прошлого — новый счёт
    /// (`Auto.failureGap`).
    private var lastFailureAt = Date.distantPast
    /// Перезапусков из-за молчания подряд без удачного запроса между ними:
    /// каждый следующий — вдвое позже.
    private var healStreak = 0

    private static let stopped = FfiTorStatus(
        running: false, ready: false, percent: 0, stalled: false, port: 0, isolatedPort: 0,
        bridges: false, socksUsername: "", socksPassword: "", frontHost: "", frontPort: 0
    )

    private init() {
        startPathMonitor()
    }

    // MARK: - Смена сети

    /// Сеть устройства: Wi-Fi ↔ мобильная, новая точка, пропала и вернулась.
    private let pathMonitor = NWPathMonitor()
    /// Очередь монитора (последовательная): на ней и только на ней —
    /// `lastPath`, `pathWasDown`.
    private let pathQueue = DispatchQueue(label: "gasapp.network.path")
    private var lastPath: String?
    private var pathWasDown = false

    /// Соединения прежней сети мертвы, но узнавали об этом поздно: сокет —
    /// по пингу (до 35 с), запросы — по таймауту, а встроенный Tor держал
    /// «готовыми» цепочки и потоки через прежнюю сеть. Теперь сразу: Tor
    /// строит заново, общие соединения сбрасываются, сокет переоткрывается
    /// и пропущенное забирается. Первое «сеть есть» — не смена.
    private func startPathMonitor() {
        pathMonitor.pathUpdateHandler = { [weak self] path in self?.pathChanged(path) }
        pathMonitor.start(queue: pathQueue)
    }

    /// ⚡ Сверить сеть ещё раз — пока приложение на экране, раз в несколько
    /// секунд (`ConnectionStatus`). Монитор системы не считает сменой новый
    /// адрес той же сотовой сети (смена вышки, скачок 4G↔5G): интерфейс тот
    /// же, а соединения прежнего адреса мертвы. Без сети: только чтение
    /// адресов устройства.
    func recheckPath() {
        pathQueue.async { [weak self] in
            guard let self, self.lastPath != nil else { return }
            let path = self.pathMonitor.currentPath
            guard path.status == .satisfied, Self.signature(of: path) != self.lastPath else { return }
            self.pathChanged(path)
        }
    }

    /// Подпись сети: интерфейсы и адреса основного из них (первый —
    /// тот, которым идёт трафик). Адрес сменился — сеть та же по
    /// названию, но другая на деле. Адреса запасного интерфейса (сотовая
    /// при Wi-Fi) не в счёт: их смена соединений не рвёт.
    private static func signature(of path: NWPath) -> String {
        let interfaces = path.availableInterfaces
        return interfaces.map { "\($0.type)-\($0.name)" }.joined(separator: ",")
            + "|" + addressSignature(of: Set(interfaces.prefix(1).map(\.name)))
    }

    /// Адреса интерфейсов: IPv4 целиком, IPv6 — префиксом /64 (временные
    /// адреса IPv6 меняются по расписанию внутри той же сети — это не
    /// смена), без локальных fe80::.
    private static func addressSignature(of names: Set<String>) -> String {
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0 else { return "" }
        defer { freeifaddrs(head) }
        var parts = Set<String>()
        var cursor = head
        while let entry = cursor {
            cursor = entry.pointee.ifa_next
            guard let address = entry.pointee.ifa_addr else { continue }
            let name = String(cString: entry.pointee.ifa_name)
            guard names.contains(name) else { continue }
            switch Int32(address.pointee.sa_family) {
            case AF_INET:
                let bytes = address.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { pointer in
                    withUnsafeBytes(of: pointer.pointee.sin_addr) { Array($0) }
                }
                parts.insert(name + "=" + bytes.map { String($0) }.joined(separator: "."))
            case AF_INET6:
                let bytes = address.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { pointer in
                    withUnsafeBytes(of: pointer.pointee.sin6_addr) { Array($0) }
                }
                guard bytes.count == 16, !(bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80) else { continue }
                parts.insert(name + "=" + bytes.prefix(8).map { String(format: "%02x", $0) }.joined())
            default:
                continue
            }
        }
        return parts.sorted().joined(separator: ",")
    }

    private func pathChanged(_ path: NWPath) {
        guard path.status == .satisfied else {
            pathWasDown = true
            lock.withLock { online = false }
            // 🔋 Сети нет вовсе — приём и очередь не стучатся в пустоту:
            // вернувшаяся сеть разбудит их сама (ниже).
            Task { @MainActor in Inbox.shared.setDeviceOnline(false) }
            return
        }
        lock.withLock {
            // Сеть вернулась — отсчёт «Tor не движется» заново: пока её не
            // было, стоять он и должен был.
            if !online { lastProgressAt = Date() }
            online = true
        }
        Task { @MainActor in Inbox.shared.setDeviceOnline(true) }
        let signature = Self.signature(of: path)
        let previous = lastPath
        let returned = pathWasDown
        lastPath = signature
        pathWasDown = false
        guard previous != nil, previous != signature || returned else { return }
        torNetworkChanged()
        PlatformTransport.resetConnections()
        Task { @MainActor in
            NotificationSocket.shared.reconnectNow()
            Inbox.shared.hurry()
            // Неотправленное — сразу по новой сети, а не к повтору очереди.
            Outbox.shared.kick()
        }
    }

    /// Как поднимать Tor заново.
    enum Restart {
        /// Не трогать работающий: только запустить, если не запущен.
        case no
        /// Перезапустить, лишь если Tor мёртв: порт моста не отвечает
        /// (`portAlive`) либо Tor давно запущен и всё не готов.
        /// ⚡ После фона порт обычно жив — тогда Tor не строит цепочки
        /// заново, и связь есть сразу, а не через секунды. Запущенный
        /// недавно и ещё подключающийся — тоже не трогать (`connectingGrace`).
        case ifDead
        /// Перезапустить в любом случае: порт отвечает, а запросы — нет.
        case force
    }

    /// Применяет режим из базы. `nil` (база не читается) — Tor: отказ
    /// в безопасную сторону, как умолчание ядра.
    func apply(proxy: FfiProxy?, bridges: [String]?) {
        lock.lock()
        let chosen = proxy ?? .tor
        mode = chosen
        // Запомнить для прогрева до PIN (`prewarmIfChosen`).
        if case .tor = chosen {
            _ = SecureStore.set(1, for: Self.prewarmKey, access: .afterFirstUnlock)
        } else {
            _ = SecureStore.set(0, for: Self.prewarmKey, access: .afterFirstUnlock)
        }
        // И для прямого соединения (`prewarmDirectIfChosen`). 🔐 Отдельный
        // ключ: «не Tor» — это и свой прокси, мимо которого идти нельзя.
        if case .direct = chosen {
            _ = SecureStore.set(1, for: Self.prewarmDirectKey, access: .afterFirstUnlock)
        } else {
            _ = SecureStore.set(0, for: Self.prewarmDirectKey, access: .afterFirstUnlock)
        }
        self.bridges = Self.clean(bridges)
        failuresInRow = 0

        var stopTor = false
        switch chosen {
        case .direct:
            waiter?.cancel(); waiter = nil
            stopTor = true
            NetworkRoute.current = .direct
        case let .socks5(host, port):
            waiter?.cancel(); waiter = nil
            stopTor = true
            NetworkRoute.current = .socks(host: host, port: port)
        case .tor:
            // ⚡ Tor готов и маршрут через него уже открыт — на экране PIN
            // (`openRouteBeforePin`) или до блокировки: он и остаётся, и
            // первый приём не ждёт проверки ниже. Мёртвый порт она закроет.
            if !(cached.ready && isTorRoute) { NetworkRoute.current = .closed }
            // Заново, если Tor уже работал: после блокировки база
            // открывается снова, а порт моста мог умереть в фоне.
            startTorLocked(restart: cached.running ? .ifDead : .no)
        }
        lock.unlock()

        // Остановка Tor — уже без замка: она ждёт ядро, а этот же замок
        // каждую секунду берёт главный поток (полоса подключения читает
        // `torStatus`) — интерфейс замирал на всё время остановки.
        // Маршрут к этому моменту уже переключён.
        if stopTor { stopEmbeddedTor() }
        // Мост прямого подключения — тоже без замка (запуск ядра, проверка порта).
        if case .direct = chosen { Self.ensureDirectFront() } else { Self.endDirectFront() }
        Self.onRouteChosen?()
    }

    /// Запускает мост прямого подключения (`DirectFront` ядра): анонимные
    /// запросы напрямую — по TLS, открытому заранее, на круг вместо трёх.
    /// Без пинов (отладочная сборка) — не запускается, запросы ведёт
    /// платформа. Уже запущен и порт отвечает — тот же.
    static func ensureDirectFront() {
        if let running = NetworkRoute.directFront {
            if portAlive(running.port) { return }
            // iOS забрала слушающий сокет в фоне — заново.
            NetworkRoute.directFront = nil
            stopDirectFront()
        }
        guard let server = AppConfig.serverURL, server.scheme == "https", let host = server.host else { return }
        let pins = bridgePins
        guard pins.pins.count >= 2 else { return }
        let settings = FfiDirectFrontSettings(
            serverHost: host,
            serverPort: UInt16(server.port ?? 443),
            pins: pins.pins,
            pinsExpireMillis: pins.expireMillis
        )
        guard let started = try? startDirectFront(settings: settings),
              let front = URL(string: "http://\(started.frontHost):\(started.frontPort)")
        else { return }
        NetworkRoute.directFront = .init(port: started.port, username: started.socksUsername,
                                         password: started.socksPassword, front: front)
    }

    /// Останавливает мост прямого подключения (выбран Tor или свой прокси).
    static func endDirectFront() {
        NetworkRoute.directFront = nil
        stopDirectFront()
    }

    /// Состояние встроенного Tor (для экрана сети и регистрации) — без
    /// ожидания: последнее, что узнал фоновый опрос.
    var torStatus: FfiTorStatus {
        lock.lock(); defer { lock.unlock() }
        return cached
    }

    private func refresh() -> FfiTorStatus {
        let status = embeddedTorStatus()
        lock.lock(); cached = status; lock.unlock()
        return status
    }

    /// Применённый режим сети; nil — база ещё не открыта.
    var currentMode: FfiProxy? {
        lock.lock(); defer { lock.unlock() }
        return mode
    }

    /// Мосты, с которыми работает Tor (пусто — без мостов).
    var bridgesInUse: [String] {
        lock.lock(); defer { lock.unlock() }
        return effectiveBridgesLocked()
    }

    /// Режим или мосты сменились (`WakeKeeper`): расширение уведомлений ходит
    /// той же дорогой, что приложение. Замыкание, а не вызов: слой сети
    /// собирается и без приложения.
    nonisolated(unsafe) static var onRouteChosen: (@Sendable () -> Void)?

    /// Выбран Tor, а маршрут ещё закрыт — подключается.
    var isConnectingTor: Bool {
        lock.lock(); defer { lock.unlock() }
        guard case .tor = mode ?? .direct else { return false }
        return NetworkRoute.current == .closed
    }

    /// Дождаться, пока Tor подключится, — не дольше `seconds`.
    ///
    /// Пока маршрут закрыт, запрос отвергается сразу, без сети: фото или
    /// «удалить у всех», нажатые в секунды подключения после возврата из
    /// фона, падали «нет связи» и не повторялись. Действие человека ждёт
    /// Tor здесь — с кольцом загрузки, а не с крестом.
    func awaitRoute(upTo seconds: TimeInterval) async {
        let deadline = Date().addingTimeInterval(seconds)
        while isConnectingTor, Date() < deadline, !Task.isCancelled {
            try? await Task.sleep(nanoseconds: 250_000_000)
        }
    }

    /// Приложение на экране (`true`) или ушло в фон (`AppModel`).
    ///
    /// 🔴 Приостановленное приложение не движет Tor, а часы идут: прежде
    /// сторож, проснувшись после фона, видел «не готов и не движется уже
    /// минуту» и переводил Tor на мосты — навсегда, хотя сеть Tor не
    /// блокирует (запись экрана из Италии 2026-12-16: «Tor tramite bridge»,
    /// «Nessuna connessione»). Вернулось на экран — отсчёт заново.
    func setForeground(_ value: Bool) {
        lock.withLock {
            if value, !foreground { lastProgressAt = Date() }
            foreground = value
        }
    }

    /// Приложение снова на экране после `seconds` в фоне — и на экране PIN
    /// тоже (`AppModel.scenePhaseChanged`): пока человек вводит PIN, мост
    /// уже поднимается, если не пережил фон, и разблокировка его не ждёт.
    func didReturnToForeground(afterSeconds seconds: TimeInterval) {
        lock.lock()
        // Напрямую — мост прямого подключения: слушающий сокет iOS могла
        // забрать в фоне; мёртвый порт — запустить заново (без замка).
        if case .direct? = mode {
            lock.unlock()
            Self.ensureDirectFront()
            return
        }
        defer { lock.unlock() }
        let viaTor: Bool
        switch mode {
        case .tor?:
            viaTor = true
        case nil:
            // До первой разблокировки режим из базы ещё не прочитан: Tor —
            // если в прошлый раз выбран он, как прогрев при открытии
            // (`prewarmIfChosen`).
            viaTor = SecureStore.int(Self.prewarmKey) == 1
        default:
            viaTor = false
        }
        guard viaTor, seconds >= 3 else { return }
        // Маршрут не закрываем заранее: если порт жив, он и остаётся
        // открытым, и первый запрос уходит без ожидания.
        startTorLocked(restart: .ifDead)
    }

    /// ⚡ Маршрут до PIN — забрать конверты запертому приложению
    /// (`LockedInbox`). Режим из базы ещё не прочитан: берётся тот, что был
    /// в прошлый раз (Keychain, `apply`). ⚠️ Звать не с главного потока.
    ///
    /// 🔐 Свой прокси здесь не известен — тогда маршрута нет, и ничего не
    /// уходит: мимо выбранного прокси приложение не ходит. То же, если
    /// прошлого раза не было.
    func openRouteBeforePin() {
        lock.lock()
        if mode == nil {
            if SecureStore.int(Self.prewarmKey) == 1 {
                mode = .tor
            } else if SecureStore.int(Self.prewarmDirectKey) == 1 {
                mode = .direct
                NetworkRoute.current = .direct
            }
        }
        lock.unlock()
        // Tor: поднять, если не поднят, и открыть маршрут, когда готов.
        ensureRoute()
    }

    /// Файлы Tor открыты и запертому телефону ([`openTorFiles`]).
    private static let torFilesKey = "tor.files.afterFirstUnlock"

    /// Каталог Tor — читаемым после первой разблокировки телефона с
    /// загрузки, а не только пока он разблокирован. Новые файлы берут класс
    /// защиты у каталога, лежащим он меняется здесь, один раз.
    ///
    /// ⚡ Почти каждый пуш приходит на запертый телефон, а с прежней защитой
    /// запустить Tor на нём было нельзя: выгруженное iOS приложение не могло
    /// забрать сообщение, пока телефон не разблокируют.
    ///
    /// 🔐 Что это открывает тому, у кого запертый телефон: каталог сети Tor
    /// (он общий для всех) и выбранные сторожевые узлы — то, что и так видит
    /// провайдер. Ни переписки, ни ключей аккаунта, ни адресов там нет; база
    /// остаётся под полной защитой.
    private static func openTorFiles(_ base: URL) {
        guard SecureStore.int(torFilesKey) != 1 else { return }
        let files = FileManager.default
        let level: [FileAttributeKey: Any] = [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication]
        var done = (try? files.setAttributes(level, ofItemAtPath: base.path)) != nil
        let inside = files.enumerator(at: base, includingPropertiesForKeys: nil)
        while let file = inside?.nextObject() as? URL {
            // Временный файл Arti мог уже исчезнуть — это не сбой.
            if (try? files.setAttributes(level, ofItemAtPath: file.path)) == nil,
               files.fileExists(atPath: file.path) { done = false }
        }
        if done { SecureStore.set(1, for: torFilesKey, access: .afterFirstUnlock) }
    }

    /// Пуш разбудил свёрнутое приложение (`PushWake`): поднять Tor, если
    /// выбран он. `true` — Tor работает (или поднимается), можно строить
    /// цепочку. ⚠️ Звать не с главного потока: спрашивает ядро.
    ///
    /// Телефон заперт (`protectedData == false`): файлы Tor открыты и тогда
    /// ([`openTorFiles`]) — если их уже перевели. Нет — годится только Tor,
    /// живой в памяти: ему открываются порты.
    func wakeForPush(protectedData: Bool) -> Bool {
        lock.lock()
        let viaTor: Bool
        switch mode {
        case .tor?:
            viaTor = true
        case nil:
            viaTor = SecureStore.int(Self.prewarmKey) == 1
        default:
            viaTor = false
        }
        guard viaTor else {
            lock.unlock()
            return false
        }
        if protectedData || SecureStore.int(Self.torFilesKey) == 1 {
            defer { lock.unlock() }
            startTorLocked(restart: .ifDead)
            return true
        }
        lock.unlock()
        let status = embeddedTorStatus()
        guard status.running else { return false }
        if !Self.portAlive(status.port) {
            _ = reopenTorPorts()
        }
        return true
    }

    /// Перед каждым приёмом: открыть маршрут, если Tor готов, а ожидание
    /// уже закончилось, и поднять Tor, если он упал.
    /// ⚠️ Звать не с главного потока: спрашивает ядро (см. `cached`).
    func ensureRoute() {
        lock.lock()
        let wantsTor: Bool = { if case .tor = mode ?? .direct { return true }; return false }()
        lock.unlock()
        guard wantsTor else { return }
        let status = refresh()
        lock.lock(); defer { lock.unlock() }
        guard case .tor = mode ?? .direct else { return }
        if !status.running {
            NetworkRoute.current = .closed
            startTorLocked(restart: .no)
        } else if status.ready, NetworkRoute.current == .closed {
            routeThroughTor(status)
        } else if !status.ready, isTorRoute {
            // Tor перестал быть готов — закрыть, а не слать мимо.
            NetworkRoute.current = .closed
            startWaiterLocked()
        }
    }

    /// Запрос удался.
    func requestSucceeded() {
        lock.lock(); failuresInRow = 0; failingSince = nil; healStreak = 0; lock.unlock()
    }

    /// Запрос не прошёл. Через Tor это обычное дело: цепочка до
    /// onion-сервиса рвётся, и Tor сам строит новую за секунды. Поэтому
    /// не после первых сбоев, а когда сервер молчит долго: порт моста
    /// мёртв (iOS забрала сокет у приостановленного приложения), сбоев
    /// подряд очень много или ни один запрос не прошёл `Auto.silentRestart`.
    ///
    /// 🔴 Прежде при живом порту ждали двенадцати сбоев подряд, а каждый
    /// приём через мёртвый мост ждёт своего таймаута: «Нет связи» висела
    /// минутами, хотя перезапуск Tor (с кэшем каталога — секунды) лечил
    /// сразу — на записи экрана 2026-12-16 после него всё ушло за 5 с.
    /// Без сети у телефона перезапуск ничего не даст — и не считается.
    func requestFailed() {
        lock.lock(); defer { lock.unlock() }
        guard case .tor = mode ?? .direct, online else { return }
        let now = Date()
        // Сбой много позже прошлого — не продолжение того же молчания: между
        // ними был фон, сон телефона или тишина без запросов. 🔴 Прежде один
        // сбой до фона и один после возвращения через час давали «сервер
        // молчит час» — и Tor перезапускался ровно тогда, когда сам
        // перестраивал цепочки.
        if now.timeIntervalSince(lastFailureAt) > Auto.failureGap {
            failuresInRow = 0
            failingSince = nil
        }
        lastFailureAt = now
        failuresInRow += 1
        let since = failingSince ?? now
        failingSince = since
        guard failuresInRow >= 2, cached.ready else { return }
        if !NetworkController.portAlive(cached.port) {
            restartForHealLocked(at: now)
            return
        }
        // Перезапуск не помог (сбои идут и после него) — следующий вдвое
        // позже, до 8 минут: недоступен, бывает, сервер, а не Tor
        // (обновление, перегрузка), и перезапуск раз в минуту у каждого
        // только мешал бы ему подняться.
        let gap = Auto.restartGap * Double(1 << min(healStreak, 3))
        guard now.timeIntervalSince(lastHealRestart) >= gap,
              now.timeIntervalSince(since) >= Auto.silentRestart
                || failuresInRow >= Auto.hopelessFailures else { return }
        healStreak += 1
        restartForHealLocked(at: now)
    }

    /// «Повторить» на полосе «Нет связи»: человек видит, что связи нет, —
    /// Tor заново сразу, не дожидаясь счёта сбоев. Прежде кнопка лишь
    /// спрашивала сервер ещё раз тем же мёртвым путём, и полоса не уходила,
    /// сколько ни нажимай (запись экрана 2026-12-16). Напрямую и через свой
    /// прокси — свежие соединения.
    func healNow() {
        let viaTor: Bool = lock.withLock {
            guard case .tor = mode ?? .direct else { return false }
            // Tor и так подключается — перезапуск только отбросил бы ход.
            let now = Date()
            if cached.ready, NetworkRoute.current != .closed,
               now.timeIntervalSince(lastHealRestart) >= Auto.healGap {
                restartForHealLocked(at: now)
            }
            return true
        }
        if !viaTor { PlatformTransport.resetConnections() }
    }

    /// Перезапуск Tor из-за молчания сервера. Сторож мостов его
    /// блокировкой не сочтёт: Tor только что был готов (`Auto.recover`).
    private func restartForHealLocked(at now: Date) {
        failuresInRow = 0
        failingSince = nil
        lastHealRestart = now
        lastReadyAt = now
        NetworkRoute.current = .closed
        startTorLocked(restart: .force)
    }

    /// Ключ: в прошлый раз выбран Tor — запускать его до PIN.
    private static let prewarmKey = "tor.prewarm"

    /// Ключ: в прошлый раз выбрано «напрямую» — открыть соединение до PIN.
    private static let prewarmDirectKey = "direct.prewarm"

    /// ⚡ Соединение с сервером — сразу при открытии и возврате на экран
    /// входа, до PIN, если в прошлый раз выбрано «напрямую»
    /// (`PlatformTransport.prewarmDirect`). Пока человек вводит PIN, TCP и
    /// TLS уже готовы. Выдаёт это лишь то, что приложение открыто, — сервер
    /// узнал бы это первым же запросом после входа.
    static func prewarmDirectIfChosen() {
        guard SecureStore.int(prewarmDirectKey) == 1, let server = AppConfig.serverURL else { return }
        PlatformTransport.prewarmDirect(server: server, pins: AppConfig.pins)
    }

    /// ⚡ Прогрев Tor при открытии приложения, ещё до PIN — как на Android
    /// (`EmbeddedTor.prewarmIfChosen`): пока человек вводит PIN и считается
    /// Argon2, Tor уже подключается, и первый запрос после входа не ждёт
    /// цепочек. Только если в прошлый раз выбран Tor; мосты — из Keychain
    /// (свежие от moat), база до PIN не читается. Выдаёт это лишь одно — что
    /// приложение ходит через Tor; каталог состояния Tor выдаёт то же.
    func prewarmIfChosen() {
        guard SecureStore.int(Self.prewarmKey) == 1 else { return }
        lock.lock(); defer { lock.unlock() }
        guard mode == nil, !cached.running else { return }
        startTorLocked(restart: .no)
    }

    /// Ждёт готовности Tor не дольше `timeout` секунд.
    func awaitTor(timeout: TimeInterval, progress: @escaping @Sendable (FfiTorStatus) -> Void) async -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline, !Task.isCancelled {
            let status = refresh()
            progress(status)
            if status.ready {
                lock.withLock { routeThroughTor(status) }
                return true
            }
            // ⚡ Опрос часто: готовность замечается почти сразу, а не через
            // полсекунды (вызов — чтение состояния, дешёвый).
            try? await Task.sleep(nanoseconds: 150_000_000)
        }
        return false
    }

    // MARK: - Внутреннее (под `lock`)

    /// Пины для TLS моста — те же, что проверяет платформа (`AppConfig.pins`).
    private static var bridgePins: (pins: [String], expireMillis: Int64?) {
        #if DEBUG
        return ([], nil)
        #else
        let set = AppConfig.pins
        return (Array(set.pins).sorted(),
                set.expiration.map { Int64($0.timeIntervalSince1970 * 1000) })
        #endif
    }

    private func startTorLocked(restart: Restart) {
        guard let server = AppConfig.serverURL, let host = server.host else { return }

        let base = CoreStore.shared.dataDirectory.appendingPathComponent("tor", isDirectory: true)
        let state = base.appendingPathComponent("state", isDirectory: true)
        let cache = base.appendingPathComponent("cache", isDirectory: true)
        try? FileManager.default.createDirectory(at: state, withIntermediateDirectories: true)
        try? FileManager.default.createDirectory(at: cache, withIntermediateDirectories: true)
        Self.openTorFiles(base)

        let settings = FfiTorSettings(
            stateDir: state.path,
            cacheDir: cache.path,
            trustedPrefix: base.path,
            serverHost: host,
            serverPort: UInt16(server.port ?? 443),
            bridges: effectiveBridgesLocked(),
            serverOnion: AppConfig.serverOnion,
            siteOnions: AppConfig.siteOnions,
            // TLS до сервера с теми же пинами ведёт мост и открывает его
            // заранее: отправка через Tor — круг вместо двух. Отладочная
            // сборка ходит к серверу с локальным CA, которого у моста нет.
            pins: Self.bridgePins.pins,
            pinsExpireMillis: Self.bridgePins.expireMillis
        )
        attemptStarted = Date()
        lastProgressAt = Date()
        lastPercent = 0
        startWatcherLocked()

        waiter?.cancel()
        waiter = Task.detached(priority: .userInitiated) { [weak self] in
            // С теми же мостами ядро не перезапускает Tor, а отдаёт
            // работающий; заново — только когда он и правда мёртв.
            var fresh = true
            switch restart {
            case .no:
                // Уже работает — ядро отдаст его же: это не новый запуск.
                fresh = !embeddedTorStatus().running
            case .ifDead:
                let status = embeddedTorStatus()
                // ⚡ Порт моста не пережил фон (iOS забирает слушающие
                // сокеты приостановленного приложения), а сам Tor в памяти
                // жив: каталог, охранные узлы, цепочки. Прежде за мёртвый
                // порт Tor перезапускался целиком, и каждый вход после фона
                // ждал загрузки каталога и всех цепочек с нуля. Теперь —
                // только порты, на тех же номерах (`reopenTorPorts`).
                let portDied = status.running && !NetworkController.portAlive(status.port)
                let alive = status.running
                    && (!portDied || (reopenTorPorts() && NetworkController.portAlive(status.port)))
                if alive {
                    if status.ready {
                        // Жив — только открыть маршрут (если закрыт) и прогреть.
                        _ = await self?.awaitTor(timeout: 5) { _ in }
                        // 🔴 Маршрут всё это время считался открытым, и первые
                        // запросы после возврата уже получили отказ от мёртвого
                        // порта. Порт ожил за доли секунды, а приём повторялся
                        // по своей паузе — через четыре.
                        if portDied { NetworkController.wakeRequests() }
                        return
                    }
                    // ⚡ Ещё подключается после недавнего запуска: прогрев на
                    // экране PIN (`prewarmIfChosen`, `didReturnToForeground`).
                    // 🔴 Прежде такой Tor останавливали и запускали заново:
                    // за секунды ввода PIN он не успевал стать готовым, и
                    // разблокировка выбрасывала прогрев почти всегда — первый
                    // приём ждал подключения с нуля.
                    if self?.startedRecently() == true {
                        self?.closeTorRoute()
                        _ = await self?.awaitTor(timeout: 365 * 24 * 3600) { _ in }
                        return
                    }
                }
                // Мёртв — закрыть маршрут, пока поднимается новый: иначе
                // запросы шли бы в пустой порт.
                NetworkRoute.current = .closed
                stopEmbeddedTor()
            case .force:
                stopEmbeddedTor()
            }
            if fresh { self?.noteTorStarted() }
            _ = try? startEmbeddedTor(settings: settings)
            _ = self?.refresh()
            // Без предела по времени: с мостами подключение бывает долгим,
            // а прежний предел в 10 минут оставлял маршрут закрытым навсегда.
            _ = await self?.awaitTor(timeout: 365 * 24 * 3600) { _ in }
        }
    }

    private func startWaiterLocked() {
        waiter?.cancel()
        waiter = Task.detached(priority: .userInitiated) { [weak self] in
            _ = await self?.awaitTor(timeout: 365 * 24 * 3600) { _ in }
        }
    }

    /// Tor запущен заново — отсюда отсчёт `connectingGrace`.
    private func noteTorStarted() {
        lock.withLock { torStartedAt = Date() }
    }

    /// Tor запущен недавно — ещё законно подключается.
    private func startedRecently() -> Bool {
        lock.withLock { Date().timeIntervalSince(torStartedAt) < Self.connectingGrace }
    }

    /// Tor не готов: запросы ждут его (`awaitRoute`), а не уходят в мост,
    /// который их не довезёт. Маршрут другого режима не трогается.
    private func closeTorRoute() {
        lock.withLock {
            if isTorRoute { NetworkRoute.current = .closed }
        }
    }

    /// Отвечает ли мост Tor на 127.0.0.1 — локальная проверка за доли
    /// секунды. iOS может забрать слушающий сокет у приостановленного
    /// приложения; тогда — перезапуск.
    static func portAlive(_ port: UInt16) -> Bool {
        guard port > 0 else { return false }
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return false }
        defer { close(fd) }
        let flags = fcntl(fd, F_GETFL, 0)
        _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)

        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = port.bigEndian
        address.sin_addr.s_addr = inet_addr("127.0.0.1")
        let result = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        if result == 0 { return true }
        guard errno == EINPROGRESS else { return false }

        var poller = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
        guard poll(&poller, 1, 500) == 1 else { return false }
        var error: Int32 = 0
        var length = socklen_t(MemoryLayout<Int32>.size)
        getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &length)
        return error == 0
    }

    private func routeThroughTor(_ status: FfiTorStatus) {
        let wasClosed = NetworkRoute.current == .closed
        // Пока ждали Tor, человек мог выбрать прямое соединение — тогда
        // маршрут уже не закрыт, и Tor его не перехватывает.
        guard case .tor = mode ?? .direct else { return }
        guard NetworkRoute.current == .closed || isTorRoute else { return }
        NetworkRoute.current = .tor(
            port: status.port, isolatedPort: status.isolatedPort,
            username: status.socksUsername, password: status.socksPassword,
            // TLS до сервера ведёт мост — заранее, вместе с потоком через Tor.
            front: status.frontHost.isEmpty || status.frontPort == 0
                ? nil : "http://\(status.frontHost):\(status.frontPort)"
        )
        if wasClosed {
            // ⚡ Прогрев: сразу запрос — цепочка и соединение с сервером
            // строятся сейчас, а не тогда, когда человек нажмёт «Отправить».
            Self.wakeRequests()
        }
    }

    /// Путь к серверу появился: всё, что ждёт паузы после неудачи, — сейчас.
    private static func wakeRequests() {
        Task { @MainActor in
            Inbox.shared.hurry()
            // Сокет уведомлений мог «спать» в паузе после неудач, пока Tor
            // подключался, — будить сразу: новое придёт мгновенно.
            NotificationSocket.shared.reconnectNow()
            // Написанное, пока Tor подключался, — сразу: прежде оно
            // ждало удачного приёма (через Tor секунды) или паузы
            // повтора очереди, выросшей за время подключения до минуты.
            Outbox.shared.kick()
        }
    }

    private var isTorRoute: Bool {
        if case .tor = NetworkRoute.current { return true }
        return false
    }

    // MARK: - Мосты без участия человека
    //
    // Как `EmbeddedTor` на Android. Человек мосты не вводит:
    // 1. сначала Tor идёт напрямую;
    // 2. не подключился за `Auto.slow` или застрял (Tor заблокирован) —
    //    дальше всегда через мосты, сначала через уже известные;
    // 3. и они не работают — свежие мосты от Tor Project (moat, через CDN,
    //    без сервера GasApp), и Tor перезапускается с ними сам. Мосты
    //    со временем блокируют — поэтому свежие спрашиваются снова, как
    //    только известные перестали работать.
    //
    // 🔐 Свежие мосты — вне зашифрованной базы (как на Android): они
    // нужны и до PIN. Лежат они в Keychain, «после первой разблокировки,
    // только на этом устройстве»: не уходят в резервные копии и не
    // читаются из файлов приложения (аудит 2026-11-28; прежде —
    // UserDefaults, то есть plist в открытом виде). Выдают они лишь то,
    // что приложение ходит в Tor через мосты, — это же видно по каталогу
    // Tor на устройстве.

    private enum Auto {
        static let freshKey = "gasapp.tor.freshBridges"
        static let useKey = "gasapp.tor.useBridges"
        static let maxFresh = 8
        /// Сколько подключения напрямую без движения считать блокировкой.
        static let slow: TimeInterval = 25
        /// То же через мосты: они медленнее, а перезапуск начинает заново.
        static let slowBridges: TimeInterval = 75
        /// Сколько после потери готовности ждать, пока Tor восстановится сам.
        static let recover: TimeInterval = 90
        /// Столько сбоев подряд при живом порту — всё-таки перезапуск.
        static let hopelessFailures = 12
        /// Столько ни один запрос не прошёл при «готовом» Tor — перезапуск.
        static let silentRestart: TimeInterval = 20
        /// Перезапуски из-за молчания сервера — не чаще (растёт, пока
        /// перезапуски не помогают).
        static let restartGap: TimeInterval = 60
        /// Сбой позже этого после прошлого — новый счёт молчания.
        static let failureGap: TimeInterval = 90
        /// «Повторить» человека — не чаще (двойное нажатие — один раз).
        static let healGap: TimeInterval = 8
        /// Не чаще одного запроса к Tor Project за это время.
        static let freshRetry: TimeInterval = 90
        /// Когда мосты стали нужны (секунды с 1970) — для `bridgesFor`.
        static let decidedKey = "gasapp.tor.bridgesDecidedAt"
        /// Решение «здесь Tor блокируют» снято однажды у всех (сборка
        /// 2026-12-16): прежде его могли принять ошибочно, и снять его
        /// было нечем.
        static let recheckKey = "gasapp.tor.bridgesRecheck1"
        /// Сколько помнить, что Tor нужны мосты; дальше — снова напрямую,
        /// и если и правда блокируют, сторож вернёт мосты за `slow`.
        ///
        /// 🔴 Прежде — навсегда. Один обрыв связи при подключении (метро,
        /// фон, VPN) — и телефон в Италии навсегда ходил через чужие
        /// перегруженные мосты: «Нет связи», сообщения по минуте.
        /// 🔐 Цена — раз в неделю прямая попытка там, где Tor блокируют:
        /// провайдер видит попытку подключиться к Tor (не содержимое).
        static let bridgesFor: TimeInterval = 7 * 24 * 3600
    }

    private var freshBridges: [String] {
        get {
            Self.migrateBridgeDefaults()
            guard let data = SecureStore.data(Auto.freshKey),
                  let list = try? JSONDecoder().decode([String].self, from: data) else { return [] }
            return list
        }
        set {
            guard let data = try? JSONEncoder().encode(newValue) else { return }
            SecureStore.set(data, for: Auto.freshKey, access: .afterFirstUnlock)
        }
    }

    /// Нужны ли Tor мосты без участия человека. Помнится `Auto.bridgesFor`;
    /// решение прежних сборок (без срока) снимается однажды.
    private var useBridges: Bool {
        get {
            Self.migrateBridgeDefaults()
            guard SecureStore.int(Auto.useKey) == 1 else { return false }
            let decided = SecureStore.int(Auto.decidedKey)
            let recheck = SecureStore.int(Auto.recheckKey) != 1
            let expired = decided > 0 && Date().timeIntervalSince1970 - Double(decided) > Auto.bridgesFor
            guard recheck || expired else { return true }
            SecureStore.set(1, for: Auto.recheckKey, access: .afterFirstUnlock)
            SecureStore.set(0, for: Auto.useKey, access: .afterFirstUnlock)
            return false
        }
        set {
            let was = SecureStore.int(Auto.useKey) == 1
            SecureStore.set(newValue ? 1 : 0, for: Auto.useKey, access: .afterFirstUnlock)
            // Срок — от перехода на мосты, а не от каждого подтверждения.
            if newValue, !was {
                SecureStore.set(Int(Date().timeIntervalSince1970), for: Auto.decidedKey, access: .afterFirstUnlock)
                SecureStore.set(1, for: Auto.recheckKey, access: .afterFirstUnlock)
            }
        }
    }

    /// Однократный перенос из UserDefaults версий до аудита 2026-11-28:
    /// записали в Keychain — стёрли из UserDefaults. Keychain недоступен
    /// (телефон ещё ни разу не разблокирован после загрузки) — значение
    /// остаётся на месте до следующего раза.
    private static func migrateBridgeDefaults() {
        let defaults = UserDefaults.standard
        if let legacy = defaults.stringArray(forKey: Auto.freshKey) {
            if let data = try? JSONEncoder().encode(legacy),
               SecureStore.set(data, for: Auto.freshKey, access: .afterFirstUnlock) {
                defaults.removeObject(forKey: Auto.freshKey)
            }
        }
        if defaults.object(forKey: Auto.useKey) != nil {
            if SecureStore.set(defaults.bool(forKey: Auto.useKey) ? 1 : 0, for: Auto.useKey, access: .afterFirstUnlock) {
                defaults.removeObject(forKey: Auto.useKey)
            }
        }
    }

    /// Мосты запуска: свежие — первыми, затем строки прежних версий,
    /// когда человек вводил их сам. Пусто — напрямую в сеть Tor.
    private func effectiveBridgesLocked() -> [String] {
        guard useBridges || !bridges.isEmpty else { return [] }
        var seen = Set<String>()
        return (freshBridges + bridges).filter { seen.insert($0).inserted }
    }

    /// Идёт поиск рабочего моста — для экранов.
    var isSearchingBridges: Bool {
        lock.lock(); defer { lock.unlock() }
        return searching
    }

    /// «Переподключить» на экранах: Tor заново, а если и так не выйдет —
    /// свежие мосты почти сразу, без ожидания паузы между запросами.
    func reconnectNow() {
        lock.lock(); defer { lock.unlock() }
        guard case .tor = mode ?? .direct else { return }
        lastFreshAttempt = .distantPast
        NetworkRoute.current = .closed
        startTorLocked(restart: .force)
        // Человек сам просит переподключить — не ждать восстановления,
        // а свежие мосты искать почти сразу.
        lastReadyAt = .distantPast
        lastProgressAt = Date().addingTimeInterval(-(Auto.slow - 10))
    }

    private func startWatcherLocked() {
        guard watcher == nil else { return }
        watcher = Task.detached(priority: .utility) { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 3_000_000_000)
                guard let self, await self.watchTick() else { break }
            }
            self?.lock.withLock { self?.watcher = nil }
        }
    }

    /// Шаг сторожа; `false` — следить не за чем (выбран не Tor).
    private func watchTick() async -> Bool {
        let wantsTor: Bool = lock.withLock {
            if case .tor = mode ?? .direct { return true }
            return false
        }
        guard wantsTor else { return false }
        let status = refresh()
        guard status.running else { return true }
        let blocked: Bool = lock.withLock {
            let now = Date()
            if status.ready {
                lastReadyAt = now
                lastProgressAt = now
                lastPercent = status.percent
                return false
            }
            if status.percent > lastPercent {
                lastPercent = status.percent
                lastProgressAt = now
            }
            // Без сети, в фоне и со сбитыми часами Tor стоит не из-за
            // блокировки — мосты тут не помогут, а запомнились бы.
            guard online, foreground, !ClockCheck.off else {
                lastProgressAt = now
                return false
            }
            // Был готов только что — Tor восстанавливает цепочки сам.
            if now.timeIntervalSince(lastReadyAt) < Auto.recover { return false }
            // Блокировка — подключение не движется, а не «идёт долго».
            let limit = status.bridges ? Auto.slowBridges : Auto.slow
            return status.stalled || now.timeIntervalSince(lastProgressAt) > limit
        }
        if blocked { await escalate(viaBridges: status.bridges) }
        return true
    }

    private func escalate(viaBridges: Bool) async {
        // Напрямую не вышло — дальше всегда через мосты; известные есть —
        // сразу с ними, а свежие спросим, если и они не пройдут.
        let switched: Bool = lock.withLock {
            guard !viaBridges else { return false }
            useBridges = true
            guard !effectiveBridgesLocked().isEmpty else { return false }
            NetworkRoute.current = .closed
            startTorLocked(restart: .force)
            return true
        }
        if switched { return }

        let due: Bool = lock.withLock {
            guard !searching, Date().timeIntervalSince(lastFreshAttempt) > Auto.freshRetry else { return false }
            searching = true
            lastFreshAttempt = Date()
            return true
        }
        guard due else { return }
        // До двух минут: moat идёт через CDN (meek) — не из главного потока.
        let fetched = (try? await Background.run { try fetchTorBridges(country: nil) }) ?? []

        lock.withLock {
            searching = false
            guard !fetched.isEmpty else { return }
            let known = Set(freshBridges)
            let isNew = fetched.contains { !known.contains($0) }
            var seen = Set<String>()
            let merged = (fetched + freshBridges).filter { seen.insert($0).inserted }
            freshBridges = Array(merged.prefix(Auto.maxFresh))
            useBridges = true
            // Перезапуск — только если подключение так и стоит: пока искали
            // (до двух минут), оно могло пойти — обрывать его незачем,
            // свежие мосты пригодятся при следующем запуске.
            let limit = cached.bridges ? Auto.slowBridges : Auto.slow
            guard isNew, !cached.ready, case .tor = mode ?? .direct,
                  Date().timeIntervalSince(lastProgressAt) > limit else { return }
            NetworkRoute.current = .closed
            startTorLocked(restart: .force)
        }
    }

    private static func clean(_ bridges: [String]?) -> [String] {
        // Мосты — строками, как их хранит ядро (`Messenger.torBridges`).
        (bridges ?? [])
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
    }
}

// SPDX-License-Identifier: Apache-2.0

import Foundation

/// Сокет уведомлений (`GET /v1/ws/{device}`): сервер говорит «конверт
/// ждёт» — и приём идёт сразу, а не по таймеру.
///
/// Прежде iOS только опрашивала очередь: в затишье раз в 20–45 секунд,
/// и новое сообщение в списке чатов появлялось с такой задержкой. Android
/// держит этот сокет давно (`NotificationSocket.kt`).
///
/// ⚡ Сервер с 1.3 присылает сами конверты (заголовок `x-gasapp-ws`):
/// `{"envelopes":[…],"more":…}` — тот же шифр, что отдал бы запрос
/// очереди, без круга запроса через Tor (`Inbox.receivePushed`). В
/// системные уведомления он не попадает. Прежний сервер присылает одно
/// слово `envelope` — тогда очередь забирается запросом.
///
/// 🔐 Сокет идёт тем же маршрутом, что и остальные запросы (напрямую или
/// через Tor), с той же проверкой сертификата сервера
/// (`PinningSessionDelegate`) и подписью рукопожатия.
@MainActor
final class NotificationSocket {
    static let shared = NotificationSocket()

    /// Сокет открыт: опрос можно реже — о новом скажет сервер.
    ///
    /// Полоса подключения узнаёт об этом сразу (`ConnectionStatus`):
    /// открытый сокет — это и есть «связь есть», а его обрыв — первое,
    /// что о пропаже связи известно. Прежде полоса ждала опроса приёма
    /// (до 30 с с открытым сокетом) и успевала соврать в обе стороны.
    private(set) var connected = false {
        didSet {
            guard connected != oldValue else { return }
            ConnectionStatus.shared.refresh()
            // В мониторинг: сколько сокет прожил и сколько его открывали.
            // Короткая жизнь и частые обрывы — это и есть «сообщения
            // приходят с задержкой» (`gasapp-ffi/src/perf.rs`).
            let elapsed = UInt64(max(0, Date().timeIntervalSince(changedAt) * 1000))
            perfAppEvent(event: connected ? .socketUp : .socketDown, value: elapsed)
            changedAt = Date()
            // Сокет оборвался: сервер мог пропасть, а мог и нет —
            // спросить сейчас, а не через полминуты опроса. Так полоса
            // показывает правду через один круг, а не «связь есть» ещё
            // полминуты после пропажи.
            if !connected { Inbox.shared.hurry() }
        }
    }

    /// Когда состояние сокета менялось последний раз — для мониторинга.
    private var changedAt = Date()
    /// Сервер присылает сами конверты (пришла хоть одна пачка).
    private var pushing = false

    private var loop: Task<Void, Never>?
    private var task: URLSessionWebSocketTask?
    /// Будильник паузы между попытками: «подключиться сейчас».
    private var wake: CheckedContinuation<Void, Never>?

    /// Пинг: держит соединение (через Tor молчащее соединение может
    /// тихо умереть) и замечает обрыв.
    /// 20 с, как на Android: мёртвое соединение замечается быстрее, и
    /// новые сообщения не ждут, пока его заметят.
    private static let pingEvery: UInt64 = 20_000_000_000

    /// Сколько ждать первой пачки после подключения, прежде чем забрать
    /// очередь запросом (прежний сервер её не пришлёт).
    private static let firstPushWait: UInt64 = 2_500_000_000

    /// Предел сообщения сокета: пачка конвертов (сервер шлёт до ~1,3 МБ)
    /// с запасом; ядро проверяет тот же.
    private static let maxMessageBytes = 4 * 1024 * 1024

    private init() {}

    func start() {
        guard loop == nil else { return }
        loop = Task { [weak self] in await self?.run() }
    }

    func stop() {
        loop?.cancel()
        loop = nil
        task?.cancel(with: .goingAway, reason: nil)
        task = nil
        connected = false
        wakeUp()
    }

    /// Снова на экране или сеть сменилась: соединение могло умереть —
    /// открыть заново сейчас, не дожидаясь паузы.
    func reconnectNow() {
        task?.cancel(with: .goingAway, reason: nil)
        wakeUp()
    }

    private func wakeUp() {
        wake?.resume()
        wake = nil
    }

    private func run() async {
        var delay: Double = 1
        while !Task.isCancelled {
            let opened = await session()
            connected = false
            guard !Task.isCancelled else { break }
            // Через Tor — не дольше 15 с: соединение там рвётся чаще, а
            // пауза — это задержка сообщений.
            let ceiling: Double = NetworkRoute.current == .direct ? 30 : 15
            delay = opened ? 1 : min(ceiling, delay * 2)
            await pause(seconds: delay)
        }
    }

    private func pause(seconds: Double) async {
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            wake = continuation
            Task { [weak self] in
                try? await Task.sleep(nanoseconds: UInt64(seconds * 1_000_000_000))
                self?.wakeUp()
            }
        }
    }

    /// Одно соединение — до обрыва. `true` — оно открылось (сервер ответил
    /// на пинг), тогда следующая попытка — сразу.
    private func session() async -> Bool {
        let route = NetworkRoute.current
        guard let server = AppConfig.serverURL,
              let device = CoreStore.shared.deviceId,
              let messenger = try? CoreStore.shared.current(),
              let config = route.configuration(anonymous: false),
              // TLS моста встроенного Tor — ws до моста, TLS ведёт он.
              var components = URLComponents(url: route.frontBase ?? server, resolvingAgainstBaseURL: false)
        else { return false }
        components.scheme = components.scheme == "https" ? "wss" : "ws"
        components.path = "/v1/ws/\(device)"
        guard let url = components.url else { return false }

        // Подпись рукопожатия — от ядра: ключ устройства из него не выходит.
        guard let headers = try? await Background.run({
            try messenger.socketAuthHeaders(deviceId: device, nowMillis: CoreStore.nowMillis)
        }), !headers.isEmpty else { return false }

        var request = URLRequest(url: url)
        request.timeoutInterval = 45
        for header in headers {
            request.setValue(header.value, forHTTPHeaderField: header.name)
        }
        // Присылать конверты, а не только уведомление о них.
        request.setValue("envelopes", forHTTPHeaderField: "x-gasapp-ws")

        let session = URLSession(configuration: config,
                                 delegate: PinningSessionDelegate(pins: AppConfig.pins, host: server.host ?? ""),
                                 delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        let socket = session.webSocketTask(with: request)
        socket.maximumMessageSize = Self.maxMessageBytes
        task = socket
        pushing = false
        let attemptStarted = Date()
        socket.resume()

        // Открылся ли: сервер отвечает на пинг. Нет — в мониторинг, почему.
        if let failure = await firstPing(socket) {
            reportFailure(failure, socket: socket, since: attemptStarted)
            return false
        }
        connected = true
        // Сервер ответил — значит, связь есть: «Нет связи» от прошлой
        // ошибки приёма снимается сразу.
        Inbox.shared.serverReachable()
        // Пока сокета не было, могло прийти. Сервер с 1.3 присылает ждавшее
        // сам, первой пачкой; прежний — нет: тогда забрать запросом.
        let fallback = Task { [weak self] in
            try? await Task.sleep(nanoseconds: Self.firstPushWait)
            guard !Task.isCancelled, self?.pushing == false else { return }
            Inbox.shared.hurry()
        }
        defer { fallback.cancel() }

        let pinger = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: Self.pingEvery)
                guard !Task.isCancelled else { return }
                if await self?.ping(socket) != true {
                    socket.cancel(with: .goingAway, reason: nil)
                    return
                }
            }
        }
        defer { pinger.cancel() }

        while !Task.isCancelled {
            guard let message = try? await socket.receive() else { break }
            guard case let .string(text) = message else { continue }
            if text.hasPrefix("{") {
                // Конверты: сохраняются по порядку прихода — следующее
                // сообщение сокета ждёт, пока сохранено это.
                pushing = true
                // Сервер прислал конверты сам: в мониторинг — что путь
                // «мгновенной доставки» работает, а не только опрос.
                perfAppEvent(event: .socketPush, value: 1)
                // ⚡ Отсюда считается «моментальность», как её видит человек:
                // конверт у нас — сколько осталось до текста на экране.
                Inbox.shared.noteArrival()
                await Inbox.shared.receivePushed(text)
            } else if text == "envelope" {
                Inbox.shared.hurry()
            }
        }
        socket.cancel(with: .goingAway, reason: nil)
        return true
    }

    /// Отправляет текстовый кадр в открытый сокет — подтверждения приёма
    /// (`{"ack":[…]}`): без запроса. `false` — сокета нет или кадр не ушёл;
    /// тогда подтверждения уходят запросом.
    func send(text: String) async -> Bool {
        guard connected, let socket = task else { return false }
        return await withCheckedContinuation { (continuation: CheckedContinuation<Bool, Never>) in
            let once = ResumeOnce(continuation)
            socket.send(.string(text)) { error in once.resume(error == nil) }
        }
    }

    private nonisolated func ping(_ socket: URLSessionWebSocketTask) async -> Bool {
        await withCheckedContinuation { (continuation: CheckedContinuation<Bool, Never>) in
            let once = ResumeOnce(continuation)
            socket.sendPing { error in once.resume(error == nil) }
        }
    }

    /// Почему сокет не открылся: домен и номер ошибки, без текста.
    private struct Failure: Sendable {
        let domain: String
        let code: Int
    }

    /// Первый пинг: `nil` — сокет открыт, иначе — почему нет.
    private nonisolated func firstPing(_ socket: URLSessionWebSocketTask) async -> Failure? {
        await withCheckedContinuation { (continuation: CheckedContinuation<Failure?, Never>) in
            let once = ResumeOnce(continuation)
            socket.sendPing { error in
                guard let error else { return once.resume(nil) }
                let failure = error as NSError
                once.resume(Failure(domain: failure.domain, code: failure.code))
            }
        }
    }

    /// 🔴 Через Tor на iOS сокет не открылся ни разу за сутки замеров
    /// (2026-12-15), а почему — видно не было. Теперь в сводку уходит вид
    /// отказа и его номер (`perf_app_socket_failed`): статус рукопожатия,
    /// если сервер ответил, иначе номер ошибки платформы. Своя отмена
    /// (`reconnectNow`, смена сети) — не отказ и не считается.
    private func reportFailure(_ failure: Failure, socket: URLSessionWebSocketTask, since: Date) {
        let elapsed = UInt64(max(0, Date().timeIntervalSince(since) * 1000))
        if let http = socket.response as? HTTPURLResponse, http.statusCode != 101 {
            perfAppSocketFailed(kind: .http, code: Int64(http.statusCode), afterMillis: elapsed)
        } else if failure.domain == NSURLErrorDomain {
            guard failure.code != NSURLErrorCancelled else { return }
            perfAppSocketFailed(kind: .url, code: Int64(failure.code), afterMillis: elapsed)
        } else if failure.domain == NSPOSIXErrorDomain {
            perfAppSocketFailed(kind: .posix, code: Int64(failure.code), afterMillis: elapsed)
        } else {
            perfAppSocketFailed(kind: .other, code: Int64(failure.code), afterMillis: elapsed)
        }
    }
}

/// Продолжение, которое возобновляется не больше одного раза.
///
/// `URLSessionWebSocketTask` зовёт обработчик `sendPing`/`send` иногда
/// дважды — при обрыве соединения (смена маршрута, сокет закрыт): второй
/// `resume` того же продолжения Swift считает ошибкой программы и роняет
/// приложение (1.3.7, 2026-12-13: `.ips` — `CheckedContinuation.resume`
/// на очереди `NSURLSession-delegate`). Ответ — первый, остальные молча.
private final class ResumeOnce<T: Sendable>: @unchecked Sendable {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<T, Never>?

    init(_ continuation: CheckedContinuation<T, Never>) {
        self.continuation = continuation
    }

    func resume(_ value: T) {
        lock.lock()
        let pending = continuation
        continuation = nil
        lock.unlock()
        pending?.resume(returning: value)
    }
}

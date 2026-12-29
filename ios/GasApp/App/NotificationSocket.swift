// SPDX-License-Identifier: Apache-2.0

import Foundation
import UIKit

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
    private var loop: Task<Void, Never>?
    private var task: URLSessionWebSocketTask?
    /// Будильник паузы между попытками: «подключиться сейчас».
    private var wake: CheckedContinuation<Void, Never>?

    /// Пинг: держит соединение (через Tor молчащее соединение может
    /// тихо умереть) и замечает обрыв.
    /// 20 с, как на Android: мёртвое соединение замечается быстрее, и
    /// новые сообщения не ждут, пока его заметят.
    private static let pingEvery: UInt64 = 20_000_000_000

    /// Сколько ждать ответа на пинг. Дольше — соединение мертво: сменилась
    /// вышка, цепочка Tor порвалась молча. 🔴 Прежде предела не было вовсе,
    /// и пинг без ответа ждал вечно — «живым» считался мёртвый сокет.
    private static let pongWithin: UInt64 = 12_000_000_000

    /// Сколько ждать открытия: рукопожатие и первая пачка сервера.
    /// Напрямую — доли секунды, через Tor — новая цепочка.
    private static let openWithinDirect: UInt64 = 10_000_000_000
    private static let openWithinTor: UInt64 = 35_000_000_000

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
        drop(task)
        task = nil
        connected = false
        wakeUp()
    }

    /// Снова на экране или сеть сменилась: соединение могло умереть —
    /// открыть заново сейчас, не дожидаясь паузы.
    ///
    /// 🔴 Прежде зов будил только идущую паузу, а здесь она лишь начнётся,
    /// когда оборвётся чтение, — и возврат в приложение ждал её до 15 с.
    func reconnectNow() {
        atOnce = true
        drop(task)
        wakeUp()
    }

    /// Следующая попытка — без паузы ([`reconnectNow`]).
    private var atOnce = false

    private func wakeUp() {
        wake?.resume()
        wake = nil
    }

    private func run() async {
        var delay: Double = 1
        while !Task.isCancelled {
            atOnce = false
            let opened = await session()
            connected = false
            guard !Task.isCancelled else { break }
            if atOnce {
                delay = 1
                continue
            }
            // Через Tor — не дольше 15 с: соединение там рвётся чаще, а
            // пауза — это задержка сообщений.
            let ceiling: Double = NetworkRoute.current == .direct ? 30 : 15
            delay = opened ? 1 : min(ceiling, delay * 2)
            await pause(seconds: delay)
        }
    }

    private func pause(seconds: Double) async {
        let alarm = Task { [weak self] in
            try? await Task.sleep(nanoseconds: UInt64(seconds * 1_000_000_000))
            // Разбудили раньше — этот будильник чужой паузе не нужен.
            guard !Task.isCancelled else { return }
            self?.wakeUp()
        }
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            wake = continuation
        }
        alarm.cancel()
    }

    /// Одно соединение — до обрыва. `true` — оно открылось, тогда следующая
    /// попытка — сразу.
    ///
    /// 🔴 Почему сокет на iOS не открылся ни разу (замеры 2026-12-15 и
    /// 2026-12-29, и через Tor, и напрямую). Открытым он считался по ответу
    /// на первый пинг, а читать его начинали только после этого ответа.
    /// Узел же первым делом, сразу после рукопожатия, шлёт пачку ждущих
    /// конвертов — и пустую тоже. Кадры приходят по порядку: ответ на пинг
    /// стоял за непрочитанной пачкой и до приложения не доходил. Ожидание
    /// кончалось, только когда приложение сворачивали и iOS рвала
    /// соединение, — отсюда `posix 53` через полминуты-минуту. Новое всё это
    /// время шло долгим опросом и пушем.
    ///
    /// Теперь сокет читается сразу, а открытым его делает первый же признак
    /// жизни: пачка узла или ответ на пинг.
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
        request.timeoutInterval = 90
        for header in headers {
            request.setValue(header.value, forHTTPHeaderField: header.name)
        }
        // Присылать конверты, а не только уведомление о них.
        request.setValue("envelopes", forHTTPHeaderField: "x-gasapp-ws")

        // Сокет живёт часами: пределы обычных запросов (ответ — 20–45 с,
        // весь запрос — 20 минут) обрывали бы его на ровном месте. За
        // жизнью следит пинг ниже.
        config.timeoutIntervalForRequest = 90
        config.timeoutIntervalForResource = 24 * 3600
        let session = URLSession(configuration: config,
                                 delegate: PinningSessionDelegate(pins: AppConfig.pins, host: server.host ?? ""),
                                 delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        let socket = session.webSocketTask(with: request)
        socket.maximumMessageSize = Self.maxMessageBytes
        task = socket
        let attemptStarted = Date()
        socket.resume()

        // Сторож: открытие с пределом, затем пинг раз в `pingEvery` — тоже
        // с пределом. Молчит дольше — соединение рвётся, и чтение ниже
        // кончается ошибкой.
        let openWithin = route == .direct ? Self.openWithinDirect : Self.openWithinTor
        let guardian = Task { [weak self] in
            let answered = await self?.ping(socket, within: openWithin) == true
            guard !Task.isCancelled else { return }
            guard answered || self?.alive(socket) == true else {
                self?.drop(socket)
                return
            }
            self?.opened(socket)
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: Self.pingEvery)
                guard !Task.isCancelled else { return }
                let asked = Date()
                let answered = await self?.ping(socket, within: Self.pongWithin) == true
                // Ответа нет, но за это время пришли данные — жив.
                guard answered || (self?.heardAt ?? .distantPast) > asked else {
                    self?.drop(socket)
                    return
                }
            }
        }
        defer { guardian.cancel() }

        while !Task.isCancelled {
            let frame = await nextFrame(socket)
            if case let .closed(failure) = frame {
                if !alive(socket) { reportFailure(failure, socket: socket, since: attemptStarted) }
                break
            }
            heardAt = Date()
            opened(socket)
            guard case let .text(text) = frame else { continue }
            if text.hasPrefix("{") {
                // Конверты: сохраняются по порядку прихода — следующее
                // сообщение сокета ждёт, пока сохранено это.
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
        return alive(socket)
    }

    /// Пришедшее по сокету.
    private enum Frame: Sendable {
        case text(String)
        /// Двоичный кадр: сервер таких не шлёт.
        case other
        case closed(Failure)
    }

    /// Ждущее чтение: его прерывает [`drop`].
    private var reading: ResumeOnce<Frame>?

    /// Следующий кадр. ⚠️ Не `receive() async`: после отмены сокета оно, по
    /// отзывам, может не вернуться вовсе, и цикл сокета встал бы навсегда.
    private func nextFrame(_ socket: URLSessionWebSocketTask) async -> Frame {
        await withCheckedContinuation { (continuation: CheckedContinuation<Frame, Never>) in
            let once = ResumeOnce(continuation)
            reading = once
            socket.receive { result in
                switch result {
                case let .success(.string(text)):
                    once.resume(.text(text))
                case .success:
                    once.resume(.other)
                case let .failure(error):
                    let failure = error as NSError
                    once.resume(.closed(Failure(domain: failure.domain, code: failure.code)))
                }
            }
        }
    }

    /// Рвёт соединение и отпускает его чтение.
    private func drop(_ socket: URLSessionWebSocketTask?) {
        guard let socket else { return }
        socket.cancel(with: .goingAway, reason: nil)
        guard task === socket else { return }
        reading?.resume(.closed(Failure(domain: NSURLErrorDomain, code: NSURLErrorCancelled)))
        reading = nil
    }

    /// Когда по сокету последний раз что-то пришло.
    private var heardAt = Date.distantPast
    /// Сокет, подавший признаки жизни.
    private weak var openedTask: URLSessionWebSocketTask?

    private func alive(_ socket: URLSessionWebSocketTask) -> Bool {
        openedTask === socket
    }

    /// Первый признак жизни: дальше новое приходит по этому сокету.
    private func opened(_ socket: URLSessionWebSocketTask) {
        // Прежнее соединение, отозвавшееся после замены, — не в счёт.
        guard !alive(socket), task === socket else { return }
        openedTask = socket
        connected = true
        // Сервер ответил — значит, связь есть: «Нет связи» от прошлой
        // ошибки приёма снимается сразу.
        Inbox.shared.serverReachable()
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

    /// Пинг с пределом: `false` — ошибка либо ответа нет.
    private nonisolated func ping(_ socket: URLSessionWebSocketTask, within limit: UInt64) async -> Bool {
        await withCheckedContinuation { (continuation: CheckedContinuation<Bool, Never>) in
            let once = ResumeOnce(continuation)
            socket.sendPing { error in once.resume(error == nil) }
            DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + .nanoseconds(Int(limit))) {
                once.resume(false)
            }
        }
    }

    /// Почему сокет не открылся: домен и номер ошибки, без текста.
    private struct Failure: Sendable {
        let domain: String
        let code: Int
    }

    /// Сокет не открылся — в сводку уходит вид отказа и его номер
    /// (`perf_app_socket_failed`): статус рукопожатия, если сервер ответил,
    /// иначе номер ошибки платформы. Своя отмена (`reconnectNow`, смена
    /// сети) — не отказ и не считается, как и обрыв свёрнутому приложению.
    private func reportFailure(_ failure: Failure, socket: URLSessionWebSocketTask, since: Date) {
        guard UIApplication.shared.applicationState == .active else { return }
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

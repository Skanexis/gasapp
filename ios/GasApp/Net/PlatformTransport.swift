// SPDX-License-Identifier: Apache-2.0

import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// HTTP-транспорт для ядра — аналог `PlatformTransport.kt`.
///
/// 🔐 Сеть ведёт **платформа**, а не Rust: у ядра нет своего TLS-стека,
/// и пиннинг, обойдённый изнутри приложения, не защищал бы ни от чего.
/// Здесь — URLSession с проверкой пина ([PinningDelegate]), без
/// переадресаций, без кеша и cookie, с пределами размера ответа.
///
/// Ядро вызывает `execute` синхронно из своего потока, поэтому ответ
/// ждётся семафором. Вызывать ядро из главного потока нельзя
/// (см. [CoreStore]) — иначе он встал бы на время запроса.
final class PlatformTransport: HttpTransport, @unchecked Sendable {
    private let baseURL: URL
    private let pins: PinSet

    /// Предел текстового ответа: очередь — до 100 конвертов по 256 КБ
    /// в hex, около 51 МБ, с запасом. 🔐 Злонамеренный сервер не уронит
    /// приложение ответом в гигабайт.
    static let maxTextResponse = 64 * 1024 * 1024
    /// Предел скачанного вложения: сервер хранит до 101 МБ.
    static let maxBinaryResponse = 128 * 1024 * 1024

    init(baseURL: URL, pins: PinSet) {
        self.baseURL = baseURL
        self.pins = pins
    }

    func execute(
        method: String, path: String, body: String?, binaryBody: Data?,
        headers: [FfiHeader], anonymous: Bool, group: UInt32
    ) throws -> FfiHttpResponse {
        // Маршрут — один раз на запрос: и настройка сессии, и её ключ.
        let route = NetworkRoute.current
        // Через мост с TLS (встроенный Tor; напрямую — анонимный запрос,
        // мост прямого подключения) — открытым HTTP до моста: TLS с
        // пиннингом ведёт он, заранее. Иначе — https сборки.
        guard let (config, base) = route.plan(anonymous: anonymous, group: group, server: baseURL),
              let url = URL(string: base.absoluteString + path)
        else {
            // Сеть закрыта (Tor выбран, но не готов) — сбой сети для ядра,
            // а не запрос в обход.
            throw FfiTransportError.Network
        }
        // Вложение, за которым следит экран: кольцо загрузки и отмена.
        let transfer = Transfer(method: method, path: path, headers: headers)
        if transfer?.sink?.isCancelled == true { throw FfiTransportError.Network }

        var request = URLRequest(url: url)
        request.httpMethod = method
        // 🔐 Заголовки подписи ставит ядро; транспорт их только переносит.
        for header in headers {
            request.setValue(header.value, forHTTPHeaderField: header.name)
        }
        // 🔐 Анонимный запрос не переиспользует соединение: соединение —
        // это цепочка Tor, соседние анонимные запросы сервер связал бы.
        // Запросы одной группы — наоборот, идут вместе: это запросы одного
        // разговора, которые сервер и так связывает (`HttpRequest::group`).
        if anonymous, group == 0 {
            request.setValue("close", forHTTPHeaderField: "Connection")
        }
        if let body {
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            request.httpBody = Data(body.utf8)
        } else if let binaryBody {
            // Вложение уходит сырыми байтами: hex удвоил бы объём.
            request.setValue("application/octet-stream", forHTTPHeaderField: "Content-Type")
            request.httpBody = binaryBody
            // Конец тела ещё едет от моста к серверу, когда iOS уже всё
            // отдала и ждёт ответа: по медленной сети это дольше обычного
            // срока, и видео обрывалось бы на самом конце. Части делят один
            // канал на четверых, поэтому срок — и для них.
            if binaryBody.count > 1 << 18 {
                config.timeoutIntervalForRequest = max(config.timeoutIntervalForRequest, 120)
            }
        }

        let binary = Self.isBinaryDownload(method: method, path: path)
        let limit = binary ? Self.maxBinaryResponse : Self.maxTextResponse

        let host = baseURL.host ?? ""
        let delegate = TransportDelegate(pins: pins, host: host, limit: limit, transfer: transfer)

        #if canImport(Security)
        var lone: UInt64?
        if anonymous, group != 0 {
            // ⚡ Запрос группы — по её соединению: первый в разговоре строит
            // цепочку, остальные идут по готовой. Пин проверяется делегатом
            // сессии, данные и пределы — делегатом задачи.
            let started = Self.startTask(request, delegate: delegate, sink: transfer?.sink) {
                Self.groupSessionLocked(route: route, group: group, config: config,
                                        host: host, pins: pins)
            }
            guard started else { throw FfiTransportError.Network }
        } else if anonymous {
            // 🔐 Анонимный запрос без группы — своя сессия и своё соединение
            // (своя цепочка Tor): с соседними его не связать.
            let session = URLSession(configuration: config, delegate: delegate, delegateQueue: nil)
            defer { session.finishTasksAndInvalidate() }
            let task = session.dataTask(with: request)
            // Числится, пока идёт: обрывается вместе с остальными (`cancelAll`).
            lone = Self.hold(task)
            guard transfer?.sink?.begin(task) ?? true else {
                // Отменили в этот самый миг: незапущенную задачу ждать нечего.
                if let lone { Self.release(lone) }
                task.cancel()
                throw FfiTransportError.Network
            }
            task.resume()
        } else {
            // Обычные запросы — через одно соединение на маршрут: опрос
            // раз в несколько секунд не открывает каждый раз новый TLS.
            // Пин проверяется делегатом сессии на каждом новом соединении,
            // данные и пределы — делегатом задачи.
            Self.startTask(request, delegate: delegate) {
                Self.sharedSessionLocked(route: route, config: config, host: host, pins: pins)
            }
        }
        #else
        let session = URLSession(configuration: config, delegate: delegate, delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }
        session.dataTask(with: request).resume()
        #endif
        delegate.wait()
        #if canImport(Security)
        if let lone { Self.release(lone) }
        #endif

        // Любой сбой — таймаут, обрыв, отказ пиннинга, превышение
        // предела — для ядра «сеть недоступна»: повторы и очередь
        // отправки ждут именно этого.
        let data = delegate.data
        guard !delegate.failed, let http = delegate.response as? HTTPURLResponse else {
            throw FfiTransportError.Network
        }
        ClockCheck.observe(http.value(forHTTPHeaderField: "Date"))

        // 4xx/5xx — не ошибка, а ответ: ядро различает недоступность
        // сервера и его отказ. Текстом читается только заведомо текстовое.
        let status = UInt16(clamping: http.statusCode)
        let isBinary = binary && (200..<300).contains(http.statusCode)

        return FfiHttpResponse(
            status: status,
            body: isBinary ? "" : String(decoding: data, as: UTF8.self),
            binaryBody: isBinary ? data : Data()
        )
    }

    #if canImport(Security)
    /// Замок общих сессий: под ним сессии и закрываются, и получают задачи.
    private static let sessionLock = NSLock()

    /// Создаёт задачу в общей сессии и запускает её — под [sessionLock].
    ///
    /// 🔴 Прежде сессия бралась под замком, а задача на ней создавалась
    /// уже без него. Закрой её другой поток в этот миг — смена сети
    /// (`resetConnections`), возврат из фона, смена маршрута Tor ↔
    /// напрямую, истёкший срок группы, — и iOS бросала исключение «Task
    /// created in a session that has been invalidated»: приложение падало
    /// при смене соединения и после сворачивания. Теперь закрытие и
    /// создание задачи друг друга исключают; закрытая после запуска
    /// задача просто отменяется — делегат задачи уже назначен, и ядро
    /// получает «нет сети» и повторяет, а не ждёт вечно.
    ///
    /// `false` — вложение отменили в этот самый миг: задача не запущена, и
    /// ждать её нечего.
    @discardableResult
    private static func startTask(
        _ request: URLRequest, delegate: TransportDelegate, sink: TransferSink? = nil,
        session: () -> URLSession
    ) -> Bool {
        sessionLock.lock()
        defer { sessionLock.unlock() }
        let task = session().dataTask(with: request)
        guard sink?.begin(task) ?? true else {
            task.cancel()
            return false
        }
        task.delegate = delegate
        task.resume()
        return true
    }
    nonisolated(unsafe) private static var shared: (route: NetworkRoute, session: URLSession)?

    /// Сбросить соединения — после возврата приложения из фона.
    ///
    /// Пока приложение приостановлено, iOS обрывает его сокеты, а общая
    /// сессия держит соединение HTTP/2 к серверу. Первый запрос после
    /// возврата шёл в мёртвое соединение и висел до таймаута либо падал
    /// «нет связи»: так выглядели «Отправить код ещё раз» и «Подтвердить»
    /// после похода в Почту за кодом (2026-11-13). Новая сессия открывает
    /// новое соединение сразу.
    static func resetConnections() {
        sessionLock.lock()
        defer { sessionLock.unlock() }
        shared?.session.invalidateAndCancel()
        shared = nil
        for held in groups.values {
            held.session.invalidateAndCancel()
        }
        groups = [:]
    }

    /// Оборвать всё, что в пути, — и анонимные запросы со своей сессией.
    ///
    /// ⚡ Зовёт вход по PIN, когда прежний, запертый экземпляр ядра ещё
    /// держится за свой запрос (`CoreStore.awaitRetired`): запросы, ушедшие
    /// до фона, — в мёртвое соединение, и ждать их таймаута, до 45 с, вход не
    /// должен.
    static func cancelAll() {
        resetConnections()
        sessionLock.lock()
        let running = Array(solo.values)
        solo = [:]
        sessionLock.unlock()
        running.forEach { $0.cancel() }
    }

    nonisolated(unsafe) private static var solo: [UInt64: URLSessionDataTask] = [:]
    nonisolated(unsafe) private static var soloCount: UInt64 = 0

    private static func hold(_ task: URLSessionDataTask) -> UInt64 {
        sessionLock.lock()
        defer { sessionLock.unlock() }
        soloCount += 1
        solo[soloCount] = task
        return soloCount
    }

    private static func release(_ number: UInt64) {
        sessionLock.lock()
        defer { sessionLock.unlock() }
        solo[number] = nil
    }

    /// Сколько живёт соединение группы — столько же, сколько её цепочка
    /// в мосте (`GROUP_MAX_AGE` в `gasapp-tor`).
    private static let groupLifetime: TimeInterval = 60
    nonisolated(unsafe) private static var groups:
        [UInt32: (route: NetworkRoute, session: URLSession, at: Date)] = [:]

    /// ⚡ Сессия группы: анонимные запросы одного разговора идут одним
    /// соединением, и мост ведёт их одной цепочкой Tor. 🔐 Группа живёт
    /// минуту — как её цепочка в мосте — и только в своём маршруте:
    /// сменился маршрут, и прежние соединения шли бы старым путём.
    ///
    /// ⚠️ Только под [sessionLock] ([startTask]).
    private static func groupSessionLocked(
        route: NetworkRoute, group: UInt32, config: URLSessionConfiguration,
        host: String, pins: PinSet
    ) -> URLSession {
        let now = Date()
        for (number, held) in groups
        where held.route != route || now.timeIntervalSince(held.at) > groupLifetime {
            held.session.finishTasksAndInvalidate()
            groups[number] = nil
        }
        if let held = groups[group] {
            return held.session
        }
        let session = URLSession(configuration: config,
                                 delegate: PinningSessionDelegate(pins: pins, host: host),
                                 delegateQueue: nil)
        groups[group] = (route, session, now)
        return session
    }

    /// ⚡ Открыть соединение с сервером заранее — напрямую, пока человек
    /// вводит PIN (Face ID, Argon2): первый запрос после входа (очередь
    /// сообщений) не ждёт TCP и TLS. Прежде после уведомления новое
    /// сообщение появлялось через 2–4 с после входа — почти всё это время
    /// открывалось соединение.
    ///
    /// Только если в прошлый раз выбрано «напрямую» (`NetworkController`):
    /// при Tor или своём прокси прямой запрос выдал бы адрес. Запрос —
    /// `HEAD /health`, на который nginx отвечает сам (404), без узла и
    /// без данных; соединение остаётся в общей сессии маршрута `.direct`,
    /// и запросы после входа идут по нему.
    static func prewarmDirect(server: URL, pins: PinSet) {
        guard server.scheme == "https", let host = server.host,
              let config = NetworkRoute.direct.configuration(anonymous: false),
              let url = URL(string: "/health", relativeTo: server)?.absoluteURL
        else { return }
        var request = URLRequest(url: url)
        request.httpMethod = "HEAD"
        request.timeoutInterval = 10
        // Под замком сессий, как и любая задача в общей сессии ([startTask]).
        sessionLock.lock()
        defer { sessionLock.unlock() }
        sharedSessionLocked(route: .direct, config: config, host: host, pins: pins)
            .dataTask(with: request).resume()
    }

    /// Сессия текущего маршрута. 🔐 Сменился маршрут (Tor ↔ напрямую) —
    /// прежняя сессия закрывается: её соединения шли бы старым путём.
    ///
    /// ⚠️ Только под [sessionLock] ([startTask]).
    private static func sharedSessionLocked(
        route: NetworkRoute, config: URLSessionConfiguration, host: String, pins: PinSet
    ) -> URLSession {
        if let shared, shared.route == route {
            return shared.session
        }
        shared?.session.invalidateAndCancel()
        let session = URLSession(configuration: config,
                                 delegate: PinningSessionDelegate(pins: pins, host: host),
                                 delegateQueue: nil)
        shared = (route, session)
        return session
    }
    #endif

    /// Отдаёт ли запрос сырые байты: скачивание вложения или медиа
    /// канала. По методу и пути, а не по Content-Type: заголовку сервера
    /// не доверяется решать, сколько памяти потратит клиент.
    static func isBinaryDownload(method: String, path: String) -> Bool {
        guard method.uppercased() == "GET" else { return false }
        if path.hasPrefix("/v1/attachments/") { return true }
        // Звено резервной копии с сервера — сырые байты (`AutoBackup`).
        if path.range(of: backupLinkPattern, options: .regularExpression) != nil { return true }
        return path.range(of: channelMediaPattern, options: .regularExpression) != nil
    }

    private static let backupLinkPattern = "^/v1/backups/[0-9]+$"

    private static let channelMediaPattern =
        "^/v1/channels/(feed|reader/[0-9a-f-]{36})/[0-9a-f-]{36}/media/[0-9a-f-]{36}$"
}

/// Часы телефона против часов сервера — для подсказки «проверьте время»:
/// подписи запросов с неверным временем сервер отвергает.
enum ClockCheck {
    private static let lock = NSLock()
    nonisolated(unsafe) private static var skew: TimeInterval = 0

    /// Расходятся ли часы больше чем на 5 минут.
    static var off: Bool {
        lock.lock(); defer { lock.unlock() }
        return abs(skew) > 300
    }

    /// Разбор заголовка `Date`. Один на всё приложение: прежде он
    /// создавался заново на каждый ответ сервера. Используется под `lock`.
    private static let formatter: DateFormatter = {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(identifier: "GMT")
        formatter.dateFormat = "EEE, dd MMM yyyy HH:mm:ss zzz"
        return formatter
    }()

    static func observe(_ header: String?) {
        guard let header else { return }
        lock.lock()
        defer { lock.unlock() }
        guard let server = formatter.date(from: header) else { return }
        skew = Date().timeIntervalSince(server)
    }
}

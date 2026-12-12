// SPDX-License-Identifier: Apache-2.0

import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
#if canImport(Network)
import Network
#endif

/// Куда сейчас идёт сеть приложения (аналог `NetworkProxy` на Android).
///
/// 🔐 Отказ — в закрытую сторону: выбран Tor, но он не готов — запрос
/// не уходит вовсе, а не уходит напрямую. Прямой запрос при включённом
/// Tor выдал бы адрес человека.
enum NetworkRoute: Equatable, Sendable {
    /// Напрямую.
    case direct
    /// SOCKS5-прокси, указанный человеком.
    case socks(host: String, port: UInt16)
    /// Встроенный Tor: мост на 127.0.0.1 с логином на запуск. `front` —
    /// адрес, по которому идти к серверу открытым HTTP через мост, а TLS с
    /// пиннингом ведёт мост сам, заранее (`frontBase`); nil — TLS ведёт
    /// платформа.
    case tor(port: UInt16, isolatedPort: UInt16, username: String, password: String, front: String?)
    /// Выбран Tor, но он ещё не готов: сеть закрыта.
    case closed

    private static let lock = NSLock()
    nonisolated(unsafe) private static var _current: NetworkRoute = .closed

    /// Текущий маршрут. До открытия базы — закрыт: выбор человека лежит
    /// в зашифрованной базе, и раньше его прочитать нечем.
    static var current: NetworkRoute {
        get { lock.lock(); defer { lock.unlock() }; return _current }
        set { lock.lock(); _current = newValue; lock.unlock() }
    }

    /// Мост прямого подключения (`DirectFront` ядра): анонимные запросы
    /// напрямую — по TLS, открытому заранее, через SOCKS5 на 127.0.0.1.
    struct DirectFront: Equatable, Sendable {
        let port: UInt16
        let username: String
        let password: String
        /// `http://api.gasapp.invalid:80` — 🔐 мимо моста никуда не ведёт.
        let front: URL
    }

    nonisolated(unsafe) private static var _directFront: DirectFront?

    /// Запущенный мост прямого подключения; nil — анонимные запросы
    /// напрямую ведёт платформа, как прежде.
    static var directFront: DirectFront? {
        get { lock.lock(); defer { lock.unlock() }; return _directFront }
        set { lock.lock(); _directFront = newValue; lock.unlock() }
    }

    /// Настройка сессии и адрес сервера для запроса — одним снимком.
    ///
    /// Напрямую анонимный запрос идёт через мост прямого подключения, если
    /// он запущен: TLS до сервера открыт заранее, запросу — один круг.
    /// 🔐 Адрес моста и прокси до него — из одного снимка: открытый HTTP без
    /// моста не уйдёт. nil — сеть закрыта.
    func plan(
        anonymous: Bool, group: UInt32, server: URL
    ) -> (config: URLSessionConfiguration, base: URL)? {
        if anonymous, self == .direct, let direct = Self.directFront {
            guard let config = Self.apply(socks: "127.0.0.1", port: direct.port,
                                          credentials: (direct.username, direct.password),
                                          to: Self.baseConfiguration())
            else { return nil }
            config.timeoutIntervalForRequest = 20
            return (config, Self.grouped(direct.front, group: group))
        }
        guard let config = configuration(anonymous: anonymous) else { return nil }
        // 🔐 Номер группы — только в имени моста: к настоящему серверу
        // приложение обращается по его имени, и в запрос номер не попадает.
        guard let front = frontBase else { return (config, server) }
        return (config, Self.grouped(front, group: group))
    }

    /// Имя моста с номером группы (`g7.api.gasapp.invalid`): анонимные
    /// запросы одного разговора мост ведёт одной цепочкой Tor вместо
    /// постройки на каждый (см. `HttpRequest::group` в ядре).
    static func grouped(_ base: URL, group: UInt32) -> URL {
        guard group != 0,
              var parts = URLComponents(url: base, resolvingAgainstBaseURL: false),
              let host = parts.host
        else { return base }
        parts.host = "g\(group).\(host)"
        return parts.url ?? base
    }

    /// Общая часть настройки сессии.
    ///
    /// 🔐 Сессия «эфемерная»: без кеша, cookie и сохранённых учётных
    /// данных — на диске не остаётся следов запросов.
    private static func baseConfiguration() -> URLSessionConfiguration {
        let config = URLSessionConfiguration.ephemeral
        config.urlCache = nil
        config.httpCookieStorage = nil
        config.httpShouldSetCookies = false
        config.urlCredentialStorage = nil
        config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        // С запасом на Tor: построение цепочки занимает секунды.
        config.timeoutIntervalForRequest = 45
        config.timeoutIntervalForResource = 20 * 60
        #if !os(Linux)
        config.waitsForConnectivity = false
        #endif
        return config
    }

    /// Настройка сессии под маршрут; nil — сеть закрыта.
    func configuration(anonymous: Bool) -> URLSessionConfiguration? {
        let config = Self.baseConfiguration()

        switch self {
        case .closed:
            return nil
        case .direct:
            // Напрямую сервер отвечает за доли секунды: 20 с без ответа —
            // уже сбой, а не медленная сеть (через Tor — 45 с, см. выше).
            config.timeoutIntervalForRequest = 20
            return config
        case let .socks(host, port):
            return Self.apply(socks: host, port: port, credentials: nil, to: config)
        case let .tor(port, isolatedPort, username, password, _):
            // 🔐 Анонимный запрос — через порт, где каждое соединение
            // получает свою цепочку: соседние анонимные запросы сервер
            // не свяжет между собой.
            return Self.apply(socks: "127.0.0.1", port: anonymous ? isolatedPort : port,
                              credentials: (username, password), to: config)
        }
    }

    /// Адрес сервера, если TLS до него ведёт мост встроенного Tor
    /// (`http://api.gasapp.invalid:80`); nil — `https` сборки.
    ///
    /// 🔐 Открытый HTTP — только до моста на 127.0.0.1, через SOCKS5 с
    /// паролем. Зона `.invalid` в DNS не существует: мимо моста такой адрес
    /// никуда не ведёт, а не уходит открытым в интернет.
    var frontBase: URL? {
        guard case let .tor(_, _, _, _, front) = self, let front else { return nil }
        return URL(string: front)
    }

    private static func apply(
        socks host: String, port: UInt16, credentials: (String, String)?,
        to config: URLSessionConfiguration
    ) -> URLSessionConfiguration? {
        #if canImport(Network) && !os(Linux)
        guard let nwPort = NWEndpoint.Port(rawValue: port) else { return nil }
        var proxy = ProxyConfiguration(socksv5Proxy: .hostPort(host: NWEndpoint.Host(host), port: nwPort))
        if let credentials {
            proxy.applyCredential(username: credentials.0, password: credentials.1)
        }
        // 🔐 Без отката на прямое соединение: недоступный прокси — сбой
        // сети, а не запрос в обход.
        proxy.allowFailover = false
        config.proxyConfigurations = [proxy]
        return config
        #else
        return nil
        #endif
    }
}

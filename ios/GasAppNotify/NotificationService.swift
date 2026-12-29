// SPDX-License-Identifier: Apache-2.0

import Foundation
import UserNotifications

/// Расширение уведомлений: забирает сообщения, когда само приложение
/// смахнуто из списка и iOS его не запускает.
///
/// ⚡ iOS запускает расширение на каждый пуш о сообщении (`mutable-content`)
/// на полминуты, и показывает уведомление, когда оно ответит. За это время
/// конверты забираются по токену — не расшифрованные, в общую копилку
/// (`WakeBox`), — сервер отмечает их дошедшими до телефона, и собеседник
/// видит вторую галочку. После PIN они на экране сразу, без сети.
///
/// 🔐 Прочесть сообщение здесь нечем: ключей без PIN на телефоне нет.
/// Уведомление остаётся прежним — «Новое сообщение», без текста и имени.
/// Дорога — та, что выбрана в приложении; не вышло через Tor — не пойдёт и
/// напрямую (`crates/gasapp-notify`).
final class NotificationService: UNNotificationServiceExtension {
    /// Сколько уведомление ждёт напрямую и через Tor. Дальше оно
    /// показывается, а приём доводится до конца, сколько iOS позволит.
    private static let holdDirect: TimeInterval = 4
    private static let holdTor: TimeInterval = 8
    /// Сколько всего даётся приёму: iOS снимает расширение через ~30 с.
    private static let budget: TimeInterval = 24
    /// Свёрнутое приложение iOS будит тем же пушем, и просыпается оно почти
    /// сразу. Столько приём через Tor ждёт его, чтобы не строить лишних
    /// цепочек, — и начинает сам.
    private static let appWakesWithin: TimeInterval = 0.25
    /// А столько ещё смотрит: проснулось позже — показать уведомление, не
    /// дожидаясь своего приёма.
    private static let appWatchedFor: TimeInterval = 1.5

    private var reply: Reply?

    override func didReceive(_ request: UNNotificationRequest,
                             withContentHandler contentHandler: @escaping (UNNotificationContent) -> Void) {
        let arrived = Date()
        guard let errand = WakeBox.errand(), let spool = WakeBox.spool else {
            contentHandler(request.content)
            return
        }
        // Пустое содержимое — уведомления нет вовсе. Разрешает это право
        // `usernotifications.filtering`; без него `hidesNotification` не
        // ставится (`Push.mayHide`).
        let reply = Reply(contentHandler, errand.hidesNotification ? UNNotificationContent() : request.content)
        self.reply = reply

        var hold = Self.holdDirect
        if case .tor = errand.route { hold = Self.holdTor }
        DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + hold) { reply.send() }
        DispatchQueue.global(qos: .userInitiated).async {
            if case .tor = errand.route {
                if Self.appWoke(since: arrived, within: Self.appWakesWithin) {
                    reply.send()
                    return
                }
                DispatchQueue.global(qos: .userInitiated).async {
                    if Self.appWoke(since: arrived, within: Self.appWatchedFor) { reply.send() }
                }
            }
            if let wake = Self.wake(errand, spool: spool, arrived: arrived) {
                _ = try? wakeFetch(errand: wake)
            }
            reply.send()
        }
    }

    /// iOS забирает время: показать, что есть.
    override func serviceExtensionTimeWillExpire() {
        reply?.send()
    }

    /// Проснулось ли приложение от этого же пуша. Отметка чуть раньше — тоже
    /// от него: приложение могло опередить расширение.
    private static func appWoke(since arrived: Date, within seconds: TimeInterval) -> Bool {
        let deadline = arrived.addingTimeInterval(seconds)
        repeat {
            if WakeBox.isAwake(since: arrived.addingTimeInterval(-1)) { return true }
            Thread.sleep(forTimeInterval: 0.05)
        } while Date() < deadline
        return false
    }

    private static func wake(_ errand: WakeBox.Errand, spool: URL, arrived: Date) -> WakeErrand? {
        let route: WakeRoute
        switch errand.route {
        case .direct:
            route = .direct
        case let .socks(host, port):
            route = .socks5(host: host, port: port)
        case let .tor(onion, bridges):
            // Выдержки ещё нет: Tor выбран только что. Напрямую — никогда.
            guard let excerpt = WakeBox.excerpt() else { return nil }
            route = .tor(onion: onion, bridges: bridges, excerpt: excerpt)
        }
        let left = budget - Date().timeIntervalSince(arrived)
        return WakeErrand(
            serverHost: errand.serverHost,
            serverPort: errand.serverPort,
            pins: errand.pins,
            pinsExpireMillis: errand.pinsExpireMillis,
            route: route,
            deviceId: errand.device,
            token: errand.token,
            spoolDir: spool.path,
            workDir: workDirectory.path,
            withinMillis: UInt32(max(1, left) * 1000)
        )
    }

    /// Состояние Tor — в своём контейнере расширения, не в общем: общий файл
    /// под замком, оставленный уснувшим процессом, iOS считает ошибкой.
    private static let workDirectory: URL = {
        let base = FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask)[0]
        let dir = base.appendingPathComponent("tor", isDirectory: true)
        try? FileManager.default.createDirectory(
            at: dir, withIntermediateDirectories: true,
            attributes: [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication,
                         .posixPermissions: 0o700])
        return dir
    }()
}

/// Ответ iOS — ровно один, кто бы ни успел первым: приём, предел ожидания
/// или сама система.
private final class Reply: @unchecked Sendable {
    private let lock = NSLock()
    private var handler: ((UNNotificationContent) -> Void)?
    private let content: UNNotificationContent

    init(_ handler: @escaping (UNNotificationContent) -> Void, _ content: UNNotificationContent) {
        self.handler = handler
        self.content = content
    }

    func send() {
        lock.lock()
        let handler = self.handler
        self.handler = nil
        lock.unlock()
        handler?(content)
    }
}

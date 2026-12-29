// SPDX-License-Identifier: Apache-2.0

import UIKit

/// ⚡ Пуш о новом сообщении будит свёрнутое приложение (`content-available`
/// в пуше, режим `remote-notification` в Info.plist), и сообщение
/// приходит, пока человек ещё не нажал на уведомление.
///
/// База открыта (первые секунды фона, до автоблокировки) — сообщения
/// забираются и расшифровываются сразу, и после нажатия они уже на экране.
/// Заперта — конверты забираются по токену уведомлений, не расшифрованные
/// (`LockedInbox`): расшифровка — при входе по PIN, без сети. 🔐 Ключей для
/// чтения без PIN нет и не будет. В обоих случаях собеседник видит вторую
/// галочку: сообщение на телефоне.
///
/// Через Tor попутно строится общая цепочка к серверу — ею же идёт первый
/// приём после входа, без новой встречи с onion-сервисом.
///
/// 🔐 Пуш строит только общую цепочку подписанных запросов — ею и так ходит
/// приём этого устройства, сервер знает, чей он. Анонимные изоляции для
/// запечатанных конвертов по пушу не строятся (`tor_push_wake`): цепочки,
/// появившиеся через секунду после пуша этому устройству, сервер связал бы
/// с ним.
///
/// Нагрузка пуша прежняя и постоянная, без данных: `content-available`
/// лишь разрешает iOS разбудить приложение. iOS решает сама — и не будит
/// закрытое смахиванием приложение и в режиме энергосбережения: тогда
/// очередь забирает расширение уведомлений (`ios/GasAppNotify`), а если
/// уведомления запрещены в настройках iPhone — экран PIN, когда приложение
/// откроют.
@MainActor
final class PushWake {
    static let shared = PushWake()

    /// С какого времени приложение в фоне (`AppModel`); `nil` — на экране.
    var awaySince: Date?
    /// Когда пуш в последний раз построил общую цепочку.
    private var warmedAt: Date?
    private var running: Task<Void, Never>?
    /// Пока шло это пробуждение, пришёл ещё пуш: забрать и его сообщение.
    private var again = false
    private var waiting: [(UIBackgroundFetchResult) -> Void] = []

    /// Столько общая цепочка, построенная пушем, считается живой при входе:
    /// iOS усыпляет приложение сразу после пробуждения, а сокеты и NAT
    /// оператора забывают соединение за минуты (`AppModel.staleNetworkAfter`).
    private static let freshFor: TimeInterval = 60
    /// Пробуждению iOS даёт около 30 секунд — с запасом.
    private static let budget: TimeInterval = 24
    /// Дольше в фоне — прежние цепочки мертвы, общая строится новая.
    private static let staleAfter: TimeInterval = 120

    /// Общую цепочку только что построил пуш: вход после долгого фона
    /// сбрасывает всё, кроме неё (`tor_network_changed_keep_shared`).
    var sharedChainFresh: Bool {
        warmedAt.map { Date().timeIntervalSince($0) < Self.freshFor } ?? false
    }

    /// Пуш пришёл (`AppDelegate`). На экране — просто приём сейчас.
    func woke(_ completion: @escaping (UIBackgroundFetchResult) -> Void) {
        WakeBox.noteAwake()
        guard UIApplication.shared.applicationState == .background else {
            Inbox.shared.hurry()
            completion(.noData)
            return
        }
        // Процесс мог запустить сам пуш: сцены нет, и о фоне сказать некому.
        torAppForeground(foreground: false)
        NetworkController.shared.setForeground(false)
        waiting.append(completion)
        guard running == nil else {
            again = true
            return
        }
        let deadline = Date().addingTimeInterval(Self.budget)
        running = Task { [weak self] in
            var got = false
            repeat {
                self?.again = false
                if await self?.receive(until: deadline) == true { got = true }
            } while self?.again == true && Date() < deadline.addingTimeInterval(-6)
            self?.finish(got ? .newData : .noData)
        }
    }

    private func finish(_ result: UIBackgroundFetchResult) {
        running = nil
        let done = waiting
        waiting = []
        done.forEach { $0(result) }
    }

    /// Забирает пришедшее; `true` — что-то пришло.
    private func receive(until deadline: Date) async -> Bool {
        let started = Date()
        let protected = UIApplication.shared.isProtectedDataAvailable
        let viaTor = (try? await Background.run {
            NetworkController.shared.wakeForPush(protectedData: protected)
        }) ?? false
        let unlocked = (try? CoreStore.shared.current()) != nil

        if viaTor {
            // Цепочки, построенные до фона, мертвы, если фон был долгим (или
            // прошлое пробуждение было давно).
            let alive = max(awaySince ?? started, warmedAt ?? .distantPast)
            let stale = started.timeIntervalSince(alive) > Self.staleAfter
            // База открыта — и цепочки как при входе; заперта — только общая.
            if stale, unlocked { torNetworkChanged() }
            torPushWake(stale: stale && !unlocked)
        } else if started.timeIntervalSince(awaySince ?? started) > 20 {
            // Напрямую: соединение, открытое до фона, уже мертво.
            PlatformTransport.resetConnections()
        }
        defer {
            if viaTor {
                warmedAt = Date()
                // Узлы для расширения — свежими и у того, кто приложение
                // подолгу не открывает.
                WakeKeeper.shared.refreshExcerpt()
            }
        }

        let left = max(4, deadline.timeIntervalSinceNow - 4)
        guard unlocked else { return await LockedInbox.shared.fetch(upTo: left) > 0 }
        let before = Inbox.shared.revision
        await NetworkController.shared.awaitRoute(upTo: left)
        await Inbox.shared.receiveOnce()
        return Inbox.shared.revision != before
    }
}

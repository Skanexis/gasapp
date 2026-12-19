// SPDX-License-Identifier: Apache-2.0

import UIKit

/// ⚡ Пуш о новом сообщении будит свёрнутое приложение (`content-available`
/// в пуше, режим `remote-notification` в Info.plist): пока человек видит
/// уведомление и тянется к нему, Tor уже строит общую цепочку к серверу.
/// Нажал — приём очереди идёт по готовой цепочке и с открытым заранее
/// потоком, без новой встречи с onion-сервисом (секунды через Tor).
///
/// База ещё открыта (первые секунды фона, до автоблокировки) — сообщения
/// забираются и расшифровываются сразу, и после нажатия они уже на экране.
/// Заперта — только цепочка: 🔐 ключей для приёма без PIN нет и не будет.
///
/// 🔐 Пуш строит только общую цепочку подписанных запросов — ею и так ходит
/// приём этого устройства, сервер знает, чей он. Анонимные изоляции для
/// запечатанных конвертов по пушу не строятся (`tor_push_wake`): цепочки,
/// появившиеся через секунду после пуша этому устройству, сервер связал бы
/// с ним.
///
/// Нагрузка пуша прежняя и постоянная, без данных: `content-available`
/// лишь разрешает iOS разбудить приложение. iOS решает сама — и не будит
/// закрытое смахиванием приложение и в режиме энергосбережения: тогда всё
/// как прежде, вход строит цепочку сам.
@MainActor
final class PushWake {
    static let shared = PushWake()

    /// С какого времени приложение в фоне (`AppModel`); `nil` — на экране.
    var awaySince: Date?
    /// Когда пуш в последний раз построил общую цепочку.
    private var warmedAt: Date?
    private var running: Task<Void, Never>?
    private var waiting: [(UIBackgroundFetchResult) -> Void] = []

    /// Столько общая цепочка, построенная пушем, считается живой при входе:
    /// iOS усыпляет приложение сразу после пробуждения, а сокеты и NAT
    /// оператора забывают соединение за минуты (`AppModel.staleNetworkAfter`).
    private static let freshFor: TimeInterval = 60
    /// Пробуждению iOS даёт около 30 секунд — с запасом.
    private static let budget: TimeInterval = 22
    /// Дольше в фоне — прежние цепочки мертвы, общая строится новая.
    private static let staleAfter: TimeInterval = 120

    /// Общую цепочку только что построил пуш: вход после долгого фона
    /// сбрасывает всё, кроме неё (`tor_network_changed_keep_shared`).
    var sharedChainFresh: Bool {
        warmedAt.map { Date().timeIntervalSince($0) < Self.freshFor } ?? false
    }

    /// Пуш пришёл (`AppDelegate`). На экране — просто приём сейчас.
    func woke(_ completion: @escaping (UIBackgroundFetchResult) -> Void) {
        guard UIApplication.shared.applicationState == .background else {
            Inbox.shared.hurry()
            completion(.noData)
            return
        }
        waiting.append(completion)
        guard running == nil else { return }
        running = Task { [weak self] in
            let result = await self?.warm() ?? .noData
            self?.finish(result)
        }
    }

    private func finish(_ result: UIBackgroundFetchResult) {
        running = nil
        let done = waiting
        waiting = []
        done.forEach { $0(result) }
    }

    private func warm() async -> UIBackgroundFetchResult {
        let started = Date()
        let protected = UIApplication.shared.isProtectedDataAvailable
        let viaTor = (try? await Background.run {
            NetworkController.shared.wakeForPush(protectedData: protected)
        }) ?? false
        guard viaTor else { return .noData }

        // Цепочки, построенные до фона, мертвы, если фон был долгим (или
        // прошлое пробуждение было давно).
        let alive = max(awaySince ?? started, warmedAt ?? .distantPast)
        let stale = started.timeIntervalSince(alive) > Self.staleAfter
        let unlocked = (try? CoreStore.shared.current()) != nil

        if unlocked {
            // База открыта: приём — как при входе, и цепочки — как при входе.
            if stale { torNetworkChanged() }
            torPushWake(stale: false)
            let before = Inbox.shared.revision
            await NetworkController.shared.awaitRoute(upTo: Self.budget - 6)
            await Inbox.shared.receiveOnce()
            warmedAt = Date()
            return Inbox.shared.revision != before ? .newData : .noData
        }

        torPushWake(stale: stale)
        warmedAt = Date()
        // Дать цепочке построиться: пробуждение кончится — iOS усыпит
        // приложение, и постройка встанет. Нажали раньше — дальше вход.
        let deadline = started.addingTimeInterval(Self.budget)
        while Date() < deadline,
              UIApplication.shared.applicationState == .background,
              !Task.isCancelled {
            try? await Task.sleep(nanoseconds: 500_000_000)
        }
        warmedAt = Date()
        return .noData
    }
}

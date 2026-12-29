// SPDX-License-Identifier: Apache-2.0

import Foundation
import UIKit

/// ⚡ Вторая галочка, пока собеседник не открыл приложение.
///
/// Его телефон забирает сообщение по пушу, не расшифровывая
/// (`LockedInbox`), и сервер это знает. Здесь отправитель спрашивает —
/// анонимно, по одной переписке, её же цепочкой Tor
/// (`Messenger.awaitReached`). Вопрос держится на узле и отвечает в миг,
/// когда телефон забрал сообщение: обычно через секунду-две после
/// отправки.
///
/// Собеседник в приложении — квитанция «доставлено» приходит раньше, и
/// спрашивать нечего: поэтому первый вопрос — чуть погодя.
///
/// 🔋 Только на экране; молчит телефон собеседника — вопросы всё реже, до
/// раза в пять минут. Новое сообщение или возврат в приложение — снова
/// сразу.
@MainActor
final class ReachWatcher {
    static let shared = ReachWatcher()

    /// Одновременно — не больше стольких переписок: каждая — своя цепочка.
    private static let atOnce = 3

    private var asking: [String: Task<Void, Never>] = [:]
    /// Ждут следующего вопроса: повод пришёл — спросить сейчас.
    private var resting: Set<String> = []
    private var soon: Task<Void, Never>?

    private init() {}

    /// Сообщение ушло, приложение открыто, связь вернулась.
    func kick(after seconds: Double = 1.5) {
        soon?.cancel()
        soon = Task { [weak self] in
            try? await Task.sleep(nanoseconds: UInt64(seconds * 1_000_000_000))
            guard !Task.isCancelled else { return }
            await self?.look()
        }
    }

    /// Приложение заперли или свернули.
    func stop() {
        soon?.cancel()
        soon = nil
        asking.values.forEach { $0.cancel() }
        asking = [:]
        resting = []
    }

    private func look() async {
        guard let messenger = try? CoreStore.shared.current() else { return }
        let peers = (try? await Background.run {
            try messenger.reachPeers(nowMillis: CoreStore.nowMillis)
        }) ?? []
        for peer in peers {
            if let running = asking[peer] {
                guard resting.contains(peer) else { continue }
                running.cancel()
                resting.remove(peer)
                asking[peer] = nil
            }
            guard asking.count < Self.atOnce else { break }
            asking[peer] = Task { [weak self] in
                await self?.ask(peer)
                guard !Task.isCancelled else { return }
                self?.asking[peer] = nil
                // Место освободилось — следующей переписке.
                if peers.count > Self.atOnce { self?.kick(after: 1) }
            }
        }
    }

    private func ask(_ peer: String) async {
        var quiet = 0
        var failed = 0
        while !Task.isCancelled, UIApplication.shared.applicationState != .background {
            let route = NetworkRoute.current
            let pause: Double
            if route == .closed {
                pause = 2
            } else {
                guard let messenger = try? CoreStore.shared.current() else { return }
                // Платформа ждёт ответа напрямую 20 с, через Tor — 45.
                let wait: UInt32 = route == .direct ? 12 : 20
                let reach = try? await Background.run {
                    try messenger.awaitReached(peerUsername: peer, waitSecs: wait,
                                               nowMillis: CoreStore.nowMillis)
                }
                guard !Task.isCancelled else { return }
                if let reach {
                    failed = 0
                    if reach.delivered > 0 {
                        quiet = 0
                        Inbox.shared.outboxChanged()
                    }
                    if reach.waiting == 0 { return }
                    quiet += 1
                    pause = quiet == 1 ? 1 : min(300, 5 * pow(2, Double(quiet - 1)))
                } else {
                    // Сети нет либо узел прежней версии.
                    failed += 1
                    pause = min(300, 5 * pow(3, Double(failed - 1)))
                }
            }
            resting.insert(peer)
            try? await Task.sleep(nanoseconds: UInt64(pause * 1_000_000_000))
            guard !Task.isCancelled else { return }
            resting.remove(peer)
        }
    }
}

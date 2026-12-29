// SPDX-License-Identifier: Apache-2.0

import Foundation
import UIKit

/// Очередь отправки — доставщик (ядро: `queueMessage`, `flushOutbox`).
///
/// Сообщение записывается в базу сразу, «отправляется», без сети
/// (`ChatScreen.send`). Отсюда очередь уходит по порядку: сразу после
/// записи, после каждого удачного приёма, при появлении сети. Нет сети —
/// повтор сам: секунда, затем всё реже, до минуты (🔋 радио без сети
/// не будится каждые три секунды бесконечно). Любой зов извне — новое
/// сообщение, приём, вернувшаяся сеть — снова сразу и часто. Не ушло за
/// сутки — ядро ставит «не отправлено», и человек повторяет нажатием.
/// Сбои сети сами «не отправлено» не ставят, сколько бы их ни было.
///
/// Один проход за раз: зов посреди прохода — ещё один сразу после него.
@MainActor
final class Outbox {
    static let shared = Outbox()

    /// Сколько проходов идёт сейчас.
    ///
    /// ⚡ Прежде проход был строго один: пока первое сообщение летело
    /// через Tor (секунды), написанное следом ждало его конца и уходило
    /// с ним в одной серии — собеседник получал пачку. Теперь второй
    /// проход уходит сразу; ядро держит в переписке не больше двух серий
    /// в пути и не отдаёт одно сообщение двум (`CHAT_SERIES_PARALLEL`).
    private var running = 0
    /// Больше двух — это уже две цепочки Tor на переписку, а дальше
    /// выигрыша нет: шифрование всё равно идёт по порядку.
    private static let maxDrains = 2
    private var again = false
    private var retry: Task<Void, Never>?

    /// Первая пауза перед повтором после сбоя сети.
    private static let retrySeconds: Double = 1
    /// Пауза, когда сети ничего не мешало, а очередь не опустела (в
    /// переписку доставлял другой проход, серия упёрлась в предел): сразу
    /// следом, без роста паузы. Прежде и это ждало 3 с, 6, 12… до минуты —
    /// сообщения, написанные подряд, «висели».
    private static let followUpSeconds: Double = 0.3
    /// Сколько быстрых повторов подряд без доставленного: дальше — обычная
    /// растущая пауза (очередь не двигается — крутить её впустую незачем).
    private static let maxFollowUps = 5
    private var followUps = 0
    /// Потолок паузы между повторами.
    private static let maxRetrySeconds: Double = 60
    /// ⚡ Потолок, пока приложение на экране: на мобильной сети обрывы
    /// короткие (сменилась вышка, сигнал пропал на секунды), и пауза в
    /// полминуты-минуту после них — «отправка висит». Так же у Telegram
    /// (переподключение — не реже раза в 5 с). В фоне — прежняя минута:
    /// радио не будится зря.
    private static let onScreenMaxRetrySeconds: Double = 5
    /// Пауза до следующего повтора; растёт, пока очередь не уходит.
    private var retryDelay: Double = Outbox.retrySeconds

    /// Доставить очередь сейчас.
    func kick() {
        // Зов извне — сеть вернулась, новое сообщение: повторы снова частые.
        retryDelay = Self.retrySeconds
        followUps = 0
        start()
    }

    private func start() {
        retry?.cancel()
        retry = nil
        if running >= Self.maxDrains {
            again = true
            return
        }
        running += 1
        Task { await drain() }
    }

    private func drain() async {
        defer { running -= 1 }
        var needRetry = false
        var followUp = false
        repeat {
            again = false
            guard let messenger = try? CoreStore.shared.current() else { return }
            do {
                let report = try await Background.run {
                    try messenger.flushOutboxReporting(nowMillis: CoreStore.nowMillis, listener: DeliverySignal())
                }
                if report.sent > 0 {
                    retryDelay = Self.retrySeconds
                    followUps = 0
                    // Сервер ответил — «Нет связи» больше не правда.
                    Inbox.shared.serverReachable()
                }
                if report.sent > 0 || report.failed > 0 {
                    // Галочки и «не отправлено» — на экран сразу.
                    Inbox.shared.outboxChanged()
                }
                if report.sent > 0 {
                    // Вторая галочка — и пока собеседник не открыл приложение.
                    ReachWatcher.shared.kick()
                    // Копии своим устройствам и сверка журнала — следом, в
                    // фоне: ядро пропускает вперёд следующие отправки.
                    Background.detach { _ = try? messenger.runPostSend(nowMillis: CoreStore.nowMillis) }
                }
                needRetry = report.offline || report.remaining > 0
                followUp = !report.offline && report.remaining > 0
            } catch {
                needRetry = true
                followUp = false
            }
        } while again
        // 🔋 Сети нет вовсе — повторять незачем: вернувшаяся сеть зовёт
        // `kick()` сама (`NetworkController`).
        if needRetry && Inbox.shared.deviceOnline { scheduleRetry(followUp: followUp) }
    }

    /// ⚡ Пишут в несколько чатов подряд: где ушло — галочка сразу, а не
    /// когда закончит самая медленная из переписок.
    private final class DeliverySignal: OutboxListener, @unchecked Sendable {
        func delivered() {
            Task { @MainActor in Inbox.shared.outboxChanged() }
        }
    }

    private func scheduleRetry(followUp: Bool) {
        retry?.cancel()
        let wait: Double
        if followUp && followUps < Self.maxFollowUps {
            followUps += 1
            wait = Self.followUpSeconds
        } else {
            let onScreen = UIApplication.shared.applicationState == .active
            let cap = onScreen ? Self.onScreenMaxRetrySeconds : Self.maxRetrySeconds
            wait = min(cap, retryDelay)
            retryDelay = min(cap, retryDelay * 2)
        }
        retry = Task { [weak self] in
            try? await Task.sleep(nanoseconds: UInt64(wait * 1_000_000_000))
            guard !Task.isCancelled else { return }
            self?.start()
        }
    }
}

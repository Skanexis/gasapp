// SPDX-License-Identifier: Apache-2.0

import Foundation

/// Очередь отправки — доставщик (ядро: `queueMessage`, `flushOutbox`).
///
/// Сообщение записывается в базу сразу, «отправляется», без сети
/// (`ChatScreen.send`). Отсюда очередь уходит по порядку: сразу после
/// записи, после каждого удачного приёма, при появлении сети. Нет сети —
/// повтор сам: 3 секунды, затем всё реже, до минуты (🔋 радио без сети
/// не будится каждые три секунды бесконечно). Любой зов извне — новое
/// сообщение, приём, вернувшаяся сеть — снова сразу и часто. Не ушло за
/// пять минут — ядро ставит «не отправлено», и человек повторяет нажатием.
///
/// Один проход за раз: зов посреди прохода — ещё один сразу после него.
@MainActor
final class Outbox {
    static let shared = Outbox()

    private var running = false
    private var again = false
    private var retry: Task<Void, Never>?

    /// Первая пауза перед повтором, пока сети нет или очередь не опустела.
    private static let retrySeconds: Double = 3
    /// Потолок паузы между повторами.
    private static let maxRetrySeconds: Double = 60
    /// Пауза до следующего повтора; растёт, пока очередь не уходит.
    private var retryDelay: Double = Outbox.retrySeconds

    /// Доставить очередь сейчас.
    func kick() {
        // Зов извне — сеть вернулась, новое сообщение: повторы снова частые.
        retryDelay = Self.retrySeconds
        start()
    }

    private func start() {
        retry?.cancel()
        retry = nil
        if running {
            again = true
            return
        }
        running = true
        Task { await drain() }
    }

    private func drain() async {
        defer { running = false }
        var needRetry = false
        repeat {
            again = false
            guard let messenger = try? CoreStore.shared.current() else { return }
            do {
                let report = try await Background.run {
                    try messenger.flushOutbox(nowMillis: CoreStore.nowMillis)
                }
                if report.sent > 0 {
                    retryDelay = Self.retrySeconds
                    // Сервер ответил — «Нет связи» больше не правда.
                    Inbox.shared.serverReachable()
                }
                if report.sent > 0 || report.failed > 0 {
                    // Галочки и «не отправлено» — на экран сразу.
                    Inbox.shared.outboxChanged()
                }
                if report.sent > 0 {
                    // Копии своим устройствам и сверка журнала — следом, в
                    // фоне: ядро пропускает вперёд следующие отправки.
                    Background.detach { _ = try? messenger.runPostSend(nowMillis: CoreStore.nowMillis) }
                }
                needRetry = report.offline || report.remaining > 0
            } catch {
                needRetry = true
            }
        } while again
        // 🔋 Сети нет вовсе — повторять незачем: вернувшаяся сеть зовёт
        // `kick()` сама (`NetworkController`).
        if needRetry && Inbox.shared.deviceOnline { scheduleRetry() }
    }

    private func scheduleRetry() {
        retry?.cancel()
        let wait = retryDelay
        retryDelay = min(Self.maxRetrySeconds, retryDelay * 2)
        retry = Task { [weak self] in
            try? await Task.sleep(nanoseconds: UInt64(wait * 1_000_000_000))
            guard !Task.isCancelled else { return }
            self?.start()
        }
    }
}

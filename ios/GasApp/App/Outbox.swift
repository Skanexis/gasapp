// SPDX-License-Identifier: Apache-2.0

import Foundation

/// Очередь отправки — доставщик (ядро: `queueMessage`, `flushOutbox`).
///
/// Сообщение записывается в базу сразу, «отправляется», без сети
/// (`ChatScreen.send`). Отсюда очередь уходит по порядку: сразу после
/// записи, после каждого удачного приёма, при появлении сети. Нет сети —
/// повтор каждые несколько секунд, сам. Не ушло за пять минут — ядро
/// ставит «не отправлено», и человек повторяет нажатием.
///
/// Один проход за раз: зов посреди прохода — ещё один сразу после него.
@MainActor
final class Outbox {
    static let shared = Outbox()

    private var running = false
    private var again = false
    private var retry: Task<Void, Never>?

    /// Пауза перед повтором, пока сети нет или очередь не опустела.
    private static let retrySeconds: Double = 3

    /// Доставить очередь сейчас.
    func kick() {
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
        if needRetry { scheduleRetry() }
    }

    private func scheduleRetry() {
        retry?.cancel()
        retry = Task { [weak self] in
            try? await Task.sleep(nanoseconds: UInt64(Self.retrySeconds * 1_000_000_000))
            guard !Task.isCancelled else { return }
            self?.kick()
        }
    }
}

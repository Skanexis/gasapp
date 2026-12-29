// SPDX-License-Identifier: Apache-2.0

import Dispatch
import Foundation
import os

/// Сводки замеров скорости — на сервер мониторинга, пока скорость
/// доводится (решение владельца, 2026-12-05; `gasapp-ffi/src/perf.rs`).
///
/// Через минуту после входа, затем раз в 10 минут, пока приложение
/// открыто, и при уходе в фон ядро отправляет накопленное одной анонимной сводкой: длительности этапов по
/// маршруту сети (Tor, напрямую, свой прокси). 🔐 Ни аккаунта, ни
/// устройства, ни имён — см. `PrivacyInfo.xcprivacy` (Performance Data,
/// не связано с человеком).
@MainActor
final class PerfReports {
    static let shared = PerfReports()

    private var loop: Task<Void, Never>?

    /// Как часто отправлять, пока приложение открыто.
    private static let every: UInt64 = 600_000_000_000
    /// Первая отправка — скоро: приложение чаще открывают на минуту-две, и
    /// сводка, отложенная до ухода в фон, гибла — iOS усыпляла приложение
    /// посреди запроса (замеры 2026-12-29: половина отправок не дошла).
    private static let firstAfter: UInt64 = 60_000_000_000

    private init() {}

    /// База открыта (`Inbox.start`).
    func start() {
        guard loop == nil else { return }
        loop = Task { [weak self] in
            var pause = Self.firstAfter
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: pause)
                pause = Self.every
                guard !Task.isCancelled else { return }
                self?.sendNow()
            }
        }
    }

    /// База закрыта (`Inbox.stop`).
    func stop() {
        loop?.cancel()
        loop = nil
    }

    /// Отправить накопленное сейчас — в фоне; нет сети — замеры остаются
    /// в ядре до следующего раза.
    func sendNow() {
        guard let messenger = try? CoreStore.shared.current() else { return }
        let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? ""
        noteMemory()
        Background.detach {
            _ = try? messenger.sendPerfReport(appVersion: version, nowMillis: CoreStore.nowMillis)
        }
    }

    /// Сколько памяти приложению ещё можно занять.
    ///
    /// 🔴 Этим отличается убийство за память от убийства сторожем
    /// главного потока: снаружи и то и другое — «приложение крашится».
    /// `os_proc_available_memory` отдаёт остаток до предела, который
    /// система назначила именно этому приложению, и стоит доли
    /// микросекунды.
    private func noteMemory() {
        #if os(iOS)
        let left = os_proc_available_memory()
        guard left > 0 else { return }
        perfAppEvent(event: .memoryLeft, value: UInt64(left / (1024 * 1024)))
        #endif
    }
}

/// ⚡ Отметка часов для замера длительности.
///
/// Не `Date()`: настенные часы сдвигает синхронизация времени и смена
/// поясов, и тогда замер вышел бы отрицательным или огромным.
/// `uptimeNanoseconds` только растёт, как `SystemClock.elapsedRealtime()`
/// на Android.
func perfMark() -> UInt64 {
    DispatchTime.now().uptimeNanoseconds
}

/// Сколько миллисекунд прошло с отметки [`perfMark`].
func elapsedMillis(since mark: UInt64) -> UInt64 {
    let now = DispatchTime.now().uptimeNanoseconds
    guard now > mark else { return 0 }

    return (now - mark) / 1_000_000
}

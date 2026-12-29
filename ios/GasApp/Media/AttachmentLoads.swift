// SPDX-License-Identifier: Apache-2.0

import Foundation
import SwiftUI
import UIKit

/// Скачивание вложений, которые качаются по нажатию, — видео.
///
/// Живёт отдельно от экрана: пузырь ушёл за край или просмотр закрыли —
/// скачивание продолжается, и кольцо видно там, где на него смотрят.
///
/// 🔐 Скачанное — только в памяти и до блокировки (`clear`).
@MainActor
@Observable
final class AttachmentLoad {
    enum State { case idle, loading, ready, failed }

    fileprivate(set) var state: State = .idle
    fileprivate(set) var fraction = 0.0
    /// Готовое видео. Держится здесь, а не в `NSCache`: тот выбросил бы
    /// большой файл сразу, как его положили.
    @ObservationIgnored fileprivate(set) var data: Data?
    @ObservationIgnored fileprivate var sink: TransferSink?

    func cancel() {
        sink?.cancel()
        sink = nil
        guard state == .loading else { return }
        state = .idle
        fraction = 0
    }
}

@MainActor
final class AttachmentLoads {
    static let shared = AttachmentLoads()

    /// Больше готовых видео в памяти не держать.
    private static let maxHeld = 160 * 1024 * 1024

    private var loads: [Data: AttachmentLoad] = [:]
    private var memoryWarning: NSObjectProtocol?

    private init() {
        // Памяти мало — видео забываются первыми: их можно скачать снова, а
        // закрытое системой приложение потеряло бы и недописанное сообщение.
        memoryWarning = NotificationCenter.default.addObserver(
            forName: UIApplication.didReceiveMemoryWarningNotification, object: nil, queue: .main
        ) { _ in
            MainActor.assumeIsolated { AttachmentLoads.shared.forgetFinished() }
        }
    }

    /// Готовые, давние — первыми.
    private var finished: [Data] = []

    func load(for descriptor: Data) -> AttachmentLoad {
        if let known = loads[descriptor] { return known }
        let made = AttachmentLoad()
        loads[descriptor] = made
        return made
    }

    func start(_ descriptor: Data, info: FfiAttachmentInfo) {
        let load = load(for: descriptor)
        guard load.state == .idle || load.state == .failed,
              let messenger = try? CoreStore.shared.current(), let device = CoreStore.shared.deviceId else { return }
        load.state = .loading
        load.fraction = 0
        let sink = TransferSink(expected: Int64(clamping: info.size)) { part in
            Task { @MainActor in
                if load.state == .loading, part > load.fraction { load.fraction = part }
            }
        }
        load.sink = sink
        let location = info.location
        Task {
            // Tor ещё подключается (возврат из фона) — дождаться, а не
            // отказать сразу.
            await NetworkController.shared.awaitRoute(upTo: 30)
            guard !sink.isCancelled else { return }
            let bytes = try? await Background.run {
                try sink.downloading(location) {
                    try messenger.fetchAttachment(deviceId: device, descriptor: descriptor, nowMillis: CoreStore.nowMillis)
                }
            }
            // Отменили и начали заново либо приложение заперлось — это уже
            // чужой ответ.
            guard load.sink === sink else { return }
            load.sink = nil
            guard let bytes else {
                load.state = .failed
                return
            }
            load.data = bytes
            load.state = .ready
            keep(descriptor)
        }
    }

    /// Своё, только что отправленное: качать его обратно незачем.
    func put(_ descriptor: Data, _ bytes: Data) {
        let load = load(for: descriptor)
        load.data = bytes
        load.state = .ready
        keep(descriptor)
    }

    /// Запомнить готовое и забыть самое давнее, если видео стало много.
    private func keep(_ descriptor: Data) {
        finished.removeAll { $0 == descriptor }
        finished.append(descriptor)
        var held = finished.reduce(0) { $0 + (loads[$1]?.data?.count ?? 0) }
        while held > Self.maxHeld, finished.count > 1 {
            let oldest = finished.removeFirst()
            held -= loads[oldest]?.data?.count ?? 0
            loads[oldest]?.data = nil
            loads[oldest]?.state = .idle
        }
    }

    private func forgetFinished() {
        for key in finished {
            loads[key]?.data = nil
            loads[key]?.state = .idle
        }
        finished = []
    }

    /// 🔐 Блокировка и стирание: всё обрывается и забывается.
    func clear() {
        for load in loads.values {
            load.sink?.cancel()
            load.sink = nil
            load.data = nil
            load.state = .idle
        }
        loads = [:]
        finished = []
    }
}

/// Кадр-превью видео: до 16 КБ, качается сам, как только пузырь на экране.
@MainActor
enum AttachmentPreviews {
    static func image(_ descriptor: Data) async -> UIImage? {
        if let ready = AttachmentCache.shared.image(descriptor) { return ready }
        guard let messenger = try? CoreStore.shared.current() else { return nil }
        let bytes = (try? await Background.run { try messenger.fetchAttachmentPreview(descriptor: descriptor) }) ?? nil
        guard let bytes else { return nil }
        return await AttachmentCache.shared.prepared(descriptor, from: bytes)
    }
}

// SPDX-License-Identifier: Apache-2.0

import AVFoundation
import Foundation
import SwiftUI
import UIKit

/// Снимок, который ещё предстоит обрезать и сжать.
struct PhotoJob: Sendable {
    let data: Data
    let edits: PhotoEdits
    let quality: PhotoQuality
}

/// Видео, которое ещё предстоит обрезать и сжать.
struct VideoJob: Sendable {
    let url: URL
    let facts: VideoFacts
    let edits: VideoEdits
}

/// Вложение, которое уходит прямо сейчас (или не ушло — для повтора).
///
/// Фото и видео попадают сюда необработанными: пузырь появляется в переписке
/// по нажатию «Отправить», а сжатие идёт уже под кольцом загрузки.
struct PendingUpload: Identifiable, Equatable, Sendable {
    enum Kind: Sendable { case photo, video, voice, file }

    let id = UUID()
    let kind: Kind
    /// Готовые байты; у снимка и видео с заданием — пусто.
    var data = Data()
    let name: String
    /// Миллисекунды — у голосового и видео.
    var duration: UInt32 = 0
    var waveform: [UInt8] = []
    var caption = ""
    /// Картинка для пузыря, пока вложение уходит, — JPEG.
    var thumbnail: Data?
    var photo: PhotoJob?
    var video: VideoJob?
    let ticket = UploadTicket()

    /// Меняется только билет, а за ним пузырь следит сам: сравнивать байты
    /// при каждой перерисовке ленты незачем.
    static func == (left: PendingUpload, right: PendingUpload) -> Bool { left.id == right.id }

    /// Стереть временные файлы: вложение ушло или больше не нужно.
    @MainActor
    func cleanUp() {
        MediaFiles.remove(video?.url)
        ticket.dropPrepared()
    }
}

/// Ход одного вложения: что сейчас происходит, сколько сделано, отмена.
@MainActor
@Observable
final class UploadTicket {
    enum Stage: Equatable, Sendable { case waiting, preparing, sending }

    private(set) var stage: Stage = .waiting
    private(set) var fraction = 0.0
    /// Вес готового файла — виден, когда он известен.
    private(set) var bytes: Int64 = 0
    private(set) var cancelled = false

    @ObservationIgnored private var sink: TransferSink?
    @ObservationIgnored private var preparing: Task<URL, Error>?
    /// Убрать пузырь — задаёт переписка.
    @ObservationIgnored private var onCancel: () -> Void = {}
    /// Время, с которым вложение встало в переписку ядра: по нему экран узнаёт
    /// его в базе (`ChatScreen.refresh`).
    @ObservationIgnored private(set) var sentAt: Int64?
    /// Уже загруженный файл — его описание: не ушло само сообщение, и повтор
    /// файл заново не загружает.
    @ObservationIgnored var uploaded: Data?
    /// Уже сжатое видео: повтор после обрыва связи не сжимает заново.
    @ObservationIgnored private(set) var prepared: URL?

    nonisolated init() {}

    /// Перед новой попыткой. `onCancel` — человек нажал на крестик.
    func restart(onCancel: @escaping () -> Void) {
        stage = .waiting
        fraction = 0
        cancelled = false
        sentAt = nil
        self.onCancel = onCancel
    }

    func cancel() {
        cancelled = true
        preparing?.cancel()
        sink?.cancel()
        onCancel()
    }

    /// Приёмник хода загрузки — новый на каждую попытку.
    func startSending(_ size: Int) -> TransferSink {
        stage = .sending
        fraction = 0
        bytes = Int64(size)
        let sink = TransferSink { [weak self] part in
            Task { @MainActor in self?.advance(.sending, part) }
        }
        self.sink = sink
        return sink
    }

    private static var lastPosted: Int64 = 0

    /// Файл на сервере — сообщение встаёт в переписку. У соседних вложений
    /// время разное: по нему их и различают.
    func post() -> Int64 {
        let now = max(CoreStore.nowMillis, Self.lastPosted + 1)
        Self.lastPosted = now
        sentAt = now
        return now
    }

    /// Готовое к отправке видео: сжать либо взять уже сжатое.
    ///
    /// Приложение свернули — iOS отбирает видеокодек, и сжатие обрывается.
    /// Это не отказ: вернулись — начинаем снова.
    func prepare(_ job: VideoJob) async throws -> URL {
        if let prepared { return prepared }
        stage = .preparing
        for attempt in 0..<4 {
            fraction = 0
            let work = Task.detached(priority: .userInitiated) { [weak self] in
                try await VideoExporter.export(job.url, facts: job.facts, edits: job.edits) { part in
                    Task { @MainActor in self?.advance(.preparing, part) }
                }
            }
            preparing = work
            if cancelled { work.cancel() }
            do {
                let ready = try await work.value
                preparing = nil
                prepared = ready
                return ready
            } catch {
                preparing = nil
                let interrupted = (error as? AVError)?.code == .operationInterrupted
                    || UIApplication.shared.applicationState != .active
                guard interrupted, !cancelled, attempt < 3 else { throw error }
                while UIApplication.shared.applicationState != .active {
                    try await Task.sleep(for: .milliseconds(500))
                }
            }
        }
        throw VideoExporter.Failure.encoder
    }

    func dropPrepared() {
        MediaFiles.remove(prepared)
        prepared = nil
    }

    /// Кольцо не идёт назад: запоздавшее сообщение о ходе — не новость.
    private func advance(_ from: Stage, _ part: Double) {
        guard stage == from, part >= fraction + 0.01 || part >= 1 else { return }
        fraction = part
    }
}

/// Сколько вложений загружается разом.
///
/// ⚡ Прежде — по одному, и вместе с отправкой сообщения: через Tor каждое
/// фото ждало три круга предыдущего. Теперь несколько файлов идут каждый
/// своими цепочками. Крупные — по-прежнему по одному: они и так занимают
/// весь канал (ядро шлёт их частями), а в памяти каждый лежит целиком.
@MainActor
final class UploadGate {
    static let shared = UploadGate()

    private static let places = 3
    private static let room = 32 * 1024 * 1024

    private var taken = 0
    private var held = 0
    private var waiting: [(bytes: Int, resume: CheckedContinuation<Void, Never>)] = []

    /// Дождаться места — в порядке прихода.
    func enter(_ bytes: Int) async {
        if waiting.isEmpty, fits(bytes) {
            take(bytes)
            return
        }
        await withCheckedContinuation { waiting.append((bytes, $0)) }
    }

    func leave(_ bytes: Int) {
        taken -= 1
        held -= bytes
        while let next = waiting.first, fits(next.bytes) {
            waiting.removeFirst()
            take(next.bytes)
            next.resume.resume()
        }
    }

    private func take(_ bytes: Int) {
        taken += 1
        held += bytes
    }

    private func fits(_ bytes: Int) -> Bool {
        taken == 0 || (taken < Self.places && held + bytes <= Self.room)
    }
}

/// Кольцо загрузки с крестиком внутри: нажать — отменить.
struct ProgressDisc: View {
    /// `nil` — хода нет, крутится.
    let fraction: Double?
    var size: CGFloat = 48
    let onCancel: (() -> Void)?

    @State private var spinning = false

    var body: some View {
        Button { onCancel?() } label: {
            ZStack {
                Circle().fill(.black.opacity(0.55))
                Circle().stroke(.white.opacity(0.25), lineWidth: 3).padding(5)
                if let fraction {
                    Circle()
                        .trim(from: 0, to: max(0.03, fraction))
                        .stroke(.white, style: StrokeStyle(lineWidth: 3, lineCap: .round))
                        .rotationEffect(.degrees(-90))
                        .padding(5)
                        .animation(.linear(duration: 0.2), value: fraction)
                } else {
                    Circle()
                        .trim(from: 0, to: 0.22)
                        .stroke(.white, style: StrokeStyle(lineWidth: 3, lineCap: .round))
                        .rotationEffect(.degrees(spinning ? 360 : 0))
                        .padding(5)
                        .animation(.linear(duration: 1).repeatForever(autoreverses: false), value: spinning)
                        .onAppear { spinning = true }
                }
                if onCancel != nil {
                    Image(systemName: "xmark").font(.system(size: size * 0.3, weight: .bold)).foregroundStyle(.white)
                }
            }
            .frame(width: size, height: size)
            .contentShape(Circle())
        }
        .buttonStyle(PressScale())
        .disabled(onCancel == nil)
        .accessibilityLabel(onCancel == nil ? L10n.t("Загрузка", "Loading", "Caricamento")
                                            : L10n.t("Отменить загрузку", "Cancel transfer", "Annulla il trasferimento"))
        .accessibilityValue(fraction.map { "\(Int($0 * 100)) %" } ?? "")
    }
}

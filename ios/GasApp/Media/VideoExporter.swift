// SPDX-License-Identifier: Apache-2.0

@preconcurrency import AVFoundation
import UIKit

/// Чтение и сжатие видео перед отправкой.
///
/// # Почему не `AVAssetExportSession`
///
/// У него готовые наборы, и поток внутри них выбирает Apple: минута 720p
/// выходит в 40–50 МБ. Через Tor это десять минут ожидания. Здесь поток
/// задаём сами (`VideoPlan`), и вес известен до сжатия.
///
/// 🔐 Файл пишется заново: места съёмки, модели телефона и времени в нём нет.
enum VideoExporter {
    enum Failure: Error { case unreadable, encoder, cancelled }

    /// Что за видео: размер, длина, поток. Не видео — ошибка.
    static func facts(of url: URL) async throws -> VideoFacts {
        let asset = AVURLAsset(url: url)
        guard let track = try await asset.loadTracks(withMediaType: .video).first else { throw Failure.unreadable }
        let (natural, turn, rate, bitrate) = try await track.load(.naturalSize, .preferredTransform,
                                                                  .nominalFrameRate, .estimatedDataRate)
        let duration = try await asset.load(.duration).seconds
        let sound = try await !asset.loadTracks(withMediaType: .audio).isEmpty
        let shown = CGRect(origin: .zero, size: natural).applying(turn)
        guard duration.isFinite, duration > 0, shown.width >= 2, shown.height >= 2 else { throw Failure.unreadable }
        return VideoFacts(size: CGSize(width: shown.width.rounded(), height: shown.height.rounded()),
                          duration: duration, frameRate: rate > 0 ? Double(rate) : 30,
                          bitrate: Double(bitrate), hasSound: sound)
    }

    /// Обрезка, поворот и размер кадра — для показа и для сжатия одинаково:
    /// что человек видит перед отправкой, то и уйдёт.
    static func composition(for asset: AVAsset, crop: CropState, size: CGSize,
                            frameRate: Int) async throws -> AVVideoComposition {
        guard let track = try await asset.loadTracks(withMediaType: .video).first else { throw Failure.unreadable }
        let (natural, turn) = try await track.load(.naturalSize, .preferredTransform)
        let duration = try await asset.load(.duration)

        // Поворот телефона при съёмке, приведённый к началу координат.
        let shown = CGRect(origin: .zero, size: natural).applying(turn)
        let upright = turn.concatenating(CGAffineTransform(translationX: -shown.minX, y: -shown.minY))

        let layer = AVMutableVideoCompositionLayerInstruction(assetTrack: track)
        layer.setTransform(upright.concatenating(crop.transform(to: size).cg), at: .zero)
        let instruction = AVMutableVideoCompositionInstruction()
        instruction.timeRange = CMTimeRange(start: .zero, duration: duration)
        instruction.layerInstructions = [layer]

        let composition = AVMutableVideoComposition()
        composition.renderSize = size
        composition.frameDuration = CMTime(value: 1, timescale: CMTimeScale(max(frameRate, 1)))
        composition.instructions = [instruction]
        // HDR телефона — в обычный цвет: на Android и на старых экранах он
        // выглядит серым.
        composition.colorPrimaries = AVVideoColorPrimaries_ITU_R_709_2
        composition.colorTransferFunction = AVVideoTransferFunction_ITU_R_709_2
        composition.colorYCbCrMatrix = AVVideoYCbCrMatrix_ITU_R_709_2
        return composition
    }

    /// Кадр видео — для ленты обрезки, редактора и превью.
    static func frame(of asset: AVAsset, at seconds: Double, maxSide: CGFloat,
                      composition: AVVideoComposition? = nil) async -> UIImage? {
        let generator = AVAssetImageGenerator(asset: asset)
        // Со своей сборкой кадр уже повёрнут — второй раз поворачивать нельзя.
        generator.appliesPreferredTrackTransform = composition == nil
        generator.maximumSize = CGSize(width: maxSide, height: maxSide)
        generator.videoComposition = composition
        // Ближайший опорный кадр не годится: «начало» оказалось бы не там,
        // где поставили ручку.
        let slack = CMTime(seconds: 0.15, preferredTimescale: 600)
        generator.requestedTimeToleranceBefore = slack
        generator.requestedTimeToleranceAfter = slack
        let time = CMTime(seconds: max(0, seconds), preferredTimescale: 600)
        guard let image = try? await generator.image(at: time).image else { return nil }
        return UIImage(cgImage: image)
    }

    /// Картинка превью: до 16 КБ (`attachmentPreviewLimit`), сторона до 480.
    static func preview(from frame: UIImage, limit: Int) -> Data? {
        for side in [480, 400, 320, 240, 160] as [CGFloat] {
            let longest = max(frame.size.width, frame.size.height)
            let scale = min(1, side / max(longest, 1))
            let size = CGSize(width: max(1, (frame.size.width * scale).rounded()),
                              height: max(1, (frame.size.height * scale).rounded()))
            guard let small = frame.preparingThumbnail(of: size) else { continue }
            for quality in [0.6, 0.45, 0.32] {
                if let jpeg = small.jpegData(compressionQuality: quality), jpeg.count <= limit { return jpeg }
            }
        }
        return nil
    }

    /// Сжать по плану. Готовый MP4 — во временном файле; удалить его должен
    /// тот, кто просил.
    ///
    /// `progress` — доля от 0 до 1. Отмена задачи Swift обрывает сжатие.
    static func export(_ url: URL, facts: VideoFacts, edits: VideoEdits,
                       progress: @escaping @Sendable (Double) -> Void) async throws -> URL {
        let plan = VideoPlan(facts: facts, edits: edits)
        let asset = AVURLAsset(url: url)
        guard let videoTrack = try await asset.loadTracks(withMediaType: .video).first else { throw Failure.unreadable }
        let composition = try await composition(for: asset, crop: edits.crop, size: plan.size, frameRate: plan.frameRate)

        let start = CMTime(seconds: edits.start, preferredTimescale: 600)
        let length = CMTime(seconds: edits.duration, preferredTimescale: 600)

        // Чтение.
        let reader = try AVAssetReader(asset: asset)
        reader.timeRange = CMTimeRange(start: start, duration: length)
        let picture = AVAssetReaderVideoCompositionOutput(videoTracks: [videoTrack], videoSettings: [
            kCVPixelBufferPixelFormatTypeKey as String: kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange,
        ])
        picture.videoComposition = composition
        picture.alwaysCopiesSampleData = false
        guard reader.canAdd(picture) else { throw Failure.unreadable }
        reader.add(picture)

        var sound: AVAssetReaderAudioMixOutput?
        if plan.audioBitrate > 0, let track = try await asset.loadTracks(withMediaType: .audio).first {
            // Одна дорожка, первая: у новых iPhone вторая — тот же звук
            // объёмным, и вместе они звучали бы с эхом.
            let output = AVAssetReaderAudioMixOutput(audioTracks: [track], audioSettings: [
                AVFormatIDKey: kAudioFormatLinearPCM,
                AVSampleRateKey: 44_100, AVNumberOfChannelsKey: 2,
                AVLinearPCMBitDepthKey: 16, AVLinearPCMIsFloatKey: false,
                AVLinearPCMIsBigEndianKey: false, AVLinearPCMIsNonInterleaved: false,
            ])
            output.alwaysCopiesSampleData = false
            if reader.canAdd(output) {
                reader.add(output)
                sound = output
            }
        }

        // Запись.
        let target = try MediaFiles.newURL("mp4")
        let writer = try AVAssetWriter(outputURL: target, fileType: .mp4)
        // Оглавление — в начале файла: проигрыватель покажет кадр сразу.
        writer.shouldOptimizeForNetworkUse = true
        let pictureInput = AVAssetWriterInput(mediaType: .video, outputSettings: [
            AVVideoCodecKey: AVVideoCodecType.h264,
            AVVideoWidthKey: Int(plan.size.width), AVVideoHeightKey: Int(plan.size.height),
            AVVideoColorPropertiesKey: [
                AVVideoColorPrimariesKey: AVVideoColorPrimaries_ITU_R_709_2,
                AVVideoTransferFunctionKey: AVVideoTransferFunction_ITU_R_709_2,
                AVVideoYCbCrMatrixKey: AVVideoYCbCrMatrix_ITU_R_709_2,
            ],
            AVVideoCompressionPropertiesKey: [
                AVVideoAverageBitRateKey: plan.videoBitrate,
                AVVideoExpectedSourceFrameRateKey: plan.frameRate,
                // Опорный кадр раз в две секунды: перемотка без рывков.
                AVVideoMaxKeyFrameIntervalKey: plan.frameRate * 2,
                AVVideoProfileLevelKey: AVVideoProfileLevelH264HighAutoLevel,
            ] as [String: Any],
        ])
        pictureInput.expectsMediaDataInRealTime = false
        guard writer.canAdd(pictureInput) else { throw Failure.encoder }
        writer.add(pictureInput)

        var streams = [ExportStream(output: picture, input: pictureInput)]
        if let sound {
            let input = AVAssetWriterInput(mediaType: .audio, outputSettings: [
                AVFormatIDKey: kAudioFormatMPEG4AAC, AVSampleRateKey: 44_100,
                AVNumberOfChannelsKey: 2, AVEncoderBitRateKey: plan.audioBitrate,
            ])
            input.expectsMediaDataInRealTime = false
            if writer.canAdd(input) {
                writer.add(input)
                streams.append(ExportStream(output: sound, input: input))
            }
        }

        let job = ExportJob(reader: reader, writer: writer, streams: streams, start: start,
                            length: max(edits.duration, 0.01), progress: progress)
        do {
            try await job.run()
        } catch {
            MediaFiles.remove(target)
            throw error
        }
        MediaFiles.protect(target)
        return target
    }
}

/// Дорожка: откуда читать и куда писать.
private struct ExportStream {
    let output: AVAssetReaderOutput
    let input: AVAssetWriterInput
}

/// Одно сжатие: гонит дорожки из читателя в кодек.
///
/// ⚠️ Кодек, отказавший посреди работы (приложение свернули — iOS отбирает
/// видеокодек), больше не просит данных, и ожидание не кончилось бы никогда.
/// Поэтому за состоянием следит и отдельная проверка, а конец у ожидания один
/// — кто бы ни сообщил о нём первым.
private final class ExportJob: @unchecked Sendable {
    private let reader: AVAssetReader
    private let writer: AVAssetWriter
    private let streams: [ExportStream]
    private let start: CMTime
    private let length: Double
    private let progress: @Sendable (Double) -> Void

    private let lock = NSLock()
    private var left: Int
    /// Отменили: дорожки дочитывают свой кадр и заканчивают сами. Оборвать
    /// запись, пока кодек ещё принимает кадр, — исключение AVFoundation.
    private var stopped = false
    /// Кодек или читатель отказал: ждать дорожек бессмысленно.
    private var broken = false
    private var waiting: CheckedContinuation<Void, Never>?

    init(reader: AVAssetReader, writer: AVAssetWriter, streams: [ExportStream], start: CMTime,
         length: Double, progress: @escaping @Sendable (Double) -> Void) {
        self.reader = reader
        self.writer = writer
        self.streams = streams
        self.start = start
        self.length = length
        self.progress = progress
        left = streams.count
    }

    func run() async throws {
        guard reader.startReading() else { throw reader.error ?? VideoExporter.Failure.unreadable }
        guard writer.startWriting() else {
            reader.cancelReading()
            throw writer.error ?? VideoExporter.Failure.encoder
        }
        writer.startSession(atSourceTime: start)

        let watch = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .milliseconds(400))
                guard let self, !Task.isCancelled else { return }
                if self.writer.status == .failed || self.reader.status == .failed { self.giveUp() }
            }
        }
        defer { watch.cancel() }

        await withTaskCancellationHandler {
            await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
                lock.lock()
                let late = broken
                waiting = late ? nil : continuation
                lock.unlock()
                if late {
                    continuation.resume()
                } else {
                    for (index, stream) in streams.enumerated() { pump(stream, first: index == 0) }
                }
            }
        } onCancel: {
            self.stop()
        }

        if Task.isCancelled {
            abandon()
            throw VideoExporter.Failure.cancelled
        }
        guard reader.status != .failed, writer.status == .writing else {
            let error = writer.error ?? reader.error ?? VideoExporter.Failure.encoder
            abandon()
            throw error
        }
        await writer.finishWriting()
        guard writer.status == .completed else { throw writer.error ?? VideoExporter.Failure.encoder }
        progress(1)
    }

    private func abandon() {
        reader.cancelReading()
        if writer.status == .writing { writer.cancelWriting() }
    }

    private func pump(_ stream: ExportStream, first: Bool) {
        let queue = DispatchQueue(label: "eu.gasapp.export.\(first ? "video" : "audio")")
        let done = Once()
        stream.input.requestMediaDataWhenReady(on: queue) { [self] in
            while stream.input.isReadyForMoreMediaData {
                if done.value { return }
                if !isStopped, let sample = stream.output.copyNextSampleBuffer() {
                    // Ход — по картинке: её сжатие и занимает время.
                    if first {
                        let at = (CMSampleBufferGetPresentationTimeStamp(sample) - start).seconds
                        progress(min(max(at / length, 0), 0.99))
                    }
                    if stream.input.append(sample) { continue }
                }
                done.value = true
                stream.input.markAsFinished()
                finishOne()
                return
            }
        }
    }

    /// Отметка «дорожка кончилась» — читается и пишется на очереди дорожки.
    private final class Once: @unchecked Sendable { var value = false }

    private var isStopped: Bool {
        lock.lock()
        defer { lock.unlock() }
        return stopped
    }

    private func finishOne() {
        lock.lock()
        left -= 1
        let ready = left <= 0 ? waiting : nil
        if ready != nil { waiting = nil }
        lock.unlock()
        ready?.resume()
    }

    private func stop() {
        lock.lock()
        defer { lock.unlock() }
        stopped = true
    }

    private func giveUp() {
        lock.lock()
        stopped = true
        broken = true
        let ready = waiting
        waiting = nil
        lock.unlock()
        ready?.resume()
    }
}

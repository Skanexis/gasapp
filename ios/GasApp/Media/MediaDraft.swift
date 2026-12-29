// SPDX-License-Identifier: Apache-2.0

import AVFoundation
import PhotosUI
import SwiftUI
import UIKit
import UniformTypeIdentifiers

/// Видео из галереи: система отдаёт файл лишь на время разбора, поэтому он
/// сразу копируется к себе (`MediaFiles`). На одном диске копия мгновенна и
/// места не занимает.
struct PickedMovie: Transferable {
    let url: URL

    static var transferRepresentation: some TransferRepresentation {
        FileRepresentation(importedContentType: .movie) { received in
            PickedMovie(url: try MediaFiles.adopt(received.file))
        }
    }
}

/// Фото или видео на экране перед отправкой — вместе со всем, что с ним
/// сделали.
@MainActor
@Observable
final class MediaDraft: Identifiable {
    enum State { case loading, ready, failed }

    nonisolated let id = UUID()
    private(set) var state: State = .loading
    var caption = ""

    // MARK: Фото

    /// Исходные байты.
    @ObservationIgnored private var original: Data?
    /// Копия для редактора: стоит прямо, без правок.
    private(set) var image: UIImage?
    private(set) var photoEdits: PhotoEdits?

    // MARK: Видео

    private(set) var movie: URL?
    private(set) var facts: VideoFacts?
    private(set) var videoEdits: VideoEdits?

    /// Что показать: снимок с правками или кадр видео.
    private(set) var shown: UIImage?
    @ObservationIgnored private var turn = 0

    var isVideo: Bool { movie != nil }

    /// Трогали ли: о закрытии нетронутого не спрашивают.
    var isEdited: Bool {
        if !caption.isEmpty { return true }
        if let photoEdits { return !photoEdits.isUntouched }
        guard let videoEdits, let facts else { return false }
        return !videoEdits.crop.isUntouched || videoEdits.muted
            || videoEdits.start > 0 || videoEdits.end < facts.duration
    }

    // MARK: - Откуда взялось

    init(_ item: PhotosPickerItem, quality: VideoQuality) {
        // «Живое фото» — снимок, хотя видео внутри него тоже есть.
        let kinds = item.supportedContentTypes
        let movie = kinds.contains { $0.conforms(to: .movie) } && !kinds.contains { $0.conforms(to: .image) }
        Task {
            if movie {
                guard let picked = try? await item.loadTransferable(type: PickedMovie.self) else { return fail() }
                await open(movie: picked.url, quality: quality)
            } else {
                guard let data = try? await item.loadTransferable(type: Data.self) else { return fail() }
                await open(photo: data)
            }
        }
    }

    init(_ shot: CameraShot, quality: VideoQuality) {
        Task {
            switch shot {
            case let .photo(data): await open(photo: data)
            case let .video(url): await open(movie: url, quality: quality)
            }
        }
    }

    private func open(photo data: Data) async {
        guard let copy = (try? await Background.run { PhotoRenderer.editingCopy(data) }) ?? nil else { return fail() }
        original = data
        image = copy
        shown = copy
        photoEdits = PhotoEdits(source: copy.size)
        state = .ready
    }

    private func open(movie url: URL, quality: VideoQuality) async {
        guard let facts = try? await VideoExporter.facts(of: url) else {
            MediaFiles.remove(url)
            return fail()
        }
        shown = await VideoExporter.frame(of: AVURLAsset(url: url), at: 0, maxSide: 1200)
        self.facts = facts
        videoEdits = VideoEdits(facts: facts, quality: quality)
        movie = url
        state = .ready
    }

    private func fail() { state = .failed }

    /// Убрали с экрана или передумали отправлять.
    func discard() {
        MediaFiles.remove(movie)
        movie = nil
        original = nil
    }

    // MARK: - Правки

    func apply(_ edits: PhotoEdits) {
        photoEdits = edits
        guard let source = image?.cgImage else { return }
        turn += 1
        let mine = turn
        Task {
            let ready = try? await Background.run {
                PhotoRenderer.render(source, edits: edits, maxSide: PhotoRenderer.editingSide)
            }
            // Пока рисовали, поправили ещё раз — показать только последнее.
            if mine == turn, let ready { shown = ready }
        }
    }

    func update(_ change: (inout VideoEdits) -> Void) {
        guard var edits = videoEdits else { return }
        let before = edits
        change(&edits)
        videoEdits = edits
        if before.crop != edits.crop || before.start != edits.start { refreshPoster() }
    }

    /// Кадр, с которого видео начнётся, — в пузырь и в превью.
    private func refreshPoster() {
        guard let movie, let facts, let edits = videoEdits else { return }
        turn += 1
        let mine = turn
        Task {
            let asset = AVURLAsset(url: movie)
            let size = edits.crop.outputSize(maxSide: 1200, even: true)
            let composition = try? await VideoExporter.composition(for: asset, crop: edits.crop, size: size,
                                                                   frameRate: Int(facts.frameRate))
            let frame = await VideoExporter.frame(of: asset, at: edits.start, maxSide: 1200, composition: composition)
            if mine == turn, let frame { shown = frame }
        }
    }

    /// Кадр видео без правок — для редактора кадра.
    func rawFrame(at seconds: Double) async -> UIImage? {
        guard let movie else { return nil }
        return await VideoExporter.frame(of: AVURLAsset(url: movie), at: seconds, maxSide: PhotoRenderer.editingSide)
    }

    // MARK: - Отправка

    /// Задание на отправку; `nil` — отправлять нечего.
    func upload(photoQuality: PhotoQuality) async -> PendingUpload? {
        guard state == .ready, let shown else { return nil }
        let thumbnail = (try? await Background.run { () -> Data? in
            let side: CGFloat = 960
            let scale = min(1, side / max(shown.size.width, shown.size.height, 1))
            let size = CGSize(width: shown.size.width * scale, height: shown.size.height * scale)
            return (shown.preparingThumbnail(of: size) ?? shown).jpegData(compressionQuality: 0.75)
        }) ?? nil
        let text = caption.trimmingCharacters(in: .whitespacesAndNewlines)
        if let movie, let facts, let videoEdits {
            return PendingUpload(kind: .video, name: "video.mp4",
                                 duration: UInt32(clamping: Int(videoEdits.duration * 1000)), caption: text,
                                 thumbnail: thumbnail, video: VideoJob(url: movie, facts: facts, edits: videoEdits))
        }
        guard let original, let photoEdits else { return nil }
        return PendingUpload(kind: .photo, name: "photo.jpg", caption: text, thumbnail: thumbnail,
                             photo: PhotoJob(data: original, edits: photoEdits, quality: photoQuality))
    }
}

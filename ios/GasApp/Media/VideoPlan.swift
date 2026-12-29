// SPDX-License-Identifier: Apache-2.0

import Foundation
#if canImport(CoreGraphics)
import CoreGraphics
#endif

/// Качество видео — по короткой стороне кадра, как его называют все.
enum VideoQuality: Int, CaseIterable, Comparable, Sendable {
    case p480 = 480
    case p720 = 720
    case p1080 = 1080

    static func < (lhs: VideoQuality, rhs: VideoQuality) -> Bool { lhs.rawValue < rhs.rawValue }

    /// Длинная сторона — как у кадра 16:9 этого качества: узкая панорама
    /// иначе вышла бы шире самого телефона.
    var longSide: CGFloat { (CGFloat(rawValue) * 16 / 9).rounded(.up) }

    /// Бит на пиксель кадра. Мелкому кадру нужно больше: мелкие детали
    /// сжимаются хуже.
    var density: Double {
        switch self {
        case .p480: 0.100
        case .p720: 0.092
        case .p1080: 0.080
        }
    }

    /// «480», «720», «1080» — так на кнопке.
    var title: String { "\(rawValue)" }
}

/// Что известно об исходном видео.
struct VideoFacts: Equatable, Sendable {
    /// Размер кадра, каким его видят (поворот телефона уже учтён).
    let size: CGSize
    /// Секунды.
    let duration: Double
    let frameRate: Double
    /// Бит в секунду, только картинка.
    let bitrate: Double
    let hasSound: Bool
}

/// Что человек сделал с видео перед отправкой.
struct VideoEdits: Equatable, Sendable {
    var crop: CropState
    /// Отрезок, секунды от начала исходного.
    var start: Double
    var end: Double
    var muted = false
    var quality: VideoQuality

    init(facts: VideoFacts, quality: VideoQuality) {
        crop = CropState(source: facts.size)
        start = 0
        end = facts.duration
        self.quality = min(quality, Self.qualities(for: facts.size).last ?? .p480)
    }

    var duration: Double { max(0, end - start) }

    /// Что предложить для кадра такого размера: выше исходного — незачем,
    /// файл стал бы тяжелее, а не лучше.
    static func qualities(for frame: CGSize) -> [VideoQuality] {
        let short = min(frame.width, frame.height)
        let fitting = VideoQuality.allCases.filter { CGFloat($0.rawValue) <= short * 1.05 }
        return fitting.isEmpty ? [.p480] : fitting
    }
}

/// Каким выйдет файл: размер кадра, потоки, примерный вес. Считается до
/// сжатия — человек видит вес, пока выбирает.
struct VideoPlan: Equatable, Sendable {
    let size: CGSize
    let frameRate: Int
    let videoBitrate: Int
    /// Ноль — без звука.
    let audioBitrate: Int
    let duration: Double

    /// Предел вложения — тот же, что в ядре (`MAX_ATTACHMENT_BYTES`), с
    /// запасом: кодек держит поток лишь в среднем.
    static let maxBytes: Int64 = 100 * 1024 * 1024
    private static let safeBytes = Double(maxBytes) * 0.94

    init(facts: VideoFacts, edits: VideoEdits) {
        let quality = edits.quality
        let frame = edits.crop.size
        let short = min(frame.width, frame.height)
        let long = max(frame.width, frame.height)
        // Мельче исходного — да, крупнее — нет.
        let scale = min(1, CGFloat(quality.rawValue) / short, quality.longSide / long)
        size = CropState.pixels(CGSize(width: frame.width * scale, height: frame.height * scale), even: true)

        // 60 кадров телефона в переписке — вдвое тяжелее без видимой пользы.
        frameRate = min(30, max(10, Int(facts.frameRate.rounded())))
        duration = edits.duration

        let pixels = Double(size.width * size.height)
        let wanted = pixels * Double(frameRate) * quality.density
        // Исходное уже сжато сильнее, чем хотим мы: добавлять ему нечего.
        // Доля потока — по доле пикселей, что остаются от его кадра.
        let sourcePixels = Double(facts.size.width * facts.size.height)
        let share = min(1, pixels / max(sourcePixels, 1))
        let available = facts.bitrate > 0 ? facts.bitrate * share * 1.15 : wanted
        videoBitrate = Int(max(250_000, min(wanted, available)))
        audioBitrate = facts.hasSound && !edits.muted ? 96_000 : 0
    }

    /// Примерный вес файла в байтах.
    var estimatedBytes: Int64 {
        Int64(Double(videoBitrate + audioBitrate) * duration / 8 * 1.02)
    }

    var fits: Bool { Double(estimatedBytes) <= Self.safeBytes }

    /// Сколько секунд такого видео помещается во вложение.
    var longestDuration: Double {
        Self.safeBytes * 8 / 1.02 / Double(videoBitrate + audioBitrate)
    }
}

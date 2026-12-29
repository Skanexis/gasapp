// SPDX-License-Identifier: Apache-2.0

import CoreGraphics
import ImageIO
import UIKit

/// Цвета карандаша. Это краски на снимке, а не цвета интерфейса: смысла
/// «проверено» и «внимание» у них нет.
enum MarkupColor: Int, CaseIterable, Sendable {
    case white, black, red, yellow, green, blue, violet

    var hex: Int {
        switch self {
        case .white: 0xFFFFFF
        case .black: 0x101010
        case .red: 0xFF3B4E
        case .yellow: 0xFFCB2E
        case .green: 0x2FD27A
        case .blue: 0x3E8BFF
        case .violet: 0xB45CFF
        }
    }

    var title: String {
        switch self {
        case .white: L10n.t("Белый", "White", "Bianco")
        case .black: L10n.t("Чёрный", "Black", "Nero")
        case .red: L10n.t("Красный", "Red", "Rosso")
        case .yellow: L10n.t("Жёлтый", "Yellow", "Giallo")
        case .green: L10n.t("Зелёный", "Green", "Verde")
        case .blue: L10n.t("Синий", "Blue", "Blu")
        case .violet: L10n.t("Фиолетовый", "Violet", "Viola")
        }
    }
}

/// Один штрих. Точки и толщина — в пикселях исходного снимка: снимок потом
/// обрежут или повернут, а нарисованное останется на своём месте.
struct MarkupStroke: Equatable, Sendable {
    enum Tool: Equatable, Sendable {
        case pen(MarkupColor)
        /// Крупные квадраты вместо того, что под штрихом.
        case hide
    }

    let tool: Tool
    var points: [CGPoint]
    let width: CGFloat

    /// Плавная линия через точки: углы пальца — дугами.
    var path: CGPath {
        let path = CGMutablePath()
        guard let first = points.first else { return path }
        path.move(to: first)
        guard points.count > 1 else {
            // Касание без движения — точка: круглый конец линии нулевой
            // длины рисуется не везде.
            path.addLine(to: CGPoint(x: first.x + 0.01, y: first.y))
            return path
        }
        for index in 1..<points.count {
            let (from, to) = (points[index - 1], points[index])
            path.addQuadCurve(to: CGPoint(x: (from.x + to.x) / 2, y: (from.y + to.y) / 2), control: from)
        }
        path.addLine(to: points[points.count - 1])
        return path
    }

    func scaled(by factor: CGFloat) -> MarkupStroke {
        MarkupStroke(tool: tool, points: points.map { CGPoint(x: $0.x * factor, y: $0.y * factor) },
                     width: width * factor)
    }
}

/// Всё, что сделали со снимком.
struct PhotoEdits: Equatable, Sendable {
    var crop: CropState
    var strokes: [MarkupStroke] = []

    init(source: CGSize) { crop = CropState(source: source) }

    var isUntouched: Bool { crop.isUntouched && strokes.isEmpty }

    /// То же для снимка другого размера.
    func scaled(to source: CGSize) -> PhotoEdits {
        var next = self
        let factor = source.width / crop.source.width
        next.crop = crop.scaled(to: source)
        next.strokes = strokes.map { $0.scaled(by: factor) }
        return next
    }
}

/// Обычное качество или HD — как в WhatsApp. Через Tor размер — это время.
enum PhotoQuality: Sendable {
    case standard, high

    var maxSide: CGFloat { self == .standard ? 1920 : 3200 }
    var compression: CGFloat { self == .standard ? 0.8 : 0.86 }
}

/// Снимок с правками — в готовую картинку. Не из главного потока.
///
/// 🔐 Готовая картинка рисуется заново, поэтому места съёмки, модели
/// телефона и времени в ней нет, а под «скрыть» — квадраты, а не исходные
/// пиксели.
enum PhotoRenderer {
    /// Сторона копии, на которой работает редактор: хватает экрану любого
    /// iPhone, и щипок идёт без рывков.
    static let editingSide: CGFloat = 1600
    /// Больше не разворачивать: 48 мегапикселей — это 200 МБ в памяти.
    private static let decodeLimit: CGFloat = 5000

    /// Снимок, стоящий прямо, не длиннее `maxSide`. Уменьшается сразу при
    /// чтении — полный кадр в память не раскрывается.
    static func decode(_ data: Data, maxSide: CGFloat) -> CGImage? {
        guard let source = CGImageSourceCreateWithData(data as CFData, [kCGImageSourceShouldCache: false] as CFDictionary)
        else { return nil }
        let options: [CFString: Any] = [
            kCGImageSourceCreateThumbnailFromImageAlways: true,
            kCGImageSourceCreateThumbnailWithTransform: true,
            kCGImageSourceShouldCacheImmediately: true,
            kCGImageSourceThumbnailMaxPixelSize: Int(maxSide),
        ]
        return CGImageSourceCreateThumbnailAtIndex(source, 0, options as CFDictionary)
    }

    /// Снимок для редактора.
    static func editingCopy(_ data: Data) -> UIImage? {
        decode(data, maxSide: editingSide).map { UIImage(cgImage: $0) }
    }

    /// Картинка с правками, не длиннее `maxSide`.
    static func render(_ image: CGImage, edits: PhotoEdits, maxSide: CGFloat) -> UIImage {
        let source = CGSize(width: image.width, height: image.height)
        let ready = edits.scaled(to: source)
        let size = ready.crop.outputSize(maxSide: maxSide)
        let format = UIGraphicsImageRendererFormat()
        format.scale = 1
        // JPEG прозрачности не знает: под наклейкой PNG — белое, а не чёрное.
        format.opaque = true
        // Обычные 8 бит sRGB: широкий цвет телефона на Android и в старых
        // программах вышел бы блёклым.
        format.preferredRange = .standard
        return UIGraphicsImageRenderer(size: size, format: format).image { renderer in
            let context = renderer.cgContext
            UIColor.white.setFill()
            context.fill(CGRect(origin: .zero, size: size))
            context.interpolationQuality = .high
            context.concatenate(ready.crop.transform(to: size).cg)
            let whole = CGRect(origin: .zero, size: source)
            UIImage(cgImage: image).draw(in: whole)
            let hidden = ready.strokes.contains { $0.tool == .hide } ? mosaic(of: image) : nil
            for stroke in ready.strokes {
                draw(stroke, in: context, whole: whole, mosaic: hidden)
            }
        }
    }

    /// Готовый JPEG для отправки.
    static func jpeg(_ data: Data, edits: PhotoEdits, quality: PhotoQuality) -> Data? {
        // Вырезали десятую часть кадра — читать его надо крупнее, иначе она
        // выйдет мыльной.
        let share = max(edits.crop.size.width, edits.crop.size.height)
            / max(edits.crop.source.width, edits.crop.source.height)
        let side = min(decodeLimit, (quality.maxSide / max(share, 0.05)).rounded(.up))
        guard let image = decode(data, maxSide: side) else { return nil }
        if edits.isUntouched {
            return UIImage(cgImage: image).jpegData(compressionQuality: quality.compression)
        }
        return render(image, edits: edits, maxSide: quality.maxSide)
            .jpegData(compressionQuality: quality.compression)
    }

    /// Квадратный JPEG для аватара: `side` точек и не тяжелее `limit` байт.
    static func avatar(_ data: Data, crop: CropState, side: CGFloat, limit: Int) -> Data? {
        let share = crop.size.width / max(crop.source.width, crop.source.height)
        guard let image = decode(data, maxSide: min(decodeLimit, (side / max(share, 0.02)).rounded(.up)))
        else { return nil }
        var edits = PhotoEdits(source: crop.source)
        edits.crop = crop
        return fitted(render(image, edits: edits, maxSide: side), limit: limit)
    }

    /// JPEG не тяжелее `limit`: сначала хуже качество, потом мельче кадр.
    static func fitted(_ image: UIImage, limit: Int) -> Data? {
        var current = image
        for _ in 0..<5 {
            for quality in stride(from: 0.85, through: 0.35, by: -0.1) {
                if let jpeg = current.jpegData(compressionQuality: quality), jpeg.count <= limit { return jpeg }
            }
            let size = CGSize(width: current.size.width * 0.75, height: current.size.height * 0.75)
            guard let smaller = current.preparingThumbnail(of: size) else { return nil }
            current = smaller
        }
        return nil
    }

    // MARK: - Штрихи

    private static func draw(_ stroke: MarkupStroke, in context: CGContext, whole: CGRect, mosaic: CGImage?) {
        context.saveGState()
        defer { context.restoreGState() }
        context.addPath(stroke.path)
        context.setLineWidth(stroke.width)
        context.setLineCap(.round)
        context.setLineJoin(.round)
        switch stroke.tool {
        case let .pen(color):
            context.setStrokeColor(UIColor(hex: color.hex).cgColor)
            context.strokePath()
        case .hide:
            context.replacePathWithStrokedPath()
            context.clip()
            if let mosaic { UIImage(cgImage: mosaic).draw(in: whole) }
        }
    }

    /// Снимок крупными квадратами — во весь его размер.
    ///
    /// 🔐 Квадрат — двадцатая часть короткой стороны: в него попадает
    /// несколько букв или черт сразу. По мелкой мозаике текст подбирают
    /// перебором; чтобы и здесь было не с чем сравнивать, яркость каждого
    /// квадрата слегка сбита случайно.
    static func mosaic(of image: CGImage) -> CGImage? {
        let block = max(4, CGFloat(min(image.width, image.height)) / 20)
        let columns = max(1, Int((CGFloat(image.width) / block).rounded()))
        let rows = max(1, Int((CGFloat(image.height) / block).rounded()))
        guard let space = CGColorSpace(name: CGColorSpace.sRGB),
              let small = CGContext(data: nil, width: columns, height: rows, bitsPerComponent: 8,
                                    bytesPerRow: columns * 4, space: space,
                                    bitmapInfo: CGImageAlphaInfo.noneSkipLast.rawValue),
              let pixels = small.data?.bindMemory(to: UInt8.self, capacity: columns * rows * 4)
        else { return nil }
        small.interpolationQuality = .high
        small.draw(image, in: CGRect(x: 0, y: 0, width: columns, height: rows))
        for cell in 0..<(columns * rows) {
            let shift = Int.random(in: -10...10)
            for channel in 0..<3 {
                let value = Int(pixels[cell * 4 + channel]) + shift
                pixels[cell * 4 + channel] = UInt8(clamping: value)
            }
        }
        guard let squares = small.makeImage(),
              let large = CGContext(data: nil, width: image.width, height: image.height, bitsPerComponent: 8,
                                    bytesPerRow: 0, space: space,
                                    bitmapInfo: CGImageAlphaInfo.noneSkipLast.rawValue)
        else { return nil }
        large.interpolationQuality = .none
        large.draw(squares, in: CGRect(x: 0, y: 0, width: image.width, height: image.height))
        return large.makeImage()
    }
}

extension UIColor {
    convenience init(hex: Int) {
        self.init(red: CGFloat((hex >> 16) & 0xFF) / 255, green: CGFloat((hex >> 8) & 0xFF) / 255,
                  blue: CGFloat(hex & 0xFF) / 255, alpha: 1)
    }
}

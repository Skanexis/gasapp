// SPDX-License-Identifier: Apache-2.0

import Foundation
#if canImport(CoreGraphics)
import CoreGraphics
#endif

/// Преобразование точек: `x' = a·x + c·y + tx`, `y' = b·x + d·y + ty`.
///
/// Своё, а не `CGAffineTransform`: геометрия кадра проверяется тестами и
/// вне Mac, где CoreGraphics нет. Ось Y — вниз, как в UIKit и в
/// `preferredTransform` видео, поэтому положительный угол — по часовой.
struct Affine: Equatable, Sendable {
    var a: Double = 1
    var b: Double = 0
    var c: Double = 0
    var d: Double = 1
    var tx: Double = 0
    var ty: Double = 0

    static let identity = Affine()

    static func move(_ x: Double, _ y: Double) -> Affine { Affine(tx: x, ty: y) }

    static func scale(_ x: Double, _ y: Double) -> Affine { Affine(a: x, d: y) }

    static func rotate(_ angle: Double) -> Affine {
        let (sine, cosine) = (sin(angle), cos(angle))
        return Affine(a: cosine, b: sine, c: -sine, d: cosine)
    }

    /// Сначала это преобразование, потом `next`.
    func then(_ next: Affine) -> Affine {
        Affine(
            a: next.a * a + next.c * b, b: next.b * a + next.d * b,
            c: next.a * c + next.c * d, d: next.b * c + next.d * d,
            tx: next.a * tx + next.c * ty + next.tx, ty: next.b * tx + next.d * ty + next.ty
        )
    }

    func apply(_ point: CGPoint) -> CGPoint {
        let (x, y) = (Double(point.x), Double(point.y))
        return CGPoint(x: a * x + c * y + tx, y: b * x + d * y + ty)
    }

    /// Обратное; у вырожденного (масштаб ноль) его нет.
    var inverted: Affine? {
        let determinant = a * d - b * c
        guard abs(determinant) > 1e-12 else { return nil }
        return Affine(
            a: d / determinant, b: -b / determinant, c: -c / determinant, d: a / determinant,
            tx: (c * ty - d * tx) / determinant, ty: (b * tx - a * ty) / determinant
        )
    }

    #if canImport(CoreGraphics)
    var cg: CGAffineTransform {
        CGAffineTransform(a: a, b: b, c: c, d: d, tx: tx, ty: ty)
    }
    #endif
}

/// Что видно в кадре: какая часть снимка, под каким углом, отражён ли.
///
/// # Как устроено
///
/// Снимок сначала отражается (если просили) и поворачивается четвертями —
/// получается «развёрнутый» снимок [oriented]. На нём лежит рамка: центр
/// [center], размер [size] — в точках развёрнутого снимка — и угол
/// [angle], на который снимок повёрнут под рамкой. Рамка на экране всегда
/// прямая; наклоняется снимок.
///
/// Правило одно: углы рамки не выходят за снимок. Его держат все действия
/// — пустых уголков в готовой картинке не бывает.
///
/// Это значение, а не объект: «отменить» — вернуть прежнее, проверить —
/// вызвать без экрана.
struct CropState: Equatable, Sendable {
    /// Размер исходного снимка (уже стоящего прямо), в пикселях.
    let source: CGSize
    /// Повороты по часовой, четвертями: 0…3.
    private(set) var turns = 0
    /// Отражён по горизонтали — до поворотов.
    private(set) var mirrored = false
    /// Наклон, радианы; по часовой — плюс.
    private(set) var angle: Double = 0
    private(set) var center: CGPoint
    private(set) var size: CGSize
    /// Рамка, какой её выбрал человек, до сжатия ради наклона: вернул
    /// линейку на ноль — вернулась и рамка.
    private var wantedCenter: CGPoint
    private var wantedSize: CGSize

    /// Сильнее наклонить нельзя: дальше — уже поворот на четверть.
    static let maxAngle = Double.pi / 4

    /// Снимок целиком либо, с заданным соотношением сторон (ширина к
    /// высоте), наибольшая рамка по центру.
    init(source: CGSize, ratio: CGFloat? = nil) {
        let safe = CGSize(width: max(source.width, 1), height: max(source.height, 1))
        self.source = safe
        center = CGPoint(x: safe.width / 2, y: safe.height / 2)
        size = safe
        wantedCenter = center
        wantedSize = safe
        if let ratio { setRatio(ratio) }
    }

    /// Снимок после отражения и поворотов.
    var oriented: CGSize {
        turns % 2 == 0 ? source : CGSize(width: source.height, height: source.width)
    }

    /// Ничего не тронуто — снимок уходит как есть.
    var isUntouched: Bool {
        turns == 0 && !mirrored && abs(angle) < 1e-6
            && abs(size.width - source.width) < 0.5 && abs(size.height - source.height) < 0.5
    }

    var ratio: CGFloat { size.width / size.height }

    /// Меньше рамку не сделать: дальше только каша из пикселей.
    var minSide: CGFloat {
        let short = min(oriented.width, oriented.height)
        return min(short, max(48, short / 10))
    }

    // MARK: - Действия

    /// Подвинуть снимок под рамкой. `delta` — сдвиг пальца на экране,
    /// `scale` — точек экрана на пиксель снимка.
    mutating func pan(by delta: CGSize, scale: CGFloat) {
        guard scale > 0 else { return }
        let shift = Self.turn(CGPoint(x: delta.width / scale, y: delta.height / scale), by: -angle)
        center = Self.clamped(CGPoint(x: center.x - shift.x, y: center.y - shift.y),
                              size: size, angle: angle, in: oriented)
        // Только место: размер, сжатый наклоном, вернётся вместе с линейкой.
        wantedCenter = center
    }

    /// Увеличить снимок под рамкой в `factor` раз. `anchor` — точка между
    /// пальцами от центра рамки, на экране: она остаётся под пальцами.
    mutating func zoom(by factor: CGFloat, anchor: CGPoint = .zero, scale: CGFloat) {
        guard factor > 0, scale > 0 else { return }
        let smallest = minSide / min(size.width, size.height)
        let largest = Self.growth(size, angle: angle, in: oriented)
        let change = min(max(1 / factor, min(smallest, 1)), max(largest, 1))
        let held = Self.turn(CGPoint(x: anchor.x / scale, y: anchor.y / scale), by: -angle)
        center.x += held.x * (1 - change)
        center.y += held.y * (1 - change)
        size = CGSize(width: size.width * change, height: size.height * change)
        settle()
    }

    /// Наклонить снимок. Рамка сжимается ровно настолько, чтобы её углы
    /// остались на снимке, и растёт обратно, когда наклон уменьшают.
    mutating func setAngle(_ radians: Double) {
        angle = min(max(radians, -Self.maxAngle), Self.maxAngle)
        let shrink = min(1, Self.growth(wantedSize, angle: angle, in: oriented))
        size = CGSize(width: wantedSize.width * shrink, height: wantedSize.height * shrink)
        center = Self.clamped(wantedCenter, size: size, angle: angle, in: oriented)
    }

    /// Повернуть на четверть против часовой — как в «Фото».
    mutating func turnLeft() {
        let width = oriented.width
        turns = (turns + 3) % 4
        center = CGPoint(x: center.y, y: width - center.x)
        wantedCenter = CGPoint(x: wantedCenter.y, y: width - wantedCenter.x)
        size = CGSize(width: size.height, height: size.width)
        wantedSize = CGSize(width: wantedSize.height, height: wantedSize.width)
    }

    /// Отразить то, что видно, слева направо.
    mutating func mirror() {
        turns = (4 - turns) % 4
        mirrored.toggle()
        angle = -angle
        center.x = oriented.width - center.x
        wantedCenter.x = oriented.width - wantedCenter.x
    }

    /// Рамка с соотношением `ratio` (ширина к высоте) — наибольшая, какая
    /// помещается вокруг нынешнего центра.
    mutating func setRatio(_ ratio: CGFloat) {
        guard ratio > 0 else { return }
        let unit = CGSize(width: ratio, height: 1)
        let grow = Self.growth(unit, angle: angle, in: oriented)
        size = CGSize(width: unit.width * grow, height: unit.height * grow)
        settle()
    }

    /// Ручка рамки: угол или сторона.
    struct Handle: Hashable, Sendable {
        /// −1 — левая сторона, 1 — правая, 0 — не она.
        let x: Int
        /// −1 — верхняя, 1 — нижняя.
        let y: Int

        static let all: [Handle] = [
            Handle(x: -1, y: -1), Handle(x: 0, y: -1), Handle(x: 1, y: -1),
            Handle(x: -1, y: 0), Handle(x: 1, y: 0),
            Handle(x: -1, y: 1), Handle(x: 0, y: 1), Handle(x: 1, y: 1),
        ]

        var isCorner: Bool { x != 0 && y != 0 }
    }

    /// Рамка после того, как ручку увели на `delta` (в пикселях снимка, по
    /// осям рамки) от начала движения. Противоположная сторона стоит на
    /// месте. `ratio` — держать соотношение.
    ///
    /// Считается от начала движения, а не от прошлого кадра: палец ушёл за
    /// край и вернулся — рамка идёт за ним, а не отстаёт.
    func dragged(_ handle: Handle, by delta: CGSize, ratio: CGFloat? = nil) -> CropState {
        guard let ratio else {
            // Стороны — по очереди: упёрлась в край одна, вторая всё ещё
            // идёт за пальцем.
            let sideways = furthest { t in
                self.moved(handle, dx: delta.width * t, dy: 0)
            }
            return sideways.furthest { t in
                sideways.moved(handle, dx: 0, dy: delta.height * t)
            }
        }
        // С соотношением рамка меняется целиком: ведёт та сторона, которую
        // потянули сильнее.
        let byWidth = delta.width * CGFloat(handle.x)
        let byHeight = delta.height * CGFloat(handle.y) * ratio
        let growth = handle.x == 0 ? byHeight
            : handle.y == 0 ? byWidth
            : (abs(byWidth) > abs(byHeight) ? byWidth : byHeight)
        return furthest { t in self.grown(handle, width: growth * t, ratio: ratio) }
    }

    // MARK: - Готовая картинка

    /// Размер готовой картинки: не длиннее `maxSide` и не крупнее, чем
    /// есть на самом деле. `even` — чётные стороны, иначе видеокодек
    /// откажется.
    func outputSize(maxSide: CGFloat, even: Bool = false) -> CGSize {
        let scale = min(1, maxSide / max(size.width, size.height))
        return Self.pixels(CGSize(width: size.width * scale, height: size.height * scale), even: even)
    }

    static func pixels(_ size: CGSize, even: Bool) -> CGSize {
        func side(_ value: CGFloat) -> CGFloat {
            even ? max(2, (value / 2).rounded() * 2) : max(1, value.rounded())
        }
        return CGSize(width: side(size.width), height: side(size.height))
    }

    /// Из пикселей исходного снимка — в пиксели готовой картинки.
    func transform(to output: CGSize) -> Affine {
        orienting
            .then(.move(-Double(center.x), -Double(center.y)))
            .then(.rotate(angle))
            .then(.scale(Double(output.width / size.width), Double(output.height / size.height)))
            .then(.move(Double(output.width) / 2, Double(output.height) / 2))
    }

    /// Из исходного снимка — в развёрнутый.
    var orienting: Affine {
        Affine.move(-Double(source.width) / 2, -Double(source.height) / 2)
            .then(.scale(mirrored ? -1 : 1, 1))
            .then(.rotate(Double(turns) * .pi / 2))
            .then(.move(Double(oriented.width) / 2, Double(oriented.height) / 2))
    }

    /// Та же рамка на том же снимке другого размера: редактор работает на
    /// уменьшенной копии, а режется полный снимок.
    func scaled(to other: CGSize) -> CropState {
        let factor = other.width / source.width
        var next = CropState(source: other)
        next.turns = turns
        next.mirrored = mirrored
        next.angle = angle
        next.size = CGSize(width: size.width * factor, height: size.height * factor)
        next.wantedSize = CGSize(width: wantedSize.width * factor, height: wantedSize.height * factor)
        next.center = CGPoint(x: center.x * factor, y: center.y * factor)
        next.wantedCenter = CGPoint(x: wantedCenter.x * factor, y: wantedCenter.y * factor)
        // Стороны уменьшенной копии округлены до пикселя — рамка могла
        // выйти на его долю.
        let shrink = min(1, Self.growth(next.size, angle: angle, in: next.oriented))
        next.size = CGSize(width: next.size.width * shrink, height: next.size.height * shrink)
        next.center = Self.clamped(next.center, size: next.size, angle: angle, in: next.oriented)
        return next
    }

    /// Наибольший размер с пропорциями `size`, помещающийся в `area`.
    static func fit(_ size: CGSize, in area: CGSize) -> CGSize {
        guard size.width > 0, size.height > 0, area.width > 0, area.height > 0 else { return .zero }
        let scale = min(area.width / size.width, area.height / size.height)
        return CGSize(width: size.width * scale, height: size.height * scale)
    }

    /// Стоит ли рамка на снимке целиком — с допуском на округление.
    var isInside: Bool {
        let half = Self.halfExtent(size, angle: angle)
        let slack: CGFloat = 0.01
        return center.x - half.width >= -slack && center.y - half.height >= -slack
            && center.x + half.width <= oriented.width + slack
            && center.y + half.height <= oriented.height + slack
    }

    // MARK: - Внутри

    /// Вернуть рамку на снимок и запомнить как выбранную.
    private mutating func settle() {
        let shrink = min(1, Self.growth(size, angle: angle, in: oriented))
        size = CGSize(width: size.width * shrink, height: size.height * shrink)
        center = Self.clamped(center, size: size, angle: angle, in: oriented)
        wantedCenter = center
        wantedSize = size
    }

    /// Половина прямоугольника, описанного вокруг рамки на снимке.
    private static func halfExtent(_ size: CGSize, angle: Double) -> CGSize {
        let (sine, cosine) = (CGFloat(abs(sin(angle))), CGFloat(abs(cos(angle))))
        return CGSize(width: (size.width * cosine + size.height * sine) / 2,
                      height: (size.width * sine + size.height * cosine) / 2)
    }

    /// Во сколько раз рамка может вырасти (больше единицы) или должна
    /// сжаться (меньше), чтобы встать на снимок.
    private static func growth(_ size: CGSize, angle: Double, in bounds: CGSize) -> CGFloat {
        let half = halfExtent(size, angle: angle)
        return min(bounds.width / 2 / half.width, bounds.height / 2 / half.height)
    }

    private static func clamped(_ point: CGPoint, size: CGSize, angle: Double, in bounds: CGSize) -> CGPoint {
        let half = halfExtent(size, angle: angle)
        func inside(_ value: CGFloat, _ margin: CGFloat, _ length: CGFloat) -> CGFloat {
            // Рамка во всю длину: края сходятся в одну точку, и округление
            // могло бы поменять их местами.
            guard length - margin > margin else { return length / 2 }
            return min(max(value, margin), length - margin)
        }
        return CGPoint(x: inside(point.x, half.width, bounds.width),
                       y: inside(point.y, half.height, bounds.height))
    }

    private static func turn(_ point: CGPoint, by angle: Double) -> CGPoint {
        Affine.rotate(angle).apply(point)
    }

    /// Наибольшая доля движения, при которой рамка ещё на снимке. Рамка —
    /// выпуклая задача: раз начало годится, годится и всё до границы.
    private func furthest(_ step: (CGFloat) -> CropState) -> CropState {
        let full = step(1)
        if full.isInside { return full }
        var (low, high): (CGFloat, CGFloat) = (0, 1)
        for _ in 0..<18 {
            let middle = (low + high) / 2
            if step(middle).isInside { low = middle } else { high = middle }
        }
        return step(low)
    }

    /// Рамка, у которой сдвинули сторону или угол.
    private func moved(_ handle: Handle, dx: CGFloat, dy: CGFloat) -> CropState {
        var (left, right) = (-size.width / 2, size.width / 2)
        var (top, bottom) = (-size.height / 2, size.height / 2)
        // Наклон мог сжать рамку и мельче предела — тогда предел она сама:
        // иначе ручка вытолкнула бы её за снимок.
        let narrow = min(minSide, size.width)
        let low = min(minSide, size.height)
        if handle.x < 0 { left = min(left + dx, right - narrow) }
        if handle.x > 0 { right = max(right + dx, left + narrow) }
        if handle.y < 0 { top = min(top + dy, bottom - low) }
        if handle.y > 0 { bottom = max(bottom + dy, top + low) }
        return framed(CGRect(x: left, y: top, width: right - left, height: bottom - top))
    }

    /// Рамка с соотношением, выросшая на `width` от стоящего на месте края.
    private func grown(_ handle: Handle, width: CGFloat, ratio: CGFloat) -> CropState {
        let smallest = max(minSide, minSide * ratio)
        let next = max(size.width + width, min(smallest, size.width))
        let height = next / ratio
        let x = handle.x < 0 ? size.width / 2 - next : handle.x > 0 ? -size.width / 2 : -next / 2
        let y = handle.y < 0 ? size.height / 2 - height : handle.y > 0 ? -size.height / 2 : -height / 2
        return framed(CGRect(x: x, y: y, width: next, height: height))
    }

    /// Рамка по прямоугольнику в её же осях, от прежнего центра.
    private func framed(_ rect: CGRect) -> CropState {
        var next = self
        let shift = Self.turn(CGPoint(x: rect.midX, y: rect.midY), by: -angle)
        next.center = CGPoint(x: center.x + shift.x, y: center.y + shift.y)
        next.size = rect.size
        next.wantedCenter = next.center
        next.wantedSize = next.size
        return next
    }
}

/// Соотношения сторон на выбор.
enum CropRatio: Hashable, CaseIterable, Sendable {
    case free, original, square, fourFive, threeFour, nineSixteen, sixteenNine

    /// Ширина к высоте; `nil` — любое.
    func value(for oriented: CGSize) -> CGFloat? {
        switch self {
        case .free: nil
        case .original: oriented.width / max(oriented.height, 1)
        case .square: 1
        case .fourFive: 4.0 / 5.0
        case .threeFour: 3.0 / 4.0
        case .nineSixteen: 9.0 / 16.0
        case .sixteenNine: 16.0 / 9.0
        }
    }
}

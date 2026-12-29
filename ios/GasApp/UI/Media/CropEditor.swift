// SPDX-License-Identifier: Apache-2.0

import SwiftUI
import UIKit

/// Редактор кадра: подвинуть, увеличить, обрезать, повернуть, наклонить,
/// отразить. Один на всё приложение — аватар, фото в чат, фото канала и
/// кадр видео.
///
/// Рамка на экране прямая и стоит по центру, под ней ездит снимок. Что
/// можно, а что нет, решает `CropState`; экран только рисует и передаёт
/// движения пальцев.
struct CropEditor: View {
    enum Style {
        /// Рамка с ручками и выбором соотношения.
        case frame
        /// Круг: каким будет аватар. Рамка — квадрат, ручек нет.
        case circle
    }

    /// Стоящий прямо снимок; для видео — его кадр.
    let image: UIImage
    let style: Style
    let onCancel: () -> Void
    let onDone: (CropState) -> Void

    @State private var state: CropState
    @State private var ratio: CropRatio
    /// Повороты накопленные, а не по модулю четыре: иначе с 270° на 360°
    /// снимок крутился бы на экране в обратную сторону.
    @State private var quarter: Int
    /// Потянули за ручку: рамка до этого и масштаб, в котором её тянут.
    @State private var grab: Grab?
    /// Палец на снимке или на линейке: видна сетка, фон вокруг светлее.
    @State private var touching = false

    private struct Grab {
        let start: CropState
        let scale: CGFloat
    }

    init(image: UIImage, state: CropState? = nil, style: Style = .frame,
         onCancel: @escaping () -> Void, onDone: @escaping (CropState) -> Void) {
        self.image = image
        self.style = style
        self.onCancel = onCancel
        self.onDone = onDone
        let size = CGSize(width: image.size.width * image.scale, height: image.size.height * image.scale)
        let first = state.map { $0.source == size ? $0 : $0.scaled(to: size) }
            ?? CropState(source: size, ratio: style == .circle ? 1 : nil)
        _state = State(initialValue: first)
        _ratio = State(initialValue: style == .circle ? .square : .free)
        _quarter = State(initialValue: first.mirrored ? -first.turns : first.turns)
    }

    var body: some View {
        VStack(spacing: 0) {
            GeometryReader { geometry in
                stage(in: geometry.size)
            }
            controls
        }
        .background(GasAppColor.bgBase.ignoresSafeArea())
    }

    // MARK: - Снимок и рамка

    /// Поля вокруг рамки: ручкам нужно место, а верхнему краю — воздух.
    private static let margin: CGFloat = 26

    private func stage(in area: CGSize) -> some View {
        let room = CGSize(width: max(area.width - Self.margin * 2, 1), height: max(area.height - Self.margin * 2, 1))
        let scale = grab?.scale ?? CropState.fit(state.size, in: room).width / state.size.width
        let frame = frame(in: area, scale: scale)
        return ZStack {
            photo(scale: scale, at: CGPoint(x: frame.midX, y: frame.midY))
            CropShade(frame: frame, round: style == .circle)
                .fill(GasAppColor.bgBase.opacity(touching ? 0.55 : 0.8), style: FillStyle(eoFill: true))
                .animation(.easeOut(duration: 0.18), value: touching)
            CropFrameLines(frame: frame, round: style == .circle, grid: touching)
            CropTouches(
                handle: { point in
                    style == .frame ? CropFrameLines.handle(at: point, in: frame) : nil
                },
                onBegan: { touching = true },
                onHandle: { handle, moved in drag(handle, by: moved, scale: scale) },
                onPan: { delta in state.pan(by: delta, scale: scale) },
                onPinch: { factor, point in
                    state.zoom(by: factor, anchor: CGPoint(x: point.x - frame.midX, y: point.y - frame.midY),
                               scale: scale)
                },
                onEnded: finishTouch
            )
        }
        .frame(width: area.width, height: area.height)
        .clipped()
        .accessibilityElement()
        .accessibilityLabel(L10n.t("Кадр. Наклон — на линейке ниже", "Frame. Use the ruler below to straighten",
                                   "Inquadratura. Raddrizza con il righello qui sotto"))
    }

    /// Рамка на экране: по центру, а пока её тянут за ручку — там, куда
    /// ушёл палец.
    private func frame(in area: CGSize, scale: CGFloat) -> CGRect {
        var middle = CGPoint(x: area.width / 2, y: area.height / 2)
        if let grab {
            let moved = Affine.rotate(state.angle).apply(CGPoint(x: state.center.x - grab.start.center.x,
                                                                 y: state.center.y - grab.start.center.y))
            middle.x += moved.x * scale
            middle.y += moved.y * scale
        }
        let size = CGSize(width: state.size.width * scale, height: state.size.height * scale)
        return CGRect(x: middle.x - size.width / 2, y: middle.y - size.height / 2,
                      width: size.width, height: size.height)
    }

    /// Снимок под рамкой: точка `state.center` — ровно в её середине.
    private func photo(scale: CGFloat, at middle: CGPoint) -> some View {
        let whole = state.oriented
        let pivot = UnitPoint(x: state.center.x / whole.width, y: state.center.y / whole.height)
        return Image(uiImage: image)
            .resizable()
            .frame(width: state.source.width * scale, height: state.source.height * scale)
            // Отражение — после поворота (`quarter` это учитывает): тогда
            // кнопка «отразить» переворачивает то, что на экране.
            .rotationEffect(.degrees(Double(quarter) * 90))
            .scaleEffect(x: state.mirrored ? -1 : 1, y: 1)
            .frame(width: whole.width * scale, height: whole.height * scale)
            .rotationEffect(.radians(state.angle), anchor: pivot)
            .position(x: middle.x + (whole.width / 2 - state.center.x) * scale,
                      y: middle.y + (whole.height / 2 - state.center.y) * scale)
            .allowsHitTesting(false)
    }

    private func drag(_ handle: CropState.Handle, by moved: CGSize, scale: CGFloat) {
        let held = grab ?? Grab(start: state, scale: scale)
        grab = held
        state = held.start.dragged(handle,
                                   by: CGSize(width: moved.width / held.scale, height: moved.height / held.scale),
                                   ratio: ratio.value(for: state.oriented))
    }

    /// Отпустили: рамка возвращается в середину и занимает экран.
    private func finishTouch() {
        withAnimation(.snappy(duration: 0.3)) {
            grab = nil
            touching = false
        }
    }

    // MARK: - Кнопки

    private var controls: some View {
        VStack(spacing: 10) {
            AngleRuler(angle: Binding(get: { state.angle }, set: { state.setAngle($0) }),
                       touching: $touching)
            HStack(spacing: 0) {
                tool("rotate.left", L10n.t("Повернуть влево", "Rotate left", "Ruota a sinistra"), action: turn)
                Spacer()
                tool("arrow.left.and.right.righttriangle.left.righttriangle.right",
                     L10n.t("Отразить", "Mirror", "Rifletti"), action: mirror)
                if style == .frame {
                    Spacer()
                    ratioMenu
                }
                Spacer()
                tool("arrow.counterclockwise", L10n.t("Сбросить", "Reset", "Ripristina"), action: reset)
                    .disabled(isInitial)
                    .opacity(isInitial ? 0.35 : 1)
            }
            .padding(.horizontal, 28)
            EditorBar(done: L10n.t("Готово", "Done", "Fine"), onCancel: onCancel) { onDone(state) }
        }
        .padding(.top, 6)
        .background(GasAppColor.bgRaised.ignoresSafeArea(edges: .bottom))
    }

    private func tool(_ icon: String, _ label: String, action: @escaping () -> Void) -> some View {
        Button(action: action) { EditorIcon(name: icon) }
            .buttonStyle(PressScale())
            .accessibilityLabel(label)
    }

    private var ratioMenu: some View {
        Menu {
            Picker("", selection: Binding(get: { ratio }, set: { choose($0) })) {
                ForEach(CropRatio.allCases, id: \.self) { Text(Self.title($0)).tag($0) }
            }
        } label: {
            EditorIcon(name: "aspectratio", active: ratio != .free)
        }
        .accessibilityLabel(L10n.t("Соотношение сторон", "Aspect ratio", "Proporzioni"))
        .accessibilityValue(Self.title(ratio))
    }

    static func title(_ ratio: CropRatio) -> String {
        switch ratio {
        case .free: L10n.t("Свободно", "Freeform", "Libero")
        case .original: L10n.t("Как у снимка", "Original", "Originale")
        case .square: L10n.t("Квадрат", "Square", "Quadrato")
        case .fourFive: "4:5"
        case .threeFour: "3:4"
        case .nineSixteen: "9:16"
        case .sixteenNine: "16:9"
        }
    }

    private var isInitial: Bool {
        state == CropState(source: state.source, ratio: style == .circle ? 1 : nil)
    }

    private func turn() {
        UIImpactFeedbackGenerator(style: .light).impactOccurred()
        withAnimation(.snappy(duration: 0.32)) {
            quarter += state.mirrored ? 1 : -1
            state.turnLeft()
            // Выбранное «9:16» на лежащем снимке осталось бы «16:9».
            if let value = ratio.value(for: state.oriented), ratio != .original { state.setRatio(value) }
        }
    }

    private func mirror() {
        UIImpactFeedbackGenerator(style: .light).impactOccurred()
        withAnimation(.snappy(duration: 0.32)) { state.mirror() }
    }

    private func choose(_ next: CropRatio) {
        withAnimation(.snappy(duration: 0.3)) {
            ratio = next
            if let value = next.value(for: state.oriented) { state.setRatio(value) }
        }
    }

    private func reset() {
        UIImpactFeedbackGenerator(style: .light).impactOccurred()
        withAnimation(.snappy(duration: 0.35)) {
            // К ближайшему полному обороту, а не раскручивать все нажатия.
            quarter = Int((Double(quarter) / 4).rounded()) * 4
            state = CropState(source: state.source, ratio: style == .circle ? 1 : nil)
            ratio = style == .circle ? .square : .free
        }
    }
}

// MARK: - Общие части редакторов

/// Значок действия редактора: цель нажатия 48 точек, включённое — золотом.
struct EditorIcon: View {
    let name: String
    var active = false

    var body: some View {
        Image(systemName: name)
            .font(.system(size: 20, weight: .semibold))
            .foregroundStyle(active ? GasAppColor.accent : GasAppColor.textPrimary)
            .frame(width: 48, height: 44)
            .contentShape(Rectangle())
    }
}

/// Низ редактора: «Отмена» и «Готово» — под большим пальцем.
struct EditorBar: View {
    let done: String
    let onCancel: () -> Void
    let onDone: () -> Void

    var body: some View {
        HStack {
            Button(action: onCancel) {
                Text(L10n.t("Отмена", "Cancel", "Annulla"))
                    .font(GasFont.text(17))
                    .foregroundStyle(GasAppColor.textSecondary)
                    .frame(minWidth: 72, minHeight: 44, alignment: .leading)
                    .contentShape(Rectangle())
            }
            Spacer()
            Button(action: onDone) {
                Text(done)
                    .font(GasFont.sign(16))
                    .foregroundStyle(GasAppColor.accentOn)
                    .padding(.horizontal, 22)
                    .frame(minHeight: 40)
                    .background(Capsule().fill(GasAppColor.accent))
                    .contentShape(Rectangle())
            }
            .buttonStyle(PressScale())
        }
        .padding(.horizontal, 18)
        .padding(.bottom, 8)
    }
}

/// Всё вокруг рамки: затемняется, чтобы видеть, что останется.
private struct CropShade: Shape {
    var frame: CGRect
    let round: Bool

    var animatableData: AnimatablePair<AnimatablePair<CGFloat, CGFloat>, AnimatablePair<CGFloat, CGFloat>> {
        get { AnimatablePair(AnimatablePair(frame.origin.x, frame.origin.y), AnimatablePair(frame.width, frame.height)) }
        set {
            frame = CGRect(x: newValue.first.first, y: newValue.first.second,
                           width: newValue.second.first, height: newValue.second.second)
        }
    }

    func path(in rect: CGRect) -> Path {
        var path = Path(rect)
        if round { path.addEllipse(in: frame) } else { path.addRect(frame) }
        return path
    }
}

/// Рамка, уголки и сетка третей.
struct CropFrameLines: View {
    let frame: CGRect
    let round: Bool
    let grid: Bool

    var body: some View {
        ZStack {
            if round {
                Circle().stroke(.white.opacity(0.9), lineWidth: 1.5)
            } else {
                Rectangle().stroke(.white.opacity(0.75), lineWidth: 1)
                Thirds()
                    .stroke(.white.opacity(0.45), lineWidth: 0.5)
                    .opacity(grid ? 1 : 0)
                    .animation(.easeOut(duration: 0.18), value: grid)
                Grips().stroke(.white, style: StrokeStyle(lineWidth: 3.5, lineCap: .square))
            }
        }
        .frame(width: frame.width, height: frame.height)
        .position(x: frame.midX, y: frame.midY)
        .allowsHitTesting(false)
    }

    private struct Thirds: Shape {
        func path(in rect: CGRect) -> Path {
            var path = Path()
            for part in [1.0 / 3, 2.0 / 3] {
                path.move(to: CGPoint(x: rect.minX + rect.width * part, y: rect.minY))
                path.addLine(to: CGPoint(x: rect.minX + rect.width * part, y: rect.maxY))
                path.move(to: CGPoint(x: rect.minX, y: rect.minY + rect.height * part))
                path.addLine(to: CGPoint(x: rect.maxX, y: rect.minY + rect.height * part))
            }
            return path
        }
    }

    /// Уголки и короткие полоски посередине сторон — за что тянуть.
    private struct Grips: Shape {
        func path(in rect: CGRect) -> Path {
            var path = Path()
            let arm = min(18, rect.width / 4, rect.height / 4)
            for (x, inward) in [(rect.minX, CGFloat(1)), (rect.maxX, CGFloat(-1))] {
                for (y, down) in [(rect.minY, CGFloat(1)), (rect.maxY, CGFloat(-1))] {
                    path.move(to: CGPoint(x: x + arm * inward, y: y))
                    path.addLine(to: CGPoint(x: x, y: y))
                    path.addLine(to: CGPoint(x: x, y: y + arm * down))
                }
                path.move(to: CGPoint(x: x, y: rect.midY - arm / 2))
                path.addLine(to: CGPoint(x: x, y: rect.midY + arm / 2))
            }
            for y in [rect.minY, rect.maxY] {
                path.move(to: CGPoint(x: rect.midX - arm / 2, y: y))
                path.addLine(to: CGPoint(x: rect.midX + arm / 2, y: y))
            }
            return path
        }
    }

    /// Какую ручку взяли: до неё от пальца не больше 24 точек. Углы важнее
    /// сторон.
    static func handle(at point: CGPoint, in frame: CGRect) -> CropState.Handle? {
        let reach: CGFloat = 24
        // У мелкой рамки ручки не должны занять её всю — двигать снимок
        // тоже нужно.
        let inner = min(reach, frame.width / 4, frame.height / 4)
        guard frame.insetBy(dx: -reach, dy: -reach).contains(point),
              !frame.insetBy(dx: inner, dy: inner).contains(point) else { return nil }
        let x = point.x < frame.minX + inner ? -1 : point.x > frame.maxX - inner ? 1 : 0
        let y = point.y < frame.minY + inner ? -1 : point.y > frame.maxY - inner ? 1 : 0
        guard x != 0 || y != 0 else { return nil }
        return CropState.Handle(x: x, y: y)
    }
}

/// Пальцы на снимке — распознавателями UIKit.
///
/// Жесты SwiftUI здесь не годятся: при щипке `DragGesture` следит за одним
/// пальцем, и снимок прыгает, когда второй отпускают. Здесь сдвиг — по
/// середине между пальцами, щипок и сдвиг идут вместе.
struct CropTouches: UIViewRepresentable {
    let handle: (CGPoint) -> CropState.Handle?
    let onBegan: () -> Void
    /// Ручка и сдвиг от начала движения.
    let onHandle: (CropState.Handle, CGSize) -> Void
    /// Сдвиг с прошлого раза.
    let onPan: (CGSize) -> Void
    /// Во сколько раз с прошлого раза и где пальцы.
    let onPinch: (CGFloat, CGPoint) -> Void
    let onEnded: () -> Void

    func makeCoordinator() -> Coordinator { Coordinator(self) }

    func makeUIView(context: Context) -> UIView {
        let view = UIView()
        view.backgroundColor = .clear
        let pan = UIPanGestureRecognizer(target: context.coordinator, action: #selector(Coordinator.pan(_:)))
        pan.maximumNumberOfTouches = 2
        pan.delegate = context.coordinator
        let pinch = UIPinchGestureRecognizer(target: context.coordinator, action: #selector(Coordinator.pinch(_:)))
        pinch.delegate = context.coordinator
        view.addGestureRecognizer(pan)
        view.addGestureRecognizer(pinch)
        return view
    }

    func updateUIView(_ view: UIView, context: Context) { context.coordinator.owner = self }

    @MainActor
    final class Coordinator: NSObject, UIGestureRecognizerDelegate {
        var owner: CropTouches
        private var held: CropState.Handle?
        private var active = 0

        init(_ owner: CropTouches) { self.owner = owner }

        @objc func pan(_ gesture: UIPanGestureRecognizer) {
            guard let view = gesture.view else { return }
            let moved = gesture.translation(in: view)
            switch gesture.state {
            case .began:
                begin()
                // Распознаётся не сразу: ручка — там, где палец встал, а не
                // там, где он уже проехал десять точек.
                let now = gesture.location(in: view)
                held = gesture.numberOfTouches == 1
                    ? owner.handle(CGPoint(x: now.x - moved.x, y: now.y - moved.y)) : nil
                follow(gesture, moved, in: view)
            case .changed:
                follow(gesture, moved, in: view)
            case .ended, .cancelled, .failed:
                held = nil
                end()
            default:
                break
            }
        }

        private func follow(_ gesture: UIPanGestureRecognizer, _ moved: CGPoint, in view: UIView) {
            if let held {
                owner.onHandle(held, CGSize(width: moved.x, height: moved.y))
            } else {
                owner.onPan(CGSize(width: moved.x, height: moved.y))
                gesture.setTranslation(.zero, in: view)
            }
        }

        @objc func pinch(_ gesture: UIPinchGestureRecognizer) {
            guard let view = gesture.view else { return }
            switch gesture.state {
            case .began:
                begin()
            case .changed:
                guard held == nil, gesture.numberOfTouches > 1 else { return }
                owner.onPinch(gesture.scale, gesture.location(in: view))
                gesture.scale = 1
            case .ended, .cancelled, .failed:
                end()
            default:
                break
            }
        }

        private func begin() {
            active += 1
            if active == 1 { owner.onBegan() }
        }

        private func end() {
            active = max(0, active - 1)
            if active == 0 { owner.onEnded() }
        }

        func gestureRecognizer(_ gestureRecognizer: UIGestureRecognizer,
                               shouldRecognizeSimultaneouslyWith other: UIGestureRecognizer) -> Bool {
            gestureRecognizer.view === other.view
        }
    }
}

/// Линейка наклона: градусы под золотой отметкой, на нуле — защёлка.
struct AngleRuler: View {
    @Binding var angle: Double
    @Binding var touching: Bool
    @State private var start: Double?
    @State private var lastDegree = 0

    /// Точек экрана на градус.
    private static let step: CGFloat = 7
    private static let limit = 45.0

    private var degrees: Double { angle * 180 / .pi }

    var body: some View {
        VStack(spacing: 2) {
            Text(label)
                .font(GasFont.text(13, .semibold)).monospacedDigit()
                .foregroundStyle(abs(degrees) < 0.05 ? GasAppColor.textTertiary : GasAppColor.accent)
            Canvas { context, size in
                let middle = size.width / 2
                for degree in stride(from: -Int(Self.limit), through: Int(Self.limit), by: 1) {
                    let x = middle + (CGFloat(degree) - degrees) * Self.step
                    guard x > -2, x < size.width + 2 else { continue }
                    let major = degree % 5 == 0
                    let height: CGFloat = degree == 0 ? 18 : major ? 13 : 8
                    let fade = 1 - pow(abs(x - middle) / max(middle, 1), 2)
                    context.fill(
                        Path(roundedRect: CGRect(x: x - 0.75, y: size.height - height, width: 1.5, height: height),
                             cornerRadius: 0.75),
                        with: .color(GasAppColor.textSecondary.opacity((major ? 0.95 : 0.5) * max(0, fade)))
                    )
                }
                context.fill(
                    Path(roundedRect: CGRect(x: middle - 1.25, y: size.height - 24, width: 2.5, height: 24),
                         cornerRadius: 1.25),
                    with: .color(GasAppColor.accent)
                )
            }
            .frame(height: 26)
        }
        .frame(height: 48)
        .contentShape(Rectangle())
        .gesture(
            DragGesture(minimumDistance: 1)
                .onChanged { value in
                    let from = start ?? degrees
                    if start == nil {
                        start = from
                        lastDegree = Int(degrees.rounded())
                        touching = true
                    }
                    set(from - value.translation.width / Self.step)
                }
                .onEnded { _ in
                    start = nil
                    touching = false
                }
        )
        .accessibilityElement()
        .accessibilityLabel(L10n.t("Наклон", "Straighten", "Raddrizza"))
        .accessibilityValue(label)
        .accessibilityAdjustableAction { direction in
            switch direction {
            case .increment: set(degrees.rounded() + 1)
            case .decrement: set(degrees.rounded() - 1)
            @unknown default: break
            }
        }
    }

    private var label: String {
        String(format: "%.1f°", abs(degrees) < 0.05 ? 0 : degrees)
    }

    private func set(_ wanted: Double) {
        let bounded = min(max(wanted, -Self.limit), Self.limit)
        // Ровно — чаще всего и нужно: в пределах полуградуса линейка сама
        // встаёт на ноль.
        let next = abs(bounded) < 0.6 ? 0 : bounded
        let whole = Int(next.rounded())
        if whole != lastDegree {
            lastDegree = whole
            if whole == 0 {
                UIImpactFeedbackGenerator(style: .medium).impactOccurred()
            } else {
                UISelectionFeedbackGenerator().selectionChanged()
            }
        }
        angle = next * .pi / 180
    }
}

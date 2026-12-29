// SPDX-License-Identifier: Apache-2.0

import SwiftUI
import UIKit

/// Рисунок поверх снимка и «скрыть»: провёл пальцем — под ним крупные
/// квадраты.
///
/// Снимок показан уже обрезанным, а штрихи запоминаются в точках исходного:
/// обрезку потом можно поменять, и нарисованное останется на месте.
struct MarkupEditor: View {
    /// Снимок редактора целиком, без правок.
    let image: UIImage
    let onCancel: () -> Void
    let onDone: (PhotoEdits) -> Void

    @State private var edits: PhotoEdits
    @State private var current: MarkupStroke?
    @State private var tool: MarkupStroke.Tool = .pen(.red)
    @State private var weight: Weight = .medium
    /// Обрезанный снимок без штрихов.
    @State private var base: UIImage?
    /// Весь снимок квадратами — для «скрыть».
    @State private var mosaic: UIImage?

    enum Weight: CaseIterable {
        case thin, medium, thick

        /// Доля ширины видимого кадра.
        var share: CGFloat {
            switch self {
            case .thin: 0.008
            case .medium: 0.018
            case .thick: 0.04
            }
        }

        var dot: CGFloat {
            switch self {
            case .thin: 6
            case .medium: 11
            case .thick: 18
            }
        }

        var title: String {
            switch self {
            case .thin: L10n.t("Тонко", "Thin", "Sottile")
            case .medium: L10n.t("Средне", "Medium", "Medio")
            case .thick: L10n.t("Толсто", "Thick", "Spesso")
            }
        }
    }

    init(image: UIImage, edits: PhotoEdits, onCancel: @escaping () -> Void, onDone: @escaping (PhotoEdits) -> Void) {
        self.image = image
        self.onCancel = onCancel
        self.onDone = onDone
        _edits = State(initialValue: edits)
    }

    var body: some View {
        VStack(spacing: 0) {
            GeometryReader { geometry in
                let size = CropState.fit(edits.crop.size, in: CGSize(width: geometry.size.width - 16,
                                                                     height: geometry.size.height - 16))
                ZStack {
                    if let base {
                        Image(uiImage: base).resizable()
                        canvas
                    } else {
                        ProgressView().tint(GasAppColor.accent)
                    }
                }
                .frame(width: size.width, height: size.height)
                .clipShape(RoundedRectangle(cornerRadius: 6))
                .contentShape(Rectangle())
                .gesture(drawing(in: size))
                .position(x: geometry.size.width / 2, y: geometry.size.height / 2)
                .accessibilityElement()
                .accessibilityLabel(L10n.t("Рисование на снимке", "Drawing on the photo", "Disegno sulla foto"))
            }
            controls
        }
        .background(GasAppColor.bgBase.ignoresSafeArea())
        .task { await prepare() }
    }

    private var canvas: some View {
        Canvas { context, size in
            context.concatenate(edits.crop.transform(to: size).cg)
            let whole = CGRect(origin: .zero, size: edits.crop.source)
            for stroke in edits.strokes + (current.map { [$0] } ?? []) {
                let line = Path(stroke.path)
                let style = StrokeStyle(lineWidth: stroke.width, lineCap: .round, lineJoin: .round)
                switch stroke.tool {
                case let .pen(color):
                    context.stroke(line, with: .color(Color(hex: color.hex)), style: style)
                case .hide:
                    guard let mosaic else { continue }
                    context.drawLayer { layer in
                        layer.clip(to: line.strokedPath(style))
                        layer.draw(Image(uiImage: mosaic), in: whole)
                    }
                }
            }
        }
    }

    private func drawing(in size: CGSize) -> some Gesture {
        DragGesture(minimumDistance: 0)
            .onChanged { value in
                guard base != nil, let back = edits.crop.transform(to: size).inverted else { return }
                let point = back.apply(value.location)
                if current == nil {
                    // «Скрыть» — широкой кистью: закрыть лицо одним движением.
                    let share = tool == .hide ? weight.share * 3.5 : weight.share
                    current = MarkupStroke(tool: tool, points: [back.apply(value.startLocation)],
                                           width: max(1, max(edits.crop.size.width, edits.crop.size.height) * share))
                }
                current?.points.append(point)
            }
            .onEnded { _ in
                if let current { edits.strokes.append(current) }
                current = nil
            }
    }

    // MARK: - Кнопки

    private var controls: some View {
        VStack(spacing: 8) {
            HStack(spacing: 0) {
                hideButton
                Rectangle().fill(GasAppColor.line).frame(width: 1, height: 26).padding(.horizontal, 6)
                ForEach(MarkupColor.allCases, id: \.self) { swatch($0) }
            }
            .padding(.horizontal, 12)
            HStack(spacing: 0) {
                ForEach(Weight.allCases, id: \.self) { item in
                    Button { weight = item } label: {
                        Circle()
                            .fill(weight == item ? GasAppColor.accent : GasAppColor.textTertiary)
                            .frame(width: item.dot, height: item.dot)
                            .frame(width: 48, height: 44)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(PressScale())
                    .accessibilityLabel(item.title)
                    .accessibilityAddTraits(weight == item ? .isSelected : [])
                }
                Spacer()
                Button {
                    UIImpactFeedbackGenerator(style: .light).impactOccurred()
                    _ = edits.strokes.popLast()
                } label: {
                    EditorIcon(name: "arrow.uturn.backward")
                }
                .buttonStyle(PressScale())
                .disabled(edits.strokes.isEmpty)
                .opacity(edits.strokes.isEmpty ? 0.35 : 1)
                .accessibilityLabel(L10n.t("Отменить штрих", "Undo stroke", "Annulla tratto"))
            }
            .padding(.horizontal, 12)
            EditorBar(done: L10n.t("Готово", "Done", "Fine"), onCancel: onCancel) { onDone(edits) }
        }
        .padding(.top, 10)
        .background(GasAppColor.bgRaised.ignoresSafeArea(edges: .bottom))
    }

    private var hideButton: some View {
        let chosen = tool == .hide
        return Button { choose(.hide) } label: {
            Label(L10n.t("Скрыть", "Hide", "Nascondi"), systemImage: "checkerboard.rectangle")
                .font(GasFont.text(14, .semibold))
                .lineLimit(1)
                .fixedSize()
                .foregroundStyle(chosen ? GasAppColor.accentOn : GasAppColor.textPrimary)
                .padding(.horizontal, 11)
                .frame(minHeight: 36)
                .background(Capsule().fill(chosen ? GasAppColor.accent : GasAppColor.bgHover))
                .frame(minHeight: 44)
                .contentShape(Rectangle())
        }
        .buttonStyle(PressScale())
        .accessibilityAddTraits(chosen ? .isSelected : [])
        .accessibilityHint(L10n.t("Закрывает квадратами то, по чему провели",
                                  "Covers what you paint over with squares",
                                  "Copre con quadrati ciò su cui passi"))
    }

    private func swatch(_ color: MarkupColor) -> some View {
        let chosen = tool == .pen(color)
        return Button { choose(.pen(color)) } label: {
            Circle()
                .fill(Color(hex: color.hex))
                .frame(width: 24, height: 24)
                .overlay(Circle().strokeBorder(.white.opacity(0.35), lineWidth: 1))
                .padding(4)
                .overlay(Circle().strokeBorder(chosen ? GasAppColor.accent : .clear, lineWidth: 2.5))
                .frame(maxWidth: .infinity, minHeight: 44)
                .contentShape(Rectangle())
        }
        .buttonStyle(PressScale())
        .accessibilityLabel(color.title)
        .accessibilityAddTraits(chosen ? .isSelected : [])
    }

    private func choose(_ next: MarkupStroke.Tool) {
        UISelectionFeedbackGenerator().selectionChanged()
        tool = next
    }

    private func prepare() async {
        guard let source = image.cgImage else { return }
        var bare = edits
        bare.strokes = []
        let plain = bare
        let made = try? await Background.run { () -> (UIImage, UIImage?) in
            (PhotoRenderer.render(source, edits: plain, maxSide: PhotoRenderer.editingSide),
             PhotoRenderer.mosaic(of: source).map { UIImage(cgImage: $0) })
        }
        base = made?.0
        mosaic = made?.1
    }
}

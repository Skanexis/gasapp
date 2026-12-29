// SPDX-License-Identifier: Apache-2.0

import SwiftUI
import UIKit

// Набор элементов интерфейса — тот же визуальный мир, что у Android:
// ночное небо, золотая «объёмная» кнопка с тёмной кромкой, карточки.

/// Главная кнопка: золото с кромкой снизу, как у Android `GasAppButton`.
struct GoldButton: View {
    let title: String
    var isLoading = false
    var isEnabled = true
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            ZStack {
                if isLoading {
                    ProgressView().tint(GasAppColor.accentOn)
                } else {
                    Text(title)
                        .font(GasFont.sign(16))
                        .foregroundStyle(GasAppColor.accentOn)
                }
            }
            .frame(maxWidth: .infinity, minHeight: 50)
        }
        .buttonStyle(GoldButtonStyle())
        .disabled(!isEnabled || isLoading)
        .opacity(isEnabled ? 1 : 0.5)
        .accessibilityLabel(title)
    }
}

struct GoldButtonStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        let pressed = configuration.isPressed
        // Сдержаннее прежнего: кромка 3 вместо 4, обводка тоньше, угол 14
        // (DESIGN.md: кнопка 14) — та же «объёмная» кнопка, но спокойнее.
        return configuration.label
            .background(
                RoundedRectangle(cornerRadius: 14, style: .continuous)
                    .fill(pressed ? GasAppColor.accentPressed : GasAppColor.accent)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 14, style: .continuous)
                    .stroke(GasAppColor.accentEdgeDeep.opacity(0.6), lineWidth: 1)
            )
            .background(
                RoundedRectangle(cornerRadius: 14, style: .continuous)
                    .fill(GasAppColor.accentEdge)
                    .offset(y: pressed ? 1 : 3)
            )
            .offset(y: pressed ? 2 : 0)
            .animation(.easeOut(duration: 0.08), value: pressed)
    }
}

/// Второстепенная кнопка: заливка ступени «кнопки и поля», светлая кромка
/// сверху. Прежде — прозрачный контур, и на ночном фоне кнопка
/// сливалась с ним: было не понять, что это кнопка.
struct OutlineButton: View {
    let title: String
    var tone: Color = GasAppColor.textPrimary
    var isEnabled = true
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            Text(title)
                .font(GasFont.sign(16))
                .foregroundStyle(tone)
                .frame(maxWidth: .infinity, minHeight: 48)
        }
        .buttonStyle(ControlButtonStyle())
        .disabled(!isEnabled)
        .opacity(isEnabled ? 1 : 0.5)
    }
}

/// Поверхность второстепенной кнопки — светлее карточки на ступень, так
/// что кнопка читается и на фоне, и внутри карточки. Нажатие светлеет и
/// чуть сжимает; кромка — тонкий свет сверху, без тени.
struct ControlButtonStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        let pressed = configuration.isPressed
        let shape = RoundedRectangle(cornerRadius: GasRadius.button, style: .continuous)
        return configuration.label
            .background(shape.fill(pressed ? GasAppColor.line : GasAppColor.bgHover))
            .overlay(
                shape.strokeBorder(
                    LinearGradient(colors: [Color.white.opacity(0.14), Color.white.opacity(0.03)],
                                   startPoint: .top, endPoint: .bottom),
                    lineWidth: 1
                )
            )
            .scaleEffect(pressed ? 0.98 : 1)
            .animation(.easeOut(duration: 0.12), value: pressed)
    }
}

/// Карточка-подложка.
struct Card<Content: View>: View {
    @ViewBuilder let content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: 10) { content }
            .padding(14)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(
                RoundedRectangle(cornerRadius: GasRadius.card, style: .continuous).fill(GasAppColor.bgCard)
            )
            .overlay(
                RoundedRectangle(cornerRadius: GasRadius.card, style: .continuous)
                    .strokeBorder(Color.white.opacity(0.06), lineWidth: 1)
            )
    }
}

/// Поле ввода с подписью и ошибкой. Фокус — золотая обводка и мягкий
/// золотой ореол (DESIGN.md, «Inputs / Fields»); ошибка — красная обводка,
/// и её текст встаёт на место подсказки, а не добавляется к ней.
struct Field: View {
    let title: String
    @Binding var text: String
    var placeholder = ""
    var error: String?
    var keyboard: UIKeyboardType = .default
    var contentType: UITextContentType?

    @FocusState private var focused: Bool

    private var stroke: Color {
        if error != nil { return GasAppColor.error }
        return focused ? GasAppColor.accent : GasAppColor.line
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title)
                .font(GasFont.text(13, .semibold))
                .foregroundStyle(focused ? GasAppColor.textPrimary : GasAppColor.textSecondary)
            TextField(placeholder, text: $text,
                      prompt: Text(placeholder).foregroundStyle(GasAppColor.textTertiary))
                .focused($focused)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .keyboardType(keyboard)
                .textContentType(contentType)
                .font(GasFont.text(17))
                .foregroundStyle(GasAppColor.textPrimary)
                .padding(.horizontal, 14)
                .frame(minHeight: 50)
                // Вся плашка — цель нажатия, а не только строка текста.
                .contentShape(RoundedRectangle(cornerRadius: GasRadius.field, style: .continuous))
                .onTapGesture { focused = true }
                // Колодец Raised: на фоне чуть светлее ночи, в карточке —
                // утоплен в неё; поле читается в обоих местах.
                .background(RoundedRectangle(cornerRadius: GasRadius.field, style: .continuous)
                    .fill(GasAppColor.bgRaised))
                .overlay(
                    RoundedRectangle(cornerRadius: GasRadius.field, style: .continuous)
                        .strokeBorder(stroke, lineWidth: focused || error != nil ? 1.5 : 1)
                )
                // Ореол — снаружи поля, как на Android (4 dp Gold Dim).
                .background(
                    RoundedRectangle(cornerRadius: GasRadius.field + 4, style: .continuous)
                        .fill(error == nil ? GasAppColor.accentDim : GasAppColor.errorDim)
                        .padding(-4)
                        .opacity(focused ? 1 : 0)
                )
                .animation(.easeOut(duration: 0.16), value: focused)
            if let error {
                Label(error, systemImage: "exclamationmark.circle.fill")
                    .font(GasFont.caption)
                    .foregroundStyle(GasAppColor.error)
                    .transition(.opacity)
            }
        }
        .animation(.easeOut(duration: 0.16), value: error)
    }
}

/// Плашка-предупреждение (смена ключа, запрос, блокировка): значок
/// смысла, заголовок цветом смысла, пояснение — читаемым цветом.
struct Banner: View {
    enum Tone { case warn, error, info, ok }

    let title: String
    let message: String
    var tone: Tone = .warn

    private var color: Color {
        switch tone {
        case .warn: GasAppColor.warn
        case .error: GasAppColor.error
        case .info: GasAppColor.info
        case .ok: GasAppColor.ok
        }
    }

    private var icon: String {
        switch tone {
        case .warn: "exclamationmark.triangle.fill"
        case .error: "xmark.octagon.fill"
        case .info: "info.circle.fill"
        case .ok: "checkmark.seal.fill"
        }
    }

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Image(systemName: icon)
                .font(.system(size: 15, weight: .semibold))
                .foregroundStyle(color)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 4) {
                Text(title).font(GasFont.text(15, .bold)).foregroundStyle(color)
                Text(message).font(GasFont.text(14)).foregroundStyle(GasAppColor.textSecondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: GasRadius.button, style: .continuous).fill(color.opacity(0.13)))
        .overlay(RoundedRectangle(cornerRadius: GasRadius.button, style: .continuous)
            .strokeBorder(color.opacity(0.45), lineWidth: 1))
        .accessibilityElement(children: .combine)
    }
}

/// Пилюля состояния: «Это устройство», «Сверено», «Через Tor». Цвет —
/// по смыслу (GasTone), заливка — 13 % того же цвета.
struct StatusPill: View {
    let text: String
    var tone: GasTone = .slate
    var icon: String?

    var body: some View {
        HStack(spacing: 4) {
            if let icon {
                Image(systemName: icon).font(.system(size: 10, weight: .bold))
            }
            Text(text).font(GasFont.text(11, .semibold)).lineLimit(1)
        }
        .foregroundStyle(tone.ink)
        .padding(.horizontal, 9).padding(.vertical, 4)
        .background(Capsule().fill(tone.ink.opacity(0.13)))
        .overlay(Capsule().strokeBorder(tone.ink.opacity(0.25), lineWidth: 1))
        .accessibilityElement(children: .combine)
    }
}

/// Заголовок экрана в стиле GasApp.
struct ScreenTitle: View {
    let text: String
    var subtitle: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(text)
                .font(GasFont.display(30))
                .foregroundStyle(GasAppColor.textPrimary)
            if let subtitle {
                Text(subtitle)
                    .font(GasFont.text(16))
                    .foregroundStyle(GasAppColor.textSecondary)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

/// Цифровая клавиатура PIN. 🔐 Набранное хранится байтами и затирается
/// после использования (`take`), а не живёт неизменяемой строкой.
struct PinPad: View {
    @Binding var digits: [UInt8]
    var length = PinPolicy.length
    var isEnabled = true
    var onComplete: () -> Void = {}

    private let rows: [[String]] = [["1", "2", "3"], ["4", "5", "6"], ["7", "8", "9"], ["", "0", "⌫"]]

    var body: some View {
        VStack(spacing: 24) {
            HStack(spacing: 14) {
                ForEach(0..<length, id: \.self) { index in
                    Circle()
                        .fill(index < digits.count ? GasAppColor.accent : Color.clear)
                        .overlay(Circle().stroke(GasAppColor.accent, lineWidth: 2))
                        .frame(width: 16, height: 16)
                }
            }
            .accessibilityLabel(L10n.t("Введено цифр: \(digits.count) из \(length)",
                                       "Digits entered: \(digits.count) of \(length)", "Cifre inserite: \(digits.count) su \(length)"))

            VStack(spacing: 14) {
                ForEach(rows, id: \.self) { row in
                    HStack(spacing: 22) {
                        ForEach(row, id: \.self) { key in
                            keyButton(key)
                        }
                    }
                }
            }
        }
        .disabled(!isEnabled)
        .opacity(isEnabled ? 1 : 0.5)
    }

    @ViewBuilder
    private func keyButton(_ key: String) -> some View {
        if key.isEmpty {
            Color.clear.frame(width: 76, height: 76)
        } else {
            Button {
                press(key)
            } label: {
                Text(key)
                    .font(GasFont.sign(30))
                    .foregroundStyle(GasAppColor.textPrimary)
                    .frame(width: 76, height: 76)
                    .background(Circle().fill(GasAppColor.bgCard))
                    .overlay(Circle().stroke(GasAppColor.line, lineWidth: 1))
            }
            .accessibilityLabel(key == "⌫" ? L10n.t("Стереть", "Delete", "Elimina") : key)
        }
    }

    private func press(_ key: String) {
        if key == "⌫" {
            if !digits.isEmpty { digits[digits.count - 1] = 0; digits.removeLast() }
            return
        }
        guard digits.count < length, let byte = key.utf8.first else { return }
        digits.append(byte)
        if digits.count == length { onComplete() }
    }
}

extension View {
    /// Фон экрана GasApp.
    func gasScreen() -> some View {
        self
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
            .background(GasAppColor.bgBase.ignoresSafeArea())
            .toolbarBackground(GasAppColor.bgBase, for: .navigationBar)
            .toolbarColorScheme(.dark, for: .navigationBar)
    }

    /// Форма и сгруппированный список в цветах GasApp: фон — ночь,
    /// строки — карточкой, разделители — тонкой линией. Одно место вместо
    /// трёх модификаторов на каждом экране.
    func gasForm() -> some View {
        self
            .gasGrouped()
            .scrollContentBackground(.hidden)
            .background(GasAppColor.bgBase.ignoresSafeArea())
            .listRowSeparatorTint(GasAppColor.line)
    }

    /// Промежутки сгруппированного списка — плотные: между карточками и над
    /// первой. С системными на экране настроек помещалось на две строки
    /// меньше, а половину высоты занимала пустота («слишком большие
    /// отступы», владелец, 2026-12-19).
    func gasGrouped() -> some View {
        self
            .listSectionSpacing(.compact)
            .contentMargins(.top, 6, for: .scrollContent)
    }

    /// Заголовок группы: Inter 600 12, прописными, с разрядкой, приглушённым
    /// (DESIGN.md, «Label»).
    func gasLabel() -> some View {
        self
            .font(GasFont.label)
            .textCase(.uppercase)
            .tracking(1.1)
            .foregroundStyle(GasAppColor.textTertiary)
    }

    /// Вложенный экран, где главное — содержимое (переписка, канал, новый
    /// чат): компактный заголовок и без нижней панели вкладок. Прежде
    /// панель висела и здесь — над полем ввода, поверх QR-кода, — а большой
    /// заголовок списка наезжал на кнопку «назад».
    func gasPushed() -> some View {
        self
            .navigationBarTitleDisplayMode(.inline)
            .toolbar(.hidden, for: .tabBar)
    }
}

/// Фон переписки и канала — тихое небо (DESIGN.md, «Quiet sky»):
/// мягкое индиго сверху, тёплый отсвет снизу и редкие звёзды. Плоская
/// заливка за пузырями выглядела пустой; узор — неподвижный и рисуется
/// один раз (`drawingGroup`), прокрутку он не утяжеляет.
struct ChatWallpaper: View {
    var body: some View {
        ZStack {
            GasAppColor.bgBase
            RadialGradient(colors: [Color(hex: 0x2A3490, opacity: 0.55), .clear],
                           center: .topLeading, startRadius: 0, endRadius: 520)
            RadialGradient(colors: [Color(hex: 0xFFCB2E, opacity: 0.07), .clear],
                           center: .bottomTrailing, startRadius: 0, endRadius: 460)
            Canvas { context, size in
                // Звёзды — по сетке с постоянным разбросом: один и тот же
                // узор при каждом открытии, без мерцания при перерисовке.
                var seed: UInt64 = 0x9E37_79B9_7F4A_7C15
                func next() -> Double {
                    seed = seed &* 6_364_136_223_846_793_005 &+ 1_442_695_040_888_963_407
                    return Double(seed >> 11) / Double(1 << 53)
                }
                let step: CGFloat = 46
                var y: CGFloat = 0
                while y < size.height {
                    var x: CGFloat = 0
                    while x < size.width {
                        if next() < 0.32 {
                            let radius = CGFloat(0.5 + next() * 1.1)
                            let point = CGPoint(x: x + CGFloat(next()) * step, y: y + CGFloat(next()) * step)
                            let alpha = 0.10 + next() * 0.22
                            context.fill(Path(ellipseIn: CGRect(x: point.x - radius, y: point.y - radius,
                                                                width: radius * 2, height: radius * 2)),
                                         with: .color(Color.white.opacity(alpha)))
                        }
                        x += step
                    }
                    y += step
                }
            }
        }
        .drawingGroup()
        .allowsHitTesting(false)
        .accessibilityHidden(true)
    }
}

/// Знак премиума: золотой жетон с короной.
///
/// `.pill` — с подписью, под именем в профиле; `.mark` — одна корона в
/// кружке, рядом с именем в списках. Один вид везде — тот же золотой
/// градиент и кромка, что у главной кнопки (`GoldButtonStyle`).
struct PremiumBadge: View {
    enum Style { case pill, mark }
    var style: Style = .pill

    private static let gold = LinearGradient(
        colors: [Color(hex: 0xFFE58A), GasAppColor.accent, GasAppColor.accentPressed],
        startPoint: .topLeading, endPoint: .bottomTrailing)

    var body: some View {
        switch style {
        case .pill:
            HStack(spacing: 6) {
                Image(systemName: "crown.fill")
                    .font(.system(size: 11, weight: .heavy))
                Text(L10n.t("Премиум", "Premium", "Premium"))
                    .font(GasFont.text(13, .bold))
                    .lineLimit(1)
            }
            .foregroundStyle(GasAppColor.accentOn)
            .padding(.leading, 10).padding(.trailing, 12).padding(.vertical, 5)
            .background(Capsule().fill(Self.gold))
            .overlay(Capsule().strokeBorder(GasAppColor.accentEdge.opacity(0.55), lineWidth: 1))
            .shadow(color: GasAppColor.accent.opacity(0.35), radius: 8, y: 2)
            .accessibilityElement(children: .combine)
        case .mark:
            Image(systemName: "crown.fill")
                .font(.system(size: 8, weight: .heavy))
                .foregroundStyle(GasAppColor.accentOn)
                .frame(width: 16, height: 16)
                .background(Circle().fill(Self.gold))
                .accessibilityLabel(L10n.t("Премиум", "Premium", "Premium"))
        }
    }
}

/// Нажатие — лёгкое сжатие, без системной подсветки строки списка.
struct PressScale: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .scaleEffect(configuration.isPressed ? 0.96 : 1)
            .opacity(configuration.isPressed ? 0.85 : 1)
            .animation(.spring(response: 0.25, dampingFraction: 0.7), value: configuration.isPressed)
    }
}

/// Плитка действия в карточке профиля: значок над подписью, подпись в одну
/// строку (длинная — мельче, а не переносом).
struct ActionTile: View {
    let icon: String
    let title: String

    var body: some View {
        VStack(spacing: 6) {
            Image(systemName: icon)
                .font(.system(size: 18, weight: .semibold))
                .frame(height: 22)
            Text(title)
                .font(GasFont.text(13, .semibold))
                .lineLimit(1)
                .minimumScaleFactor(0.75)
        }
        .foregroundStyle(GasAppColor.accent)
        .frame(maxWidth: .infinity)
        .padding(.vertical, 12)
        .padding(.horizontal, 6)
        .background(RoundedRectangle(cornerRadius: 16, style: .continuous).fill(GasAppColor.bgRaised))
        .overlay(RoundedRectangle(cornerRadius: 16, style: .continuous).strokeBorder(GasAppColor.line.opacity(0.6), lineWidth: 1))
        .contentShape(RoundedRectangle(cornerRadius: 16, style: .continuous))
    }
}

/// Пустой верхний список (чаты, каналы) — как на Android: карточка ночного
/// неба 216 × 136 со скруглением 24, золотой жетон 56 с иконкой раздела
/// на её нижнем краю, заголовок, пояснение и одно действие (DESIGN.md,
/// «Night scene», «Gold token»).
struct EmptyScene: View {
    let icon: String
    let title: String
    let text: String
    var action: String?
    var onAction: () -> Void = {}

    init(icon: String, title: String, text: String, action: String? = nil, onAction: @escaping () -> Void = {}) {
        self.icon = icon
        self.title = title
        self.text = text
        self.action = action
        self.onAction = onAction
    }

    var body: some View {
        VStack(spacing: 14) {
            ZStack(alignment: .bottom) {
                Color.clear
                    .frame(width: 216, height: 136)
                    .overlay { Image("SceneWelcome").resizable().scaledToFill() }
                    .clipShape(RoundedRectangle(cornerRadius: 24))
                    .overlay(RoundedRectangle(cornerRadius: 24).stroke(GasAppColor.line, lineWidth: 1))
                ZStack {
                    Circle().fill(GasAppColor.accentEdge).offset(y: 4)
                    Circle().fill(GasAppColor.accent)
                    Image(systemName: icon)
                        .font(.system(size: 22, weight: .bold))
                        .foregroundStyle(GasAppColor.accentOn)
                }
                .frame(width: 56, height: 56)
                .offset(y: 28)
            }
            .padding(.bottom, 30)
            .accessibilityHidden(true)

            Text(title)
                .font(GasFont.display(22))
                .foregroundStyle(GasAppColor.textPrimary)
                .multilineTextAlignment(.center)
            Text(text)
                .font(GasFont.text(15))
                .foregroundStyle(GasAppColor.textSecondary)
                .multilineTextAlignment(.center)
                .fixedSize(horizontal: false, vertical: true)
            if let action {
                GoldButton(title: action, action: onAction)
                    .frame(maxWidth: 260)
                    .padding(.top, 6)
            }
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 28)
    }
}

/// Тихое пустое состояние — внутри экрана, а не верхний пустой список:
/// «всё прочитано», «ничего не найдено», «начните искать». Значок в
/// круглой плашке, заголовок и строка пояснения; без ночной сцены
/// (DESIGN.md: сцена — только у пустых верхних списков). Прежде здесь
/// стояла одна серая строка посреди пустоты.
struct QuietEmpty: View {
    let icon: String
    let title: String
    var text: String?
    /// Тон значка: золото — то, чего ждём; приглушённый — просто пусто.
    var tint: Color = GasAppColor.textTertiary

    var body: some View {
        VStack(spacing: 12) {
            Image(systemName: icon)
                .font(.system(size: 26, weight: .semibold))
                .foregroundStyle(tint)
                .frame(width: 68, height: 68)
                .background(Circle().fill(GasAppColor.bgCard))
                .overlay(Circle().strokeBorder(Color.white.opacity(0.06), lineWidth: 1))
                .accessibilityHidden(true)
            Text(title)
                .font(GasFont.text(17, .semibold))
                .foregroundStyle(GasAppColor.textPrimary)
                .multilineTextAlignment(.center)
            if let text {
                Text(text)
                    .font(GasFont.text(14))
                    .foregroundStyle(GasAppColor.textSecondary)
                    .multilineTextAlignment(.center)
                    .fixedSize(horizontal: false, vertical: true)
                    .frame(maxWidth: 300)
            }
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 26)
        .padding(.horizontal, 20)
        .accessibilityElement(children: .combine)
    }
}

/// QR в белой рамке постоянного размера: пока код считается — то же
/// место с индикатором, а не индикатор другой высоты. Прежде карточка с
/// QR прыгала, когда код появлялся (видео владельца 2026-12-13).
struct QRPanel: View {
    let matrix: FfiQrMatrix?
    var side: CGFloat = 260

    var body: some View {
        ZStack {
            RoundedRectangle(cornerRadius: 24, style: .continuous).fill(.white)
            if let matrix {
                QRView(matrix: matrix)
                    .padding(10)
                    .transition(.opacity)
            } else {
                ProgressView().tint(GasAppColor.bgHover)
            }
        }
        .frame(maxWidth: side)
        .aspectRatio(1, contentMode: .fit)
        .animation(.easeOut(duration: 0.2), value: matrix == nil)
    }
}

/// Перечитывание по сигналу «появилось новое» — по одному за раз.
///
/// Пачка входящих — несколько сигналов подряд, и каждый запускал своё
/// перечитывание базы: они шли одновременно, а закончившееся последним
/// старое могло нарисовать список поверх нового. Теперь, пока одно идёт,
/// остальные сигналы сливаются в одно повторное — сразу после него.
@MainActor
final class Coalescer {
    private var running = false
    private var again = false

    func run(_ action: @escaping @MainActor () async -> Void) {
        if running {
            again = true
            return
        }
        running = true
        Task { @MainActor in
            repeat {
                again = false
                await action()
            } while again
            running = false
        }
    }
}

/// Сигнал «данные изменились» от [`Inbox`] — без перерисовки того, кто его
/// ждёт.
///
/// ⚡ Экран, читающий `inbox.revision` у себя в `body`, собирается заново на
/// каждое сообщение и каждую квитанцию **любого** чата, ещё до того, как
/// узнает, есть ли ему что показать: переписка в 500 сообщений заново
/// строила список строк и сверяла его с прежним — на главном потоке, под
/// пальцем. Здесь счётчик читает пустой вид, а экран меняется, только когда
/// изменилось то, что на нём.
struct InboxSignal: View {
    /// Слышать и «чат прочитан».
    var reads = false
    let action: () -> Void
    @State private var inbox = Inbox.shared

    var body: some View {
        Color.clear
            .allowsHitTesting(false)
            .accessibilityHidden(true)
            .onChange(of: inbox.revision) { _, _ in action() }
            .onChange(of: reads ? inbox.readRevision : 0) { _, _ in action() }
    }
}

/// Размер файла: «0 КБ», а не «Zero KB» (по умолчанию ByteCountFormatter
/// пишет ноль словом).
func formatBytes(_ bytes: Int64) -> String {
    byteFormatter.string(fromByteCount: bytes)
}

/// Один на приложение: размер файла показывается в каждом пузыре с
/// вложением, и форматтер на каждый вызов стоил перерисовке ленты.
private let byteFormatter: ByteCountFormatter = {
    let formatter = ByteCountFormatter()
    formatter.countStyle = .file
    formatter.allowsNonnumericFormatting = false
    return formatter
}()

/// Аватар по имени — как `paintAvatar` на Android: инициалы цветом из
/// шести пастельных тонов поверх заливки того же цвета (16 %). Цвет
/// выбирается тем же хешем (`String.hashCode` Java), что на Android: один
/// человек — один цвет на обеих платформах. Зелёного, красного и
/// оранжевого среди тонов нет — цвет собеседника не читается как
/// состояние защиты.
struct Avatar: View {
    let name: String
    var size: CGFloat = 48
    var image: UIImage?

    private static let inks: [Color] = [
        Color(red: 1.0, green: 0.796, blue: 0.180),   // #FFCB2E
        Color(red: 0.369, green: 0.827, blue: 0.788), // #5ED3C9
        Color(red: 0.961, green: 0.604, blue: 0.722), // #F59AB8
        Color(red: 0.961, green: 0.690, blue: 0.541), // #F5B08A
        Color(red: 0.769, green: 0.663, blue: 1.0),   // #C4A9FF
        Color(red: 0.498, green: 0.769, blue: 0.961), // #7FC4F5
    ]

    var body: some View {
        let ink = Self.ink(for: name)
        ZStack {
            if let image {
                Image(uiImage: image).resizable().scaledToFill()
            } else {
                Circle().fill(ink.opacity(0.16))
                Text(Self.initials(of: name))
                    .font(GasFont.display(size * 0.38))
                    .foregroundStyle(ink)
                    .minimumScaleFactor(0.6)
            }
        }
        .frame(width: size, height: size)
        .clipShape(Circle())
        .accessibilityHidden(true)
    }

    static func ink(for name: String) -> Color {
        // Java String.hashCode: h = 31·h + UTF-16, с переполнением Int32.
        var hash: Int32 = 0
        for unit in name.utf16 { hash = hash &* 31 &+ Int32(unit) }
        let index = ((Int(hash) % inks.count) + inks.count) % inks.count
        return inks[index]
    }

    static func initials(of name: String) -> String {
        let parts = name.split(whereSeparator: { $0 == " " || $0 == "_" })
        if parts.count >= 2, let a = parts[0].first, let b = parts[1].first { return "\(a)\(b)".uppercased() }
        if let first = parts.first { return String(first.prefix(2)).uppercased() }
        return "?"
    }
}

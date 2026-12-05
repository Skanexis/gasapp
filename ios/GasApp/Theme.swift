// SPDX-License-Identifier: Apache-2.0

import SwiftUI

/// Палитра — дословно из `android/app/src/main/res/values/colors.xml`
/// (ночное небо, золотой акцент). Расхождение между платформами проще
/// всего заводится именно здесь, а заметить его на глаз трудно: менять
/// значения только вместе с Android.
///
/// Системные цвета (`.primary`, `.blue`) намеренно не используются:
/// они меняются между версиями iOS и разъезжаются с Android.
enum GasAppColor {

    // MARK: - Поверхности

    // Три ступени, каждая светлее прежней примерно в 1,27 раза: фон —
    // карточки и пузыри — кнопки, поля, чипы. Прежде ступени были ближе,
    // а фон насыщенно-фиолетовым, и второстепенные кнопки сливались с ним
    // («фоны нормально разделить кнопок и главного фона», 2026-12-05).
    static let bgBase = Color(hex: 0x0A0D1C)
    static let bgRaised = Color(hex: 0x121733)
    static let bgCard = Color(hex: 0x1C2346)
    static let bgHover = Color(hex: 0x2A3363)
    static let line = Color(hex: 0x384276)

    // MARK: - Текст

    static let textPrimary = Color(hex: 0xF5F6FF)
    static let textSecondary = Color(hex: 0xC2C8F0)
    static let textTertiary = Color(hex: 0xA3ABDD)
    static let textQuaternary = Color(hex: 0x6670AD)

    // MARK: - Акцент (золото)

    static let accent = Color(hex: 0xFFCB2E)
    static let accentHover = Color(hex: 0xFFDA66)
    static let accentPressed = Color(hex: 0xF0A800)
    static let accentOn = Color(hex: 0x2B1600)
    static let accentEdge = Color(hex: 0xB86A00)
    static let accentEdgeDeep = Color(hex: 0x7A2E00)
    static let accentDim = Color(hex: 0xFFCB2E, opacity: 0.14)

    // MARK: - Состояния

    /// 🔐 Зелёный означает «проверено», красный — «внимание». Только по
    /// назначению: зелёная галочка у несверенного контакта обесценила бы
    /// саму сверку.
    static let ok = Color(hex: 0x4ADE94)
    static let warn = Color(hex: 0xFF9A4D)
    static let error = Color(hex: 0xFF7A85)
    static let info = Color(hex: 0x7FB8FF)

    static let okDim = Color(hex: 0x4ADE94, opacity: 0.13)
    static let warnDim = Color(hex: 0xFF9A4D, opacity: 0.13)
    static let errorDim = Color(hex: 0xFF7A85, opacity: 0.13)

    // MARK: - Сообщения

    static let bubbleOutgoing = Color(hex: 0x3A45B8)
    static let bubbleOutgoingText = Color(hex: 0xF5F6FF)
    static let bubbleOutgoingMeta = Color(hex: 0xD5DAFF)

    /// Обводка в цвет золота (40 %): фокус поля, выбранное.
    static let accentLine = Color(hex: 0xFFCB2E, opacity: 0.40)
}

/// Оттенки значков в строках настроек и в карточках — те же шесть, что у
/// аватаров (DESIGN.md, «Avatar colours»), плюс два смысловых. Прежде
/// значки брали системные `.red`, `.green`, `.orange`: «Уведомления»
/// выходили красными, Face ID — зелёным, и цвета защиты теряли смысл.
///
/// 🔐 `.danger` — только для действий, которые стирают, или враждебных
/// (заблокировать, пожаловаться); `.verified` — только там, где что-то
/// действительно сверено.
enum GasTone {
    case sky, violet, teal, pink, peach, slate
    case danger, verified

    var ink: Color {
        switch self {
        case .sky: Color(hex: 0x7FC4F5)
        case .violet: Color(hex: 0xC4A9FF)
        case .teal: Color(hex: 0x5ED3C9)
        case .pink: Color(hex: 0xF59AB8)
        case .peach: Color(hex: 0xF5B08A)
        case .slate: Color(hex: 0xA3ABDD)
        case .danger: GasAppColor.error
        case .verified: GasAppColor.ok
        }
    }
}

/// Скругления по ролям (DESIGN.md, «Shapes»): одно число на роль, чтобы
/// карточки и поля не расходились по экранам на 2–4 точки.
enum GasRadius {
    static let chip: CGFloat = 10
    static let field: CGFloat = 12
    static let button: CGFloat = 14
    static let card: CGFloat = 16
    static let fab: CGFloat = 18
    static let composer: CGFloat = 22
    static let sheet: CGFloat = 24
}

extension Color {

    /// Собирает цвет из шестнадцатеричного значения.
    ///
    /// Принимает `Int`, а не строку: опечатка в строке даёт чёрный
    /// цвет молча, а неверное число не скомпилируется.
    init(hex: Int, opacity: Double = 1.0) {
        self.init(
            .sRGB,
            red: Double((hex >> 16) & 0xFF) / 255.0,
            green: Double((hex >> 8) & 0xFF) / 255.0,
            blue: Double(hex & 0xFF) / 255.0,
            opacity: opacity
        )
    }
}

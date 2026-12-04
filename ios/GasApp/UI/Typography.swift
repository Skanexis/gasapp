// SPDX-License-Identifier: Apache-2.0

import SwiftUI
import UIKit

/// Шрифты Night Camp — те же, что на Android (DESIGN.md, «Typography»).
///
/// * **Rubik Black** — вывески: заголовок экрана, крупный заголовок,
///   пустые экраны, логотип.
/// * **Rubik Bold** — надписи на кнопках.
/// * **Inter** — всё, что человек читает: сообщения, записи, подписи,
///   строки списков и настроек.
/// * Моноширинный — то, что сверяют по знаку (ключи, коды, ссылки):
///   системный, как и прежде.
///
/// Размеры масштабируются системной настройкой «Размер текста»
/// (`relativeTo:`): шрифт свой, а доступность — как у системного.
enum GasFont {
    /// Вывеска: Rubik Black.
    static func display(_ size: CGFloat, relativeTo style: Font.TextStyle = .title) -> Font {
        .custom("GasAppRubik-Black", size: size, relativeTo: style)
    }

    /// Надпись на кнопке: Rubik Bold.
    static func sign(_ size: CGFloat, relativeTo style: Font.TextStyle = .headline) -> Font {
        .custom("GasAppRubik-Bold", size: size, relativeTo: style)
    }

    /// Текст для чтения: Inter нужной насыщенности.
    static func text(_ size: CGFloat, _ weight: Font.Weight = .regular,
                     relativeTo style: Font.TextStyle = .body) -> Font {
        .custom(interName(weight), size: size, relativeTo: style)
    }

    static func interName(_ weight: Font.Weight) -> String {
        switch weight {
        case .bold, .heavy, .black: return "GasAppInter-Bold"
        case .semibold, .medium: return "GasAppInter-SemiBold"
        default: return "GasAppInter-Regular"
        }
    }

    // MARK: - Шкала (DESIGN.md, «Hierarchy»)
    //
    // Экраны набирали размеры на глаз — 11, 12, 13, 14, 15, 16, 17, — и
    // соседние подписи отличались на точку. Шкала — по ролям.

    /// Заголовок верхнего экрана, шаг онбординга: Rubik Black 28.
    static let headline = display(28, relativeTo: .largeTitle)
    /// Заголовок пустого экрана и крупной карточки: Rubik Black 22.
    static let headlineSmall = display(22, relativeTo: .title2)
    /// Заголовок карточки, имя в шапке: Inter 600 20.
    static let title = text(20, .semibold, relativeTo: .title3)
    /// Имя в строке списка, заголовок записи: Inter 600 17.
    static let titleSmall = text(17, .semibold, relativeTo: .headline)
    /// Текст сообщения, записи, описания: Inter 16.
    static let body = text(16, relativeTo: .body)
    /// Строка списка и пояснение под ней: Inter 15.
    static let callout = text(15, relativeTo: .callout)
    /// Подпись, превью, помощь под полем: Inter 13.
    static let caption = text(13, relativeTo: .footnote)
    /// Время, счётчики, «изм.»: Inter 12.
    static let meta = text(12, relativeTo: .caption)
    /// Заголовок группы и подпись поля: Inter 600 12, прописными (`gasLabel`).
    static let label = text(12, .semibold, relativeTo: .caption)

    /// Шрифты системных панелей (заголовок навигации, вкладки) — один раз
    /// при запуске: SwiftUI сам их не берёт из окружения.
    @MainActor
    static func applyToSystemBars() {
        let nav = UINavigationBarAppearance()
        nav.configureWithDefaultBackground()
        let white = UIColor(red: 0.96, green: 0.96, blue: 1, alpha: 1)
        if let large = UIFont(name: "GasAppRubik-Black", size: 32) {
            nav.largeTitleTextAttributes = [.font: UIFontMetrics(forTextStyle: .largeTitle).scaledFont(for: large),
                                            .foregroundColor: white]
        }
        if let inline = UIFont(name: "GasAppInter-SemiBold", size: 17) {
            nav.titleTextAttributes = [.font: UIFontMetrics(forTextStyle: .headline).scaledFont(for: inline),
                                       .foregroundColor: white]
        }
        UINavigationBar.appearance().standardAppearance = nav
        UINavigationBar.appearance().scrollEdgeAppearance = nav
        UINavigationBar.appearance().compactAppearance = nav

        if let tab = UIFont(name: "GasAppInter-SemiBold", size: 11) {
            UITabBarItem.appearance().setTitleTextAttributes([.font: tab], for: .normal)
        }
    }
}

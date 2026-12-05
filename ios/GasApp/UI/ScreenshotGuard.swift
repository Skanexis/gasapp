// SPDX-License-Identifier: Apache-2.0

import SwiftUI
import UIKit

/// 🔐 Переписка не попадает в скриншоты, запись и трансляцию экрана —
/// iOS-аналог `FLAG_SECURE` на Android.
///
/// # Как
///
/// В iOS нет флага «не снимать окно». Но поле пароля
/// (`isSecureTextEntry`) рисует ввод на особом холсте, который система
/// вырезает из скриншота, записи экрана, AirPlay и снимков «спросить
/// ассистента об экране». Этот холст вынимается из поля и служит
/// контейнером ([`SecureCanvasView`]): содержимое приложения лежит в нём
/// обычным дочерним контроллером. Человек видит всё как прежде, на
/// снимке — пустое место. Включение и выключение — тот же
/// `isSecureTextEntry` у того же поля.
///
/// # Что здесь было
///
/// 🔴 Слой **окна** переносился внутрь слоя поля, а само поле было
/// подвью того же окна: дерево вью и дерево слоёв расходились в цикл.
/// Любое изменение подвью окна (лист, алерт, клавиатура, меню, переход)
/// UIKit сверял заново, слой окна на кадр отрывался, и весь интерфейс
/// пропадал и появлялся — «при каждом действии» (2026-12-05).
///
/// # Чего это не даёт
///
/// Сфотографировать экран другим телефоном можно, и собеседник видел
/// сообщение у себя. Если в новой iOS холста нет, защита молча не
/// ставится, а приложение работает. Запись и трансляцию дополнительно
/// закрывает шторка (`PrivacyShield`, `UIScreen.isCaptured`). Настройка —
/// та же, что на Android (`block_screenshots`, по умолчанию включена).
@MainActor
@Observable
final class ScreenshotGuard {
    static let shared = ScreenshotGuard()

    /// Ключ настройки в базе — общий с Android.
    nonisolated static let settingKey = "block_screenshots"

    private(set) var enabled = true

    private init() {}

    /// Прочитать настройку (после входа) и применить.
    func load() {
        let value = (try? CoreStore.shared.current().settingBool(key: Self.settingKey, fallback: true)) ?? true
        setEnabled(value)
    }

    /// Включить или выключить; сохраняется в базе вызывающим.
    func setEnabled(_ value: Bool) {
        if enabled != value { enabled = value }
        // Шторка записи экрана следует той же настройке: выключил запрет —
        // запись идёт сразу, без перезапуска.
        PrivacyShield.shared.refresh()
    }
}

/// Холст защищённого поля ввода как обычный контейнер. Холста нет (иная
/// версия iOS) — содержимое кладётся в сам вид, без защиты.
final class SecureCanvasView: UIView {
    private let field = UITextField()
    /// Куда класть содержимое.
    private(set) var contentView: UIView = UIView()

    var isSecure: Bool {
        get { field.isSecureTextEntry }
        set {
            if field.isSecureTextEntry != newValue { field.isSecureTextEntry = newValue }
        }
    }

    override init(frame: CGRect) {
        super.init(frame: frame)
        field.isSecureTextEntry = true
        let canvas = field.subviews.first { String(describing: type(of: $0)).contains("CanvasView") }
        if let canvas {
            canvas.subviews.forEach { $0.removeFromSuperview() }
            canvas.isUserInteractionEnabled = true
            contentView = canvas
        }
        contentView.translatesAutoresizingMaskIntoConstraints = false
        addSubview(contentView)
        NSLayoutConstraint.activate([
            contentView.leadingAnchor.constraint(equalTo: leadingAnchor),
            contentView.trailingAnchor.constraint(equalTo: trailingAnchor),
            contentView.topAnchor.constraint(equalTo: topAnchor),
            contentView.bottomAnchor.constraint(equalTo: bottomAnchor),
        ])
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("не из раскладки")
    }
}

/// Контроллер с защищённым холстом: SwiftUI — дочерним контроллером
/// внутри холста, чтобы безопасные зоны, клавиатура и строка состояния
/// работали как обычно.
final class SecureHostController<Content: View>: UIViewController {
    let host: UIHostingController<Content>
    private let canvas = SecureCanvasView()

    var isSecure: Bool {
        get { canvas.isSecure }
        set { canvas.isSecure = newValue }
    }

    init(rootView: Content) {
        host = UIHostingController(rootView: rootView)
        super.init(nibName: nil, bundle: nil)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("не из раскладки")
    }

    override func loadView() {
        view = canvas
    }

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .clear
        addChild(host)
        host.view.backgroundColor = .clear
        host.view.translatesAutoresizingMaskIntoConstraints = false
        canvas.contentView.addSubview(host.view)
        NSLayoutConstraint.activate([
            host.view.leadingAnchor.constraint(equalTo: canvas.contentView.leadingAnchor),
            host.view.trailingAnchor.constraint(equalTo: canvas.contentView.trailingAnchor),
            host.view.topAnchor.constraint(equalTo: canvas.contentView.topAnchor),
            host.view.bottomAnchor.constraint(equalTo: canvas.contentView.bottomAnchor),
        ])
        host.didMove(toParent: self)
    }

    override var childForStatusBarStyle: UIViewController? { host }
    override var childForStatusBarHidden: UIViewController? { host }
    override var childForHomeIndicatorAutoHidden: UIViewController? { host }
}

/// SwiftUI-обёртка: содержимое — в защищённом холсте.
///
/// ⚠️ Окружение SwiftUI через границу контроллера не проходит: всё, что
/// нужно содержимому (`AppModel` и прочее), передаётся внутри `content`.
struct ScreenshotProtected<Content: View>: UIViewControllerRepresentable {
    let enabled: Bool
    let content: Content

    func makeUIViewController(context: Context) -> SecureHostController<Content> {
        let controller = SecureHostController(rootView: content)
        controller.isSecure = enabled
        return controller
    }

    func updateUIViewController(_ controller: SecureHostController<Content>, context: Context) {
        controller.host.rootView = content
        controller.isSecure = enabled
    }
}

extension View {
    /// Содержимое не попадает в снимки экрана, пока настройка включена.
    /// Только для того, чему не нужно окружение снаружи (см.
    /// [`ScreenshotProtected`]).
    @MainActor
    func screenshotProtected() -> some View {
        ScreenshotProtected(enabled: ScreenshotGuard.shared.enabled, content: self)
            .ignoresSafeArea()
    }
}

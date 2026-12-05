// SPDX-License-Identifier: Apache-2.0

import UIKit

/// 🔐 Переписка не попадает в скриншоты, запись и трансляцию экрана —
/// iOS-аналог `FLAG_SECURE` на Android.
///
/// # Как
///
/// В iOS нет флага «не снимать окно». Но поле пароля
/// (`isSecureTextEntry`) рисует ввод на особом слое, который система
/// вырезает из скриншота, записи экрана, AirPlay и снимков «спросить
/// ассистента об экране». Слой окна приложения переносится внутрь этого
/// слоя: человек видит всё как прежде, на снимке — пустой экран.
/// Касания и жесты не затрагиваются: меняется только дерево слоёв, вьюхи
/// остаются в окне.
///
/// Это тот же приём, что у мессенджеров с «секретными чатами» и у
/// банковских приложений. Он опирается на устройство системного слоя, а
/// не на открытое API: если в новой iOS слоя нет, защита молча не
/// ставится, а приложение работает. Запись и трансляцию дополнительно
/// закрывает шторка (`PrivacyShield`, `UIScreen.isCaptured`).
///
/// # Чего это не даёт
///
/// Сфотографировать экран другим телефоном можно, и собеседник видел
/// сообщение у себя. Настройка — та же, что на Android
/// (`block_screenshots`, по умолчанию включена).
@MainActor
final class ScreenshotGuard {
    static let shared = ScreenshotGuard()

    /// Ключ настройки в базе — общий с Android.
    nonisolated static let settingKey = "block_screenshots"

    private struct Shield {
        weak var window: UIWindow?
        let field: UITextField
        weak var originalSuperlayer: CALayer?
    }

    private var shields: [ObjectIdentifier: Shield] = [:]
    private(set) var enabled = true

    private init() {}

    /// Прочитать настройку (после входа) и применить.
    func load() {
        let value = (try? CoreStore.shared.current().settingBool(key: Self.settingKey, fallback: true)) ?? true
        setEnabled(value)
    }

    /// Включить или выключить; сохраняется в базе вызывающим.
    func setEnabled(_ value: Bool) {
        enabled = value
        refresh()
    }

    /// Пройти по окнам приложения: защитить новые, снять — если выключено.
    func refresh() {
        let windows = UIApplication.shared.connectedScenes
            .compactMap { $0 as? UIWindowScene }
            .flatMap(\.windows)
        for window in windows {
            if enabled { protect(window) } else { unprotect(window) }
        }
        // Окна, которых больше нет, — забыть.
        shields = shields.filter { $0.value.window != nil }
    }

    private func protect(_ window: UIWindow) {
        let key = ObjectIdentifier(window)
        guard shields[key] == nil, let superlayer = window.layer.superlayer else { return }

        let field = UITextField()
        field.isSecureTextEntry = true
        field.isUserInteractionEnabled = false
        field.isAccessibilityElement = false
        window.addSubview(field)
        field.frame = .zero

        superlayer.addSublayer(field.layer)
        // Слой «защищённого холста» — последний у поля (iOS 17+).
        guard let canvas = field.layer.sublayers?.last else {
            field.layer.removeFromSuperlayer()
            field.removeFromSuperview()
            superlayer.addSublayer(window.layer)
            return
        }
        canvas.addSublayer(window.layer)
        shields[key] = Shield(window: window, field: field, originalSuperlayer: superlayer)
    }

    private func unprotect(_ window: UIWindow) {
        let key = ObjectIdentifier(window)
        guard let shield = shields.removeValue(forKey: key) else { return }
        if let superlayer = shield.originalSuperlayer {
            superlayer.addSublayer(window.layer)
        }
        shield.field.layer.removeFromSuperlayer()
        shield.field.removeFromSuperview()
    }
}

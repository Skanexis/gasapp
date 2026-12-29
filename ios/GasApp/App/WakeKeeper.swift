// SPDX-License-Identifier: Apache-2.0

import Foundation

/// Держит поручение расширению уведомлений свежим (`WakeBox`): токен,
/// дорога и — для Tor — выдержка из каталога.
///
/// Меняется хоть что-то из этого — поручение переписывается: выбрали Tor, и
/// расширение с этой секунды не ходит напрямую.
@MainActor
final class WakeKeeper {
    static let shared = WakeKeeper()

    /// Выдержка свежее этого не переписывается: узлы и точки знакомства
    /// сервера за час не меняются, а обходить каталог на каждый чих незачем.
    private static let excerptFreshFor: TimeInterval = 3600

    /// Что записано в прошлый раз — чтобы не трогать Keychain зря.
    private var written: WakeBox.Errand?
    /// Когда записана выдержка; `nil` — в этом запуске ещё не смотрели.
    private var excerptAt: Date?
    private var excerpting = false

    private init() {}

    /// Переписать поручение, если что-то изменилось. Зовётся после
    /// регистрации токена, смены сети и переключателей уведомлений.
    ///
    /// Режим сети ещё не прочитан (приложение запустил пуш, базу не
    /// открывали) — остаётся прежнее поручение.
    func refresh() {
        guard NetworkController.shared.currentMode != nil else { return }
        let errand = Self.errand()
        if errand != written ?? WakeBox.errand() {
            guard WakeBox.save(errand) else { return }
        }
        written = errand
        refreshExcerpt()
    }

    /// Обновить выдержку Tor, если он выбран, готов, а прежняя устарела.
    /// Не ждёт: каталог перебирается не на главном потоке. Зовётся часто —
    /// после каждого приёма: приложение могут смахнуть в любой миг.
    func refreshExcerpt() {
        guard !excerpting else { return }
        if let excerptAt, abs(excerptAt.timeIntervalSinceNow) < Self.excerptFreshFor { return }
        guard case .tor? = (written ?? WakeBox.errand())?.route else { return }
        if excerptAt == nil, let date = WakeBox.excerptDate(),
           abs(date.timeIntervalSinceNow) < Self.excerptFreshFor {
            excerptAt = date
            return
        }
        excerpting = true
        Background.detach {
            // `nil` — Tor ещё не готов: следующий повод спросит снова.
            let excerpt = embeddedTorExcerpt()
            if let excerpt { WakeBox.save(excerpt: excerpt) }
            Task { @MainActor in
                WakeKeeper.shared.excerpting = false
                if excerpt != nil { WakeKeeper.shared.excerptAt = Date() }
            }
        }
    }

    /// Стёрто всё (`CoreStore.wipe` уже убрал и общее): написанного нет.
    func forget() {
        written = nil
        excerptAt = nil
    }

    /// Поручение по нынешним настройкам; `nil` — расширению нечего делать.
    private static func errand() -> WakeBox.Errand? {
        let push = Push.shared
        guard push.enabled || push.receivesQuietly,
              CoreStore.shared.hasAccount,
              let (device, token) = LockedInbox.knownToken,
              let server = AppConfig.serverURL, server.scheme == "https", let host = server.host,
              let route = route() else { return nil }
        return WakeBox.Errand(
            serverHost: host,
            serverPort: UInt16(server.port ?? 443),
            pins: AppConfig.pins.pins.sorted(),
            pinsExpireMillis: AppConfig.pins.expiration.map { Int64($0.timeIntervalSince1970 * 1000) },
            route: route,
            device: device,
            token: token,
            hidesNotification: !push.enabled && push.mayHide
        )
    }

    /// 🔐 Режим ещё не прочитан из базы — поручения нет: догадка «напрямую»
    /// выдала бы адрес того, кто выбрал Tor.
    private static func route() -> WakeBox.Errand.Route? {
        switch NetworkController.shared.currentMode {
        case .direct?: return .direct
        case let .socks5(host, port)?: return .socks(host: host, port: port)
        case .tor?:
            guard let onion = AppConfig.serverOnion else { return nil }
            return .tor(onion: onion, bridges: NetworkController.shared.bridgesInUse)
        case nil: return nil
        }
    }
}

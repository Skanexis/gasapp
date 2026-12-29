// SPDX-License-Identifier: Apache-2.0

import SwiftUI
import UserNotifications

/// Пустые пуш-уведомления Apple (APNs).
///
/// 🔐 Сервер (служба `gasapp-server-admin push` на машине базы) просит
/// Apple показать «Новое сообщение» — ключом строки `PUSH_NEW_MESSAGE`,
/// которую телефон переводит сам (`Localizable.strings`). Ни текста, ни
/// имени, ни чата: Apple видит лишь, что устройству что-то пришло, и
/// когда. Сервер будит телефон на каждое сообщение, сразу (пришедшие
/// в одну секунду — одним пушем), и каждое — своим уведомлением.
///
/// Токен называется серверу после каждого входа (он подписан ключом
/// устройства, а ключ доступен только при открытой базе) — Apple меняет
/// токен без спроса.
@MainActor
final class Push: NSObject, UNUserNotificationCenterDelegate {
    static let shared = Push()

    private static let enabledKey = "push.enabled"

    /// Включены ли уведомления (по умолчанию — да; выключаются в настройках).
    ///
    /// Выключенные не показываются, но телефон по-прежнему будится забрать
    /// сообщение ([`receivesQuietly`]).
    var enabled: Bool {
        get { SecureStore.int(Self.enabledKey) != 2 }
        set {
            // Выключили в этой версии — приём в фоне остаётся, пока человек
            // не выключит и его.
            if !newValue, SecureStore.int(Self.quietKey) == 0 { SecureStore.set(1, for: Self.quietKey) }
            SecureStore.set(newValue ? 1 : 2, for: Self.enabledKey)
            registeredCache = nil
        }
    }

    private static let quietKey = "push.quiet"

    /// Уведомления выключены, а сообщения всё равно забираются в фоне: тихий
    /// пуш (`apns-quiet`) будит приложение, ничего не показывая. Сообщение
    /// на месте, когда человек войдёт, и собеседник видит вторую галочку.
    ///
    /// 🔐 Apple при этом узнаёт, когда приходят сообщения, — как и с
    /// включёнными. Кто не хочет и этого, выключает здесь: сервер забывает
    /// токен. Выключившие уведомления в прежних версиях сделали это под
    /// таким обещанием — им приём в фоне сам не включается.
    var receivesQuietly: Bool {
        get { SecureStore.int(Self.quietKey) == 1 }
        set { SecureStore.set(newValue ? 1 : 2, for: Self.quietKey) }
    }

    /// Может ли расширение убрать пуш до показа: на это нужно право Apple
    /// (`GASAPP_NOTIFY_FILTERING` в `Config/Base.xcconfig`,
    /// `docs/ops/ios-notify-extension.md`). Тогда и у выключенных уведомлений
    /// сообщения приходят смахнутому приложению; без права — только
    /// свёрнутому, тихим пушем.
    let mayHide = (Bundle.main.object(forInfoDictionaryKey: "GASAPPNotifyFiltering") as? String) == "YES"

    private var pendingToken: String?

    /// После входа: спросить разрешение (один раз) и зарегистрироваться.
    ///
    /// Человек показывать уведомления не разрешил — токен нужен всё равно:
    /// iOS такой пуш не покажет, а приложение разбудит.
    func sync() {
        UNUserNotificationCenter.current().delegate = self
        WakeKeeper.shared.refresh()
        guard enabled else {
            disable()
            return
        }
        Task {
            _ = try? await UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound])
            UIApplication.shared.registerForRemoteNotifications()
        }
    }

    /// Выключить показ. Сервер сначала забывает прежний токен — с этой
    /// секунды уведомлений нет, — и только потом узнаёт его тихим, если
    /// приём в фоне нужен ([`receivesQuietly`]). Не знает тихих (прежняя
    /// версия) — телефон просто не будится.
    func disable() {
        let known = SecureStore.int(Self.registeredKey)
        guard known == Self.loud || (known == Self.quiet && !receivesQuietly) else {
            if receivesQuietly { UIApplication.shared.registerForRemoteNotifications() }
            return
        }
        guard !silencing, let messenger = try? CoreStore.shared.current() else { return }
        silencing = true
        Task.detached(priority: .userInitiated) {
            let done = (try? messenger.unregisterPushToken(nowMillis: CoreStore.nowMillis)) != nil
            await MainActor.run {
                Push.shared.silencing = false
                guard done else { return }
                SecureStore.set(0, for: Push.registeredKey)
                Push.shared.registeredCache = nil
                if Push.shared.receivesQuietly {
                    UIApplication.shared.registerForRemoteNotifications()
                } else if !Push.shared.enabled {
                    UIApplication.shared.unregisterForRemoteNotifications()
                }
            }
        }
    }

    private var silencing = false

    private static let registeredKey = "push.registered"
    /// Сервер знает токен и показывает уведомления.
    private static let loud = 1
    /// Сервер знает токен, но будит молча.
    private static let quiet = 2

    /// Назван ли серверу токен: тогда о новом сообщении сообщит пуш,
    /// и опрос сервера в затишье может быть реже (`Inbox`).
    /// Ответ запоминается: спрашивает его опрос сервера, из главного
    /// потока, а за ним — два чтения Keychain.
    var isRegistered: Bool {
        if let registeredCache { return registeredCache }
        let value = enabled && SecureStore.int(Self.registeredKey) == Self.loud
        registeredCache = value
        return value
    }

    private var registeredCache: Bool?

    /// Токен от Apple → серверу (за подписью устройства).
    func didRegister(token: Data) {
        let hex = token.map { String(format: "%02x", $0) }.joined()
        pendingToken = hex
        send()
    }

    /// Отправляет токен, если база открыта; иначе — при следующем входе.
    func send() {
        guard let hex = pendingToken, let messenger = try? CoreStore.shared.current() else { return }
        let shown = enabled
        guard shown || receivesQuietly else { return }
        // Выключены, а сервер ещё помнит звонкий токен: сперва отозвать.
        if !shown, SecureStore.int(Self.registeredKey) == Self.loud {
            disable()
            return
        }
        // Отладочная сборка из Xcode получает токен песочницы APNs;
        // TestFlight и App Store — боевой.
        #if DEBUG
        let provider: FfiPushProvider = shown ? .apnsSandbox : mayHide ? .apnsSandboxHidden : .apnsSandboxQuiet
        #else
        let provider: FfiPushProvider = shown ? .apns : mayHide ? .apnsHidden : .apnsQuiet
        #endif
        guard !sending else { return }
        sending = true
        lastAttempt = Date()
        Task.detached(priority: .userInitiated) {
            let done = (try? messenger.registerPushToken(provider: provider, token: hex, nowMillis: CoreStore.nowMillis)) != nil
            await MainActor.run {
                Push.shared.sending = false
                guard done else { return }
                // Названо — повторять незачем до следующего токена от Apple.
                // Переключили, пока запрос шёл, — назвать ещё раз.
                SecureStore.set(shown ? Push.loud : Push.quiet, for: Push.registeredKey)
                Push.shared.registeredCache = nil
                guard Push.shared.enabled == shown, shown || Push.shared.receivesQuietly else {
                    Push.shared.sync()
                    return
                }
                if Push.shared.pendingToken == hex { Push.shared.pendingToken = nil }
            }
        }
    }

    private var sending = false
    private var lastAttempt = Date.distantPast

    /// Токен ещё не дошёл до сервера — ещё раз, когда сеть есть (`Inbox`
    /// после удачного приёма). Прежде токен отправлялся один раз сразу
    /// после входа: через Tor в этот миг цепочка ещё строится, запрос
    /// падал молча — и до следующего входа уведомлений не было вовсе.
    func retryPending() {
        guard pendingToken != nil, Date().timeIntervalSince(lastAttempt) > 20 else { return }
        send()
    }

    /// Запрещены ли уведомления GasApp в настройках iPhone.
    static func isDenied() async -> Bool {
        await UNUserNotificationCenter.current().notificationSettings().authorizationStatus == .denied
    }

    /// Настройки уведомлений GasApp в iPhone.
    static func openSystemSettings() {
        if let url = URL(string: UIApplication.openNotificationSettingsURLString) { UIApplication.shared.open(url) }
    }

    /// Человек вошёл и видит переписку: показанные «Новое сообщение»
    /// убираются из центра уведомлений и с экрана блокировки. Пуш теперь
    /// на каждое сообщение, каждый — своим уведомлением, и без этого они
    /// копились бы стопкой и после прочтения. Текст у всех один и тот же,
    /// по чатам их не различить — убираются все.
    func clearDelivered() {
        UNUserNotificationCenter.current().removeAllDeliveredNotifications()
    }

    // MARK: - UNUserNotificationCenterDelegate

    /// Приложение открыто — баннер не нужен: новое и так на экране.
    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter, willPresent notification: UNNotification,
        withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void
    ) {
        // Пуш при открытом приложении — сигнал «на сервере новое»:
        // очередь забирается сейчас, а не по расписанию опроса.
        Task { @MainActor in Inbox.shared.hurry() }
        completionHandler([])
    }

    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse,
        withCompletionHandler completionHandler: @escaping () -> Void
    ) {
        // Нажатие открывает приложение — дальше экран входа по PIN.
        completionHandler()
    }
}

/// Делегат приложения — только ради токена APNs: SwiftUI его не отдаёт.
final class AppDelegate: NSObject, UIApplicationDelegate {
    /// Запустил пуш, а не человек: 🔋🔐 встроенный Tor — как у свёрнутого,
    /// без запаса анонимных цепочек (`PushWake`). На экране — снимется
    /// (`AppModel.scenePhaseChanged`).
    func application(_ application: UIApplication,
                     didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil) -> Bool {
        if application.applicationState == .background {
            torAppForeground(foreground: false)
            NetworkController.shared.setForeground(false)
        }
        return true
    }

    func application(_ application: UIApplication,
                     didRegisterForRemoteNotificationsWithDeviceToken deviceToken: Data) {
        Task { @MainActor in Push.shared.didRegister(token: deviceToken) }
    }

    func application(_ application: UIApplication,
                     didFailToRegisterForRemoteNotificationsWithError error: Error) {
        // Без пушей приложение работает: сообщения придут при открытии.
    }

    /// Пуш с `content-available` разбудил приложение: сообщение забирается,
    /// пока человек видит уведомление (`PushWake`). iOS зовёт в главном
    /// потоке и ждёт ответа не дольше ~30 с.
    func application(_ application: UIApplication,
                     didReceiveRemoteNotification userInfo: [AnyHashable: Any],
                     fetchCompletionHandler completionHandler: @escaping (UIBackgroundFetchResult) -> Void) {
        MainActor.assumeIsolated { PushWake.shared.woke(completionHandler) }
    }

    /// 🔐 Сторонние клавиатуры — не в GasApp: с «полным доступом» они
    /// вправе отправлять набранное в сеть, то есть читать переписку до
    /// шифрования. Внутри приложения — только системная.
    func application(_ application: UIApplication,
                     shouldAllowExtensionPointIdentifier identifier: UIApplication.ExtensionPointIdentifier) -> Bool {
        identifier != .keyboard
    }
}

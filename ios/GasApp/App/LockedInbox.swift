// SPDX-License-Identifier: Apache-2.0

import Foundation
import UIKit

/// ⚡ Приём, пока приложение заперто PIN: конверты забираются по токену
/// уведомлений и ждут входа, не расшифрованные (`gasapp-ffi/src/spool.rs`).
///
/// Два повода забрать: пуш разбудил свёрнутое приложение (`PushWake`) и
/// открылся экран PIN (`AppModel`). Смахнутое приложение iOS не будит — за
/// него забирает расширение уведомлений, в ту же копилку (`WakeBox`).
/// После PIN копилка разбирается первой,
/// без сети, — новое на экране сразу, а не после первого круга через Tor.
/// Забранное сервер считает дошедшим до телефона, и собеседник видит
/// вторую галочку, хотя приложение не открывали.
///
/// 🔐 Ключей без PIN нет и здесь: в копилке — тот же шифр, что на сервере.
/// Токен лежит в Keychain («после первой разблокировки, только на этом
/// телефоне») и умеет одно — забрать шифр; подтвердить приём (удалить с
/// сервера) может только подпись после входа. Стирание аккаунта уносит и
/// копилку (`WakeBox.clear`).
@MainActor
final class LockedInbox {
    static let shared = LockedInbox()

    private static let tokenKey = "notify.token"
    private static let deviceKey = "notify.device"
    private static let knownKey = "notify.known"

    private var fetching: Task<Int, Never>?
    private var registering = false
    /// Токен назван серверу в этом сеансе — до следующего входа не спрашивать.
    private var registered = false
    private var lastFetch = Date.distantPast

    private init() {}

    /// Каталог копилки: общий с расширением, а в сборке без группы — внутри
    /// данных приложения. 🔐 `completeUnlessOpen`: запертый телефон может
    /// положить новый файл, а прочесть закрытый — нет.
    nonisolated private static func directory() -> URL {
        let own = CoreStore.shared.dataDirectory.appendingPathComponent("spool", isDirectory: true)
        if let shared = WakeBox.spool {
            moveAside(from: own, to: shared)
            return shared
        }
        try? FileManager.default.createDirectory(
            at: own, withIntermediateDirectories: true,
            attributes: [.protectionKey: FileProtectionType.completeUnlessOpen])
        return own
    }

    /// Обновились с версии, где копилка была внутри приложения: забранное до
    /// обновления переезжает. Не вышло — не потеря: конверты целы на сервере
    /// до подтверждения.
    nonisolated private static func moveAside(from old: URL, to new: URL) {
        let files = FileManager.default
        guard files.fileExists(atPath: old.path) else { return }
        for file in (try? files.contentsOfDirectory(at: old, includingPropertiesForKeys: nil)) ?? [] {
            try? files.moveItem(at: file, to: new.appendingPathComponent(file.lastPathComponent))
        }
        try? files.removeItem(at: old)
    }

    /// Устройство и токен, которые сервер уже знает, — для расширения
    /// уведомлений (`WakeKeeper`).
    static var knownToken: (device: String, token: Data)? {
        guard SecureStore.int(knownKey) == 1, let token = SecureStore.data(tokenKey),
              let owner = SecureStore.data(deviceKey) else { return nil }
        return (String(decoding: owner, as: UTF8.self), token)
    }

    // MARK: - Токен

    /// База открыта и сервер отвечает: назвать ему токен. Повторный вызов
    /// в том же сеансе ничего не делает, а ядро и само не повторяет того же
    /// токена сутки (`register_notify_token`).
    func register() {
        guard !registered, !registering,
              let device = CoreStore.shared.deviceId,
              let messenger = try? CoreStore.shared.current() else { return }
        registering = true
        Background.detach {
            let named = Self.name(device: device, messenger: messenger)
            Task { @MainActor in
                LockedInbox.shared.registering = false
                LockedInbox.shared.registered = named
                if named { WakeKeeper.shared.refresh() }
            }
        }
    }

    nonisolated private static func name(device: String, messenger: Messenger) -> Bool {
        let owner = SecureStore.data(deviceKey).map { String(decoding: $0, as: UTF8.self) }
        let token: Data
        // Keychain переживает переустановку: токен прежнего устройства этому
        // не подходит.
        if owner == device, let stored = SecureStore.data(tokenKey), stored.count == 32 {
            token = stored
        } else {
            token = Data(generateNotifyToken())
            SecureStore.set(0, for: knownKey, access: .afterFirstUnlock)
            guard SecureStore.set(token, for: tokenKey, access: .afterFirstUnlock),
                  SecureStore.set(Data(device.utf8), for: deviceKey, access: .afterFirstUnlock)
            else { return false }
        }
        guard (try? messenger.registerNotifyToken(token: token, nowMillis: CoreStore.nowMillis)) != nil
        else { return false }
        if SecureStore.int(knownKey) != 1 {
            SecureStore.set(1, for: knownKey, access: .afterFirstUnlock)
        }
        return true
    }

    /// Приложение заперли: в следующем сеансе токен проверится снова.
    func sessionEnded() {
        registered = false
    }

    // MARK: - Забрать

    /// Экран PIN открыт: забрать очередь, пока человек вводит PIN.
    func fetchWhileLocked() {
        guard Date().timeIntervalSince(lastFetch) > 3 else { return }
        Task { _ = await fetch(upTo: 25) }
    }

    /// Забирает очередь по токену; возвращает, сколько конвертов пришло.
    /// Ждёт маршрута (Tor) не дольше `seconds`. Идёт уже — дождаться его.
    func fetch(upTo seconds: TimeInterval) async -> Int {
        if let fetching { return await fetching.value }
        guard CoreStore.shared.hasAccount, SecureStore.int(Self.knownKey) == 1,
              let token = SecureStore.data(Self.tokenKey),
              let owner = SecureStore.data(Self.deviceKey),
              let server = AppConfig.serverURL else { return 0 }
        let device = String(decoding: owner, as: UTF8.self)
        let task = Task { () -> Int in
            _ = try? await Background.run { NetworkController.shared.openRouteBeforePin() }
            await NetworkController.shared.awaitRoute(upTo: seconds)
            guard NetworkRoute.current != .closed else { return 0 }
            let taken = try? await Background.run { () -> FfiSpooled in
                try notifyFetch(
                    transport: PlatformTransport(baseURL: server, pins: AppConfig.pins),
                    deviceId: device, token: token, spoolDir: Self.directory().path)
            }
            return Int(taken?.fetched ?? 0)
        }
        fetching = task
        let count = await task.value
        fetching = nil
        lastFetch = Date()
        // Пока забирали, человек вошёл: разобрать сейчас, а не в следующий раз.
        if count > 0, let messenger = try? CoreStore.shared.current() { open(messenger) }
        return count
    }

    // MARK: - Разобрать

    private var opening: Task<Void, Never>?

    /// PIN введён: разобрать копилку до показа списка — но не держать вход
    /// дольше `seconds`, остальное доразберётся за спиной и появится само.
    func openBeforeShowing(_ messenger: Messenger, upTo seconds: TimeInterval) async {
        open(messenger)
        let deadline = Date().addingTimeInterval(seconds)
        while opening != nil, Date() < deadline {
            try? await Task.sleep(nanoseconds: 10_000_000)
        }
    }

    /// По одному разбору за раз: идёт уже — второй не нужен.
    private func open(_ messenger: Messenger) {
        guard opening == nil, let device = CoreStore.shared.deviceId else { return }
        opening = Task { @MainActor in
            let report = try? await Background.run { () -> FfiReceived? in
                let path = Self.directory().path
                guard spooledCount(spoolDir: path) > 0 else { return nil }
                return try messenger.receiveSpooled(deviceId: device, spoolDir: path,
                                                    nowMillis: CoreStore.nowMillis)
            }
            // Подтверждения и квитанции уйдут с первым приёмом: сеть после
            // входа ещё открывается, а показ её не ждёт.
            if let report, report.envelopes > 0 { Inbox.shared.spoolOpened() }
            self.opening = nil
        }
    }
}

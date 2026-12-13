// SPDX-License-Identifier: Apache-2.0

import Foundation
import Observation
#if canImport(UIKit)
import UIKit
#endif

/// Автоматическая копия на сервер GasApp — раз в сутки, сама.
///
/// Человек один раз записывает ключ восстановления (или вводит свой), и
/// дальше приложение каждый день кладёт на сервер следующее звено
/// цепочки копий (`Messenger.backupToServer`). На новом телефоне
/// достаточно ввести тот же ключ — переписка скачается с сервера.
///
/// 🔐 Ключ лежит в Keychain «только на этом устройстве»: без него
/// ежедневная копия невозможна (решение владельца, 2026-12-13). Сервер
/// ключа не видит и не знает, чья копия: ячейку открывает секрет,
/// выведенный из ключа, а содержимое зашифровано им же.
///
/// Копия делается, только пока приложение открыто: база заперта PIN, и
/// в фоне её открыть нечем. Раз в сутки при входе — достаточно.
@MainActor
@Observable
final class AutoBackup {
    static let shared = AutoBackup()

    /// Чем кончилась последняя попытка.
    enum Outcome: Equatable {
        case none
        case saved
        /// На сервере копия этого ключа с другого телефона, а у этого
        /// своей цепочки нет: заменить — только явным решением.
        case existsElsewhere
        case failed
    }

    private(set) var running = false
    private(set) var outcome: Outcome = .none
    private(set) var lastSavedMillis: Int64?
    /// Сколько занимает копия на сервере, байт (после успешной копии).
    private(set) var serverBytes: UInt64?

    private static let keyItem = "backup.server.key"
    private static let replaceItem = "backup.server.allow-replace"
    private static let lastSavedItem = "backup.server.last-saved"
    private static let lastTriedItem = "backup.server.last-tried"

    /// Раз в сутки; после неудачи — не чаще раза в час.
    private static let interval: Int64 = 24 * 3600 * 1000
    private static let retryAfter: Int64 = 3600 * 1000

    private init() {
        let saved = Int64(SecureStore.int(Self.lastSavedItem))
        lastSavedMillis = saved > 0 ? saved : nil
    }

    /// Растёт при включении и выключении: Keychain не наблюдаем, а
    /// экраны должны перерисоваться.
    private var revision = 0

    /// Включена ли копия на сервер (ключ на устройстве).
    var enabled: Bool {
        _ = revision
        return SecureStore.data(Self.keyItem) != nil
    }

    /// Ключ восстановления — для показа владельцу после PIN.
    var storedKey: String? {
        SecureStore.data(Self.keyItem).flatMap { String(data: $0, encoding: .utf8) }
    }

    /// Включить с этим ключом. `allowReplace` — этот телефон вправе
    /// заменить копию, что уже лежит на сервере (он её только что
    /// восстановил, либо человек так решил).
    func enable(key: String, allowReplace: Bool) {
        SecureStore.set(Data(key.utf8), for: Self.keyItem)
        SecureStore.set(allowReplace ? 1 : 0, for: Self.replaceItem)
        SecureStore.remove(Self.lastTriedItem)
        SecureStore.remove(Self.lastSavedItem)
        lastSavedMillis = nil
        serverBytes = nil
        outcome = .none
        revision += 1
    }

    /// Выключить: ключ уходит с устройства. Копия на сервере остаётся,
    /// если её не удалили (`deleteFromServer`).
    func disable() {
        SecureStore.remove(Self.keyItem)
        SecureStore.remove(Self.replaceItem)
        SecureStore.remove(Self.lastTriedItem)
        SecureStore.remove(Self.lastSavedItem)
        lastSavedMillis = nil
        serverBytes = nil
        outcome = .none
        revision += 1
    }

    /// При входе и возвращении на экран: копия, если пришёл срок.
    func runIfDue() {
        guard enabled, !running else { return }
        let now = CoreStore.nowMillis
        if let saved = lastSavedMillis, now - saved < Self.interval { return }
        let tried = Int64(SecureStore.int(Self.lastTriedItem))
        if tried > 0, now - tried < Self.retryAfter { return }
        Task { await run(replace: false) }
    }

    /// Копия сейчас. `replace` — заменить копию с другого телефона.
    @discardableResult
    func run(replace: Bool) async -> Outcome {
        guard let key = storedKey, !running,
              let messenger = try? CoreStore.shared.current() else { return outcome }
        running = true
        SecureStore.set(Int(CoreStore.nowMillis), for: Self.lastTriedItem)
        let allow = replace || SecureStore.int(Self.replaceItem) == 1

        #if canImport(UIKit)
        // Несколько секунд Argon2id и загрузка через Tor — пусть доживут,
        // если человек свернёт приложение посреди копии. Обработчик
        // истечения обязан закончить задание сам (как в `AppModel`).
        backgroundTask = UIApplication.shared.beginBackgroundTask(withName: "gasapp-backup") { [weak self] in
            MainActor.assumeIsolated { self?.endBackgroundTask() }
        }
        defer { endBackgroundTask() }
        #endif

        do {
            let made = try await Background.run {
                try messenger.backupToServer(recoveryKey: key, deviceLabel: "iPhone",
                                             allowReplace: allow, nowMillis: CoreStore.nowMillis)
            }
            if made.stored {
                let now = CoreStore.nowMillis
                SecureStore.set(Int(now), for: Self.lastSavedItem)
                // Своя цепочка заведена — дальше заменять чужую незачем.
                SecureStore.set(0, for: Self.replaceItem)
                lastSavedMillis = now
                outcome = .saved
                serverBytes = try? await Background.run {
                    try messenger.serverBackupInfo(recoveryKey: key).bytes
                }
            } else {
                outcome = .existsElsewhere
            }
        } catch {
            outcome = .failed
        }
        running = false
        return outcome
    }

    #if canImport(UIKit)
    private var backgroundTask: UIBackgroundTaskIdentifier = .invalid

    private func endBackgroundTask() {
        guard backgroundTask != .invalid else { return }
        UIApplication.shared.endBackgroundTask(backgroundTask)
        backgroundTask = .invalid
    }
    #endif

    /// Сколько занимает копия этого ключа на сервере — для экрана.
    func refreshServerSize() async {
        guard let key = storedKey, let messenger = try? CoreStore.shared.current() else { return }
        if let info = try? await Background.run({ try messenger.serverBackupInfo(recoveryKey: key) }) {
            serverBytes = info.links > 0 ? info.bytes : nil
        }
    }

    /// Удалить копию с сервера и выключить.
    func deleteFromServer() async -> Bool {
        guard let key = storedKey, let messenger = try? CoreStore.shared.current() else { return false }
        do {
            try await Background.run { try messenger.deleteServerBackup(recoveryKey: key) }
            disable()
            return true
        } catch {
            return false
        }
    }
}

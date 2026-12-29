// SPDX-License-Identifier: Apache-2.0

import Foundation
#if canImport(Security)
import Security
#endif

/// Общее у приложения и его расширения уведомлений (`ios/GasAppNotify`).
///
/// ⚡ Приложение, смахнутое из списка, iOS не запускает ни по какому пушу, а
/// расширение — запускает. Оно забирает сообщения, не расшифровывая, и
/// собеседник видит вторую галочку. Дорогу и токен ему оставляет здесь
/// приложение; забранное оно кладёт сюда же, и приложение разбирает это
/// после PIN (`LockedInbox`).
///
/// 🔐 Что здесь лежит:
/// * поручение — адрес и пины сервера, дорога, номер устройства и токен
///   уведомлений. Токен умеет одно — забрать шифр. Всё это в Keychain: «после
///   первой разблокировки, только на этом телефоне»;
/// * копилка — запечатанные конверты, ровно то, что лежит на сервере;
/// * выдержка из каталога Tor — публичные узлы.
///
/// Ни ключей, ни PIN, ни имён здесь нет и быть не может. Стирание аккаунта
/// уносит и это ([`clear`]).
enum WakeBox {
    /// Группа приложений: общий каталог и общая запись Keychain. Заводится
    /// в кабинете Apple (`docs/ops/ios-notify-extension.md`).
    static let group = "group.org.gasapp.messenger"

    /// Поручение расширению.
    struct Errand: Codable, Equatable {
        /// Дорога к серверу — та же, что выбрана в приложении.
        enum Route: Codable, Equatable {
            case direct
            case socks(host: String, port: UInt16)
            case tor(onion: String, bridges: [String])
        }

        /// Вид записи: чужую не читает ни та, ни другая сторона.
        var version = Errand.current
        var serverHost: String
        var serverPort: UInt16
        var pins: [String]
        var pinsExpireMillis: Int64?
        var route: Route
        var device: String
        var token: Data
        /// Уведомления выключены в приложении, а показывать пуш iOS просит
        /// всё равно: расширение убирает его до показа.
        var hidesNotification: Bool

        static let current = 1
    }

    // MARK: - Каталог

    /// Общий каталог; `nil` — сборка без группы (симулятор, тесты).
    static var directory: URL? {
        #if canImport(Security)
        guard let base = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: group) else { return nil }
        return folder(base, "wake", protection: .completeUntilFirstUserAuthentication)
        #else
        return nil
        #endif
    }

    /// Копилка. 🔐 `completeUnlessOpen`: запертый телефон может положить
    /// новый файл, а прочесть закрытый — нет.
    static var spool: URL? {
        #if canImport(Security)
        return directory.flatMap { folder($0, "spool", protection: .completeUnlessOpen) }
        #else
        return nil
        #endif
    }

    #if canImport(Security)
    private static func folder(_ base: URL, _ name: String, protection: FileProtectionType) -> URL? {
        var dir = base.appendingPathComponent(name, isDirectory: true)
        if FileManager.default.fileExists(atPath: dir.path) { return dir }
        guard (try? FileManager.default.createDirectory(
            at: dir, withIntermediateDirectories: true, attributes: [.protectionKey: protection])) != nil
        else { return nil }
        // Не в резервную копию — как и база приложения.
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? dir.setResourceValues(values)
        return dir
    }

    /// Файл, который читается и на запертом телефоне.
    private static func put(_ text: String, _ file: URL?) {
        guard let file else { return }
        try? Data(text.utf8).write(to: file, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
    }
    #else
    private static func put(_ text: String, _ file: URL?) {}
    #endif

    // MARK: - Выдержка Tor

    private static var excerptFile: URL? { directory?.appendingPathComponent("tor.json") }

    static func excerpt() -> String? {
        excerptFile.flatMap { try? String(contentsOf: $0, encoding: .utf8) }
    }

    /// Когда записана выдержка; `nil` — её нет.
    static func excerptDate() -> Date? {
        guard let path = excerptFile?.path,
              let attributes = try? FileManager.default.attributesOfItem(atPath: path) else { return nil }
        return attributes[.modificationDate] as? Date
    }

    static func save(excerpt: String) { put(excerpt, excerptFile) }

    // MARK: - Приложение проснулось само

    private static var awakeFile: URL? { directory?.appendingPathComponent("awake") }

    /// Приложение разбужено пушем и забирает само: расширению незачем
    /// строить свою цепочку.
    static func noteAwake(_ now: Date = Date()) {
        put(String(now.timeIntervalSince1970), awakeFile)
    }

    /// Проснулось ли приложение после `moment`.
    static func isAwake(since moment: Date) -> Bool {
        guard let file = awakeFile, let text = try? String(contentsOf: file, encoding: .utf8),
              let at = TimeInterval(text) else { return false }
        return at >= moment.timeIntervalSince1970
    }

    // MARK: - Поручение

    /// Записывает поручение; `nil` — отзывает: уведомления и приём в фоне
    /// выключены, расширению делать нечего.
    @discardableResult
    static func save(_ errand: Errand?) -> Bool {
        guard let errand else { return write(nil) }
        guard let data = try? JSONEncoder().encode(errand) else { return false }
        return write(data)
    }

    static func errand() -> Errand? {
        guard let data = read(), let errand = try? JSONDecoder().decode(Errand.self, from: data),
              errand.version == Errand.current else { return nil }
        return errand
    }

    /// 🔐 Стирает всё общее (удаление аккаунта, стирание по PIN).
    static func clear() {
        write(nil)
        if let directory { try? FileManager.default.removeItem(at: directory) }
    }

    #if canImport(Security)
    /// Общая запись Keychain: группа приложений служит и группой доступа.
    private static var item: [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "org.gasapp.messenger.wake",
            kSecAttrAccount as String: "errand",
            kSecAttrAccessGroup as String: group,
        ]
    }

    @discardableResult
    private static func write(_ data: Data?) -> Bool {
        SecItemDelete(item as CFDictionary)
        guard let data else { return true }
        var new = item
        new[kSecValueData as String] = data
        new[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        return SecItemAdd(new as CFDictionary, nil) == errSecSuccess
    }

    private static func read() -> Data? {
        var query = item
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess else { return nil }
        return result as? Data
    }
    #else
    nonisolated(unsafe) private static var stored: Data?

    @discardableResult
    private static func write(_ data: Data?) -> Bool {
        stored = data
        return true
    }

    private static func read() -> Data? { stored }
    #endif
}

// SPDX-License-Identifier: Apache-2.0

import CryptoKit
import Foundation

/// 🔐 PIN под принуждением — как `Duress` на Android: второй PIN, который
/// вместо входа тихо стирает всё на телефоне, и GasApp открывается как
/// только что установленный. Для того, кого заставляют открыть мессенджер.
///
/// Хранится метка `HMAC-SHA-256(Argon2id(PIN, соль), "GASAPP_DURESS_v1")` в
/// Keychain «только это устройство» — из той же растяжки, что ключ базы:
/// при входе проверка не стоит лишнего Argon2.
///
/// ⚠️ Мера против принуждения, а не против копии файлов, снятой заранее.
enum Duress {
    /// Введён PIN под принуждением: всё стёрто.
    struct Triggered: Error {}

    private static let key = "duress.tag"
    private static let domain = Data("GASAPP_DURESS_v1".utf8)

    static func tag(stretched: [UInt8]) -> Data {
        Data(HMAC<SHA256>.authenticationCode(for: domain, using: SymmetricKey(data: stretched)))
    }

    static var isSet: Bool { SecureStore.data(key)?.count == 32 }

    static func matches(stretched: [UInt8]) -> Bool {
        guard let stored = SecureStore.data(key), stored.count == 32 else { return false }
        let fresh = tag(stretched: stretched)
        // За постоянное время.
        return zip(stored, fresh).reduce(UInt8(0)) { $0 | ($1.0 ^ $1.1) } == 0
    }

    static func set(tag: Data) -> Bool {
        SecureStore.set(tag, for: key)
    }

    static func clear() {
        SecureStore.remove(key)
    }
}

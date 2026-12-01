// SPDX-License-Identifier: Apache-2.0

import Foundation
#if canImport(LocalAuthentication)
import LocalAuthentication
#endif
#if canImport(CryptoKit)
import CryptoKit
#endif
#if canImport(Security)
import Security
#endif

/// 🔐 Ответ Secure Enclave на растянутый PIN — вторая половина ключа базы.
///
/// Аналог `TeeKey` на Android. Ключ базы — `HKDF(PIN после Argon2id ‖
/// ответ оборудования)` (`derive_storage_key_tee` ядра). Ответ даёт ключ
/// P-256, который создан **внутри** Secure Enclave и оттуда не
/// извлекается: снятый с телефона файл базы вместе с солью не
/// перебирается на чужих машинах — каждая попытка требует этого самого
/// телефона.
///
/// # Как получается ответ
///
/// Ядро хеширует растянутый PIN **в кривую** P-256 (RFC 9380) — точка,
/// дискретного логарифма которой не знает никто. Enclave делает с ней
/// ECDH своим ключом, общий секрет хешируется SHA-256 в 32 байта.
/// Одинаковый PIN — одинаковый ответ; другой PIN — другой; без самого
/// Enclave — никакого (вычислительная задача Диффи — Хеллмана), даже
/// зная открытый ключ Enclave.
///
/// ⚠️ В симуляторе Secure Enclave нет: там ключ — обычный, в Keychain.
/// Это только для разработки; на телефоне всегда Enclave.
enum EnclaveKey {
    enum Failure: Error {
        /// Ключа в Enclave нет или он недоступен (телефон заблокирован,
        /// приложение переустановлено с восстановлением из копии).
        case unavailable
    }

    private static let tag = Data("org.gasapp.messenger.storage-key".utf8)

    /// 🔐 Ключ «Максимальной защиты»: Secure Enclave применяет его только
    /// после Face ID / Touch ID или пароля iPhone (`.userPresence`), а
    /// попытки пароля iPhone ограничивает сам Enclave. Комплекс,
    /// проникший в изъятый телефон, не перебирает наш PIN обращениями к
    /// ключу. Пароль iPhone снят — ключ уничтожается системой.
    private static let guardedTag = Data("org.gasapp.messenger.storage-key.guarded".utf8)

    /// Есть ли обычный ключ (без подтверждения владельцем).
    static var plainExists: Bool {
        #if canImport(Security)
        return loadKey(tag, reason: nil) != nil
        #else
        return testKey != nil
        #endif
    }

    /// Включена ли «Максимальная защита».
    static var guarded: Bool {
        #if canImport(Security)
        return loadKey(guardedTag, reason: nil) != nil
        #else
        return false
        #endif
    }

    /// Есть ли уже ключ (заведён при регистрации).
    static var exists: Bool {
        #if canImport(Security)
        return loadKey(tag, reason: nil) != nil || loadKey(guardedTag, reason: nil) != nil
        #else
        return testKey != nil
        #endif
    }

    /// Ответ Enclave на пробу (32 байта): `SHA-256(x(d · P))`.
    ///
    /// `probe` — точка-проба из ядра (`enclavePointProbe`): растянутый PIN,
    /// **хешированный в кривую**. 🔐 Не `PIN · G`: тогда ответ считался бы
    /// из открытого ключа Enclave без самого Enclave, и файл базы
    /// перебирался бы вне телефона (так было в первой версии — найдено
    /// на проверке; подробности — `gasapp_keystore::pin::enclave_probe`).
    ///
    /// `create` — завести ключ, если его нет: только при регистрации.
    /// 🔐 При входе в существующий аккаунт новый ключ не заводится: он
    /// всё равно не открыл бы базу, а неверный PIN и потерянный ключ
    /// выглядели бы одинаково.
    static func respond(to probe: Data, create: Bool) throws -> [UInt8] {
        try respond(to: probe, create: create, guarded: guarded)
    }

    /// То же, явно выбрав ключ: обычный или «Максимальной защиты» (для
    /// перешифровки при включении и выключении режима).
    static func respond(to probe: Data, create: Bool, guarded useGuarded: Bool) throws -> [UInt8] {
        #if canImport(CryptoKit) && canImport(Security)
        let found: SecKey?
        if useGuarded {
            found = try loadKey(guardedTag, reason: L10n.t("Открыть переписку GasApp", "Unlock your GasApp chats", "Sblocca le chat di GasApp"))
                ?? (create ? createKey(guardedTag, guarded: true) : nil)
        } else {
            found = try loadKey(tag, reason: nil) ?? (create ? createKey(tag, guarded: false) : nil)
        }
        guard probe.count == 65, let key = found else {
            throw Failure.unavailable
        }

        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass as String: kSecAttrKeyClassPublic,
        ]
        guard let peer = SecKeyCreateWithData(probe as CFData, attributes as CFDictionary, nil),
              let shared = SecKeyCopyKeyExchangeResult(
                key, .ecdhKeyExchangeStandard, peer, [:] as CFDictionary, nil) as Data?
        else { throw Failure.unavailable }

        return Array(SHA256.hash(data: shared))
        #else
        // Linux-тесты: без оборудования — секрет в памяти, детерминированно.
        if testKey == nil {
            guard create else { throw Failure.unavailable }
            testKey = (0..<32).map { _ in UInt8.random(in: 0...255) }
        }
        let secret = testKey ?? []
        return Array(probe.prefix(32)).enumerated().map { $1 ^ secret[$0 % secret.count] }
        #endif
    }

    /// 🔐 Уничтожает ключ: база под ним больше не откроется ничем.
    static func destroy() {
        #if canImport(Security)
        destroy(tag)
        destroy(guardedTag)
        #else
        testKey = nil
        #endif
    }

    #if canImport(Security)
    /// Удаляет обычный ключ (база уже под ключом «Максимальной защиты»)
    /// либо ключ режима (режим выключен).
    static func destroy(guardedKey: Bool) {
        destroy(guardedKey ? guardedTag : tag)
    }

    private static func destroy(_ tag: Data) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: tag,
        ]
        SecItemDelete(query as CFDictionary)
    }

    private static func loadKey(_ tag: Data, reason: String?) -> SecKey? {
        var query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: tag,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecReturnRef as String: true,
        ]
        #if canImport(LocalAuthentication)
        if let reason {
            let context = LAContext()
            context.localizedReason = reason
            query[kSecUseAuthenticationContext as String] = context
        }
        #endif
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess, let item else { return nil }
        return (item as! SecKey)
    }

    private static func createKey(_ tag: Data, guarded: Bool) throws -> SecKey {
        var error: Unmanaged<CFError>?
        // 🔐 Только на этом устройстве и только пока оно разблокировано.
        // «Максимальная защита» — ещё и только при заданном пароле iPhone
        // и после подтверждения владельцем при каждом применении.
        let protection = guarded ? kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly : kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        let flags: SecAccessControlCreateFlags = guarded ? [.privateKeyUsage, .userPresence] : .privateKeyUsage
        guard let access = SecAccessControlCreateWithFlags(nil, protection, flags, &error)
        else { throw Failure.unavailable }

        var privateAttributes: [String: Any] = [
            kSecAttrIsPermanent as String: true,
            kSecAttrApplicationTag as String: tag,
        ]
        var attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
        ]
        #if targetEnvironment(simulator)
        privateAttributes[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        #else
        privateAttributes[kSecAttrAccessControl as String] = access
        attributes[kSecAttrTokenID as String] = kSecAttrTokenIDSecureEnclave
        #endif
        attributes[kSecPrivateKeyAttrs as String] = privateAttributes

        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
            throw Failure.unavailable
        }
        return key
    }
    #else
    nonisolated(unsafe) private static var testKey: [UInt8]?
    #endif
}

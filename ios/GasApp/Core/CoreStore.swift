// SPDX-License-Identifier: Apache-2.0

import Foundation

/// Единая точка доступа к ядру — аналог `Core.kt` на Android.
///
/// # Почему один экземпляр на процесс
///
/// `Messenger` владеет открытой базой. Второй экземпляр открыл бы ту же
/// базу повторно, и состояния Double Ratchet разошлись бы: сообщение,
/// зашифрованное одним, не расшифровалось бы другим.
///
/// 🔐 Ключ базы — из PIN (Argon2id в ядре) **и** ответа Secure Enclave
/// ([EnclaveKey]). Неверный PIN даёт неверный ключ, и SQLCipher просто
/// не открывает базу: отдельного «признака верного PIN» нигде нет.
///
/// ⚠️ Все методы — долгие и сетевые: вызывать только не из главного
/// потока (`Task.detached`, см. [Background]).
final class CoreStore: @unchecked Sendable {
    static let shared = CoreStore()

    enum Failure: Error {
        /// Хранилище закрыто: сначала PIN.
        case locked
        /// Сборка без адреса сервера.
        case misconfigured
        /// База есть, а соли нет (повреждение): открыть нечем.
        case saltMissing
    }

    private let lock = NSRecursiveLock()
    private var messenger: Messenger?
    private var cachedDeviceId: String?

    /// Режим сети, выбранный до появления базы (регистрация): его
    /// применит [open] до первого запроса.
    var pendingProxy: FfiProxy?

    private init() {}

    // MARK: - Файлы

    /// Каталог данных: Application Support, вне iCloud-копий.
    var dataDirectory: URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        let dir = base.appendingPathComponent("GasApp", isDirectory: true)
        if !FileManager.default.fileExists(atPath: dir.path) {
            try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            // 🔐 Не в резервную копию: база под ключом Secure Enclave
            // на другом телефоне всё равно не откроется, а копия —
            // лишнее место, где лежат зашифрованные данные.
            var values = URLResourceValues()
            values.isExcludedFromBackup = true
            var mutable = dir
            try? mutable.setResourceValues(values)
        }
        return dir
    }

    private var databasePath: String { dataDirectory.appendingPathComponent("gasapp.db").path }
    private var saltURL: URL { dataDirectory.appendingPathComponent("gasapp.salt") }

    /// Заведён ли аккаунт (есть база) на этом устройстве.
    var hasAccount: Bool { FileManager.default.fileExists(atPath: databasePath) }

    /// Соль растягивания PIN. Лежит открыто: она защищает от заранее
    /// посчитанных таблиц, а не от того, кто получил устройство.
    func salt(create: Bool) throws -> Data {
        lock.lock(); defer { lock.unlock() }
        if let data = try? Data(contentsOf: saltURL), !data.isEmpty {
            return data
        }
        // 🔐 Соли нет, а база есть — новую не заводим: под ней ключ базы
        // не сошёлся бы никогда, и каждая попытка шла бы в счётчик
        // неверных PIN.
        guard create else { throw Failure.saltMissing }
        let fresh = generateStorageSalt()
        try fresh.write(to: saltURL, options: [.atomic, .completeFileProtection])
        return fresh
    }

    // MARK: - Открытие и закрытие

    var isUnlocked: Bool {
        lock.lock(); defer { lock.unlock() }
        return messenger != nil
    }

    /// Открытый мессенджер. 🔐 Закрыт — ошибка, а не тихое открытие.
    func current() throws -> Messenger {
        lock.lock(); defer { lock.unlock() }
        guard let messenger else { throw Failure.locked }
        return messenger
    }

    /// 🔐 Открывает базу по PIN (байты затираются вызывающим).
    ///
    /// Открытая база не возвращается как есть: вход — это проверка PIN,
    /// и проверяет её только открытие базы этим PIN.
    func unlock(pin: [UInt8]) throws -> Messenger {
        // ⚡ Сколько занял вход — в сводку мониторинга. Растяжка ключа
        // медленна нарочно, но по замеру видно, когда к ней прибавилось
        // что-то ещё (миграции, старые схемы ключа, проверочное значение
        // хранилища файлов): неудавшиеся попытки не считаются.
        let startedAt = perfMark()
        let opened = try unlockNow(pin: pin)
        perfAppEvent(event: .unlocked, value: elapsedMillis(since: startedAt))

        return opened
    }

    /// Сам вход: растяжка PIN, ключ Enclave, открытие базы.
    private func unlockNow(pin: [UInt8]) throws -> Messenger {
        // Под блокировкой — только быстрое: соль. Растяжка PIN (Argon2,
        // 256 МиБ, секунды) — без неё: прежде блокировку держала и она, и
        // любой экран, спросивший хранилище (`current()`, приём каждые
        // 4 секунды), замирал вместе с главным потоком — интерфейс
        // «тормозил», а при уходе в фон iOS могла снять приложение.
        let (creating, salt): (Bool, Data) = try {
            lock.lock(); defer { lock.unlock() }
            // Новая база — только если её ещё нет: тогда и ключ Enclave
            // заводится впервые.
            let creating = !hasAccount
            return (creating, try self.salt(create: creating))
        }()

        var stretched = try [UInt8](deriveStorageKey(pin: Data(pin), salt: salt))
        defer { stretched.wipe() }

        // 🔐 PIN под принуждением — не вход, а стирание (`Duress`).
        if !creating && Duress.matches(stretched: stretched) { throw Duress.Triggered() }

        let probe = try enclaveProbePoint(stretched: Data(stretched), salt: salt)
        var response = try EnclaveKey.respond(to: probe, create: creating)
        defer { response.wipe() }

        var key = try [UInt8](deriveStorageKeyTee(stretched: Data(stretched), salt: salt, teeMac: Data(response)))
        defer { key.wipe() }

        let primary: Result<Messenger, Error> = {
            lock.lock(); defer { lock.unlock() }
            close()
            return Result { try open(key: key) }
        }()
        let opened: Messenger
        switch primary {
        case let .success(messenger):
            opened = messenger
            // Смена «Максимальной защиты» завершена: лишний обычный ключ — прочь.
            #if canImport(Security)
            if EnclaveKey.guarded && EnclaveKey.plainExists { EnclaveKey.destroy(guardedKey: false) }
            #endif
        case let .failure(error):
            // 🔐 Смена «Максимальной защиты» прервана (приложение убито между
            // перешифровкой и удалением прежнего ключа): база — под обычным
            // ключом. Пробуется он, ключ режима убирается — иначе верный PIN
            // выглядел бы неверным и вёл к стиранию.
            #if canImport(Security)
            guard !creating, EnclaveKey.guarded, EnclaveKey.plainExists,
                  var other = try? EnclaveKey.respond(to: probe, create: false, guarded: false)
            else { throw error }
            defer { other.wipe() }
            var otherKey = try [UInt8](deriveStorageKeyTee(stretched: Data(stretched), salt: salt, teeMac: Data(other)))
            defer { otherKey.wipe() }
            let fallback: Messenger? = {
                lock.lock(); defer { lock.unlock() }
                close()
                return try? open(key: otherKey)
            }()
            guard let fallback else { throw error }
            EnclaveKey.destroy(guardedKey: true)
            opened = fallback
            #else
            throw error
            #endif
        }
        // Проверочное значение хранилища файлов — тем же PIN, что открыл
        // базу (как `Core.establishVaultVerifier` на Android): хранилище
        // сверяет с ним PIN, а не открывает файлы наугад. Сбой не мешает
        // войти — поэтому и вход его не ждёт: это вторая растяжка Argon2,
        // и прежде она удваивала время входа по PIN.
        let pinCopy = Data(pin)
        Background.detach { try? opened.establishVaultVerifier(pin: pinCopy, salt: salt) }
        return opened
    }

    /// 🔐 Включает или выключает «Максимальную защиту» (против Cellebrite,
    /// GrayKey и подобных): база перешифровывается под ключ Enclave,
    /// применимый только после Face ID или пароля iPhone. `false` — PIN не тот.
    func setMaximumProtection(pin: [UInt8], on: Bool) throws -> Bool {
        let guardedNow = EnclaveKey.guarded
        if guardedNow == on { return true }
        let salt: Data = try {
            lock.lock(); defer { lock.unlock() }
            return try self.salt(create: false)
        }()
        var stretched = try [UInt8](deriveStorageKey(pin: Data(pin), salt: salt))
        defer { stretched.wipe() }
        let probe = try enclaveProbePoint(stretched: Data(stretched), salt: salt)

        var oldResponse = try EnclaveKey.respond(to: probe, create: false, guarded: guardedNow)
        var oldKey = try [UInt8](deriveStorageKeyTee(stretched: Data(stretched), salt: salt, teeMac: Data(oldResponse)))
        oldResponse.wipe()
        defer { oldKey.wipe() }
        guard keyOpensStorage(oldKey) else { return false }

        var newResponse = try EnclaveKey.respond(to: probe, create: true, guarded: on)
        var newKey = try [UInt8](deriveStorageKeyTee(stretched: Data(stretched), salt: salt, teeMac: Data(newResponse)))
        newResponse.wipe()
        defer { newKey.wipe() }

        try current().rekeyStorage(newKey: Data(newKey))
        lock.lock()
        openedKey.remember(newKey)
        lock.unlock()
        // Ключ в Face ID-входе — прежний: открыть базу он уже не может.
        Biometric.disable()
        #if canImport(Security)
        EnclaveKey.destroy(guardedKey: !on)
        #endif
        return true
    }

    /// Метка PIN под принуждением (`Duress`) — та же растяжка, что у ключа.
    func duressTag(pin: [UInt8]) throws -> Data {
        let salt: Data = try {
            lock.lock(); defer { lock.unlock() }
            return try self.salt(create: false)
        }()
        var stretched = try [UInt8](deriveStorageKey(pin: Data(pin), salt: salt))
        defer { stretched.wipe() }
        return Duress.tag(stretched: stretched)
    }

    /// Совпадает ли PIN с PIN под принуждением.
    func isDuress(pin: [UInt8]) -> Bool {
        guard Duress.isSet, let tag = try? duressTag(pin: pin) else { return false }
        guard let stored = SecureStore.data("duress.tag"), stored.count == tag.count else { return false }
        return zip(stored, tag).reduce(UInt8(0)) { $0 | ($1.0 ^ $1.1) } == 0
    }

    /// 🔐 Ключ базы из PIN — без открытия: только для включения Face ID.
    /// Других вызывающих быть не должно (см. `Core.deriveKey` на Android).
    /// Растяжка — без блокировки хранилища (см. `unlock(pin:)`).
    func deriveKey(pin: [UInt8]) throws -> [UInt8] {
        let salt: Data = try {
            lock.lock(); defer { lock.unlock() }
            return try self.salt(create: false)
        }()
        var stretched = try [UInt8](deriveStorageKey(pin: Data(pin), salt: salt))
        defer { stretched.wipe() }
        let probe = try enclaveProbePoint(stretched: Data(stretched), salt: salt)
        var response = try EnclaveKey.respond(to: probe, create: false)
        defer { response.wipe() }
        return try [UInt8](deriveStorageKeyTee(stretched: Data(stretched), salt: salt, teeMac: Data(response)))
    }

    /// Открыта ли база именно этим ключом (для включения Face ID).
    func keyOpensStorage(_ key: [UInt8]) -> Bool {
        lock.lock(); defer { lock.unlock() }
        return messenger != nil && openedKey.matches(key)
    }

    /// Вход ключом из Face ID: PIN тут не нужен — ключ уже готов.
    func unlock(key: [UInt8]) throws -> Messenger {
        lock.lock(); defer { lock.unlock() }
        close()
        return try open(key: key)
    }

    /// Отпечаток ключа открытой базы — не сам ключ (`OpenedKey`).
    private var openedKey = OpenedKey()

    private func open(key: [UInt8]) throws -> Messenger {
        guard let server = AppConfig.serverURL else { throw Failure.misconfigured }
        try awaitRetired()

        let opened = try Messenger.open(
            databasePath: databasePath,
            databaseKey: Data(key),
            transport: PlatformTransport(baseURL: server, pins: AppConfig.pins)
        )
        messenger = opened
        openedKey.remember(key)
        // 🔐 Ключ улик к жалобам — из сборки, а не от узла (аудит
        // 2026-11-28): взломанный узел не подставит свой.
        try? opened.pinReportEvidenceKey(keyHex: AppConfig.evidenceKey)

        // 🔐 Режим сети — сразу после открытия базы и до первого запроса:
        // настройка живёт в зашифрованной базе, раньше её не прочитать,
        // а позже — запрос мог бы уйти напрямую при выбранном Tor.
        if let mode = pendingProxy {
            pendingProxy = nil
            try? opened.setProxy(proxy: mode)
        }
        NetworkController.shared.apply(proxy: try? opened.proxy(), bridges: try? opened.torBridges())

        // 🔐 Истёкшие исчезающие сообщения — сразу: таймер работает,
        // только пока приложение запущено.
        _ = try? opened.purgeExpired(nowMillis: Self.nowMillis)

        maintainPrekeys(opened)
        return opened
    }

    /// 🔐 Пополнение одноразовых предключей — в фоне, после открытия
    /// и после регистрации. Без него пул кончается, и новые переписки
    /// заводятся без одноразового ключа.
    func maintainPrekeysNow() {
        if let messenger = try? current() { maintainPrekeys(messenger) }
    }

    private func maintainPrekeys(_ messenger: Messenger) {
        // На очереди GCD, а не задачей Swift: вызов сетевой и занимает
        // поток на всё время запроса, а пул потоков задач узкий (см.
        // `Background`). И без пониженного приоритета: вызов держит
        // замок ядра, и «фоновый» поток с этим замком задерживал бы
        // отправку сообщения.
        DispatchQueue.global(qos: .userInitiated).async {
            _ = try? messenger.maintainPrekeys(nowMillis: CoreStore.nowMillis)
        }
    }

    /// Идентификатор устройства (адрес приёма сообщений).
    var deviceId: String? {
        lock.lock(); defer { lock.unlock() }
        if let cachedDeviceId { return cachedDeviceId }
        var stored: String?
        if let messenger, let id = try? messenger.ownDeviceId() { stored = id }
        cachedDeviceId = stored
        return stored
    }

    func rememberDevice(_ id: String) {
        lock.lock(); cachedDeviceId = id; lock.unlock()
    }

    /// 🔐 Закрывает базу при блокировке: ключ больше не держится
    /// в памяти, следующий доступ потребует PIN.
    func close() {
        lock.lock(); defer { lock.unlock() }
        // В Swift у объекта UniFFI нет close(): база закрывается, когда
        // уходит последняя ссылка. Экраны держат мессенджер только на
        // время вызова (`current()`), поэтому ссылка здесь — последняя.
        if let messenger { retired = messenger }
        messenger = nil
        openedKey.forget()
        cachedDeviceId = nil
        // 🔐 Недописанное — тоже переписка: после запирания его нет.
        ChatDrafts.clear()
    }

    /// Закрытый, но ещё не освобождённый экземпляр: фоновая задача
    /// (обслуживание предключей, приём) может держать его до конца
    /// своего запроса.
    private weak var retired: Messenger?

    /// 🔐 Ждёт, пока прежний экземпляр освободится, — прежде чем открыть
    /// базу снова. Два экземпляра на одной базе — два состояния Double
    /// Ratchet, которые расходятся. Не дождались — отказ, а не второй.
    ///
    /// 🔴 Прежний держится, пока не кончится его запрос. Ушедший до фона
    /// висел в мёртвом соединении до таймаута, и вход по PIN ждал его — до
    /// тридцати секунд, а потом отказывал: «Не удалось открыть базу».
    /// Теперь через треть секунды запросы обрываются: недосланное остаётся в
    /// очереди и уходит сразу после входа.
    private func awaitRetired() throws {
        let deadline = Date().addingTimeInterval(30)
        let patience = Date().addingTimeInterval(0.3)
        var cancelled = false
        while retired != nil {
            guard Date() < deadline else { throw Failure.locked }
            if !cancelled, Date() > patience {
                cancelled = true
                #if canImport(Security)
                PlatformTransport.cancelAll()
                #endif
            }
            lock.unlock()
            Thread.sleep(forTimeInterval: 0.05)
            lock.lock()
        }
    }

    /// 🔐 Стирает всё локальное: базу, соль, ключ Enclave, Keychain.
    /// Ключ Enclave уничтожается первым — после этого база нечитаема,
    /// даже если удаление файлов не дошло до конца.
    func wipe() {
        lock.lock(); defer { lock.unlock() }
        close()
        EnclaveKey.destroy()
        Biometric.disable()
        VaultFiles.clearOpened()
        try? FileManager.default.removeItem(at: dataDirectory)
        // Общее с расширением уведомлений: токен, копилка, узлы Tor.
        WakeBox.clear()
        SecureStore.removeAll()
    }

    static var nowMillis: Int64 { Int64(Date().timeIntervalSince1970 * 1000) }
}

extension Array where Element == UInt8 {
    /// 🔐 Затирает байты секрета.
    mutating func wipe() {
        for index in indices { self[index] = 0 }
    }
}

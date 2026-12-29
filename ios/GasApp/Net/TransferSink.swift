// SPDX-License-Identifier: Apache-2.0

import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// Ход одной загрузки или скачивания вложения — и её отмена.
///
/// Запрос строит ядро, а не приложение: между «отправить видео» и
/// `PlatformTransport.execute` нет места, куда передать «это вот то самое
/// видео». Поэтому:
///
/// * **загрузка целиком** узнаётся по потоку: ядро зовёт транспорт в том же
///   потоке, в котором его позвали (`ForeignTransport::lanes`);
/// * **загрузка частями** — по номеру загрузки в заголовке: части идут из
///   четырёх потоков, и одна из них всегда в вызвавшем — она и говорит, чей
///   это номер (`Transfer`);
/// * **скачивание** — по адресу вложения: части тоже из нескольких потоков,
///   а адрес у них один.
final class TransferSink: @unchecked Sendable {
    private let report: @Sendable (Double) -> Void
    /// Сколько байт ждать при скачивании.
    private let expected: Int64

    private let lock = NSLock()
    private var tasks: [URLSessionTask] = []
    private var received: Int64 = 0
    /// Отдано идущими запросами — каждым своё — и уже дошедшими частями.
    private var sending: [ObjectIdentifier: Int64] = [:]
    private var delivered: Int64 = 0
    private var shown = 0.0
    private var cancelled = false

    init(expected: Int64 = 0, report: @escaping @Sendable (Double) -> Void) {
        self.expected = expected
        self.report = report
    }

    var isCancelled: Bool {
        lock.lock()
        defer { lock.unlock() }
        return cancelled
    }

    /// Оборвать: идущие запросы закрываются, новые не начинаются.
    func cancel() {
        lock.lock()
        cancelled = true
        let running = tasks
        tasks = []
        lock.unlock()
        running.forEach { $0.cancel() }
    }

    // MARK: - Чей это запрос

    private static let threadKey = "eu.gasapp.transfer"
    private static let registryLock = NSLock()
    nonisolated(unsafe) private static var downloads: [String: TransferSink] = [:]
    nonisolated(unsafe) private static var uploads: [String: TransferSink] = [:]

    /// Работа, загрузки которой считает этот приёмник.
    func uploading<T>(_ work: () throws -> T) rethrows -> T {
        Thread.current.threadDictionary[Self.threadKey] = self
        defer {
            Thread.current.threadDictionary.removeObject(forKey: Self.threadKey)
            Self.registryLock.lock()
            Self.uploads = Self.uploads.filter { $0.value !== self }
            Self.registryLock.unlock()
        }
        return try work()
    }

    /// Работа, скачивающая вложение с адресом `location`.
    func downloading<T>(_ location: String, _ work: () throws -> T) rethrows -> T {
        let key = location.lowercased()
        Self.registryLock.lock()
        Self.downloads[key] = self
        Self.registryLock.unlock()
        defer {
            Self.registryLock.lock()
            if Self.downloads[key] === self { Self.downloads[key] = nil }
            Self.registryLock.unlock()
        }
        return try work()
    }

    /// Приёмник, под которым работает этот поток.
    fileprivate static var ofThread: TransferSink? {
        Thread.current.threadDictionary[threadKey] as? TransferSink
    }

    fileprivate static func downloading(_ location: String) -> TransferSink? {
        registryLock.lock()
        defer { registryLock.unlock() }
        return downloads[location.lowercased()]
    }

    fileprivate static func uploading(_ upload: String) -> TransferSink? {
        registryLock.lock()
        defer { registryLock.unlock() }
        return uploads[upload]
    }

    /// Загрузка `upload` — этого приёмника.
    fileprivate func claim(_ upload: String) {
        Self.registryLock.lock()
        defer { Self.registryLock.unlock() }
        Self.uploads[upload] = self
    }

    // MARK: - От транспорта

    /// Запрос начинается. `false` — уже отменено, начинать незачем.
    func begin(_ task: URLSessionTask) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard !cancelled else { return false }
        tasks.append(task)
        return true
    }

    /// Запрос кончился; `arrived` — ответ получен. Недошедшая часть уйдёт
    /// заново, и отданное ею в счёт не идёт.
    func end(_ task: URLSessionTask, arrived: Bool) {
        lock.lock()
        defer { lock.unlock() }
        tasks.removeAll { $0 === task }
        let bytes = sending.removeValue(forKey: ObjectIdentifier(task)) ?? 0
        if arrived { delivered += bytes }
    }

    /// Запрос отдал `bytes`; `total` — длина всего файла, сколько бы частей
    /// у него ни было.
    func sent(_ bytes: Int64, by task: URLSessionTask, of total: Int64) {
        guard total > 0 else { return }
        lock.lock()
        // Первая часть могла начаться раньше, чем стало известно, чья она:
        // отмену она узнаёт здесь.
        let late = cancelled
        if !late, !tasks.contains(where: { $0 === task }) { tasks.append(task) }
        sending[ObjectIdentifier(task)] = bytes
        let part = Double(delivered + sending.values.reduce(0, +)) / Double(total)
        lock.unlock()
        if late {
            task.cancel()
        } else {
            show(part)
        }
    }

    func got(_ bytes: Int) {
        lock.lock()
        received += Int64(bytes)
        let part = expected > 0 ? Double(received) / Double(expected) : 0
        lock.unlock()
        show(part)
    }

    /// Не чаще, чем на процент: иначе главный поток занимали бы одни
    /// сообщения о ходе. Назад не идёт — повторённая часть не отматывает
    /// кольцо.
    private func show(_ part: Double) {
        let bounded = min(max(part, 0), 1)
        lock.lock()
        let worth = bounded >= shown + 0.01 || (bounded >= 1 && shown < 1)
        if worth { shown = bounded }
        lock.unlock()
        if worth { report(bounded) }
    }
}

/// Чьё вложение несёт запрос.
///
/// У загрузки частями приёмник спрашивается заново при каждом сообщении о
/// ходе: части начинают четыре потока сразу, и соседняя может уйти на
/// миллисекунды раньше той, что в вызвавшем потоке и знает приёмник.
struct Transfer: Sendable {
    /// Длина всего файла, когда запрос несёт только его часть.
    let whole: Int64?
    private let upload: String?
    private let known: TransferSink?

    var sink: TransferSink? { known ?? upload.flatMap(TransferSink.uploading) }

    private static let blobs = "/v1/attachments/blob"
    private static let parts = "/v1/attachments/part"

    /// `nil` — запрос не о вложении.
    init?(method: String, path: String, headers: [FfiHeader]) {
        if method == "POST", path == Self.parts {
            func value(_ name: String) -> String? { headers.first { $0.name == name }?.value }
            guard let upload = value("x-gasapp-upload"),
                  let total = value("x-gasapp-upload-part")?.split(separator: "/").last
            else { return nil }
            self.upload = upload
            whole = Int64(total)
            known = TransferSink.ofThread
            known?.claim(upload)
        } else if method == "POST", path == Self.blobs {
            guard let sink = TransferSink.ofThread else { return nil }
            (whole, upload, known) = (nil, nil, sink)
        } else if method == "GET", path.hasPrefix(Self.blobs + "/") {
            let location = String(path.dropFirst(Self.blobs.count + 1))
            guard let sink = TransferSink.downloading(location) else { return nil }
            (whole, upload, known) = (nil, nil, sink)
        } else {
            return nil
        }
    }
}

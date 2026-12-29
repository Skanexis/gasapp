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
/// * **загрузка** узнаётся по потоку: ядро зовёт транспорт в том же потоке,
///   в котором его позвали (`ForeignTransport::execute_all`);
/// * **скачивание** — по адресу вложения: большое идёт частями из
///   нескольких потоков сразу, а адрес у частей один.
final class TransferSink: @unchecked Sendable {
    private let report: @Sendable (Double) -> Void
    /// Сколько байт ждать при скачивании.
    private let expected: Int64

    private let lock = NSLock()
    private var tasks: [URLSessionTask] = []
    private var received: Int64 = 0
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
    private static let downloadsLock = NSLock()
    nonisolated(unsafe) private static var downloads: [String: TransferSink] = [:]

    /// Работа, загрузки которой считает этот приёмник.
    func uploading<T>(_ work: () throws -> T) rethrows -> T {
        Thread.current.threadDictionary[Self.threadKey] = self
        defer { Thread.current.threadDictionary.removeObject(forKey: Self.threadKey) }
        return try work()
    }

    /// Работа, скачивающая вложение с адресом `location`.
    func downloading<T>(_ location: String, _ work: () throws -> T) rethrows -> T {
        let key = location.lowercased()
        Self.downloadsLock.lock()
        Self.downloads[key] = self
        Self.downloadsLock.unlock()
        defer {
            Self.downloadsLock.lock()
            if Self.downloads[key] === self { Self.downloads[key] = nil }
            Self.downloadsLock.unlock()
        }
        return try work()
    }

    private static let blobs = "/v1/attachments/blob"

    /// Приёмник запроса, который сейчас начнётся; у остальных запросов его нет.
    static func of(method: String, path: String) -> TransferSink? {
        if method == "POST", path == blobs {
            return Thread.current.threadDictionary[threadKey] as? TransferSink
        }
        guard method == "GET", path.hasPrefix(blobs + "/") else { return nil }
        downloadsLock.lock()
        defer { downloadsLock.unlock() }
        return downloads[String(path.dropFirst(blobs.count + 1)).lowercased()]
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

    func end(_ task: URLSessionTask) {
        lock.lock()
        defer { lock.unlock() }
        tasks.removeAll { $0 === task }
    }

    func sent(_ bytes: Int64, of total: Int64) {
        guard total > 0 else { return }
        show(Double(bytes) / Double(total))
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

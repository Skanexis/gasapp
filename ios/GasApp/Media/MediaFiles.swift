// SPDX-License-Identifier: Apache-2.0

import Foundation

/// Временные файлы видео: снятое камерой, взятое из галереи и сжатое.
///
/// Фото живут в памяти, а видео туда не помещается: AVFoundation читает и
/// пишет файлы.
///
/// 🔐 Поэтому файлы лежат в одном каталоге, который стирается целиком — при
/// блокировке, при запуске и сразу после отправки. Защита — «пока не
/// закрыт»: заблокировали телефон посреди сжатия — начатый файл дописывается,
/// а закрытый уже не прочесть.
enum MediaFiles {
    private static var directory: URL {
        FileManager.default.temporaryDirectory.appendingPathComponent("media", isDirectory: true)
    }

    private static let protection: [FileAttributeKey: Any] = [
        .protectionKey: FileProtectionType.completeUnlessOpen,
    ]

    /// Адрес для нового файла: случайное имя, каталог уже есть.
    static func newURL(_ kind: String) throws -> URL {
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true,
                                                attributes: protection)
        return directory.appendingPathComponent("\(UUID().uuidString).\(kind)")
    }

    /// Забрать чужой временный файл (галерея отдаёт его лишь на время) к себе.
    static func adopt(_ url: URL) throws -> URL {
        let kind = url.pathExtension.lowercased()
        let own = try newURL(kind.isEmpty ? "mov" : kind)
        try FileManager.default.copyItem(at: url, to: own)
        protect(own)
        return own
    }

    /// Файл, который написала система (камера): ей нашу защиту не задать.
    static func protect(_ url: URL) {
        try? FileManager.default.setAttributes(protection, ofItemAtPath: url.path)
    }

    static func remove(_ url: URL?) {
        guard let url else { return }
        try? FileManager.default.removeItem(at: url)
    }

    /// 🔐 Стереть всё: запирание, стирание аккаунта, запуск приложения.
    static func wipe() {
        try? FileManager.default.removeItem(at: directory)
    }
}

// SPDX-License-Identifier: Apache-2.0

import ImageIO
import SwiftUI
import UIKit

/// Фото профиля (своё и собеседников) и картинки аватаров каналов — одно
/// место на всё приложение: список чатов, шапка чата, каналы, настройки.
///
/// 🔐 Картинки живут в зашифрованной базе ядра; здесь — только
/// разобранные копии в памяти. Разбор — уменьшенным эскизом (ImageIO):
/// картинка от собеседника не раскрывается в полный размер.
@MainActor
@Observable
final class PhotoStore {
    static let shared = PhotoStore()

    /// Фото собеседников по чату.
    private(set) var chats: [String: UIImage] = [:]
    /// Своё фото.
    private(set) var own: UIImage?
    /// Аватары каналов по каналу.
    private(set) var channels: [String: UIImage] = [:]
    /// Для какого описания файла загружен аватар канала: сменился — заново.
    @ObservationIgnored private var channelKeys: [String: Data] = [:]
    @ObservationIgnored private var loadingChannels: Set<String> = []

    /// Перечитать фото собеседников (после приёма — могли смениться).
    func reloadChats() async {
        guard let messenger = try? CoreStore.shared.current() else { return }
        let known = chatVersions
        // ⚡ Сначала — одни версии, из базы читается и разбирается только
        // сменившееся. Прежде на каждое новое сообщение (не чаще раза в три
        // секунды) из базы доставались все фото целиком — мегабайты под тем
        // же замком, которого ждёт показ этого самого сообщения.
        guard let found = try? await Background.run({ () -> [String: (Int64, UIImage?)] in
            var result: [String: (Int64, UIImage?)] = [:]
            for photo in try messenger.chatPhotoVersions() {
                let fresh = known[photo.chatId] == photo.version ? nil
                    : try messenger.chatPhoto(chatId: photo.chatId).flatMap { Self.thumbnail($0, side: 160) }
                result[photo.chatId] = (photo.version, fresh)
            }
            return result
        }) else { return }
        var next: [String: UIImage] = [:]
        var versions: [String: Int64] = [:]
        for (chat, (version, fresh)) in found {
            guard let image = fresh ?? chats[chat] else { continue }
            next[chat] = image
            versions[chat] = version
        }
        chatVersions = versions
        // Присваивается только изменившееся: присваивание — перерисовка.
        if Set(next.keys) != Set(chats.keys) || found.values.contains(where: { $0.1 != nil }) {
            chats = next
        }
    }

    /// 🔐 Забыть всё разобранное — при блокировке и стирании.
    func clear() {
        chats = [:]
        own = nil
        channels = [:]
        chatVersions = [:]
        channelKeys = [:]
        loadingChannels = []
    }

    /// Версия разобранного фото по чату: не сменилось — не читать.
    @ObservationIgnored private var chatVersions: [String: Int64] = [:]

    func reloadOwn() async {
        guard let messenger = try? CoreStore.shared.current() else { return }
        let data = try? await Background.run { try messenger.ownProfilePhoto() }
        own = data.flatMap { Self.thumbnail($0, side: 400) }
    }

    /// Поставить своё фото (`nil` — снять) и разослать тем, с кем
    /// переписка, — в фоне, по одному: ядро между ними свободно.
    func setOwn(_ jpeg: Data?) async throws {
        guard let messenger = try? CoreStore.shared.current() else { return }
        try await Background.run {
            try messenger.setProfilePhoto(image: jpeg, nowMillis: CoreStore.nowMillis)
        }
        await reloadOwn()
        Task.detached(priority: .utility) {
            let targets = (try? messenger.profilePhotoTargets()) ?? []
            for name in targets {
                _ = try? messenger.shareProfilePhotoWith(peerUsername: name, nowMillis: CoreStore.nowMillis)
            }
        }
    }

    /// Аватар канала: сначала из базы, а нет — скачать (один раз).
    func loadChannel(_ channel: FfiChannel) {
        let id = channel.channelId
        guard let descriptor = channel.avatar, !descriptor.isEmpty else {
            if channels[id] != nil { channels[id] = nil }
            channelKeys[id] = nil
            return
        }
        guard channelKeys[id] != descriptor, !loadingChannels.contains(id),
              let messenger = try? CoreStore.shared.current() else { return }
        loadingChannels.insert(id)
        Task {
            defer { loadingChannels.remove(id) }
            var bytes: Data? = try? await Background.run { try messenger.cachedChannelAvatarImage(channelId: id) }
            if bytes == nil {
                bytes = try? await Background.run {
                    try messenger.channelAvatarImage(channelId: id, nowMillis: CoreStore.nowMillis)
                }
            }
            guard let bytes, let image = Self.thumbnail(bytes, side: 300) else { return }
            channels[id] = image
            channelKeys[id] = descriptor
        }
    }

    /// Свой канал получил новый аватар — показать сразу, не скачивая.
    func channelAvatarChanged(_ id: String, image: Data?) {
        channelKeys[id] = nil
        channels[id] = image.flatMap { Self.thumbnail($0, side: 300) }
    }

    /// Уменьшенный эскиз без раскрытия картинки в полный размер.
    nonisolated static func thumbnail(_ data: Data, side: CGFloat) -> UIImage? {
        guard !data.isEmpty, ImageGuard.allows(data),
              let source = CGImageSourceCreateWithData(data as CFData, [kCGImageSourceShouldCache: false] as CFDictionary)
        else { return nil }
        let options: [CFString: Any] = [
            kCGImageSourceCreateThumbnailFromImageAlways: true,
            kCGImageSourceCreateThumbnailWithTransform: true,
            kCGImageSourceShouldCacheImmediately: true,
            kCGImageSourceThumbnailMaxPixelSize: side * 2,
        ]
        guard let cg = CGImageSourceCreateThumbnailAtIndex(source, 0, options as CFDictionary) else { return nil }
        return UIImage(cgImage: cg)
    }
}

/// Чужая картинка: сколько пикселей она обещает — до того, как её раскрыть.
///
/// 🔐 «Бомба»: файл в сотню килобайт, заявляющий кадр 30000×30000, при
/// показе занял бы гигабайты, и iOS закрыла бы приложение — снова и снова,
/// при каждом открытии этого чата. Размеры читаются из заголовка, без
/// раскрытия. На Android та же проверка — `ProfilePhotos`.
enum ImageGuard {
    /// С запасом на снимок в 48 мегапикселей; наши приложения шлют меньше
    /// десяти.
    private static let maxPixels = 64_000_000

    static func allows(_ data: Data) -> Bool {
        guard let source = CGImageSourceCreateWithData(data as CFData, [kCGImageSourceShouldCache: false] as CFDictionary),
              let facts = CGImageSourceCopyPropertiesAtIndex(source, 0, nil) as? [CFString: Any],
              let width = facts[kCGImagePropertyPixelWidth] as? Int,
              let height = facts[kCGImagePropertyPixelHeight] as? Int,
              width > 0, height > 0
        else { return false }
        let (pixels, overflow) = width.multipliedReportingOverflow(by: height)
        return !overflow && pixels <= maxPixels
    }
}

/// Аватар канала — с картинкой, когда она загружена.
struct ChannelAvatar: View {
    let channel: FfiChannel
    var size: CGFloat = 52
    @State private var photos = PhotoStore.shared

    var body: some View {
        Avatar(name: channel.title, size: size, image: photos.channels[channel.channelId])
            .onAppear { photos.loadChannel(channel) }
            .onChange(of: channel.avatar) { _, _ in photos.loadChannel(channel) }
    }
}

/// Эскизы из байтов, которые экран держит в памяти (фото перед отправкой,
/// аватар в форме канала, снимки к жалобе): разворачиваются один раз, а не
/// при каждой перерисовке. Ключ — сами байты (`NSData` сравнивается целиком),
/// поэтому два разных снимка не спутаются. Сторона — 480 точек (960
/// пикселей): самый крупный такой эскиз — фото в ленте, пока оно уходит,
/// до 320 точек в высоту.
final class DataThumbnails: @unchecked Sendable {
    static let shared = DataThumbnails()
    private let cache: NSCache<NSData, UIImage> = {
        let cache = NSCache<NSData, UIImage>()
        cache.countLimit = 16
        return cache
    }()

    private init() {}

    func image(_ data: Data) -> UIImage? {
        let key = data as NSData
        if let ready = cache.object(forKey: key) { return ready }
        guard let made = PhotoStore.thumbnail(data, side: 480) else { return nil }
        cache.setObject(made, forKey: key)
        return made
    }

    /// 🔐 Блокировка: снимки не переживают запирание (как `AttachmentCache`).
    func clear() { cache.removeAllObjects() }
}

// SPDX-License-Identifier: Apache-2.0

import SwiftUI
import UIKit
import UniformTypeIdentifiers

/// Вложение сообщения: качается и расшифровывается, только когда
/// сообщение на экране.
///
/// 🔐 Расшифрованное держится **только в памяти** (кеш до блокировки):
/// на диск не пишется — файл с фото в каталоге приложения пережил бы и
/// удаление переписки, и исчезающий таймер. Ядро проверяет тег каждого
/// чанка: подменённый сервером файл — ошибка, а не картинка.
struct AttachmentView: View {
    let descriptor: Data

    @State private var image: UIImage?
    @State private var file: Data?
    @State private var failed = false
    @State private var fullScreen = false
    /// Что это за вложение (из описания, без сети): голосовое рисуется
    /// своим пузырём ещё до загрузки звука.
    @State private var info: FfiAttachmentInfo?

    init(descriptor: Data) { self.descriptor = descriptor }

    var body: some View {
        Group {
            if let info, info.kind == .voice {
                VoiceBubble(descriptor: descriptor, info: info, audio: file, failed: failed)
            } else if let info, info.kind == .video {
                // Само видео — по нажатию: через Tor это минуты и мегабайты.
                VideoBubble(descriptor: descriptor, info: info) { fullScreen = true }
            } else if let image {
                Image(uiImage: image)
                    .resizable()
                    .scaledToFit()
                    .frame(maxWidth: 260, maxHeight: 320)
                    .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
                    .onTapGesture { fullScreen = true }
                    .accessibilityElement()
                    .accessibilityLabel(L10n.t("Фото", "Photo", "Foto"))
                    .accessibilityAddTraits(.isButton)
            } else if let file {
                ShareLink(item: AttachmentFile(data: file),
                          preview: SharePreview(info?.name ?? L10n.t("Файл", "File", "File"))) {
                    HStack(spacing: 10) {
                        Image(systemName: "doc.fill").font(.system(size: 22))
                            .foregroundStyle(GasAppColor.accentOn)
                            .frame(width: 42, height: 42)
                            .background(RoundedRectangle(cornerRadius: 10).fill(GasAppColor.accent))
                        VStack(alignment: .leading, spacing: 2) {
                            Text(info?.name ?? L10n.t("Файл", "File", "File"))
                                .font(GasFont.text(15, .semibold)).foregroundStyle(GasAppColor.textPrimary)
                                .lineLimit(2).multilineTextAlignment(.leading)
                            Text(formatBytes(Int64(file.count)))
                                .font(GasFont.text(12)).foregroundStyle(GasAppColor.textTertiary)
                        }
                    }
                    .frame(maxWidth: 240, alignment: .leading)
                }
            } else if failed {
                Label(L10n.t("Вложение недоступно", "Attachment unavailable", "Allegato non disponibile"), systemImage: "exclamationmark.triangle")
                    .font(GasFont.text(13)).foregroundStyle(GasAppColor.warn)
                    .padding(10)
            } else {
                ProgressView().tint(GasAppColor.accent).frame(width: 120, height: 80)
            }
        }
        .task(id: descriptor) { await load() }
        .fullScreenCover(isPresented: $fullScreen) {
            // 🔐 Фото и видео во весь экран — тоже вне снимков экрана.
            if let info {
                MediaViewer(descriptor: descriptor, info: info, image: image) { fullScreen = false }
                    .screenshotProtected()
            }
        }
    }

    private func load() async {
        if info == nil { info = try? parseAttachmentDescriptor(descriptor: descriptor) }
        if info?.kind == .video { return }
        // Готовая картинка — сразу, без повторного декодирования: при
        // прокрутке пузырь появляется на экране много раз.
        if let ready = AttachmentCache.shared.image(descriptor) {
            image = ready
            return
        }
        if let cached = AttachmentCache.shared.get(descriptor) {
            await apply(cached)
            return
        }
        guard let messenger = try? CoreStore.shared.current(), let device = CoreStore.shared.deviceId else {
            failed = true
            return
        }
        let key = descriptor
        guard let bytes = try? await Background.run({
            try messenger.fetchAttachment(deviceId: device, descriptor: key, nowMillis: CoreStore.nowMillis)
        }) else {
            failed = true
            return
        }
        AttachmentCache.shared.put(descriptor, bytes)
        await apply(bytes)
    }

    /// Декодирует в фоне. Прежде снимок (до 2560 точек) разворачивался
    /// в главном потоке, прямо во время прокрутки, — лента дёргалась на
    /// каждой фотографии.
    private func apply(_ bytes: Data) async {
        // Голосовое — звук, картинкой его не разбирать.
        if info?.kind == .voice {
            file = bytes
            return
        }
        if let ready = await AttachmentCache.shared.prepared(descriptor, from: bytes) {
            image = ready
        } else {
            file = bytes
        }
    }
}

/// Вложение словом — в списке чатов, в цитате и в закреплённом: «Фото»
/// понятнее, чем «Вложение».
enum AttachmentLabel {
    static func text(_ kind: FfiAttachmentKind?) -> String {
        switch kind {
        case .image: L10n.t("Фото", "Photo", "Foto")
        case .video: L10n.t("Видео", "Video", "Video")
        case .voice: L10n.t("Голосовое", "Voice message", "Vocale")
        case .document: L10n.t("Файл", "File", "File")
        case nil: L10n.t("Вложение", "Attachment", "Allegato")
        }
    }

    /// Строка сообщения: место — названием, вложение без подписи — словом.
    static func summary(text: String, kind: FfiAttachmentKind?) -> String {
        if let place = LocationMessage(text: text) { return "📍 " + place.title }
        return text.isEmpty ? Self.text(kind) : text
    }

    /// Приложены одни фото и видео.
    static func arePictures(_ descriptors: [Data]) -> Bool {
        !descriptors.isEmpty && descriptors.allSatisfy { descriptor in
            let kind = (try? parseAttachmentDescriptor(descriptor: descriptor))?.kind
            return kind == .image || kind == .video
        }
    }

    static func summary(_ message: MessageRow) -> String {
        guard message.text.isEmpty, let first = message.attachments.first else {
            return summary(text: message.text, kind: nil)
        }
        return text((try? parseAttachmentDescriptor(descriptor: first))?.kind)
    }
}

/// Картинка вложения: из памяти, а нет — с сервера.
enum AttachmentImages {
    static func image(_ descriptor: Data) async -> UIImage? {
        if let ready = AttachmentCache.shared.image(descriptor) { return ready }
        if let cached = AttachmentCache.shared.get(descriptor) {
            return await AttachmentCache.shared.prepared(descriptor, from: cached)
        }
        let session = await MainActor.run { () -> (Messenger, String)? in
            guard let messenger = try? CoreStore.shared.current(), let device = CoreStore.shared.deviceId else { return nil }
            return (messenger, device)
        }
        guard let (messenger, device) = session,
              let bytes = try? await Background.run({
                  try messenger.fetchAttachment(deviceId: device, descriptor: descriptor, nowMillis: CoreStore.nowMillis)
              }) else { return nil }
        AttachmentCache.shared.put(descriptor, bytes)
        return await AttachmentCache.shared.prepared(descriptor, from: bytes)
    }
}

/// Файл для «Поделиться» — из памяти, без записи на диск приложения.
struct AttachmentFile: Transferable {
    let data: Data
    static var transferRepresentation: some TransferRepresentation {
        DataRepresentation(exportedContentType: .data) { $0.data }
    }
}

/// Кеш расшифрованных вложений — только в памяти, сбрасывается при
/// блокировке (`AppModel.lock`).
final class AttachmentCache: @unchecked Sendable {
    static let shared = AttachmentCache()
    private let cache = NSCache<NSData, NSData>()
    private init() { cache.totalCostLimit = 64 * 1024 * 1024 }

    func get(_ key: Data) -> Data? { cache.object(forKey: key as NSData) as Data? }
    func put(_ key: Data, _ value: Data) { cache.setObject(value as NSData, forKey: key as NSData, cost: value.count) }
    func clear() {
        cache.removeAllObjects()
        images.removeAllObjects()
    }

    /// Готовые к показу картинки — тоже только в памяти и до блокировки.
    private let images: NSCache<NSData, UIImage> = {
        let cache = NSCache<NSData, UIImage>()
        cache.totalCostLimit = 96 * 1024 * 1024
        return cache
    }()

    func image(_ key: Data) -> UIImage? { images.object(forKey: key as NSData) }

    /// Готовая к показу картинка из расшифрованных байтов: декодируется
    /// в фоновом потоке и запоминается. Не картинка — `nil`.
    func prepared(_ key: Data, from bytes: Data) async -> UIImage? {
        if let ready = image(key) { return ready }
        let decoded = (try? await Background.run { AttachmentCache.decode(bytes) }) ?? nil
        if let decoded { putImage(key, decoded) }
        return decoded
    }

    func putImage(_ key: Data, _ value: UIImage) {
        let pixels = Int(value.size.width * value.scale) * Int(value.size.height * value.scale)
        images.setObject(value, forKey: key as NSData, cost: pixels * 4)
    }

    /// Самая длинная сторона готовой картинки, в точках экрана: хватает
    /// и пузырю, и просмотру во весь экран.
    private static let maxSide: CGFloat = 1600

    /// Разворачивает снимок в готовый к показу вид; не картинка — `nil`.
    /// Зовётся из фонового потока. ⚡ Уменьшается сразу при чтении: полный
    /// кадр в память не раскрывается.
    static func decode(_ bytes: Data) -> UIImage? {
        guard ImageGuard.allows(bytes) else { return nil }
        return PhotoRenderer.decode(bytes, maxSide: maxSide).map { UIImage(cgImage: $0) }
    }
}

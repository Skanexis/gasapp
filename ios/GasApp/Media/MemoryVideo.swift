// SPDX-License-Identifier: Apache-2.0

@preconcurrency import AVFoundation
import Foundation

/// Видео, которое проигрывается прямо из памяти.
///
/// 🔐 AVFoundation привык к файлам, а расшифрованное вложение на диск не
/// пишется (`AttachmentCache`): файл в каталоге приложения пережил бы и
/// удаление переписки, и исчезающий таймер. Проигрыватель спрашивает части
/// файла по выдуманному адресу, а отвечает на них этот объект.
///
/// ⚠️ Проигрыватель держит его слабой ссылкой: пока играет видео, держать
/// объект должен экран.
final class MemoryVideo: NSObject, AVAssetResourceLoaderDelegate, @unchecked Sendable {
    let data: Data
    let asset: AVURLAsset
    private let queue = DispatchQueue(label: "eu.gasapp.memory-video")

    init(_ data: Data) {
        self.data = data
        // Адрес никуда не ведёт: такой схемы нет ни у кого.
        asset = AVURLAsset(url: URL(string: "gasapp-memory://video/\(UUID().uuidString)")
            ?? URL(fileURLWithPath: "/dev/null"))
        super.init()
        asset.resourceLoader.setDelegate(self, queue: queue)
    }

    /// Снятое на iPhone и присланное файлом бывает MOV, всё наше — MP4.
    private var type: String {
        data.count > 12 && data[data.startIndex + 8..<data.startIndex + 10] == Data("qt".utf8)
            ? AVFileType.mov.rawValue : AVFileType.mp4.rawValue
    }

    func resourceLoader(_ resourceLoader: AVAssetResourceLoader,
                        shouldWaitForLoadingOfRequestedResource request: AVAssetResourceLoadingRequest) -> Bool {
        if let info = request.contentInformationRequest {
            info.contentType = type
            info.contentLength = Int64(data.count)
            info.isByteRangeAccessSupported = true
        }
        if let wanted = request.dataRequest {
            var from = Int(clamping: wanted.currentOffset)
            let end = wanted.requestsAllDataToEndOfResource
                ? data.count
                : min(data.count, Int(clamping: wanted.requestedOffset) + wanted.requestedLength)
            // Кусками: стомегабайтный файл не копируется разом, а
            // передумавший проигрыватель не ждёт остального.
            while from < end, !request.isCancelled {
                let next = min(end, from + 1 << 20)
                wanted.respond(with: data[data.startIndex + from..<data.startIndex + next])
                from = next
            }
        }
        if !request.isCancelled { request.finishLoading() }
        return true
    }
}

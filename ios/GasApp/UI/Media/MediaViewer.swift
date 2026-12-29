// SPDX-License-Identifier: Apache-2.0

import AVKit
import Photos
import SwiftUI
import UIKit
import UniformTypeIdentifiers

/// Фото или видео на весь экран: увеличить, смахнуть вниз, сохранить,
/// поделиться.
///
/// 🔐 Вне снимков экрана, как и вся переписка (`screenshotProtected` ставит
/// тот, кто показывает).
struct MediaViewer: View {
    let descriptor: Data
    let info: FfiAttachmentInfo
    /// Уже готовая картинка из пузыря: показывается сразу.
    var image: UIImage?
    let onClose: () -> Void

    @State private var load: AttachmentLoad
    @State private var poster: UIImage?
    @State private var movie: MemoryVideo?
    @State private var full: UIImage?
    @State private var chrome = true
    @State private var pull: CGFloat = 0
    @State private var note: String?
    /// Снимок не скачался — сказать, а не крутить колесо вечно.
    @State private var missing = false

    init(descriptor: Data, info: FfiAttachmentInfo, image: UIImage? = nil, onClose: @escaping () -> Void) {
        self.descriptor = descriptor
        self.info = info
        self.image = image
        self.onClose = onClose
        _load = State(initialValue: MainActor.assumeIsolated { AttachmentLoads.shared.load(for: descriptor) })
        _poster = State(initialValue: image)
    }

    private var isVideo: Bool { info.kind == .video }

    var body: some View {
        ZStack {
            Color.black.opacity(1 - min(Double(abs(pull)) / 500, 0.6)).ignoresSafeArea()
            content
                .offset(y: pull)
                .scaleEffect(1 - min(abs(pull) / 2400, 0.12))
            if chrome { bars.transition(.opacity) }
            if let note {
                Text(note)
                    .font(GasFont.text(14, .semibold)).foregroundStyle(.white)
                    .multilineTextAlignment(.center)
                    .padding(.horizontal, 16).padding(.vertical, 10)
                    .background(Capsule().fill(.black.opacity(0.75)))
                    .padding(.horizontal, 24)
                    .frame(maxHeight: .infinity, alignment: .bottom)
                    .padding(.bottom, 90)
                    .transition(.opacity)
            }
        }
        .preferredColorScheme(.dark)
        .task { await prepare() }
        .onChange(of: load.state) { _, _ in openMovie() }
        .onDisappear { AudioSession.release() }
    }

    // MARK: - Содержимое

    @ViewBuilder
    private var content: some View {
        if isVideo {
            if let movie {
                MoviePlayer(movie: movie, onChrome: { chrome = $0 })
                    .ignoresSafeArea()
            } else {
                ZStack {
                    if let poster {
                        Image(uiImage: poster).resizable().scaledToFit()
                    }
                    if load.state == .failed {
                        VStack(spacing: 14) {
                            Text(L10n.t("Видео не загрузилось", "The video did not load", "Il video non si è caricato"))
                                .font(GasFont.callout).foregroundStyle(.white)
                            GoldButton(title: L10n.t("Ещё раз", "Try again", "Riprova")) {
                                AttachmentLoads.shared.start(descriptor, info: info)
                            }
                            .frame(maxWidth: 200)
                        }
                        .padding(20)
                        .background(RoundedRectangle(cornerRadius: GasRadius.card).fill(.black.opacity(0.7)))
                    } else {
                        ProgressDisc(fraction: load.fraction > 0 ? load.fraction : nil, size: 64) {
                            load.cancel()
                            onClose()
                        }
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        } else if let shown = full ?? image {
            ZoomableImage(image: shown, onTap: { withAnimation(.easeOut(duration: 0.18)) { chrome.toggle() } },
                          onPull: { pull = $0 }, onRelease: release)
                .ignoresSafeArea()
        } else if missing {
            Label(L10n.t("Фото не загрузилось", "The photo did not load", "La foto non si è caricata"),
                  systemImage: "exclamationmark.triangle")
                .font(GasFont.callout).foregroundStyle(.white)
        } else {
            ProgressView().tint(.white)
        }
    }

    /// Смахнули вниз: дальше четверти пути или резко — закрыть, иначе
    /// снимок возвращается на место.
    private func release(_ distance: CGFloat, _ speed: CGFloat) {
        if abs(distance) > 130 || abs(speed) > 900 {
            withAnimation(.easeOut(duration: 0.18)) { pull = distance + (distance > 0 ? 500 : -500) }
            onClose()
        } else {
            withAnimation(.snappy(duration: 0.28)) { pull = 0 }
        }
    }

    // MARK: - Кнопки

    private var bars: some View {
        HStack(spacing: 10) {
            button("xmark", L10n.t("Закрыть", "Close", "Chiudi"), action: onClose)
            Spacer()
            if ready {
                button("square.and.arrow.down", L10n.t("Сохранить в Фото", "Save to Photos", "Salva in Foto"), action: save)
                shareButton
            }
        }
        .padding(.horizontal, 12)
        .padding(.top, 6)
        .frame(maxHeight: .infinity, alignment: .top)
    }

    private var ready: Bool { isVideo ? movie != nil : AttachmentCache.shared.get(descriptor) != nil }

    private var bytes: Data? { isVideo ? movie?.data : AttachmentCache.shared.get(descriptor) }

    @ViewBuilder
    private var shareButton: some View {
        if let bytes {
            Group {
                if isVideo {
                    ShareLink(item: SharedMovie(data: bytes), preview: SharePreview(L10n.t("Видео", "Video", "Video"))) { shareIcon }
                } else {
                    ShareLink(item: SharedPhoto(data: bytes), preview: SharePreview(L10n.t("Фото", "Photo", "Foto"))) { shareIcon }
                }
            }
            .accessibilityLabel(L10n.t("Поделиться", "Share", "Condividi"))
        }
    }

    private var shareIcon: some View { circle("square.and.arrow.up") }

    private func button(_ icon: String, _ label: String, action: @escaping () -> Void) -> some View {
        Button(action: action) { circle(icon) }
            .buttonStyle(PressScale())
            .accessibilityLabel(label)
    }

    private func circle(_ icon: String) -> some View {
        Image(systemName: icon)
            .font(.system(size: 17, weight: .semibold))
            .foregroundStyle(.white)
            .frame(width: 44, height: 44)
            .background(Circle().fill(.black.opacity(0.45)))
            .contentShape(Circle())
    }

    // MARK: - Загрузка

    private func prepare() async {
        guard isVideo else {
            // Снимок в полном размере: в пузыре — уменьшенный до экрана, и
            // при увеличении он был бы мыльным.
            var known = AttachmentCache.shared.get(descriptor)
            if known == nil {
                // Открыли раньше, чем снимок скачался (из «Медиа»), либо он
                // уже вытеснен из памяти.
                full = await AttachmentImages.image(descriptor)
                known = AttachmentCache.shared.get(descriptor)
                if full == nil, image == nil { missing = true }
            }
            guard let bytes = known else { return }
            let large = (try? await Background.run { PhotoRenderer.decode(bytes, maxSide: 3400).map { UIImage(cgImage: $0) } }) ?? nil
            if let large { full = large }
            return
        }
        openMovie()
        if movie == nil { AttachmentLoads.shared.start(descriptor, info: info) }
        if poster == nil { poster = await AttachmentPreviews.image(descriptor) }
    }

    private func openMovie() {
        guard isVideo, movie == nil, let data = load.data else { return }
        AudioSession.playMovie()
        movie = MemoryVideo(data)
    }

    // MARK: - Сохранить

    private func save() {
        guard let bytes else { return }
        let video = isVideo
        Task {
            guard await PHPhotoLibrary.requestAuthorization(for: .addOnly) == .authorized else {
                show(L10n.t("Нет доступа к Фото. Разрешите его в настройках iPhone",
                            "No access to Photos. Allow it in iPhone Settings",
                            "Nessun accesso a Foto. Consentilo nelle Impostazioni dell’iPhone"))
                return
            }
            var file: URL?
            defer { MediaFiles.remove(file) }
            do {
                if video {
                    // Галерея принимает видео только файлом.
                    let url = try MediaFiles.newURL("mp4")
                    file = url
                    try await Background.run { try bytes.write(to: url, options: [.atomic, .completeFileProtectionUnlessOpen]) }
                }
                let source = file
                try await PHPhotoLibrary.shared().performChanges {
                    let request = PHAssetCreationRequest.forAsset()
                    if let source {
                        request.addResource(with: .video, fileURL: source, options: nil)
                    } else {
                        request.addResource(with: .photo, data: bytes, options: nil)
                    }
                }
                UINotificationFeedbackGenerator().notificationOccurred(.success)
                show(L10n.t("Сохранено в Фото. Там это видят другие приложения и iCloud",
                            "Saved to Photos. Other apps and iCloud can see it there",
                            "Salvato in Foto. Lì lo vedono le altre app e iCloud"))
            } catch {
                show(L10n.t("Не удалось сохранить", "Could not save", "Impossibile salvare"))
            }
        }
    }

    private func show(_ text: String) {
        withAnimation(.easeOut(duration: 0.2)) { note = text }
        Task {
            try? await Task.sleep(for: .seconds(2.6))
            if note == text { withAnimation(.easeOut(duration: 0.25)) { note = nil } }
        }
    }
}

/// Звук видео: слышен и в беззвучном режиме, а после просмотра музыка
/// человека возвращается.
@MainActor
enum AudioSession {
    static func playMovie() {
        VoicePlayer.shared.stop()
        try? AVAudioSession.sharedInstance().setCategory(.playback, mode: .moviePlayback)
        try? AVAudioSession.sharedInstance().setActive(true)
    }

    static func release() {
        Background.detach {
            try? AVAudioSession.sharedInstance().setActive(false, options: .notifyOthersOnDeactivation)
        }
    }
}

struct SharedPhoto: Transferable {
    let data: Data
    static var transferRepresentation: some TransferRepresentation {
        DataRepresentation(exportedContentType: .jpeg) { $0.data }
    }
}

struct SharedMovie: Transferable {
    let data: Data
    static var transferRepresentation: some TransferRepresentation {
        DataRepresentation(exportedContentType: .mpeg4Movie) { $0.data }
    }
}

/// Системный проигрыватель: привычные кнопки, перемотка, субтитры.
private struct MoviePlayer: UIViewControllerRepresentable {
    let movie: MemoryVideo
    /// Кнопки проигрывателя показались или спрятались — наши вместе с ними.
    let onChrome: (Bool) -> Void

    func makeUIViewController(context: Context) -> AVPlayerViewController {
        let controller = AVPlayerViewController()
        let player = AVPlayer(playerItem: AVPlayerItem(asset: movie.asset))
        // 🔐 Ни на телевизор, ни в «Сейчас играет» на экране блокировки, ни
        // поверх других приложений.
        player.allowsExternalPlayback = false
        controller.updatesNowPlayingInfoCenter = false
        controller.allowsPictureInPicturePlayback = false
        controller.player = player
        controller.view.backgroundColor = .clear
        player.play()
        return controller
    }

    func updateUIViewController(_ controller: AVPlayerViewController, context: Context) {}

    static func dismantleUIViewController(_ controller: AVPlayerViewController, coordinator: ()) {
        controller.player?.pause()
        controller.player?.replaceCurrentItem(with: nil)
        controller.player = nil
    }
}

/// Снимок с увеличением — прокруткой UIKit: щипок, двойное касание и
/// инерция такие же, как в «Фото».
struct ZoomableImage: UIViewRepresentable {
    let image: UIImage
    let onTap: () -> Void
    /// Тянут неувеличенный снимок вверх или вниз.
    let onPull: (CGFloat) -> Void
    /// Отпустили: на сколько увели и с какой скоростью.
    let onRelease: (CGFloat, CGFloat) -> Void

    func makeCoordinator() -> Coordinator { Coordinator(self) }

    func makeUIView(context: Context) -> ZoomView {
        let view = ZoomView()
        view.delegate = context.coordinator
        view.picture.image = image

        let double = UITapGestureRecognizer(target: context.coordinator, action: #selector(Coordinator.double(_:)))
        double.numberOfTapsRequired = 2
        let single = UITapGestureRecognizer(target: context.coordinator, action: #selector(Coordinator.single))
        single.require(toFail: double)
        let pull = UIPanGestureRecognizer(target: context.coordinator, action: #selector(Coordinator.pull(_:)))
        pull.maximumNumberOfTouches = 1
        pull.delegate = context.coordinator
        view.addGestureRecognizer(double)
        view.addGestureRecognizer(single)
        view.addGestureRecognizer(pull)
        return view
    }

    func updateUIView(_ view: ZoomView, context: Context) {
        context.coordinator.owner = self
        // Пришёл полный размер: увеличение и место остаются прежними.
        if view.picture.image !== image { view.picture.image = image }
    }

    final class ZoomView: UIScrollView {
        let picture = UIImageView()
        private var laidOut = CGSize.zero

        override init(frame: CGRect) {
            super.init(frame: frame)
            picture.contentMode = .scaleAspectFit
            addSubview(picture)
            minimumZoomScale = 1
            maximumZoomScale = 5
            showsHorizontalScrollIndicator = false
            showsVerticalScrollIndicator = false
            contentInsetAdjustmentBehavior = .never
            backgroundColor = .clear
        }

        @available(*, unavailable)
        required init?(coder: NSCoder) { fatalError("не из раскладки") }

        override func layoutSubviews() {
            super.layoutSubviews()
            guard bounds.size != laidOut, bounds.width > 0, let size = picture.image?.size else {
                center()
                return
            }
            laidOut = bounds.size
            zoomScale = 1
            picture.frame = CGRect(origin: .zero, size: CropState.fit(size, in: bounds.size))
            contentSize = picture.frame.size
            center()
        }

        /// Снимок меньше экрана стоит посередине, а не в углу.
        func center() {
            picture.center = CGPoint(x: max(contentSize.width, bounds.width) / 2,
                                     y: max(contentSize.height, bounds.height) / 2)
        }
    }

    @MainActor
    final class Coordinator: NSObject, UIScrollViewDelegate, UIGestureRecognizerDelegate {
        var owner: ZoomableImage

        init(_ owner: ZoomableImage) { self.owner = owner }

        func viewForZooming(in scrollView: UIScrollView) -> UIView? { (scrollView as? ZoomView)?.picture }

        func scrollViewDidZoom(_ scrollView: UIScrollView) { (scrollView as? ZoomView)?.center() }

        @objc func single() { owner.onTap() }

        @objc func double(_ gesture: UITapGestureRecognizer) {
            guard let view = gesture.view as? ZoomView else { return }
            if view.zoomScale > 1.01 {
                view.setZoomScale(1, animated: true)
            } else {
                // Увеличить то место, по которому стукнули.
                let point = gesture.location(in: view.picture)
                let size = CGSize(width: view.bounds.width / 2.5, height: view.bounds.height / 2.5)
                view.zoom(to: CGRect(x: point.x - size.width / 2, y: point.y - size.height / 2,
                                     width: size.width, height: size.height), animated: true)
            }
        }

        @objc func pull(_ gesture: UIPanGestureRecognizer) {
            guard let window = gesture.view?.window else { return }
            // По окну: сам снимок едет за пальцем, и по нему сдвиг был бы нулём.
            let moved = gesture.translation(in: window).y
            switch gesture.state {
            case .changed: owner.onPull(moved)
            case .ended: owner.onRelease(moved, gesture.velocity(in: window).y)
            case .cancelled, .failed: owner.onRelease(0, 0)
            default: break
            }
        }

        /// Смахивание — только у неувеличенного снимка и только вверх-вниз.
        func gestureRecognizerShouldBegin(_ gesture: UIGestureRecognizer) -> Bool {
            guard let pan = gesture as? UIPanGestureRecognizer, let view = gesture.view as? ZoomView else { return true }
            let speed = pan.velocity(in: view)
            return view.zoomScale < 1.01 && abs(speed.y) > abs(speed.x)
        }

        func gestureRecognizer(_ gesture: UIGestureRecognizer,
                               shouldRecognizeSimultaneouslyWith other: UIGestureRecognizer) -> Bool {
            // Прокрутке неувеличенного снимка двигать всё равно нечего.
            other === (gesture.view as? UIScrollView)?.panGestureRecognizer
        }
    }
}

/// Видео в пузыре: кадр, длительность, размер; нажать — смотреть.
struct VideoBubble: View {
    let descriptor: Data
    let info: FfiAttachmentInfo
    let onOpen: () -> Void

    @State private var poster: UIImage?
    @State private var load: AttachmentLoad

    init(descriptor: Data, info: FfiAttachmentInfo, onOpen: @escaping () -> Void) {
        self.descriptor = descriptor
        self.info = info
        self.onOpen = onOpen
        _poster = State(initialValue: AttachmentCache.shared.image(descriptor))
        _load = State(initialValue: MainActor.assumeIsolated { AttachmentLoads.shared.load(for: descriptor) })
    }

    var body: some View {
        VideoPoster(image: poster, duration: info.durationMillis, bytes: load.state == .ready ? nil : info.size) {
            if load.state == .loading {
                ProgressDisc(fraction: load.fraction > 0 ? load.fraction : nil) { load.cancel() }
            } else {
                PlayDisc(icon: load.state == .failed ? "arrow.clockwise" : "play.fill")
            }
        }
        .contentShape(Rectangle())
        .onTapGesture(perform: onOpen)
        .task(id: descriptor) {
            guard poster == nil, info.hasPreview else { return }
            let ready = await AttachmentPreviews.image(descriptor)
            withAnimation(.easeOut(duration: 0.2)) { poster = ready }
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(L10n.t("Видео", "Video", "Video"))
        .accessibilityValue(CameraScreen.clock(Double(info.durationMillis ?? 0) / 1000))
        .accessibilityAddTraits(.isButton)
        .accessibilityAction(.default, onOpen)
    }
}

struct PlayDisc: View {
    var icon = "play.fill"

    var body: some View {
        Image(systemName: icon)
            .font(.system(size: 19, weight: .bold)).foregroundStyle(.white)
            .frame(width: 48, height: 48)
            .background(Circle().fill(.black.opacity(0.55)))
    }
}

/// Кадр видео с подписью в углу — у пришедшего, у уходящего и в «Медиа».
struct VideoPoster<Overlay: View>: View {
    let image: UIImage?
    let duration: UInt32?
    /// Сколько качать; `nil` — уже здесь.
    let bytes: UInt64?
    @ViewBuilder let overlay: Overlay

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: 14, style: .continuous)
        // Без кадра (старая версия у собеседника) — обычный лежащий прямоугольник.
        let size = CropState.fit(image?.size ?? CGSize(width: 16, height: 10), in: CGSize(width: 260, height: 320))
        ZStack {
            GasAppColor.bgRaised
            if let image {
                Image(uiImage: image).resizable().scaledToFill()
            } else {
                Image(systemName: "video.fill").font(.system(size: 26)).foregroundStyle(GasAppColor.textQuaternary)
                    .offset(y: -44)
            }
            overlay
        }
        .frame(width: max(size.width, 140), height: max(size.height, 120))
        .clipShape(shape)
        .overlay(alignment: .topLeading) {
            if !label.isEmpty {
                Text(label)
                    .font(GasFont.text(11, .semibold)).monospacedDigit().foregroundStyle(.white)
                    .padding(.horizontal, 7).padding(.vertical, 3)
                    .background(Capsule().fill(.black.opacity(0.55)))
                    .padding(7)
            }
        }
    }

    /// Длительность и вес; Android длительности не присылает — тогда вес.
    private var label: String {
        let clock = duration.map { CameraScreen.clock(Double($0) / 1000) }
        let weight = bytes.map { formatBytes(Int64(clamping: $0)) }
        return [clock, weight].compactMap { $0 }.joined(separator: " · ")
    }
}

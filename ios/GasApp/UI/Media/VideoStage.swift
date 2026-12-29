// SPDX-License-Identifier: Apache-2.0

@preconcurrency import AVFoundation
import SwiftUI
import UIKit

/// Проигрыватель экрана перед отправкой: играет выбранный отрезок по кругу,
/// уже обрезанным и повёрнутым.
@MainActor
@Observable
final class VideoStageModel {
    private(set) var playing = false
    /// Секунда исходного видео, которая сейчас на экране.
    private(set) var position: Double = 0

    @ObservationIgnored let player = AVPlayer()
    @ObservationIgnored private var asset: AVURLAsset?
    @ObservationIgnored private var facts: VideoFacts?
    @ObservationIgnored private var edits: VideoEdits?
    @ObservationIgnored private var ticker: Any?
    @ObservationIgnored private var seeking = false
    @ObservationIgnored private var nextSeek: Double?

    func open(_ url: URL, facts: VideoFacts, edits: VideoEdits) async {
        guard asset?.url != url else { return }
        let asset = AVURLAsset(url: url)
        self.asset = asset
        self.facts = facts
        self.edits = edits
        player.replaceCurrentItem(with: AVPlayerItem(asset: asset))
        player.isMuted = edits.muted
        player.allowsExternalPlayback = false
        // Конец отрезка ловим сами: видео не должно заиграть дальше ручки.
        player.actionAtItemEnd = .pause
        if ticker == nil {
            ticker = player.addPeriodicTimeObserver(forInterval: CMTime(value: 1, timescale: 30), queue: .main) { [weak self] time in
                MainActor.assumeIsolated { self?.tick(time.seconds) }
            }
        }
        position = edits.start
        await applyCrop()
        seek(to: edits.start)
    }

    func close() {
        pause()
        if let ticker { player.removeTimeObserver(ticker) }
        ticker = nil
        player.replaceCurrentItem(with: nil)
        asset = nil
    }

    func update(_ next: VideoEdits) {
        let cropped = edits?.crop != next.crop
        edits = next
        player.isMuted = next.muted
        if position < next.start || position > next.end { seek(to: next.start) }
        if cropped { Task { await applyCrop() } }
    }

    private func applyCrop() async {
        guard let asset, let facts, let edits, let item = player.currentItem else { return }
        guard !edits.crop.isUntouched else {
            item.videoComposition = nil
            return
        }
        let size = edits.crop.outputSize(maxSide: 1280, even: true)
        item.videoComposition = try? await VideoExporter.composition(for: asset, crop: edits.crop, size: size,
                                                                     frameRate: Int(facts.frameRate))
    }

    func toggle() { playing ? pause() : play() }

    func play() {
        guard let edits else { return }
        // Без звука при включённом беззвучном режиме обрезать запись
        // бессмысленно: слышно должно быть всегда.
        try? AVAudioSession.sharedInstance().setCategory(.playback, mode: .moviePlayback)
        try? AVAudioSession.sharedInstance().setActive(true)
        if position >= edits.end - 0.1 { seek(to: edits.start) }
        player.play()
        playing = true
    }

    func pause() {
        player.pause()
        playing = false
    }

    /// Показать кадр под ручкой. Перемотки идут по одной: пока прежняя не
    /// кончилась, помнится только последнее место — иначе они копятся, и
    /// кадр отстаёт от пальца.
    func seek(to seconds: Double) {
        position = seconds
        nextSeek = seconds
        guard !seeking else { return }
        seekNext()
    }

    private func seekNext() {
        guard let target = nextSeek else { return }
        nextSeek = nil
        seeking = true
        let slack = CMTime(seconds: 0.03, preferredTimescale: 600)
        player.seek(to: CMTime(seconds: target, preferredTimescale: 600),
                    toleranceBefore: slack, toleranceAfter: slack) { [weak self] _ in
            Task { @MainActor in
                self?.seeking = false
                self?.seekNext()
            }
        }
    }

    private func tick(_ seconds: Double) {
        guard playing, !seeking, let edits, seconds.isFinite else { return }
        position = min(max(seconds, edits.start), edits.end)
        guard seconds >= edits.end - 0.03 else { return }
        seek(to: edits.start)
        player.play()
    }
}

/// Слой видео.
struct PlayerSurface: UIViewRepresentable {
    let player: AVPlayer

    final class Surface: UIView {
        override class var layerClass: AnyClass { AVPlayerLayer.self }
        var video: AVPlayerLayer? { layer as? AVPlayerLayer }
    }

    func makeUIView(context: Context) -> Surface {
        let view = Surface()
        view.video?.player = player
        view.video?.videoGravity = .resizeAspect
        return view
    }

    func updateUIView(_ view: Surface, context: Context) {
        if view.video?.player !== player { view.video?.player = player }
    }
}

/// Лента кадров с двумя ручками: что останется от видео.
struct VideoTrimmer: View {
    let url: URL
    let duration: Double
    @Binding var start: Double
    @Binding var end: Double
    /// Где сейчас проигрыватель, секунды.
    let position: Double
    /// Тянут ручку: показать этот кадр.
    let onScrub: (Double) -> Void

    @State private var frames: [UIImage] = []
    /// Значение ручки, с которого её потянули.
    @State private var from: Double?

    private static let grip: CGFloat = 16
    private static let height: CGFloat = 52
    /// Короче не бывает: это уже кадр, а не видео.
    private var shortest: Double { min(1, duration) }

    var body: some View {
        GeometryReader { geometry in
            let track = max(geometry.size.width - Self.grip * 2, 1)
            let left = CGFloat(start / duration) * track
            let right = CGFloat(end / duration) * track
            ZStack(alignment: .leading) {
                strip.frame(width: track, height: Self.height).offset(x: Self.grip)
                // Отрезанное — темнее.
                Rectangle().fill(GasAppColor.bgBase.opacity(0.72))
                    .frame(width: left, height: Self.height).offset(x: Self.grip)
                Rectangle().fill(GasAppColor.bgBase.opacity(0.72))
                    .frame(width: max(track - right, 0), height: Self.height).offset(x: Self.grip + right)
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .strokeBorder(GasAppColor.accent, lineWidth: 3)
                    .frame(width: right - left + Self.grip * 2, height: Self.height)
                    .offset(x: left)
                    .allowsHitTesting(false)
                playhead(track: track)
                handle("chevron.compact.left", at: left, track: track, isStart: true)
                handle("chevron.compact.right", at: right + Self.grip, track: track, isStart: false)
            }
        }
        .frame(height: Self.height)
        .task(id: url) { await loadFrames() }
    }

    private var strip: some View {
        HStack(spacing: 0) {
            ForEach(Array(frames.enumerated()), id: \.offset) { _, frame in
                Image(uiImage: frame).resizable().scaledToFill()
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    .clipped()
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(GasAppColor.bgCard)
        .clipped()
        .accessibilityHidden(true)
    }

    private func playhead(track: CGFloat) -> some View {
        Capsule().fill(.white)
            .frame(width: 3, height: Self.height + 6)
            .offset(x: Self.grip + CGFloat(min(max(position, start), end) / duration) * track - 1.5)
            .opacity(from == nil ? 1 : 0)
            .allowsHitTesting(false)
    }

    private func handle(_ icon: String, at x: CGFloat, track: CGFloat, isStart: Bool) -> some View {
        UnevenRoundedRectangle(topLeadingRadius: isStart ? 8 : 0, bottomLeadingRadius: isStart ? 8 : 0,
                               bottomTrailingRadius: isStart ? 0 : 8, topTrailingRadius: isStart ? 0 : 8,
                               style: .continuous)
            .fill(GasAppColor.accent)
            .overlay(Image(systemName: icon).font(.system(size: 17, weight: .heavy)).foregroundStyle(GasAppColor.accentOn))
            .frame(width: Self.grip, height: Self.height)
            // Ручка узкая, а цель нажатия — во весь палец.
            .contentShape(Rectangle().inset(by: -14))
            .offset(x: x)
            .gesture(
                DragGesture(minimumDistance: 0)
                    .onChanged { value in
                        let held = from ?? (isStart ? start : end)
                        from = held
                        move(isStart, to: held + Double(value.translation.width / track) * duration)
                    }
                    .onEnded { _ in from = nil }
            )
            .accessibilityElement()
            .accessibilityLabel(isStart ? L10n.t("Начало", "Start", "Inizio") : L10n.t("Конец", "End", "Fine"))
            .accessibilityValue(CameraScreen.clock(isStart ? start : end))
            .accessibilityAdjustableAction { direction in
                let step = direction == .increment ? 1.0 : -1.0
                move(isStart, to: (isStart ? start : end) + step)
            }
    }

    private func move(_ isStart: Bool, to wanted: Double) {
        let before = isStart ? start : end
        let next = isStart ? min(max(0, wanted), end - shortest) : max(min(duration, wanted), start + shortest)
        // Упёрлись в край — короткая отдача, один раз.
        if next != before, next == 0 || next == duration || abs(end - start - shortest) < 0.001 {
            UIImpactFeedbackGenerator(style: .rigid).impactOccurred()
        }
        if isStart { start = next } else { end = next }
        onScrub(next)
    }

    private func loadFrames() async {
        frames = []
        let asset = AVURLAsset(url: url)
        let count = 9
        for index in 0..<count {
            guard !Task.isCancelled else { return }
            let at = duration * (Double(index) + 0.5) / Double(count)
            if let frame = await VideoExporter.frame(of: asset, at: at, maxSide: 160) { frames.append(frame) }
        }
    }
}

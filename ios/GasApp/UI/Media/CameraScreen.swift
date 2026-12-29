// SPDX-License-Identifier: Apache-2.0

@preconcurrency import AVFoundation
import SwiftUI
import UIKit

/// Что сняли.
enum CameraShot {
    case photo(Data)
    case video(URL)
}

/// Экран съёмки: фото или видео, вспышка, передняя камера, увеличение.
///
/// Чёрный фон — исключение из ночного индиго, как и у сканера QR
/// (DESIGN.md, «Indigo Not Black»): на цветном кадр камеры кажется
/// подкрашенным.
struct CameraScreen: View {
    /// Можно ли снимать видео: для аватара — нет.
    var allowsVideo = true
    let onShot: (CameraShot) -> Void
    let onClose: () -> Void

    @State private var camera = CameraModel()
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        VStack(spacing: 0) {
            topBar
            ZStack {
                switch camera.phase {
                case .ready:
                    viewfinder
                case .starting:
                    ProgressView().tint(.white)
                case .denied:
                    notice(L10n.t("Нет доступа к камере", "No camera access", "Nessun accesso alla fotocamera"),
                           L10n.t("Разрешите камеру для GasApp в настройках iPhone, чтобы снимать прямо в переписку.",
                                  "Allow the camera for GasApp in iPhone Settings to shoot straight into a chat.",
                                  "Consenti la fotocamera a GasApp nelle Impostazioni dell’iPhone per scattare direttamente nella chat."),
                           settings: true)
                case .unavailable:
                    notice(L10n.t("Камера недоступна", "Camera unavailable", "Fotocamera non disponibile"),
                           L10n.t("Возможно, её занимает другое приложение. Закройте его и попробуйте снова.",
                                  "Another app may be using it. Close that app and try again.",
                                  "Forse la sta usando un’altra app. Chiudila e riprova."),
                           settings: false)
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            bottomBar
        }
        .background(Color.black.ignoresSafeArea())
        .task { await camera.open(onShot: onShot) }
        .onDisappear { camera.close() }
        .alert(L10n.t("Без звука", "No sound", "Senza audio"), isPresented: $camera.soundDenied) {
            Button(L10n.t("Настройки", "Settings", "Impostazioni")) { Self.openSettings() }
            Button("OK", role: .cancel) {}
        } message: {
            Text(L10n.t("Микрофон для GasApp выключен в настройках iPhone. Видео запишется без звука.",
                        "The microphone is off for GasApp in iPhone Settings. The video will have no sound.",
                        "Il microfono è disattivato per GasApp nelle Impostazioni dell’iPhone. Il video sarà senza audio."))
        }
    }

    static func openSettings() {
        if let url = URL(string: UIApplication.openSettingsURLString) { UIApplication.shared.open(url) }
    }

    // MARK: - Кадр

    private var viewfinder: some View {
        CameraPreview(session: camera.engine.session,
                      onTap: { point, spot in camera.focus(at: point, shownAt: spot) },
                      onPinch: { factor, ended in camera.pinch(factor, ended: ended) })
            .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
            .overlay {
                if let spot = camera.focusSpot {
                    RoundedRectangle(cornerRadius: 6)
                        .stroke(GasAppColor.accent, lineWidth: 1.5)
                        .frame(width: 72, height: 72)
                        .position(spot)
                        .transition(.opacity)
                        .allowsHitTesting(false)
                }
            }
            .overlay(alignment: .bottom) {
                if camera.zooms.count > 1 { zoomPicker.padding(.bottom, 14) }
            }
            // Вспышка затвора: без звука и отдачи нажатие легко счесть
            // несработавшим.
            .overlay(Color.black.opacity(camera.blink ? 1 : 0).allowsHitTesting(false))
            .animation(.easeOut(duration: 0.15), value: camera.blink)
            .animation(.easeOut(duration: 0.2), value: camera.focusSpot == nil)
            .accessibilityLabel(L10n.t("Видоискатель", "Viewfinder", "Mirino"))
    }

    private var zoomPicker: some View {
        HStack(spacing: 4) {
            ForEach(camera.zooms, id: \.self) { zoom in
                let chosen = camera.nearestZoom == zoom
                Button { camera.setZoom(zoom) } label: {
                    Text(Self.zoomTitle(chosen ? camera.zoom : zoom) + (chosen ? "×" : ""))
                        .font(GasFont.text(13, .semibold)).monospacedDigit()
                        .foregroundStyle(chosen ? GasAppColor.accent : .white)
                        .frame(width: 38, height: 38)
                        .background(Circle().fill(.black.opacity(0.45)))
                        .frame(width: 44, height: 44)
                        .contentShape(Circle())
                }
                .accessibilityLabel(L10n.t("Увеличение", "Zoom", "Zoom") + " " + Self.zoomTitle(zoom))
            }
        }
    }

    private static func zoomTitle(_ zoom: Double) -> String {
        zoom.formatted(.number.precision(.fractionLength(0...1)))
    }

    // MARK: - Верх и низ

    private var topBar: some View {
        HStack {
            round("xmark", L10n.t("Закрыть", "Close", "Chiudi"), action: onClose)
                .opacity(camera.recording ? 0 : 1)
            Spacer()
            if camera.recording {
                HStack(spacing: 7) {
                    Circle().fill(GasAppColor.error).frame(width: 9, height: 9)
                    TimelineView(.periodic(from: camera.startedAt, by: 0.5)) { context in
                        Text(Self.clock(max(0, context.date.timeIntervalSince(camera.startedAt))))
                            .font(GasFont.text(16, .semibold)).monospacedDigit()
                            .foregroundStyle(.white)
                    }
                }
                .padding(.horizontal, 12).padding(.vertical, 6)
                .background(Capsule().fill(.white.opacity(0.14)))
                .accessibilityElement(children: .combine)
            }
            Spacer()
            round(camera.flash ? "bolt.fill" : "bolt.slash.fill",
                  camera.flash ? L10n.t("Вспышка включена", "Flash on", "Flash attivo")
                               : L10n.t("Вспышка выключена", "Flash off", "Flash disattivato"),
                  tint: camera.flash ? GasAppColor.accent : .white) { camera.flash.toggle() }
                .opacity(camera.hasFlash && !camera.recording ? 1 : 0)
                .disabled(!camera.hasFlash || camera.recording)
        }
        .padding(.horizontal, 10)
        .frame(height: 56)
    }

    private var bottomBar: some View {
        VStack(spacing: 14) {
            if allowsVideo {
                Picker("", selection: Binding(get: { camera.mode }, set: { camera.setMode($0) })) {
                    Text(L10n.t("Фото", "Photo", "Foto")).tag(CameraEngine.Mode.photo)
                    Text(L10n.t("Видео", "Video", "Video")).tag(CameraEngine.Mode.video)
                }
                .pickerStyle(.segmented)
                .frame(maxWidth: 220)
                .opacity(camera.recording ? 0 : 1)
                .disabled(camera.recording)
            }
            HStack {
                Color.clear.frame(width: 52, height: 52)
                Spacer()
                shutter
                Spacer()
                round("arrow.triangle.2.circlepath.camera.fill",
                      L10n.t("Другая камера", "Switch camera", "Cambia fotocamera"), size: 52) { camera.flip() }
                    .opacity(camera.recording ? 0 : 1)
                    .disabled(camera.recording || camera.phase != .ready)
            }
            .padding(.horizontal, 26)
        }
        .padding(.top, 14)
        .padding(.bottom, 10)
    }

    /// Спуск: белый — фото, красный — видео, а пока идёт запись —
    /// скруглённый квадрат «стоп».
    private var shutter: some View {
        Button { camera.shoot() } label: {
            ZStack {
                Circle().stroke(.white, lineWidth: 4).frame(width: 76, height: 76)
                RoundedRectangle(cornerRadius: camera.recording ? 8 : 31, style: .continuous)
                    .fill(camera.mode == .photo ? Color.white : GasAppColor.error)
                    .frame(width: camera.recording ? 30 : 62, height: camera.recording ? 30 : 62)
            }
            .contentShape(Circle())
            .animation(reduceMotion ? nil : .snappy(duration: 0.25), value: camera.recording)
            .animation(.easeOut(duration: 0.2), value: camera.mode == .photo)
        }
        .buttonStyle(PressScale())
        .disabled(camera.phase != .ready || camera.busy)
        .accessibilityLabel(
            camera.mode == .photo ? L10n.t("Снять фото", "Take photo", "Scatta foto")
                : camera.recording ? L10n.t("Остановить запись", "Stop recording", "Ferma registrazione")
                : L10n.t("Начать запись", "Start recording", "Avvia registrazione"))
    }

    private func round(_ icon: String, _ label: String, size: CGFloat = 44, tint: Color = .white,
                       action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Image(systemName: icon)
                .font(.system(size: size * 0.4, weight: .semibold))
                .foregroundStyle(tint)
                .frame(width: size, height: size)
                .background(Circle().fill(.white.opacity(0.14)))
                .contentShape(Circle())
        }
        .buttonStyle(PressScale())
        .accessibilityLabel(label)
    }

    private func notice(_ title: String, _ text: String, settings: Bool) -> some View {
        VStack(spacing: 12) {
            Text(title).font(GasFont.headlineSmall).foregroundStyle(GasAppColor.textPrimary)
            Text(text).font(GasFont.callout).foregroundStyle(GasAppColor.textSecondary)
                .multilineTextAlignment(.center)
            if settings {
                GoldButton(title: L10n.t("Открыть настройки", "Open Settings", "Apri Impostazioni")) { Self.openSettings() }
                    .padding(.top, 8)
            }
        }
        .padding(.horizontal, 32)
    }

    static func clock(_ seconds: TimeInterval) -> String {
        String(format: "%d:%02d", Int(seconds) / 60, Int(seconds) % 60)
    }
}

/// Состояние экрана съёмки.
@MainActor
@Observable
final class CameraModel {
    enum Phase { case starting, ready, denied, unavailable }

    private(set) var phase: Phase = .starting
    private(set) var mode: CameraEngine.Mode = .photo
    private(set) var hasFlash = false
    var flash = false
    private(set) var zooms: [Double] = []
    private(set) var zoom: Double = 1
    private(set) var recording = false
    private(set) var startedAt = Date()
    /// Нажали на спуск, ответа ещё нет: второе нажатие не нужно.
    private(set) var busy = false
    private(set) var blink = false
    private(set) var focusSpot: CGPoint?
    var soundDenied = false

    @ObservationIgnored private var onShot: (CameraShot) -> Void = { _ in }
    @ObservationIgnored private var pinchStart: Double?
    @ObservationIgnored private var focusTask: Task<Void, Never>?
    @ObservationIgnored private var closed = false
    @ObservationIgnored private(set) lazy var engine = CameraEngine { [weak self] in self?.handle($0) }

    /// Кнопка кратности, к которой ближе нынешняя.
    var nearestZoom: Double? { zooms.last { $0 <= zoom + 0.01 } ?? zooms.first }

    func open(onShot: @escaping (CameraShot) -> Void) async {
        self.onShot = onShot
        guard await AVCaptureDevice.requestAccess(for: .video) else {
            phase = .denied
            return
        }
        guard !closed else { return }
        engine.start(mode: mode, front: false)
    }

    func close() {
        closed = true
        engine.stop()
    }

    func setMode(_ next: CameraEngine.Mode) {
        guard next != mode, !recording else { return }
        mode = next
        flash = false
        guard next == .video else {
            engine.setMode(next)
            return
        }
        Task {
            // Микрофон — только сейчас: кто снимает одни фото, вопроса о нём
            // не увидит.
            let allowed = await AVCaptureDevice.requestAccess(for: .audio)
            soundDenied = !allowed
            if mode == .video { engine.setMode(.video) }
        }
    }

    func flip() {
        flash = false
        engine.flip()
    }

    func setZoom(_ value: Double) {
        zoom = value
        engine.setZoom(value)
        UISelectionFeedbackGenerator().selectionChanged()
    }

    func pinch(_ factor: CGFloat, ended: Bool) {
        let from = pinchStart ?? zoom
        pinchStart = ended ? nil : from
        zoom = min(max(from * Double(factor), zooms.first ?? 1), 8)
        engine.setZoom(zoom)
    }

    func focus(at point: CGPoint, shownAt spot: CGPoint) {
        engine.focus(at: point)
        focusSpot = spot
        focusTask?.cancel()
        focusTask = Task {
            try? await Task.sleep(for: .seconds(1))
            if !Task.isCancelled { focusSpot = nil }
        }
    }

    func shoot() {
        guard phase == .ready, !busy else { return }
        UIImpactFeedbackGenerator(style: .medium).impactOccurred()
        switch mode {
        case .photo:
            busy = true
            blink = true
            Task {
                try? await Task.sleep(for: .milliseconds(90))
                blink = false
            }
            engine.takePhoto(flash: flash)
        case .video:
            busy = true
            if recording { engine.stopRecording() } else { engine.startRecording(torch: flash) }
        }
    }

    private func handle(_ event: CameraEngine.Event) {
        switch event {
        case let .ready(flash, zooms):
            hasFlash = flash
            self.zooms = zooms
            zoom = 1
            phase = .ready
        case .unavailable:
            phase = .unavailable
        case let .photo(data):
            busy = false
            if !closed { onShot(.photo(data)) }
        case .recording:
            busy = false
            startedAt = Date()
            recording = true
            // Посреди записи телефон не должен погаснуть.
            UIApplication.shared.isIdleTimerDisabled = true
        case let .video(url):
            finished()
            // Экран закрыли, не дождавшись, — запись никому не нужна.
            if closed { MediaFiles.remove(url) } else { onShot(.video(url)) }
        case .failed:
            finished()
        }
    }

    private func finished() {
        busy = false
        recording = false
        UIApplication.shared.isIdleTimerDisabled = false
    }
}

/// Живая картинка с камеры.
struct CameraPreview: UIViewRepresentable {
    let session: AVCaptureSession
    /// Точка для камеры и точка на экране.
    let onTap: (CGPoint, CGPoint) -> Void
    let onPinch: (CGFloat, Bool) -> Void

    final class PreviewView: UIView {
        override class var layerClass: AnyClass { AVCaptureVideoPreviewLayer.self }
        var preview: AVCaptureVideoPreviewLayer? { layer as? AVCaptureVideoPreviewLayer }
    }

    func makeCoordinator() -> Coordinator { Coordinator(self) }

    func makeUIView(context: Context) -> PreviewView {
        let view = PreviewView()
        view.backgroundColor = .black
        view.preview?.session = session
        view.preview?.videoGravity = .resizeAspectFill
        view.addGestureRecognizer(UITapGestureRecognizer(target: context.coordinator,
                                                         action: #selector(Coordinator.tap(_:))))
        view.addGestureRecognizer(UIPinchGestureRecognizer(target: context.coordinator,
                                                           action: #selector(Coordinator.pinch(_:))))
        return view
    }

    func updateUIView(_ view: PreviewView, context: Context) { context.coordinator.owner = self }

    static func dismantleUIView(_ view: PreviewView, coordinator: Coordinator) {
        view.preview?.session = nil
    }

    @MainActor
    final class Coordinator: NSObject {
        var owner: CameraPreview

        init(_ owner: CameraPreview) { self.owner = owner }

        @objc func tap(_ gesture: UITapGestureRecognizer) {
            guard let view = gesture.view as? PreviewView, let layer = view.preview else { return }
            let spot = gesture.location(in: view)
            owner.onTap(layer.captureDevicePointConverted(fromLayerPoint: spot), spot)
        }

        @objc func pinch(_ gesture: UIPinchGestureRecognizer) {
            switch gesture.state {
            case .changed: owner.onPinch(gesture.scale, false)
            case .ended, .cancelled, .failed: owner.onPinch(gesture.scale, true)
            default: break
            }
        }
    }
}

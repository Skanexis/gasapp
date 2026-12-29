// SPDX-License-Identifier: Apache-2.0

@preconcurrency import AVFoundation
import UIKit

/// Камера: фото и видео для переписки и аватара.
///
/// # Почему своя, а не системный экран
///
/// Системный (`UIImagePickerController`) после съёмки показывает свой
/// вопрос «использовать?», а за ним сразу наш экран перед отправкой — два
/// подтверждения подряд.
///
/// 🔐 Снятое не попадает в галерею телефона: фото остаётся в памяти, видео —
/// во временном файле, который стирается после отправки (`MediaFiles`).
/// Микрофон включается, только когда выбрано видео: при съёмке фото
/// оранжевой точки нет.
///
/// Настройка сеанса занимает доли секунды и блокирует поток, поэтому вся она
/// — на своей очереди; наружу — события в главном потоке.
final class CameraEngine: NSObject, @unchecked Sendable {
    enum Mode: Sendable { case photo, video }

    enum Event: Sendable {
        /// Сеанс идёт: есть ли вспышка и доступные кратности.
        case ready(flash: Bool, zooms: [Double])
        /// Камеры нет (симулятор) или она занята.
        case unavailable
        case photo(Data)
        case recording
        case video(URL)
        case failed
    }

    let session = AVCaptureSession()
    /// Самая длинная запись: дальше файл не поместится во вложение ни в
    /// каком качестве.
    static let maxSeconds: Double = 600

    private let queue = DispatchQueue(label: "eu.gasapp.camera", qos: .userInitiated)
    private let photoOutput = AVCapturePhotoOutput()
    private let movieOutput = AVCaptureMovieFileOutput()
    private let onEvent: @MainActor @Sendable (Event) -> Void

    // Ниже — только на `queue`.
    private var videoInput: AVCaptureDeviceInput?
    private var soundInput: AVCaptureDeviceInput?
    private var rotation: AVCaptureDevice.RotationCoordinator?
    private var mode: Mode = .photo
    private var front = false
    /// Кратность камеры, при которой картинка — «1×»: у телефонов со
    /// сверхширокой единица — это она, 0,5×.
    private var wideFactor: Double = 1

    init(onEvent: @escaping @MainActor @Sendable (Event) -> Void) {
        self.onEvent = onEvent
        super.init()
    }

    private func send(_ event: Event) {
        let onEvent = onEvent
        Task { @MainActor in onEvent(event) }
    }

    // MARK: - Сеанс

    func start(mode: Mode, front: Bool) {
        queue.async { [self] in
            self.mode = mode
            self.front = front
            configure()
            if videoInput != nil, !session.isRunning { session.startRunning() }
        }
    }

    func stop() {
        queue.async { [self] in
            if movieOutput.isRecording { movieOutput.stopRecording() }
            if session.isRunning { session.stopRunning() }
        }
    }

    func setMode(_ next: Mode) {
        queue.async { [self] in
            guard next != mode, !movieOutput.isRecording else { return }
            mode = next
            configure()
        }
    }

    func flip() {
        queue.async { [self] in
            guard !movieOutput.isRecording else { return }
            front.toggle()
            configure()
        }
    }

    private func configure() {
        session.beginConfiguration()
        let device = assemble()
        session.commitConfiguration()
        guard let device else {
            send(.unavailable)
            return
        }

        // «1×» и кратности на выбор. Уже после сборки: смена качества
        // возвращает камеру на её собственную единицу — сверхширокую.
        let switches = device.virtualDeviceSwitchOverVideoZoomFactors.map(\.doubleValue)
        let hasUltraWide = device.constituentDevices.contains { $0.deviceType == .builtInUltraWideCamera }
        wideFactor = hasUltraWide ? switches.first ?? 1 : 1
        setZoomLocked(1)
        let most = Double(device.maxAvailableVideoZoomFactor) / wideFactor
        let zooms = ((hasUltraWide ? [0.5] : []) + [1, 2]).filter { $0 <= most }
        send(.ready(flash: mode == .photo ? device.hasFlash : device.hasTorch, zooms: zooms))
    }

    /// Собрать сеанс: камера, звук и выход под режим. `nil` — камеры нет.
    private func assemble() -> AVCaptureDevice? {
        guard let device = Self.device(front: front), let input = try? AVCaptureDeviceInput(device: device) else {
            return nil
        }
        if videoInput?.device != device {
            let previous = videoInput
            if let previous { session.removeInput(previous) }
            // Прежний предел качества камера спереди может не уметь.
            session.sessionPreset = .high
            guard session.canAddInput(input) else {
                if let previous, session.canAddInput(previous) { session.addInput(previous) }
                return nil
            }
            session.addInput(input)
            videoInput = input
            rotation = AVCaptureDevice.RotationCoordinator(device: device, previewLayer: nil)
        }

        // Микрофон — только для видео.
        if mode == .video {
            if soundInput == nil, AVCaptureDevice.authorizationStatus(for: .audio) == .authorized,
               let microphone = AVCaptureDevice.default(for: .audio),
               let sound = try? AVCaptureDeviceInput(device: microphone), session.canAddInput(sound) {
                session.addInput(sound)
                soundInput = sound
            }
        } else if let sound = soundInput {
            session.removeInput(sound)
            soundInput = nil
        }

        // Выход — один, под режим: вместе они держат кадр фото в качестве
        // видео.
        if mode == .photo {
            if session.outputs.contains(movieOutput) { session.removeOutput(movieOutput) }
            session.sessionPreset = session.canSetSessionPreset(.photo) ? .photo : .high
            if !session.outputs.contains(photoOutput), session.canAddOutput(photoOutput) {
                session.addOutput(photoOutput)
            }
        } else {
            if session.outputs.contains(photoOutput) { session.removeOutput(photoOutput) }
            session.sessionPreset = session.canSetSessionPreset(.hd1920x1080) ? .hd1920x1080 : .high
            if !session.outputs.contains(movieOutput), session.canAddOutput(movieOutput) {
                session.addOutput(movieOutput)
                movieOutput.maxRecordedDuration = CMTime(seconds: Self.maxSeconds, preferredTimescale: 600)
                movieOutput.connection(with: .video)?.preferredVideoStabilizationMode = .auto
            }
        }
        return device
    }

    private static func device(front: Bool) -> AVCaptureDevice? {
        if front {
            return AVCaptureDevice.default(.builtInTrueDepthCamera, for: .video, position: .front)
                ?? AVCaptureDevice.default(.builtInWideAngleCamera, for: .video, position: .front)
        }
        let kinds: [AVCaptureDevice.DeviceType] = [.builtInTripleCamera, .builtInDualWideCamera,
                                                   .builtInDualCamera, .builtInWideAngleCamera]
        return kinds.lazy.compactMap { AVCaptureDevice.default($0, for: .video, position: .back) }.first
    }

    // MARK: - Увеличение и фокус

    /// Кратность, как её видит человек: 1 — обычная камера.
    func setZoom(_ zoom: Double) {
        queue.async { [self] in setZoomLocked(zoom) }
    }

    private func setZoomLocked(_ zoom: Double) {
        guard let device = videoInput?.device, (try? device.lockForConfiguration()) != nil else { return }
        let least = Double(device.minAvailableVideoZoomFactor)
        // Дальше восьми — только увеличенные пиксели.
        let most = min(Double(device.maxAvailableVideoZoomFactor), wideFactor * 8)
        device.videoZoomFactor = CGFloat(min(max(zoom * wideFactor, least), max(most, least)))
        device.unlockForConfiguration()
    }

    /// `point` — в долях кадра камеры (`captureDevicePointConverted`).
    func focus(at point: CGPoint) {
        queue.async { [self] in
            guard let device = videoInput?.device, (try? device.lockForConfiguration()) != nil else { return }
            defer { device.unlockForConfiguration() }
            if device.isFocusPointOfInterestSupported, device.isFocusModeSupported(.continuousAutoFocus) {
                device.focusPointOfInterest = point
                device.focusMode = .continuousAutoFocus
            }
            if device.isExposurePointOfInterestSupported, device.isExposureModeSupported(.continuousAutoExposure) {
                device.exposurePointOfInterest = point
                device.exposureMode = .continuousAutoExposure
            }
        }
    }

    // MARK: - Съёмка

    func takePhoto(flash: Bool) {
        queue.async { [self] in
            guard session.isRunning, let connection = photoOutput.connection(with: .video), connection.isActive else {
                send(.failed)
                return
            }
            straighten(connection)
            let settings = AVCapturePhotoSettings()
            if photoOutput.supportedFlashModes.contains(.on) { settings.flashMode = flash ? .on : .off }
            photoOutput.capturePhoto(with: settings, delegate: self)
        }
    }

    func startRecording(torch: Bool) {
        queue.async { [self] in
            guard session.isRunning, !movieOutput.isRecording,
                  let connection = movieOutput.connection(with: .video), connection.isActive,
                  let url = try? MediaFiles.newURL("mov") else {
                send(.failed)
                return
            }
            straighten(connection)
            setTorch(torch)
            movieOutput.startRecording(to: url, recordingDelegate: self)
        }
    }

    func stopRecording() {
        queue.async { [self] in
            if movieOutput.isRecording { movieOutput.stopRecording() }
        }
    }

    /// Телефон держат набок — снимок всё равно стоит прямо, хотя сам экран
    /// приложения не поворачивается.
    private func straighten(_ connection: AVCaptureConnection) {
        guard let angle = rotation?.videoRotationAngleForHorizonLevelCapture,
              connection.isVideoRotationAngleSupported(angle) else { return }
        connection.videoRotationAngle = angle
    }

    private func setTorch(_ on: Bool) {
        guard let device = videoInput?.device, device.hasTorch, device.isTorchAvailable,
              (try? device.lockForConfiguration()) != nil else { return }
        device.torchMode = on ? .on : .off
        device.unlockForConfiguration()
    }
}

extension CameraEngine: AVCapturePhotoCaptureDelegate {
    func photoOutput(_ output: AVCapturePhotoOutput, didFinishProcessingPhoto photo: AVCapturePhoto, error: Error?) {
        guard error == nil, let data = photo.fileDataRepresentation() else {
            send(.failed)
            return
        }
        send(.photo(data))
    }
}

extension CameraEngine: AVCaptureFileOutputRecordingDelegate {
    func fileOutput(_ output: AVCaptureFileOutput, didStartRecordingTo fileURL: URL,
                    from connections: [AVCaptureConnection]) {
        send(.recording)
    }

    func fileOutput(_ output: AVCaptureFileOutput, didFinishRecordingTo outputFileURL: URL,
                    from connections: [AVCaptureConnection], error: Error?) {
        queue.async { [self] in setTorch(false) }
        // Предел длины и звонок тоже приходят «ошибкой», но записанное до
        // них целое — об этом говорит сам AVFoundation.
        let finished = (error as NSError?)?.userInfo[AVErrorRecordingSuccessfullyFinishedKey] as? Bool
        guard error == nil || finished == true else {
            MediaFiles.remove(outputFileURL)
            send(.failed)
            return
        }
        MediaFiles.protect(outputFileURL)
        send(.video(outputFileURL))
    }
}

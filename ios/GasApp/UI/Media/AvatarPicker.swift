// SPDX-License-Identifier: Apache-2.0

import PhotosUI
import SwiftUI
import UIKit

/// Откуда берут аватар.
enum AvatarSource: Identifiable {
    case library, camera
    var id: Self { self }
}

extension View {
    /// Выбор аватара: галерея или камера, затем кадрирование в круге.
    ///
    /// Один путь для своего фото и для аватаров каналов: прежде каждый
    /// экран молча вырезал середину снимка, и лицо сбоку оказывалось за
    /// краем.
    ///
    /// `side` и `limit` — размер готового квадрата и предел в байтах.
    func avatarPicker(_ source: Binding<AvatarSource?>, side: CGFloat, limit: Int,
                      onFailure: @escaping () -> Void, onReady: @escaping (Data) -> Void) -> some View {
        modifier(AvatarPicker(source: source, side: side, limit: limit, onFailure: onFailure, onReady: onReady))
    }
}

/// Что на обложке: камера, а когда снимок есть — его кадр.
///
/// 🔴 2026-12-29: после выбора фото из галереи открывался чёрный экран
/// без единой кнопки, и помогал только перезапуск. Снимок лежал в
/// `@State` модификатора, а читало его только содержимое обложки: такое
/// чтение SwiftUI за зависимость не считает, модификатор не
/// пересчитывался, и обложка открывалась с прежним «снимка нет» — один
/// чёрный фон. Теперь обложка получает сам объект и следит за ним сама,
/// а без снимка на ней камера со своим «закрыть»: пустой она не бывает.
@MainActor
@Observable
private final class AvatarSession: Identifiable {
    struct Shot {
        let data: Data
        let image: UIImage
    }

    var shot: Shot?

    init(shot: Shot? = nil) { self.shot = shot }
}

private struct AvatarPicker: ViewModifier {
    @Binding var source: AvatarSource?
    let side: CGFloat
    let limit: Int
    let onFailure: () -> Void
    let onReady: (Data) -> Void

    @State private var item: PhotosPickerItem?
    /// Открытая обложка; `nil` — закрыта.
    @State private var session: AvatarSession?

    func body(content: Content) -> some View {
        content
            .photosPicker(isPresented: Binding(get: { source == .library },
                                               set: { if !$0, source == .library { source = nil } }),
                          selection: $item, matching: .images)
            .onChange(of: item) { _, picked in
                guard let picked else { return }
                item = nil
                Task { await load(picked) }
            }
            .onChange(of: source) { _, chosen in
                guard chosen == .camera else { return }
                source = nil
                session = AvatarSession()
            }
            // Камера и кадр — в одной обложке: между двумя экран на миг
            // показывал бы то, что под ними.
            .fullScreenCover(item: $session) { opened in
                AvatarCover(session: opened,
                            onShot: { data in Task { await shoot(data, into: opened) } },
                            onCancel: { session = nil },
                            onDone: { data, crop in finish(data, crop) })
                    .screenshotProtected()
            }
    }

    /// Выбрали в галерее.
    private func load(_ picked: PhotosPickerItem) async {
        // Галерея ещё уезжает с экрана: обложка поверх неё не показалась бы.
        async let settled: Void? = try? await Task.sleep(for: .milliseconds(450))
        let data = try? await picked.loadTransferable(type: Data.self)
        _ = await settled
        guard let data, let shot = await decode(data) else {
            onFailure()
            return
        }
        session = AvatarSession(shot: shot)
    }

    /// Сняли камерой: кадр встаёт на её место в той же обложке.
    private func shoot(_ data: Data, into opened: AvatarSession) async {
        let shot = await decode(data)
        // Пока снимок готовился, камеру закрыли — он уже не нужен.
        guard session === opened else { return }
        guard let shot else {
            session = nil
            onFailure()
            return
        }
        withAnimation(.easeOut(duration: 0.2)) { opened.shot = shot }
    }

    private func decode(_ data: Data) async -> AvatarSession.Shot? {
        guard let image = (try? await Background.run { PhotoRenderer.editingCopy(data) }) ?? nil else { return nil }
        return AvatarSession.Shot(data: data, image: image)
    }

    private func finish(_ data: Data, _ crop: CropState) {
        session = nil
        let (side, limit) = (side, limit)
        Task {
            let ready = (try? await Background.run {
                PhotoRenderer.avatar(data, crop: crop, side: side, limit: limit)
            }) ?? nil
            if let ready { onReady(ready) } else { onFailure() }
        }
    }
}

/// Содержимое обложки — отдельным видом: снимок читает его собственное
/// тело, и смена камеры на кадр видна сразу.
private struct AvatarCover: View {
    let session: AvatarSession
    let onShot: (Data) -> Void
    let onCancel: () -> Void
    let onDone: (Data, CropState) -> Void

    var body: some View {
        ZStack {
            Color.black.ignoresSafeArea()
            if let shot = session.shot {
                CropEditor(image: shot.image, style: .circle, onCancel: onCancel) { crop in
                    onDone(shot.data, crop)
                }
                .transition(.opacity)
            } else {
                CameraScreen(allowsVideo: false, onShot: { shot in
                    if case let .photo(data) = shot { onShot(data) }
                }, onClose: onCancel)
            }
        }
        .preferredColorScheme(.dark)
    }
}

/// Кружок аватара, по нажатию — «Галерея» или «Камера».
struct AvatarSourceMenu<Content: View>: View {
    @Binding var source: AvatarSource?
    @ViewBuilder let content: Content

    var body: some View {
        Menu {
            Button { source = .library } label: {
                Label(L10n.t("Выбрать фото", "Choose photo", "Scegli foto"), systemImage: "photo.on.rectangle.angled")
            }
            Button { source = .camera } label: {
                Label(L10n.t("Снять фото", "Take photo", "Scatta foto"), systemImage: "camera")
            }
        } label: { content }
    }
}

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

private struct AvatarPicker: ViewModifier {
    @Binding var source: AvatarSource?
    let side: CGFloat
    let limit: Int
    let onFailure: () -> Void
    let onReady: (Data) -> Void

    private struct Draft {
        let data: Data
        let image: UIImage
    }

    @State private var item: PhotosPickerItem?
    @State private var draft: Draft?
    /// Обложка с камерой или кадром. Снимок забывается, когда она уже
    /// уехала: раньше — и под конец мелькала бы камера.
    @State private var shown = false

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
                if chosen == .camera { shown = true }
            }
            // Камера и кадр — в одной обложке: между двумя экран на миг
            // показывал бы то, что под ними.
            .fullScreenCover(isPresented: $shown, onDismiss: {
                source = nil
                draft = nil
            }) {
                ZStack {
                    Color.black.ignoresSafeArea()
                    if let draft {
                        CropEditor(image: draft.image, style: .circle, onCancel: { shown = false }) { crop in
                            finish(draft.data, crop)
                        }
                        .transition(.opacity)
                    } else if source == .camera {
                        CameraScreen(allowsVideo: false, onShot: { shot in
                            if case let .photo(data) = shot { Task { await open(data) } }
                        }, onClose: { shown = false })
                    }
                }
                .preferredColorScheme(.dark)
                .screenshotProtected()
            }
    }

    private func load(_ picked: PhotosPickerItem) async {
        // Галерея ещё уезжает с экрана: обложка поверх неё не показалась бы.
        async let settled: Void? = try? await Task.sleep(for: .milliseconds(450))
        let data = try? await picked.loadTransferable(type: Data.self)
        _ = await settled
        guard let data else {
            onFailure()
            return
        }
        await open(data)
    }

    private func open(_ data: Data) async {
        guard let image = (try? await Background.run { PhotoRenderer.editingCopy(data) }) ?? nil else {
            shown = false
            onFailure()
            return
        }
        withAnimation(.easeOut(duration: 0.2)) { draft = Draft(data: data, image: image) }
        shown = true
    }

    private func finish(_ data: Data, _ crop: CropState) {
        shown = false
        let (side, limit) = (side, limit)
        Task {
            let ready = (try? await Background.run {
                PhotoRenderer.avatar(data, crop: crop, side: side, limit: limit)
            }) ?? nil
            if let ready { onReady(ready) } else { onFailure() }
        }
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

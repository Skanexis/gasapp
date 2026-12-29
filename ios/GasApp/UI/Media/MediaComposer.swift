// SPDX-License-Identifier: Apache-2.0

import PhotosUI
import SwiftUI
import UIKit

/// Что прикладывают к сообщению.
enum AttachFlow: Identifiable {
    case camera
    case media([MediaDraft])
    case location

    var id: String {
        switch self {
        case .camera: "camera"
        case .media: "media"
        case .location: "location"
        }
    }

    var drafts: [MediaDraft] {
        if case let .media(drafts) = self { return drafts }
        return []
    }
}

/// Куда готовят фото и видео.
enum MediaPurpose: Equatable {
    /// В переписку: фото и видео, у каждого своя подпись.
    case chat
    /// В запись канала: только фото и без подписей — текст пишут в самой
    /// записи. `limit` — сколько ещё помещается.
    case post(limit: Int)

    var limit: Int {
        if case let .post(limit) = self { return limit }
        return MediaComposer.limit
    }

    var filter: PHPickerFilter {
        self == .chat ? .any(of: [.images, .videos]) : .images
    }
}

/// Камера и экран перед отправкой — одной обложкой: снял — сразу правишь,
/// закрыл правку — снова камера.
struct MediaFlowScreen: View {
    let purpose: MediaPurpose
    /// С камеры или из галереи.
    let fromCamera: Bool
    let videoQuality: VideoQuality
    let onSend: ([PendingUpload]) -> Void
    let onQuality: (VideoQuality) -> Void
    let onClose: () -> Void

    @State private var drafts: [MediaDraft]

    init(drafts: [MediaDraft], purpose: MediaPurpose = .chat, videoQuality: VideoQuality = .p720,
         onSend: @escaping ([PendingUpload]) -> Void, onQuality: @escaping (VideoQuality) -> Void = { _ in },
         onClose: @escaping () -> Void) {
        fromCamera = drafts.isEmpty
        self.purpose = purpose
        self.videoQuality = videoQuality
        self.onSend = onSend
        self.onQuality = onQuality
        self.onClose = onClose
        _drafts = State(initialValue: drafts)
    }

    var body: some View {
        ZStack {
            Color.black.ignoresSafeArea()
            if drafts.isEmpty {
                if fromCamera {
                    CameraScreen(allowsVideo: purpose == .chat, onShot: { shot in
                        withAnimation(.easeOut(duration: 0.2)) { drafts = [MediaDraft(shot, quality: videoQuality)] }
                    }, onClose: onClose)
                    .transition(.opacity)
                }
            } else {
                MediaComposer(drafts: $drafts, purpose: purpose, videoQuality: videoQuality, onSend: onSend,
                              onQuality: onQuality) {
                    withAnimation(.easeOut(duration: 0.2)) {
                        drafts.forEach { $0.discard() }
                        drafts = []
                    }
                    if !fromCamera { onClose() }
                }
                .transition(.opacity)
            }
        }
        .preferredColorScheme(.dark)
    }
}

/// Экран перед отправкой: посмотреть, поправить, подписать, выбрать
/// качество. До десяти фото и видео вместе.
struct MediaComposer: View {
    @Binding var drafts: [MediaDraft]
    let purpose: MediaPurpose
    let videoQuality: VideoQuality
    let onSend: ([PendingUpload]) -> Void
    /// Выбрали качество видео — запомнить на следующий раз.
    let onQuality: (VideoQuality) -> Void
    let onClose: () -> Void

    /// Больше десяти за раз не выбрать — как в Telegram.
    static let limit = 10

    private enum Editing {
        case crop(MediaDraft, UIImage)
        case markup(MediaDraft, UIImage)
    }

    @State private var selected: UUID?
    @State private var editing: Editing?
    @State private var photoQuality: PhotoQuality = .standard
    @State private var stage = VideoStageModel()
    @State private var more: [PhotosPickerItem] = []
    @State private var confirmClose = false
    @State private var sending = false
    @FocusState private var writing: Bool

    private var current: MediaDraft? { drafts.first { $0.id == selected } ?? drafts.first }
    private var number: Int { (drafts.firstIndex { $0.id == current?.id } ?? 0) + 1 }
    private var canSend: Bool {
        !sending && !drafts.contains { $0.state == .loading } && drafts.contains { $0.state == .ready }
            && !drafts.contains { tooLong($0) }
    }

    var body: some View {
        ZStack {
            VStack(spacing: 0) {
                topBar
                pages
                if let current, !writing {
                    if current.isVideo { videoPanel(current) }
                    if drafts.count > 1 { thumbnails }
                    tools(current)
                }
                if purpose == .chat { captionBar } else { doneBar }
            }
            .background(GasAppColor.bgBase.ignoresSafeArea())
            .animation(.easeOut(duration: 0.2), value: writing)
            if let editing {
                editor(editing).transition(.opacity).zIndex(1)
            }
        }
        .onChange(of: more) { _, picked in
            guard !picked.isEmpty else { return }
            let added = picked.prefix(purpose.limit - drafts.count).map { MediaDraft($0, quality: videoQuality) }
            drafts.append(contentsOf: added)
            selected = added.first?.id ?? selected
            more = []
        }
        .task(id: stageKey) { await syncStage() }
        .onDisappear { stage.close() }
        .confirmationDialog(L10n.t("Закрыть без отправки?", "Close without sending?", "Chiudere senza inviare?"),
                            isPresented: $confirmClose, titleVisibility: .visible) {
            Button(L10n.t("Закрыть", "Close", "Chiudi"), role: .destructive, action: onClose)
        } message: {
            Text(L10n.t("Правки и подписи пропадут.", "Edits and captions will be lost.",
                        "Le modifiche e le didascalie andranno perse."))
        }
    }

    // MARK: - Проигрыватель

    /// Что играть: другое видео — другой ключ; фото — ничего.
    private var stageKey: String {
        guard let current, let movie = current.movie else { return "" }
        return movie.lastPathComponent
    }

    private func syncStage() async {
        guard let current, let movie = current.movie, let facts = current.facts, let edits = current.videoEdits else {
            stage.close()
            return
        }
        stage.close()
        await stage.open(movie, facts: facts, edits: edits)
    }

    private func change(_ draft: MediaDraft, _ update: (inout VideoEdits) -> Void) {
        draft.update(update)
        if let edits = draft.videoEdits { stage.update(edits) }
    }

    // MARK: - Верх и страницы

    private var topBar: some View {
        HStack {
            icon("xmark", L10n.t("Закрыть", "Close", "Chiudi")) {
                if drafts.contains(where: \.isEdited) { confirmClose = true } else { onClose() }
            }
            Spacer()
            if drafts.count > 1 {
                Text(L10n.t("\(number) из \(drafts.count)", "\(number) of \(drafts.count)", "\(number) di \(drafts.count)"))
                    .font(GasFont.text(15, .semibold)).monospacedDigit()
                    .foregroundStyle(GasAppColor.textSecondary)
            }
            Spacer()
            icon("trash", L10n.t("Убрать", "Remove", "Rimuovi"), action: removeCurrent)
                .opacity(drafts.count > 1 ? 1 : 0)
                .disabled(drafts.count < 2)
        }
        .padding(.horizontal, 6)
        .frame(height: 50)
    }

    private func icon(_ name: String, _ label: String, action: @escaping () -> Void) -> some View {
        Button(action: action) { EditorIcon(name: name) }
            .buttonStyle(PressScale())
            .accessibilityLabel(label)
    }

    private var pages: some View {
        TabView(selection: Binding(get: { current?.id }, set: { selected = $0 })) {
            ForEach(drafts) { draft in
                page(draft).tag(Optional(draft.id))
            }
        }
        .tabViewStyle(.page(indexDisplayMode: .never))
        .onTapGesture { writing = false }
    }

    @ViewBuilder
    private func page(_ draft: MediaDraft) -> some View {
        switch draft.state {
        case .loading:
            ProgressView().tint(GasAppColor.accent)
        case .failed:
            Label(L10n.t("Не открылось", "Could not open", "Impossibile aprire"), systemImage: "exclamationmark.triangle")
                .font(GasFont.callout).foregroundStyle(GasAppColor.warn)
        case .ready:
            ZStack {
                if draft.isVideo, draft.id == current?.id {
                    PlayerSurface(player: stage.player)
                        .contentShape(Rectangle())
                        .onTapGesture { stage.toggle() }
                    if !stage.playing {
                        Image(systemName: "play.fill")
                            .font(.system(size: 24, weight: .bold)).foregroundStyle(.white)
                            .frame(width: 64, height: 64)
                            .background(Circle().fill(.black.opacity(0.5)))
                            .allowsHitTesting(false)
                    }
                } else if let shown = draft.shown {
                    Image(uiImage: shown).resizable().scaledToFit()
                }
            }
            .padding(.horizontal, 4)
            .accessibilityElement()
            .accessibilityLabel(draft.isVideo ? L10n.t("Видео", "Video", "Video") : L10n.t("Фото", "Photo", "Foto"))
            .accessibilityAddTraits(draft.isVideo ? .isButton : .isImage)
        }
    }

    private var thumbnails: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 6) {
                ForEach(drafts) { draft in
                    Button { withAnimation(.snappy(duration: 0.25)) { selected = draft.id } } label: {
                        ZStack {
                            GasAppColor.bgCard
                            if let shown = draft.shown {
                                Image(uiImage: shown).resizable().scaledToFill()
                            } else if draft.state == .loading {
                                ProgressView().controlSize(.small)
                            }
                        }
                        .frame(width: 46, height: 46)
                        .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
                        .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous)
                            .strokeBorder(draft.id == current?.id ? GasAppColor.accent : .clear, lineWidth: 2.5))
                    }
                    .buttonStyle(PressScale())
                }
            }
            .padding(.horizontal, 14)
        }
        .frame(height: 54)
        .accessibilityHidden(true)
    }

    private func removeCurrent() {
        guard let current, drafts.count > 1, let index = drafts.firstIndex(where: { $0.id == current.id }) else { return }
        withAnimation(.snappy(duration: 0.25)) {
            drafts.remove(at: index)
            selected = drafts[min(index, drafts.count - 1)].id
        }
        current.discard()
    }

    // MARK: - Видео

    @ViewBuilder
    private func videoPanel(_ draft: MediaDraft) -> some View {
        if let movie = draft.movie, let facts = draft.facts, let edits = draft.videoEdits {
            let plan = VideoPlan(facts: facts, edits: edits)
            VStack(spacing: 6) {
                VideoTrimmer(url: movie, duration: facts.duration,
                             start: Binding(get: { edits.start }, set: { value in change(draft) { $0.start = value } }),
                             end: Binding(get: { edits.end }, set: { value in change(draft) { $0.end = value } }),
                             position: stage.position) { at in
                    stage.pause()
                    stage.seek(to: at)
                }
                Text(plan.fits ? Self.summary(plan) : Self.excess(plan))
                    .font(GasFont.text(13, plan.fits ? .regular : .semibold)).monospacedDigit()
                    .foregroundStyle(plan.fits ? GasAppColor.textTertiary : GasAppColor.warn)
                    .multilineTextAlignment(.center)
            }
            .padding(.horizontal, 14)
            .padding(.top, 8)
            .padding(.bottom, 4)
        }
    }

    private static func summary(_ plan: VideoPlan) -> String {
        "\(CameraScreen.clock(plan.duration)) · \(Int(plan.size.width))×\(Int(plan.size.height)) · ≈ \(formatBytes(plan.estimatedBytes))"
    }

    private static func excess(_ plan: VideoPlan) -> String {
        let fits = CameraScreen.clock(plan.longestDuration)
        return L10n.t("Больше 100 МБ. Укоротите до \(fits) или выберите качество ниже",
                      "Over 100 MB. Trim to \(fits) or choose a lower quality",
                      "Oltre 100 MB. Accorcia a \(fits) o scegli una qualità inferiore")
    }

    private func tooLong(_ draft: MediaDraft) -> Bool {
        guard let facts = draft.facts, let edits = draft.videoEdits else { return false }
        return !VideoPlan(facts: facts, edits: edits).fits
    }

    // MARK: - Инструменты

    private func tools(_ draft: MediaDraft) -> some View {
        HStack(spacing: 2) {
            icon("crop.rotate", L10n.t("Обрезать и повернуть", "Crop and rotate", "Ritaglia e ruota")) { startCrop(draft) }
            if draft.isVideo {
                let muted = draft.videoEdits?.muted ?? false
                Button { change(draft) { $0.muted.toggle() } } label: {
                    EditorIcon(name: muted ? "speaker.slash.fill" : "speaker.wave.2.fill", active: muted)
                }
                .buttonStyle(PressScale())
                .disabled(draft.facts?.hasSound == false)
                .opacity(draft.facts?.hasSound == false ? 0.35 : 1)
                .accessibilityLabel(L10n.t("Без звука", "Mute", "Senza audio"))
                .accessibilityAddTraits(muted ? .isSelected : [])
            } else {
                icon("scribble.variable", L10n.t("Рисовать и скрыть", "Draw and hide", "Disegna e nascondi")) {
                    if let image = draft.image { open(.markup(draft, image)) }
                }
            }
            Spacer()
            if draft.isVideo { qualityMenu(draft) } else { photoQualityButton }
            if drafts.count < purpose.limit {
                PhotosPicker(selection: $more, maxSelectionCount: purpose.limit - drafts.count,
                             selectionBehavior: .ordered, matching: purpose.filter, preferredItemEncoding: .current) {
                    EditorIcon(name: "plus.rectangle.on.rectangle")
                }
                .buttonStyle(PressScale())
                .accessibilityLabel(L10n.t("Добавить ещё", "Add more", "Aggiungi altro"))
            }
        }
        .disabled(draft.state != .ready)
        .opacity(draft.state == .ready ? 1 : 0.35)
        .padding(.horizontal, 8)
        .frame(height: 50)
    }

    private func qualityMenu(_ draft: MediaDraft) -> some View {
        let edits = draft.videoEdits
        return Menu {
            if let facts = draft.facts, let edits {
                Picker("", selection: Binding(get: { edits.quality }, set: { value in
                    change(draft) { $0.quality = value }
                    onQuality(value)
                })) {
                    // Лучшее — сверху, рядом — сколько это весит.
                    ForEach(VideoEdits.qualities(for: facts.size).reversed(), id: \.self) { quality in
                        Text("\(quality.title)p · ≈ \(formatBytes(Self.weight(facts, edits, quality)))").tag(quality)
                    }
                }
            }
        } label: {
            pill("\(edits?.quality.title ?? "")p", active: false, menu: true)
        }
        .accessibilityLabel(L10n.t("Качество видео", "Video quality", "Qualità del video"))
        .accessibilityValue(edits?.quality.title ?? "")
    }

    private static func weight(_ facts: VideoFacts, _ edits: VideoEdits, _ quality: VideoQuality) -> Int64 {
        var other = edits
        other.quality = quality
        return VideoPlan(facts: facts, edits: other).estimatedBytes
    }

    private var photoQualityButton: some View {
        let high = photoQuality == .high
        return Button {
            UISelectionFeedbackGenerator().selectionChanged()
            photoQuality = high ? .standard : .high
        } label: { pill("HD", active: high, menu: false) }
            .buttonStyle(PressScale())
            .accessibilityLabel(L10n.t("Высокое качество фото", "High photo quality", "Alta qualità foto"))
            .accessibilityAddTraits(high ? .isSelected : [])
    }

    private func pill(_ text: String, active: Bool, menu: Bool) -> some View {
        HStack(spacing: 4) {
            Text(text).font(GasFont.text(14, .bold)).monospacedDigit()
            if menu { Image(systemName: "chevron.up.chevron.down").font(.system(size: 10, weight: .bold)) }
        }
        .foregroundStyle(active ? GasAppColor.accentOn : GasAppColor.textPrimary)
        .padding(.horizontal, 11)
        .frame(minHeight: 32)
        .background(Capsule().fill(active ? GasAppColor.accent : GasAppColor.bgHover))
        .frame(minHeight: 44)
        .contentShape(Rectangle())
    }

    // MARK: - Подпись и отправка

    /// Для записи канала: «Готово» вместо отправки — запись ещё допишут.
    private var doneBar: some View {
        EditorBar(done: L10n.t("Готово", "Done", "Fine"), onCancel: onClose, onDone: send)
            .padding(.top, 8)
            .disabled(!canSend)
            .opacity(canSend ? 1 : 0.5)
            .background(GasAppColor.bgRaised.ignoresSafeArea(edges: .bottom))
            .overlay(alignment: .top) { Rectangle().fill(GasAppColor.line).frame(height: 1) }
    }

    private var captionBar: some View {
        HStack(alignment: .bottom, spacing: 10) {
            TextField(L10n.t("Подпись", "Caption", "Didascalia"),
                      text: Binding(get: { current?.caption ?? "" }, set: { current?.caption = $0 }),
                      prompt: Text(L10n.t("Подпись", "Caption", "Didascalia")).foregroundStyle(GasAppColor.textTertiary),
                      axis: .vertical)
                .focused($writing)
                .font(GasFont.text(16))
                .tint(GasAppColor.accent)
                .lineLimit(1...5)
                .padding(.horizontal, 14).padding(.vertical, 10)
                .frame(minHeight: 44)
                .background(RoundedRectangle(cornerRadius: GasRadius.composer, style: .continuous).fill(GasAppColor.bgCard))
                .overlay(RoundedRectangle(cornerRadius: GasRadius.composer, style: .continuous)
                    .strokeBorder(writing ? GasAppColor.accent.opacity(0.45) : GasAppColor.line.opacity(0.8),
                                  lineWidth: writing ? 1.5 : 1))
                .foregroundStyle(GasAppColor.textPrimary)
            Button(action: send) {
                ZStack {
                    if sending {
                        ProgressView().tint(GasAppColor.accentOn)
                    } else {
                        Image(systemName: "arrow.up").font(.system(size: 18, weight: .bold))
                    }
                }
                .foregroundStyle(GasAppColor.accentOn)
                .frame(width: 44, height: 44)
                .background(Circle().fill(canSend || sending ? GasAppColor.accent : GasAppColor.bgHover))
            }
            .buttonStyle(PressScale())
            .disabled(!canSend)
            .accessibilityLabel(L10n.t("Отправить", "Send", "Invia"))
        }
        .padding(.horizontal, 10).padding(.vertical, 8)
        .background(GasAppColor.bgRaised.ignoresSafeArea(edges: .bottom))
        .overlay(alignment: .top) { Rectangle().fill(GasAppColor.line).frame(height: 1) }
    }

    private func send() {
        guard canSend else { return }
        sending = true
        writing = false
        stage.pause()
        UIImpactFeedbackGenerator(style: .medium).impactOccurred()
        let all = drafts
        let quality = photoQuality
        Task {
            var ready: [PendingUpload] = []
            for draft in all {
                if let upload = await draft.upload(photoQuality: quality) { ready.append(upload) }
            }
            onSend(ready)
        }
    }

    // MARK: - Редакторы

    private func open(_ next: Editing) {
        writing = false
        stage.pause()
        withAnimation(.easeOut(duration: 0.18)) { editing = next }
    }

    private func close() {
        withAnimation(.easeOut(duration: 0.18)) { editing = nil }
    }

    private func startCrop(_ draft: MediaDraft) {
        if let image = draft.image {
            open(.crop(draft, image))
            return
        }
        // Кадр, на котором остановились: по нему и режут.
        let at = stage.position
        stage.pause()
        Task {
            if let frame = await draft.rawFrame(at: at) { open(.crop(draft, frame)) }
        }
    }

    @ViewBuilder
    private func editor(_ editing: Editing) -> some View {
        switch editing {
        case let .crop(draft, image):
            CropEditor(image: image, state: draft.photoEdits?.crop ?? draft.videoEdits?.crop, onCancel: close) { crop in
                if var edits = draft.photoEdits {
                    edits.crop = crop
                    draft.apply(edits)
                } else if let facts = draft.facts {
                    // Редактор работал на уменьшенном кадре.
                    change(draft) { $0.crop = crop.scaled(to: facts.size) }
                }
                close()
            }
        case let .markup(draft, image):
            if let edits = draft.photoEdits {
                MarkupEditor(image: image, edits: edits, onCancel: close) { next in
                    draft.apply(next)
                    close()
                }
            }
        }
    }
}

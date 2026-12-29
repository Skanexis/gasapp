// SPDX-License-Identifier: Apache-2.0

import MapKit
import SwiftUI
import UIKit

/// Геопозиция, готовая к отправке: текст и, если карту открывали, её
/// картинка.
struct LocationParcel {
    let message: LocationMessage
    let picture: Data?
}

/// Выбор точки: карта с булавкой в центре, поиск, «где я», места рядом.
///
/// 🔐 Карту рисует Apple, и её запросы идут мимо Tor: серверы Apple видят
/// адрес телефона и то, какое место смотрят. Поэтому при Tor карта закрыта,
/// пока человек не прочёл об этом и не согласился, — каждый раз. Рядом —
/// путь без карты: координаты от самого телефона, без единого запроса
/// приложения в сеть.
struct LocationPicker: View {
    /// Приложение идёт через Tor или прокси.
    let hidesAddress: Bool
    let onSend: (LocationParcel) -> Void
    let onClose: () -> Void

    @State private var mapAllowed: Bool
    @State private var finder = LocationFinder()
    /// Нажали «без карты» — ждём координаты.
    @State private var plainWanted = false

    init(hidesAddress: Bool, onSend: @escaping (LocationParcel) -> Void, onClose: @escaping () -> Void) {
        self.hidesAddress = hidesAddress
        self.onSend = onSend
        self.onClose = onClose
        _mapAllowed = State(initialValue: !hidesAddress)
    }

    var body: some View {
        NavigationStack {
            Group {
                if mapAllowed {
                    LocationMap(finder: finder, onSend: onSend)
                } else {
                    gate
                }
            }
            .navigationTitle(L10n.t("Геопозиция", "Location", "Posizione"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(L10n.t("Отмена", "Cancel", "Annulla"), action: onClose)
                }
            }
        }
        .preferredColorScheme(.dark)
        .tint(GasAppColor.accent)
        .onChange(of: finder.state) { _, state in
            guard plainWanted, state == .found, let here = finder.here else { return }
            plainWanted = false
            if let message = LocationMessage(latitude: here.coordinate.latitude, longitude: here.coordinate.longitude) {
                onSend(LocationParcel(message: message, picture: nil))
            }
        }
        .alert(L10n.t("Нет доступа к месту", "No location access", "Nessun accesso alla posizione"),
               isPresented: Binding(get: { finder.state == .denied && (plainWanted || mapAllowed) && !deniedSeen },
                                    set: { if !$0 { deniedSeen = true; plainWanted = false } })) {
            Button(L10n.t("Настройки", "Settings", "Impostazioni")) { CameraScreen.openSettings() }
            Button("OK", role: .cancel) {}
        } message: {
            Text(L10n.t("Разрешите место для GasApp в настройках iPhone. Точку на карте можно выбрать и без этого.",
                        "Allow location for GasApp in iPhone Settings. You can still pick a point on the map without it.",
                        "Consenti la posizione a GasApp nelle Impostazioni dell’iPhone. Puoi comunque scegliere un punto sulla mappa."))
        }
    }

    @State private var deniedSeen = false

    /// Предупреждение перед картой, когда приложение идёт через Tor.
    private var gate: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                Image(systemName: "map.fill")
                    .font(.system(size: 34, weight: .semibold))
                    .foregroundStyle(GasTone.teal.ink)
                    .padding(.top, 20)
                    .accessibilityHidden(true)
                Text(L10n.t("Карта откроется в обход Tor", "The map opens outside Tor", "La mappa si apre fuori da Tor"))
                    .font(GasFont.headlineSmall)
                    .foregroundStyle(GasAppColor.textPrimary)
                Text(L10n.t("Карту рисует Apple. Её серверы увидят IP-адрес этого телефона и место, которое вы смотрите. Кому и зачем вы его отправляете, Apple не узнает.",
                            "Apple draws the map. Its servers will see this phone’s IP address and the place you look at. Apple does not learn who you send it to.",
                            "La mappa è di Apple. I suoi server vedranno l’indirizzo IP di questo telefono e il luogo che guardi. Apple non saprà a chi lo invii."))
                    .font(GasFont.body)
                    .foregroundStyle(GasAppColor.textSecondary)
                    .fixedSize(horizontal: false, vertical: true)
                VStack(spacing: 12) {
                    GoldButton(title: L10n.t("Моё место, без карты", "My location, no map", "La mia posizione, senza mappa"),
                               isLoading: plainWanted && finder.state == .asking) {
                        plainWanted = true
                        deniedSeen = false
                        finder.find()
                    }
                    OutlineButton(title: L10n.t("Открыть карту", "Open the map", "Apri la mappa")) {
                        withAnimation(.easeOut(duration: 0.2)) { mapAllowed = true }
                    }
                }
                .padding(.top, 6)
                if finder.state == .failed {
                    Text(L10n.t("Место не определилось. Выйдите на открытое место и попробуйте ещё раз.",
                                "Could not find your location. Move into the open and try again.",
                                "Posizione non trovata. Spostati all’aperto e riprova."))
                        .font(GasFont.caption).foregroundStyle(GasAppColor.warn)
                }
                Text(L10n.t("Без карты уходят только координаты: их даёт сам телефон.",
                            "Without the map only the coordinates are sent: the phone finds them itself.",
                            "Senza mappa si inviano solo le coordinate, trovate dal telefono."))
                    .font(GasFont.caption)
                    .foregroundStyle(GasAppColor.textTertiary)
            }
            .padding(.horizontal, 22)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .background(GasAppColor.bgBase.ignoresSafeArea())
    }
}

/// Сама карта: булавка стоит, ездит карта.
private struct LocationMap: View {
    let finder: LocationFinder
    let onSend: (LocationParcel) -> Void

    @State private var camera: MapCameraPosition = .automatic
    @State private var region: MKCoordinateRegion?
    /// Точка под булавкой: адрес или место, выбранное из списка.
    @State private var pinned: Place?
    @State private var nearby: [Place] = []
    @State private var query = ""
    @State private var found: [Place]?
    @State private var moving = false
    @State private var sending = false
    /// Место выбрали из списка: карта едет к нему сама, и её остановка не
    /// должна стереть выбранное название.
    @State private var chosen: Place?
    @State private var lookup: Task<Void, Never>?
    @FocusState private var searching: Bool

    var body: some View {
        VStack(spacing: 0) {
            searchField
            if let found, !query.isEmpty {
                list(found, empty: L10n.t("Ничего не нашлось", "Nothing found", "Nessun risultato"))
            } else {
                map
                panel
            }
        }
        .background(GasAppColor.bgBase.ignoresSafeArea())
        .task { if finder.here == nil { finder.find() } }
        .onChange(of: finder.state) { _, state in
            if state == .found, let here = finder.here { fly(to: here.coordinate, span: 600) }
        }
        .task(id: query) { await search() }
    }

    // MARK: - Поиск

    private var searchField: some View {
        HStack(spacing: 8) {
            Image(systemName: "magnifyingglass").foregroundStyle(GasAppColor.textTertiary)
            TextField(L10n.t("Место или адрес", "Place or address", "Luogo o indirizzo"), text: $query,
                      prompt: Text(L10n.t("Место или адрес", "Place or address", "Luogo o indirizzo"))
                        .foregroundStyle(GasAppColor.textTertiary))
                .focused($searching)
                .font(GasFont.text(16))
                .foregroundStyle(GasAppColor.textPrimary)
                .submitLabel(.search)
                .autocorrectionDisabled()
            if !query.isEmpty {
                Button { query = "" } label: {
                    Image(systemName: "xmark.circle.fill").foregroundStyle(GasAppColor.textTertiary)
                        .frame(width: 32, height: 44).contentShape(Rectangle())
                }
                .accessibilityLabel(L10n.t("Очистить", "Clear", "Cancella"))
            }
        }
        .padding(.leading, 12).padding(.trailing, 6)
        .frame(minHeight: 44)
        .background(RoundedRectangle(cornerRadius: GasRadius.field, style: .continuous).fill(GasAppColor.bgCard))
        .overlay(RoundedRectangle(cornerRadius: GasRadius.field, style: .continuous)
            .strokeBorder(searching ? GasAppColor.accentLine : GasAppColor.line.opacity(0.8), lineWidth: 1))
        .padding(.horizontal, 12).padding(.vertical, 8)
    }

    private func search() async {
        let wanted = query.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !wanted.isEmpty else {
            found = nil
            return
        }
        // Пауза в наборе: каждая буква — запрос к серверу Apple.
        try? await Task.sleep(for: .milliseconds(350))
        guard !Task.isCancelled else { return }
        let answer = await Maps.search(wanted, near: region)
        if !Task.isCancelled { found = answer }
    }

    private func list(_ places: [Place], empty: String) -> some View {
        ScrollView {
            LazyVStack(spacing: 0) {
                ForEach(places) { place in
                    row(place) {
                        choose(place)
                        query = ""
                        searching = false
                    }
                }
                if places.isEmpty {
                    Text(empty).font(GasFont.callout).foregroundStyle(GasAppColor.textTertiary).padding(.top, 40)
                }
            }
        }
        .scrollDismissesKeyboard(.immediately)
    }

    private func row(_ place: Place, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 12) {
                Image(systemName: "mappin")
                    .font(.system(size: 15, weight: .semibold))
                    .foregroundStyle(GasTone.teal.ink)
                    .frame(width: 34, height: 34)
                    .background(Circle().fill(GasTone.teal.ink.opacity(0.13)))
                VStack(alignment: .leading, spacing: 2) {
                    Text(place.name).font(GasFont.text(16, .semibold)).foregroundStyle(GasAppColor.textPrimary)
                        .lineLimit(1)
                    if !place.address.isEmpty {
                        Text(place.address).font(GasFont.caption).foregroundStyle(GasAppColor.textTertiary).lineLimit(1)
                    }
                }
                Spacer(minLength: 0)
            }
            .padding(.horizontal, 16).padding(.vertical, 9)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityElement(children: .combine)
        .accessibilityAddTraits(.isButton)
    }

    // MARK: - Карта

    private var map: some View {
        Map(position: $camera) { UserAnnotation() }
            .mapStyle(.standard(pointsOfInterest: .all))
            .mapControls { MapCompass() }
            .onMapCameraChange(frequency: .continuous) { _ in
                if !moving { withAnimation(.easeOut(duration: 0.12)) { moving = true } }
            }
            .onMapCameraChange(frequency: .onEnd) { context in
                withAnimation(.snappy(duration: 0.2)) { moving = false }
                settle(context.region)
            }
            .overlay {
                // Остриё булавки — ровно в середине карты; пока карта едет,
                // булавка приподнята и видна её тень.
                ZStack {
                    Ellipse().fill(.black.opacity(0.35)).frame(width: 12, height: 5)
                    Image(systemName: "mappin")
                        .font(.system(size: 36, weight: .bold))
                        .foregroundStyle(GasAppColor.accent)
                        .shadow(color: .black.opacity(0.4), radius: 2, y: 1)
                        .offset(y: moving ? -28 : -18)
                }
                .allowsHitTesting(false)
                .accessibilityHidden(true)
            }
            .overlay(alignment: .bottomTrailing) {
                Button {
                    if finder.isAllowed, let here = finder.here { fly(to: here.coordinate, span: 600) }
                    finder.find()
                } label: {
                    Image(systemName: finder.isAllowed ? "location.fill" : "location")
                        .font(.system(size: 17, weight: .semibold))
                        .foregroundStyle(GasAppColor.accent)
                        .frame(width: 46, height: 46)
                        .background(Circle().fill(GasAppColor.bgRaised))
                        .overlay(Circle().strokeBorder(GasAppColor.line, lineWidth: 1))
                }
                .buttonStyle(PressScale())
                .padding(12)
                .accessibilityLabel(L10n.t("Моё место", "My location", "La mia posizione"))
            }
    }

    private func fly(to coordinate: CLLocationCoordinate2D, span: CLLocationDistance) {
        withAnimation(.easeInOut(duration: 0.45)) {
            camera = .region(MKCoordinateRegion(center: coordinate, latitudinalMeters: span, longitudinalMeters: span))
        }
    }

    private func choose(_ place: Place) {
        chosen = place
        pinned = place
        fly(to: place.coordinate, span: 500)
    }

    /// Карта остановилась: что под булавкой и что вокруг.
    private func settle(_ next: MKCoordinateRegion) {
        region = next
        lookup?.cancel()
        if let chosen, Self.near(chosen.coordinate, next.center) { return }
        chosen = nil
        pinned = Place(coordinate: next.center, name: "", address: "")
        // Страна на экране — ещё не выбор точки: спрашивать её адрес незачем.
        guard next.span.latitudeDelta < 0.2 else {
            nearby = []
            return
        }
        lookup = Task {
            try? await Task.sleep(for: .milliseconds(450))
            guard !Task.isCancelled else { return }
            async let place = Maps.describe(next.center)
            async let around = Maps.nearby(next.center)
            let (named, places) = await (place, around)
            guard !Task.isCancelled else { return }
            if let named { pinned = named }
            nearby = places
        }
    }

    /// Ближе пятнадцати метров — та же точка: карта встаёт не ровно туда,
    /// куда её послали.
    private static func near(_ left: CLLocationCoordinate2D, _ right: CLLocationCoordinate2D) -> Bool {
        CLLocation(latitude: left.latitude, longitude: left.longitude)
            .distance(from: CLLocation(latitude: right.latitude, longitude: right.longitude)) < 15
    }

    // MARK: - Низ

    private var panel: some View {
        VStack(alignment: .leading, spacing: 10) {
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(GasFont.titleSmall).foregroundStyle(GasAppColor.textPrimary).lineLimit(1)
                Text(detail).font(GasFont.caption).foregroundStyle(GasAppColor.textTertiary).lineLimit(1)
            }
            .padding(.horizontal, 16)
            .contentTransition(.opacity)
            GoldButton(title: L10n.t("Отправить это место", "Send this location", "Invia questa posizione"),
                       isLoading: sending, isEnabled: pinned != nil) { send() }
                .padding(.horizontal, 16)
            if !nearby.isEmpty {
                ScrollView {
                    LazyVStack(spacing: 0) {
                        ForEach(nearby) { place in row(place) { choose(place) } }
                    }
                }
                .frame(maxHeight: 176)
            }
        }
        .padding(.top, 14)
        .padding(.bottom, 8)
        .background(GasAppColor.bgRaised.ignoresSafeArea(edges: .bottom))
        .animation(.snappy(duration: 0.25), value: nearby.isEmpty)
    }

    private var message: LocationMessage? {
        guard let pinned else { return nil }
        return LocationMessage(latitude: pinned.coordinate.latitude, longitude: pinned.coordinate.longitude,
                               name: pinned.name, address: pinned.address)
    }

    private var title: String {
        guard let message else { return L10n.t("Подвиньте карту", "Move the map", "Sposta la mappa") }
        return message.title
    }

    private var detail: String {
        guard let message else { return " " }
        if !message.address.isEmpty { return message.address }
        return message.name.isEmpty ? L10n.t("Точка на карте", "Point on the map", "Punto sulla mappa") : message.coordinates
    }

    private func send() {
        guard let message, let pinned, !sending else { return }
        sending = true
        Task {
            // Картинки нет (сеть пропала) — место уйдёт и без неё.
            let picture = await Maps.snapshot(pinned.coordinate)
            onSend(LocationParcel(message: message, picture: picture))
        }
    }
}

/// Геопозиция в пузыре: картинка карты, название, адрес.
struct LocationCard: View {
    let place: LocationMessage
    let outgoing: Bool
    /// Картинка карты: из вложения или та, что ещё уходит.
    let picture: UIImage?

    @State private var asking = false

    var body: some View {
        Button { asking = true } label: {
            VStack(alignment: .leading, spacing: 0) {
                ZStack {
                    GasAppColor.bgRaised
                    if let picture {
                        Image(uiImage: picture).resizable().scaledToFill()
                    } else {
                        Image(systemName: "mappin.and.ellipse")
                            .font(.system(size: 34, weight: .semibold))
                            .foregroundStyle(GasTone.teal.ink)
                    }
                }
                .frame(width: Maps.cardSize.width, height: picture == nil ? 92 : Maps.cardSize.height)
                .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                VStack(alignment: .leading, spacing: 2) {
                    Text(place.title).font(GasFont.text(15, .semibold))
                        .foregroundStyle(outgoing ? GasAppColor.bubbleOutgoingText : GasAppColor.textPrimary)
                        .lineLimit(2)
                    Text(place.address.isEmpty ? L10n.t("Геопозиция", "Location", "Posizione") : place.address)
                        .font(GasFont.caption)
                        .foregroundStyle(outgoing ? GasAppColor.bubbleOutgoingMeta : GasAppColor.textTertiary)
                        .lineLimit(2)
                }
                .multilineTextAlignment(.leading)
                .padding(.top, 7)
            }
            .frame(width: Maps.cardSize.width, alignment: .leading)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(L10n.t("Геопозиция", "Location", "Posizione") + ": " + place.title)
        .accessibilityValue(place.address)
        .accessibilityAddTraits(.isButton)
        .confirmationDialog(place.title, isPresented: $asking, titleVisibility: .visible) {
            ForEach(LocationMessage.MapApp.allCases, id: \.self) { app in
                Button(app.rawValue) { if let url = place.url(in: app) { UIApplication.shared.open(url) } }
            }
            Button(L10n.t("Скопировать координаты", "Copy coordinates", "Copia le coordinate")) {
                // 🔐 Только на этом телефоне и на минуту: буфер обмена видят
                // другие приложения.
                UIPasteboard.general.setItems([["public.utf8-plain-text": place.coordinates]],
                                              options: [.localOnly: true,
                                                        .expirationDate: Date().addingTimeInterval(60)])
            }
        } message: {
            Text(L10n.t("Карты увидят это место и IP-адрес телефона.",
                        "The map service will see this place and your phone’s IP address.",
                        "Il servizio di mappe vedrà questo luogo e l’indirizzo IP del telefono."))
        }
    }
}

/// Геопозиция в пузыре вместе с её картинкой: из вложения либо та, что ещё
/// уходит.
struct LocationBubble: View {
    let place: LocationMessage
    let outgoing: Bool
    let descriptor: Data?
    let upload: PendingUpload?
    let sending: Bool

    @State private var picture: UIImage?

    var body: some View {
        LocationCard(place: place, outgoing: outgoing,
                     picture: upload?.thumbnail.flatMap { DataThumbnails.shared.image($0) } ?? picture)
            // Пока не ушло, касание — это «повторить» (пузырь), а не карта.
            .allowsHitTesting(upload == nil)
            .overlay(alignment: .top) {
                if let upload, sending {
                    UploadRing(ticket: upload.ticket).padding(.top, (Maps.cardSize.height - 48) / 2)
                }
            }
            .task(id: descriptor) {
                if let descriptor { picture = await AttachmentImages.image(descriptor) }
            }
    }
}

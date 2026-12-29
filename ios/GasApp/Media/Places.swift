// SPDX-License-Identifier: Apache-2.0

import CoreLocation
import MapKit
import SwiftUI
import UIKit

/// Где телефон — один раз, по просьбе человека.
///
/// 🔐 Место спрашивается только на экране выбора точки, не в фоне, нигде не
/// хранится и уходит лишь тому, кому человек его отправил.
@MainActor
@Observable
final class LocationFinder: NSObject {
    enum State: Equatable { case idle, asking, denied, failed, found }

    private(set) var state: State = .idle
    private(set) var here: CLLocation?

    @ObservationIgnored private let manager = CLLocationManager()

    override init() {
        super.init()
        manager.delegate = self
        manager.desiredAccuracy = kCLLocationAccuracyNearestTenMeters
    }

    var isAllowed: Bool {
        manager.authorizationStatus == .authorizedWhenInUse || manager.authorizationStatus == .authorizedAlways
    }

    /// Искали сами, при открытии карты: отказ — не повод для вопроса, карта
    /// работает и без него.
    @ObservationIgnored private var quiet = false

    /// `quietly` — не по нажатию: запрета в этом случае не показываем.
    func find(quietly: Bool = false) {
        quiet = quietly
        state = .asking
        switch manager.authorizationStatus {
        case .notDetermined: manager.requestWhenInUseAuthorization()
        case .authorizedWhenInUse, .authorizedAlways: manager.requestLocation()
        default: state = quietly ? .idle : .denied
        }
    }

    fileprivate func permissionChanged() {
        guard state == .asking else { return }
        find(quietly: quiet)
    }

    /// Отказ показан — второй раз его показывать незачем.
    func dismissDenial() {
        if state == .denied { state = .idle }
    }

    fileprivate func got(_ location: CLLocation) {
        here = location
        state = .found
    }

    fileprivate func failed() {
        if state == .asking { state = here == nil ? .failed : .found }
    }
}

extension LocationFinder: CLLocationManagerDelegate {
    nonisolated func locationManagerDidChangeAuthorization(_ manager: CLLocationManager) {
        // Первый вызов приходит сразу, ещё до ответа человека.
        guard manager.authorizationStatus != .notDetermined else { return }
        Task { @MainActor in self.permissionChanged() }
    }

    nonisolated func locationManager(_ manager: CLLocationManager, didUpdateLocations locations: [CLLocation]) {
        guard let last = locations.last else { return }
        Task { @MainActor in self.got(last) }
    }

    nonisolated func locationManager(_ manager: CLLocationManager, didFailWithError error: Error) {
        Task { @MainActor in self.failed() }
    }
}

/// Точка на карте с названием.
struct Place: Identifiable, Equatable {
    let id = UUID()
    let coordinate: CLLocationCoordinate2D
    let name: String
    let address: String

    static func == (left: Place, right: Place) -> Bool { left.id == right.id }

    init(coordinate: CLLocationCoordinate2D, name: String, address: String) {
        self.coordinate = coordinate
        self.name = name
        self.address = address
    }

    init(_ item: MKMapItem) {
        coordinate = item.placemark.coordinate
        name = item.name ?? ""
        address = Self.address(item.placemark)
    }

    /// «Дворцовая пл., 2, Санкт-Петербург» — улица, дом и город.
    static func address(_ mark: CLPlacemark) -> String {
        let street = [mark.thoroughfare, mark.subThoroughfare].compactMap { $0 }.joined(separator: ", ")
        return [street, mark.locality ?? mark.administrativeArea ?? ""].filter { !$0.isEmpty }.joined(separator: ", ")
    }
}

/// Поиск мест, адрес точки и картинка карты.
///
/// ⚠️ Всё здесь — запросы к серверам Apple, мимо Tor: других карт у iOS нет.
/// Звать только с экрана, где человек это прочёл и согласился
/// (`LocationPicker`).
@MainActor
enum Maps {
    static func search(_ query: String, near region: MKCoordinateRegion?) async -> [Place] {
        let request = MKLocalSearch.Request()
        request.naturalLanguageQuery = query
        if let region { request.region = region }
        request.resultTypes = [.address, .pointOfInterest]
        let answer = try? await MKLocalSearch(request: request).start()
        return (answer?.mapItems ?? []).prefix(20).map(Place.init)
    }

    /// Кафе, остановки и прочее вокруг точки.
    static func nearby(_ coordinate: CLLocationCoordinate2D) async -> [Place] {
        let request = MKLocalPointsOfInterestRequest(center: coordinate, radius: 400)
        guard let answer = try? await MKLocalSearch(request: request).start() else { return [] }
        let center = CLLocation(latitude: coordinate.latitude, longitude: coordinate.longitude)
        func distance(_ place: Place) -> CLLocationDistance {
            CLLocation(latitude: place.coordinate.latitude, longitude: place.coordinate.longitude).distance(from: center)
        }
        return answer.mapItems.map(Place.init).sorted { distance($0) < distance($1) }.prefix(12).map { $0 }
    }

    /// Адрес точки под булавкой.
    static func describe(_ coordinate: CLLocationCoordinate2D) async -> Place? {
        let point = CLLocation(latitude: coordinate.latitude, longitude: coordinate.longitude)
        guard let mark = try? await CLGeocoder().reverseGeocodeLocation(point).first else { return nil }
        let address = Place.address(mark)
        // «Название» улицы — это она же: дважды одно и то же не пишем.
        let name = mark.areasOfInterest?.first ?? (address.isEmpty ? mark.name ?? "" : address)
        return Place(coordinate: coordinate, name: name, address: name == address ? "" : address)
    }

    /// Размер картинки в карточке, точки.
    static let cardSize = CGSize(width: 260, height: 150)

    /// Картинка карты с золотой булавкой — её увидит собеседник, не
    /// обращаясь к Apple.
    static func snapshot(_ coordinate: CLLocationCoordinate2D) async -> Data? {
        let options = MKMapSnapshotter.Options()
        options.region = MKCoordinateRegion(center: coordinate, latitudinalMeters: 700, longitudinalMeters: 700)
        options.size = cardSize
        let traits = UITraitCollection(mutations: { traits in
            traits.userInterfaceStyle = .dark
            traits.displayScale = 3
        })
        options.traitCollection = traits
        guard let shot = try? await MKMapSnapshotter(options: options).start() else { return nil }
        let point = shot.point(for: coordinate)
        let format = UIGraphicsImageRendererFormat()
        format.scale = 3
        format.opaque = true
        let drawn = UIGraphicsImageRenderer(size: cardSize, format: format).image { _ in
            shot.image.draw(at: .zero)
            let pin = UIImage(systemName: "mappin.circle.fill",
                              withConfiguration: UIImage.SymbolConfiguration(pointSize: 32, weight: .semibold)
                                .applying(UIImage.SymbolConfiguration(paletteColors: [UIColor(GasAppColor.accentOn),
                                                                                      UIColor(GasAppColor.accent)])))
            if let pin {
                pin.draw(at: CGPoint(x: point.x - pin.size.width / 2, y: point.y - pin.size.height / 2))
            }
        }
        return drawn.jpegData(compressionQuality: 0.8)
    }
}

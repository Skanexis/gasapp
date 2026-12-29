// SPDX-License-Identifier: Apache-2.0

import Foundation

/// Геопозиция как сообщение: точка, название и адрес.
///
/// # Почему это обычный текст
///
/// Отдельный вид содержимого старая версия и Android отвергли бы целиком
/// (`content.rs`: незнакомый вид — `Malformed`), и собеседник не увидел бы
/// ничего. Текст читают все: булавка, название, адрес, ссылка на карту.
/// Новая версия узнаёт такой текст и рисует карточку.
///
/// Картинку карты делает отправитель и прикладывает обычным зашифрованным
/// фото. 🔐 Телефон получателя к серверам карт не обращается, пока он сам не
/// нажмёт «Открыть».
struct LocationMessage: Equatable, Sendable {
    let latitude: Double
    let longitude: Double
    var name: String
    var address: String

    /// Пустое название — координаты вместо него: строка с булавкой обязана
    /// что-то говорить.
    init?(latitude: Double, longitude: Double, name: String = "", address: String = "") {
        guard latitude.isFinite, longitude.isFinite,
              (-90...90).contains(latitude), (-180...180).contains(longitude) else { return nil }
        self.latitude = latitude
        self.longitude = longitude
        self.name = Self.line(name)
        self.address = Self.line(address)
    }

    /// Пять знаков — около метра. Больше точек не добавляет, только
    /// выдаёт, что место снято приёмником, а не выбрано на карте.
    var coordinates: String { Self.number(latitude) + ", " + Self.number(longitude) }

    var title: String { name.isEmpty ? coordinates : name }

    /// Сайт, а не приложение одной из систем: открывается в любом
    /// браузере, в том числе в Tor Browser, и слежки в нём нет.
    var link: String {
        let (lat, lon) = (Self.number(latitude), Self.number(longitude))
        return "https://\(Self.host)/?mlat=\(lat)&mlon=\(lon)#map=16/\(lat)/\(lon)"
    }

    var text: String {
        ([Self.pin + title] + (address.isEmpty || address == title ? [] : [address]) + [link])
            .joined(separator: "\n")
    }

    /// Узнаёт геопозицию в тексте сообщения. Только точный вид: чужая
    /// ссылка на карту посреди фразы остаётся текстом.
    init?(text: String) {
        // Первым — дёшево: зовётся для каждого пузыря на экране.
        guard text.hasPrefix(Self.pin) else { return nil }
        let lines = text.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
        guard (2...3).contains(lines.count),
              let parts = URLComponents(string: lines[lines.count - 1]),
              parts.scheme == "https", parts.host == Self.host,
              let items = parts.queryItems,
              let latitude = items.first(where: { $0.name == "mlat" })?.value.flatMap(Double.init),
              let longitude = items.first(where: { $0.name == "mlon" })?.value.flatMap(Double.init)
        else { return nil }
        self.init(latitude: latitude, longitude: longitude,
                  name: String(lines[0].dropFirst(Self.pin.count)),
                  address: lines.count == 3 ? lines[1] : "")
        // Название, которое и есть координаты, — это «без названия».
        if name == coordinates { name = "" }
    }

    /// Куда открыть. Каждая карта увидит точку и адрес телефона — об этом
    /// говорит вопрос перед открытием.
    enum MapApp: String, CaseIterable, Sendable {
        case apple = "Apple Maps"
        case google = "Google Maps"
        case yandex = "Yandex Maps"
        case osm = "OpenStreetMap"
    }

    func url(in app: MapApp) -> URL? {
        let (lat, lon) = (Self.number(latitude), Self.number(longitude))
        switch app {
        case .apple:
            var parts = URLComponents(string: "https://maps.apple.com/")
            parts?.queryItems = [URLQueryItem(name: "ll", value: "\(lat),\(lon)"),
                                 URLQueryItem(name: "q", value: title)]
            return parts?.url
        case .google: return URL(string: "https://www.google.com/maps/search/?api=1&query=\(lat),\(lon)")
        case .yandex: return URL(string: "https://yandex.com/maps/?pt=\(lon),\(lat)&z=16&l=map")
        case .osm: return URL(string: link)
        }
    }

    private static let pin = "📍 "
    private static let host = "www.openstreetmap.org"

    /// Всегда с точкой: запятая русской записи сломала бы ссылку.
    private static func number(_ value: Double) -> String {
        String(format: "%.5f", locale: Locale(identifier: "en_US_POSIX"), value)
    }

    /// Одна строка без управляющих знаков и смены направления текста:
    /// название места задаёт собеседник.
    private static func line(_ raw: String) -> String {
        let kept = raw.unicodeScalars.map { scalar -> Character in
            switch scalar.properties.generalCategory {
            case .control, .format, .lineSeparator, .paragraphSeparator: " "
            default: Character(scalar)
            }
        }
        let words = String(kept).split(separator: " ").joined(separator: " ")
        return String(words.prefix(120))
    }
}

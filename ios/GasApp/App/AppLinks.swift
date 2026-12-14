// SPDX-License-Identifier: Apache-2.0

import Foundation
import SwiftUI

/// Ссылка на канал в двух видах — как у контакта ([ContactLinks]).
///
/// * `https://gasapp.eu/c/#…` — для людей: в Telegram, WhatsApp, почте её
///   можно нажать; с GasApp iPhone открывает приложение (Universal Links),
///   без него — страницу сайта. Прежде делились `gasapp://channel/…`, и в
///   других мессенджерах ссылка была просто текстом.
/// * `gasapp://channel/…` и `gasapp://channel-join/…` — то, что разбирает
///   ядро (`joinChannel`, `requestChannelJoin`), и то, что лежит в QR.
///
/// 🔐 Секрет канала — после «#»: на сервер сайта он не попадает.
enum ChannelLinks {
    static let openPrefix = "gasapp://channel/"
    static let joinPrefix = "gasapp://channel-join/"
    static let webPrefix = "https://gasapp.eu/c/#"
    /// Закрытый канал: в веб-ссылке — с этой меткой.
    static let webJoinMark = "join/"

    private static let webPages = [
        "https://gasapp.eu/c/", "https://gasapp.eu/c",
        "https://www.gasapp.eu/c/", "https://www.gasapp.eu/c",
    ]

    /// Вид для ядра — из любой формы; `nil` — это не ссылка на канал.
    static func appLink(from text: String) -> String? {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        for prefix in [joinPrefix, openPrefix] where trimmed.lowercased().hasPrefix(prefix) {
            return prefix + trimmed.dropFirst(prefix.count)
        }
        guard let hash = trimmed.firstIndex(of: "#") else { return nil }
        let page = trimmed[..<hash].lowercased()
        let payload = String(trimmed[trimmed.index(after: hash)...])
        guard webPages.contains(page), !payload.isEmpty else { return nil }
        if payload.hasPrefix(webJoinMark) {
            let rest = payload.dropFirst(webJoinMark.count)
            return rest.isEmpty ? nil : joinPrefix + rest
        }
        return openPrefix + payload
    }

    /// Вид для людей — им делятся.
    static func webLink(from appLink: String) -> String {
        if appLink.hasPrefix(joinPrefix) { return webPrefix + webJoinMark + appLink.dropFirst(joinPrefix.count) }
        if appLink.hasPrefix(openPrefix) { return webPrefix + appLink.dropFirst(openPrefix.count) }
        return appLink
    }
}

/// Куда ведёт ссылка, нажатая в переписке или в канале.
enum AppLink: Equatable {
    case contact(String)
    case channel(String)
    /// Нажатое `@имя` — как ссылка на контакт (см. `LinkText`).
    case mention(String)

    /// Прежние заявки на администрирование канала (`gasapp://channel-admin/…`).
    ///
    /// 🔐 Аудит 2026-11-28: такая ссылка с любого сайта открывала
    /// владельцу экран «Назначить администратора». Администратора теперь
    /// назначают, выбирая собеседника (`appointChannelAdmin`), как на
    /// Android, — заявки больше не принимаются ниоткуда.
    static let retiredAdminRequestPrefix = "gasapp://channel-admin/"

    /// Схема, которой `LinkText` размечает `@имя` в тексте.
    static let mentionPrefix = "gasapp://mention/"

    /// `nil` — чужая ссылка (её открывает система).
    init?(_ url: URL) {
        let text = url.absoluteString
        // Старая заявка — ничто: не в приложение и не системе.
        if text.lowercased().hasPrefix(Self.retiredAdminRequestPrefix) {
            return nil
        }
        if text.lowercased().hasPrefix(Self.mentionPrefix) {
            let name = String(text.dropFirst(Self.mentionPrefix.count))
            guard !name.isEmpty else { return nil }
            self = .mention(name)
            return
        }
        if let contact = ContactLinks.appLink(from: text) {
            self = .contact(contact)
        } else if let channel = ChannelLinks.appLink(from: text) {
            self = .channel(channel)
        } else {
            return nil
        }
    }
}

/// Чужая ссылка, которую можно отдать браузеру: только http(s).
enum WebLink {
    static func isWeb(_ url: URL) -> Bool {
        guard let scheme = url.scheme?.lowercased() else { return false }
        return scheme == "https" || scheme == "http"
    }
}

/// Текст сообщения со ссылками, которые можно нажать.
///
/// Ссылки GasApp (контакт, канал) открываются в приложении, остальные
/// `https` — в браузере (см. `AppModel.route`). Сам текст не меняется:
/// размечаются только найденные адреса.
enum LinkText {
    private static let pattern = try? NSRegularExpression(
        pattern: #"(gasapp://(contact|channel|channel-join)/[^\s]+|https?://[^\s]+)"#,
        options: [.caseInsensitive]
    )
    /// Знаки, которыми фраза заканчивается, а адрес — нет.
    private static let trailing = CharacterSet(charactersIn: ".,;:!?)»”'\"")

    /// `@имя` — по правилу имён (3–32 знака: латиница, цифры, «_»), не
    /// посреди слова: адрес почты упоминанием не считается.
    private static let mention = try? NSRegularExpression(
        pattern: #"(?<![A-Za-z0-9_@.])@([A-Za-z0-9_]{3,32})(?![A-Za-z0-9_])"#
    )

    /// `font` — всему тексту, `linkFont` — ссылкам и `@имя` поверх него;
    /// `underline` — подчеркнуть и `@имя`: в своём пузыре цвет ссылки тот
    /// же, что у текста, и без черты и насыщенности `@имя` выглядело
    /// обычным словом (владелец, 1.3.7).
    static func attributed(_ text: String, link color: Color, font: Font? = nil,
                           linkFont: Font? = nil, underline: Bool = false) -> AttributedString {
        // Строка собирается по кускам: обычный текст — как есть, найденная
        // ссылка — отдельным куском сразу со ссылкой и цветом. На 1.3.7
        // `@имя` везде оставалось обычным текстом (владелец): прежде позиции
        // находки переводились в позиции `AttributedString`
        // (`AttributedString.Index(_:within:)`), и при неудаче перевода
        // находка молча пропускалась. Теперь переводить нечего.
        var spans: [Span] = []
        let whole = NSRange(text.startIndex..., in: text)
        // Адреса — первыми: `@` внутри адреса — часть адреса, не имя.
        if let pattern, text.contains("://") {
            for match in pattern.matches(in: text, range: whole) {
                guard var range = Range(match.range, in: text) else { continue }
                // Точка или скобка в конце фразы — не часть адреса.
                while range.lowerBound < range.upperBound,
                      let last = text[range].unicodeScalars.last, trailing.contains(last) {
                    range = range.lowerBound..<text.index(before: range.upperBound)
                }
                guard range.lowerBound < range.upperBound,
                      let url = URL(string: String(text[range])) else { continue }
                spans.append(Span(range: range, url: url, underline: true))
            }
        }
        if text.contains("@"), let mention {
            for match in mention.matches(in: text, range: whole) {
                guard let range = Range(match.range, in: text),
                      let nameRange = Range(match.range(at: 1), in: text),
                      let url = URL(string: AppLink.mentionPrefix + text[nameRange].lowercased()),
                      !spans.contains(where: { $0.range.overlaps(range) }) else { continue }
                spans.append(Span(range: range, url: url, underline: false))
            }
        }
        func plain(_ part: Substring) -> AttributedString {
            var piece = AttributedString(String(part))
            if let font { piece.font = font }
            return piece
        }
        guard !spans.isEmpty else { return plain(text[...]) }

        var result = AttributedString()
        var cursor = text.startIndex
        for span in spans.sorted(by: { $0.range.lowerBound < $1.range.lowerBound }) {
            guard span.range.lowerBound >= cursor else { continue }
            result += plain(text[cursor..<span.range.lowerBound])
            var piece = AttributedString(String(text[span.range]))
            piece.link = span.url
            piece.foregroundColor = color
            if let font = linkFont ?? font { piece.font = font }
            if span.underline || underline { piece.underlineStyle = .single }
            result += piece
            cursor = span.range.upperBound
        }
        result += plain(text[cursor...])
        return result
    }

    /// Найденная ссылка: где она в тексте и куда ведёт.
    private struct Span {
        let range: Range<String.Index>
        let url: URL
        let underline: Bool
    }
}

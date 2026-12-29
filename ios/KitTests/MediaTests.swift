// SPDX-License-Identifier: Apache-2.0

import Foundation
import XCTest
@testable import GasAppKit

/// Геометрия редактора: рамка никогда не показывает пустоту, а готовая
/// картинка — ровно то, что было в рамке.
final class CropStateTests: XCTestCase {
    private let photo = CGSize(width: 4000, height: 3000)

    private func near(_ left: CGFloat, _ right: CGFloat, _ slack: CGFloat = 0.5,
                      file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertEqual(left, right, accuracy: slack, file: file, line: line)
    }

    func testUntouchedPhotoIsTheWholePhoto() {
        let state = CropState(source: photo)
        XCTAssertTrue(state.isUntouched)
        XCTAssertEqual(state.outputSize(maxSide: 1920), CGSize(width: 1920, height: 1440))
        // Маленький снимок не раздувается.
        XCTAssertEqual(CropState(source: CGSize(width: 300, height: 200)).outputSize(maxSide: 1920),
                       CGSize(width: 300, height: 200))
    }

    func testAnyMixOfActionsStaysOnThePhoto() {
        var random = SystemRandomNumberGenerator()
        for _ in 0..<400 {
            var state = CropState(source: CGSize(width: .random(in: 60...5000, using: &random),
                                                 height: .random(in: 60...5000, using: &random)))
            for _ in 0..<30 {
                let scale = CGFloat.random(in: 0.05...3, using: &random)
                switch Int.random(in: 0..<7, using: &random) {
                case 0: state.pan(by: CGSize(width: .random(in: -900...900), height: .random(in: -900...900)), scale: scale)
                case 1: state.zoom(by: .random(in: 0.2...5), anchor: CGPoint(x: .random(in: -200...200), y: .random(in: -200...200)), scale: scale)
                case 2: state.setAngle(.random(in: -1...1))
                case 3: state.turnLeft()
                case 4: state.mirror()
                case 5: state.setRatio(.random(in: 0.3...3))
                default:
                    state = state.dragged(CropState.Handle.all.randomElement()!,
                                          by: CGSize(width: .random(in: -3000...3000), height: .random(in: -3000...3000)),
                                          ratio: Bool.random() ? state.ratio : nil)
                }
                XCTAssertTrue(state.isInside, "рамка вышла за снимок: \(state)")
                XCTAssertGreaterThan(state.size.width, 1)
                XCTAssertGreaterThan(state.size.height, 1)
            }
        }
    }

    func testFourTurnsAndTwoMirrorsReturnThePhoto() {
        var state = CropState(source: photo)
        state.zoom(by: 2, anchor: CGPoint(x: 40, y: -30), scale: 0.1)
        state.setAngle(0.2)
        let before = state
        for _ in 0..<4 { state.turnLeft() }
        near(state.center.x, before.center.x); near(state.center.y, before.center.y)
        XCTAssertEqual(state.turns, 0)
        state.mirror(); state.mirror()
        near(state.center.x, before.center.x)
        XCTAssertFalse(state.mirrored)
        XCTAssertEqual(state.angle, before.angle, accuracy: 1e-9)
    }

    /// Верхний правый угол снимка после поворота против часовой — вверху
    /// слева. Перепутанное направление на экране выглядело бы «почти так».
    func testTurnLeftMovesTheTopRightCornerToTheTopLeft() {
        var state = CropState(source: photo)
        state.turnLeft()
        XCTAssertEqual(state.oriented, CGSize(width: 3000, height: 4000))
        let corner = state.transform(to: CGSize(width: 300, height: 400)).apply(CGPoint(x: 4000, y: 0))
        near(corner.x, 0, 0.01); near(corner.y, 0, 0.01)
    }

    func testMirrorSwapsLeftAndRightOnAnyTurn() {
        for turns in 0..<4 {
            var state = CropState(source: photo)
            for _ in 0..<turns { state.turnLeft() }
            let output = state.outputSize(maxSide: 400)
            let plain = state.transform(to: output).apply(CGPoint(x: 700, y: 900))
            state.mirror()
            let mirrored = state.transform(to: output).apply(CGPoint(x: 700, y: 900))
            near(mirrored.x, output.width - plain.x, 0.01)
            near(mirrored.y, plain.y, 0.01)
        }
    }

    /// Углы рамки в готовой картинке — её же углы, а под ними — точки
    /// снимка внутри него.
    func testOutputCornersComeFromInsideThePhoto() throws {
        var state = CropState(source: photo)
        state.setRatio(9.0 / 16.0)
        state.setAngle(0.35)
        state.turnLeft()
        state.pan(by: CGSize(width: 120, height: -80), scale: 0.2)
        let output = state.outputSize(maxSide: 1920)
        let back = try XCTUnwrap(state.transform(to: output).inverted)
        for corner in [CGPoint(x: 0, y: 0), CGPoint(x: output.width, y: 0),
                       CGPoint(x: 0, y: output.height), CGPoint(x: output.width, y: output.height)] {
            let source = back.apply(corner)
            XCTAssertGreaterThan(source.x, -3); XCTAssertLessThan(source.x, photo.width + 3)
            XCTAssertGreaterThan(source.y, -3); XCTAssertLessThan(source.y, photo.height + 3)
        }
    }

    func testStraighteningBackRestoresTheFrame() {
        var state = CropState(source: photo)
        let whole = state.size
        state.setAngle(0.3)
        XCTAssertLessThan(state.size.width, whole.width)
        // Сдвиг при наклоне не должен «съесть» рамку.
        state.pan(by: CGSize(width: 5, height: 5), scale: 1)
        state.setAngle(0)
        near(state.size.width, whole.width); near(state.size.height, whole.height)
    }

    func testPinchKeepsThePointUnderTheFingers() throws {
        var state = CropState(source: photo)
        state.zoom(by: 3, scale: 0.1)
        let scale: CGFloat = 0.3
        let anchor = CGPoint(x: 60, y: -45)
        func under(_ state: CropState, _ scale: CGFloat) throws -> CGPoint {
            // Точка снимка под `anchor`: экран — та же готовая картинка.
            let view = CGSize(width: state.size.width * scale, height: state.size.height * scale)
            return try XCTUnwrap(state.transform(to: view).inverted)
                .apply(CGPoint(x: view.width / 2 + anchor.x, y: view.height / 2 + anchor.y))
        }
        let before = try under(state, scale)
        state.zoom(by: 1.25, anchor: anchor, scale: scale)
        let after = try under(state, scale * 1.25)
        near(before.x, after.x, 0.5); near(before.y, after.y, 0.5)
    }

    func testDraggingAHandleLeavesTheOppositeSideInPlace() {
        var state = CropState(source: photo)
        state.zoom(by: 2, scale: 1)
        let right = state.center.x + state.size.width / 2
        let bottom = state.center.y + state.size.height / 2
        let next = state.dragged(CropState.Handle(x: -1, y: -1), by: CGSize(width: 200, height: 100))
        near(next.center.x + next.size.width / 2, right, 0.01)
        near(next.center.y + next.size.height / 2, bottom, 0.01)
        near(next.size.width, state.size.width - 200, 0.01)
        near(next.size.height, state.size.height - 100, 0.01)
    }

    /// Одна сторона упёрлась в край — вторая всё ещё идёт за пальцем.
    func testAHandleSlidesAlongTheEdge() {
        var state = CropState(source: photo)
        state = state.dragged(CropState.Handle(x: 0, y: 1), by: CGSize(width: 0, height: -1000))
        let next = state.dragged(CropState.Handle(x: 1, y: 1), by: CGSize(width: 500, height: 300))
        near(next.size.width, 4000, 1)
        near(next.size.height, 2300, 1)
    }

    func testRatioSurvivesDraggingAnyHandle() {
        for handle in CropState.Handle.all {
            var state = CropState(source: photo, ratio: 1)
            state.setAngle(0.1)
            let next = state.dragged(handle, by: CGSize(width: CGFloat(-handle.x) * 300, height: CGFloat(-handle.y) * 300), ratio: 1)
            near(next.ratio, 1, 0.001)
            XCTAssertLessThan(next.size.width, state.size.width, "\(handle)")
        }
    }

    func testSmallCopyAndFullPhotoAreCutTheSame() {
        var small = CropState(source: CGSize(width: 1333, height: 1000))
        small.turnLeft()
        small.setAngle(-0.2)
        small.zoom(by: 1.7, anchor: CGPoint(x: 90, y: 10), scale: 0.4)
        let full = small.scaled(to: CGSize(width: 4000, height: 3001))
        XCTAssertTrue(full.isInside)
        let output = small.outputSize(maxSide: 500)
        let left = small.transform(to: output).apply(CGPoint(x: 400, y: 300))
        let right = full.transform(to: output).apply(CGPoint(x: 1200, y: 900))
        near(left.x, right.x, 1.5); near(left.y, right.y, 1.5)
    }

    func testVideoSidesAreEven() {
        let state = CropState(source: CGSize(width: 1081, height: 607))
        let size = state.outputSize(maxSide: 853, even: true)
        XCTAssertEqual(Int(size.width) % 2, 0)
        XCTAssertEqual(Int(size.height) % 2, 0)
    }
}

final class VideoPlanTests: XCTestCase {
    private func facts(_ width: CGFloat, _ height: CGFloat, seconds: Double = 60,
                       bitrate: Double = 16_000_000, fps: Double = 60) -> VideoFacts {
        VideoFacts(size: CGSize(width: width, height: height), duration: seconds,
                   frameRate: fps, bitrate: bitrate, hasSound: true)
    }

    func testQualityIsNeverAboveTheSource() {
        XCTAssertEqual(VideoEdits.qualities(for: CGSize(width: 1080, height: 1920)), [.p480, .p720, .p1080])
        XCTAssertEqual(VideoEdits.qualities(for: CGSize(width: 1280, height: 720)), [.p480, .p720])
        XCTAssertEqual(VideoEdits.qualities(for: CGSize(width: 320, height: 240)), [.p480])
        XCTAssertEqual(VideoEdits(facts: facts(1280, 720), quality: .p1080).quality, .p720)
    }

    func testFrameSizeFollowsTheShortSide() {
        let source = facts(2160, 3840)
        var edits = VideoEdits(facts: source, quality: .p720)
        XCTAssertEqual(VideoPlan(facts: source, edits: edits).size, CGSize(width: 720, height: 1280))
        edits.quality = .p1080
        XCTAssertEqual(VideoPlan(facts: source, edits: edits).size, CGSize(width: 1080, height: 1920))
        edits.crop.setRatio(1)
        XCTAssertEqual(VideoPlan(facts: source, edits: edits).size, CGSize(width: 1080, height: 1080))
        // Мелкое не растягивается.
        let tiny = facts(320, 240)
        XCTAssertEqual(VideoPlan(facts: tiny, edits: VideoEdits(facts: tiny, quality: .p480)).size,
                       CGSize(width: 320, height: 240))
    }

    func testHigherQualityWeighsMoreAndTrimmingWeighsLess() {
        let source = facts(1080, 1920)
        let weights = VideoQuality.allCases.map { quality in
            VideoPlan(facts: source, edits: VideoEdits(facts: source, quality: quality)).estimatedBytes
        }
        XCTAssertEqual(weights, weights.sorted())
        XCTAssertGreaterThan(weights[1], weights[0])
        // Минута 720p — мегабайты, а не десятки: через Tor это и есть время.
        XCTAssertLessThan(weights[1], 25_000_000)
        var short = VideoEdits(facts: source, quality: .p1080)
        short.end = 10
        XCTAssertLessThan(VideoPlan(facts: source, edits: short).estimatedBytes, weights[2] / 5)
    }

    func testAlreadySmallVideoIsNotInflated() {
        let light = facts(720, 1280, bitrate: 700_000, fps: 30)
        let plan = VideoPlan(facts: light, edits: VideoEdits(facts: light, quality: .p720))
        XCTAssertLessThan(plan.videoBitrate, 900_000)
    }

    func testTooLongVideoSaysHowMuchFits() {
        let film = facts(1080, 1920, seconds: 3600)
        let plan = VideoPlan(facts: film, edits: VideoEdits(facts: film, quality: .p1080))
        XCTAssertFalse(plan.fits)
        var cut = VideoEdits(facts: film, quality: .p1080)
        cut.end = plan.longestDuration
        XCTAssertTrue(VideoPlan(facts: film, edits: cut).fits)
    }

    func testMutedVideoHasNoSoundTrack() {
        let source = facts(1080, 1920)
        var edits = VideoEdits(facts: source, quality: .p720)
        edits.muted = true
        XCTAssertEqual(VideoPlan(facts: source, edits: edits).audioBitrate, 0)
    }
}

final class LocationMessageTests: XCTestCase {
    func testTextRoundTrips() throws {
        let place = try XCTUnwrap(LocationMessage(latitude: 59.939832, longitude: 30.31456,
                                                  name: "Эрмитаж", address: "Дворцовая пл., 2, Санкт-Петербург"))
        let read = try XCTUnwrap(LocationMessage(text: place.text))
        XCTAssertEqual(read.name, "Эрмитаж")
        XCTAssertEqual(read.address, "Дворцовая пл., 2, Санкт-Петербург")
        XCTAssertEqual(read.latitude, 59.93983, accuracy: 1e-9)
        XCTAssertEqual(read.longitude, 30.31456, accuracy: 1e-9)
    }

    func testAPlaceWithoutANameShowsCoordinates() throws {
        let place = try XCTUnwrap(LocationMessage(latitude: -33.5, longitude: -70.25))
        XCTAssertEqual(place.title, "-33.50000, -70.25000")
        let read = try XCTUnwrap(LocationMessage(text: place.text))
        XCTAssertEqual(read, place)
    }

    func testOrdinaryTextIsNotALocation() {
        for text in ["", "📍 привет", "📍 дом\nтут", "смотри https://www.openstreetmap.org/?mlat=1&mlon=2",
                     "📍 дом\nhttps://evil.example/?mlat=1&mlon=2",
                     "📍 дом\nhttps://www.openstreetmap.org/?mlat=91&mlon=2",
                     "📍 дом\nhttps://www.openstreetmap.org/?mlat=nan&mlon=2",
                     "📍 a\nb\nc\nhttps://www.openstreetmap.org/?mlat=1&mlon=2"] {
            XCTAssertNil(LocationMessage(text: text), text)
        }
    }

    /// Название места пишет собеседник: переносы и знаки, что разворачивают
    /// строку, в карточку не попадают.
    func testNamesAreOnePlainLine() throws {
        let place = try XCTUnwrap(LocationMessage(latitude: 1, longitude: 2, name: "Кафе\n\u{202E}moc.live  «Дом»"))
        XCTAssertEqual(place.name, "Кафе moc.live «Дом»")
        XCTAssertEqual(place.text.split(separator: "\n").count, 2)
    }

    func testEveryMapGetsAnAddress() throws {
        let place = try XCTUnwrap(LocationMessage(latitude: 55.75, longitude: 37.61, name: "Парк & сад #1"))
        for app in LocationMessage.MapApp.allCases {
            let url = try XCTUnwrap(place.url(in: app), app.rawValue)
            XCTAssertEqual(url.scheme, "https")
            XCTAssertTrue(url.absoluteString.contains("55.75000"), url.absoluteString)
        }
    }
}

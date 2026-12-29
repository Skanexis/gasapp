// SPDX-License-Identifier: Apache-2.0

import SwiftUI
import UIKit

/// Приём сообщений, пока приложение открыто.
///
/// Раз в несколько секунд забирает очередь с сервера (`receiveMessages`)
/// и сообщает экранам, что данные изменились (`revision`). Приём общий
/// на весь аккаунт: одного вызова хватает на все переписки.
///
/// ⚠️ Только пока приложение на экране: iOS не даёт приложению работать
/// в фоне. Уведомления о сообщениях при закрытом приложении — через
/// пуш-уведомления Apple (APNs), это отдельное решение владельца.
@MainActor
@Observable
final class Inbox {
    static let shared = Inbox()

    /// Растёт при каждом новом приёме: экраны перечитывают данные.
    private(set) var revision = 0

    /// ⚡ Когда конверт пришёл по сокету, а на экран ещё не вышел;
    /// `nil` — ждать нечего. Экран переписки берёт отметку после
    /// перерисовки и сообщает в мониторинг, сколько прошло.
    @ObservationIgnored private var arrivedAt: UInt64?

    /// Конверт пришёл по сокету (`NotificationSocket`).
    ///
    /// Первый приход из череды и выигрывает: замер должен показать
    /// ожидание человека, а не последнего конверта в пачке.
    func noteArrival() {
        if arrivedAt == nil { arrivedAt = perfMark() }
    }

    /// Забирает отметку: один приход — один замер.
    func takeArrival() -> UInt64? {
        defer { arrivedAt = nil }

        return arrivedAt
    }

    /// ⚡ Когда приложение вернулось на экран (из фона либо входом по PIN),
    /// а очередь ещё не забрана; `nil` — забрана. Первый удачный приём
    /// после этого — замер «новое на экране при входе» (`caughtUp`).
    @ObservationIgnored private var returnedAt: UInt64?

    /// Приложение снова на экране без входа по PIN (`AppModel`).
    func noteReturned() {
        returnedAt = perfMark()
    }

    /// Последняя ошибка приёма; `nil` — сервер отвечает.
    /// Пишется через [`Inbox.setLastError`].
    private(set) var lastError: String?

    /// Пишет ошибку приёма и сразу перечитывает полосу подключения.
    ///
    /// Прежде полоса узнавала об этом своим опросом (раз в 1–3 с) и ещё
    /// пару секунд показывала прошлое: «иногда говорит, что соединения
    /// нет, а когда нет — что есть».
    ///
    /// ⚠️ Не `didSet`: класс `@Observable`, а макрос заводит свои
    /// акцессоры, и наблюдатель свойства с ними не уживается.
    private func setLastError(_ value: String?) {
        guard lastError != value else { return }
        lastError = value
        ConnectionStatus.shared.refresh()
    }
    /// Сервер требует новую версию приложения (ответ `426`): переписка
    /// стоит, пока человек не обновится — сообщения ждут на сервере.
    private(set) var mustUpdate = false

    private var loop: Task<Void, Never>?

    /// Пауза между опросами. 🔋 Растёт, пока ничего не приходит: каждые
    /// 4 секунды без конца — это радио телефона, не засыпающее ни на миг.
    /// Новое сообщение, действие человека, возврат в приложение — снова
    /// быстро.
    private var interval: Double = Inbox.fastInterval
    private static let fastInterval: Double = 4
    /// Открыт чат: собеседник отвечает прямо сейчас — опрос не замедляется
    /// (на пуш при открытом чате надеяться нельзя: он доходит не всегда).
    private static let chatInterval: Double = 3
    /// Сколько экранов переписки сейчас открыто.
    private var chatsOpen = 0

    /// Есть ли у телефона сеть вообще (`NetworkController`, NWPathMonitor).
    /// Нет — опрос не идёт: вернувшаяся сеть зовёт `hurry()` сама.
    ///
    /// Это самый быстрый и самый точный признак «связи нет»: о нём
    /// система говорит сразу, не дожидаясь, пока запрос упрётся
    /// в таймаут. Пишется через [`Inbox.setDeviceOnline`].
    private(set) var deviceOnline = true

    /// Сеть у телефона появилась или пропала (`NWPathMonitor`): полоса
    /// подключения узнаёт об этом сразу, а не со следующего опроса.
    func setDeviceOnline(_ value: Bool) {
        guard deviceOnline != value else { return }
        deviceOnline = value
        ConnectionStatus.shared.refresh()
    }

    /// Пауза, пока сети нет вовсе: страховка на случай, если монитор
    /// пути промолчит о возвращении.
    private static let offlineInterval: Double = 120

    /// Открыт сокет уведомлений: о новом скажет сервер, опрос — страховка
    /// (на случай, если соединение умерло молча и ping ещё не заметил).
    private static let socketInterval: Double = 30

    /// Экран чата появился: частый опрос, пока он открыт (без сокета).
    func chatOpened() {
        chatsOpen += 1
        interval = Self.chatInterval
        fire()
    }

    /// Экран чата закрыт.
    func chatClosed() {
        chatsOpen = max(0, chatsOpen - 1)
    }
    /// Потолок паузы в затишье. С пуш-уведомлениями он выше: о новом
    /// сообщении открытому приложению сообщает сам пуш
    /// (`Push.willPresent` зовёт `hurry()`), и опрос остаётся страховкой.
    /// Каждый пустой опрос — подписанный запрос и чтение базы на
    /// сервере; втрое реже в затишье — втрое меньше такой работы.
    private static let slowInterval: Double = 20
    /// Потолок паузы, пока сервер не отвечает.
    private static let errorInterval: Double = 10
    private static let slowIntervalWithPush: Double = 45
    private var ceiling: Double {
        Push.shared.isRegistered ? Self.slowIntervalWithPush : Self.slowInterval
    }
    /// Будильник для ожидающего цикла: «опроси сейчас».
    private var wake: CheckedContinuation<Void, Never>?

    func start() {
        // Сокет уведомлений — вместе с приёмом: новое приходит сразу.
        NotificationSocket.shared.start()
        // Замеры скорости — в мониторинг раз в 10 минут (`PerfReports`).
        PerfReports.shared.start()
        guard loop == nil else { return }
        // Запуск либо вход по PIN: отсюда считается, когда очередь забрана.
        returnedAt = perfMark()
        // Застрявшие «отправляется» (приложение выгрузили посреди отправки)
        // — «не отправлено», с повтором по нажатию.
        if let messenger = try? CoreStore.shared.current() {
            Background.detach { _ = try? messenger.failStaleSends(nowMillis: CoreStore.nowMillis) }
        }
        // Неотправленное с прошлого раза — в путь.
        Outbox.shared.kick()
        loop = Task { [weak self] in
            while !Task.isCancelled {
                guard let self else { return }
                await self.receiveOnce()
                await self.pause()
            }
        }
        startWaiter()
    }

    // MARK: - Ожидание на узле, пока сокета нет

    /// ⚡ Долгий опрос: пока сокет уведомлений закрыт, приём ждёт на узле
    /// (`receiveMessagesWaiting`), и узел отдаёт конверт сразу, как он
    /// пришёл.
    ///
    /// 🔴 Через Tor на iOS сокет не открылся ни разу за сутки замеров
    /// (2026-12-15: ни одного `app socket opened`), и новое приходило только
    /// опросом — в списке чатов раз в 30–45 с, пачкой: «сообщения идут
    /// медленно и пачкой». Ожидание на узле — то же, что сокет, обычным
    /// запросом: одно соединение, ответ в момент прихода.
    @ObservationIgnored private var waiter: Task<Void, Never>?
    /// Узел ждёт по-настоящему (последнее ожидание не вернулось сразу
    /// пустым): тогда частый опрос основного цикла не нужен.
    @ObservationIgnored private var waitWorks = false
    /// Сбоев ожидания подряд — пауза перед следующим растёт.
    @ObservationIgnored private var waitFailures = 0
    /// Сколько раз подряд узел ответил пустым сразу (`waitOnce`).
    @ObservationIgnored private var quickEmpties = 0

    /// Сколько просить узел ждать. Платформа ждёт ответа через Tor 45 с,
    /// напрямую — 20 с (`NetworkRoute`): ожидание — с запасом на круг.
    private static let torWait: UInt32 = 20
    private static let directWait: UInt32 = 12

    private func startWaiter() {
        guard waiter == nil else { return }
        waiter = Task { [weak self] in
            while !Task.isCancelled {
                guard let pause = await self?.waitOnce() else { return }
                if pause > 0 {
                    try? await Task.sleep(nanoseconds: UInt64(pause * 1_000_000_000))
                }
            }
        }
    }

    /// Одно ожидание на узле; возвращает паузу перед следующим, секунды.
    private func waitOnce() async -> Double {
        // Сокет открыт — новое приходит по нему. Сети нет, Tor ещё
        // подключается, база заперта — ждать на узле нечем. Проверки — без
        // сети, раз в пару секунд.
        //
        // 🔐 Свёрнутое приложение не ждёт на узле: ждущий запрос — тот же
        // признак присутствия, что открытый сокет, а сокет в фоне закрыт
        // (Android — через полторы секунды, `NotificationHub`). О новом
        // скажет пуш, а возврат на экран забирает очередь сразу (`hurry`).
        guard UIApplication.shared.applicationState != .background,
              !NotificationSocket.shared.connected, deviceOnline, !mustUpdate,
              let device = CoreStore.shared.deviceId,
              let messenger = try? CoreStore.shared.current()
        else { return 2 }
        let route = NetworkRoute.current
        guard route != .closed else { return 2 }
        let wait = route == .direct ? Self.directWait : Self.torWait
        let started = Date()
        let report: FfiReceived
        do {
            report = try await Background.run {
                try messenger.receiveMessagesWaiting(deviceId: device, waitSecs: wait,
                                                     nowMillis: CoreStore.nowMillis)
            }
        } catch {
            // Сбой показывает обычный приём (`receiveNow`), здесь — пауза:
            // 2, 5, 10 с.
            waitWorks = false
            waitFailures += 1
            return waitFailures == 1 ? 2 : (waitFailures == 2 ? 5 : 10)
        }
        // Связь вернулась после сбоев (цепочка Tor перестроилась без смены
        // сети): очередь отправки за это время отложила повтор до минуты —
        // неотправленное в путь сейчас, а не к её паузе.
        if waitFailures > 0 { Outbox.shared.kick() }
        waitFailures = 0
        // Сервер ответил — связь есть, даже если ответ пуст: «Нет связи» от
        // прошлых сбоев приёма больше не правда. Прежде её снимал только
        // ответ с конвертами, и с закрытым сокетом (iOS через Tor) полоса
        // говорила «Нет связи» до следующего обычного приёма — до минуты.
        NetworkController.shared.requestSucceeded()
        forgetFailures()
        setLastError(nil)
        if report.envelopes > 0 {
            quickEmpties = 0
            // Новое — на экран сразу, доделки приёма и квитанции — следом,
            // в фоне (`afterReceiving`).
            if report.accepted > 0 {
                // Отсюда экран переписки считает «пришло → показано».
                noteArrival()
                if Date().timeIntervalSince(photosCheckedAt) > 3 {
                    photosCheckedAt = Date()
                    Task { await PhotoStore.shared.reloadChats() }
                }
            }
            afterReceiving(messenger: messenger, device: device)
            revision += 1
            waitWorks = true
            // Ни одного нового сообщения — служебные конверты либо уже
            // принятые, чьё подтверждение ещё в пути (узел отдаёт их снова,
            // пока не узнает): полсекунды, а не запрос за запросом по кругу.
            return report.accepted > 0 ? 0 : 0.5
        }
        // Пусто сразу — узел ожидания не знает (прежняя версия) или
        // конверты забрал соседний приём того же телефона (открытие чата,
        // возврат на экран; узел до 1.3.8 отвечал тогда пустым досрочно).
        // Второе — обычное дело: прежде и после него ожидание замолкало на
        // 10 с, и новое всё это время шло только пушем. Теперь «не умеет
        // ждать» — лишь трижды подряд, а до того пауза в секунду.
        if Date().timeIntervalSince(started) < Double(wait) / 2 {
            quickEmpties += 1
            guard quickEmpties >= 3 else { return 1 }
            waitWorks = false
            return 10
        }
        quickEmpties = 0
        waitWorks = true
        return 0
    }

    /// Ждать текущий интервал — или раньше, если позвали `hurry()`.
    ///
    /// 🔋 Будильник снимается вместе с паузой. Прежде разбуженная раньше
    /// срока пауза оставляла его тикать, и он обрывал какую-нибудь из
    /// следующих: каждый зов `hurry()` стоил потом ещё одного запроса.
    private func pause() async {
        let seconds = interval
        let alarm = Task { [weak self] in
            try? await Task.sleep(nanoseconds: UInt64(seconds * 1_000_000_000))
            guard !Task.isCancelled else { return }
            self?.fire()
        }
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            wake = continuation
        }
        alarm.cancel()
    }

    private func fire() {
        wake?.resume()
        wake = nil
    }

    /// Опросить сейчас и вернуться к частому опросу: человек что-то
    /// сделал или приложение снова на экране.
    func hurry() {
        interval = Self.fastInterval
        // Приём идёт — цикл не ждёт будильника, и зов потерялся бы:
        // приём повторится сразу после текущего (`receiveOnce`).
        if receiving != nil { again = true }
        fire()
    }

    func stop() {
        NotificationSocket.shared.stop()
        PerfReports.shared.stop()
        loop?.cancel()
        loop = nil
        waiter?.cancel()
        waiter = nil
        waitWorks = false
        fire()
    }

    /// Идущий приём. Второй одновременно не запускается: цикл, открытый
    /// чат и «потянули вниз» просили очередь каждый сам, и одинаковые
    /// запросы вставали друг за другом — лишняя работа радио.
    @ObservationIgnored private var receiving: Task<Void, Never>?

    /// Забрать очередь сейчас (потянули список вниз, открыли чат).
    /// Приём уже идёт — дождаться его, а не начинать ещё один.
    func receiveOnce() async {
        if let receiving {
            // Позвали посреди приёма (уведомление сокета о новом конверте):
            // идущий приём мог забрать очередь до него — после него ещё
            // один. Прежде такой зов терялся, и сообщение ждало следующего
            // опроса — до минуты при открытом сокете.
            again = true
            await receiving.value
            return
        }
        repeat {
            again = false
            let task = Task { await self.receiveNow() }
            receiving = task
            await task.value
            receiving = nil
        } while again
    }

    /// Когда последний раз перечитывали фото собеседников.
    @ObservationIgnored private var photosCheckedAt = Date.distantPast
    /// Идёт сетевое «после приёма» (`afterReceiving`).
    @ObservationIgnored private var postReceiveRunning = false
    /// Пока шло — пришло ещё: пройти снова сразу после.
    @ObservationIgnored private var postReceiveAgain = false
    /// Сервер принимает подтверждения приёма кадром сокета (`FfiPushed.socketAcks`).
    @ObservationIgnored private var socketAcks = false

    /// Звали ли приём, пока он шёл.
    @ObservationIgnored private var again = false

    private func receiveNow() async {
        guard let device = CoreStore.shared.deviceId,
              let messenger = try? CoreStore.shared.current() else { return }
        let network = NetworkController.shared
        // Ядро спрашивается в фоне: см. NetworkController.cached.
        _ = try? await Background.run { network.ensureRoute() }
        // Tor ещё подключается — запрос всё равно не ушёл бы (маршрут
        // закрыт), и ход подключения показывает полоса сама.
        //
        // 🔴 Прежде сюда писался текст «Подключение к Tor… N%» как ошибка
        // приёма. Tor подключился — а «ошибка» ещё лежит, и полоса
        // показывала «Нет связи с сервером», пока не пройдёт следующий
        // приём (запись экрана 2026-12-16: «Nessuna connessione» сразу
        // после «Tor tramite bridge… 85%»). Сбои, бывшие до подключения,
        // к новому маршруту отношения не имеют — счёт заново.
        if network.isConnectingTor {
            forgetFailures()
            setLastError(nil)
            return
        }
        do {
            // Только забрать и сохранить: доделки приёма (сверка журнала
            // ключей, история своим устройствам, копии своим — сеть) идут
            // следом, в фоне (`afterReceiving` → `afterReceive`). Прежде
            // (`receiveMessagesReport`) пришедшее лежало в базе, а экран
            // ждал и их — через Tor секунды: «долго обновляет новые
            // сообщения» (владелец, 2026-12-15).
            let report = try await Background.run {
                try messenger.receiveMessagesWaiting(deviceId: device, waitSecs: 0,
                                                     nowMillis: CoreStore.nowMillis)
            }
            let received = report.accepted
            if let at = returnedAt {
                returnedAt = nil
                perfAppEvent(event: .caughtUp, value: elapsedMillis(since: at))
            }
            network.requestSucceeded()
            forgetFailures()
            setLastError(nil)
            // Сервер отвечает — очередь отправки в путь (если что-то ждёт).
            Outbox.shared.kick()
            // Сеть есть — дошёл ли токен уведомлений до сервера.
            Push.shared.retryPending()
            // И токен, по которому запертое приложение заберёт следующее.
            LockedInbox.shared.register()
            WakeKeeper.shared.refreshExcerpt()
            // Новое уже сохранено и сейчас покажется; подтверждение сервера и
            // две галочки собеседнику — следом, в фоне (`afterReceiving`).
            afterReceiving(messenger: messenger, device: device)
            // Фото собеседников: пришло новое — с сообщением, а то и одно.
            if received > 0 || Date().timeIntervalSince(photosCheckedAt) > 30 {
                photosCheckedAt = Date()
                Task { await PhotoStore.shared.reloadChats() }
            }
            if received > 0 {
                revision += 1
                interval = Self.fastInterval
            } else {
                // Пришли одни служебные конверты — кнопки бота под уже
                // показанным сообщением, квитанции: экран перечитывается,
                // иначе кнопка появлялась только после повторного входа.
                if report.envelopes > 0 { revision += 1 }
                if NotificationSocket.shared.connected || waitWorks {
                    // Сокет открыт или узел держит ожидание (`waitOnce`) —
                    // новое придёт сразу и без частого опроса.
                    interval = Self.socketInterval
                } else {
                    interval = chatsOpen > 0 ? Self.chatInterval : min(ceiling, interval * 1.5)
                }
            }
        } catch {
            if updateRequired() {
                mustUpdate = true
                interval = Self.slowInterval
                return
            }
            network.requestFailed()
            failuresInRow += 1
            let since = failingSince ?? Date()
            failingSince = since
            // 🔋 Сети нет вовсе — не опрашивать каждые несколько секунд:
            // вернувшаяся сеть разбудит приём сама (`NetworkController`).
            if !deviceOnline {
                interval = Self.offlineInterval
                setLastError(L10n.t("Нет связи с сервером", "No connection", "Nessuna connessione"))
                return
            }
            // Один сбой через Tor — обычное дело (цепочка перестроилась):
            // повтор почти сразу и без «Нет связи». Прежде одна ошибка
            // держала «Нет связи» до следующего удачного приёма — до минуты,
            // хотя Tor уже был подключён.
            //
            // ⚡ И повтор — через секунду-две, а не через четыре: человек
            // смотрит на экран, а вторая попытка почти всегда проходит.
            // «Нет связи» от этого раньше не появляется.
            if failuresInRow < 2 || Date().timeIntervalSince(since) < Self.fastInterval {
                interval = failuresInRow < 2 ? 1 : 2
                return
            }
            // Через Tor сбой подряд — чаще всего перестройка цепочки, секунды.
            // Первые попытки — быстро: «Нет связи» не должна висеть минуту,
            // когда связь уже вернулась. Дальше — реже: при действительно
            // недоступном сервере поток повторов не нужен ни батарее, ни ему.
            interval = failuresInRow < 6 ? Self.chatInterval : min(Self.errorInterval, interval * 1.5)
            setLastError(ClockCheck.off
                ? L10n.t("Неверное время на телефоне", "Phone clock is wrong", "L’orologio del telefono è sbagliato")
                : L10n.t("Нет связи с сервером", "No connection", "Nessuna connessione"))
        }
    }

    /// Сетевое после приёма: подтверждение серверу (чтобы не прислал эти же
    /// снова), две галочки собеседнику, доделки (`afterReceive`: каждый шаг
    /// идёт в сеть, только если ему есть что делать).
    ///
    /// По одному проходу за раз. Прежде каждое входящее запускало своё:
    /// серия из сотен сообщений — сотни запросов через Tor (подтверждение,
    /// квитанция и доделки на каждое), и они толкались с отправкой самого
    /// человека за ядро и цепочки. Подтверждения и квитанции копятся в ядре:
    /// следующий проход уносит всё, что пришло, пока шёл этот.
    private func afterReceiving(messenger: Messenger, device: String) {
        if postReceiveRunning {
            postReceiveAgain = true
            return
        }
        postReceiveRunning = true
        Task {
            repeat {
                postReceiveAgain = false
                // Подтверждение — по сокету, без запроса, если сервер так
                // принимает.
                if socketAcks { await acknowledgeOverSocket(messenger) }
                let named = (try? await Background.run {
                    // Две галочки собеседнику — раньше подтверждения запросом:
                    // прежде собеседник ждал ещё и его круг (через Tor — секунды).
                    _ = try? messenger.sendDeliveryReceipts(nowMillis: CoreStore.nowMillis)
                    // Что не ушло по сокету (или сервер прежний) — запросом.
                    _ = try? messenger.flushAcknowledgements(deviceId: device, nowMillis: CoreStore.nowMillis)
                    return (try? messenger.afterReceive(nowMillis: CoreStore.nowMillis)) ?? false
                }) ?? false
                // Имя нового собеседника сверено с сервером: чат в списке —
                // с именем сейчас, а не со следующим сообщением.
                if named { revision += 1 }
            } while postReceiveAgain
            postReceiveRunning = false
        }
    }

    /// Подтверждения приёма кадрами сокета (`{"ack":[…]}`). Кадр не ушёл —
    /// подтверждения возвращаются в ядро и уходят запросом следом.
    private func acknowledgeOverSocket(_ messenger: Messenger) async {
        while let acks = try? await Background.run({ try messenger.takeSocketAcks() }) {
            if await NotificationSocket.shared.send(text: acks.frame) { continue }
            _ = try? await Background.run { try messenger.returnSocketAcks(ids: acks.ids) }
            return
        }
    }

    /// ⚡ Конверты, присланные прямо по сокету (сервер с 1.3): расшифровка
    /// и сохранение без запроса за очередью — через Tor это минус круг
    /// запроса на каждое входящее. Подтверждение серверу и квитанции
    /// «доставлено» — следом, в фоне: показ их не ждёт.
    func receivePushed(_ json: String) async {
        guard let device = CoreStore.shared.deviceId,
              let messenger = try? CoreStore.shared.current() else { return }
        let pushed: FfiPushed
        do {
            pushed = try await Background.run {
                try messenger.receivePushed(deviceId: device, json: json, nowMillis: CoreStore.nowMillis)
            }
        } catch {
            // Не разобралось — обычный приём запросом.
            hurry()
            return
        }
        serverReachable()
        socketAcks = pushed.socketAcks
        if pushed.envelopes > 0 {
            afterReceiving(messenger: messenger, device: device)
            // Фото собеседников — не на каждое сообщение пачки: не чаще раза
            // в 3 секунды (новый собеседник увидит фото почти сразу).
            if pushed.accepted > 0, Date().timeIntervalSince(photosCheckedAt) > 3 {
                photosCheckedAt = Date()
                Task { await PhotoStore.shared.reloadChats() }
            }
            // Перечитать всегда: пришедшее могло быть кнопками бота или
            // квитанцией, а не сообщением.
            revision += 1
        }
        // Не уместилось в пачку — остальное запросом, сразу.
        if pushed.more { hurry() }
    }

    /// Разобрана копилка запертого приложения (`LockedInbox`): новое уже в
    /// базе — показать. Подтверждения и квитанции — с первым приёмом.
    func spoolOpened() {
        revision += 1
        Task { await PhotoStore.shared.reloadChats() }
    }

    /// Очередь отправки что-то доставила или пометила «не отправлено»:
    /// экраны перечитывают, приём не торопится (он здесь ни при чём).
    func outboxChanged() {
        revision += 1
    }

    /// Что-то поменялось локально (отправили, приняли запрос).
    func touch() {
        revision += 1
        hurry()
    }

    /// Сбоев приёма подряд: «Нет связи» — только со второго.
    private var failuresInRow = 0
    /// Когда начались сбои подряд; `nil` — их нет.
    private var failingSince: Date?

    /// Сервер ответил (или путь к нему строится заново) — счёт с начала.
    private func forgetFailures() {
        failuresInRow = 0
        failingSince = nil
    }

    /// Сервер ответил по другому пути (сокет уведомлений открыт): связь
    /// есть — старая ошибка приёма больше не правда.
    func serverReachable() {
        forgetFailures()
        Outbox.shared.kick()
        setLastError(nil)
    }

    /// Счётчик «прочитано»: чат открыли — значки списка и вкладки гаснут.
    /// Отдельно от `revision`: на неё подписан сам чат, и отметка
    /// «прочитано» по ней перечитывала бы чат по кругу.
    private(set) var readRevision = 0

    func readChanged() {
        readRevision += 1
    }
}

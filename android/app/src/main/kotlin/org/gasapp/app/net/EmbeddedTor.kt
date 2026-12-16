// SPDX-License-Identifier: Apache-2.0

package org.gasapp.app.net

import android.content.Context
import android.net.Uri
import java.io.File
import java.net.Authenticator
import java.net.PasswordAuthentication
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import org.gasapp.app.BuildConfig
import uniffi.gasapp.FfiTorSettings
import uniffi.gasapp.FfiTorStatus
import uniffi.gasapp.embeddedTorStatus
import uniffi.gasapp.fetchTorBridges
import uniffi.gasapp.startEmbeddedTor
import uniffi.gasapp.stopEmbeddedTor
import uniffi.gasapp.validateTorBridges

/**
 * Встроенный Tor (Arti в ядре, `gasapp-tor`) — вместо Orbot.
 *
 * Ядро поднимает SOCKS5-мост на 127.0.0.1 со случайным портом;
 * [NetworkProxy] направляет туда всю сеть приложения — так же, как
 * прежде на Orbot. TLS и пиннинг остаются платформенными и идут
 * сквозь Tor до самого сервера.
 *
 * 🔐 Мост пускает только к серверу GasApp: локальный адрес на Android
 * общий для всех приложений, и без этого ограничения любое из них
 * пользовалось бы нашим Tor.
 *
 * # Мосты
 *
 * Там, где Tor блокируют, он подключается через мосты WebTunnel
 * (клиент — в ядре, без сторонних программ). Смена мостов перезапускает
 * Tor, и порт может смениться — поэтому порт всегда берётся отсюда,
 * а не запоминается.
 *
 * **Мосты без участия человека** — лестница:
 * 1. напрямую;
 * 2. если за [SLOW_MS] не вышло или бутстрап застрял — через мосты сборки
 *    (`assets/tor/bridges.txt`, см. задачу `gasappBridges`) и свежие; это
 *    запоминается ([KEY_BUILTIN]), и следующий запуск сразу идёт через
 *    мосты, без прямой попытки, которая там, где Tor блокируют, выдаёт
 *    его провайдеру;
 * 3. одновременно — **свежие мосты от Tor Project** (moat, [refreshFresh]):
 *    встроенные со временем попадают в списки цензора, а moat раздаёт
 *    новые без капчи. Они запоминаются ([KEY_FRESH]) и идут первыми;
 *    если Tor ещё не подключился, он перезапускается с ними.
 *
 * Лишь если и это не помогло, человеку предлагают свои мосты
 * ([needsUserBridges]). Свои мосты человека дополняются автоматическими —
 * чем больше мостов, тем труднее заблокировать все.
 *
 * 🔐 moat — служба Tor Project, запрос идёт через CDN (meek): сервер
 * GasApp не участвует. Tor Project видит адрес устройства (как у Tor
 * Browser), страна ему не передаётся; провайдер — HTTPS к крупному сайту.
 *
 * # Onion-адрес сервера
 *
 * Если сборка знает onion-сервис сервера ([BuildConfig.GASAPP_SERVER_ONION]),
 * мост ведёт соединения к серверу туда: без выходного узла, и сервер
 * достижим даже без публичного адреса. TLS и пиннинг — прежние.
 *
 * # Прогрев
 *
 * Подключение к сети Tor занимает секунды. Чтобы они не ложились
 * на первый запрос, Tor запускается заранее: на экране регистрации
 * и при старте приложения, если в прошлый раз выбран Tor без мостов
 * ([rememberPrewarm]). С мостами заранее не запускается: до открытия
 * базы их не прочитать, а прямая попытка там, где Tor блокируют,
 * лишь выдала бы её провайдеру.
 */
object EmbeddedTor {

    /** Порт моста; 0 — не запущен. */
    @Volatile
    private var port: Int = 0

    /**
     * Мосты, введённые до появления базы (на экране регистрации).
     *
     * [org.gasapp.app.core.Core.open] сохраняет их в новую базу **до**
     * применения режима сети. Иначе Tor на миг перезапустился бы без
     * мостов — прямой попыткой, которая там, где Tor блокируют, выдаёт
     * его провайдеру.
     */
    @Volatile
    private var pendingBridges: String? = null

    /** Запоминает мосты, введённые до появления базы. */
    fun setPendingBridges(text: String?) {
        pendingBridges = text?.takeIf { it.isNotBlank() }
    }

    /** Забирает мосты, введённые до появления базы. */
    fun takePendingBridges(): String? = pendingBridges.also { pendingBridges = null }

    /** Строки отложенных мостов — для запуска Tor до появления базы. */
    fun pendingBridgeLines(): List<String> =
        pendingBridges?.lines()?.map { it.trim() }?.filter { it.isNotEmpty() }.orEmpty()

    /**
     * Запускает Tor с этими мостами (или перезапускает с другими)
     * и возвращает порт моста.
     *
     * Возвращается сразу: подключение к сети Tor идёт в фоне, а
     * соединение, пришедшее раньше, ждёт его. 0 — запустить не удалось;
     * тогда [NetworkProxy] закрывает сеть, а не идёт напрямую.
     */
    @Synchronized
    fun ensureStarted(context: Context, bridges: List<String>): Int {
        val server = Uri.parse(BuildConfig.GASAPP_SERVER_URL)
        val host = server.host ?: return 0
        val serverPort = if (server.port > 0) server.port else DEFAULT_HTTPS_PORT

        val automatic = automaticBridges(context)
        val effective = when {
            // Свои мосты — вместе с автоматическими: больше мостов, больше
            // шансов, что хоть часть не заблокирована.
            bridges.isNotEmpty() -> (bridges + automatic).distinct()
            usesBuiltin(context) && automatic.isNotEmpty() -> automatic
            else -> emptyList()
        }
        lastUserBridges = bridges

        // Отсчёт «долго подключается» для подсказки о своих мостах
        // ([needsUserBridges]) — и с новой попытки, а не только со смены
        // мостов: прежде он шёл от первого запуска процесса, и любая
        // минутная потеря готовности часы спустя выглядела блокировкой.
        val wasRunning = status().running

        val noBackup = context.applicationContext.noBackupFilesDir
        val tor = File(noBackup, "tor")

        val pins = ServerPins.read(context)
        port = runCatching {
            startEmbeddedTor(
                FfiTorSettings(
                    // 🔐 Всё — в no_backup: охранные узлы постоянны для
                    // устройства, и по ним устройство узнаётся, так что
                    // в резервную копию Android им нельзя.
                    stateDir = File(tor, "state").path,
                    cacheDir = File(tor, "cache").path,
                    // Arti проверяет права на каталоги. Системные каталоги
                    // приложения (no_backup, cache) открыты на запись группе
                    // приложения, и проверку не прошли бы, хотя чужим
                    // приложениям они недоступны (UID и SELinux). Поэтому
                    // no_backup и его предки не проверяются, а каталоги
                    // Tor внутри него Arti создаёт сам и проверяет целиком.
                    trustedPrefix = noBackup.path,
                    serverHost = host,
                    serverPort = serverPort.toUShort(),
                    bridges = effective,
                    serverOnion = BuildConfig.GASAPP_SERVER_ONION.ifBlank { null },
                    // Onion-адреса сайтов мини-приложений (SITE_ONIONS
                    // в tools/release.conf): магазин открывается без выходного узла.
                    siteOnions = BuildConfig.GASAPP_SITE_ONIONS
                        .split(',')
                        .map { it.trim() }
                        .filter { it.isNotEmpty() },
                    // TLS до сервера с этими пинами ведёт мост и открывает его
                    // заранее (`frontBase`): отправка — круг через Tor вместо двух.
                    pins = pins.pins,
                    pinsExpireMillis = pins.expireMillis,
                ),
            ).toInt()
        }.getOrDefault(0)

        if (port != 0) installAuthenticator()

        // Отсчёт «долго подключается» — заново при каждой смене пути и
        // каждом новом запуске.
        if (effective != lastEffective || !wasRunning) {
            lastEffective = effective
            startedAt = System.currentTimeMillis()
        }

        // Следить, не заблокирован ли Tor: напрямую — перейти на мосты,
        // с мостами — добыть свежие.
        if (port != 0) watchForBlocking(context.applicationContext)

        return port
    }

    /** Мосты без участия человека: свежие от moat — первыми, затем сборки. */
    private fun automaticBridges(context: Context): List<String> =
        (freshBridges(context) + builtinBridges(context)).distinct()

    /** Свежие мосты от moat, полученные раньше, — только годные строки. */
    private fun freshBridges(context: Context): List<String> =
        prefs(context).getString(KEY_FRESH, null).orEmpty()
            .lines()
            .map { it.trim() }
            .filter { line -> line.isNotEmpty() && runCatching { validateTorBridges(line) }.getOrDefault(false) }

    /**
     * Спрашивает у moat свежие мосты и запоминает их.
     *
     * Не чаще раза в [FRESH_RETRY_MS]: moat — чужая служба, и частые
     * запросы с одного адреса ни к чему. Блокирует до двух минут — звать
     * только из фона.
     *
     * @return появились ли мосты, которых ещё не было.
     */
    private fun refreshFresh(context: Context): Boolean {
        val now = System.currentTimeMillis()
        if (now - lastFreshAttempt < FRESH_RETRY_MS) return false
        lastFreshAttempt = now

        val known = automaticBridges(context).toSet()
        // 🔐 Без страны: moat отдаёт общий набор стран с блокировкой
        // (он один для России, Ирана и Китая). Страна сети, переданная
        // Tor Project, — это местоположение, отданное третьей стороне,
        // а выигрыша от неё сейчас нет.
        val fetched = runCatching { fetchTorBridges(null) }
            .getOrDefault(emptyList())
        if (fetched.isEmpty()) return false

        // Новые — первыми; прежние свежие остаются, пока не вытеснены.
        val kept = (fetched + freshBridges(context)).distinct().take(MAX_FRESH)
        prefs(context).edit().putString(KEY_FRESH, kept.joinToString("\n")).apply()

        return fetched.any { it !in known }
    }

    /** Время последнего запроса к moat в этом процессе. */
    @Volatile
    private var lastFreshAttempt: Long = 0L

    /** Свои мосты человека последнего запуска — для перезапуска со свежими. */
    @Volatile
    private var lastUserBridges: List<String> = emptyList()

    /**
     * Встроенные мосты сборки — только годные строки.
     *
     * Каждая проверяется ядром по отдельности: одна испорченная строка
     * иначе отвергла бы весь список, и Tor не запустился бы вовсе.
     */
    fun builtinBridges(context: Context): List<String> =
        builtinCache ?: runCatching {
            context.applicationContext.assets.open(BUILTIN_BRIDGES_ASSET)
                .bufferedReader(Charsets.UTF_8)
                .use { it.readLines() }
        }
            .getOrDefault(emptyList())
            .map { it.trim() }
            .filter { it.isNotEmpty() && !it.startsWith("#") }
            .filter { line -> runCatching { validateTorBridges(line) }.getOrDefault(false) }
            .also { builtinCache = it }

    @Volatile
    private var builtinCache: List<String>? = null

    /** Мосты последнего запуска и его время — для отсчёта блокировки. */
    @Volatile
    private var lastEffective: List<String>? = null

    @Volatile
    private var startedAt: Long = 0L

    /**
     * Пора ли предложить человеку свои мосты.
     *
     * Только когда Tor не подключается, а приложению помочь нечем:
     * автоматических мостов нет либо Tor уже идёт через них, и свежих
     * от moat не нашлось. Пока приложение само может переключиться или
     * ищет свежие мосты — не предлагает: предложение раньше времени
     * только сбивало бы.
     */
    fun needsUserBridges(context: Context): Boolean {
        val status = status()
        val blocked = looksBlocked(status, startedAt)

        return blocked && !refreshing &&
            (status.bridges || automaticBridges(context).isEmpty())
    }

    /**
     * Шёл ли Tor в прошлый раз через мосты без участия человека.
     *
     * Помнится [BRIDGES_FOR_MS], дальше — снова напрямую; решение прежних
     * сборок (без срока) снимается однажды ([KEY_RECHECK]). 🔴 Прежде —
     * навсегда: один обрыв связи при подключении — и телефон там, где Tor
     * не блокируют, навсегда ходил через чужие перегруженные мосты
     * (запись экрана из Италии 2026-12-16). Если и правда блокируют,
     * сторож вернёт мосты за [SLOW_MS]. 🔐 Цена — раз в неделю прямая
     * попытка: провайдер видит попытку подключиться к Tor.
     */
    fun usesBuiltin(context: Context): Boolean {
        val prefs = prefs(context)
        if (!prefs.getBoolean(KEY_BUILTIN, false)) return false
        val decided = prefs.getLong(KEY_BUILTIN_AT, 0L)
        val recheck = !prefs.getBoolean(KEY_RECHECK, false)
        val expired = decided > 0L && System.currentTimeMillis() - decided > BRIDGES_FOR_MS
        if (!recheck && !expired) return true
        prefs.edit().putBoolean(KEY_RECHECK, true).putBoolean(KEY_BUILTIN, false).apply()
        return false
    }

    /** Tor понадобились мосты: дальше через них — [BRIDGES_FOR_MS] с этой минуты. */
    private fun rememberBuiltin(context: Context) {
        val prefs = prefs(context)
        if (prefs.getBoolean(KEY_BUILTIN, false)) return
        prefs.edit()
            .putBoolean(KEY_BUILTIN, true)
            .putLong(KEY_BUILTIN_AT, System.currentTimeMillis())
            .putBoolean(KEY_RECHECK, true)
            .apply()
    }

    /**
     * Следит за подключением, пока Tor не готов, и при признаках
     * блокировки идёт дальше по лестнице: напрямую — на мосты, с мостами —
     * за свежими к moat.
     *
     * Один сторож на процесс: повторный запуск прежнего не дублирует.
     * Перезапуск Tor изнутри сторожа сторожа не дублирует тоже.
     */
    private fun watchForBlocking(context: Context) {
        if (watcher?.isActive == true) return

        watcher = watchScope.launch {
            // Блокировка — подключение не движется, а не «идёт долго»: отсчёт
            // от последнего роста процента. 🔴 Без сети, в фоне (Doze режет
            // сеть свёрнутому) и со сбитыми часами Tor стоит не из-за
            // блокировки — мосты не помогли бы, а запомнились бы.
            var lastPercent = -1
            var progressAt = System.currentTimeMillis()
            while (true) {
                delay(WATCH_MS)
                val status = status()

                // Остановлен или готов — следить не за чем.
                if (!status.running || status.ready) return@launch
                val now = System.currentTimeMillis()
                if (status.percent.toInt() > lastPercent) {
                    lastPercent = status.percent.toInt()
                    progressAt = now
                }
                if (NetworkWatch.offline || !AppVisibility.onScreen || ClockCheck.off) {
                    progressAt = now
                    continue
                }
                if (!status.stalled && now - progressAt <= SLOW_MS) continue
                lastPercent = -1
                progressAt = now

                if (!status.bridges) {
                    // Напрямую не выходит — сразу на мосты, какие есть,
                    // а свежие ищутся уже во время их попытки.
                    rememberBuiltin(context)
                    if (automaticBridges(context).isNotEmpty()) ensureStarted(context, emptyList())
                }

                refreshing = true
                val fresh = try {
                    refreshFresh(context)
                } finally {
                    refreshing = false
                }

                when {
                    fresh && !status().ready -> ensureStarted(context, lastUserBridges)
                    // С мостами, и свежих нет — дальше только мосты человека.
                    !fresh && status().bridges -> return@launch
                }
            }
        }
    }

    @Volatile
    private var watcher: Job? = null

    /** Идёт запрос к moat — предлагать свои мосты рано. */
    @Volatile
    private var refreshing = false

    private val watchScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    /**
     * Ставит [BridgeAuthenticator] источником паролей процесса.
     *
     * Платформенный SOCKS (libcore, OpenJDK) спрашивает пароль SOCKS5
     * у [Authenticator]. Повторная установка того же объекта безвредна.
     */
    fun installAuthenticator() {
        Authenticator.setDefault(BridgeAuthenticator)
    }

    /**
     * 🔐 Отдаёт пароль моста — только для SOCKS на 127.0.0.1 и только
     * на портах запущенного моста (Tor либо прямого подключения,
     * [DirectFront]). Любой другой запрос пароля (другой хост, другой порт,
     * HTTP) — `null`: пароль моста никуда больше не уходит.
     */
    private object BridgeAuthenticator : Authenticator() {
        override fun getPasswordAuthentication(): PasswordAuthentication? {
            if (requestingProtocol?.startsWith("SOCKS", ignoreCase = true) != true) return null
            if (requestingHost != BRIDGE_HOST) return null

            DirectFront.current()?.let { direct ->
                if (requestingPort == direct.port.toInt()) {
                    return PasswordAuthentication(direct.socksUsername, direct.socksPassword.toCharArray())
                }
            }

            val status = status()
            val ours = status.running &&
                (requestingPort == status.port.toInt() || requestingPort == status.isolatedPort.toInt())

            return if (ours) {
                PasswordAuthentication(status.socksUsername, status.socksPassword.toCharArray())
            } else {
                null
            }
        }
    }

    /** Останавливает Tor: выбран другой способ выхода в сеть. */
    @Synchronized
    fun stop() {
        runCatching { stopEmbeddedTor() }
        port = 0
    }

    /** Когда начались сбои приёма подряд при «готовом» Tor; 0 — сбоев нет. */
    @Volatile
    private var failingSince = 0L

    @Volatile
    private var failures = 0

    /** Последний перезапуск из-за молчания сервера. */
    @Volatile
    private var lastHeal = 0L

    /** Последний сбой приёма: сбой много позже прошлого — новый счёт. */
    @Volatile
    private var lastFailure = 0L

    /** Перезапусков подряд без удачного приёма между ними ([restartGap]). */
    @Volatile
    private var healStreak = 0

    /** Приём удался — сервер отвечает. */
    fun requestSucceeded() {
        failures = 0
        failingSince = 0L
        healStreak = 0
    }

    /**
     * Приём не удался. Через Tor один-два сбоя — обычное дело (цепочка
     * перестраивается сама), но если при «готовом» Tor сервер молчит
     * [SILENT_RESTART_MS] — Tor заново (с кэшем каталога это секунды).
     *
     * 🔴 Прежде не перезапускался вовсе: умер мост или охранный узел — а
     * Tor по-прежнему «готов», и связи не было до смены сети. На записи
     * экрана 2026-12-16 (iPhone, та же логика) перезапуск лечил за 5 с.
     * Без сети у телефона перезапуск ничего не даст — и не считается.
     * Блокирует (остановка и запуск Tor) — звать не из главного потока.
     */
    fun requestFailed(context: Context) {
        if (NetworkWatch.offline) return
        val status = status()
        if (!status.running || !status.ready) return
        val now = System.currentTimeMillis()
        // Сбой много позже прошлого — не продолжение того же молчания: между
        // ними был фон, сон телефона или тишина без запросов. 🔴 Прежде
        // один сбой до фона и один после возвращения через час давали
        // «сервер молчит час» — и Tor перезапускался ровно тогда, когда сам
        // перестраивал цепочки.
        if (now - lastFailure > FAILURE_GAP_MS) {
            failures = 0
            failingSince = 0L
        }
        lastFailure = now
        failures++
        if (failingSince == 0L) failingSince = now
        if (failures < 2 || now - failingSince < SILENT_RESTART_MS || now - lastHeal < restartGap()) return
        restartForHeal(context, now)
    }

    /**
     * Пауза до следующего перезапуска: минута, а если перезапуск не помог
     * (сбои идут и после него) — вдвое дольше, до 8 минут. Недоступен,
     * бывает, сервер, а не Tor (обновление, перегрузка), и перезапуск раз в
     * минуту у каждого только мешал бы ему подняться.
     */
    private fun restartGap(): Long = RESTART_GAP_MS shl minOf(healStreak, 3)

    @Synchronized
    private fun restartForHeal(context: Context, now: Long) {
        if (now - lastHeal < restartGap()) return
        failures = 0
        failingSince = 0L
        lastHeal = now
        healStreak++
        runCatching { stopEmbeddedTor() }
        ensureStarted(context, lastUserBridges)
    }

    /** Порт запущенного моста; 0 — не запущен. */
    fun port(): Int = port

    /**
     * Порт для анонимных запросов: каждое соединение — своя цепочка
     * Tor. 0 — не запущен.
     */
    fun isolatedPort(): Int = status().isolatedPort.toInt()

    /**
     * Адрес, по которому HTTP и сокет идут через мост **открытым текстом**
     * (`http://api.gasapp.invalid:80`), а TLS до сервера с пиннингом ведёт
     * мост — заранее, вместе с потоком. `null` — TLS ведёт платформа.
     *
     * 🔐 Зона `.invalid` в DNS не существует: мимо моста этот адрес никуда
     * не ведёт, и сбой маршрута не отправит запрос открытым в интернет.
     */
    fun frontBase(): String? {
        val status = status()
        if (status.frontHost.isEmpty() || status.frontPort.toInt() == 0) return null
        return "http://${status.frontHost}:${status.frontPort}"
    }

    /** Состояние подключения — для индикатора. */
    fun status(): FfiTorStatus = runCatching { embeddedTorStatus() }.getOrElse { STOPPED }

    /**
     * Ждёт готовности Tor, сообщая ход в [onProgress].
     *
     * @return готов ли Tor к концу ожидания.
     */
    suspend fun awaitReady(timeoutMs: Long, onProgress: suspend (FfiTorStatus) -> Unit): Boolean {
        val deadline = System.currentTimeMillis() + timeoutMs
        var stoppedSince = 0L

        while (true) {
            val status = status()
            val now = System.currentTimeMillis()
            if (status.ready) return true
            if (now >= deadline) return false

            // Сторож перезапускает Tor с мостами — на миг он не запущен.
            // Остановлен дольше — значит, остановлен всерьёз.
            if (!status.running) {
                if (stoppedSince == 0L) stoppedSince = now
                if (now - stoppedSince > RESTART_GRACE_MS) return false
            } else {
                stoppedSince = 0L
                onProgress(status)
            }
            delay(POLL_MS)
        }
    }

    /**
     * Запоминает, запускать ли Tor при следующем старте приложения
     * до ввода PIN: только если выбран Tor без мостов.
     *
     * Хранится вне зашифрованной базы — её до PIN не открыть. Выдаёт
     * это лишь одно: что приложение ходит через Tor; каталог состояния
     * Tor на том же устройстве выдаёт то же самое.
     */
    fun rememberPrewarm(context: Context, enabled: Boolean) {
        prefs(context).edit().putBoolean(KEY_PREWARM, enabled).apply()
    }

    /**
     * Прогрев при старте приложения, если в прошлый раз выбран Tor.
     *
     * Если Tor в прошлый раз понадобились встроенные мосты — сразу
     * с ними: они в сборке, а не в базе, и до PIN доступны.
     */
    fun prewarmIfChosen(context: Context) {
        if (prefs(context).getBoolean(KEY_PREWARM, false)) {
            ensureStarted(context, emptyList())
        }
    }

    /**
     * Долго ли уже подключается — повод предложить мост.
     *
     * Застрявший бутстрап ([FfiTorStatus.stalled]) — сразу; иначе —
     * после [SLOW_MS] без готовности.
     */
    fun looksBlocked(status: FfiTorStatus, connectingSinceMs: Long): Boolean =
        status.running && !status.ready &&
            (status.stalled || System.currentTimeMillis() - connectingSinceMs > SLOW_MS)

    private fun prefs(context: Context) =
        context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    private val STOPPED = FfiTorStatus(
        running = false,
        ready = false,
        percent = 0u,
        stalled = false,
        port = 0u,
        isolatedPort = 0u,
        bridges = false,
        socksUsername = "",
        socksPassword = "",
        frontHost = "",
        frontPort = 0u,
    )

    private const val DEFAULT_HTTPS_PORT = 443

    /** Адрес моста: петля устройства (как в [NetworkProxy]). */
    private const val BRIDGE_HOST = "127.0.0.1"

    // ⚡ Готовность замечается почти сразу (вызов — чтение состояния).
    private const val POLL_MS = 150L

    /** Сколько «не запущен» считать перезапуском, а не остановкой. */
    private const val RESTART_GRACE_MS = 5_000L

    /** Сколько подключения без готовности считать признаком блокировки. */
    private const val SLOW_MS = 45_000L

    private const val PREFS = "gasapp_network"

    private const val KEY_PREWARM = "tor_prewarm"

    /** Tor понадобились мосты — дальше сразу через них. */
    private const val KEY_BUILTIN = "tor_builtin_bridges"

    /** Когда понадобились мосты (мс с 1970) — для [BRIDGES_FOR_MS]. */
    private const val KEY_BUILTIN_AT = "tor_builtin_bridges_at"

    /** Решение «нужны мосты» прежних сборок снято (сборка 2026-12-16). */
    private const val KEY_RECHECK = "tor_builtin_recheck1"

    /** Сколько помнить, что Tor нужны мосты. */
    private const val BRIDGES_FOR_MS = 7 * 24 * 60 * 60_000L

    /** Столько ни один приём не прошёл при «готовом» Tor — перезапуск. */
    private const val SILENT_RESTART_MS = 20_000L

    /** Перезапуски из-за молчания сервера — не чаще (растёт, [restartGap]). */
    private const val RESTART_GAP_MS = 60_000L

    /** Сбой позже этого после прошлого — новый счёт молчания. */
    private const val FAILURE_GAP_MS = 90_000L

    /**
     * Свежие мосты от moat, строка на мост.
     *
     * Вне зашифрованной базы — они нужны до PIN (прогрев). Выдают они
     * то же, что и мосты внутри APK: что приложение ходит в Tor через мосты.
     */
    private const val KEY_FRESH = "tor_fresh_bridges"

    /** Сколько свежих мостов хранить. */
    private const val MAX_FRESH = 8

    /** Не чаще одного запроса к moat за это время. */
    private const val FRESH_RETRY_MS = 10 * 60_000L

    /** Файл встроенных мостов в assets. */
    private const val BUILTIN_BRIDGES_ASSET = "tor/bridges.txt"

    /** Как часто сторож смотрит на прямое подключение. */
    private const val WATCH_MS = 2_000L
}

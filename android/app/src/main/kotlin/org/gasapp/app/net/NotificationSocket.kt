// SPDX-License-Identifier: Apache-2.0

package org.gasapp.app.net

import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.Socket
import java.net.URI
import java.security.SecureRandom
import java.util.Base64
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import org.gasapp.app.core.Core
import uniffi.gasapp.FfiAppEvent
import uniffi.gasapp.perfAppEvent

/**
 * Потолок задержки переподключения через прокси: 15 секунд.
 *
 * Через Tor цепочки рвутся чаще, и минута ожидания после каждого
 * обрыва означала бы минуту без уведомлений (ADR-024).
 */
private const val PROXIED_MAX_RETRY_MS = 15_000L

/**
 * Ожидание установления соединения сокета.
 *
 * С запасом на построение цепочки Tor.
 */
private const val SOCKET_CONNECT_TIMEOUT_MS = 30_000

/**
 * Сокет уведомлений о новых конвертах.
 *
 * 🔐 Соединение открывает **платформа** через `SSLSocketFactory`,
 * а не Rust и не сторонняя библиотека. Причина та же, что у HTTP:
 * собственный TLS-стек обошёл бы настройки Android — то есть пиннинг
 * из `network_security_config.xml`, системные отзывы сертификатов
 * и корпоративные политики.
 *
 * # Почему рукописный WebSocket
 *
 * В Android нет `java.net.http.WebSocket` (он появился в Java 11,
 * которого на платформе нет), а OkHttp тянет за собой собственный
 * сетевой слой и настраивается отдельно — про эту настройку легко
 * забыть, и тогда пиннинг перестанет применяться молча.
 *
 * Здесь реализована та часть RFC 6455, которая нужна: рукопожатие,
 * чтение текстовых кадров (в том числе составных и длинных) и ответ на
 * ping. Исходящие кадры — ping, pong и подтверждения приёма ([sendText],
 * `{"ack":[…]}`), если сервер их так принимает.
 *
 * # Что приходит по сокету
 *
 * Сами конверты (заголовок `x-gasapp-ws`): `{"envelopes":[…],"more":…}` —
 * тот же шифр, что отдал бы запрос очереди, без круга запроса через Tor.
 * Он уходит в [onPushed] и в системные уведомления не попадает. Сервер
 * прежней версии присылает одно слово `envelope` — тогда [onEnvelope], и
 * очередь забирается запросом.
 *
 * # 🔐 Рукопожатие подписывается
 *
 * Апгрейд начинается обычным `GET`, и в него ставятся те же заголовки
 * подписи, что и в остальные запросы: `x-gasapp-signature`
 * и `x-gasapp-issued-at`. Подпись строит ядро
 * ([uniffi.gasapp.Messenger.socketAuthHeaders]) — приватный ключ наружу
 * не выходит, а подпись привязана к пути и времени и для другого
 * запроса не годится.
 *
 * Прежде рукопожатие было анонимным, и сервер его принимал. Это
 * означало, что поток уведомлений любого устройства открыт кому
 * угодно: «одно слово `envelope`» само по себе безобидно, но **время**
 * его прихода — это и есть метаданные, которые раздел 15 велит
 * не отдавать. Находка внутреннего пентеста, раздел 23.6.
 */
class NotificationSocket(
    private val baseUrl: String,
    private val deviceId: String,
    private val onEnvelope: () -> Unit,
    private val onPushed: (String) -> Unit,
) {

    @Volatile
    private var closedByUs = false

    private var socket: Socket? = null
    private var worker: Thread? = null

    /** Поток вывода открытой сессии; `null` — сессии нет. */
    @Volatile
    private var output: OutputStream? = null

    /**
     * С какого момента (`SystemClock.elapsedRealtime`) сокет подключён
     * и слушает; `0` — не подключён. По нему [NotificationHub] решает,
     * можно ли не спрашивать сервер лишний раз.
     */
    @Volatile
    var connectedSince: Long = 0L
        private set

    /** Открывает соединение в фоновом потоке. */
    fun connect() {
        closedByUs = false

        worker = Thread {
            var delay = MIN_RETRY_MS

            while (!closedByUs) {
                val clean = runCatching { runSession() }.isSuccess
                // В мониторинг: сколько сокет прожил. Короткая жизнь и
                // частые обрывы — это и есть «сообщения приходят
                // с задержкой» (`gasapp-ffi/src/perf.rs`).
                if (connectedSince > 0L) {
                    val lived = android.os.SystemClock.elapsedRealtime() - connectedSince
                    runCatching {
                        perfAppEvent(FfiAppEvent.SOCKET_DOWN, lived.coerceAtLeast(0L).toULong())
                    }
                }
                connectedSince = 0L

                if (closedByUs) {
                    break
                }

                // Задержка растёт от секунды до минуты. Попытки раз
                // в секунду разряжали бы батарею и создавали узнаваемый
                // рисунок трафика; отказ после первой неудачи оставил бы
                // пользователя без уведомлений до перезапуска.
                //
                // Через прокси потолок ниже: цепочки Tor рвутся чаще.
                val ceiling = if (NetworkProxy.isProxied) PROXIED_MAX_RETRY_MS else MAX_RETRY_MS
                delay = if (clean) MIN_RETRY_MS else (delay * 2).coerceAtMost(ceiling)

                // ⚡ Пауза прерывается, как только Tor стал готов: пока он
                // подключался, попытки падали и пауза росла до 15 с — и
                // новые сообщения ждали её уже при готовом Tor.
                val torWasReady = EmbeddedTor.status().ready
                val until = android.os.SystemClock.elapsedRealtime() + delay
                while (!closedByUs && android.os.SystemClock.elapsedRealtime() < until) {
                    runCatching { Thread.sleep(WAKE_CHECK_MS) }
                    if (NetworkProxy.viaEmbeddedTor && !torWasReady && EmbeddedTor.status().ready) {
                        delay = MIN_RETRY_MS
                        // Неотправленное — в путь сразу, не дожидаясь сокета
                        // (как на iOS): очередь, пока Tor подключался,
                        // отложила повтор до минуты, а сокет может и не
                        // открыться.
                        android.os.Handler(android.os.Looper.getMainLooper())
                            .post { org.gasapp.app.core.Outbox.kick() }
                        break
                    }
                }
            }
        }.apply {
            isDaemon = true
            start()
        }
    }

    /**
     * Закрывает соединение.
     *
     * 🔐 Вызывается при уходе приложения в фон: открытый сокет —
     * непрерывный признак присутствия, видимый наблюдателю канала,
     * даже когда по нему ничего не идёт.
     */
    fun close() {
        closedByUs = true
        connectedSince = 0L
        runCatching { socket?.close() }
        socket = null
        worker?.interrupt()
        worker = null
    }

    /** Ведёт одну сессию до разрыва. */
    private fun runSession() {
        // TLS моста встроенного Tor: открытый текст — только до моста, на
        // адрес `.invalid`, который мимо моста никуда не ведёт.
        val front = NetworkProxy.frontBase()
        val uri = URI.create(front ?: baseUrl)
        val secure = uri.scheme == "https"

        // 🔐 Запрет открытого текста из network_security_config на голые
        // сокеты не распространяется: он действует на HTTP-стек платформы.
        // Адрес без https в релизе — ошибка сборки, и сокет не должен
        // молча пойти открытым текстом, пока запросы отказывают.
        if (!secure && front == null && !org.gasapp.app.BuildConfig.DEBUG) {
            throw IOException("сокет уведомлений только по TLS")
        }
        val port = if (uri.port > 0) uri.port else if (secure) DEFAULT_TLS_PORT else DEFAULT_PORT

        // 🔐 Сокет открывается через тот же прокси, что и HTTP: сокет,
        // идущий напрямую при включённом Tor, выдал бы адрес так же,
        // как и запрос. При закрытой сети соединение не открывается.
        val raw = NetworkProxy.connect(uri.host, port, SOCKET_CONNECT_TIMEOUT_MS)

        val connection = if (secure) {
            // Фабрика платформы: она применяет network_security_config,
            // включая пиннинг. Свой SSLContext здесь означал бы отказ
            // от этих проверок. TLS накладывается поверх уже открытого,
            // возможно проксированного, сокета — до сервера, а не до прокси.
            val tls = (SSLSocketFactory.getDefault() as SSLSocketFactory)
                .createSocket(raw, uri.host, port, true) as SSLSocket

            tls.startHandshake()

            // 🔐 Сверка имени хоста с сертификатом.
            //
            // `HttpsURLConnection` сверяет имя сам, а голый `SSLSocket` —
            // нет: прежде сокет уведомлений принимал любой сертификат,
            // прошедший цепочку доверия, с чужим именем. Сверка через
            // HostnameVerifier, а не через SSLParameters, потому что
            // последний путь есть только с Android 7.0, а приложение
            // поддерживает 5.0.
            if (!HttpsURLConnection.getDefaultHostnameVerifier().verify(uri.host, tls.session)) {
                tls.close()
                throw IOException("имя сервера не совпало с сертификатом")
            }

            tls
        } else {
            raw
        }

        socket = connection
        connection.soTimeout = READ_TIMEOUT_MS

        val output = connection.getOutputStream()
        val input = connection.getInputStream()

        val began = android.os.SystemClock.elapsedRealtime()
        handshake(output, input, uri.host, port)
        connectedSince = android.os.SystemClock.elapsedRealtime()
        runCatching {
            perfAppEvent(
                FfiAppEvent.SOCKET_UP,
                (connectedSince - began).coerceAtLeast(0L).toULong(),
            )
        }
        this.output = output
        // ⚡ Сервер отвечает — неотправленное сразу в путь. Сокет открывается
        // заново, как только Tor подключился (пауза выше прерывается), а
        // очередь отправки, пока Tor подключался, отложила повтор до минуты:
        // написанное ждало его, хотя связь уже была. Как на iOS (ada8b3d).
        android.os.Handler(android.os.Looper.getMainLooper()).post { org.gasapp.app.core.Outbox.kick() }

        // ⚡ Свой ping каждые 10 с: ответ сервера — кадр, и живое
        // соединение не молчит дольше таймаута чтения. Мёртвое (оборванная
        // цепочка Tor, сменилась вышка) замечается за 20 с, а не за минуту
        // с лишним, — новые сообщения не ждут столько.
        val pinger = Thread {
            try {
                while (!Thread.currentThread().isInterrupted) {
                    Thread.sleep(CLIENT_PING_MS)
                    sendControl(output, OPCODE_PING, ByteArray(0))
                }
            } catch (_: InterruptedException) {
            } catch (_: IOException) {
                runCatching { connection.close() }
            }
        }.apply {
            isDaemon = true
            start()
        }
        try {
            readFrames(input, output)
        } finally {
            this.output = null
            pinger.interrupt()
        }
    }

    /**
     * Отправляет текстовый кадр в открытую сессию — подтверждения приёма
     * (`{"ack":[…]}`): по сокету, без запроса. Не блокирует надолго: кадр
     * небольшой. `false` — сессии нет или запись не удалась; тогда
     * подтверждения уходят запросом.
     */
    fun sendText(text: String): Boolean {
        val out = output ?: return false
        val payload = text.toByteArray(Charsets.UTF_8)
        if (payload.size > MAX_OUTGOING_TEXT) return false
        return runCatching { writeFrame(out, OPCODE_TEXT, payload) }.isSuccess
    }

    /**
     * Выполняет рукопожатие WebSocket.
     *
     * 🔐 Подпись строится **на каждую сессию заново**, а не один раз
     * при создании объекта: она привязана ко времени выпуска, и сервер
     * отвергает просроченную. Переподключение через час после разрыва
     * предъявило бы подпись часовой давности.
     */
    private fun handshake(
        output: OutputStream,
        input: InputStream,
        host: String,
        port: Int,
    ) {
        val key = ByteArray(WS_KEY_BYTES).also { SecureRandom().nextBytes(it) }
        val encodedKey = Base64.getEncoder().encodeToString(key)

        val path = "/v1/ws/$deviceId"

        // Путь в подписи обязан совпадать со строкой запроса байт в байт:
        // сервер подписывает то, что видит в `parts.uri.path()`.
        val auth = Core.messenger().socketAuthHeaders(deviceId, System.currentTimeMillis())

        val request = buildString {
            append("GET $path HTTP/1.1\r\n")
            append("Host: $host:$port\r\n")
            append("Upgrade: websocket\r\n")
            append("Connection: Upgrade\r\n")
            append("Sec-WebSocket-Key: $encodedKey\r\n")
            append("Sec-WebSocket-Version: 13\r\n")
            // Присылать конверты, а не только уведомление о них.
            append("$PUSH_HEADER: envelopes\r\n")

            auth.forEach { header ->
                append("${header.name}: ${header.value}\r\n")
            }

            append("\r\n")
        }

        output.write(request.toByteArray())
        output.flush()

        val response = readHeaders(input)
        if (!response.contains("101")) {
            // 401 отличается от прочих отказов тем, что повтор его не
            // исправит: подпись не подошла, и следующая попытка
            // построит такую же. Сообщение это различает, иначе в логе
            // виден лишь бесконечный цикл переподключений.
            if (response.contains("401")) {
                throw IOException("сервер отверг подпись рукопожатия сокета")
            }

            throw IOException("сервер отказал в апгрейде до WebSocket")
        }
    }

    /** Читает заголовки ответа до пустой строки. */
    private fun readHeaders(input: InputStream): String {
        val builder = StringBuilder()

        while (!builder.endsWith("\r\n\r\n")) {
            val byte = input.read()
            if (byte < 0) {
                throw IOException("соединение закрыто во время рукопожатия")
            }

            builder.append(byte.toChar())

            if (builder.length > MAX_HEADER_BYTES) {
                throw IOException("заголовки ответа слишком длинные")
            }
        }

        return builder.toString()
    }

    /** Читает кадры до закрытия соединения. */
    private fun readFrames(input: InputStream, output: OutputStream) {
        // Составное сообщение: первый кадр без FIN, дальше — продолжения.
        var message: java.io.ByteArrayOutputStream? = null

        while (!closedByUs) {
            val first = input.read()
            if (first < 0) {
                return
            }

            val opcode = first and OPCODE_MASK
            val fin = (first and FIN_BIT) != 0
            val length = readLength(input)

            // Кадр от сервера не маскируется (RFC 6455), поэтому тело
            // читается как есть.
            val payload = ByteArray(length)
            var read = 0
            while (read < length) {
                val chunk = input.read(payload, read, length - read)
                if (chunk < 0) {
                    return
                }
                read += chunk
            }

            // Текст частями: копится до кадра с FIN, предел — на всё сообщение.
            if ((opcode == OPCODE_TEXT && !fin) || opcode == OPCODE_CONTINUATION) {
                val buffer = if (opcode == OPCODE_TEXT) {
                    java.io.ByteArrayOutputStream().also { message = it }
                } else {
                    message ?: throw IOException("продолжение без начала")
                }
                if (buffer.size() + length > MAX_MESSAGE_BYTES) throw IOException("сообщение сокета слишком длинное")
                buffer.write(payload)
                if (fin) {
                    message = null
                    onText(buffer.toByteArray())
                }
                continue
            }

            when (opcode) {
                OPCODE_TEXT -> onText(payload)
                OPCODE_PING -> {
                    // Управляющий кадр длиннее 125 байт запрещён RFC 6455, и
                    // ответный pong с ним не уложился бы в короткую длину.
                    if (length > MAX_CONTROL_PAYLOAD) throw IOException("ping недопустимой длины")
                    sendPong(output, payload)
                }
                OPCODE_CLOSE -> return
                else -> {}
            }
        }
    }

    /**
     * Текстовое сообщение: конверты (JSON) — в [onPushed], прочее (слово
     * `envelope` от сервера прежней версии) — в [onEnvelope].
     */
    private fun onText(payload: ByteArray) {
        if (payload.isNotEmpty() && payload[0] == '{'.code.toByte()) {
            // Сервер прислал конверты сам: в мониторинг — что путь
            // «мгновенной доставки» работает, а не только опрос.
            runCatching { perfAppEvent(FfiAppEvent.SOCKET_PUSH, 1u) }
            onPushed(String(payload, Charsets.UTF_8))
        } else {
            onEnvelope()
        }
    }

    /** Читает длину полезной нагрузки кадра. */
    private fun readLength(input: InputStream): Int {
        val second = input.read()
        if (second < 0) {
            throw IOException("кадр оборван")
        }

        val short = second and LENGTH_MASK

        return when {
            short < EXTENDED_16 -> short
            short == EXTENDED_16 -> {
                val high = input.read()
                val low = input.read()
                if (high < 0 || low < 0) {
                    throw IOException("кадр оборван")
                }
                (high shl 8) or low
            }
            // 64-битная длина: пачка конвертов бывает больше 64 КБ.
            // Сверх предела — чужой протокол или атака на память.
            else -> {
                var long = 0L
                repeat(EXTENDED_64_BYTES) {
                    val byte = input.read()
                    if (byte < 0) {
                        throw IOException("кадр оборван")
                    }
                    long = (long shl 8) or byte.toLong()
                }
                if (long < 0 || long > MAX_MESSAGE_BYTES) {
                    throw IOException("кадр недопустимой длины")
                }
                long.toInt()
            }
        }
    }

    /** Отвечает на ping, чтобы сервер не считал соединение мёртвым. */
    private fun sendPong(output: OutputStream, payload: ByteArray) {
        sendControl(output, OPCODE_PONG, payload)
    }

    /**
     * Управляющий кадр (ping, pong). Под замком потока вывода: ping пишет
     * свой поток, pong — поток чтения, и кадры не должны перемешаться.
     */
    private fun sendControl(output: OutputStream, opcode: Int, payload: ByteArray) = writeFrame(output, opcode, payload)

    /**
     * Кадр целиком, одним куском, под замком потока вывода. Длина до
     * 125 байт — в самом заголовке, до 65 535 — двумя байтами следом
     * (RFC 6455, 5.2).
     */
    private fun writeFrame(output: OutputStream, opcode: Int, payload: ByteArray) = synchronized(output) {
        val mask = ByteArray(MASK_BYTES).also { SecureRandom().nextBytes(it) }
        val extended = payload.size > SHORT_LENGTH_MAX
        val header = if (extended) 4 else 2
        val frame = ByteArray(header + MASK_BYTES + payload.size)

        frame[0] = (FIN_BIT or opcode).toByte()
        if (extended) {
            frame[1] = (MASK_BIT or LENGTH_16).toByte()
            frame[2] = (payload.size shr 8).toByte()
            frame[3] = payload.size.toByte()
        } else {
            frame[1] = (MASK_BIT or payload.size).toByte()
        }
        mask.copyInto(frame, header)

        // Кадры клиента обязаны маскироваться (RFC 6455): сервер
        // отвергнет немаскированный.
        for (index in payload.indices) {
            frame[header + MASK_BYTES + index] = (payload[index].toInt() xor mask[index % MASK_BYTES].toInt()).toByte()
        }

        output.write(frame)
        output.flush()
    }

    private companion object {
        /** Длина, которая помещается в сам заголовок кадра. */
        const val SHORT_LENGTH_MAX = 125

        /** Метка «длина — следующие два байта». */
        const val LENGTH_16 = 126

        /** Предел своего текстового кадра — предел кадра у сервера. */
        const val MAX_OUTGOING_TEXT = 8 * 1024

        /** Начальная задержка переподключения. */
        const val MIN_RETRY_MS = 1_000L

        /** Как часто пауза переподключения проверяет готовность Tor. */
        const val WAKE_CHECK_MS = 200L

        /**
         * Потолок задержки.
         *
         * Минута: дольше означало бы, что пользователь после перерыва
         * ждёт уведомлений слишком долго, хотя сеть уже есть.
         */
        const val MAX_RETRY_MS = 60_000L

        /**
         * Таймаут чтения.
         *
         * Интервал своего ping ([CLIENT_PING_MS]) и запас на ответ через
         * Tor (круг даже на 3G — секунды): живое соединение не молчит так
         * долго, а мёртвое (оборванная цепочка, сменилась вышка) замечается
         * за 20 с. Прежде — 35 с, и всё пришедшее за это время приходило
         * пачкой после переподключения.
         */
        const val READ_TIMEOUT_MS = 20_000

        /**
         * Свой ping серверу: ответ на него держит соединение не молчащим.
         * Только пока приложение на экране — в фоне сокет закрыт, и
         * батарею в кармане ping не тратит.
         */
        const val CLIENT_PING_MS = 10_000L

        /** Длина ключа рукопожатия. */
        const val WS_KEY_BYTES = 16

        /** Предел размера заголовков ответа. */
        const val MAX_HEADER_BYTES = 8192

        /** Порт HTTPS по умолчанию. */
        const val DEFAULT_TLS_PORT = 443

        /** Порт HTTP по умолчанию. */
        const val DEFAULT_PORT = 80

        /** Маска кода операции в первом байте кадра. */
        const val OPCODE_MASK = 0x0F

        /** Маска длины во втором байте. */
        const val LENGTH_MASK = 0x7F

        /** Признак расширенной 16-битной длины. */
        const val EXTENDED_16 = 126

        /** Байтов в расширенной 64-битной длине. */
        const val EXTENDED_64_BYTES = 8

        /**
         * Предел одного сообщения сокета: пачка конвертов (сервер шлёт до
         * ~1,3 МБ) с запасом; ядро проверяет тот же предел.
         */
        const val MAX_MESSAGE_BYTES = 4 * 1024 * 1024

        /** Заголовок «присылай конверты» (сервер с 1.3). */
        const val PUSH_HEADER = "x-gasapp-ws"

        /** Продолжение составного сообщения. */
        const val OPCODE_CONTINUATION = 0x0

        /** Текстовый кадр. */
        const val OPCODE_TEXT = 0x1

        /** Закрытие. */
        const val OPCODE_CLOSE = 0x8

        /** Ping. */
        const val OPCODE_PING = 0x9

        /** Pong. */
        const val OPCODE_PONG = 0xA

        /** Бит FIN. */
        const val FIN_BIT = 0x80

        /** Бит маскирования. */
        const val MASK_BIT = 0x80

        /** Длина маски. */
        const val MASK_BYTES = 4

        /** Предел полезной нагрузки управляющего кадра (RFC 6455, 5.5). */
        const val MAX_CONTROL_PAYLOAD = 125
    }
}

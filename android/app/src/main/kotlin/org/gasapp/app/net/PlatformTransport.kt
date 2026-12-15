// SPDX-License-Identifier: Apache-2.0

package org.gasapp.app.net

import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import uniffi.gasapp.FfiTransportException
import uniffi.gasapp.FfiHeader
import uniffi.gasapp.FfiHttpResponse
import uniffi.gasapp.HttpTransport

/**
 * HTTP-транспорт для ядра.
 *
 * 🔐 Сеть намеренно ведёт **платформа**, а не Rust.
 *
 * Ядро умеет собрать запрос и разобрать ответ, но собственного
 * TLS-стека у него нет и не будет: он обошёл бы настройки Android —
 * то есть пиннинг из `network_security_config.xml`, системные отзывы
 * сертификатов и корпоративные политики. Пиннинг, который можно
 * обойти изнутри приложения, не защищает ни от чего.
 *
 * Используется `HttpURLConnection`, а не сторонний клиент: он входит
 * в платформу и подчиняется её конфигурации безопасности без
 * дополнительной настройки, которую легко забыть.
 *
 * # Прокси (ADR-024)
 *
 * Прокси передаётся соединению явно из [NetworkProxy]. Явный прокси
 * не откатывается на прямое соединение: не готовый Tor означает
 * ошибку сети, а не запрос в обход Tor. TLS идёт сквозь туннель до
 * сервера, поэтому пиннинг продолжает действовать.
 */
class PlatformTransport(private val baseUrl: String) : HttpTransport {

    override fun execute(
        method: String,
        path: String,
        body: String?,
        binaryBody: ByteArray?,
        headers: List<FfiHeader>,
        anonymous: Boolean,
        group: UInt,
    ): FfiHttpResponse {
        // Открытие соединения тоже внутри обработки ошибок: закрытая сеть
        // (повреждённая настройка прокси) — это сбой сети для ядра,
        // а не исключение, пересекающее границу FFI.
        val connection = try {
            openConnection(method, path, anonymous, group)
        } catch (error: IOException) {
            throw FfiTransportException.Network()
        }

        try {
            // 🔐 Заголовки подписи ставит ядро: приватный ключ живёт
            // там и в UI не попадает. Транспорт их только переносит.
            for (header in headers) {
                connection.setRequestProperty(header.name, header.value)
            }

            if (body != null) {
                connection.doOutput = true
                connection.setRequestProperty("Content-Type", "application/json")
                connection.outputStream.use { it.write(body.toByteArray()) }
            } else if (binaryBody != null) {
                // Вложение уходит сырыми байтами: hex удвоил бы объём,
                // и стомегабайтный файл занял бы двести мегабайт
                // трафика и памяти.
                //
                // setFixedLengthStreamingMode обязателен: без него
                // HttpURLConnection буферизует всё тело в памяти,
                // чтобы посчитать Content-Length, и крупный файл
                // кладёт приложение по нехватке памяти.
                connection.doOutput = true
                connection.setRequestProperty("Content-Type", "application/octet-stream")
                connection.setFixedLengthStreamingMode(binaryBody.size)
                connection.outputStream.use { it.write(binaryBody) }
            }

            val status = connection.responseCode

            // Часы сервера — для подсказки «проверьте время» (ClockCheck).
            ClockCheck.observe(connection.date)

            // Тело читается и при ошибке: сервер объясняет отказ
            // в теле ответа, и потерять его значит потерять причину.
            val stream = if (status in 200..299) {
                connection.inputStream
            } else {
                connection.errorStream
            }

            // 🔐 С пределом: ответ длиной в гигабайт (сервер злонамерен
            // или взломан — модель угроз проекта это допускает) иначе
            // уронил бы приложение нехваткой памяти.
            val limit = if (binaryDownload(method, path)) MAX_BINARY_RESPONSE else MAX_TEXT_RESPONSE
            if (connection.contentLengthLong > limit) {
                throw IOException("response too large")
            }
            val bytes = stream?.use { readLimited(it, limit) } ?: ByteArray(0)

            // Ответ отдаётся и текстом, и байтами: какой из них нужен,
            // знает ядро — оно и решает по запросу. Разбирать здесь
            // Content-Type значило бы дублировать это решение в месте,
            // которое о запросе ничего не знает.
            //
            // Текстом читается только то, что заведомо текстовое:
            // декодировать стомегабайтный блоб в строку значило бы
            // сделать ровно то, чего эта ветка избегает.
            val isBinary = binaryDownload(method, path) && status in 200..299

            return FfiHttpResponse(
                status = status.toUShort(),
                body = if (isBinary) "" else bytes.toString(Charsets.UTF_8),
                binaryBody = if (isBinary) bytes else ByteArray(0),
            )
        } catch (error: IOException) {
            // Сбой сети — это исключение; отказ сервера (4xx/5xx) им
            // не является и возвращается выше как обычный ответ.
            // Ядро реагирует на эти случаи по-разному: первый повторяет
            // через очередь, второй показывает пользователю.
            throw FfiTransportException.Network()
        } finally {
            connection.disconnect()
        }
    }

    /** Читает поток целиком, но не больше [limit] байт. */
    @Throws(IOException::class)
    private fun readLimited(stream: java.io.InputStream, limit: Int): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        val buffer = ByteArray(READ_BUFFER)
        var total = 0

        while (true) {
            val read = stream.read(buffer)
            if (read < 0) break
            total += read
            if (total > limit) throw IOException("response too large")
            out.write(buffer, 0, read)
        }

        return out.toByteArray()
    }

    /**
     * Отдаёт ли этот запрос сырые байты.
     *
     * Скачивание вложения — единственный такой случай. Проверяется
     * по методу и пути, а не по Content-Type ответа: заголовок
     * приходит от сервера, и доверять ему в вопросе «читать ли это
     * как текст» значило бы позволить серверу решать, сколько памяти
     * потратит клиент.
     */
    private fun binaryDownload(method: String, path: String): Boolean =
        method.equals("GET", ignoreCase = true) &&
            (path.startsWith("/v1/attachments/") || CHANNEL_MEDIA.matches(path) || BACKUP_LINK.matches(path))

    @Throws(IOException::class)
    private fun openConnection(
        method: String,
        path: String,
        anonymous: Boolean,
        group: UInt,
    ): HttpURLConnection {
        // Через мост с TLS (встроенный Tor; напрямую — анонимный запрос,
        // `DirectFront`) — открытым HTTP до моста: он ведёт TLS с пиннингом
        // сам, заранее. Иначе — https сборки. Прокси и адрес — одним снимком.
        val route = NetworkProxy.route(anonymous, group)
        val url = URL("${route.base ?: baseUrl}$path")

        // 🔐 Прокси передаётся явно: `openConnection()` без аргумента
        // спросил бы системный ProxySelector и при недоступном прокси
        // мог бы уйти напрямую. Явный прокси так не делает.
        val connection = url.openConnection(route.proxy) as HttpURLConnection

        // 🔐 Анонимный запрос не переиспользует соединение: соединение —
        // это цепочка Tor, и соседние анонимные запросы на одной цепочке
        // сервер связал бы между собой. Запросы одной группы — наоборот,
        // идут вместе: это один разговор, который сервер и так связывает
        // (`HttpRequest::group`), и держать их врозь значило бы платить
        // постройкой цепочки за каждый.
        if (anonymous && group == 0u) {
            connection.setRequestProperty("Connection", "close")
        }

        connection.requestMethod = method
        // ⚡ Напрямую, без моста и прокси, сервер отвечает за доли секунды
        // даже на 3G: 20 с тишины — мёртвое соединение (сменилась вышка),
        // а не медленная сеть, и ждать 45 с, как через Tor, незачем (на
        // iOS — те же 20 с). Через мост зависание ловит сам мост.
        val direct = route.proxy.type() == java.net.Proxy.Type.DIRECT
        connection.connectTimeout = if (direct) DIRECT_CONNECT_TIMEOUT_MS else CONNECT_TIMEOUT_MS
        connection.readTimeout = if (direct) DIRECT_READ_TIMEOUT_MS else READ_TIMEOUT_MS

        // 🔐 Редиректы выключены намеренно.
        //
        // Следование за редиректом позволило бы серверу — или тому,
        // кто его подменил, — увести запрос на другой хост, где
        // пиннинг уже не применяется.
        connection.instanceFollowRedirects = false

        return connection
    }

    private companion object {
        /**
         * Скачивание медиа канала: открытого — без подписи (`feed`),
         * закрытого — от имени участника (`reader/<устройство>`). Шаблон
         * целиком, а не начало пути: рядом лежат и текстовые ответы
         * (канал, записи), и читать их байтами незачем.
         */
        val CHANNEL_MEDIA = Regex(
            "^/v1/channels/(feed|reader/[0-9a-f-]{36})/[0-9a-f-]{36}/media/[0-9a-f-]{36}$",
        )

        /** Звено резервной копии с сервера (`AutoBackup`); список звеньев — JSON. */
        val BACKUP_LINK = Regex("^/v1/backups/[0-9]+$")

        /**
         * Предел текстового ответа: очередь — до 100 конвертов по 256 КБ
         * в hex, около 51 МБ, с запасом.
         */
        const val MAX_TEXT_RESPONSE = 64 * 1024 * 1024

        /** Предел скачанного вложения: сервер хранит до 101 МБ. */
        const val MAX_BINARY_RESPONSE = 128 * 1024 * 1024

        const val READ_BUFFER = 64 * 1024

        /**
         * Ожидание установления соединения.
         *
         * С запасом на Tor: построение цепочки занимает секунды,
         * и слишком короткий таймаут выдавал бы работающий Tor
         * за недоступную сеть.
         */
        const val CONNECT_TIMEOUT_MS = 30_000

        /**
         * Ожидание ответа.
         *
         * Заметно больше времени соединения: регистрация включает
         * серверную проверку proof-of-work, и слишком короткий таймаут
         * обрывал бы её на медленной сети.
         */
        const val READ_TIMEOUT_MS = 45_000

        /** Соединение напрямую, без прокси: TCP и TLS — доли секунды. */
        const val DIRECT_CONNECT_TIMEOUT_MS = 10_000

        /** Ответ напрямую, без прокси (`openConnection`). */
        const val DIRECT_READ_TIMEOUT_MS = 20_000
    }
}

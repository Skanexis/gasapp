// SPDX-License-Identifier: Apache-2.0

package org.gasapp.app.core

import android.graphics.Bitmap
import android.graphics.ImageDecoder
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer

/**
 * 🔐 Подготовка вложения к очистке метаданных.
 *
 * # Зачем
 *
 * Метаданные удаляет ядро (`gasapp_media::scrub`) — без перекодирования,
 * разбором контейнера. HEIC и AVIF так очистить нельзя: их EXIF и
 * геометка — элементы внутри структуры самого изображения, и ядро
 * такие файлы отвергает, чтобы они не ушли с метаданными.
 *
 * Поэтому HEIC/AVIF (формат камеры по умолчанию на многих телефонах)
 * перекодируются здесь в JPEG. Системный декодер берёт только пиксели:
 * в новый файл не переходит ничего, кроме изображения. Поворот
 * `ImageDecoder` применяет сам, поэтому кадр не ляжет на бок.
 *
 * ⚠️ Перекодирование — потеря качества, пусть и небольшая (JPEG 92).
 * Это цена: иначе фото с геометкой ушло бы как есть, либо не ушло бы
 * вовсе.
 */
object AttachmentPrep {

    /** HEIC/HEIF/AVIF по бренду в `ftyp` — теми же брендами, что в ядре. */
    fun isHeif(bytes: ByteArray): Boolean {
        if (bytes.size < 12 || String(bytes, 4, 4, Charsets.US_ASCII) != "ftyp") return false

        val size = ((bytes[0].toInt() and 0xFF) shl 24) or ((bytes[1].toInt() and 0xFF) shl 16) or
            ((bytes[2].toInt() and 0xFF) shl 8) or (bytes[3].toInt() and 0xFF)
        val end = size.coerceIn(12, bytes.size)

        // основной бренд (8..12) и совместимые (16..end)
        val brands = buildList {
            add(String(bytes, 8, 4, Charsets.US_ASCII))
            var at = 16
            while (at + 4 <= end) {
                add(String(bytes, at, 4, Charsets.US_ASCII))
                at += 4
            }
        }

        return brands.any { it in HEIF_BRANDS }
    }

    /**
     * Содержимое, готовое к отправке: HEIC/AVIF — в JPEG, прочее как есть.
     *
     * @throws Exception изображение не декодируется — отправлять нечего
     */
    fun prepare(bytes: ByteArray): ByteArray = if (isHeif(bytes)) toJpeg(bytes) else bytes

    /**
     * Снимок, отправляемый **фотографией** (не файлом): не больше
     * [PHOTO_SIDE] по длинной стороне, JPEG [PHOTO_QUALITY] — как у
     * Telegram и WhatsApp.
     *
     * Через Tor размер — это время: снимок камеры в 3–8 МБ шёл десятки
     * секунд, ужатый (300–500 КБ) — секунды. Маленький снимок
     * (≤ [PHOTO_SIDE] и ≤ [PHOTO_KEEP_BYTES]), PNG (прозрачность) и
     * анимация уходят как есть; HEIC/AVIF — в JPEG всегда ([prepare]).
     * Файлом картинка уходит без пересжатия — для этого есть «Файл».
     *
     * 🔐 Пересобранный JPEG — без метаданных исходника (место, камера):
     * ядро чистит их и так, а здесь их и не остаётся.
     */
    fun preparePhoto(bytes: ByteArray): ByteArray {
        val heif = isHeif(bytes)
        if (!heif && !isJpeg(bytes)) return bytes

        val bounds = android.graphics.BitmapFactory.Options().apply { inJustDecodeBounds = true }
        android.graphics.BitmapFactory.decodeByteArray(bytes, 0, bytes.size, bounds)
        val longest = maxOf(bounds.outWidth, bounds.outHeight)
        if (!heif && longest in 1..PHOTO_SIDE && bytes.size <= PHOTO_KEEP_BYTES) return bytes

        val bitmap = ImageDecoder.decodeBitmap(ImageDecoder.createSource(ByteBuffer.wrap(bytes))) { decoder, info, _ ->
            decoder.allocator = ImageDecoder.ALLOCATOR_SOFTWARE
            // Уменьшение — при декодировании: быстрее и без полноразмерного
            // Bitmap в памяти. Поворот по EXIF ImageDecoder применяет сам.
            val width = info.size.width
            val height = info.size.height
            val side = maxOf(width, height)
            if (side > PHOTO_SIDE) {
                val scale = PHOTO_SIDE.toDouble() / side
                decoder.setTargetSize(
                    (width * scale).toInt().coerceAtLeast(1),
                    (height * scale).toInt().coerceAtLeast(1),
                )
            }
        }

        return ByteArrayOutputStream().use { out ->
            bitmap.compress(Bitmap.CompressFormat.JPEG, PHOTO_QUALITY, out)
            bitmap.recycle()
            out.toByteArray()
        }.takeIf { it.size < bytes.size || heif } ?: bytes
    }

    /** JPEG по сигнатуре `FF D8 FF`. */
    private fun isJpeg(bytes: ByteArray): Boolean =
        bytes.size >= 3 && bytes[0] == 0xFF.toByte() && bytes[1] == 0xD8.toByte() && bytes[2] == 0xFF.toByte()

    /**
     * 🔐 Очистится ли файл с таким MIME сам — без вопроса человеку.
     *
     * Ядро (`gasapp_media::scrub`) чистит только JPEG, PNG, WebP, GIF,
     * ISO-медиа (MP4, MOV, M4A, 3GP) и MP3; HEIC/AVIF перекодируются
     * здесь в JPEG ([prepare]). Всё прочее — TIFF, DNG, FLAC, OGG, WAV,
     * MKV, WebM, документы — уходит как есть, со своими метаданными
     * (аудит 2026-11-28: раньше «чистым» считался любой MIME вида
     * image, audio или video).
     *
     * PDF ядро чистит лишь отчасти: сжатые потоки объектов и XMP в них
     * остаются. Поэтому PDF — тоже с вопросом.
     */
    fun isCleanedMime(mime: String?): Boolean =
        mime != null && mime.substringBefore(';').trim().lowercase() in CLEANED_MIMES

    private fun toJpeg(bytes: ByteArray): ByteArray {
        val bitmap = ImageDecoder.decodeBitmap(ImageDecoder.createSource(ByteBuffer.wrap(bytes))) { decoder, _, _ ->
            // Программный декодер: аппаратный Bitmap нельзя сжать в JPEG.
            decoder.allocator = ImageDecoder.ALLOCATOR_SOFTWARE
        }

        return ByteArrayOutputStream().use { out ->
            bitmap.compress(Bitmap.CompressFormat.JPEG, JPEG_QUALITY, out)
            bitmap.recycle()
            out.toByteArray()
        }
    }

    /**
     * Готовит картинку для аватара канала: уменьшает до [AVATAR_SIDE]
     * по большей стороне и пересобирает в JPEG.
     *
     * 🔐 Пересборка заодно отбрасывает всё, что лежало в файле помимо
     * пикселей: EXIF с координатами, миниатюры, комментарии. Аватар
     * скачивает каждый читатель канала — он обязан быть маленьким.
     *
     * Бросает исключение, если это не картинка.
     */
    fun avatar(bytes: ByteArray): ByteArray {
        val bitmap = ImageDecoder.decodeBitmap(ImageDecoder.createSource(ByteBuffer.wrap(bytes))) { decoder, info, _ ->
            decoder.allocator = ImageDecoder.ALLOCATOR_SOFTWARE

            val longest = maxOf(info.size.width, info.size.height)
            if (longest > AVATAR_SIDE) {
                val scale = AVATAR_SIDE.toFloat() / longest
                decoder.setTargetSize(
                    (info.size.width * scale).toInt().coerceAtLeast(1),
                    (info.size.height * scale).toInt().coerceAtLeast(1),
                )
            }
        }

        return ByteArrayOutputStream().use { out ->
            bitmap.compress(Bitmap.CompressFormat.JPEG, AVATAR_QUALITY, out)
            bitmap.recycle()
            out.toByteArray()
        }
    }

    private const val AVATAR_SIDE = 512

    private const val AVATAR_QUALITY = 88

    /** MIME, у которых метаданные удаляются наверняка (см. [isCleanedMime]). */
    private val CLEANED_MIMES = setOf(
        // Фото: ядро.
        "image/jpeg", "image/jpg", "image/pjpeg", "image/png", "image/webp", "image/gif",
        // Фото: перекодируются в JPEG здесь.
        "image/heic", "image/heif", "image/heic-sequence", "image/heif-sequence", "image/avif",
        // Видео: ISO-медиа.
        "video/mp4", "video/quicktime", "video/3gpp", "video/3gpp2", "video/x-m4v",
        // Звук: ISO-медиа и MP3.
        "audio/mp4", "audio/m4a", "audio/x-m4a", "audio/3gpp", "audio/mpeg", "audio/mp3",
    )

    private val HEIF_BRANDS = setOf("heic", "heix", "hevc", "heim", "heis", "hevm", "mif1", "msf1", "avif")

    private const val JPEG_QUALITY = 92

    /** Длинная сторона фотографии при отправке ([preparePhoto]). */
    private const val PHOTO_SIDE = 1920

    /** Качество JPEG фотографии при отправке. */
    private const val PHOTO_QUALITY = 80

    /** Снимок не больше этого (и не больше [PHOTO_SIDE]) уходит как есть. */
    private const val PHOTO_KEEP_BYTES = 1024 * 1024
}

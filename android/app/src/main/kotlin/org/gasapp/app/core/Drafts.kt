// SPDX-License-Identifier: Apache-2.0

package org.gasapp.app.core

/**
 * Черновики переписок: недописанный текст ждёт в чате, пока человек
 * отвечал в другом, и виден в списке чатов («Черновик: …»).
 *
 * 🔐 Только в памяти процесса и стираются при запирании ([Core.close]):
 * недописанное — тоже переписка, и на диске вне зашифрованной базы
 * ему не место, а после блокировки его не должен видеть тот, кто взял
 * телефон.
 */
object Drafts {
    private val texts = java.util.concurrent.ConcurrentHashMap<String, String>()

    /** Черновик чата; пусто — нет. */
    fun get(key: String): String = texts[key].orEmpty()

    /**
     * Запоминает черновик; пустой (или из пробелов) — стирает.
     *
     * 🔐 Запертому — ничего: экран чата закрывается уже после запирания
     * ([AutoLock.lockNow] — сначала [Core.close], потом экраны), и его
     * `onStop` вернул бы недописанное в память запертого приложения. Под
     * замком [Core]: запирание не проскочит между проверкой и записью.
     */
    fun put(key: String, text: String) {
        if (key.isEmpty()) return
        synchronized(Core) {
            if (text.isBlank() || !Core.isUnlocked) texts.remove(key) else texts[key] = text
        }
    }

    /** Стирает все черновики: хранилище заперто. */
    fun clear() = texts.clear()
}

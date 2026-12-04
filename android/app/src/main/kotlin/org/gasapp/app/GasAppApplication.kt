// SPDX-License-Identifier: Apache-2.0

package org.gasapp.app

import android.app.Application
import org.gasapp.app.core.AutoLock
import org.gasapp.app.core.Language
import org.gasapp.app.net.EmbeddedTor
import org.gasapp.app.ui.SafeArea

/**
 * Класс приложения.
 *
 * Третье — безопасная область экранов ([SafeArea]): отступы по системным
 * панелям и клавиатуре нужны каждому экрану, и ставятся они в одном месте.
 *
 * Появился ради автоматического запирания: оно наблюдает за всем
 * процессом, а не за отдельным экраном. Отслеживание в базовой
 * Activity не годится — переход между двумя экранами выглядел бы уходом
 * в фон, и приложение запиралось бы на каждом нажатии.
 *
 * Второе — язык интерфейса: он должен быть выбран до первого экрана,
 * включая экран блокировки. Выбор хранится вне базы (см. [Language]),
 * так что данных для этого не требуется.
 *
 * Четвёртое — прогрев встроенного Tor ([EmbeddedTor.prewarmIfChosen]):
 * пока человек вводит PIN, Tor уже подключается. Данных для этого
 * не нужно — только признак «в прошлый раз выбран Tor без мостов».
 *
 * Больше здесь ничего не делается намеренно. 🔐 Работа в `onCreate`
 * приложения выполняется до ввода PIN, то есть на закрытом хранилище:
 * всё, что потребовало бы данных, пришлось бы либо откладывать, либо
 * открывать базу раньше времени.
 */
class GasAppApplication : Application() {

    override fun onCreate() {
        super.onCreate()

        Language.applyStored(this)
        AutoLock.install(this)
        SafeArea.install(this)
        // Смена сети — сразу новые соединения, а не таймауты (NetworkWatch).
        org.gasapp.app.net.NetworkWatch.install(this)
        // 🔋 Свёрнутому — малый запас цепочек Tor (AppVisibility).
        org.gasapp.app.net.AppVisibility.install(this)

        // В фоне: запуск Tor читает каталог состояния с диска.
        Thread({ EmbeddedTor.prewarmIfChosen(this) }, "gasapp-tor-prewarm").start()
    }
}

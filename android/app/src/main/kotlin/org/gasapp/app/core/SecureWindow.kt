// SPDX-License-Identifier: Apache-2.0

package org.gasapp.app.core

import android.app.Activity
import android.app.Dialog
import android.os.Build
import android.view.View
import android.view.Window
import android.view.WindowManager
import java.io.File
import org.gasapp.app.BuildConfig

/**
 * Защита окна экрана: снимки и накрывающие окна.
 *
 * # Что делает FLAG_SECURE
 *
 * 🔐 Запрещает системе делать снимок окна: скриншот не получится,
 * содержимое не попадёт в переключатель задач и не уйдёт на внешний
 * дисплей при трансляции.
 *
 * Прежде флаг стоял только на экране блокировки — то есть защищал
 * пустой экран ввода PIN, а переписку оставлял открытой. Снимок
 * переключателя задач показывал последний открытый чат любому, кто
 * взял телефон в руки.
 *
 * # Чего он не делает
 *
 * Не мешает сфотографировать экран другим телефоном и не ограничивает
 * собеседника — тот видел сообщение и мог его сохранить. Обещать
 * больше, чем платформа даёт, опаснее, чем не обещать: пользователь
 * строит поведение на защите, которой нет.
 *
 * # Почему при создании экрана
 *
 * Флаг снимается и ставится на лету, но между двумя состояниями
 * система успевает снять кадр. Применение при создании даёт
 * предсказуемое правило: настройка действует со следующего открытия
 * экрана.
 *
 * # Защита от накрывающих окон
 *
 * 🔐 Отдельная мера — [blockObscuredTouches], MASVS PLATFORM-3.
 * Приложение, получившее разрешение рисовать поверх других, может
 * положить прозрачное окно с дырой поверх чужого экрана: человек видит
 * «Отмена», нажимает и попадает по «Подтвердить» под ней. Классическая
 * цель такой подмены — ровно то, что здесь и защищается: подтверждение
 * ключа, открытие хранилища файлов, ввод PIN.
 *
 * `filterTouchesWhenObscured` заставляет платформу отбрасывать касания,
 * пришедшие в накрытое окно.
 *
 * ⚠️ Мера применяется не ко всем экранам, и это решение. Накрывающим
 * окном пользуются и вспомогательные технологии; включённая повсюду
 * фильтрация ломала бы часть из них, а полное покрытие accessibility —
 * такое же требование M8, как и это. Поэтому фильтрация стоит там, где
 * ошибочное нажатие необратимо или выдаёт доступ: PIN, хранилище
 * файлов, ключ восстановления, сверка ключей. На экранах переписки
 * её нет.
 *
 * # Защита от чтения экрана службами специальных возможностей
 *
 * 🔐 Третья мера — [hideFromNonToolAccessibility]. Банковские трояны
 * для Android читают чужие экраны через службы специальных
 * возможностей: разрешение выпрашивается под любым предлогом, и
 * дальше служба видит каждое сообщение и каждую цифру PIN. Снимки
 * экрана и фильтр касаний от этого не защищают — служба читает
 * дерево элементов, а не пиксели.
 *
 * С Android 14 окно можно пометить как чувствительное: его содержимое
 * видят только службы, объявившие себя инструментами доступности
 * (`isAccessibilityTool` — TalkBack, Switch Access, экранные лупы;
 * Google Play проверяет это объявление). Прочие получают пустое окно.
 * Людям, которые пользуются чтением с экрана, ничего не меняется —
 * поэтому, в отличие от фильтра касаний, мера стоит на всех экранах.
 *
 * ⚠️ На Android 13 и ниже такой пометки нет, и защиты тоже.
 *
 * # ИИ-ассистенты, автозаполнение, «умные» функции системы
 *
 * 🔐 Кроме пикселей и служб доступности, текст экрана уходит ещё тремя
 * путями — их закрывает [hideFromSystemReaders] на каждом окне:
 *
 * * **Ассистент** («Что на экране», Gemini, Circle to Search) получает
 *   снимок и дерево элементов. Для окна с `FLAG_SECURE` система не отдаёт
 *   ни того, ни другого (`AssistStructure`: «secure window … should also
 *   not copy out its view hierarchy for Assist»). Без флага — отдаёт,
 *   поэтому настройка «Запрет снимков» включена по умолчанию.
 * * **Служба автозаполнения** (любой менеджер паролей, в том числе
 *   поддельный) получает дерево окна при фокусе на поле — с текстом
 *   переписки вокруг, и `FLAG_SECURE` этого не отменяет. Окно целиком
 *   исключено из автозаполнения.
 * * **Захват содержимого** (Android 11+: системная «интеллектуальная»
 *   служба, локальные ИИ-функции) — окно целиком исключено.
 *
 * И **чужие накрывающие окна** (Android 12+) прячутся, пока окно GasApp
 * на экране: шпионская «плашка» поверх переписки не нарисуется и не
 * подставит кнопку под палец.
 *
 * # Запись экрана
 *
 * С `FLAG_SECURE` запись экрана (и скрытая, через MediaProjection), и
 * трансляция получают чёрный кадр. Если человек выключил запрет снимков,
 * на Android 15+ приложение предупреждает, когда экран начинают
 * записывать ([watchRecording]).
 */
object SecureWindow {

    /**
     * Применяет настройку к окну экрана.
     *
     * Вызывается из `onCreate` **до** `setContentView`: после отрисовки
     * первый кадр уже мог попасть в снимок.
     *
     * 🔐 При недоступном хранилище флаг ставится. Отказ читать
     * настройку — не повод показывать переписку: неизвестное состояние
     * трактуется в пользу защиты.
     */
    fun apply(activity: Activity) {
        hideFromNonToolAccessibility(activity.window)
        refresh(activity)

        // Один раз на экран: повторный вызов не множит наблюдателей.
        if (!watched.add(activity)) return

        // Настройка пересчитывается при каждом возврате на экран. Прежде она
        // читалась только в `onCreate`: выключил запрет — а экраны позади
        // настроек (список чатов, переписка) оставались с `FLAG_SECURE`, и
        // запись экрана была чёрной до перезапуска приложения.
        (activity as? androidx.lifecycle.LifecycleOwner)?.lifecycle?.addObserver(
            object : androidx.lifecycle.DefaultLifecycleObserver {
                override fun onResume(owner: androidx.lifecycle.LifecycleOwner) {
                    refresh(activity)
                }

                override fun onDestroy(owner: androidx.lifecycle.LifecycleOwner) {
                    watched.remove(activity)
                }
            },
        )
        watchRecording(activity)
    }

    /** Экраны, за которыми уже следят ([apply]). */
    private val watched = java.util.Collections.newSetFromMap(java.util.WeakHashMap<Activity, Boolean>())

    /**
     * Ставит или снимает `FLAG_SECURE` по текущей настройке.
     *
     * 🔐 При недоступном хранилище флаг ставится (см. [apply]).
     */
    private fun refresh(activity: Activity) {
        val block = runCatching {
            Core.messenger().settingBool(Settings.BLOCK_SCREENSHOTS, true)
        }.getOrDefault(true)

        if (block) {
            setSecure(activity)
        } else {
            activity.window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
    }

    /**
     * Предупредить, когда экран начинают записывать (Android 15+,
     * `addScreenRecordingCallback`) — если запрет снимков выключен, то есть
     * запись действительно видит переписку.
     */
    private fun watchRecording(activity: Activity) {
        if (Build.VERSION.SDK_INT < 35) return
        val owner = activity as? androidx.lifecycle.LifecycleOwner ?: return
        val manager = activity.windowManager
        val callback = java.util.function.Consumer<Int> { state ->
            val secure = activity.window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE != 0
            if (state == WindowManager.SCREEN_RECORDING_STATE_VISIBLE && !secure) {
                org.gasapp.app.components.GasAppToast.show(
                    activity,
                    org.gasapp.app.R.string.screen_recording_warning,
                    org.gasapp.app.components.GasAppToast.Tone.Warning,
                )
            }
        }
        owner.lifecycle.addObserver(object : androidx.lifecycle.DefaultLifecycleObserver {
            override fun onStart(owner: androidx.lifecycle.LifecycleOwner) {
                runCatching {
                    val now = manager.addScreenRecordingCallback(activity.mainExecutor, callback)
                    callback.accept(now)
                }
            }

            override fun onStop(owner: androidx.lifecycle.LifecycleOwner) {
                runCatching { manager.removeScreenRecordingCallback(callback) }
            }
        })
    }

    /**
     * Ставит `FLAG_SECURE` независимо от настройки.
     *
     * 🔐 Для экранов, где показывается не переписка, а ключи и файлы
     * хранилища. Человек, выключивший блокировку снимков ради чатов,
     * не имел в виду «показывать ключ восстановления в переключателе
     * задач».
     *
     * Четыре экрана делали это одинаковым `setFlags` у себя; вынесено
     * сюда, чтобы к флагу можно было добавить [blockObscuredTouches]
     * в одном месте, а не в четырёх.
     */
    fun applyAlways(activity: Activity) {
        setSecure(activity)
        blockObscuredTouches(activity)
        hideFromNonToolAccessibility(activity.window)
    }

    /**
     * 🔐 Содержимое окна — только инструментам доступности (Android 14+).
     *
     * Ставится на `decorView`: пометка наследуется потомками, и корня
     * достаточно. Подробности — в описании объекта.
     */
    fun hideFromNonToolAccessibility(window: Window?) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            window?.decorView?.setAccessibilityDataSensitive(View.ACCESSIBILITY_DATA_SENSITIVE_YES)
        }
        hideFromSystemReaders(window)
    }

    /**
     * 🔐 Окно — не для автозаполнения, захвата содержимого и чужих
     * накрывающих окон (подробности — в описании объекта).
     */
    fun hideFromSystemReaders(window: Window?) {
        val root = window?.decorView ?: return
        root.importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            root.importantForContentCapture = View.IMPORTANT_FOR_CONTENT_CAPTURE_NO_EXCLUDE_DESCENDANTS
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            runCatching { window.setHideOverlayWindows(true) }
        }
    }

    /**
     * 🔐 Отбрасывает касания, пришедшие в накрытое чужим окном окно.
     *
     * Ставится на `decorView`: `ViewGroup.dispatchTouchEvent` проверяет
     * флаг до того, как отдать событие детям, поэтому корня достаточно
     * и перечислять кнопки не нужно.
     *
     * Видимого эффекта при обычной работе нет — отброшенное касание
     * выглядит как непопадание по кнопке. Это осознанный выбор в пользу
     * отказа: при накрытом окне приложение не знает, куда человек
     * на самом деле смотрел.
     */
    fun blockObscuredTouches(activity: Activity) {
        activity.window.decorView.filterTouchesWhenObscured = true
    }

    /**
     * 🔐 То же для диалога и панели: это отдельные окна, и флаг экрана
     * на них не переходит. А опасные подтверждения — «Стереть
     * и восстановить», удаление аккаунта, новый ключ копии — живут
     * именно в диалогах: прежде чужое наложение могло подвести человека
     * к нажатию, которого он не видел (Android 9–11; с 12 система
     * режет такие касания сама, но не все).
     */
    fun blockObscuredTouches(dialog: Dialog) {
        dialog.window?.decorView?.filterTouchesWhenObscured = true
    }

    /**
     * 🔐 Диалог наследует запрет снимков от своего экрана.
     *
     * Диалог — отдельное окно, и `FLAG_SECURE` экрана на него
     * не переходит. Прежде ни один диалог приложения флага не ставил:
     * снимок экрана и превью в переключателе задач показывали их
     * содержимое — имена файлов хранилища, имена собеседников, поля
     * ввода, — даже когда сам экран был защищён.
     *
     * Вызывается до `show()`: флаг, поставленный после, опоздал бы
     * на первый кадр.
     */
    fun inherit(dialog: Dialog, host: Activity) {
        hideFromNonToolAccessibility(dialog.window)
        blockObscuredTouches(dialog)

        val flags = host.window.attributes.flags

        if (flags and WindowManager.LayoutParams.FLAG_SECURE != 0) {
            dialog.window?.setFlags(
                WindowManager.LayoutParams.FLAG_SECURE,
                WindowManager.LayoutParams.FLAG_SECURE,
            )
        }
    }

    /**
     * Ставит `FLAG_SECURE` на диалог независимо от настройки — для
     * диалогов, где вводится ключ восстановления.
     */
    fun always(dialog: Dialog) {
        hideFromNonToolAccessibility(dialog.window)
        blockObscuredTouches(dialog)

        dialog.window?.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE,
        )
    }

    /**
     * Снимки экрана для работы над дизайном — **только в отладочной сборке**.
     *
     * Включается файлом, который можно создать лишь через
     * `adb shell run-as <пакет> touch no_backup/design-capture`: `run-as`
     * работает только для debuggable-сборки. В релизе `BuildConfig.DEBUG`
     * — константа `false`, и R8 вырезает проверку вместе с чтением файла.
     */
    private fun designCaptureAllowed(activity: Activity): Boolean =
        BuildConfig.DEBUG && File(activity.noBackupFilesDir, DESIGN_CAPTURE_FLAG).exists()

    /** Файл-флаг отладочных снимков экрана (см. [designCaptureAllowed]). */
    private const val DESIGN_CAPTURE_FLAG = "design-capture"

    private fun setSecure(activity: Activity) {
        if (designCaptureAllowed(activity)) {
            return
        }

        activity.window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE,
        )
    }
}

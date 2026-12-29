// SPDX-License-Identifier: Apache-2.0

package org.gasapp.app

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.provider.OpenableColumns
import android.view.View
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.TextView
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.widget.doAfterTextChanged
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.drop
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.gasapp.app.components.GasAppToast
import org.gasapp.app.components.GasAppButton
import org.gasapp.app.components.GasAppDialog
import org.gasapp.app.components.GasAppSheet
import org.gasapp.app.components.GasAppTextField
import org.gasapp.app.components.QuietSkyDrawable
import org.gasapp.app.core.Core
import org.gasapp.app.core.Drafts
import org.gasapp.app.core.Outbox
import org.gasapp.app.core.ReadMarks
import org.gasapp.app.core.PendingSave
import org.gasapp.app.core.SecureClipboard
import org.gasapp.app.core.SecureWindow
import org.gasapp.app.core.AttachmentPrep
import org.gasapp.app.core.SendGuard
import org.gasapp.app.net.EmbeddedTor
import org.gasapp.app.net.NetworkProxy
import org.gasapp.app.net.Reach
import org.gasapp.app.net.NotificationHub
import org.gasapp.app.ui.AttachmentKindMark
import org.gasapp.app.ui.AttachmentPreview
import org.gasapp.app.ui.DeliveryMark
import org.gasapp.app.ui.DisappearingTimer
import org.gasapp.app.ui.ExpiryWatch
import org.gasapp.app.ui.MessageAdapter
import org.gasapp.app.ui.MessageButton
import org.gasapp.app.ui.MessageItem
import org.gasapp.app.ui.initialsOf
import org.gasapp.app.ui.paintAvatar
import uniffi.gasapp.FfiAppEvent
import uniffi.gasapp.FfiAttachmentFile
import uniffi.gasapp.FfiChatRequest
import uniffi.gasapp.FfiException
import uniffi.gasapp.FfiAttachmentKind
import uniffi.gasapp.FfiDeliveryStatus
import uniffi.gasapp.FfiMessage
import uniffi.gasapp.perfAppEvent

/**
 * Экран переписки.
 *
 * 🔐 Криптографии здесь нет: activity показывает готовые данные
 * и спрашивает у ядра, разрешена ли отправка.
 */
class ChatActivity : AppCompatActivity() {

    private lateinit var adapter: MessageAdapter
    private lateinit var messageList: RecyclerView
    private lateinit var input: GasAppTextField
    private lateinit var sendButton: View

    /** Мы начали переписку, собеседник ещё не ответил. */
    private var awaitingPeer = false

    /** Собеседник заблокирован (только на этом устройстве). */
    private var blocked = false
    private lateinit var keyChangeBanner: LinearLayout

    /** На что отвечаем (меню сообщения → «Ответить»). */
    private var replyingTo: MessageItem? = null
    private lateinit var replyBar: TextView

    /** Закреплённое сообщение чата (у обоих). */
    private var pinnedId: String? = null

    /**
     * Закреп в пути (ждёт Tor): ядро запишет его у себя только после
     * отправки, и до того перечитывание вернуло бы прежний.
     */
    private var pendingPin: PendingPin? = null

    /** Свои реакции в пути: сообщение → значок (`""` — снята). Поверх базы. */
    private val pendingReactions = mutableMapOf<String, String>()
    private lateinit var pinnedBar: TextView

    /** Последнее показанное — для цитат, закрепа и пересылки. */
    private var shownMessages: List<MessageItem> = emptyList()

    /**
     * Вложения, которые сейчас уходят: в ленте сразу, с часиками, как в
     * Telegram. Ядро записывает сообщение только после загрузки файла,
     * поэтому перечитывание переписки их не знает — они добавляются сюда.
     */
    private val uploading = java.util.concurrent.CopyOnWriteArrayList<MessageItem>()

    /** Строка уходящего вложения: описания ещё нет — открыть её нельзя. */
    private fun placeholder(kind: AttachmentKindMark, name: String?, size: Long, durationMillis: Long? = null): MessageItem {
        val now = System.currentTimeMillis()
        return MessageItem(
            messageId = "${MessageAdapter.LOCAL_ID_PREFIX}upload-$now-${uploading.size}",
            text = "",
            time = formatTime(now),
            outgoing = true,
            status = DeliveryMark.Pending,
            attachment = AttachmentPreview(ByteArray(0), name, size, kind, durationMillis),
            timestampMillis = now,
        )
    }

    /** Показать уходящее вложение сразу и прокрутить к нему. */
    private fun startUpload(item: MessageItem) {
        uploading.add(item)
        adapter.append(item)
        messageList.scrollToPosition(adapter.size - 1)
    }

    private val voiceRecorder by lazy { org.gasapp.app.core.VoiceRecorder(this) }

    /** Диалог идущей записи голосового — чтобы закрыть его в [onStop]. */
    private var voiceDialog: GasAppDialog.Shown? = null

    /** Разрешение на микрофон — только когда человек решил записать. */
    private val askMicrophone = registerForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { granted ->
        if (granted) recordVoice() else GasAppToast.show(this, R.string.mic_denied, GasAppToast.Tone.Warning)
    }

    /** Сверял ли пользователь safety number этого контакта. */
    private var wasVerified: Boolean = false

    /** Идентификатор чата в хранилище. */
    private var chatId: String = ""

    /**
     * Скачанное вложение, ожидающее выбора места сохранения.
     *
     * 🔐 Расшифрованный файл в памяти. Очищается при уходе с экрана:
     * держать его дольше, чем нужно для сохранения, незачем.
     */
    /**
     * 🔐 Вложение, для которого спрошено место сохранения.
     *
     * Описание, а не содержимое: через диалог выбора места
     * расшифрованный файл не переезжает (см. [PendingSave]).
     */
    private val pendingSave = PendingSave<AttachmentPreview>()

    /**
     * Имя пользователя собеседника.
     *
     * Отправка адресуется по имени: ядро само найдёт устройство через
     * discovery. Хранить device_id в UI значило бы кешировать то,
     * что меняется при переустановке приложения у собеседника.
     */
    private var peerUsername: String = ""
    /// Когда discovery собеседника запрошен заранее ([prefetchDiscovery]).
    private var lastPrefetch = 0L

    /**
     * 🔐 Можно ли писать в этот чат — по состоянию контакта из ядра.
     *
     * Прежде здесь был флаг `identityChanged`, заданный заглушкой
     * (`false` навсегда), а ядро ключ сервера не сверяло: сервер,
     * назвавший свой ключ, получал следующее сообщение. Теперь
     * сверяет ядро (`IdentityChanged`), а экран показывает то же
     * решение заранее — см. [SendGuard].
     */
    private var sendMode: SendGuard.Mode = SendGuard.Mode.OPEN

    /** Счёт собеседника этого чата; `null`, пока контакт не записан. */
    private var peerAccountId: String? = null

    /**
     * Новый конверт — повод забрать очередь.
     *
     * 🔐 Сокет общий на все экраны и закрыт, когда приложение не на
     * экране: открытый сокет — непрерывный признак присутствия,
     * видимый наблюдателю канала (см. [NotificationHub]).
     *
     * Пришёл прямо по сокету (`fresh`) — уже в базе: перечитать переписку
     * без запроса. Перечитывается всегда: пришедшее могло быть кнопками
     * бота или квитанцией, а не сообщением (см. [fetchIncoming]).
     */
    private val onEnvelope: (Boolean) -> Unit = { fresh ->
        if (fresh) {
            // ⚡ Отсюда считается «моментальность», как её видит человек: конверт
            // уже пришёл по сокету и лежит в базе — сколько осталось до
            // текста на экране (`noteShown`). Запросный путь (`fresh = false`)
            // не считается: там круг через Tor виден в своих этапах.
            if (arrivedAt == 0L) arrivedAt = android.os.SystemClock.elapsedRealtime()
            buttonCache.clear()
            reload()
            resolvePeerUsername()
            // Пришло сообщение — скорее всего, сейчас ответят: потоки
            // к серверу открываются заранее (не чаще раза в 12 с).
            prefetchDiscovery()
        } else {
            fetchIncoming(notified = true)
        }
    }

    /**
     * Когда экран начали открывать; `0` — первый показ уже замерен.
     *
     * ⚡ Без замера о скорости интерфейса можно только гадать:
     * сводка показывала сеть и замок ядра, а то, сколько человек
     * ждёт переписку после касания, не измерялось нигде.
     */
    private var openedAt = android.os.SystemClock.elapsedRealtime()

    /** Когда пришёл конверт, ещё не показанный; `0` — ждать нечего. */
    private var arrivedAt = 0L

    /** Идёт ли чтение переписки; второе одновременно не запускается. */
    private var reloading = false

    /** Пока шло чтение, переписка изменилась снова: перечитать ещё раз. */
    private var reloadAgain = false

    /** Идёт ли приём очереди с сервера. */
    private var fetching = false

    /** Пока шёл приём, пришло ещё уведомление. */
    private var fetchAgain = false

    /**
     * Вложения и кнопки уже прочитанных сообщений.
     *
     * За каждым — отдельный поход в ядро на каждое сообщение, а
     * переписка перечитывается на любое событие: без памяти это сотни
     * вызовов на одну новую галочку. Вложения сообщения не меняются;
     * кнопки меняет только приём и нажатие — там память о них
     * сбрасывается.
     *
     * 🔐 В описании вложения лежит ключ его расшифровки: обе памяти
     * стираются при уходе с экрана вместе с перепиской.
     */
    private val attachmentCache = java.util.concurrent.ConcurrentHashMap<String, Attached>()
    private val buttonCache = java.util.concurrent.ConcurrentHashMap<String, List<List<MessageButton>>>()

    /** Вложение сообщения; обёртка — потому что его может не быть. */
    private class Attached(val preview: AttachmentPreview?)

    /** Докуда чат уже отмечен прочитанным за этот показ экрана. */
    private var markedReadUpTo = 0L

    /** На какое сообщение уже ушла квитанция о прочтении. */
    private var receiptedId: String? = null

    /** Время в пузыре. Потокобезопасен, создаётся один раз. */
    private val timeFormat by lazy {
        java.time.format.DateTimeFormatter.ofPattern("HH:mm", java.util.Locale.getDefault())
            .withZone(java.time.ZoneId.systemDefault())
    }

    /** Подписи плашек дня: считаются раз на день, а не на сообщение. */
    private val dayLabels = HashMap<java.time.LocalDate, String>()
    private var dayLabelsFor: java.time.LocalDate? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        // 🔐 Блокировка снимков экрана по настройке пользователя.
        // До setContentView: после отрисовки первый кадр уже мог
        // попасть в снимок переключателя задач.
        SecureWindow.apply(this)

        setContentView(R.layout.activity_chat)

        val chatName = intent.getStringExtra(EXTRA_CHAT_NAME).orEmpty()
        chatId = intent.getStringExtra(EXTRA_CHAT_ID).orEmpty()
        peerUsername = intent.getStringExtra(EXTRA_PEER_USERNAME).orEmpty()
        wasVerified = intent.getBooleanExtra(EXTRA_VERIFIED, false)

        findViewById<TextView>(R.id.chat_title).text = chatName
        findViewById<TextView>(R.id.chat_avatar).text = initialsOf(chatName)
        paintAvatar(findViewById(R.id.chat_avatar), chatName)
        findViewById<View>(R.id.chat_back).setOnClickListener { finish() }

        input = findViewById(R.id.message_input)
        // Недописанное в этом чате — на место (`Drafts`, только в памяти).
        Drafts.get(draftKey()).takeIf { it.isNotEmpty() }?.let { draft ->
            input.setText(draft)
            input.setSelection(draft.length)
        }
        // Discovery собеседника — пока печатают (как на iOS): ядро возьмёт
        // его для отправки, и она — один запрос через Tor, а не два.
        input.doAfterTextChanged { text -> if (!text.isNullOrBlank()) prefetchDiscovery() }
        // Нажали в поле — сейчас начнут печатать.
        input.setOnFocusChangeListener { _, focused -> if (focused) prefetchDiscovery() }
        sendButton = findViewById(R.id.send_button)
        keyChangeBanner = findViewById(R.id.key_change_banner)

        adapter = MessageAdapter(
            onAttachmentClick = ::openAttachment,
            onMessageLongClick = ::showMessageActions,
            dayLabel = ::dayLabel,
            onButtonClick = ::pressButton,
            onQuoteClick = ::jumpTo,
            peerName = { peerUsername.ifEmpty { intent.getStringExtra(EXTRA_CHAT_NAME).orEmpty() } },
            onMentionClick = ::openMention,
        )
        // Очередь отправки доставила или пометила «не отправлено» —
        // перечитать: галочка или «Повторить» видны сразу.
        lifecycleScope.launch { Outbox.revision.drop(1).collect { reload() } }
        messageList = findViewById<RecyclerView>(R.id.message_list).apply {
            // От низа: переписка открывается на последних сообщениях,
            // а короткая прижата к полю ввода.
            layoutManager = LinearLayoutManager(context).apply { stackFromEnd = true }
            adapter = this@ChatActivity.adapter
            // Тихое небо за пузырями — как на iOS (DESIGN.md, «Quiet sky»).
            background = QuietSkyDrawable(context)
            itemAnimator = org.gasapp.app.ui.RiseItemAnimator()
            // Размер списка от содержимого не зависит: изменение строк
            // не пересчитывает раскладку всего экрана.
            setHasFixedSize(true)
            // Пузыри тяжёлые (вложение, кнопки, цитата, реакции): прокрутка
            // туда-обратно берёт готовые строки из запаса, а не собирает
            // и не привязывает их заново на каждом кадре.
            setItemViewCacheSize(MESSAGE_VIEW_CACHE)
            recycledViewPool.setMaxRecycledViews(0, MESSAGE_VIEW_POOL)
        }
        // Ответ свайпом влево — как в Telegram и на iOS.
        androidx.recyclerview.widget.ItemTouchHelper(
            org.gasapp.app.ui.SwipeToReply(
                this,
                canReply = { position -> adapter.itemAt(position)?.let(::canReplyTo) == true },
                onReply = { position ->
                    adapter.itemAt(position)?.takeIf(::canReplyTo)?.let { message ->
                        setReplying(message)
                        showKeyboard()
                    }
                },
            ),
        ).attachToRecyclerView(messageList)

        findViewById<TextView>(R.id.chat_verification_state).apply {
            text = getString(
                if (wasVerified) R.string.chat_verified_state else R.string.chat_unverified_state,
            )
            setTextColor(getColor(if (wasVerified) R.color.status_ok else R.color.text_muted))
            setOnClickListener { openSafetyNumber(chatName) }
        }

        findViewById<GasAppButton>(R.id.request_accept).setOnClickListener { acceptRequest() }
        findViewById<GasAppButton>(R.id.request_decline).setOnClickListener { confirmDeclineRequest() }
        // Одна кнопка плашки на два дела: сверить ключ или, если
        // собеседник заблокирован, снять блокировку.
        findViewById<GasAppButton>(R.id.key_change_verify).setOnClickListener {
            if (sendMode == SendGuard.Mode.BLOCKED) confirmUnblock() else openSafetyNumber(chatName)
        }

        sendButton.setOnClickListener { send() }
        findViewById<ImageView>(R.id.attach_button).setOnClickListener { chooseAttachment() }
        setUpBars()
        showPeerPhoto()
        findViewById<ImageView>(R.id.chat_menu).setOnClickListener { showChatMenu() }
        findViewById<View>(R.id.chat_timer).apply {
            setOnClickListener { showDisappearingOptions() }
            org.gasapp.app.core.TouchTarget.expand(this)
        }

        // 🔐 Индикатор набора не отправляется. Приложение собеседника
        // его не показывает — ядро выбрасывает его при приёме, — а
        // конверт, ушедший в момент набора, сообщал серверу, когда
        // человек печатает, и ничего не давал взамен. Прежде он уходил
        // при включённой передаче присутствия, а настройка обещала,
        // что собеседник увидит набор.
        applySendGuard()
    }

    /**
     * Спрашивает, что именно прикрепить.
     *
     * Медиа и документы разведены, потому что за ними стоят разные
     * системные диалоги: для фото и видео — Photo Picker, который
     * показывает только галерею и не даёт доступа к остальным файлам.
     */
    /**
     * Полоска «ответ на…» над полем ввода и плашка закрепа над перепиской —
     * в коде, а не в раскладке: обе редки и прячутся.
     */
    private fun setUpBars() {
        val density = resources.displayMetrics.density
        val pad = (12 * density).toInt()
        fun bar(): TextView = TextView(this).apply {
            visibility = View.GONE
            setPadding(pad, pad / 2, pad, pad / 2)
            setBackgroundColor(getColor(R.color.bg_raised))
            setTextColor(getColor(R.color.text_primary))
            textSize = 14f
            maxLines = 2
            ellipsize = android.text.TextUtils.TruncateAt.END
        }
        replyBar = bar().apply { setOnClickListener { setReplying(null) } }
        pinnedBar = bar().apply {
            setOnClickListener {
                pinnedId?.let(::jumpTo)
            }
            setOnLongClickListener {
                pin(null)
                true
            }
        }
        val inputRow = findViewById<View>(R.id.input_row)
        (inputRow.parent as? android.view.ViewGroup)?.let { parent ->
            parent.addView(replyBar, parent.indexOfChild(inputRow))
            parent.addView(pinnedBar, parent.indexOfChild(messageList))
        }
        installJumpButton()
    }

    /**
     * Кнопка «вниз» поверх ленты, как в Telegram: видна, пока человек
     * читает выше последних сообщений; новое сообщение его не сдёргивает
     * (см. [show]), а кнопка возвращает вниз одним нажатием.
     */
    private fun installJumpButton() {
        val parent = messageList.parent as? android.view.ViewGroup ?: return
        val index = parent.indexOfChild(messageList)
        val params = messageList.layoutParams
        parent.removeView(messageList)
        val frame = android.widget.FrameLayout(this).apply { layoutParams = params }
        frame.addView(
            messageList,
            android.widget.FrameLayout.LayoutParams(
                android.view.ViewGroup.LayoutParams.MATCH_PARENT,
                android.view.ViewGroup.LayoutParams.MATCH_PARENT,
            ),
        )
        val density = resources.displayMetrics.density
        val size = (44 * density).toInt()
        val margin = (12 * density).toInt()
        val button = ImageView(this).apply {
            setImageResource(R.drawable.ic_chevron_right)
            rotation = 90f
            imageTintList = android.content.res.ColorStateList.valueOf(
                androidx.core.content.ContextCompat.getColor(context, R.color.text_primary),
            )
            val pad = (11 * density).toInt()
            setPadding(pad, pad, pad, pad)
            background = android.graphics.drawable.GradientDrawable().apply {
                shape = android.graphics.drawable.GradientDrawable.OVAL
                setColor(androidx.core.content.ContextCompat.getColor(context, R.color.bg_raised))
                setStroke(density.toInt().coerceAtLeast(1), androidx.core.content.ContextCompat.getColor(context, R.color.line))
            }
            elevation = 4 * density
            contentDescription = getString(R.string.jump_to_latest)
            visibility = View.GONE
            setOnClickListener {
                performHapticFeedback(android.view.HapticFeedbackConstants.CLOCK_TICK)
                if (adapter.size > 0) messageList.smoothScrollToPosition(adapter.size - 1)
            }
        }
        frame.addView(
            button,
            android.widget.FrameLayout.LayoutParams(size, size, android.view.Gravity.BOTTOM or android.view.Gravity.END)
                .apply { setMargins(margin, margin, margin, margin) },
        )
        parent.addView(frame, index)
        messageList.addOnScrollListener(object : RecyclerView.OnScrollListener() {
            override fun onScrolled(recyclerView: RecyclerView, dx: Int, dy: Int) {
                val away = recyclerView.canScrollVertically(1)
                val want = if (away) View.VISIBLE else View.GONE
                if (button.visibility != want) {
                    if (away) {
                        button.alpha = 0f
                        button.visibility = View.VISIBLE
                        button.animate().alpha(1f).setDuration(150).start()
                    } else {
                        button.animate().alpha(0f).setDuration(120).withEndAction { button.visibility = View.GONE }.start()
                    }
                }
            }
        })
    }

    /** Фото собеседника в шапке — если он его прислал. */
    private fun showPeerPhoto() {
        lifecycleScope.launch {
            val photo = withContext(Dispatchers.IO) {
                // Одно фото, а не все: прежде ради шапки читались фото всех чатов.
                runCatching { Core.messenger().chatPhoto(chatId) }
                    .getOrNull()
                    ?.let { org.gasapp.app.ui.ProfilePhotos.decode(it) }
            } ?: return@launch
            findViewById<TextView>(R.id.chat_avatar).apply {
                text = ""
                background = androidx.core.graphics.drawable.RoundedBitmapDrawableFactory
                    .create(resources, photo)
                    .apply { isCircular = true }
            }
        }
    }

    /** Ответить можно на ушедшее сообщение, пока переписка открыта. */
    private fun canReplyTo(message: MessageItem): Boolean =
        sendMode == SendGuard.Mode.OPEN &&
            !message.messageId.startsWith(MessageAdapter.LOCAL_ID_PREFIX) &&
            message.status != DeliveryMark.Failed

    /** Клавиатура — сразу: свайп ответа значит «сейчас напишу». */
    private fun showKeyboard() {
        input.requestFocus()
        input.post {
            getSystemService(android.view.inputmethod.InputMethodManager::class.java)
                ?.showSoftInput(input, android.view.inputmethod.InputMethodManager.SHOW_IMPLICIT)
        }
    }

    /** Ключ черновика: чат, а у нового, ещё без чата, — имя собеседника. */
    /**
     * Нажали `@имя` в сообщении — сразу чат с ним, как на iOS. Известный
     * контакт открывается без сети (ключ уже закреплён); незнакомый —
     * `addContactByMention`: ключ называет сервер, событие — в журнал
     * безопасности, смена ключа известного имени — по-прежнему запрет.
     */
    private fun openMention(name: String) {
        if (name == peerUsername.lowercase()) return
        lifecycleScope.launch {
            val known = withContext(Dispatchers.IO) {
                runCatching {
                    Core.messenger().contacts().firstOrNull {
                        it.username?.lowercase() == name && !it.chatId.isNullOrEmpty() && !it.replaced
                    }
                }.getOrNull()
            }
            val contact = known ?: run {
                // Незнакомый — ключ называет сервер. Tor ещё подключается —
                // дождаться, а не отвечать «не открыть» сразу.
                Reach.awaitRoute()
                withContext(Dispatchers.IO) {
                    runCatching { Core.messenger().addContactByMention(name, System.currentTimeMillis()) }.getOrNull()
                }
            }
            if (contact == null) {
                GasAppToast.show(this@ChatActivity, getString(R.string.mention_open_failed, name), GasAppToast.Tone.Error)
                return@launch
            }
            val username = contact.username ?: name
            startActivity(
                Intent(this@ChatActivity, ChatActivity::class.java)
                    .putExtra(EXTRA_CHAT_ID, contact.chatId.orEmpty())
                    .putExtra(EXTRA_CHAT_NAME, username)
                    .putExtra(EXTRA_PEER_USERNAME, username)
                    .putExtra(EXTRA_VERIFIED, contact.verified),
            )
        }
    }

    private fun draftKey(): String = chatId.ifEmpty { peerUsername.takeIf { it.isNotEmpty() }?.let { "@$it" }.orEmpty() }

    private fun setReplying(message: MessageItem?) {
        replyingTo = message
        replyBar.visibility = if (message == null) View.GONE else View.VISIBLE
        if (message != null) {
            val whom = if (message.outgoing) getString(R.string.reply_cancel) else peerUsername.ifEmpty { chatName() }
            replyBar.text = "↩ " + getString(R.string.reply_to, whom) + "\n" +
                message.text.ifEmpty { getString(R.string.attachment_document) } + "   ✕"
            input.requestFocus()
        }
    }

    private fun showPinned() {
        val pinned = shownMessages.firstOrNull { it.messageId == pinnedId }
        pinnedBar.visibility = if (pinned == null) View.GONE else View.VISIBLE
        if (pinned != null) {
            pinnedBar.text = "📌 " + getString(R.string.pinned_title) + "\n" +
                pinned.text.ifEmpty { getString(R.string.attachment_document) }
        }
    }

    /** Закрепить у обоих (`null` — открепить): на экране сразу. */
    private fun pin(messageId: String?) {
        val previous = pinnedId
        val intent = PendingPin(messageId)
        pendingPin = intent
        pinnedId = messageId
        showPinned()
        lifecycleScope.launch {
            val done = Reach.settle({ pendingPin == intent }) {
                Core.messenger().pinMessage(peerUsername, messageId, System.currentTimeMillis())
            }
            // Снимается только своё: новое нажатие поставило другое.
            val latest = pendingPin == intent
            if (latest) pendingPin = null
            if (!done && latest) {
                pinnedId = previous
                showPinned()
                GasAppToast.show(this@ChatActivity, R.string.pin_failed, GasAppToast.Tone.Error)
            }
        }
    }

    /**
     * Реакция: та же своя — снять, иная — поставить. На экране сразу,
     * собеседнику — следом; не ушла — перечитывание вернёт как было.
     * Прежде реакция появлялась только после круга через Tor.
     */
    private fun react(message: MessageItem, emoji: String) {
        val own = message.reactions.firstOrNull { it.second }?.first
        val next = if (own == emoji) "" else emoji
        val target = message.messageId
        pendingReactions[target] = next
        withPendingReactions(shownMessages).let {
            adapter.submit(it)
            shownMessages = it
        }
        lifecycleScope.launch {
            val done = Reach.settle({ pendingReactions[target] == next }) {
                Core.messenger().sendReaction(peerUsername, target, next, System.currentTimeMillis())
            }
            if (pendingReactions[target] == next) pendingReactions.remove(target)
            if (!done) GasAppToast.show(this@ChatActivity, R.string.reaction_failed, GasAppToast.Tone.Error)
            reload()
        }
    }

    /** Свои реакции в пути — поверх прочитанного из базы. */
    private fun withPendingReactions(messages: List<MessageItem>): List<MessageItem> {
        if (pendingReactions.isEmpty()) return messages

        return messages.map { item ->
            val emoji = pendingReactions[item.messageId] ?: return@map item
            val others = item.reactions.filter { !it.second }
            item.copy(reactions = if (emoji.isEmpty()) others else others + (emoji to true))
        }
    }

    /** Переслать: выбрать собеседника из контактов. */
    private fun chooseForward(message: MessageItem) {
        lifecycleScope.launch {
            val names = withContext(Dispatchers.IO) {
                runCatching { Core.messenger().contacts() }.getOrDefault(emptyList())
                    .filter { !it.replaced && !it.keyChanged }
                    .mapNotNull { it.username }
                    .distinct()
                    .sorted()
            }
            if (names.isEmpty()) {
                GasAppToast.show(this@ChatActivity, R.string.no_contacts_yet, GasAppToast.Tone.Info)
                return@launch
            }
            val sheet = GasAppSheet.on(this@ChatActivity, R.string.forward_to)
            for (name in names) {
                sheet.action("@$name", R.drawable.ic_send) { forward(message, name) }
            }
            sheet.show()
        }
    }

    private fun forward(message: MessageItem, name: String) {
        lifecycleScope.launch {
            // Текст — через очередь отправки: записан сразу и уйдёт, как
            // только будет связь. Прежде — прямой отправкой, и сразу после
            // возврата в приложение (Tor ещё подключался) — «не переслано».
            if (message.attachment == null) {
                val now = System.currentTimeMillis()
                val queued = withContext(Dispatchers.IO) {
                    runCatching { Core.messenger().queueMessage(name, message.text, null, now) }.getOrNull()
                }
                if (queued != null) {
                    Outbox.kick()
                    GasAppToast.show(this@ChatActivity, R.string.forwarded, GasAppToast.Tone.Success)
                    return@launch
                }
            }
            // Вложение (или чата с ним ещё нет) — прямо, дождавшись Tor.
            Reach.awaitRoute()
            val done = withContext(Dispatchers.IO) {
                runCatching {
                    val now = System.currentTimeMillis()
                    if (message.attachment != null) {
                        Core.messenger().forwardMessage(name, message.messageId, now)
                    } else {
                        Core.messenger().sendMessage(name, message.text, now)
                    }
                }.isSuccess
            }
            GasAppToast.show(
                this@ChatActivity,
                if (done) R.string.forwarded else R.string.forward_failed,
                if (done) GasAppToast.Tone.Success else GasAppToast.Tone.Error,
            )
        }
    }

    /** Голосовое: запись, «Отправить» — уходит, «Отмена» — стирается. */
    private fun recordVoice() {
        if (checkSelfPermission(android.Manifest.permission.RECORD_AUDIO) !=
            android.content.pm.PackageManager.PERMISSION_GRANTED
        ) {
            askMicrophone.launch(android.Manifest.permission.RECORD_AUDIO)
            return
        }
        if (!voiceRecorder.start()) {
            GasAppToast.show(this, R.string.mic_denied, GasAppToast.Tone.Warning)
            return
        }
        val label = TextView(this).apply {
            textSize = 18f
            setTextColor(getColor(R.color.text_primary))
            val pad = (24 * resources.displayMetrics.density).toInt()
            setPadding(pad, pad, pad, pad)
        }
        val ticker = object : Runnable {
            override fun run() {
                val seconds = voiceRecorder.elapsedMillis / 1000
                label.text = getString(R.string.voice_recording, "%d:%02d".format(seconds / 60, seconds % 60))
                if (voiceRecorder.recording) label.postDelayed(this, 250)
            }
        }
        ticker.run()
        voiceDialog = GasAppDialog(this)
            .title(R.string.attach_voice)
            .content(label)
            .cancelable(false)
            .secondary(R.string.voice_cancel) { voiceRecorder.cancel() }
            .primary(R.string.voice_send) { voiceRecorder.finish()?.let(::sendVoice) }
            .onDismiss { voiceDialog = null }
            .show()
    }

    private fun sendVoice(voice: org.gasapp.app.core.VoiceRecorder.Voice) {
        val device = Core.deviceId ?: return
        val local = placeholder(AttachmentKindMark.Voice, null, voice.audio.size.toLong(), voice.durationMillis)
        startUpload(local)
        lifecycleScope.launch {
            awaitTorForAction()
            val done = withContext(Dispatchers.IO) {
                runCatching {
                    val file = FfiAttachmentFile(
                        kind = FfiAttachmentKind.VOICE,
                        bytes = voice.audio,
                        name = "voice.m4a",
                        description = null,
                        durationMillis = voice.durationMillis.toUInt(),
                        waveform = voice.waveform,
                    )
                    withQuickRetry {
                        Core.messenger().sendAttachment(peerUsername, device, file, "", System.currentTimeMillis())
                    }
                }.isSuccess
            }
            uploading.remove(local)
            reload()
            if (!done) GasAppToast.show(this@ChatActivity, R.string.voice_failed, GasAppToast.Tone.Error)
        }
    }

    /** Голосовое в пузыре: скачать в память и играть; повторное нажатие — стоп. */
    private fun playVoice(attachment: AttachmentPreview) {
        val device = Core.deviceId ?: return
        if (org.gasapp.app.core.VoicePlayer.playing?.contentEquals(attachment.descriptor) == true) {
            org.gasapp.app.core.VoicePlayer.stop()
            return
        }
        lifecycleScope.launch {
            val bytes = withContext(Dispatchers.IO) {
                runCatching {
                    Core.messenger().fetchAttachment(device, attachment.descriptor, System.currentTimeMillis())
                }.getOrNull()
            }
            if (bytes == null || !org.gasapp.app.core.VoicePlayer.toggle(attachment.descriptor, bytes)) {
                GasAppToast.show(this@ChatActivity, R.string.voice_play_failed, GasAppToast.Tone.Error)
            }
        }
    }

    private fun chooseAttachment() {
        GasAppSheet.on(this, R.string.attach)
            .action(getString(R.string.attach_photo), R.drawable.ic_image) {
                pickMedia.launch(arrayOf("image/*", "video/*"))
            }
            .action(getString(R.string.attach_voice), R.drawable.ic_mic) { recordVoice() }
            .action(getString(R.string.attach_file), R.drawable.ic_file) {
                pickDocument.launch(arrayOf("*/*"))
            }
            .show()
    }

    /**
     * Выбор фото или видео.
     *
     * 🔐 `OpenDocument`, а не разрешение READ_MEDIA_IMAGES: системный
     * диалог отдаёт приложению ровно тот файл, который человек указал.
     * Разрешение открыло бы всю галерею разом и навсегда — включая
     * снимки, которые пользователь никому показывать не собирался.
     */
    private val pickMedia = registerForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri -> uri?.let { sendAttachment(it, mediaKindOf(it)) } }

    /** Выбор произвольного файла. */
    private val pickDocument = registerForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri -> uri?.let { sendAttachment(it, FfiAttachmentKind.DOCUMENT) } }

    /**
     * Определяет тип по MIME, который сообщил поставщик содержимого.
     *
     * 🔐 Не по расширению имени: имя выбирает отправитель, и
     * «отчёт.jpg», который на деле исполняемый файл, не должен
     * поехать как картинка. MIME здесь — подсказка **нашей** системы
     * о **нашем** файле, а не то, что пришло по сети.
     */
    private fun mediaKindOf(uri: Uri): FfiAttachmentKind =
        when {
            contentResolver.getType(uri)?.startsWith("video/") == true ->
                FfiAttachmentKind.VIDEO

            else -> FfiAttachmentKind.IMAGE
        }

    /**
     * Шифрует файл и отправляет его собеседнику.
     *
     * # Про чтение целиком в память
     *
     * 🔐 Файл читается в память, а не переписывается во временный
     * файл: временная копия лежала бы на диске в открытом виде вне
     * зашифрованного хранилища, и её подхватили бы системные бэкапы.
     * Предел в 100 МБ делает это допустимым.
     */
    private fun sendAttachment(uri: Uri, kind: FfiAttachmentKind) {
        val device = Core.deviceId

        if (device == null) {
            GasAppToast.show(this, R.string.attach_failed, GasAppToast.Tone.Error)

            return
        }

        // 🔐 Метаданные ядро удаляет только у известных форматов фото,
        // видео и звука. Всё прочее (TIFF, FLAC, WebM, PDF, Word…) уйдёт
        // как есть — сначала спросить (аудит 2026-11-28; так же на iOS).
        if (AttachmentPrep.isCleanedMime(contentResolver.getType(uri))) {
            uploadAttachment(uri, kind, device)
        } else {
            GasAppDialog(this)
                .title(R.string.attach_as_is_title)
                .message(R.string.attach_as_is_body)
                .secondary()
                .primary(R.string.send) { uploadAttachment(uri, kind, device) }
                .show()
        }
    }

    /** Читает, готовит и отправляет уже одобренное вложение. */
    private fun uploadAttachment(uri: Uri, kind: FfiAttachmentKind, device: String) {
        val mark = when (kind) {
            FfiAttachmentKind.IMAGE -> AttachmentKindMark.Image
            FfiAttachmentKind.VIDEO -> AttachmentKindMark.Video
            FfiAttachmentKind.VOICE -> AttachmentKindMark.Voice
            else -> AttachmentKindMark.Document
        }
        val size = runCatching {
            contentResolver.openAssetFileDescriptor(uri, "r")?.use { it.length }
        }.getOrNull()?.takeIf { it > 0 } ?: 0L
        val local = placeholder(mark, runCatching { displayNameOf(uri) }.getOrNull(), size)
        startUpload(local)

        lifecycleScope.launch {
            awaitTorForAction()
            val outcome = withContext(Dispatchers.IO) {
                runCatching {
                    val raw = readAttachment(uri)
                        ?: return@runCatching AttachOutcome.Unreadable

                    if (raw.size > MAX_ATTACHMENT_BYTES) {
                        return@runCatching AttachOutcome.TooLarge
                    }

                    // HEIC/AVIF — в JPEG: их метаданные ядро вырезать не может
                    // и отвергает такие файлы (см. AttachmentPrep).
                    val bytes = if (kind == FfiAttachmentKind.IMAGE) {
                        // Фотографией — ужатой, как в Telegram и WhatsApp: через
                        // Tor размер — это время.
                        AttachmentPrep.preparePhoto(raw)
                    } else {
                        AttachmentPrep.prepare(raw)
                    }

                    if (bytes.size > MAX_ATTACHMENT_BYTES) {
                        return@runCatching AttachOutcome.TooLarge
                    }

                    val file = FfiAttachmentFile(
                        kind = kind,
                        bytes = bytes,
                        name = displayNameOf(uri),
                        description = null,
                        durationMillis = null,
                        waveform = null,
                    )
                    withQuickRetry {
                        Core.messenger().sendAttachment(peerUsername, device, file, "", System.currentTimeMillis())
                    }

                    AttachOutcome.Sent
                }.getOrDefault(AttachOutcome.Failed)
            }

            uploading.remove(local)
            if (outcome != AttachOutcome.Sent) reload()
            when (outcome) {
                AttachOutcome.Sent -> reload()
                AttachOutcome.TooLarge ->
                    GasAppToast.show(this@ChatActivity, R.string.attach_too_large, GasAppToast.Tone.Error)

                AttachOutcome.Unreadable ->
                    GasAppToast.show(this@ChatActivity, R.string.attach_unreadable, GasAppToast.Tone.Error)

                AttachOutcome.Failed ->
                    GasAppToast.show(this@ChatActivity, R.string.attach_failed, GasAppToast.Tone.Error)
            }
        }
    }

    /**
     * Читает выбранный файл.
     *
     * Возвращает `null`, если поставщик содержимого отказал: файл мог
     * быть удалён между выбором и чтением, а на облачных хранилищах
     * ещё и не скачаться.
     */
    private fun readAttachment(uri: Uri): ByteArray? =
        runCatching {
            // Не больше предела плюс байт: гигабайтный файл иначе читался
            // в память целиком ради отказа «слишком большой» (и ронял
            // приложение раньше, чем до отказа доходило).
            contentResolver.openInputStream(uri)?.use { stream ->
                val out = java.io.ByteArrayOutputStream()
                val buffer = ByteArray(READ_BUFFER)
                var total = 0
                while (total <= MAX_ATTACHMENT_BYTES) {
                    val read = stream.read(buffer)
                    if (read < 0) break
                    out.write(buffer, 0, read)
                    total += read
                }
                out.toByteArray()
            }
        }.getOrNull()

    /**
     * Достаёт отображаемое имя файла.
     *
     * 🔐 Имя уходит зашифрованным вместе с описанием: «результаты
     * анализов.jpg» говорит о человеке больше, чем сам факт отправки.
     */
    private fun displayNameOf(uri: Uri): String? =
        runCatching {
            contentResolver.query(uri, null, null, null, null)?.use { cursor ->
                val column = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)

                if (column >= 0 && cursor.moveToFirst()) {
                    // 🔐 Имя — от чужого провайдера (см. FileNames).
                    cursor.getString(column)?.let(org.gasapp.app.core.FileNames::safe)
                } else {
                    null
                }
            }
        }.getOrNull()

    /** Чем закончилась отправка вложения. */
    private enum class AttachOutcome {
        Sent,
        TooLarge,
        Unreadable,
        Failed,
    }

    override fun onStart() {
        super.onStart()

        resolvePeerUsername()
        // Открыли чат — скорее всего, будут писать: discovery и потоки
        // к серверу — заранее, как на iOS (первое сообщение без ожидания).
        prefetchDiscovery()
        refreshSendMode()
        reload()
        // Сервер не спрашивается, если сокет и так слушает с последнего
        // приёма (см. NotificationHub.caughtUp).
        if (!NotificationHub.caughtUp()) fetchIncoming()

        // Уведомления вместо опроса: сообщение появляется, как только
        // сервер поставил конверт в очередь, а не когда пользователь
        // догадался обновить экран.
        NotificationHub.subscribe(onEnvelope)
    }

    /**
     * 🔐 Закрывает сокет и очищает переписку при уходе с экрана.
     *
     * Расшифрованный текст не должен переживать сворачивание
     * приложения, а открытый сокет — это непрерывный признак
     * присутствия, видимый наблюдателю канала.
     */
    override fun onStop() {
        super.onStop()

        NotificationHub.unsubscribe(onEnvelope)
        expiryWatch.stop()
        // Недописанное — в черновик: вернётся, когда человек вернётся в чат.
        Drafts.put(draftKey(), input.text?.toString().orEmpty())

        adapter.clear()
        forgetShown()

        // 🔐 Голосовое, брошенное на середине, стирается, а не ждёт
        // в кеше открытым звуком; играющее — замолкает (аудит 2026-11-28).
        if (voiceRecorder.recording) voiceRecorder.cancel()
        voiceDialog?.dismiss()
        voiceDialog = null
        org.gasapp.app.core.VoicePlayer.stop()

        // ⚠️ Сохранение вложения здесь не отменяется, и это
        // не упущение. Диалог выбора места — полноэкранная
        // активность, то есть этот `onStop` и есть открытый
        // диалог. Очистка отсюда означала бы, что сохранить
        // вложение нельзя никогда (см. [PendingSave]).
        pendingSave.onScreenStopped()
    }
    /**
     * 🔐 Показывает, можно ли писать в чат, и почему нельзя.
     *
     * Отправку запрещает не экран, а ядро: сообщение на ключ, которого
     * человек не выбирал, оно не зашифрует. Здесь то же решение
     * показывается заранее — поле ввода закрыто, баннер объясняет
     * причину и предлагает выход.
     */
    private fun applySendGuard() {
        val allowed = sendMode == SendGuard.Mode.OPEN

        sendButton.isEnabled = allowed
        input.isEnabled = allowed
        // Закрытое поле говорит, почему закрыто: одинаковое с открытым
        // поле «Сообщение», которое не принимает ввод, выглядит поломкой.
        input.setHint(if (allowed) R.string.message_hint else R.string.message_hint_closed)
        // Вложение — тоже отправка: ядро отвергло бы его так же, но уже
        // после выбора файла и очистки метаданных.
        findViewById<ImageView>(R.id.attach_button).apply {
            isEnabled = allowed
            alpha = if (allowed) 1f else DISABLED_ALPHA
        }
        keyChangeBanner.visibility = if (allowed) View.GONE else View.VISIBLE
        findViewById<View>(R.id.request_actions).visibility =
            if (sendMode == SendGuard.Mode.REQUEST) View.VISIBLE else View.GONE
        findViewById<View>(R.id.request_awaiting).visibility =
            if (awaitingPeer) View.VISIBLE else View.GONE

        val name = peerUsername.ifEmpty { intent.getStringExtra(EXTRA_CHAT_NAME).orEmpty() }
        val bannerButton = findViewById<GasAppButton>(R.id.key_change_verify)
        bannerButton.setText(
            if (sendMode == SendGuard.Mode.BLOCKED) R.string.chat_unblock else R.string.verify_safety_number,
        )

        when (sendMode) {
            SendGuard.Mode.OPEN -> Unit

            SendGuard.Mode.BLOCKED -> {
                findViewById<TextView>(R.id.key_change_title).text = getString(R.string.blocked_title, name)
                findViewById<TextView>(R.id.key_change_body).setText(R.string.blocked_body)
                bannerButton.visibility = View.VISIBLE
            }

            SendGuard.Mode.CHOOSE_KEY -> {
                findViewById<TextView>(R.id.key_change_title).setText(R.string.key_changed_title)
                findViewById<TextView>(R.id.key_change_body).text =
                    getString(R.string.key_changed_body, name)
                findViewById<View>(R.id.key_change_verify).visibility = View.VISIBLE
            }

            // 🔐 Ключ назвал только сервер. Писать можно после сверки
            // safety number или по ссылке/QR самого собеседника.
            SendGuard.Mode.CONFIRM_KEY -> {
                findViewById<TextView>(R.id.key_change_title).setText(R.string.key_unconfirmed_title)
                findViewById<TextView>(R.id.key_change_body).text =
                    getString(R.string.key_unconfirmed_body, name)
                findViewById<View>(R.id.key_change_verify).visibility = View.VISIBLE
            }

            // 🔐 Запрос от незнакомца: «Принять» или «Отклонить».
            SendGuard.Mode.REQUEST -> {
                findViewById<TextView>(R.id.key_change_title).text =
                    getString(R.string.request_title, name)
                findViewById<TextView>(R.id.key_change_body).setText(R.string.request_body)
                findViewById<View>(R.id.key_change_verify).visibility = View.GONE
            }

            SendGuard.Mode.REPLACED -> {
                findViewById<TextView>(R.id.key_change_title).setText(R.string.key_replaced_title)
                findViewById<TextView>(R.id.key_change_body).text =
                    getString(R.string.key_replaced_body, name)
                findViewById<View>(R.id.key_change_verify).visibility = View.GONE
            }
        }
    }

    /**
     * Перечитывает состояние контакта из ядра и применяет его.
     *
     * Из ядра, а не из extras: отметка сверки и смена ключа меняются,
     * пока экран открыт или свёрнут, — в том числе самой отправкой,
     * которую ядро отвергло.
     */
    private fun refreshSendMode() {
        lifecycleScope.launch {
            // Один заход в фоновый поток на все три чтения: каждый
            // отдельный — это лишняя пересадка между потоками.
            val (contact, request, isBlocked) = withContext(Dispatchers.IO) {
                val contact = runCatching {
                    Core.messenger().contacts().firstOrNull { candidate ->
                        if (chatId.isNotEmpty()) {
                            candidate.chatId == chatId
                        } else {
                            candidate.username == peerUsername && !candidate.replaced
                        }
                    }
                }.getOrNull()
                val request = chatId.takeIf { it.isNotEmpty() }
                    ?.let { runCatching { Core.messenger().chatRequest(it) }.getOrNull() }
                    ?: FfiChatRequest.SETTLED
                val isBlocked = chatId.takeIf { it.isNotEmpty() }
                    ?.let { runCatching { Core.messenger().isChatBlocked(it) }.getOrNull() }
                    ?: false

                Triple(contact, request, isBlocked)
            }
            awaitingPeer = request == FfiChatRequest.OUTGOING
            blocked = isBlocked

            peerAccountId = contact?.accountId
            wasVerified = contact?.verified ?: wasVerified
            // Контакта нет или прочитать его не удалось — ключ не
            // подтверждён: отправку это не откроет, её решает ядро.
            sendMode = SendGuard.decide(
                keyChanged = contact?.keyChanged == true,
                replaced = contact?.replaced == true,
                keyConfirmed = contact?.keyConfirmed == true,
                isBot = contact?.isBot == true,
                request = request == FfiChatRequest.INCOMING,
                blocked = blocked,
            )

            // Три уровня: сверен лично, подтверждён журналом ключей
            // (писать можно, но личная сверка сильнее), не подтверждён.
            findViewById<TextView>(R.id.chat_verification_state).apply {
                val (label, color) = when {
                    wasVerified -> R.string.chat_verified_state to R.color.status_ok
                    contact?.ktConfirmed == true -> R.string.chat_kt_state to R.color.accent_base
                    // Бот — программа: «не сверен» было бы упрёком в том,
                    // чего сделать нельзя (сверять цифры не с кем).
                    contact?.isBot == true -> R.string.chat_bot_state to R.color.accent_base
                    else -> R.string.chat_unverified_state to R.color.text_muted
                }
                // Цветом — вместе с текстом (раздел 20.5): зелёный только
                // у личной сверки, как пилюля «verified» в UI kit.
                text = getString(label)
                setTextColor(getColor(color))
            }

            applySendGuard()
        }
    }

    /** Принимает запрос: переписка открывается, собеседник узнаёт о согласии. */
    private fun acceptRequest() {
        lifecycleScope.launch {
            withContext(Dispatchers.IO) {
                runCatching { Core.messenger().acceptChat(chatId, System.currentTimeMillis()) }
            }
            refreshSendMode()
        }
    }

    /**
     * 🔐 Отклоняет запрос после подтверждения: переписка удаляется,
     * а незнакомец не узнаёт даже того, что сообщение прочли.
     */
    private fun confirmDeclineRequest() {
        GasAppDialog(this)
            .title(R.string.request_decline_title)
            .message(R.string.request_decline_body)
            .secondary()
            .primary(R.string.request_decline, GasAppDialog.Tone.Danger) {
                lifecycleScope.launch {
                    withContext(Dispatchers.IO) {
                        runCatching { Core.messenger().declineChat(chatId, System.currentTimeMillis()) }
                    }
                    adapter.clear()
                    finish()
                }
            }
            .show()
    }

    /// Discovery собеседника заранее (`prefetchDiscovery`): ядро возьмёт его
    /// для следующей отправки один раз и не старше 20 секунд, проверив как
    /// свежий. Не чаще раза в 12 секунд: обновляется раньше, чем истечёт,
    /// пока человек печатает (заодно держит открытыми потоки Tor). Сервер
    /// сверяет отпечаток ответа при отправке (`send_check`) — ядро шлёт по
    /// запомненному и сюда отвечает сразу, без сети.
    private fun prefetchDiscovery() {
        val peer = peerUsername
        val now = System.currentTimeMillis()
        if (peer.isEmpty() || now - lastPrefetch < 12_000) return
        lastPrefetch = now
        lifecycleScope.launch(Dispatchers.IO) {
            // Чат открыли сразу после входа — Tor ещё подключается: запрос
            // отвергся бы мгновенно, а следующий — не раньше чем через 12 с,
            // и первое сообщение шло бы через Tor двумя кругами. Дождаться.
            Reach.awaitRoute()
            runCatching { Core.messenger().prefetchDiscovery(peer, System.currentTimeMillis()) }
        }
    }

    private fun send() {
        val text = input.text?.toString().orEmpty().trim()
        if (text.isEmpty()) {
            return
        }
        val reply = replyingTo
        setReplying(null)
        input.setText("")
        // Заранее запрошенный discovery израсходован: следующему сообщению —
        // новый, как только начнут печатать.
        lastPrefetch = 0L

        lifecycleScope.launch {
            val now = System.currentTimeMillis()
            // ⚡ В очередь отправки: запись в базу — миллисекунды, без сети
            // и без замка ядра. Сообщение уже не пропадёт — ни при выходе
            // из чата, ни при выгрузке приложения; доставка — `Outbox`.
            val queued = withContext(Dispatchers.IO) {
                runCatching {
                    Core.messenger().queueMessage(peerUsername, text, reply?.messageId, now)
                }.getOrNull()
            }
            if (queued == null) {
                // Чата ещё нет (первое сообщение новому собеседнику) — прямо.
                sendDirect(text, reply)
                return@launch
            }
            adapter.append(
                MessageItem(
                    messageId = queued,
                    text = text,
                    time = timeNow(),
                    outgoing = true,
                    status = DeliveryMark.Pending,
                    timestampMillis = now,
                    isReply = reply != null,
                    quote = reply?.text,
                    replyTo = reply?.messageId,
                    quoteMine = reply?.outgoing == true,
                ),
            )
            messageList.scrollToPosition(adapter.size - 1)
            Outbox.kick()
            reload()
        }
    }

    /**
     * Первое сообщение новому собеседнику: его ключ узнаётся из сети,
     * очереди без чата писать некуда.
     */
    private fun sendDirect(text: String, reply: MessageItem?) {
        // Статус Pending, а не Sent: сообщение ещё не ушло на сервер.
        // Показать «отправлено» до подтверждения значило бы соврать
        // пользователю о состоянии его переписки.
        val localId = "${MessageAdapter.LOCAL_ID_PREFIX}${System.currentTimeMillis()}"
        adapter.append(
            MessageItem(
                messageId = localId,
                text = text,
                time = timeNow(),
                outgoing = true,
                status = DeliveryMark.Pending,
                timestampMillis = System.currentTimeMillis(),
                isReply = reply != null,
                quote = reply?.text,
                replyTo = reply?.messageId,
                quoteMine = reply?.outgoing == true,
            ),
        )

        // Своё сообщение всегда на виду, где бы ни стояла прокрутка.
        messageList.scrollToPosition(adapter.size - 1)

        lifecycleScope.launch {
            // Новый собеседник часто приходит по ссылке из другого
            // приложения — Tor ещё подключается: дождаться, а не ставить
            // крест сразу (при закрытом маршруте запрос не уходит вовсе).
            Reach.awaitRoute()
            val sent = withContext(Dispatchers.IO) {
                runCatching {
                    if (reply != null) {
                        Core.messenger()
                            .sendReply(peerUsername, text, reply.messageId, System.currentTimeMillis())
                    } else {
                        Core.messenger()
                            .sendMessage(peerUsername, text, System.currentTimeMillis())
                    }
                }
            }

            // 🔐 Ядро отвергло ключ: сервер назвал другой или ключ ещё
            // не подтверждён. Текст возвращается в поле — он не ушёл
            // никуда, — а экран перечитывает контакт и показывает,
            // что сделать.
            when (sent.exceptionOrNull()) {
                is FfiException.IdentityChanged -> {
                    input.setText(text)
                    GasAppToast.show(this@ChatActivity, R.string.key_changed_title, GasAppToast.Tone.Warning)
                    refreshSendMode()
                }

                is FfiException.PeerUnconfirmed -> {
                    input.setText(text)
                    GasAppToast.show(
                        this@ChatActivity,
                        R.string.key_unconfirmed_title,
                        GasAppToast.Tone.Warning,
                    )
                    refreshSendMode()
                }

                else -> Unit
            }

            // Отказ показывается крестом, а не молчанием: сообщение,
            // выглядящее отправленным, но не ушедшее, — худший исход,
            // потому что пользователь считает, что его прочитали.
            reload(markFailed = sent.isFailure)
        }
    }

    /**
     * Перечитывает переписку из хранилища.
     *
     * Источник истины — ядро, а не то, что уже показано на экране:
     * иначе список расходился бы с базой после отправки, приёма или
     * возврата на экран.
     */
    private fun reload(markFailed: Boolean = false) {
        // Одно чтение за раз. Прежде каждое событие запускало своё, и
        // запоздавшее могло лечь поверх более свежего.
        if (reloading) {
            reloadAgain = true

            return
        }

        reloading = true

        lifecycleScope.launch {
            try {
                var keepOnEmpty = markFailed

                do {
                    reloadAgain = false

                    // Пустой экран заполняется в два приёма: сначала
                    // последние сообщения — их хватает на экран с
                    // запасом, и появляются они сразу, — затем вся
                    // загружаемая переписка, уже под прокрутку вверх.
                    var messages = emptyList<MessageItem>()
                    var complete = false
                    val initial = adapter.size == 0

                    if (initial) {
                        messages = withContext(Dispatchers.IO) { readMessages(FIRST_PAGE) }
                        complete = messages.size < FIRST_PAGE.toInt()

                        if (!complete) show(messages)
                    }

                    if (!complete) {
                        // Экран уже показан — только хвост, склеенный с
                        // показанным: с несколькими живыми чатами это чтение
                        // на каждое новое сообщение, и 200 сообщений с
                        // вложениями каждый раз стояли перед показом нового.
                        // Истёк срок — целиком: исчезнувшее может лежать
                        // и старее хвоста, а склейка оставила бы его на виду.
                        val shown = shownMessages
                        val whole = reloadWhole
                        reloadWhole = false
                        messages = withContext(Dispatchers.IO) {
                            if (initial || whole) {
                                readMessages(MESSAGE_LIMIT)
                            } else {
                                mergeTail(readMessages(TAIL_PAGE), shown) ?: readMessages(MESSAGE_LIMIT)
                            }
                        }
                    }

                    if (!(messages.isEmpty() && keepOnEmpty)) {
                        show(messages)
                        acknowledge(messages)
                    }

                    keepOnEmpty = false
                } while (reloadAgain && isShown())

                refreshTimer()
            } finally {
                reloading = false
            }
        }
    }

    /** Перечитывание, когда исчезает ближайшее сообщение. */
    private val expiryWatch = ExpiryWatch {
        reloadWhole = true
        reload()
    }

    /** Следующее перечитывание — целиком, без склейки с показанным. */
    private var reloadWhole = false

    /** Таймер чата, как его показывает шапка; `null` — ещё не прочитан. */
    private var chatTimer: uniffi.gasapp.FfiChatTimer? = null

    /** Общий срок из настроек — для пункта «Как в настройках». */
    private var defaultTimer: UInt = 0u

    /**
     * Срок исчезающих — в шапку, и перечитывание к ближайшему исчезновению.
     *
     * После каждого чтения: срок меняет и собеседник (его сообщение
     * о таймере приходит, как обычное), и общий таймер в настройках.
     */
    private suspend fun refreshTimer() {
        if (chatId.isEmpty()) return
        val (timer, default, nextExpiry) = withContext(Dispatchers.IO) {
            val messenger = Core.messenger()
            Triple(
                runCatching { messenger.chatDisappearingTimer(chatId) }.getOrNull(),
                runCatching { messenger.defaultDisappearingTimer() }.getOrDefault(0u),
                runCatching { messenger.nextMessageExpiry() }.getOrNull(),
            )
        }
        if (!isShown()) return

        chatTimer = timer
        defaultTimer = default
        expiryWatch.schedule(nextExpiry)

        val seconds = timer?.seconds ?: 0u
        findViewById<View>(R.id.chat_timer).apply {
            visibility = if (seconds > 0u) View.VISIBLE else View.GONE
            contentDescription = getString(
                R.string.chat_timer_badge,
                DisappearingTimer.label(this@ChatActivity, seconds).lowercase(),
            )
        }
        if (seconds > 0u) {
            findViewById<TextView>(R.id.chat_timer_label).text = DisappearingTimer.short(this, seconds)
        }
    }

    /**
     * Переход к сообщению (цитата, закреп): прокрутка и короткая вспышка
     * пузыря, чтобы глаз нашёл его сразу. Сообщения уже нет — так и сказать.
     */
    private fun jumpTo(messageId: String) {
        val index = shownMessages.indexOfFirst { it.messageId == messageId }
        if (index < 0) {
            GasAppToast.show(this, R.string.reply_unavailable, GasAppToast.Tone.Info)
            return
        }
        messageList.performHapticFeedback(android.view.HapticFeedbackConstants.CLOCK_TICK)
        messageList.smoothScrollToPosition(index)
        messageList.postDelayed({
            messageList.findViewHolderForAdapterPosition(index)?.itemView
                ?.findViewById<View>(R.id.message_bubble)
                ?.let { bubble ->
                    bubble.animate().alpha(0.45f).setDuration(160).withEndAction {
                        bubble.animate().alpha(1f).setDuration(320).start()
                    }.start()
                }
        }, 350)
    }

    /**
     * Хвост переписки — к тому, что старее его, из уже показанного.
     * `null` — не сошлось (пока читали, пришло больше хвоста): читать целиком.
     */
    private fun mergeTail(tail: List<MessageItem>, shown: List<MessageItem>): List<MessageItem>? {
        if (tail.size < TAIL_PAGE.toInt()) return tail
        val first = tail.first()
        val start = shown.indexOfFirst { it.messageId == first.messageId }
        if (start < 0) return null
        return shown.subList(0, start).filterNot { it.messageId.startsWith(MessageAdapter.LOCAL_ID_PREFIX) } + tail
    }

    /** Виден ли экран: только тогда на нём место расшифрованному. */
    private fun isShown(): Boolean = lifecycle.currentState.isAtLeast(androidx.lifecycle.Lifecycle.State.STARTED)

    /**
     * Читает последние [limit] сообщений вместе с вложениями и кнопками.
     *
     * Фоновый поток: всё лежит в зашифрованной базе, и поход за этим
     * из главного потока подвесил бы прокрутку.
     */
    private fun readMessages(limit: UInt): List<MessageItem> =
        runCatching {
            val messenger = Core.messenger()

            // Переписка одним вызовом — с вложениями и кнопками
            // (`chatPage`): прежде на каждое новое сообщение было ещё два
            // обращения к базе.
            val page = messenger.chatPage(chatId, limit)
            // ⚡ В переписке кнопка мини-приложения: Tor заранее прогревает
            // onion-сайты из сборки, и окно откроется на готовой цепочке.
            if (page.any { entry -> entry.buttons.any { row -> row.any { it.isWebApp } } }) {
                runCatching { uniffi.gasapp.torWarmSites() }
            }
            page.map { entry ->
                val message = entry.message
                val id = message.messageId

                val attached = attachmentCache[id]
                    // Первое вложение: одно на сообщение — то, что сейчас
                    // отправляет приложение. Формат протокола допускает
                    // несколько, и когда интерфейс научится их показывать,
                    // менять придётся здесь, а не в ядре.
                    ?: Attached(entry.attachments.firstOrNull()?.let(::previewOf))
                        .also { attachmentCache[id] = it }

                // Кнопки ядро отдаёт только под сообщениями собеседника.
                val buttons = entry.buttons.map { row -> row.map { MessageButton(it.label, it.isLink, it.isWebApp) } }

                message.toItem(attached.preview, buttons)
            }.let { items ->
                // Цитата — текст сообщения, на которое ответ, из этой же
                // переписки; нет его здесь — «сообщение недоступно».
                val texts = items.associate { it.messageId to it.text }
                val mine = items.associate { it.messageId to it.outgoing }
                val replies = page.associate { it.message.messageId to it.message.replyTo }
                items.map { item ->
                    val target = replies[item.messageId] ?: return@map item
                    item.copy(isReply = true, quote = texts[target], replyTo = target, quoteMine = mine[target] == true)
                }
            }
        }.getOrDefault(emptyList())

    /** Показывает прочитанное, если экран ещё виден. */
    private fun show(messages: List<MessageItem>) {
        // 🔐 Экран ушёл, пока читалась база: расшифрованное в очищенный
        // список не возвращается, и память о вложениях — тоже.
        if (!isShown()) {
            forgetShown()

            return
        }

        val first = adapter.size == 0
        val atEnd = !messageList.canScrollVertically(1)

        // Уходящие вложения — в конце, пока ядро их не записало.
        val withUploads = withPendingReactions(if (uploading.isEmpty()) messages else messages + uploading)
        adapter.submit(withUploads)
        shownMessages = withUploads
        noteShown()
        lifecycleScope.launch {
            val stored = withContext(Dispatchers.IO) {
                runCatching { Core.messenger().pinnedMessage(chatId) }.getOrNull()
            }
            pinnedId = pendingPin.let { if (it != null) it.target else stored }
            showPinned()
        }

        // К новому сообщению переписка едет, только если человек и так
        // был внизу: читающего старое не сдёргивает.
        if (messages.isNotEmpty() && (first || atEnd)) {
            messageList.scrollToPosition(messages.size - 1)
        }
    }

    /**
     * ⚡ Сколько ждал человек — в сводку мониторинга: открытие
     * переписки и путь от прихода конверта до текста на экране.
     * Зовётся ровно там, где список уже получил сообщения.
     */
    private fun noteShown() {
        val now = android.os.SystemClock.elapsedRealtime()
        if (openedAt != 0L) {
            perfAppEvent(FfiAppEvent.CHAT_OPENED, (now - openedAt).coerceAtLeast(0L).toULong())
            openedAt = 0L
        }
        if (arrivedAt != 0L) {
            perfAppEvent(FfiAppEvent.MESSAGE_SHOWN, (now - arrivedAt).coerceAtLeast(0L).toULong())
            arrivedAt = 0L
        }
    }

    /**
     * Отмечает показанное прочитанным и отправляет квитанцию.
     *
     * Раз на новое сообщение, а не на каждое перечитывание: запись в
     * базу и тем более конверт в сеть ради того же самого сообщения —
     * пустая работа радио.
     */
    private fun acknowledge(messages: List<MessageItem>) {
        // Только пока экран виден: сообщение, пришедшее в фоне,
        // остаётся непрочитанным.
        if (!isShown()) return

        // Показано — прочитано: счётчик в списке чатов обнуляется.
        val shown = messages.maxOfOrNull { it.timestampMillis }
        if (shown != null && shown > markedReadUpTo) {
            markedReadUpTo = shown
            lifecycleScope.launch(Dispatchers.IO) {
                runCatching { ReadMarks.markRead(Core.messenger(), chatId, shown) }
            }
        }

        // Квитанция после показа: сообщение прочитано тогда, когда
        // оно на экране, а не когда пришло по сети.
        messages.lastOrNull { !it.outgoing }?.let { last ->
            sendReadReceipt(last.messageId)
        }
    }

    /** 🔐 Забывает всё, что держалось ради показанной переписки. */
    private fun forgetShown() {
        attachmentCache.clear()
        buttonCache.clear()
        markedReadUpTo = 0L
    }

    /**
     * Находит имя собеседника по чату, если его не передали.
     *
     * Собеседник, написавший первым, называет себя позже — в сообщении
     * с ключом доступа (`Content::AccessKey`), — и имя появляется
     * у контакта уже после того, как чат открыли. Без имени отправить
     * в чат нельзя: ядро ищет собеседника по нему.
     */
    private fun resolvePeerUsername() {
        if (peerUsername.isNotEmpty() || chatId.isEmpty()) {
            return
        }

        lifecycleScope.launch {
            val found = withContext(Dispatchers.IO) {
                runCatching {
                    Core.messenger().contacts().firstOrNull { it.chatId == chatId }?.username
                }.getOrNull()
            }

            if (!found.isNullOrEmpty()) {
                peerUsername = found
                prefetchDiscovery()
            }
        }
    }

    /** Забирает входящие сообщения с сервера. */
    private fun fetchIncoming(notified: Boolean = false) {
        val device = Core.deviceId ?: return

        // Один приём за раз: уведомления приходят пачкой, а очередь из
        // одинаковых запросов только занимала бы сеть и батарею.
        if (fetching) {
            fetchAgain = true

            return
        }

        fetching = true

        lifecycleScope.launch {
            try {
                var force = notified

                do {
                    fetchAgain = false

                    val startedAt = android.os.SystemClock.elapsedRealtime()
                    // Только забрать и сохранить: доделки приёма (сверка
                    // журнала ключей, история своим устройствам, копии
                    // своим — сеть) — следом, в фоне. Прежде
                    // (`receiveMessagesReport`) экран ждал и их: через Tor
                    // секунды после того, как сообщение уже лежало в базе.
                    val outcome = withContext(Dispatchers.IO) {
                        runCatching {
                            Core.messenger()
                                .receiveMessagesWaiting(device, 0u, System.currentTimeMillis())
                        }.also { result ->
                            // Сервер молчит при «готовом» Tor — Tor заново
                            // (`EmbeddedTor.requestFailed`).
                            if (NetworkProxy.viaEmbeddedTor) {
                                if (result.isSuccess) {
                                    EmbeddedTor.requestSucceeded()
                                } else {
                                    EmbeddedTor.requestFailed(applicationContext)
                                }
                            }
                        }
                    }
                    if (outcome.isSuccess) {
                        NotificationHub.fetched(startedAt)
                        // Сервер отвечает — очередь отправки в путь.
                        Outbox.kick()
                        // Две галочки собеседнику и доделки приёма — в фоне.
                        lifecycleScope.launch(Dispatchers.IO) {
                            runCatching { Core.messenger().sendDeliveryReceipts(System.currentTimeMillis()) }
                            runCatching { Core.messenger().afterReceive(System.currentTimeMillis()) }
                        }
                    }
                    val report = outcome.getOrNull()
                    // Служебные конверты (кнопки бота под уже показанным
                    // сообщением) в число сообщений не входят — но экран
                    // перечитать им тоже нужно.
                    val received = if (report == null) 0u else report.accepted + report.envelopes

                    // По уведомлению сервера экран перечитывается всегда: пришедшее
                    // могло быть не сообщением, а кнопками бота под уже показанным
                    // сообщением — в счёт принятых они не входят, и без этого
                    // кнопки появлялись только после повторного входа в чат.
                    if (received > 0u || force) {
                        buttonCache.clear()
                        reload()
                        resolvePeerUsername()
                    }

                    // Повтор — всегда по уведомлению.
                    force = true
                } while (fetchAgain && isShown())
            } finally {
                fetching = false
            }
        }
    }

    private fun FfiMessage.toItem(
        attachment: AttachmentPreview?,
        buttons: List<List<MessageButton>>,
    ): MessageItem =
        MessageItem(
            messageId = messageId,
            text = text,
            time = formatTime(timestamp),
            timestampMillis = timestamp,
            outgoing = outgoing,
            status = when (status) {
                FfiDeliveryStatus.PENDING -> DeliveryMark.Pending
                FfiDeliveryStatus.SENT -> DeliveryMark.Sent
                FfiDeliveryStatus.DELIVERED -> DeliveryMark.Delivered
                FfiDeliveryStatus.READ -> DeliveryMark.Read
                FfiDeliveryStatus.FAILED -> DeliveryMark.Failed
            },
            attachment = attachment,
            buttons = buttons,
            reactions = reactions.map { it.emoji to it.mine },
        )

    /**
     * Нажатие кнопки под сообщением.
     *
     * 🔐 Кнопка со ссылкой никуда не ведёт сама: ядро возвращает адрес,
     * и человек видит его целиком, прежде чем открыть, — подпись на
     * кнопке написал собеседник, и за ней может стоять что угодно.
     */
    private fun pressButton(message: MessageItem, row: Int, column: Int) {
        // Мини-приложение — внутри GasApp, с подписанными данными запуска.
        if (message.buttons.getOrNull(row)?.getOrNull(column)?.isWebApp == true) {
            lifecycleScope.launch {
                withContext(Dispatchers.IO) {
                    runCatching {
                        Core.messenger().webAppLaunch(message.messageId, row.toUInt(), column.toUInt(), System.currentTimeMillis())
                    }
                }
                    .onSuccess { launch ->
                        WebAppActivity.open(this@ChatActivity, launch.url, launch.initData, launch.botUsername, message.messageId)
                    }
                    .onFailure {
                        GasAppToast.show(this@ChatActivity, R.string.web_app_failed_title, GasAppToast.Tone.Error)
                    }
            }
            return
        }
        lifecycleScope.launch {
            val pressed = withContext(Dispatchers.IO) {
                runCatching {
                    Core.messenger().pressMessageButton(
                        message.messageId,
                        row.toUInt(),
                        column.toUInt(),
                        System.currentTimeMillis(),
                    )
                }
            }

            // Нажатие могло сменить сами кнопки.
            buttonCache.remove(message.messageId)

            pressed
                .onSuccess { link ->
                    if (link == null) {
                        GasAppToast.show(this@ChatActivity, R.string.message_button_sent, GasAppToast.Tone.Success)
                    } else {
                        confirmOpenLink(link)
                    }
                }
                .onFailure {
                    GasAppToast.show(this@ChatActivity, R.string.message_button_failed, GasAppToast.Tone.Error)
                }
        }
    }

    private fun confirmOpenLink(link: String) {
        GasAppDialog(this)
            .title(R.string.message_button_link_title)
            .message(getString(R.string.message_button_link_body, link))
            .secondary()
            .primary(R.string.message_button_link_open) {
                runCatching {
                    startActivity(
                        android.content.Intent(android.content.Intent.ACTION_VIEW, android.net.Uri.parse(link)),
                    )
                }.onFailure {
                    GasAppToast.show(this, R.string.message_button_failed, GasAppToast.Tone.Error)
                }
            }
            .show()
    }

    /**
     * Разбирает описание вложения для показа.
     *
     * 🔐 Разбор идёт через ядро: оно проверяет границы каждого поля.
     * Имя, размер и тип приходят от собеседника, и доверять им
     * на слово нельзя.
     */
    private fun previewOf(descriptor: ByteArray): AttachmentPreview? =
        runCatching {
            val parsed = uniffi.gasapp.parseAttachmentDescriptor(descriptor)

            AttachmentPreview(
                descriptor = descriptor,
                name = parsed.name,
                size = parsed.size.toLong(),
                kind = when (parsed.kind) {
                    FfiAttachmentKind.IMAGE -> AttachmentKindMark.Image
                    FfiAttachmentKind.VIDEO -> AttachmentKindMark.Video
                    FfiAttachmentKind.VOICE -> AttachmentKindMark.Voice
                    FfiAttachmentKind.DOCUMENT -> AttachmentKindMark.Document
                },
                durationMillis = parsed.durationMillis?.toLong(),
            )
        }.getOrNull()

    /**
     * Отправляет квитанцию о прочтении последнего сообщения.
     *
     * Квитанция указывает последнее прочитанное, а не каждое:
     * открытие чата с сотней непрочитанных иначе породило бы сто
     * сообщений, и по их числу собеседник узнал бы, сколько
     * накопилось.
     *
     * 🔐 Как и индикатор набора, уходит только при включённой
     * передаче присутствия — решение принимает ядро.
     */
    private fun sendReadReceipt(lastMessageId: String) {
        if (receiptedId == lastMessageId) return

        receiptedId = lastMessageId

        // Одна квитанция за раз, следующая — сразу до самого нового: серия
        // из сотен входящих давала квитанцию на каждое перечитывание, то
        // есть сотни запросов через Tor; квитанция «до» накрывает прежние.
        if (receiptInFlight) {
            receiptPending = lastMessageId
            return
        }
        receiptInFlight = true

        lifecycleScope.launch {
            try {
                var next: String? = lastMessageId
                while (next != null) {
                    val current: String = next
                    val sent = withContext(Dispatchers.IO) {
                        runCatching {
                            Core.messenger().sendReadReceipt(
                                peerUsername,
                                current,
                                System.currentTimeMillis(),
                            )
                        }.isSuccess
                    }

                    // Не ушла — следующее перечитывание попробует снова.
                    if (!sent && receiptedId == current) receiptedId = null
                    next = receiptPending
                    receiptPending = null
                }
            } finally {
                receiptInFlight = false
            }
        }
    }

    /** Квитанция «прочитано» в пути ([sendReadReceipt]). */
    private var receiptInFlight = false

    /** Следующая квитанция, ждущая той, что в пути. */
    private var receiptPending: String? = null

    /**
     * Меню чата: сверка, таймер исчезновения, присутствие, жалоба и
     * блокировка.
     */
    private fun showChatMenu() {
        val sheet = GasAppSheet.on(this, chatName())
            .action(getString(R.string.chat_verify), R.drawable.ic_shield) {
                openSafetyNumber(chatName())
            }
            .action(getString(R.string.chat_disappearing), R.drawable.ic_clock) {
                showDisappearingOptions()
            }
            .action(getString(R.string.chat_presence), R.drawable.ic_alert) {
                showPresenceOptions()
            }

        // Жаловаться и блокировать можно только в существующем чате:
        // у нового, ещё без переписки, нет ни собеседника на этом
        // устройстве, ни доказательства для жалобы.
        if (chatId.isNotEmpty()) {
            sheet.action(getString(R.string.chat_report), R.drawable.ic_alert, destructive = true) {
                confirmReport()
            }
            if (blocked) {
                sheet.action(getString(R.string.chat_unblock), R.drawable.ic_block) { confirmUnblock() }
            } else {
                sheet.action(getString(R.string.chat_block), R.drawable.ic_block, destructive = true) {
                    confirmBlock()
                }
            }
        }

        sheet.show()
    }

    /** Блокировка после подтверждения — только на этом устройстве. */
    private fun confirmBlock() {
        GasAppDialog(this)
            .title(getString(R.string.block_confirm_title, chatName()))
            .message(R.string.block_confirm_body)
            .secondary()
            .primary(R.string.chat_block, GasAppDialog.Tone.Danger) { block(announce = true) }
            .show()
    }

    private fun block(announce: Boolean) {
        lifecycleScope.launch {
            val done = withContext(Dispatchers.IO) {
                runCatching {
                    Core.messenger().blockChat(chatId, chatName().ifEmpty { null }, System.currentTimeMillis())
                }.isSuccess
            }
            if (done && announce) GasAppToast.show(this@ChatActivity, R.string.block_done, GasAppToast.Tone.Success)
            refreshSendMode()
        }
    }

    private fun confirmUnblock() {
        GasAppDialog(this)
            .title(getString(R.string.unblock_confirm_title, chatName()))
            .secondary()
            .primary(R.string.chat_unblock) {
                lifecycleScope.launch {
                    val done = withContext(Dispatchers.IO) {
                        runCatching { Core.messenger().unblockChat(chatId) }.isSuccess
                    }
                    if (done) GasAppToast.show(this@ChatActivity, R.string.unblock_done, GasAppToast.Tone.Success)
                    refreshSendMode()
                }
            }
            .show()
    }

    /**
     * 🔐 Жалоба оператору. Уходит доказательство, что аккаунт писал, —
     * сертификат с его конверта, — но не переписка. Без хотя бы одного
     * сообщения от собеседника доказывать нечем, и жалоба невозможна.
     */
    private fun confirmReport() {
        lifecycleScope.launch {
            val possible = withContext(Dispatchers.IO) {
                runCatching { Core.messenger().canReportChat(chatId) }.getOrDefault(false)
            }
            if (!possible) {
                GasAppToast.show(this@ChatActivity, R.string.report_unavailable, GasAppToast.Tone.Info)
                return@launch
            }

            val name = chatName()
            GasAppDialog(this@ChatActivity)
                .title(getString(R.string.report_confirm_title, name))
                .message(getString(R.string.report_confirm_body, name))
                .secondary(R.string.report_only) { report(alsoBlock = false) }
                .primary(R.string.report_and_block, GasAppDialog.Tone.Danger) { report(alsoBlock = true) }
                .show()
        }
    }

    private fun report(alsoBlock: Boolean) {
        lifecycleScope.launch {
            val outcome = withContext(Dispatchers.IO) {
                runCatching { Core.messenger().reportChat(chatId, System.currentTimeMillis()) }
            }
            outcome
                .onSuccess { recorded ->
                    GasAppToast.show(
                        this@ChatActivity,
                        if (recorded) R.string.report_done else R.string.report_already,
                        GasAppToast.Tone.Success,
                    )
                }
                .onFailure { GasAppToast.show(this@ChatActivity, R.string.report_failed, GasAppToast.Tone.Error) }

            // Блокировка не зависит от того, дошла ли жалоба: человек
            // попросил больше не получать сообщений от этого собеседника.
            if (alsoBlock) block(announce = false)
        }
    }

    /**
     * Выбор срока исчезающих сообщений.
     *
     * 🔐 Срок берётся в момент получения сообщения и больше не
     * меняется: выключение таймера не воскрешает то, что пользователь
     * уже считает обречённым на исчезновение.
     */
    private fun showDisappearingOptions() {
        val current = chatTimer
        val sheet = GasAppSheet.on(this, R.string.chat_disappearing)

        // «Как в настройках» — чат следует общему таймеру; остальное —
        // свой срок этого чата, он сильнее общего.
        sheet.choice(
            getString(
                R.string.disappearing_as_settings_value,
                DisappearingTimer.label(this, defaultTimer).lowercase(),
            ),
            checked = current?.followsDefault == true,
        ) {
            changeTimer(defaultTimer) {
                Core.messenger().followDefaultDisappearingTimer(peerUsername, System.currentTimeMillis())
            }
        }

        for ((label, seconds) in DisappearingTimer.OPTIONS) {
            sheet.choice(getString(label), checked = current?.followsDefault == false && current?.seconds == seconds) {
                // Таймер общий: уходит собеседнику, и сообщения
                // исчезают у обоих (ядро: set_shared_disappearing_timer).
                changeTimer(seconds) {
                    Core.messenger().setDisappearingTimer(peerUsername, seconds, System.currentTimeMillis())
                }
            }
        }

        sheet.show()
    }

    /**
     * Меняет срок и говорит, что вышло: срок действует на новые
     * сообщения, и без подсказки прежние, оставшиеся на месте,
     * выглядели бы поломкой таймера.
     */
    private fun changeTimer(seconds: UInt, change: () -> Unit) {
        lifecycleScope.launch {
            val done = withContext(Dispatchers.IO) { runCatching { change() }.isSuccess }

            when {
                !done -> GasAppToast.show(this@ChatActivity, R.string.message_action_failed, GasAppToast.Tone.Error)
                seconds == 0u -> GasAppToast.show(this@ChatActivity, R.string.disappearing_turned_off)
                else -> GasAppToast.show(
                    this@ChatActivity,
                    getString(R.string.disappearing_turned_on) + ". " + getString(R.string.disappearing_new_only),
                )
            }

            reload()
        }
    }

    /**
     * Передача присутствия: индикатор набора и квитанции прочтения.
     *
     * 🔐 Выключено по умолчанию и одной настройкой на оба признака:
     * и то и другое сообщает собеседнику, когда человек у телефона,
     * то есть выдаёт распорядок дня. Разделять их значило бы
     * предлагать выбор, в котором обе половины означают одно.
     */
    private fun showPresenceOptions() {
        lifecycleScope.launch {
            val enabled = withContext(Dispatchers.IO) {
                runCatching { Core.messenger().presenceSharingEnabled() }.getOrDefault(false)
            }

            GasAppSheet.on(this@ChatActivity, R.string.chat_presence)
                .action(
                    getString(
                        if (enabled) R.string.presence_disable else R.string.presence_enable,
                    ),
                    if (enabled) R.drawable.ic_lock else R.drawable.ic_alert,
                    destructive = !enabled,
                ) {
                    runAction {
                        Core.messenger().setPresenceSharing(!enabled)
                    }
                }
                .show()
        }
    }

    /** «Повторить отправку»: то же сообщение снова в очередь, без дубля. */
    private fun retry(message: MessageItem) {
        lifecycleScope.launch {
            val queued = withContext(Dispatchers.IO) {
                runCatching {
                    Core.messenger().retryMessage(message.messageId, System.currentTimeMillis())
                }.getOrDefault(false)
            }
            if (queued) {
                Outbox.kick()
            }
            reload()
        }
    }

    /** Имя собеседника для заголовков панелей. */
    private fun chatName(): String =
        intent.getStringExtra(EXTRA_CHAT_NAME).orEmpty().ifEmpty { peerUsername }

    /**
     * Меню действий над сообщением.
     *
     * Состав зависит от того, чьё сообщение: править и удалять у всех
     * можно только своё. Показывать чужому пользователю пункт, который
     * ему откажут, значит предлагать то, чего он сделать не может.
     */
    private fun showMessageActions(message: MessageItem) {
        // ⚡ Меню открыто — скорее всего, будет реакция, закреп, правка или
        // удаление: discovery заранее, и действие пойдёт через Tor одним
        // кругом, а не двумя (не чаще раза в 12 с, как при наборе).
        prefetchDiscovery()
        // Реакции теперь хранятся и показываются у обоих (ядро, 2026-11).
        val sheet = GasAppSheet.on(this, R.string.message_actions)
        val sent = !message.messageId.startsWith(MessageAdapter.LOCAL_ID_PREFIX) &&
            message.status != DeliveryMark.Failed
        // Не ушедший свой текст — снова в очередь тем же сообщением.
        if (message.outgoing && message.status == DeliveryMark.Failed && message.attachment == null &&
            !message.messageId.startsWith(MessageAdapter.LOCAL_ID_PREFIX)
        ) {
            sheet.action(getString(R.string.message_retry), R.drawable.ic_send) { retry(message) }
        }
        val open = sent && sendMode == SendGuard.Mode.OPEN
        // Порядок — как в Telegram (и на iOS): реакции, ответить,
        // копировать, переслать, закрепить, изменить, удалить.
        if (open) {
            for (emoji in QUICK_REACTIONS) {
                sheet.emoji(emoji, emoji) { react(message, emoji) }
            }
            sheet.action(getString(R.string.message_reply), R.drawable.ic_chat) { setReplying(message) }
        }
        if (message.text.isNotEmpty()) {
            sheet.action(getString(R.string.message_copy), R.drawable.ic_copy) {
                copyMessage(message)
            }
        }
        if (sent && (message.text.isNotEmpty() || message.attachment != null)) {
            sheet.action(getString(R.string.message_forward), R.drawable.ic_send) { chooseForward(message) }
        }
        if (open) {
            sheet.action(
                getString(if (pinnedId == message.messageId) R.string.message_unpin else R.string.message_pin),
                R.drawable.ic_pin,
            ) { pin(if (pinnedId == message.messageId) null else message.messageId) }
        }

        if (message.outgoing) {
            if (open && message.text.isNotEmpty()) {
                sheet.action(getString(R.string.message_edit), R.drawable.ic_edit) {
                    promptEdit(message)
                }
            }

            // 🔐 Удаление помечено разрушительным: своё исчезает
            // безвозвратно, а у собеседника — только по просьбе.
            sheet.action(
                getString(R.string.message_delete),
                R.drawable.ic_trash,
                destructive = true,
            ) {
                confirmDelete(message)
            }
        }

        sheet.show()
    }

    /**
     * Копирует текст сообщения.
     *
     * 🔐 Через [SecureClipboard], а не напрямую: скопированное
     * помечается чувствительным (иначе Android 13+ показывает текст
     * во всплывающем окне поверх экрана, который этот же текст прячет
     * от снимка) и стирается через минуту.
     */
    private fun copyMessage(message: MessageItem) {
        SecureClipboard.copySensitive(
            context = this,
            label = getString(R.string.message_actions),
            text = message.text,
        )

        // На Android 13+ подтверждает система (см. SecureClipboard).
        if (!SecureClipboard.systemConfirmsCopy) {
            GasAppToast.show(this, R.string.message_copied, GasAppToast.Tone.Success)
        }
    }

    /**
     * Правка отправленного сообщения.
     *
     * 🔐 Правка не скрывает исходный текст: получатель уже видел его
     * и мог запомнить. Изменённое сообщение помечается в переписке —
     * иначе отправитель мог бы переписать разговор задним числом.
     */
    private fun promptEdit(message: MessageItem) {
        val field = GasAppTextField(this).apply {
            setText(message.text)
            setHint(R.string.message_edit_hint)
        }

        GasAppDialog(this)
            .title(R.string.message_edit_title)
            .content(field)
            .secondary()
            .primary(R.string.action_save) {
                val text = field.text?.toString().orEmpty().trim()

                if (text.isEmpty() || text == message.text) {
                    return@primary
                }

                runAction {
                    Core.messenger().editMessage(
                        peerUsername,
                        message.messageId,
                        text,
                        System.currentTimeMillis(),
                    )
                }
            }
            .show()
    }

    /**
     * Удаление сообщения у обеих сторон.
     *
     * Подтверждение обязательно: 🔐 своё удаляется сразу и безвозвратно,
     * а у собеседника — только просьбой. Пользователь должен понимать,
     * что гарантии нет, до нажатия, а не после.
     */
    private fun confirmDelete(message: MessageItem) {
        GasAppDialog(this)
            .title(R.string.message_delete_title)
            .message(R.string.message_delete_body)
            .secondary()
            .primary(R.string.action_delete, GasAppDialog.Tone.Danger) {
                runAction {
                    Core.messenger().deleteForEveryone(
                        peerUsername,
                        message.messageId,
                        System.currentTimeMillis(),
                    )
                }
            }
            .show()
    }

    /**
     * Tor ещё подключается (вернулись из фона) — дождаться, не дольше
     * [ACTION_TOR_WAIT_MS], а не упасть сразу: при закрытом маршруте запрос
     * отвергается без сети, и человек видел «Не удалось» / «Фото не
     * отправлено», хотя через секунды Tor готов. Как `awaitRoute` на iOS.
     */
    private suspend fun awaitTorForAction() {
        if (NetworkProxy.viaEmbeddedTor) EmbeddedTor.awaitReady(ACTION_TOR_WAIT_MS) { }
    }

    /**
     * Отправка вложения с одним тихим повтором — только после быстрого
     * отказа (до [QUICK_FAILURE_MS]): так отказывает связь, а не сервер,
     * и запрос до него не дошёл. Медленный отказ не повторяется: запрос
     * мог дойти, и повтор дал бы собеседнику два фото. Как на iOS.
     * Фоновый поток.
     */
    private fun <T> withQuickRetry(send: () -> T): T {
        val started = android.os.SystemClock.elapsedRealtime()
        return try {
            send()
        } catch (error: Exception) {
            if (android.os.SystemClock.elapsedRealtime() - started >= QUICK_FAILURE_MS) throw error
            Thread.sleep(QUICK_RETRY_PAUSE_MS)
            send()
        }
    }

    /**
     * Выполняет действие над сообщением в фоне и перечитывает переписку.
     *
     * Отказ показывается явно: действие, которое выглядит выполненным,
     * но не ушло, — худший исход, потому что пользователь считает
     * разговор изменённым.
     */
    private fun runAction(action: () -> Unit) {
        // Правку и удаление ядро записывает у себя до сети: перечитать
        // переписку, не дожидаясь круга через Tor, — на экране сразу.
        lifecycleScope.launch {
            delay(LOCAL_ACTION_RELOAD_MS)
            reload()
        }
        lifecycleScope.launch {
            val done = Reach.settle(action = action)

            if (!done) {
                GasAppToast.show(this@ChatActivity, R.string.message_action_failed, GasAppToast.Tone.Error)
            }

            reload()
        }
    }

    /**
     * Скачивает вложение и предлагает сохранить его.
     *
     * # 🔐 Почему файл не открывается сразу
     *
     * Расшифрованный файл существует только в памяти. Чтобы открыть
     * его чужим приложением, пришлось бы записать копию на диск —
     * вне зашифрованного хранилища, где её увидит любой, кто получит
     * устройство. Поэтому пользователь сам выбирает, куда сохранить:
     * решение осознанное, и место известно ему.
     */
    private fun openAttachment(attachment: AttachmentPreview) {
        // Ещё уходит: описания нет, открывать нечего.
        if (attachment.descriptor.isEmpty()) return
        if (attachment.kind == AttachmentKindMark.Voice) {
            playVoice(attachment)
            return
        }
        if (Core.deviceId == null) {
            GasAppToast.show(this, R.string.attachment_download_failed, GasAppToast.Tone.Error)

            return
        }

        // 🔐 Сначала место, потом скачивание.
        //
        // Обратный порядок означал бы, что расшифрованный файл лежит
        // в памяти всё время, пока открыт диалог выбора, — а заодно
        // не работал бы вовсе: `onStop` стирал его до возвращения
        // из диалога (см. [PendingSave]).
        pendingSave.begin(attachment)
        saveAttachment.launch(attachment.name ?: DEFAULT_ATTACHMENT_NAME)
    }

    /**
     * Записывает скачанное туда, куда указал пользователь.
     *
     * 🔐 Байты держатся в памяти между скачиванием и выбором места:
     * временный файл на диске был бы копией вне хранилища, которую
     * подхватили бы системные бэкапы.
     */
    private val saveAttachment = registerForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream"),
    ) { uri ->
        // 🔐 Описание забирается один раз: повторный вызов вернёт
        // `null`, и ключ расшифровки в памяти не задержится.
        val attachment = pendingSave.take()
        val device = Core.deviceId

        if (uri == null || attachment == null || device == null) {
            return@registerForActivityResult
        }

        GasAppToast.show(this, R.string.attachment_downloading, GasAppToast.Tone.Info)

        lifecycleScope.launch {
            val bytes = withContext(Dispatchers.IO) {
                runCatching {
                    Core.messenger().fetchAttachment(
                        device,
                        attachment.descriptor,
                        System.currentTimeMillis(),
                    )
                }.getOrNull()
            }

            if (bytes == null) {
                // 🔐 Запертое хранилище не выдаётся за подмену файла.
                //
                // Пока открыт диалог выбора места, автоблокировка
                // успевает сработать — экран блокировки в этот момент
                // уже поверх всего, и объяснять что-либо поздно
                // и незачем.
                //
                // ⚠️ Разница не косметическая. «Файл подменён» —
                // сообщение о нападении. Показанное там, где никакого
                // нападения нет, оно учит не верить ему и тогда,
                // когда нападение настоящее.
                if (!Core.isUnlocked) {
                    return@launch
                }

                // Остаётся недоступная сеть либо подменённый
                // на сервере файл: тег чанка не сошёлся. Второе
                // важнее, поэтому текст говорит о файле, а не о сети.
                GasAppToast.show(this@ChatActivity, R.string.attachment_tampered, GasAppToast.Tone.Error)

                return@launch
            }

            val saved = withContext(Dispatchers.IO) {
                runCatching {
                    contentResolver.openOutputStream(uri)?.use { it.write(bytes) } != null
                }.getOrDefault(false)
            }

            GasAppToast.show(
                this@ChatActivity,
                if (saved) R.string.attachment_saved else R.string.attachment_download_failed,
                if (saved) GasAppToast.Tone.Success else GasAppToast.Tone.Error,
            )
        }
    }

    private fun formatTime(millis: Long): String =
        timeFormat.format(java.time.Instant.ofEpochMilli(millis))

    private fun timeNow(): String = formatTime(System.currentTimeMillis())

    /** Подпись плашки дня: «Сегодня», «Вчера», иначе дата («25 сентября»). */
    private fun dayLabel(millis: Long): String {
        val zone = java.time.ZoneId.systemDefault()
        val day = java.time.Instant.ofEpochMilli(millis).atZone(zone).toLocalDate()
        val today = java.time.LocalDate.now(zone)

        // «Сегодня» и «Вчера» привязаны к дню: наступил новый —
        // подписи считаются заново.
        if (dayLabelsFor != today) {
            dayLabels.clear()
            dayLabelsFor = today
        }

        return dayLabels.getOrPut(day) { labelOf(day, today) }
    }

    private fun labelOf(day: java.time.LocalDate, today: java.time.LocalDate): String {
        return when (day) {
            today -> getString(R.string.chat_day_today)
            today.minusDays(1) -> getString(R.string.chat_day_yesterday)
            else -> java.time.format.DateTimeFormatter
                .ofPattern(if (day.year == today.year) "d MMMM" else "d MMMM yyyy", java.util.Locale.getDefault())
                .format(day)
        }
    }

    /**
     * Открывает сверку safety number с собеседником этого чата.
     *
     * 🔐 Собеседник находится по чату, а не по имени. Чат выводится
     * из обоих identity-ключей и однозначен; имя после смены ключа —
     * нет, и поиск по нему мог бы показать цифры прежнего ключа.
     */
    private fun openSafetyNumber(peerName: String) {
        lifecycleScope.launch {
            val accountId = withContext(Dispatchers.IO) {
                runCatching {
                    Core.messenger().contacts().firstOrNull { it.chatId == chatId }?.accountId
                }.getOrNull()
            }

            startActivity(
                Intent(this@ChatActivity, SafetyNumberActivity::class.java)
                    .putExtra(SafetyNumberActivity.EXTRA_ACCOUNT_ID, accountId.orEmpty())
                    .putExtra(SafetyNumberActivity.EXTRA_PEER_NAME, peerName),
            )
        }
    }


    /** Закреп в пути: [target] — сообщение, `null` — открепить. */
    private data class PendingPin(val target: String?)

    companion object {
        /**
         * Через сколько перечитать переписку после правки или удаления:
         * ядро уже записало их у себя, сеть ещё идёт.
         */
        private const val LOCAL_ACTION_RELOAD_MS = 150L

        /** Сколько действие ждёт подключения Tor, прежде чем пробовать. */
        private const val ACTION_TOR_WAIT_MS = 30_000L

        /** Отказ быстрее этого — запрос не дошёл до сервера ([withQuickRetry]). */
        private const val QUICK_FAILURE_MS = 10_000L

        /** Пауза перед тихим повтором вложения. */
        private const val QUICK_RETRY_PAUSE_MS = 2_000L

        /** Быстрые реакции в меню сообщения — как на iOS. */
        private val QUICK_REACTIONS = listOf("👍", "❤️", "😂", "😮", "😢", "🔥")

        /** Прозрачность недоступной кнопки вложения. */
        private const val DISABLED_ALPHA = 0.3f

        /** Идентификатор чата. */
        const val EXTRA_CHAT_ID = "chat_id"

        /** Отображаемое имя собеседника. */
        const val EXTRA_CHAT_NAME = "chat_name"

        /** Имя пользователя собеседника: по нему адресуется отправка. */
        const val EXTRA_PEER_USERNAME = "peer_username"

        /**
         * Набор реакций.
         *
         * Короткий и заданный: свободный ввод превратил бы реакцию
         * во второе поле сообщения, а её смысл — в одном нажатии.
         */
        /**
         * Имя по умолчанию для сохранения.
         *
         * Используется, когда отправитель имени не передал: файл
         * должен сохраняться и без него.
         */
        const val DEFAULT_ATTACHMENT_NAME = "gasapp-attachment"

        /**
         * Предел размера вложения.
         *
         * Совпадает с пределом ядра и серверной схемы: проверка здесь
         * лишь избавляет от чтения стомегабайтного файла в память
         * ради заведомого отказа.
         */
        const val MAX_ATTACHMENT_BYTES = 100 * 1024 * 1024

        /** Шаг чтения выбранного файла. */
        private const val READ_BUFFER = 64 * 1024

        /** Сколько сообщений загружается в переписку. */
        private const val MESSAGE_LIMIT = 200u

        /** Сколько последних сообщений показывается сразу при открытии. */
        private const val FIRST_PAGE = 30u

        /** Сколько строк ленты держать привязанными вне экрана. */
        private const val MESSAGE_VIEW_CACHE = 16

        /** Сколько собранных строк ленты держать в запасе. */
        private const val MESSAGE_VIEW_POOL = 24

        /** Сколько последних сообщений перечитывается при новом. */
        private const val TAIL_PAGE = 60u

        /** Сверен ли safety number. */
        const val EXTRA_VERIFIED = "chat_verified"
    }
}

// SPDX-License-Identifier: Apache-2.0

package org.gasapp.app

import android.annotation.SuppressLint
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.view.Gravity
import android.view.HapticFeedbackConstants
import android.view.View
import android.view.ViewGroup
import android.webkit.CookieManager
import android.webkit.PermissionRequest
import android.webkit.WebResourceRequest
import android.webkit.WebStorage
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.FrameLayout
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.TextView
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.lifecycle.lifecycleScope
import androidx.webkit.ProxyConfig
import androidx.webkit.ProxyController
import androidx.webkit.WebViewCompat
import androidx.webkit.WebViewFeature
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.gasapp.app.components.GasAppDialog
import org.gasapp.app.components.GasAppToast
import org.gasapp.app.core.Core
import org.gasapp.app.core.SecureWindow
import org.gasapp.app.net.NetworkProxy
import org.json.JSONArray
import org.json.JSONObject

/**
 * Мини-приложение: сайт бота внутри GasApp (как Web Apps в Telegram).
 *
 * 🔐 Что получает страница: подписанные данные запуска
 * (`GasApp.WebApp.initData`) и то, что человек сам введёт. Ключей и
 * переписки — нет. Мост `GasApp.WebApp` внедряется и слушается только
 * для источника мини-приложения (`WebViewCompat.addDocumentStartJavaScript`
 * и `addWebMessageListener` с правилом источника) и только в главном
 * кадре; переход на чужой сайт — наружу, после вопроса.
 *
 * 🔐 Сеть: в режиме Tor — через встроенный Tor (свой вход для сайтов, у
 * каждого сайта своя цепочка), в режиме SOCKS5 — через прокси человека
 * (`ProxyController`). Не удалось — страница не грузится напрямую.
 * Куки и хранилище сайтов стираются при закрытии.
 */
class WebAppActivity : AppCompatActivity() {

    private lateinit var web: WebView
    private lateinit var title: TextView
    private lateinit var progress: ProgressBar
    private var proxied = false
    private val origin: Uri by lazy { Uri.parse(intent.getStringExtra(EXTRA_URL).orEmpty()) }
    private val originRule: String by lazy {
        // Порт 443 — по умолчанию: WebView называет такой источник без порта.
        "https://" + origin.host.orEmpty() + if (origin.port > 0 && origin.port != 443) ":${origin.port}" else ""
    }

    /**
     * Свой сайт — с onion-адресом из сборки (SITE_ONIONS): магазин GAS.
     * Только ему окно даёт камеру — для проверки личности.
     */
    private val ownSite: Boolean by lazy {
        val host = origin.host?.lowercase() ?: return@lazy false
        BuildConfig.GASAPP_SITE_ONIONS.split(',')
            .map { it.substringBefore('=').trim().lowercase() }
            .any { it.isNotEmpty() && it == host }
    }

    /** Запрос камеры страницей, ждущий ответа системы о разрешении. */
    private var cameraRequest: PermissionRequest? = null

    private val cameraPermission = registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        val request = cameraRequest ?: return@registerForActivityResult
        cameraRequest = null
        if (granted) request.grant(arrayOf(PermissionRequest.RESOURCE_VIDEO_CAPTURE)) else request.deny()
    }

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        SecureWindow.apply(this)

        val url = intent.getStringExtra(EXTRA_URL).orEmpty()
        if (!url.startsWith("https://") || origin.host.isNullOrEmpty()) {
            finish()
            return
        }

        val density = resources.displayMetrics.density
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(ContextCompat.getColor(context, R.color.bg_base))
        }
        val header = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            val pad = (12 * density).toInt()
            setPadding(pad, pad, pad, pad)
            setBackgroundColor(ContextCompat.getColor(context, R.color.bg_raised))
        }
        val close = ImageView(this).apply {
            setImageResource(R.drawable.ic_close)
            imageTintList = android.content.res.ColorStateList.valueOf(ContextCompat.getColor(context, R.color.text_primary))
            contentDescription = getString(R.string.action_close)
            setOnClickListener { finish() }
        }
        header.addView(close, LinearLayout.LayoutParams((32 * density).toInt(), (32 * density).toInt()))
        val titles = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding((12 * density).toInt(), 0, 0, 0)
        }
        title = TextView(this).apply {
            text = getString(R.string.bots_row, intent.getStringExtra(EXTRA_BOT).orEmpty())
            textSize = 16f
            setTextColor(ContextCompat.getColor(context, R.color.text_primary))
            maxLines = 1
        }
        // Адрес сайта — по касанию, а не всегда на виду: домен
        // в заголовке читает любой, кто смотрит на экран через плечо или
        // видит скриншот, и по нему понятно, чем человек пользуется.
        // Проверить, чей это сайт, он по-прежнему может — одним касанием.
        val host = TextView(this).apply {
            text = getString(R.string.web_app_host_hidden)
            textSize = 12f
            setTextColor(ContextCompat.getColor(context, R.color.text_tertiary))
            maxLines = 1
            var shown = false
            setOnClickListener {
                shown = !shown
                text = if (shown) {
                    getString(R.string.web_app_host, origin.host.orEmpty())
                } else {
                    getString(R.string.web_app_host_hidden)
                }
            }
        }
        titles.addView(title)
        titles.addView(host)
        header.addView(titles, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        root.addView(header)

        // 🔐 Остатки прошлого окна (процесс убит до onDestroy) — до загрузки.
        forgetSiteData(this)

        val frame = FrameLayout(this)
        web = WebView(this).apply {
            setBackgroundColor(ContextCompat.getColor(context, R.color.bg_base))
            settings.javaScriptEnabled = true
            settings.domStorageEnabled = true
            settings.allowFileAccess = false
            settings.allowContentAccess = false
            settings.javaScriptCanOpenWindowsAutomatically = false
            settings.setSupportMultipleWindows(false)
            settings.mediaPlaybackRequiresUserGesture = true
            settings.mixedContentMode = android.webkit.WebSettings.MIXED_CONTENT_NEVER_ALLOW
            settings.safeBrowsingEnabled = false
            // 🔐 Страницы не кешируются на диск: кеш WebView — открытые
            // файлы в каталоге приложения, переживающие закрытие окна.
            settings.cacheMode = android.webkit.WebSettings.LOAD_NO_CACHE
            settings.setGeolocationEnabled(false)
            webViewClient = Client()
            // Микрофон и прочее — сайту мини-приложения не даются. Камера —
            // только своему сайту (проверка личности в магазине), только
            // главной странице и только после согласия человека.
            webChromeClient = object : android.webkit.WebChromeClient() {
                override fun onPermissionRequest(request: PermissionRequest) {
                    val cameraOnly = request.resources.isNotEmpty() &&
                        request.resources.all { it == PermissionRequest.RESOURCE_VIDEO_CAPTURE }
                    val fromOwn = ownSite && request.origin.toString().trimEnd('/') == originRule
                    if (cameraOnly && fromOwn) askCamera(request) else request.deny()
                }

                override fun onPermissionRequestCanceled(request: PermissionRequest) {
                    if (cameraRequest == request) cameraRequest = null
                }
            }
        }
        frame.addView(web, FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT))
        progress = ProgressBar(this).apply { isIndeterminate = true }
        frame.addView(progress, FrameLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT, Gravity.CENTER))
        root.addView(frame, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f))
        setContentView(root)

        // 🔐 Без моста по правилу источника — не открывать: мост, видный
        // любому кадру и любому сайту, отдал бы данные запуска не тому.
        if (!WebViewFeature.isFeatureSupported(WebViewFeature.WEB_MESSAGE_LISTENER) ||
            !WebViewFeature.isFeatureSupported(WebViewFeature.DOCUMENT_START_SCRIPT)
        ) {
            fail(R.string.web_app_update_webview)
            return
        }
        // 🔐 WebRTC ходит по UDP мимо Tor и прокси — сайт узнал бы настоящий
        // адрес. Отключается во всех кадрах до первого скрипта страницы.
        WebViewCompat.addDocumentStartJavaScript(web, NO_WEBRTC, setOf("*"))
        // Камера: у своего сайта — только в главной странице, у прочих — нигде.
        WebViewCompat.addDocumentStartJavaScript(web, if (ownSite) NO_CAMERA_IN_FRAMES else NO_CAMERA, setOf("*"))
        WebViewCompat.addDocumentStartJavaScript(web, bridge(intent.getStringExtra(EXTRA_INIT_DATA).orEmpty()), setOf(originRule))
        WebViewCompat.addWebMessageListener(web, "GasAppNative", setOf(originRule)) { _, message, sourceOrigin, isMainFrame, _ ->
            if (isMainFrame && sourceOrigin.toString().trimEnd('/') == originRule) {
                handle(message.data.orEmpty())
            }
        }

        lifecycleScope.launch {
            if (route()) web.loadUrl(url) else fail(R.string.web_app_no_network)
        }
    }

    /**
     * Камера для своего сайта: сначала спросить человека (на каждое окно),
     * затем — разрешение системы, если его ещё нет.
     */
    private fun askCamera(request: PermissionRequest) {
        cameraRequest?.deny()
        cameraRequest = request
        GasAppDialog(this)
            .title(R.string.web_app_camera_title)
            .message(getString(R.string.web_app_camera_body, origin.host.orEmpty()))
            .secondary { if (cameraRequest == request) { cameraRequest = null; request.deny() } }
            .primary(R.string.web_app_camera_allow) {
                if (cameraRequest != request) return@primary
                if (ContextCompat.checkSelfPermission(this, android.Manifest.permission.CAMERA) ==
                    android.content.pm.PackageManager.PERMISSION_GRANTED
                ) {
                    cameraRequest = null
                    request.grant(arrayOf(PermissionRequest.RESOURCE_VIDEO_CAPTURE))
                } else {
                    cameraPermission.launch(android.Manifest.permission.CAMERA)
                }
            }
            // Только явный ответ: закрытие мимо кнопок оставило бы страницу ждать.
            .cancelable(false)
            .show()
    }

    /** Сеть страницы — тем же путём, что переписка. */
    private suspend fun route(): Boolean {
        val rule = when (val route = NetworkProxy.webRoute()) {
            is NetworkProxy.WebRoute.Direct -> return true
            is NetworkProxy.WebRoute.Blocked -> return false
            is NetworkProxy.WebRoute.Socks -> "socks5://${route.host}:${route.port}"
            is NetworkProxy.WebRoute.Tor -> {
                // WebView Android не умеет пароль прокси: вход без пароля,
                // открыт, только пока этот экран жив (закрывается в onDestroy).
                val port = withContext(Dispatchers.IO) {
                    runCatching { uniffi.gasapp.openTorWebPort(false).port }.getOrNull()
                } ?: return false
                "socks5://127.0.0.1:$port"
            }
        }
        if (!WebViewFeature.isFeatureSupported(WebViewFeature.PROXY_OVERRIDE)) return false
        val applied = kotlinx.coroutines.CompletableDeferred<Unit>()
        ProxyController.getInstance().setProxyOverride(
            ProxyConfig.Builder().addProxyRule(rule).build(),
            ContextCompat.getMainExecutor(this),
        ) { applied.complete(Unit) }
        applied.await()
        proxied = true
        return true
    }

    private fun fail(message: Int) {
        progress.visibility = View.GONE
        GasAppDialog(this)
            .title(R.string.web_app_failed_title)
            .message(message)
            .cancelable(false)
            .primary(R.string.action_close) { finish() }
            .show()
    }

    /** Сообщение моста: `{"type": …, "payload": …}`. */
    private fun handle(raw: String) {
        val message = runCatching { JSONObject(raw) }.getOrNull() ?: return
        val payload = message.optString("payload", "")
        when (message.optString("type")) {
            "close" -> finish()
            "sendData" -> sendData(payload)
            "openLink" -> confirmExternal(payload)
            "haptic" -> web.performHapticFeedback(
                if (payload.startsWith("notify:error")) HapticFeedbackConstants.REJECT else HapticFeedbackConstants.CONFIRM,
            )
            else -> Unit
        }
    }

    /** Данные уже уходят: страница не отправит их пачкой. */
    private var sending = false

    /** `sendData`: боту — сквозным шифрованием; окно закрывается, как в Telegram. */
    private fun sendData(text: String) {
        // 🔐 Одна отправка за раз: страница бота, вызывающая sendData в
        // цикле, не разошлёт от имени человека десятки сообщений.
        if (sending) return
        val bytes = text.toByteArray(Charsets.UTF_8)
        if (bytes.size > MAX_DATA_BYTES) {
            GasAppToast.show(this, R.string.web_app_data_too_large, GasAppToast.Tone.Error)
            return
        }
        val messageId = intent.getStringExtra(EXTRA_MESSAGE_ID).orEmpty()
        sending = true
        lifecycleScope.launch {
            val sent = withContext(Dispatchers.IO) {
                runCatching { Core.messenger().sendWebAppData(messageId, bytes, System.currentTimeMillis()) }.isSuccess
            }
            // После успеха — не снимается: окно закрывается, и до его
            // уничтожения страница не отправит ещё раз.
            if (sent) {
                finish()
            } else {
                sending = false
                GasAppToast.show(this@WebAppActivity, R.string.web_app_send_failed, GasAppToast.Tone.Error)
            }
        }
    }

    /** Чужой сайт — снаружи, после вопроса: браузер идёт без Tor. */
    private fun confirmExternal(link: String) {
        val uri = Uri.parse(link)
        if (uri.scheme != "https") return
        GasAppDialog(this)
            .title(R.string.web_app_open_link_title)
            .message(getString(R.string.web_app_open_link_body, link))
            .secondary()
            .primary(R.string.web_app_open_link_action) {
                runCatching { startActivity(Intent(Intent.ACTION_VIEW, uri)) }
            }
            .show()
    }

    private inner class Client : WebViewClient() {
        override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
            val target = request.url
            val sameOrigin = target.scheme == "https" && target.host == origin.host && target.port == origin.port
            if (sameOrigin || !request.isForMainFrame) return false
            if (target.scheme == "https" && request.hasGesture()) confirmExternal(target.toString())
            return true
        }

        override fun onPageFinished(view: WebView, url: String?) {
            progress.visibility = View.GONE
            view.title?.takeIf { it.isNotBlank() && !it.startsWith("http") }?.let { title.text = it }
        }
    }

    override fun onDestroy() {
        if (::web.isInitialized) {
            web.stopLoading()
            web.clearCache(true)
            web.clearHistory()
            web.clearFormData()
            web.destroy()
        }
        // 🔐 Куки, хранилище и кеш сайтов — только на время окна.
        forgetSiteData(this)
        if (proxied && WebViewFeature.isFeatureSupported(WebViewFeature.PROXY_OVERRIDE)) {
            ProxyController.getInstance().clearProxyOverride(ContextCompat.getMainExecutor(this)) {}
        }
        runCatching { uniffi.gasapp.closeTorWebPort() }
        super.onDestroy()
    }

    companion object {
        private const val EXTRA_URL = "url"
        private const val EXTRA_INIT_DATA = "init_data"
        private const val EXTRA_BOT = "bot"
        private const val EXTRA_MESSAGE_ID = "message_id"

        /** Отключение WebRTC (утечка адреса мимо Tor/прокси). */
        private val NO_WEBRTC = """
(function () {
  ['RTCPeerConnection', 'webkitRTCPeerConnection', 'mozRTCPeerConnection', 'RTCDataChannel'].forEach(function (name) {
    try { Object.defineProperty(window, name, { value: undefined, writable: false, configurable: false }); } catch (e) {}
  });
})();
        """.trimIndent()

        /** Камеры и микрофона у страницы нет: чужие сайты. */
        private val NO_CAMERA = """
(function () {
  try {
    if (navigator.mediaDevices) {
      Object.defineProperty(navigator, 'mediaDevices', { value: undefined, writable: false, configurable: false });
    }
  } catch (e) {}
})();
        """.trimIndent()

        /** Свой сайт: камера — только главной странице, не встроенным кадрам. */
        private val NO_CAMERA_IN_FRAMES = """
(function () {
  try {
    if (window.top !== window && navigator.mediaDevices) {
      Object.defineProperty(navigator, 'mediaDevices', { value: undefined, writable: false, configurable: false });
    }
  } catch (e) {}
})();
        """.trimIndent()

        /** Предел данных `sendData` (как у ядра). */
        private const val MAX_DATA_BYTES = 4096

        /**
         * 🔐 Стирает всё, что WebView оставил о сайтах: куки, хранилище,
         * базы форм и дисковый кеш. Вызывается при открытии и закрытии
         * окна и при стирании аккаунта.
         */
        fun forgetSiteData(context: Context) {
            runCatching {
                CookieManager.getInstance().removeAllCookies(null)
                CookieManager.getInstance().flush()
            }
            runCatching { WebStorage.getInstance().deleteAllData() }
            runCatching {
                android.webkit.WebViewDatabase.getInstance(context).clearHttpAuthUsernamePassword()
            }
            runCatching {
                java.io.File(context.cacheDir, "WebView").deleteRecursively()
                java.io.File(context.cacheDir, "org.chromium.android_webview").deleteRecursively()
            }
        }

        fun open(context: Context, url: String, initData: String, bot: String, messageId: String) {
            context.startActivity(
                Intent(context, WebAppActivity::class.java)
                    .putExtra(EXTRA_URL, url)
                    .putExtra(EXTRA_INIT_DATA, initData)
                    .putExtra(EXTRA_BOT, bot)
                    .putExtra(EXTRA_MESSAGE_ID, messageId),
            )
        }

        /** Мост для страницы; данные запуска — строкой JSON (экранирование — JSONArray). */
        private fun bridge(initData: String): String {
            val literal = JSONArray().put(initData).toString().removePrefix("[").removeSuffix("]")
            return """
            (function () {
              if (window.GasApp && window.GasApp.WebApp) { return; }
              var initData = $literal;
              var post = function (type, payload) {
                try { GasAppNative.postMessage(JSON.stringify({ type: type, payload: payload === undefined ? null : String(payload) })); } catch (e) {}
              };
              var unsafe = {};
              initData.split('&').forEach(function (pair) {
                var i = pair.indexOf('=');
                if (i > 0) { unsafe[decodeURIComponent(pair.slice(0, i))] = decodeURIComponent(pair.slice(i + 1)); }
              });
              var listeners = {};
              var app = {
                initData: initData,
                initDataUnsafe: Object.freeze(unsafe),
                platform: 'android',
                version: '1.0',
                colorScheme: 'dark',
                isExpanded: true,
                themeParams: Object.freeze({
                  bg_color: '#0a0d1c', secondary_bg_color: '#121733', section_bg_color: '#1c2346',
                  text_color: '#f5f6ff', hint_color: '#a3abdd', link_color: '#ffcb2e',
                  button_color: '#ffcb2e', button_text_color: '#2b1600', destructive_text_color: '#ff7a85'
                }),
                ready: function () { post('ready'); },
                expand: function () {},
                close: function () { post('close'); },
                sendData: function (data) { post('sendData', data); },
                openLink: function (url) { post('openLink', url); },
                HapticFeedback: Object.freeze({
                  impactOccurred: function (style) { post('haptic', 'impact:' + style); },
                  notificationOccurred: function (type) { post('haptic', 'notify:' + type); },
                  selectionChanged: function () { post('haptic', 'select'); }
                }),
                onEvent: function (name, callback) { (listeners[name] = listeners[name] || []).push(callback); },
                offEvent: function (name, callback) { listeners[name] = (listeners[name] || []).filter(function (c) { return c !== callback; }); }
              };
              Object.defineProperty(window, 'GasApp', { value: Object.freeze({ WebApp: Object.freeze(app) }), writable: false, configurable: false });
            })();
            """.trimIndent()
        }
    }
}

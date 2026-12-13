// SPDX-License-Identifier: Apache-2.0

import Network
import SwiftUI
import UIKit
import WebKit

/// Что открыть: сайт мини-приложения из кнопки бота.
struct WebAppTarget: Identifiable {
    let id = UUID()
    let url: URL
    let initData: String
    let botUsername: String
    /// Сообщение бота с кнопкой — для `sendData`.
    let messageId: String
}

/// ⚡ Хранилище сайтов мини-приложений, чей onion-адрес задан сборкой
/// (`SITE_ONIONS`, магазин GAS): одно на сайт и путь сети, пока приложение
/// не заперто. Повторное открытие берёт страницу, скрипты и картинки из
/// HTTP-кеша в памяти и живое соединение, а не тянет их заново через
/// Tor.
///
/// 🔐 Хранилище по-прежнему временное (`nonPersistent`): на диск не
/// пишется и стирается при блокировке и стирании аккаунта. Свой сайт и
/// так узнаёт человека по подписанным данным запуска. Чужим сайтам —
/// своё хранилище на каждое окно, как прежде.
@MainActor
enum WebAppStores {
    private static var stores: [String: WKWebsiteDataStore] = [:]

    /// Домены сайтов с onion-адресом из сборки.
    private static let ownHosts: Set<String> = Set(AppConfig.siteOnions.compactMap { entry in
        entry.split(separator: "=").first.map { $0.trimmingCharacters(in: .whitespaces).lowercased() }
    })

    /// Свой ли сайт (onion-адрес из сборки).
    static func isOwn(_ url: URL) -> Bool {
        url.host.map { ownHosts.contains($0.lowercased()) } ?? false
    }

    /// Хранилище окна. `route` — путь сети (Tor и порт входа, прокси,
    /// напрямую): сменился путь — новое хранилище, прежнее забывается.
    static func store(for url: URL, proxy: ProxyConfiguration?, route: String) -> WKWebsiteDataStore {
        guard let host = url.host?.lowercased(), ownHosts.contains(host) else {
            return fresh(proxy)
        }
        let key = host + "|" + route
        if let store = stores[key] { return store }
        stores = stores.filter { !$0.key.hasPrefix(host + "|") }
        let store = fresh(proxy)
        stores[key] = store
        return store
    }

    /// 🔐 Забыть всё: приложение заперто или стёрто.
    static func forget() {
        stores.removeAll()
    }

    private static func fresh(_ proxy: ProxyConfiguration?) -> WKWebsiteDataStore {
        let store = WKWebsiteDataStore.nonPersistent()
        if let proxy { store.proxyConfigurations = [proxy] }
        return store
    }
}

/// Мини-приложение: сайт бота внутри GasApp (как Web Apps в Telegram).
///
/// 🔐 Что получает страница: подписанные данные запуска
/// (`GasApp.WebApp.initData`) и то, что человек сам введёт. Ключей,
/// переписки и прочего — нет. Мост `GasApp.WebApp` работает только на
/// главной странице и только с источника мини-приложения; переход на
/// чужой сайт открывается снаружи, после вопроса.
///
/// 🔐 Сеть: в режиме Tor — через встроенный Tor (свой вход для сайтов,
/// у каждого сайта своя цепочка); в режиме SOCKS5 — через прокси
/// человека. Вход не открылся — страница не грузится напрямую.
/// Хранилище сайта — временное: закрыли — куки и данные стёрты. Свой
/// сайт с onion-адресом из сборки держит его до блокировки
/// ([`WebAppStores`]).
struct WebAppScreen: View {
    let target: WebAppTarget
    @Environment(\.dismiss) private var dismiss
    @State private var title = ""
    @State private var loading = true
    @State private var failure: String?
    @State private var proxy: ProxyConfiguration?
    /// Путь сети страницы — ключ хранилища своего сайта ([`WebAppStores`]).
    @State private var route = ""
    @State private var ready = false
    @State private var pendingLink: URL?
    @State private var toast: String?
    @State private var reloadToken = 0
    /// Данные уже уходят: страница не отправит их пачкой.
    @State private var sending = false
    /// Адрес сайта показан: по касанию строки под названием.
    @State private var showHost = false

    var body: some View {
        NavigationStack {
            ZStack {
                GasAppColor.bgBase.ignoresSafeArea()
                if let failure {
                    VStack(spacing: 14) {
                        Image(systemName: "network.slash").font(.system(size: 40))
                            .foregroundStyle(GasAppColor.textTertiary)
                        Text(failure).font(GasFont.text(15)).foregroundStyle(GasAppColor.textSecondary)
                            .multilineTextAlignment(.center)
                        OutlineButton(title: L10n.t("Повторить", "Retry", "Riprova")) { Task { await prepare() } }
                            .frame(maxWidth: 220)
                    }
                    .padding(32)
                } else if ready {
                    WebAppView(target: target, proxy: proxy, route: route, reloadToken: reloadToken,
                               onTitle: { title = $0 },
                               onLoading: { loading = $0 },
                               onClose: { dismiss() },
                               onSendData: { send($0) },
                               onOpenLink: { pendingLink = $0 })
                        .ignoresSafeArea(edges: .bottom)
                }
                if loading && failure == nil {
                    ProgressView().tint(GasAppColor.accent)
                }
                if let toast {
                    VStack {
                        Spacer()
                        Text(toast).font(GasFont.text(14, .semibold)).foregroundStyle(GasAppColor.textPrimary)
                            .padding(.horizontal, 16).padding(.vertical, 10)
                            .background(Capsule().fill(GasAppColor.bgRaised))
                            .padding(.bottom, 30)
                    }
                    .transition(.opacity)
                }
            }
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(L10n.t("Закрыть", "Close", "Chiudi")) { dismiss() }
                }
                ToolbarItem(placement: .principal) {
                    VStack(spacing: 0) {
                        Text(title.isEmpty ? "@\(target.botUsername)" : title)
                            .font(GasFont.text(15, .bold)).foregroundStyle(GasAppColor.textPrimary).lineLimit(1)
                        // 🔐 Адрес сайта — по касанию, а не всегда на виду:
                        // домен в заголовке читает любой, кто смотрит на
                        // экран через плечо или видит скриншот, и по нему
                        // понятно, чем человек пользуется. Проверить, чей
                        // это сайт, он по-прежнему может — одним касанием.
                        Button { showHost.toggle() } label: {
                            HStack(spacing: 4) {
                                Image(systemName: proxy == nil ? "lock.fill" : "lock.shield.fill")
                                Text(showHost
                                     ? (target.url.host ?? "")
                                     : L10n.t("защищено", "secured", "protetto"))
                            }
                            .font(GasFont.text(11)).foregroundStyle(GasAppColor.textTertiary).lineLimit(1)
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel(showHost
                                            ? (target.url.host ?? "")
                                            : L10n.t("Показать адрес сайта", "Show the site address",
                                                     "Mostra l'indirizzo del sito"))
                    }
                }
                ToolbarItem(placement: .primaryAction) {
                    Menu {
                        Button { reloadToken += 1 } label: {
                            Label(L10n.t("Обновить", "Reload", "Ricarica"), systemImage: "arrow.clockwise")
                        }
                        Text(L10n.t("Мини-приложение бота @\(target.botUsername)", "Mini app of @\(target.botUsername)",
                                    "Mini app di @\(target.botUsername)"))
                    } label: { Image(systemName: "ellipsis.circle") }
                }
            }
            .confirmationDialog(L10n.t("Открыть ссылку?", "Open the link?", "Aprire il link?"),
                                isPresented: Binding(get: { pendingLink != nil }, set: { if !$0 { pendingLink = nil } }),
                                titleVisibility: .visible) {
                Button(L10n.t("Открыть в браузере", "Open in browser", "Apri nel browser")) {
                    if let link = pendingLink { UIApplication.shared.open(link) }
                    pendingLink = nil
                }
            } message: {
                Text((pendingLink?.absoluteString ?? "") + "\n\n" + L10n.t(
                    "Браузер откроет сайт без Tor: сайт увидит ваш адрес.",
                    "The browser opens the site without Tor: the site sees your address.",
                    "Il browser apre il sito senza Tor: il sito vede il tuo indirizzo."))
            }
        }
        .task { await prepare() }
        // Вход Tor своего сайта (с паролем) остаётся открытым до блокировки:
        // тот же порт — то же хранилище и живое соединение ([`WebAppStores`]).
        // Чужому сайту вход закрывается сразу.
        .onDisappear { if !WebAppStores.isOwn(target.url) { closeTorWebPort() } }
    }

    /// Сеть страницы: Tor — свой вход для сайтов, SOCKS5 — прокси человека.
    private func prepare() async {
        failure = nil
        switch NetworkController.shared.currentMode ?? .direct {
        case .direct:
            proxy = nil
            route = "direct"
        case let .socks5(host, port):
            guard let nwPort = NWEndpoint.Port(rawValue: port) else {
                failure = L10n.t("Прокси настроен неверно", "The proxy is misconfigured", "Il proxy è configurato male")
                return
            }
            proxy = ProxyConfiguration(socksv5Proxy: .hostPort(host: NWEndpoint.Host(host), port: nwPort))
            route = "socks5|\(host)|\(port)"
        case .tor:
            // 🔐 Вход Tor не открылся — не грузить напрямую: сайт увидел бы
            // адрес человека, выбравшего Tor.
            guard let web = try? await Background.run({ try openTorWebPort(password: true) }),
                  let nwPort = NWEndpoint.Port(rawValue: web.port) else {
                failure = L10n.t("Tor ещё подключается. Мини-приложение откроется через Tor, как только он будет готов.",
                                 "Tor is still connecting. The mini app opens through Tor once it is ready.",
                                 "Tor si sta ancora connettendo. La mini app si apre tramite Tor appena è pronto.")
                return
            }
            let configuration = ProxyConfiguration(socksv5Proxy: .hostPort(host: "127.0.0.1", port: nwPort))
            if let user = web.username, let pass = web.password {
                configuration.applyCredential(username: user, password: pass)
            }
            proxy = configuration
            // Логин входа случаен на каждый вход: тот же номер порта у
            // нового входа (Tor перезапущен) не возьмёт старое хранилище.
            route = "tor|\(web.port)|\(web.username ?? "")"
        }
        ready = true
    }

    /// `GasApp.WebApp.sendData`: боту — сквозным шифрованием; окно
    /// закрывается, как в Telegram.
    private func send(_ text: String) {
        // 🔐 Одна отправка за раз: страница бота, вызывающая sendData в
        // цикле, не разошлёт от имени человека десятки сообщений.
        guard !sending, let messenger = try? CoreStore.shared.current() else { return }
        let data = Data(text.utf8)
        guard data.count <= 4096 else {
            flash(L10n.t("Слишком много данных", "Too much data", "Troppi dati"))
            return
        }
        let id = target.messageId
        sending = true
        Task {
            do {
                try await Background.run {
                    try messenger.sendWebAppData(messageIdText: id, data: data, nowMillis: CoreStore.nowMillis)
                }
                UINotificationFeedbackGenerator().notificationOccurred(.success)
                dismiss()
            } catch {
                // После успеха флаг не снимается: окно закрывается.
                sending = false
                flash(L10n.t("Не отправлено — нет связи", "Not sent — no connection", "Non inviato: nessuna connessione"))
            }
        }
    }

    private func flash(_ text: String) {
        withAnimation { toast = text }
        Task {
            try? await Task.sleep(for: .seconds(2.5))
            withAnimation { toast = nil }
        }
    }
}

/// WKWebView мини-приложения с мостом `GasApp.WebApp`.
struct WebAppView: UIViewRepresentable {
    let target: WebAppTarget
    let proxy: ProxyConfiguration?
    let route: String
    let reloadToken: Int
    let onTitle: (String) -> Void
    let onLoading: (Bool) -> Void
    let onClose: () -> Void
    let onSendData: (String) -> Void
    let onOpenLink: (URL) -> Void

    func makeCoordinator() -> Coordinator { Coordinator(parent: self) }

    func makeUIView(context: Context) -> WKWebView {
        let configuration = WKWebViewConfiguration()
        // 🔐 Временное хранилище: куки и данные сайта не переживают окно
        // (свой сайт из сборки — блокировку, `WebAppStores`).
        configuration.websiteDataStore = WebAppStores.store(for: target.url, proxy: proxy, route: route)
        configuration.allowsInlineMediaPlayback = true
        configuration.preferences.javaScriptCanOpenWindowsAutomatically = false
        let controller = WKUserContentController()
        // 🔐 WebRTC ходит по UDP мимо Tor и прокси — сайт узнал бы настоящий
        // адрес. Отключается во всех кадрах до первого скрипта страницы.
        controller.addUserScript(WKUserScript(source: Self.noWebRTC, injectionTime: .atDocumentStart, forMainFrameOnly: false))
        // Камера: у своего сайта (магазин, проверка личности) — только в
        // главной странице, у прочих — нигде.
        controller.addUserScript(WKUserScript(source: WebAppStores.isOwn(target.url) ? Self.noCameraInFrames : Self.noCamera,
                                              injectionTime: .atDocumentStart, forMainFrameOnly: false))
        controller.addUserScript(WKUserScript(source: Self.bridge(initData: target.initData),
                                              injectionTime: .atDocumentStart, forMainFrameOnly: true))
        controller.add(context.coordinator, name: "gasapp")
        configuration.userContentController = controller

        let view = WKWebView(frame: .zero, configuration: configuration)
        view.navigationDelegate = context.coordinator
        view.uiDelegate = context.coordinator
        view.isOpaque = false
        view.backgroundColor = UIColor(GasAppColor.bgBase)
        view.scrollView.contentInsetAdjustmentBehavior = .automatic
        // Отладка страницы через Safari — только в отладочной сборке.
        #if DEBUG
        view.isInspectable = true
        #endif
        view.load(URLRequest(url: target.url))
        context.coordinator.lastReload = reloadToken
        return view
    }

    func updateUIView(_ view: WKWebView, context: Context) {
        if context.coordinator.lastReload != reloadToken {
            context.coordinator.lastReload = reloadToken
            view.reload()
        }
    }

    static func dismantleUIView(_ view: WKWebView, coordinator: Coordinator) {
        view.configuration.userContentController.removeScriptMessageHandler(forName: "gasapp")
    }

    static let noWebRTC = """
(function () {
  ['RTCPeerConnection', 'webkitRTCPeerConnection', 'mozRTCPeerConnection', 'RTCDataChannel'].forEach(function (name) {
    try { Object.defineProperty(window, name, { value: undefined, writable: false, configurable: false }); } catch (e) {}
  });
})();
"""

    /// Камеры и микрофона у страницы нет: чужие сайты.
    static let noCamera = """
(function () {
  try {
    if (navigator.mediaDevices) {
      Object.defineProperty(navigator, 'mediaDevices', { value: undefined, writable: false, configurable: false });
    }
  } catch (e) {}
})();
"""

    /// Свой сайт: камера — только главной странице, не встроенным кадрам.
    static let noCameraInFrames = """
(function () {
  try {
    if (window.top !== window && navigator.mediaDevices) {
      Object.defineProperty(navigator, 'mediaDevices', { value: undefined, writable: false, configurable: false });
    }
  } catch (e) {}
})();
"""

    /// Мост для страницы. Данные запуска — строкой JSON (экранирование —
    /// JSONSerialization, не склейка).
    static func bridge(initData: String) -> String {
        let literal = (try? JSONSerialization.data(withJSONObject: [initData], options: []))
            .flatMap { String(data: $0, encoding: .utf8) }
            .map { String($0.dropFirst().dropLast()) } ?? "\"\""
        return """
        (function () {
          if (window.GasApp && window.GasApp.WebApp) { return; }
          var initData = \(literal);
          var post = function (type, payload) {
            try { window.webkit.messageHandlers.gasapp.postMessage({ type: type, payload: payload === undefined ? null : String(payload) }); } catch (e) {}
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
            platform: 'ios',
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
        """
    }

    final class Coordinator: NSObject, WKNavigationDelegate, WKScriptMessageHandler, WKUIDelegate {
        let parent: WebAppView
        var lastReload = 0
        /// Источник мини-приложения: мост работает только для него.
        private let origin: (scheme: String, host: String, port: Int?)

        init(parent: WebAppView) {
            self.parent = parent
            // Порт 443 — по умолчанию: источник страницы его не называет.
            let port = parent.target.url.port
            origin = ("https", parent.target.url.host?.lowercased() ?? "", port == 443 ? nil : port)
        }

        /// Микрофон — сайту мини-приложения не даётся. Камера — только своему
        /// сайту (проверка личности в магазине), только главной странице и
        /// только после вопроса системы человеку (`.prompt`).
        func webView(_ webView: WKWebView, requestMediaCapturePermissionFor origin: WKSecurityOrigin,
                     initiatedByFrame frame: WKFrameInfo, type: WKMediaCaptureType,
                     decisionHandler: @escaping (WKPermissionDecision) -> Void) {
            let fromOwn = WebAppStores.isOwn(parent.target.url)
                && frame.isMainFrame
                && origin.protocol == self.origin.scheme
                && origin.host.lowercased() == self.origin.host
                && origin.port == (self.origin.port ?? 0)
            decisionHandler(type == .camera && fromOwn ? .prompt : .deny)
        }

        private func sameOrigin(_ url: URL?) -> Bool {
            guard let url else { return false }
            let port = url.port == 443 ? nil : url.port
            return url.scheme?.lowercased() == origin.scheme && url.host?.lowercased() == origin.host && port == origin.port
        }

        // MARK: Мост

        func userContentController(_ controller: WKUserContentController, didReceive message: WKScriptMessage) {
            // 🔐 Только главная страница своего источника: встроенный чужой
            // фрейм или ушедшая на другой сайт страница мостом не пользуются.
            let frame = message.frameInfo
            guard frame.isMainFrame,
                  frame.securityOrigin.protocol == origin.scheme,
                  frame.securityOrigin.host.lowercased() == origin.host,
                  frame.securityOrigin.port == (origin.port ?? 0),
                  let body = message.body as? [String: Any],
                  let type = body["type"] as? String else { return }
            let payload = body["payload"] as? String
            switch type {
            case "close": parent.onClose()
            case "sendData": if let payload { parent.onSendData(payload) }
            case "openLink":
                if let payload, let url = URL(string: payload), url.scheme?.lowercased() == "https" {
                    parent.onOpenLink(url)
                }
            case "haptic":
                switch payload ?? "" {
                case let style where style.hasPrefix("impact:"):
                    let kind: UIImpactFeedbackGenerator.FeedbackStyle = switch style.dropFirst(7) {
                    case "heavy": .heavy
                    case "medium": .medium
                    case "rigid": .rigid
                    case "soft": .soft
                    default: .light
                    }
                    UIImpactFeedbackGenerator(style: kind).impactOccurred()
                case let note where note.hasPrefix("notify:"):
                    let kind: UINotificationFeedbackGenerator.FeedbackType = switch note.dropFirst(7) {
                    case "error": .error
                    case "warning": .warning
                    default: .success
                    }
                    UINotificationFeedbackGenerator().notificationOccurred(kind)
                default: UISelectionFeedbackGenerator().selectionChanged()
                }
            default: break
            }
        }

        // MARK: Переходы

        func webView(_ webView: WKWebView, decidePolicyFor action: WKNavigationAction,
                     decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
            guard let url = action.request.url else { return decisionHandler(.cancel) }
            // Свой сайт — внутри; встроенные фреймы — как решит сайт (моста у
            // них нет); прочий https — наружу после вопроса; иные схемы — нет.
            if sameOrigin(url) || action.targetFrame?.isMainFrame == false || url.scheme == "about" || url.scheme == "blob" || url.scheme == "data" {
                return decisionHandler(.allow)
            }
            if url.scheme?.lowercased() == "https", action.navigationType == .linkActivated {
                parent.onOpenLink(url)
            }
            decisionHandler(.cancel)
        }

        func webView(_ webView: WKWebView, createWebViewWith configuration: WKWebViewConfiguration,
                     for action: WKNavigationAction, windowFeatures: WKWindowFeatures) -> WKWebView? {
            // `window.open` — как ссылка наружу, после вопроса.
            if let url = action.request.url, url.scheme?.lowercased() == "https" { parent.onOpenLink(url) }
            return nil
        }

        func webView(_ webView: WKWebView, didStartProvisionalNavigation navigation: WKNavigation!) {
            parent.onLoading(true)
        }

        func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
            parent.onLoading(false)
            parent.onTitle(webView.title ?? "")
        }

        func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) {
            parent.onLoading(false)
        }

        func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
            parent.onLoading(false)
        }
    }
}

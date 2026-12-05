import SwiftUI

@main
struct GasAppApp: App {
    /// Только ради токена пуш-уведомлений (APNs): SwiftUI его не отдаёт.
    @UIApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @State private var model = AppModel()
    @Environment(\.scenePhase) private var scenePhase

    init() {
        GasFont.applyToSystemBars()
    }

    var body: some Scene {
        WindowGroup {
            #if GASAPP_GALLERY
            // Сборка проверки на Mac (tools/mac-check.sh): экран выбирается
            // переменной GASAPP_SCREEN, чтобы снять снимок каждого.
            // Тема — как у RootView: без неё системные заголовки и
            // подписи рисовались как для светлой темы (чёрным по синему),
            // и снимки расходились с тем, что видит человек.
            ScreenGallery.root()
                .environment(model)
                .preferredColorScheme(.dark)
                .tint(GasAppColor.accent)
            #else
            // 🔐 Весь интерфейс — в защищённом холсте (`ScreenshotGuard`):
            // снимки и запись экрана его не видят. Окружение — внутри.
            RootView()
                .environment(model)
                .screenshotProtected()
                .preferredColorScheme(.dark)
                .onChange(of: scenePhase) { _, phase in model.scenePhaseChanged(phase) }
                // Ссылки — на уровне сцены, снаружи вложенного контроллера.
                // Ссылки на контакт: Universal Link https://gasapp.eu/add/#… и
                // схема gasapp://contact/… (кнопка на странице сайта).
                .onOpenURL { model.openURL($0) }
                .onContinueUserActivity(NSUserActivityTypeBrowsingWeb) { activity in
                    if let url = activity.webpageURL { model.openURL(url) }
                }
            #endif
        }
    }
}

/// Корень: экран по фазе приложения и шторка поверх всего.
struct RootView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.isSceneCaptured) private var isCaptured

    var body: some View {
        ZStack {
            GasAppColor.bgBase.ignoresSafeArea()

            switch model.phase {
            case .onboarding: OnboardingFlow()
            case .locked: LockScreen()
            case .unlocked: MainTabs()
            }

            // 🔐 Пока приложение не активно — шторка: снимок экрана для
            // переключателя приложений не покажет переписку. То же — пока
            // экран записывается или транслируется (AirPlay, запись экрана).
            // Листы и алерты закрывает окно PrivacyShield; эта — запасная,
            // на случай, если окну не нашлось сцены.
            if model.phase == .unlocked && Inbox.shared.mustUpdate {
                UpdateRequiredScreen()
            }

            if model.coverVisible || (isCaptured && ScreenshotGuard.shared.enabled) {
                PrivacyCover()
            }
        }
        .preferredColorScheme(.dark)
        .tint(GasAppColor.accent)
        // Текст без своего шрифта (строки списков и форм, кнопки,
        // переключатели) — Inter, как на Android.
        .font(GasFont.text(17))
        .onAppear {
            // ⚡ Tor — сразу при открытии, до PIN (если выбран в прошлый раз);
            // напрямую — соединение с сервером.
            NetworkController.shared.prewarmIfChosen()
            NetworkController.prewarmDirectIfChosen()
            PrivacyShield.shared.start()
        }
        .onChange(of: isCaptured) { _, _ in PrivacyShield.shared.refresh() }
    }
}

struct PrivacyCover: View {
    var body: some View {
        ZStack {
            GasAppColor.bgBase.ignoresSafeArea()
            VStack(spacing: 12) {
                Image(systemName: "lock.fill")
                    .font(.system(size: 44, weight: .bold))
                    .foregroundStyle(GasAppColor.accent)
                Text("GasApp")
                    .font(GasFont.display(28))
                    .foregroundStyle(GasAppColor.textPrimary)
            }
        }
    }
}

/// Обязательное обновление: сервер ответил `426`. Сообщения не теряются —
/// они ждут на сервере и придут в новой версии.
struct UpdateRequiredScreen: View {
    var body: some View {
        ZStack {
            GasAppColor.bgBase.ignoresSafeArea()
            VStack(spacing: 18) {
                Image(systemName: "arrow.down.app.fill")
                    .font(.system(size: 56))
                    .foregroundStyle(GasAppColor.accent)
                Text(L10n.t("Обновите GasApp", "Update GasApp", "Aggiorna GasApp"))
                    .font(GasFont.display(26))
                    .foregroundStyle(GasAppColor.textPrimary)
                Text(L10n.t("Эта версия устарела: сервер требует новый, более защищённый протокол шифрования. Сообщения ждут вас на сервере и придут после обновления.",
                            "This version is out of date: the server now requires a newer, more secure encryption protocol. Messages are waiting for you on the server and will arrive once you update.",
                            "Questa versione è obsoleta: il server richiede un protocollo di cifratura più nuovo e sicuro. I messaggi ti aspettano sul server e arriveranno dopo l’aggiornamento."))
                    .font(GasFont.text(16))
                    .foregroundStyle(GasAppColor.textSecondary)
                    .multilineTextAlignment(.center)
                GoldButton(title: L10n.t("Открыть App Store", "Open the App Store", "Apri l’App Store")) {
                    if let url = URL(string: "itms-apps://search.itunes.apple.com/WebObjects/MZSearch.woa/wa/search?media=software&term=GasApp") {
                        UIApplication.shared.open(url)
                    }
                }
                .frame(maxWidth: 320)
            }
            .padding(32)
        }
    }
}

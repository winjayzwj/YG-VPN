import AppKit
import Combine
import NetworkExtension
import OSLog
import Security
import SwiftUI
import SystemExtensions
import UniformTypeIdentifiers

@main
@MainActor
enum PersonalVPNMain {
    static func main() {
        signal(SIGPIPE, SIG_IGN)
        let app = NSApplication.shared
        let delegate = MenuApp()
        app.delegate = delegate
        app.setActivationPolicy(.accessory)
        withExtendedLifetime(delegate) { app.run() }
    }
}

@MainActor
final class MenuApp: NSObject, NSApplicationDelegate, @preconcurrency OSSystemExtensionRequestDelegate {
    private let appID = Bundle.main.bundleIdentifier ?? "com.winjay.personalvpn"
    private lazy var store = ProfileStore(service: appID)
    private lazy var authClient = YGAuthClient(service: appID)
    private var providerID: String { "\(appID).tunnel" }

    private var catalog = VPNNodeCatalog.initial
    private var authSession: YGAuthSession?
    private var isSyncingAccount = false
    private var accountErrorMessage: String?
    private var lastAutoSyncAt: Date?
    private var periodicSyncTask: Task<Void, Never>?
    private var activeSyncTask: Task<YGCloudSyncSummary, Error>?
    private var profileReadError: String?
    private var manager: NETunnelProviderManager? {
        didSet { observeTunnelStatus() }
    }
    private var message: String?
    private var waitingForStart = false
    private var lastStatus: NEVPNStatus = .invalid
    private var activation: CheckedContinuation<Void, Error>?
    private var statusObserver: NSObjectProtocol?
    private var localTunnel: YGMihomoEngine?
    private var latest = YGMeasurement()
    private var connectedSince: Date?
    private var samples: [Double?] = []
    private var rxRate = 0.0
    private var txRate = 0.0
    private var measuredAt: TimeInterval?
    private var previousRX: UInt64 = 0
    private var previousTX: UInt64 = 0
    private var retryTask: Task<Void, Never>?
    private var retryCount = 0
    private var wantsConnection = false
    private var restartRequested = false
    // A new click can redirect a switch while the previous engine releases its ports.
    private var pendingNodeID: String?
    private var fallbackNodeID: String?
    private var nodeNotice: String?
    private var applyingSettings = false
    private var lineReadings: [String: YGLineReading] = [:]
    private var measuringNodes = Set<String>()
    private var measurementQueue: [String] = []
    private var measuring = false
    private var confirmedThisSession = false
    private var reconnectEnabled: Bool { UserDefaults.standard.bool(forKey: "ygAutoReconnect") }
    private var statusTask: Task<Void, Never>?
    private var lastProblem: String?
    private let systemProxy = YGSystemProxy()
    private var proxyApplied = false
    private var appliedSystemProxyPorts: (socks: Int, http: Int)?
    private var proxyAppliedViaHelper = false
    private var tunHelperReady = YGTunHelper.isHelperInstalled
    private var helperInstallTask: Task<Void, Error>?
    private var helperInstallDeclined = false
    private var enablingSystemProxy = false
    private var clashSnapshotMeta: YGClashSnapshotMeta? = YGRuleEngine.loadClashSnapshotMeta()
    private var cachedPreviewSnapshot: YGRuleSnapshot?
    private var settingsWindow: NSWindow?
    private var settingsTitleObservation: AnyCancellable?
    private var startupComplete = false
    private var incomingFiles: [URL] = []

    private let statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
    private let panelModel = VPNPanelModel()
    private var menuBarLatency: Double?
    private let menuPanel = YGStatusPanel()

    func applicationDidFinishLaunching(_ notification: Notification) {
        UserDefaults.standard.register(defaults: ["ygAutoReconnect": true])
        NotificationCenter.default.addObserver(self, selector: #selector(probeNow), name: .init("YGProbeNow"), object: nil)
        NotificationCenter.default.addObserver(self, selector: #selector(reconnectNow), name: .init("YGReconnect"), object: nil)
        NSWorkspace.shared.notificationCenter.addObserver(self, selector: #selector(handleWake), name: NSWorkspace.didWakeNotification, object: nil)
        NotificationCenter.default.addObserver(self, selector: #selector(syncUIVisibility), name: NSWindow.didResignKeyNotification, object: menuPanel)
        NotificationCenter.default.addObserver(self, selector: #selector(syncUIVisibility), name: NSWindow.willCloseNotification, object: menuPanel)
        menuPanel.install(VPNPanel(
            model: panelModel,
            onConnect: { [weak self] in self?.toggleConnection() },
            onImport: { [weak self] in self?.importConfiguration($0) },
            onSelect: { [weak self] in self?.selectNode($0) },
            onMeasure: { [weak self] in self?.measureNodes($0) },
            onQuit: { NSApplication.shared.terminate(nil) },
            onSettings: { [weak self] in self?.showSettings() },
            onDelete: { [weak self] in self?.deleteConfiguration($0) },
            onQuickToggleSystemProxy: { [weak self] in self?.quickToggleSystemProxy() },
            onQuickToggleTun: { [weak self] in self?.quickToggleTun() },
            onSetRouteMode: { [weak self] in self?.setRouteMode($0) },
            onOpenLogin: { [weak self] in self?.openLoginWindow() },
            onImportLocal: { [weak self] in self?.importYAMLConfiguration() },
            onSyncAccount: { [weak self] in self?.refreshAccountFromPopover() }
        ))
        menuPanel.onVisibilityChange = { [weak self] _ in self?.syncUIVisibility() }
        NotificationCenter.default.addObserver(self, selector: #selector(preferencesChanged), name: UserDefaults.didChangeNotification, object: nil)
        statusItem.button?.target = self
        statusItem.button?.action = #selector(togglePanel)
        statusItem.button?.sendAction(on: [.leftMouseUp, .rightMouseUp])
        statusItem.button?.setAccessibilityLabel("YG VPN")
        loadStoredSettings()
        message = "正在载入…"
        render()
        Task {
            do { catalog = try store.load() }
            catch { profileReadError = error.localizedDescription }
            authSession = authClient.loadSession()
            if hasSystemTunnelPermission { manager = try? await loadManager() }
            tunHelperReady = await YGTunHelper.isHelperReachable()
            clashSnapshotMeta = YGRuleEngine.loadClashSnapshotMeta()
            refreshPreviewSnapshotCache()
            message = nil
            startupComplete = true
            let shouldStart = incomingFiles.isEmpty && UserDefaults.standard.bool(forKey: "ygConnectOnLaunch")
            let willAutoStart = shouldStart && !tunnelActive && catalog.selected?.profile != nil && catalog.selected?.isMaintenance != true
            let willReuseSystemProxy: Bool = {
                guard willAutoStart,
                      panelModel.settings.systemProxyEnabled,
                      let socks = panelModel.settings.effectiveSOCKSPort,
                      let http = panelModel.settings.effectiveHTTPPort else { return false }
                return systemProxy.isAlreadyApplied(socksPort: socks, httpPort: http)
            }()
            if systemProxy.ownsSettings && !willReuseSystemProxy {
                do {
                    if try await ensureHelperInstalled(allowPrompt: true) {
                        try await YGTunHelper.clearSystemProxy()
                    } else if !helperInstallDeclined {
                        try systemProxy.disable()
                    }
                } catch YGTunHelperError.authorizationCancelled {
                    lastProblem = "已取消一次性后台服务授权，未能清理上次残留的系统代理。"
                } catch {
                    lastProblem = error.localizedDescription
                }
            }
            render()
            for url in incomingFiles { openConfiguration(url) }
            incomingFiles.removeAll()
            if willAutoStart { toggleConnection() }
            if let session = authSession, !session.sessionExpired {
                startPeriodicSyncIfNeeded()
                if YGAuthClient.autoSyncOnLaunch {
                    Task { @MainActor [weak self = self] in
                        await self?.silentSyncOnLaunch()
                    }
                }
            }
        }
    }

    private var hasSystemTunnelPermission: Bool {
        guard let task = SecTaskCreateFromSelf(nil),
              let entitlements = SecTaskCopyValueForEntitlement(task, "com.apple.developer.networking.networkextension" as CFString, nil) as? [String] else { return false }
        return entitlements.contains(where: { $0.hasPrefix("packet-tunnel-provider") })
    }

    func application(_ application: NSApplication, open urls: [URL]) {
        if startupComplete { urls.forEach(openConfiguration) } else { incomingFiles.append(contentsOf: urls) }
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        showSettings()
        return false
    }

    func applicationWillTerminate(_ notification: Notification) {
        wantsConnection = false
        pendingNodeID = nil
        fallbackNodeID = nil
        retryTask?.cancel()
        statusTask?.cancel()
        stopPeriodicSync()
        activeSyncTask?.cancel()
        activeSyncTask = nil
        if proxyAppliedViaHelper || (tunHelperReady && (proxyApplied || systemProxy.ownsSettings)) {
            YGTunHelper.clearSystemProxySync(timeout: 1.5)
            proxyAppliedViaHelper = false
            proxyApplied = false
        } else if systemProxy.ownsSettings {
            try? systemProxy.disable()
        }
        localTunnel?.stop(.appQuit)
    }

    private var status: NEVPNStatus { manager?.connection.status ?? .invalid }

    private func observeTunnelStatus() {
        if let statusObserver { NotificationCenter.default.removeObserver(statusObserver) }
        statusObserver = nil
        lastStatus = status
        guard let connection = manager?.connection else { return }
        statusObserver = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange, object: connection, queue: .main
        ) { [weak self] _ in
            Task { @MainActor in self?.refreshStatus() }
        }
    }

    private var tunnelActive: Bool {
        localTunnel != nil || waitingForStart || status == .connected || status == .connecting || status == .reasserting
    }

    private var canManageNodes: Bool {
        startupComplete && profileReadError == nil && !applyingSettings && message == nil && status != .disconnecting
    }

    private var switchingID: String? {
        pendingNodeID ?? (fallbackNodeID == nil ? nil : catalog.selectedID)
    }

    private func loadStoredSettings() {
        let migrationKey = "ygMigratedToMihomoV2"
        guard let data = UserDefaults.standard.data(forKey: "ygRoutingSettings"),
              var saved = try? JSONDecoder().decode(YGSettings.self, from: data) else {
            refreshPreviewSnapshotCache()
            return
        }
        if !UserDefaults.standard.bool(forKey: migrationKey) {
            let raw = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
            let isLegacy = raw?["ruleSource"] == nil && raw?["tunEnabled"] == nil && raw?["autoCloseClashParty"] == nil
            if isLegacy {
                if saved.mixedPort == nil && saved.socksPort == 1080 && saved.httpPort == 8080 {
                    saved.mixedPort = 7890
                    saved.socksPort = nil
                    saved.httpPort = nil
                }
                saved.mode = "rule"
                if saved.ruleSource != .custom {
                    saved.ruleSource = .builtin
                }
                if let encoded = try? JSONEncoder().encode(saved) {
                    UserDefaults.standard.set(encoded, forKey: "ygRoutingSettings")
                }
            }
            UserDefaults.standard.set(true, forKey: migrationKey)
        }
        panelModel.settings = saved
        refreshPreviewSnapshotCache()
    }

    private func refreshPreviewSnapshotCache() {
        if panelModel.settings.ruleSource == .clashSnapshot {
            cachedPreviewSnapshot = YGRuleEngine.loadClashSnapshotRules()
        } else {
            cachedPreviewSnapshot = YGRuleEngine.previewSnapshot(settings: panelModel.settings)
        }
    }

    @objc private func syncUIVisibility() {
        let visible = menuPanel.isVisible || (settingsWindow?.isVisible == true)
        localTunnel?.setUIVisible(visible)
    }

    private func formatSnapshotSummary(_ meta: YGClashSnapshotMeta?) -> String? {
        guard let meta else { return nil }
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = .autoupdatingCurrent
        formatter.dateFormat = "MM-dd HH:mm"
        return "已离线固化 \(meta.ruleCount.formatted()) 条规则（直连 \(meta.directCount.formatted()) · 代理 \(meta.proxyCount.formatted())）· \(formatter.string(from: meta.syncedAt))"
    }

    private func option(_ node: VPNNode) -> VPNNodeOption {
        VPNNodeOption(
            id: node.id,
            alias: node.alias,
            serverLabel: node.serverLabel,
            isConfigured: node.profile != nil,
            lineReading: lineReadings[node.id],
            measuring: measuringNodes.contains(node.id),
            regionCode: node.regionCode,
            protocolSummary: node.profile?.tunnelAddressSummary,
            isCloudManaged: node.isCloudManaged == true,
            cloudStatus: node.cloudStatus
        )
    }

    private func render() {
        let fresh = latest.hasFreshHandshake(at: Date())
        let phase: VPNConnectionPhase
        let description: String
        if pendingNodeID != nil {
            phase = .connecting
            description = "正在切换节点…"
        } else if restartRequested || retryTask != nil {
            phase = .retrying
            description = "正在重连…"
        } else if status == .disconnecting || (localTunnel != nil && !wantsConnection) {
            phase = .disconnecting
            description = "正在断开…"
        } else if localTunnel != nil {
            if fresh && latest.exitIP?.isEmpty == false {
                phase = .connected
                description = "已连接"
            } else if fresh {
                phase = .checkingExit
                description = "正在检查连接…"
            } else if connectedSince != nil {
                phase = .recovering
                description = "等待节点恢复"
            } else {
                phase = .handshake
                description = "正在连接节点…"
            }
        } else if status == .connected {
            phase = .connected
            description = "已连接"
        } else if status == .reasserting {
            phase = .recovering
            description = "正在恢复连接…"
        } else if waitingForStart || status == .connecting {
            phase = .connecting
            description = "正在连接…"
        } else {
            phase = message == nil ? .idle : .preparing
            description = "已断开"
        }
        let verified = phase == .connected
        let title = message ?? lastProblem ?? description
        let node = catalog.selected
        let selectedCanConnect = node?.profile != nil && node?.isMaintenance != true
        panelModel.state = VPNPanelState(
            status: title,
            nodes: catalog.nodes.map(option),
            selectedID: catalog.selectedID,
            profileName: node?.profile?.name,
            profileError: profileReadError,
            phase: phase,
            shouldDisconnect: tunnelActive || status == .disconnecting || retryTask != nil,
            canToggle: !applyingSettings && message == nil && status != .disconnecting && (tunnelActive || selectedCanConnect),
            canManageNodes: canManageNodes,
            exitIP: verified ? latest.exitIP : nil,
            latencyMS: fresh ? latest.latencyMS.flatMap { $0 > 0 ? $0 : nil } : nil,
            connectedSince: verified ? connectedSince : nil,
            socksPort: latest.socksPort.flatMap { $0 > 0 ? $0 : nil },
            httpPort: latest.httpPort.flatMap { $0 > 0 ? $0 : nil },
            mixedPort: latest.mixedPort.flatMap { $0 > 0 ? $0 : nil },
            routeMode: panelModel.settings.mode,
            rxBytes: latest.rxBytes ?? 0, txBytes: latest.txBytes ?? 0,
            rxRate: rxRate, txRate: txRate,
            handshakeDate: latest.handshake.flatMap { $0 > 0 ? Date(timeIntervalSince1970: Double($0)) : nil },
            diagnostic: diagnostic, latencySamples: samples,
            switchingID: switchingID, nodeNotice: nodeNotice,
            ruleSnapshot: localTunnel?.ruleSnapshot ?? cachedPreviewSnapshot,
            systemProxyActive: proxyApplied && (proxyAppliedViaHelper || systemProxy.ownsSettings),
            tunActive: localTunnel?.isTunActive ?? false,
            tunHelperInstalled: tunHelperReady,
            clashSnapshotSummary: formatSnapshotSummary(clashSnapshotMeta),
            tunnelAddressSummary: node?.profile?.tunnelAddressSummary,
            account: buildAccountUIState()
        )
        if statusItem.button?.image == nil, let url = Bundle.main.url(forResource: "YGMenu", withExtension: "png"), let image = NSImage(contentsOf: url) {
            image.size = NSSize(width: 16, height: 16)
            image.isTemplate = true
            statusItem.button?.image = image
            statusItem.button?.imagePosition = .imageLeading
        }
        statusItem.button?.toolTip = "YG VPN · \(title)"
        menuBarLatency = verified ? panelModel.state.latencySamples.last.flatMap { $0 } ?? panelModel.state.latencyMS : nil
        updateStatusItemTitle()
    }

    /// Optional "Y 115" text next to the template icon (设置 · 通用 · 在菜单栏显示延迟, default off).
    private func updateStatusItemTitle() {
        guard let button = statusItem.button else { return }
        var text = ""
        if UserDefaults.standard.bool(forKey: YGPreferenceKeys.menuBarLatency),
           let ms = menuBarLatency, ms.isFinite, ms >= 0 {
            text = " " + String(Int(ms.rounded()))
        }
        guard button.title != text else { return }
        button.attributedTitle = NSAttributedString(string: text, attributes: [
            .font: NSFont.monospacedDigitSystemFont(ofSize: 12, weight: .medium)
        ])
        statusItem.length = text.isEmpty ? NSStatusItem.squareLength : NSStatusItem.variableLength
    }

    @objc private func preferencesChanged() {
        updateStatusItemTitle()
    }

    private func setRouteMode(_ mode: String) {
        guard ["all", "rule", "direct"].contains(mode), panelModel.settings.mode != mode else { return }
        var updated = panelModel.settings
        updated.mode = mode
        Task {
            do { try await applySettings(updated) }
            catch { showError("切换分流模式失败", error) }
        }
    }

    @objc private func togglePanel() {
        if NSApp.currentEvent?.type == .rightMouseUp, let button = statusItem.button {
            let menu = NSMenu()
            let settings = menu.addItem(withTitle: "设置…", action: #selector(showSettings), keyEquivalent: "")
            settings.target = self
            if hasSystemTunnelPermission, !tunnelActive {
                let system = menu.addItem(withTitle: "使用系统 VPN 连接", action: #selector(startSystemTunnel), keyEquivalent: "")
                system.target = self
            }
            menu.addItem(.separator())
            menu.addItem(withTitle: "退出 YG VPN", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
            menu.popUp(positioning: nil, at: NSPoint(x: 0, y: button.bounds.maxY), in: button)
        } else if menuPanel.isVisible {
            menuPanel.dismiss()
            syncUIVisibility()
        } else {
            showPanel()
        }
    }

    private func showPanel() {
        guard let button = statusItem.button else { return }
        menuPanel.present(from: button)
        syncUIVisibility()
        triggerAutoSyncIfNeeded(minInterval: 10)
    }

    @objc private func showSettings() {
        menuPanel.dismiss()
        if settingsWindow == nil {
            let view = YGSettingsView(model: panelModel, onSelect: selectNode, onImport: importConfiguration, onMeasure: measureNodes,
                                      onToggle: toggleConnection, onSaveNode: saveNode, onDelete: deleteConfiguration,
                                      onApply: applySettings,
                                      onSyncClashRules: syncClashRules,
                                      onInstallTunHelper: installTunHelper,
                                      onQuickToggleSystemProxy: { [weak self] in self?.quickToggleSystemProxy() },
                                      onExportNode: exportNodePackage,
                                      onUpdateGeoData: updateGeoData,
                                      onImportYAML: importYAMLConfiguration,
                                      onImportYAMLRules: importYAMLRulesOnly,
                                      onLogin: performLogin,
                                      onSyncAccount: { [weak self] in
                                          guard let self else { throw YGAuthError.sessionExpired }
                                          return try await self.syncAccountNow(userInitiated: true)
                                      },
                                      onRevokeDevice: revokeAccountDevice,
                                      onLogoutAccount: signOutAccount,
                                      onToggleAutoSync: setAutoSyncOnLaunch,
                                      onRefreshNodes: { [weak self] in self?.refreshNodesFromUI() },
                                      onAutoSyncRequested: { [weak self] in self?.triggerAutoSyncIfNeeded(minInterval: 10) })
            let window = NSWindow(contentViewController: NSHostingController(rootView: view))
            window.styleMask = [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView]
            window.titleVisibility = .hidden
            settingsTitleObservation = panelModel.$settingsPage.removeDuplicates().sink { [weak window] page in
                window?.title = page.rawValue
            }
            window.titlebarAppearsTransparent = true
            window.isOpaque = false
            window.backgroundColor = .clear
            window.isMovableByWindowBackground = true
            window.contentMinSize = NSSize(width: 620, height: 356)
            let visible = NSScreen.main?.visibleFrame.size ?? NSSize(width: 1200, height: 800)
            window.setContentSize(NSSize(width: min(650, visible.width - 48), height: min(364, visible.height - 56)))
            window.center()
            window.setFrameAutosaveName("YGMainWindowV5")
            window.isReleasedWhenClosed = false
            NotificationCenter.default.addObserver(self, selector: #selector(syncUIVisibility), name: NSWindow.willCloseNotification, object: window)
            settingsWindow = window
        }
        bringForward()
        settingsWindow?.makeKeyAndOrderFront(nil)
        syncUIVisibility()
        triggerAutoSyncIfNeeded(minInterval: 10)
    }

    // MARK: - Account & Cloud Node Sync

    private func openLoginWindow() {
        menuPanel.dismiss()
        panelModel.settingsPage = .account
        showSettings()
        panelModel.showingLoginSheet = true
    }

    private func setAutoSyncOnLaunch(_ enabled: Bool) {
        YGAuthClient.autoSyncOnLaunch = enabled
        render()
    }

    private func buildAccountUIState() -> YGAccountUIState {
        let autoSync = YGAuthClient.autoSyncOnLaunch
        guard let session = authSession else {
            let savedURL = YGAuthClient.savedServerURL
            return YGAccountUIState(
                state: .signedOut,
                serverURL: savedURL,
                serverHost: YGAuthClient.displayHost(for: savedURL),
                isSyncing: isSyncingAccount,
                errorMessage: accountErrorMessage,
                autoSyncOnLaunch: autoSync
            )
        }

        let cloudNodes: [YGCloudNodeSummary] = catalog.nodes
            .filter { $0.isCloudManaged == true }
            .map { node in
                let protocols: [String]
                if let explicit = node.cloudProtocols, !explicit.isEmpty {
                    protocols = explicit
                } else if let profile = node.profile {
                    protocols = [profile.displayProtocolName]
                } else {
                    protocols = []
                }
                return YGCloudNodeSummary(
                    id: node.id,
                    name: option(node).displayName,
                    regionCode: node.regionCode ?? option(node).resolvedRegionCode,
                    status: node.cloudStatus ?? "online",
                    protocols: protocols,
                    isSelected: node.id == catalog.selectedID
                )
            }

        return YGAccountUIState(
            state: session.sessionExpired ? .expired : .signedIn,
            username: session.user.username,
            email: session.user.email ?? "",
            role: session.user.roleDisplayName,
            isAdmin: session.user.isAdminUser,
            serverURL: session.serverURL,
            serverHost: YGAuthClient.displayHost(for: session.serverURL),
            syncVersion: session.syncVersion,
            lastSyncedAt: session.lastSyncedAt,
            maxDevices: session.user.effectiveMaxDevices,
            currentDeviceID: session.device?.id,
            cloudNodes: cloudNodes,
            devices: session.devices,
            isSyncing: isSyncingAccount,
            errorMessage: accountErrorMessage,
            autoSyncOnLaunch: autoSync
        )
    }

    private func performLogin(
        serverURL: String,
        identifier: String,
        password: String,
        remember: Bool
    ) async throws -> YGAuthSession {
        let session = try await authClient.login(
            serverURL: serverURL,
            identifier: identifier,
            password: password,
            remember: remember
        )
        authSession = session
        accountErrorMessage = nil
        lastAutoSyncAt = nil
        startPeriodicSyncIfNeeded()
        render()
        return session
    }

    private func triggerAutoSyncIfNeeded(minInterval: TimeInterval = 10) {
        guard startupComplete,
              let session = authSession,
              !session.sessionExpired,
              !isSyncingAccount else {
            return
        }
        if let last = lastAutoSyncAt, Date().timeIntervalSince(last) < minInterval {
            return
        }
        lastAutoSyncAt = Date()
        Task { @MainActor [weak self] in
            guard let self else { return }
            _ = try? await self.syncAccountNow(userInitiated: false)
        }
    }

    private func startPeriodicSyncIfNeeded() {
        guard let session = authSession, !session.sessionExpired else {
            stopPeriodicSync()
            return
        }
        guard periodicSyncTask == nil else { return }
        periodicSyncTask = Task { @MainActor [weak self] in
            while !Task.isCancelled {
                do {
                    try await Task.sleep(for: .seconds(60))
                } catch {
                    break
                }
                guard !Task.isCancelled, let self else { break }
                guard let current = self.authSession, !current.sessionExpired else {
                    self.stopPeriodicSync()
                    break
                }
                self.triggerAutoSyncIfNeeded(minInterval: 55)
            }
        }
    }

    private func stopPeriodicSync() {
        periodicSyncTask?.cancel()
        periodicSyncTask = nil
    }

    private func refreshNodesFromUI() {
        guard authSession != nil else {
            measureNodes(true)
            return
        }
        Task { @MainActor [weak self] in
            guard let self else { return }
            _ = try? await self.syncAccountNow(userInitiated: true)
            self.measureNodes(true)
        }
    }

    private func refreshAccountFromPopover() {
        guard authSession != nil else { return }
        Task { @MainActor [weak self] in
            guard let self else { return }
            _ = try? await self.syncAccountNow(userInitiated: true)
        }
    }

    private static let cloudConfigReconnectNotice = "当前节点云端配置已更新，正在无缝重连…"

    private static func revocationReason(for error: YGAuthError, disconnected: Bool) -> String {
        switch error {
        case .accountDisabled:
            return disconnected
                ? "账号已被管理员停用，已自动断开并清理云端节点，请联系管理员。"
                : "账号已被管理员停用，已清理云端节点，请联系管理员。"
        case .accountExpired:
            return disconnected
                ? "账号已过期，已自动断开并清理云端节点，请续期后重新登录。"
                : "账号已过期，已清理云端节点，请续期后重新登录。"
        case .sessionExpired:
            return disconnected
                ? "登录会话已失效或当前设备已被吊销，已自动断开，请重新登录。"
                : "登录会话已失效或当前设备已被吊销，已清理云端节点，请重新登录。"
        default:
            return error.localizedDescription
        }
    }

    private func syncAccountNow(userInitiated: Bool = true) async throws -> YGCloudSyncSummary {
        if let existing = activeSyncTask {
            return try await existing.value
        }
        guard let currentSession = authSession else {
            throw YGAuthError.sessionExpired
        }
        isSyncingAccount = true
        accountErrorMessage = nil
        render()

        let task = Task<YGCloudSyncSummary, Error> { @MainActor [weak self] in
            guard let self else { throw YGAuthError.sessionExpired }
            defer {
                self.isSyncingAccount = false
                self.activeSyncTask = nil
                self.render()
            }

            do {
                let (updatedSession, syncResponse) = try await self.authClient.sync(session: currentSession)
                self.authSession = updatedSession
                self.lastAutoSyncAt = Date()

                let previousNodes = self.catalog.nodes
                let previousSelectedID = self.catalog.selectedID
                let previousProfiles = Dictionary(uniqueKeysWithValues: self.catalog.nodes.map { ($0.id, $0.profile) })
                var updatedCatalog = self.catalog
                let summary = updatedCatalog.reconcileCloudNodes(
                    syncResponse.nodes,
                    keepCurrentSelection: self.tunnelActive || self.retryTask != nil
                )

                try self.store.save(updatedCatalog)
                self.catalog = updatedCatalog

                let currentIDs = Set(updatedCatalog.nodes.map(\.id))
                let affectedIDs = updatedCatalog.nodes.compactMap { node -> String? in
                    previousProfiles[node.id] != node.profile ? node.id : nil
                }
                for id in affectedIDs {
                    self.lineReadings[id] = nil
                }
                for staleID in self.lineReadings.keys where !currentIDs.contains(staleID) {
                    self.lineReadings[staleID] = nil
                }

                let activeConnection = self.tunnelActive || self.retryTask != nil
                if summary.activeNodeRevoked && activeConnection {
                    self.disconnectForCloudRevocation(reason: "当前节点已被管理员停用或收回，已自动断开。")
                } else if summary.activeNodeInMaintenance && activeConnection {
                    self.disconnectForCloudRevocation(reason: "当前节点已进入维护状态，已自动断开。")
                } else if !summary.activeNodeRevoked
                    && !summary.activeNodeInMaintenance
                    && activeConnection
                    && affectedIDs.contains(previousSelectedID) {
                    let canHotReconnect = self.catalog.selectedID == previousSelectedID
                        && self.switchingID == nil
                        && !self.applyingSettings
                        && self.message == nil
                        && (self.localTunnel == nil || self.wantsConnection)
                    if canHotReconnect {
                        self.reconnectActiveConnection(notice: Self.cloudConfigReconnectNotice)
                    } else {
                        self.nodeNotice = "当前节点的云端配置已更新，重新连接后生效。"
                    }
                } else if userInitiated {
                    if summary.totalCloudNodes == 0 {
                        self.nodeNotice = "已同步（v\(syncResponse.syncVersion)）：管理员暂未分配可用节点"
                    } else {
                        let maintenanceText = summary.maintenanceCount > 0 ? "，\(summary.maintenanceCount) 个维护中" : ""
                        self.nodeNotice = "已同步云端节点（v\(syncResponse.syncVersion) · \(summary.onlineCount) 个可用\(maintenanceText)）"
                    }
                }

                self.accountErrorMessage = nil
                self.startPeriodicSyncIfNeeded()
                self.render()
                let nodesChanged = updatedCatalog.nodes != previousNodes
                    || !affectedIDs.isEmpty
                    || summary.addedCount > 0
                    || summary.updatedCount > 0
                    || summary.removedCount > 0
                if nodesChanged {
                    self.measureNodes(false)
                }
                return summary
            } catch {
                self.lastAutoSyncAt = Date()
                if let reloaded = self.authClient.loadSession() {
                    self.authSession = reloaded
                }
                if let authError = error as? YGAuthError, authError.isTerminalRevocation {
                    self.stopPeriodicSync()
                    if var session = self.authSession, !session.sessionExpired {
                        session.sessionExpired = true
                        self.authSession = session
                        try? self.authClient.saveSession(session)
                    }
                    let pendingCloudRemoved = self.pendingNodeID.flatMap { id in
                        self.catalog.nodes.first(where: { $0.id == id })?.isCloudManaged == true
                    } ?? false
                    var updatedCatalog = self.catalog
                    let activeCloudRemoved = updatedCatalog.clearCloudNodes()
                    if updatedCatalog.nodes != self.catalog.nodes || updatedCatalog.selectedID != self.catalog.selectedID {
                        try? self.store.save(updatedCatalog)
                        self.catalog = updatedCatalog
                        let remainingIDs = Set(updatedCatalog.nodes.map(\.id))
                        for staleID in self.lineReadings.keys where !remainingIDs.contains(staleID) {
                            self.lineReadings[staleID] = nil
                        }
                        if let fb = self.fallbackNodeID, !remainingIDs.contains(fb) {
                            self.fallbackNodeID = nil
                        }
                    }
                    self.accountErrorMessage = error.localizedDescription
                    let activeConnection = self.tunnelActive || self.retryTask != nil
                    if (activeCloudRemoved || pendingCloudRemoved) && activeConnection {
                        self.disconnectForCloudRevocation(reason: Self.revocationReason(for: authError, disconnected: true))
                    } else {
                        self.nodeNotice = Self.revocationReason(for: authError, disconnected: false)
                    }
                    self.render()
                    throw error
                }
                if self.authSession?.sessionExpired == true {
                    self.stopPeriodicSync()
                }
                self.accountErrorMessage = error.localizedDescription
                if userInitiated {
                    self.nodeNotice = "云端刷新失败：\(error.localizedDescription)"
                }
                self.render()
                throw error
            }
        }
        activeSyncTask = task
        return try await task.value
    }

    private func silentSyncOnLaunch() async {
        lastAutoSyncAt = Date()
        do {
            _ = try await syncAccountNow(userInitiated: false)
        } catch {
            // Silent on launch: never interrupt user or discard local cached nodes.
        }
    }

    private func revokeAccountDevice(_ deviceID: String) async throws {
        guard let currentSession = authSession else {
            throw YGAuthError.sessionExpired
        }
        do {
            let updatedSession = try await authClient.revokeDevice(id: deviceID, session: currentSession)
            authSession = updatedSession
            accountErrorMessage = nil
            render()
        } catch {
            if let reloaded = authClient.loadSession() {
                authSession = reloaded
            }
            accountErrorMessage = error.localizedDescription
            render()
            throw error
        }
    }

    private func signOutAccount() async {
        stopPeriodicSync()
        activeSyncTask?.cancel()
        activeSyncTask = nil
        lastAutoSyncAt = nil
        if let session = authSession {
            await authClient.logout(session: session)
        }
        authSession = nil
        accountErrorMessage = nil

        var updatedCatalog = catalog
        let activeCloudRemoved = updatedCatalog.clearCloudNodes()
        if activeCloudRemoved && (tunnelActive || retryTask != nil) {
            disconnectActiveTunnel(notice: "已退出账号并断开云端节点连接。")
        }
        try? store.save(updatedCatalog)
        catalog = updatedCatalog
        render()
    }

    private func disconnectForCloudRevocation(reason: String) {
        disconnectActiveTunnel(notice: reason)
    }

    private func disconnectActiveTunnel(notice: String?) {
        pendingNodeID = nil
        fallbackNodeID = nil
        restartRequested = false
        wantsConnection = false
        if let retryTask {
            retryTask.cancel()
            self.retryTask = nil
            lastProblem = nil
        }
        if let tunnel = localTunnel {
            if proxyApplied || systemProxy.ownsSettings {
                if proxyAppliedViaHelper || tunHelperReady {
                    YGTunHelper.clearSystemProxySync(timeout: 2.0)
                    proxyAppliedViaHelper = false
                    proxyApplied = false
                    appliedSystemProxyPorts = nil
                } else {
                    try? systemProxy.disable()
                    proxyApplied = false
                    appliedSystemProxyPorts = nil
                }
            }
            message = "正在断开…"
            nodeNotice = notice
            render()
            tunnel.stop(.disconnectButton)
            return
        }
        if tunnelActive {
            waitingForStart = false
            lastStatus = .disconnecting
            manager?.connection.stopVPNTunnel()
        }
        nodeNotice = notice
        render()
    }

    private func syncClashRules() async throws {
        let meta = try await YGRuleEngine.syncFromLocalClash()
        clashSnapshotMeta = meta
        refreshPreviewSnapshotCache()
        render()
        if let tunnel = localTunnel, panelModel.settings.mode == "rule", panelModel.settings.ruleSource == .clashSnapshot {
            try await tunnel.apply(panelModel.settings)
            render()
        }
    }

    private func updateGeoData() async throws -> YGGeoDataUpdateResult {
        guard localTunnel != nil,
              let proxyPort = latest.mixedPort ?? latest.httpPort ?? panelModel.settings.effectiveHTTPPort else {
            throw YGTunnelError("请先连接 YG VPN 后再更新离线分流库。")
        }
        let result = try await YGRuleEngine.updateGeoDataOnDemand(proxyPort: proxyPort)
        if let tunnel = localTunnel {
            await tunnel.reloadGeoDataIfNeeded()
        }
        render()
        return result
    }

    private func ensureHelperInstalled(allowPrompt: Bool) async throws -> Bool {
        if await YGTunHelper.isHelperReachable() {
            tunHelperReady = true
            helperInstallDeclined = false
            return true
        }
        tunHelperReady = false
        guard allowPrompt, !helperInstallDeclined else { return false }
        if let existing = helperInstallTask {
            try await existing.value
            return tunHelperReady
        }
        let task = Task { @MainActor in
            try await YGTunHelper.installHelper()
            let reachable = await YGTunHelper.isHelperReachable()
            self.tunHelperReady = reachable
            self.helperInstallDeclined = false
            self.render()
        }
        helperInstallTask = task
        defer { helperInstallTask = nil }
        do {
            try await task.value
            return tunHelperReady
        } catch YGTunHelperError.authorizationCancelled {
            helperInstallDeclined = true
            throw YGTunHelperError.authorizationCancelled
        }
    }

    private func enableSystemProxy(socks: Int, http: Int, userInitiated: Bool = false) async throws {
        if userInitiated { helperInstallDeclined = false }
        if enablingSystemProxy {
            if let existing = helperInstallTask {
                try? await existing.value
            }
            return
        }
        enablingSystemProxy = true
        defer { enablingSystemProxy = false }

        do {
            if try await ensureHelperInstalled(allowPrompt: true) {
                try await YGTunHelper.setSystemProxy(httpPort: http, socksPort: socks)
                proxyApplied = true
                proxyAppliedViaHelper = true
                appliedSystemProxyPorts = (socks, http)
                return
            }
        } catch YGTunHelperError.authorizationCancelled {
            if systemProxy.isAlreadyApplied(socksPort: socks, httpPort: http) {
                proxyApplied = true
                proxyAppliedViaHelper = false
                appliedSystemProxyPorts = (socks, http)
                return
            }
            throw YGTunHelperError.authorizationCancelled
        } catch {
            YGTunHelper.log.error("one-time helper install failed, falling back to SCPreferences: \(error.localizedDescription, privacy: .public)")
            if !userInitiated && systemProxy.isAlreadyApplied(socksPort: socks, httpPort: http) {
                proxyApplied = true
                proxyAppliedViaHelper = false
                appliedSystemProxyPorts = (socks, http)
                return
            }
        }

        try systemProxy.enable(socksPort: socks, httpPort: http)
        proxyApplied = true
        proxyAppliedViaHelper = false
        appliedSystemProxyPorts = (socks, http)
    }

    private func disableSystemProxy() async throws {
        let canUseHelper: Bool
        if proxyAppliedViaHelper {
            canUseHelper = true
        } else if tunHelperReady {
            canUseHelper = await YGTunHelper.isHelperReachable()
        } else {
            canUseHelper = false
        }
        if canUseHelper {
            try await YGTunHelper.clearSystemProxy()
            proxyAppliedViaHelper = false
            proxyApplied = false
            appliedSystemProxyPorts = nil
            return
        }
        if systemProxy.ownsSettings {
            try systemProxy.disable()
        }
        proxyApplied = false
        appliedSystemProxyPorts = nil
    }

    private func installTunHelper() async throws {
        helperInstallDeclined = false
        _ = try await ensureHelperInstalled(allowPrompt: true)
    }

    private func quickToggleSystemProxy() {
        guard !applyingSettings, switchingID == nil else { return }
        helperInstallDeclined = false
        var updated = panelModel.settings
        updated.systemProxyEnabled.toggle()
        if updated.systemProxyEnabled && !updated.proxyEnabled {
            updated.proxyEnabled = true
            if updated.effectiveHTTPPort == nil || updated.effectiveSOCKSPort == nil {
                updated.mixedPort = updated.mixedPort ?? 7890
            }
        }
        Task {
            do { try await applySettings(updated) }
            catch { showError("切换系统代理失败", error) }
        }
    }

    private func quickToggleTun() {
        guard !applyingSettings, switchingID == nil else { return }
        var updated = panelModel.settings
        updated.tunEnabled.toggle()
        Task {
            do {
                if updated.tunEnabled && !tunHelperReady {
                    let reachable = await YGTunHelper.isHelperReachable()
                    tunHelperReady = reachable
                    if !reachable {
                        guard confirmTunHelperInstall() else { return }
                        try await installTunHelper()
                    }
                }
                try await applySettings(updated)
            } catch {
                showError("切换 TUN 模式失败", error)
            }
        }
    }

    private func confirmTunHelperInstall() -> Bool {
        bringForward()
        let alert = NSAlert()
        alert.alertStyle = .informational
        alert.messageText = "首次开启 TUN 模式需安装后台服务"
        alert.informativeText = "安装时仅需输入一次管理员密码，之后开启或关闭 TUN 模式与切换节点均免输密码。后台服务仅允许运行 YG VPN 内置核心。"
        alert.addButton(withTitle: "授权安装")
        alert.addButton(withTitle: "取消")
        return alert.runModal() == .alertFirstButtonReturn
    }

    private func applySettings(_ settings: YGSettings) async throws {
        guard switchingID == nil, !applyingSettings else { throw YGTunnelError("请等节点切换完成后再应用设置。") }
        applyingSettings = true
        render()
        defer { applyingSettings = false; render() }
        let previous = panelModel.settings
        if settings.systemProxyEnabled && !settings.proxyEnabled {
            throw YGTunnelError("开启系统代理前请先开启本地代理。")
        }
        if settings.systemProxyEnabled && (settings.effectiveSOCKSPort == nil || settings.effectiveHTTPPort == nil) {
            throw YGTunnelError("开启系统代理需要配置混合端口，或同时配置 SOCKS5 与 HTTP 端口。")
        }
        if settings.tunEnabled && !tunHelperReady {
            let reachable = await YGTunHelper.isHelperReachable()
            tunHelperReady = reachable
            if !reachable && localTunnel != nil {
                throw YGTunHelperError.helperNotInstalled
            }
        }
        if let tunnel = localTunnel { try await tunnel.apply(settings) }
        do {
            if localTunnel != nil {
                if settings.systemProxyEnabled,
                   let socks = settings.effectiveSOCKSPort,
                   let http = settings.effectiveHTTPPort {
                    let portsChanged = appliedSystemProxyPorts?.socks != socks || appliedSystemProxyPorts?.http != http
                    if !proxyApplied || portsChanged {
                        try await enableSystemProxy(socks: socks, http: http, userInitiated: true)
                    }
                } else if !settings.systemProxyEnabled && (proxyApplied || systemProxy.ownsSettings) {
                    try await disableSystemProxy()
                }
            }
        } catch {
            if let tunnel = localTunnel { try? await tunnel.apply(previous) }
            throw error
        }
        UserDefaults.standard.set(try JSONEncoder().encode(settings), forKey: "ygRoutingSettings")
        panelModel.settings = settings
        refreshPreviewSnapshotCache()
        render()
    }

    private func refreshStatus() {
        guard let connection = manager?.connection else { return }
        let failedToStart = (waitingForStart || lastStatus == .connecting || lastStatus == .reasserting)
            && connection.status == .disconnected
        lastStatus = connection.status
        if connection.status != .invalid { waitingForStart = false }
        if status == .disconnected, let id = pendingNodeID, localTunnel == nil {
            pendingNodeID = nil
            selectStoredNode(id)
            startSystemTunnel()
            return
        }
        render()
        if failedToStart {
            Task {
                do {
                    try await connection.fetchLastDisconnectError()
                } catch {
                    if manager?.connection === connection, connection.status == .disconnected {
                        showError("连接失败", error)
                    }
                }
            }
        }
    }

    private static func isYAMLFile(_ url: URL) -> Bool {
        let ext = url.pathExtension.lowercased()
        return ext == "yaml" || ext == "yml"
    }

    private static func allowedYAMLTypes() -> [UTType] {
        var types: [UTType] = []
        if let yamlType = UTType(filenameExtension: "yaml") {
            types.append(yamlType)
        }
        if let ymlType = UTType(filenameExtension: "yml"), !types.contains(ymlType) {
            types.append(ymlType)
        }
        return types.isEmpty ? [.plainText] : types
    }

    private static func allowedConfigTypes(includeYAML: Bool) -> [UTType] {
        var allowedTypes: [UTType] = [UTType(filenameExtension: "conf") ?? .plainText]
        if let ygnodeType = UTType(filenameExtension: "ygnode") {
            allowedTypes.append(ygnodeType)
        }
        allowedTypes.append(.json)
        if includeYAML {
            for yamlType in allowedYAMLTypes() where !allowedTypes.contains(yamlType) {
                allowedTypes.append(yamlType)
            }
        }
        return allowedTypes
    }

    private func importConfiguration(_ id: String) {
        guard canManageNodes, let node = catalog.nodes.first(where: { $0.id == id }) else { return }
        let panel = NSOpenPanel()
        panel.title = "为 \(option(node).displayName) 导入配置"
        if node.profile != nil {
            panel.message = replacementMessage(for: id)
            panel.prompt = "替换配置"
        }
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.allowedContentTypes = Self.allowedConfigTypes(includeYAML: true)
        var shouldReopenPanel = menuPanel.isVisible
        menuPanel.dismiss()
        bringForward()
        defer { if shouldReopenPanel { showPanel() } }
        guard panel.runModal() == .OK, let url = panel.url else { return }
        if Self.isYAMLFile(url) {
            shouldReopenPanel = false
            Task { @MainActor [weak self] in
                await self?.importYAMLFile(url, targetNodeID: id)
            }
            return
        }
        do { try installProfile(from: url, for: id) }
        catch { showError("导入配置失败", error) }
    }

    private func importYAMLConfiguration() {
        guard canManageNodes else { return }
        let panel = NSOpenPanel()
        panel.title = "导入配置文件"
        panel.message = "支持 Clash / Mihomo YAML（可批量导入节点与可选分流规则）、.conf 或 .ygnode 节点包。"
        panel.prompt = "导入"
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.allowedContentTypes = Self.allowedConfigTypes(includeYAML: true)
        menuPanel.dismiss()
        bringForward()
        guard panel.runModal() == .OK, let url = panel.url else { return }
        if Self.isYAMLFile(url) {
            Task { @MainActor [weak self] in
                await self?.importYAMLFile(url, targetNodeID: nil)
            }
            return
        }
        importSingleConfigFile(from: url, revealMenuPanel: false)
    }

    private func importYAMLRulesOnly() async throws {
        guard canManageNodes else { throw YGTunnelError("节点或设置正在更新，请稍后再试。") }
        let panel = NSOpenPanel()
        panel.title = "从 YAML 导入分流规则"
        panel.message = "仅解析并固化其中的离线分流规则，不会修改现有节点列表。"
        panel.prompt = "导入规则"
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.allowedContentTypes = Self.allowedYAMLTypes()
        bringForward()
        guard panel.runModal() == .OK, let url = panel.url else {
            throw CancellationError()
        }
        try await importYAMLFileThrowing(url, targetNodeID: nil, rulesOnly: true)
    }

    private func importYAMLFile(
        _ url: URL,
        targetNodeID: String?,
        preferredAlias: String? = nil,
        preferredRegion: String? = nil,
        rulesOnly: Bool = false
    ) async {
        do {
            try await importYAMLFileThrowing(
                url,
                targetNodeID: targetNodeID,
                preferredAlias: preferredAlias,
                preferredRegion: preferredRegion,
                rulesOnly: rulesOnly
            )
        } catch is CancellationError {
            return
        } catch {
            showError("导入 YAML 失败", error)
        }
    }

    private func importYAMLFileThrowing(
        _ url: URL,
        targetNodeID: String?,
        preferredAlias: String? = nil,
        preferredRegion: String? = nil,
        rulesOnly: Bool = false
    ) async throws {
        guard canManageNodes else { throw YGTunnelError("节点列表正在更新，请稍后再试。") }
        message = "正在解析 YAML…"
        render()
        let result: YGYAMLImportResult
        do {
            result = try await YGYAMLImporter.parseFile(at: url)
        } catch {
            message = nil
            render()
            throw error
        }
        message = nil
        render()

        let importedRules = result.rules.flatMap { $0.entries.isEmpty ? nil : $0 }

        if rulesOnly {
            guard let rules = importedRules else {
                if let rawRules = result.rules, rawRules.skippedRuleSetCount > 0 {
                    throw YGTunnelError("未在「\(result.fileName)」中找到可离线执行的规则（已跳过 \(rawRules.skippedRuleSetCount) 条依赖远程下载的 RULE-SET 规则）。")
                }
                if let rawRules = result.rules, rawRules.skippedCount > 0 {
                    throw YGTunnelError("未在「\(result.fileName)」中找到可离线执行的规则（共跳过 \(rawRules.skippedCount) 条不兼容规则）。")
                }
                throw YGTunnelError("「\(result.fileName)」中未包含可用的分流规则。")
            }
            try await applyImportedYAMLRules(rules, fileName: result.fileName)
            return
        }

        if result.proxies.isEmpty && importedRules == nil {
            var details: [String] = []
            if result.skippedProxyCount > 0 {
                details.append("跳过 \(result.skippedProxyCount) 个不支持或字段不完整的节点")
            }
            if let skippedSets = result.rules?.skippedRuleSetCount, skippedSets > 0 {
                details.append("跳过 \(skippedSets) 条外部 RULE-SET 规则")
            }
            if let skippedRules = result.rules?.skippedCount, skippedRules > 0 {
                details.append("跳过 \(skippedRules) 条不兼容规则")
            }
            let suffix = details.isEmpty ? "" : "（\(details.joined(separator: "，"))）"
            throw YGTunnelError("未在「\(result.fileName)」中找到可用的节点或可离线分流规则\(suffix)。")
        }

        // 纯规则 YAML
        if result.proxies.isEmpty, let rules = importedRules {
            bringForward()
            let alert = NSAlert()
            alert.alertStyle = .informational
            alert.messageText = "导入「\(result.fileName)」中的分流规则？"
            let rejectPart = rules.rejectCount > 0 ? " · 拦截 \(rules.rejectCount) 条" : ""
            var lines: [String] = [
                "未识别到可用代理节点，但识别到 \(rules.entries.count) 条可离线分流规则（直连 \(rules.directCount) 条 · 代理 \(rules.proxyCount) 条\(rejectPart)）。"
            ]
            if rules.skippedRuleSetCount > 0 {
                lines.append("已跳过 \(rules.skippedRuleSetCount) 条依赖远程下载的 RULE-SET 规则。")
            }
            if result.skippedProxyCount > 0 {
                lines.append("另有 \(result.skippedProxyCount) 个节点条目因协议不支持或字段不完整已跳过。")
            }
            lines.append("导入后将保存为本机离线规则副本，并切换为「Clash 规则」模式。")
            alert.informativeText = lines.joined(separator: "\n")
            alert.addButton(withTitle: "导入规则")
            alert.addButton(withTitle: "取消")
            guard alert.runModal() == .alertFirstButtonReturn else { return }
            try await applyImportedYAMLRules(rules, fileName: result.fileName)
            nodeNotice = "已从「\(result.fileName)」导入 \(rules.entries.count) 条分流规则。"
            render()
            return
        }

        enum YAMLImportChoice {
            case batchAll
            case replaceTargetWithFirst(String)
            case createSingleWithPreference(alias: String, region: String?)
        }

        let targetNode = targetNodeID.flatMap { id in catalog.nodes.first(where: { $0.id == id }) }
        let count = result.proxies.count
        let protocolDesc = YGYAMLImporter.protocolSummary(for: result.proxies)
        let previewNames = result.proxies.prefix(5).map(\.name).joined(separator: "、")
        let previewText = count > 5 ? "\(previewNames) 等共 \(count) 个节点" : previewNames

        let trimmedAlias = preferredAlias?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let canUsePreferredAlias = targetNode == nil && count == 1 && !trimmedAlias.isEmpty
            && !catalog.nodes.contains(where: { $0.alias.caseInsensitiveCompare(trimmedAlias) == .orderedSame })

        var infoLines: [String] = [
            "识别到 \(count) 个节点（\(protocolDesc)）",
            "节点预览：\(previewText)"
        ]
        if result.skippedProxyCount > 0 {
            infoLines.append("另有 \(result.skippedProxyCount) 个节点因协议暂不支持或字段不完整已跳过。")
        }
        if let targetNode {
            let targetName = option(targetNode).displayName
            if count == 1 {
                let reconnectHint = (targetNode.id == catalog.selectedID && tunnelActive) ? "（重新连接后生效）" : ""
                infoLines.append("将替换节点「\(targetName)」的配置\(reconnectHint)。")
            } else {
                infoLines.append("可批量导入全部 \(count) 个节点（同名节点将自动更新），或仅用首个节点「\(result.proxies[0].name)」替换「\(targetName)」。")
            }
        } else if canUsePreferredAlias {
            infoLines.append("将创建节点「\(trimmedAlias)」。")
        } else if count > 1 {
            infoLines.append("批量导入时，同名节点将自动更新配置。")
        }
        if let rules = importedRules {
            let rejectPart = rules.rejectCount > 0 ? " · 拦截 \(rules.rejectCount) 条" : ""
            var ruleLine = "同时识别到 \(rules.entries.count) 条可离线分流规则（直连 \(rules.directCount) 条 · 代理 \(rules.proxyCount) 条\(rejectPart)）"
            if rules.skippedRuleSetCount > 0 {
                ruleLine += "，已跳过 \(rules.skippedRuleSetCount) 条外部 RULE-SET 规则"
            }
            ruleLine += "。"
            infoLines.append(ruleLine)
        }

        bringForward()
        let alert = NSAlert()
        alert.alertStyle = .informational
        alert.messageText = "导入「\(result.fileName)」"
        alert.informativeText = infoLines.joined(separator: "\n")

        var rulesCheckbox: NSButton?
        if let rules = importedRules {
            let checkbox = NSButton(
                checkboxWithTitle: "同时导入其中的 \(rules.entries.count) 条分流规则并切换为「Clash 规则」模式",
                target: nil,
                action: nil
            )
            checkbox.state = .on
            checkbox.frame = NSRect(x: 0, y: 0, width: 380, height: 22)
            checkbox.sizeToFit()
            checkbox.frame.size.width = max(360, checkbox.frame.width)
            checkbox.frame.size.height = max(22, checkbox.frame.height)
            alert.accessoryView = checkbox
            rulesCheckbox = checkbox
        }

        let isMultiWithTarget = targetNode != nil && count > 1
        if isMultiWithTarget {
            alert.addButton(withTitle: "批量导入全部 \(count) 个节点")
            alert.addButton(withTitle: "仅用首个替换当前节点")
            alert.addButton(withTitle: "取消")
        } else {
            alert.addButton(withTitle: "导入")
            alert.addButton(withTitle: "取消")
        }

        let response = alert.runModal()
        let choice: YAMLImportChoice
        if isMultiWithTarget {
            switch response {
            case .alertFirstButtonReturn:
                choice = .batchAll
            case .alertSecondButtonReturn:
                guard let targetNode else { return }
                choice = .replaceTargetWithFirst(targetNode.id)
            default:
                return
            }
        } else {
            guard response == .alertFirstButtonReturn else { return }
            if let targetNode {
                choice = .replaceTargetWithFirst(targetNode.id)
            } else if canUsePreferredAlias {
                choice = .createSingleWithPreference(alias: trimmedAlias, region: preferredRegion)
            } else {
                choice = .batchAll
            }
        }

        guard canManageNodes else { throw YGTunnelError("节点列表状态已变更，请重试。") }
        let shouldImportRules = (rulesCheckbox?.state == .on) && importedRules != nil

        let inputs = result.proxies.map { proxy in
            YGYAMLNodeInput(
                name: proxy.name,
                protocolType: proxy.type,
                server: proxy.server,
                port: proxy.port,
                proxyYAML: proxy.proxyYAML
            )
        }

        var updated = catalog
        let previousProfiles = Dictionary(uniqueKeysWithValues: catalog.nodes.map { ($0.id, $0.profile) })
        let changedID: String?
        var noticeSummary: String

        switch choice {
        case .replaceTargetWithFirst(let targetID):
            guard let first = inputs.first else { return }
            try updated.saveYAMLNode(first, for: targetID)
            changedID = targetID
            let displayName = updated.nodes.first(where: { $0.id == targetID }).map(option)?.displayName ?? first.name
            noticeSummary = "已更新节点「\(displayName)」配置"

        case .createSingleWithPreference(let alias, let region):
            guard let first = inputs.first else { return }
            let protoDisplay = YGYAMLImporter.protocolDisplayName(first.protocolType)
            let serverLabel = first.server.isEmpty ? protoDisplay : "\(protoDisplay) · \(first.server):\(first.port)"
            let newID = try updated.saveNode(VPNNodeDraft(
                id: nil,
                alias: alias,
                serverLabel: serverLabel,
                profileURL: nil,
                regionCode: region
            ))
            try updated.saveYAMLNode(first, for: newID)
            changedID = newID
            noticeSummary = "已导入节点「\(alias)」"

        case .batchAll:
            let batch = try updated.importYAMLNodes(inputs, replaceMatchingNames: true)
            changedID = batch.firstImportedNodeID
            var parts: [String] = []
            if batch.addedCount > 0 { parts.append("新增 \(batch.addedCount) 个节点") }
            if batch.updatedCount > 0 { parts.append("更新 \(batch.updatedCount) 个节点") }
            noticeSummary = parts.isEmpty ? "已导入 \(inputs.count) 个节点" : "已" + parts.joined(separator: "、")
        }

        let affectedIDs = updated.nodes.compactMap { node -> String? in
            previousProfiles[node.id] != node.profile ? node.id : nil
        }
        for id in affectedIDs {
            lineReadings[id] = nil
        }
        try applyCatalog(updated, changedProfile: changedID)
        if changedID == nil {
            measureNodes(false)
        }

        var rulesApplyError: Error?
        if shouldImportRules, let rules = importedRules {
            do {
                try await applyImportedYAMLRules(rules, fileName: result.fileName)
                noticeSummary += "，并已导入 \(rules.entries.count) 条分流规则"
            } catch {
                rulesApplyError = error
            }
        }

        if tunnelActive && affectedIDs.contains(catalog.selectedID) {
            noticeSummary += "（当前节点重连后生效）"
        }
        nodeNotice = noticeSummary
        render()

        if let rulesApplyError {
            showError("节点已导入，但分流规则同步失败", rulesApplyError)
        }
    }

    private func applyImportedYAMLRules(_ rules: YGYAMLImportedRules, fileName: String) async throws {
        let meta = try YGRuleEngine.saveImportedClashRules(
            entries: rules.entries,
            sourceName: "yaml:\(fileName)",
            skippedRuleSetCount: rules.skippedRuleSetCount
        )
        clashSnapshotMeta = meta
        var nextSettings = panelModel.settings
        nextSettings.ruleSource = .clashSnapshot
        UserDefaults.standard.set(try JSONEncoder().encode(nextSettings), forKey: "ygRoutingSettings")
        panelModel.settings = nextSettings
        refreshPreviewSnapshotCache()
        render()
        if let tunnel = localTunnel, nextSettings.mode == "rule" {
            try await tunnel.apply(nextSettings)
            render()
        }
    }

    private func deleteConfiguration(_ id: String) {
        guard canManageNodes, switchingID == nil,
              let node = catalog.nodes.first(where: { $0.id == id }) else { return }
        let configured = node.profile != nil
        let name = option(node).displayName
        let disconnect = id == catalog.selectedID && (tunnelActive || retryTask != nil)
        let reopen = menuPanel.isVisible
        menuPanel.dismiss()
        defer { if reopen { showPanel() } }
        bringForward()
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = configured ? "删除「\(name)」的配置？" : "移除节点「\(name)」？"
        if configured {
            alert.informativeText = (disconnect ? "当前连接会断开。" : "") + "再次使用时需要重新导入配置。"
            alert.showsSuppressionButton = true
            alert.suppressionButton?.title = "同时从列表移除此节点"
            alert.suppressionButton?.state = .off
        }
        alert.addButton(withTitle: "取消")
        alert.addButton(withTitle: disconnect ? "断开并删除" : (configured ? "删除配置" : "移除节点")).hasDestructiveAction = true
        guard alert.runModal() == .alertSecondButtonReturn, canManageNodes, switchingID == nil,
              let current = catalog.nodes.first(where: { $0.id == id }),
              current.profile == node.profile else { return }
        let stillActive = id == catalog.selectedID && (tunnelActive || retryTask != nil)
        guard !stillActive || (disconnect && panelModel.state.canToggle) else { return }
        do {
            var updated = catalog
            try updated.deleteProfile(for: id, removeNode: !configured || alert.suppressionButton?.state == .on)
            if stillActive && systemProxy.ownsSettings {
                try systemProxy.disable()
                proxyApplied = false
            }
            try store.save(updated)
            if stillActive { toggleConnection() }
            catalog = updated
            lineReadings[id] = nil
            nodeNotice = nil
            render()
        } catch {
            showError("删除失败", error)
        }
    }

    private func replacementMessage(for id: String) -> String {
        if id == catalog.selectedID && tunnelActive {
            return "新配置会替换已保存的配置，在下次连接时使用。"
        }
        return "新配置会替换这个节点已保存的配置。"
    }

    private func installProfile(from url: URL, for id: String) throws {
        let input = try VPNProfile.readNodeInput(from: url)
        var updated = catalog
        if let package = input.package {
            try updated.importPackage(package, profile: input.profile, for: id)
        } else {
            try updated.saveProfile(input.profile, for: id)
        }
        try applyCatalog(updated, changedProfile: id)
    }

    private func exportNodePackage(_ id: String) {
        guard canManageNodes, let node = catalog.nodes.first(where: { $0.id == id }), let profile = node.profile else { return }
        let displayName = option(node).displayName
        let fm = FileManager.default
        let appSupport = fm.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? fm.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support", isDirectory: true)

        var fallbackExtra: String?
        if profile.extraProxiesYAML == nil {
            let extraFile = appSupport.appendingPathComponent("YG VPN/Nodes/\(id)/proxies.yaml", isDirectory: false)
            if fm.fileExists(atPath: extraFile.path) {
                let mode = ((try? fm.attributesOfItem(atPath: extraFile.path)[.posixPermissions]) as? NSNumber)?.intValue ?? 0o777
                guard mode & 0o077 == 0 else {
                    showError("导出节点包失败", YGTunnelError("节点附加协议文件权限过宽，请先设为仅本人可读写（0600）。"))
                    return
                }
                fallbackExtra = try? String(contentsOf: extraFile, encoding: .utf8)
            }
        }

        // Only attach a local relay when it strictly matches this node's WireGuard endpoint and server public key,
        // and omit machine-local absolute key paths so exported packages stay portable across Macs.
        var fallbackRelay: YGNodeRelayConfig?
        if profile.relay == nil, let peer = try? profile.parsed().peers.first, let endpoint = peer.endpoint?.stringRepresentation {
            var relayCandidates = [appSupport.appendingPathComponent("YG VPN/Relay/\(id)/relay.json", isDirectory: false)]
            if id == "tokyo3-001" {
                relayCandidates.append(appSupport.appendingPathComponent("YG VPN/Relay/Japan01/relay.json", isDirectory: false))
            }
            struct MatchingRelayFile: Decodable {
                let endpoint: String
                let serverPublicKey: String
                let host: String
                let user: String
                let port: Int?
            }
            for candidate in relayCandidates where fm.fileExists(atPath: candidate.path) {
                if let data = try? Data(contentsOf: candidate),
                   let decoded = try? JSONDecoder().decode(MatchingRelayFile.self, from: data),
                   decoded.endpoint == endpoint,
                   decoded.serverPublicKey == peer.publicKey.base64Key {
                    fallbackRelay = YGNodeRelayConfig(host: decoded.host, user: decoded.user, port: decoded.port)
                    break
                }
            }
        }

        let panel = NSSavePanel()
        panel.title = "导出「\(displayName)」节点包"
        panel.message = "导出的 .ygnode 文件包含该节点密钥与协议配置，仅限本人设备间导入，请勿分享给他人。"
        panel.nameFieldStringValue = "\(displayName).ygnode"
        panel.canCreateDirectories = true
        if let ygnodeType = UTType(filenameExtension: "ygnode") {
            panel.allowedContentTypes = [ygnodeType]
        }
        let reopenPanel = menuPanel.isVisible
        menuPanel.dismiss()
        bringForward()
        defer { if reopenPanel { showPanel() } }
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            let data = try catalog.exportNodePackage(for: id, fallbackExtraProxiesYAML: fallbackExtra, fallbackRelay: fallbackRelay)
            let tempURL = url.deletingLastPathComponent().appendingPathComponent(".\(url.lastPathComponent).\(UUID().uuidString).tmp")
            guard fm.createFile(atPath: tempURL.path, contents: nil, attributes: [.posixPermissions: 0o600]) else {
                throw YGTunnelError("无法创建临时导出文件。")
            }
            defer { try? fm.removeItem(at: tempURL) }
            let handle = try FileHandle(forWritingTo: tempURL)
            try handle.write(contentsOf: data)
            try handle.close()
            _ = Darwin.chmod(tempURL.path, mode_t(0o600))
            guard Darwin.rename(tempURL.path, url.path) == 0 else {
                throw YGTunnelError("写入节点包失败（\(String(cString: Darwin.strerror(errno)))）。")
            }
        } catch {
            showError("导出节点包失败", error)
        }
    }

    private func openConfiguration(_ url: URL) {
        let ext = url.pathExtension.lowercased()
        guard canManageNodes, url.isFileURL,
              ext == "conf" || ext == "ygnode" || ext == "yaml" || ext == "yml" else { return }
        if ext == "yaml" || ext == "yml" {
            Task { @MainActor [weak self] in
                await self?.importYAMLFile(url, targetNodeID: nil)
            }
            return
        }
        importSingleConfigFile(from: url, revealMenuPanel: true)
    }

    private func importSingleConfigFile(from url: URL, revealMenuPanel: Bool) {
        let ext = url.pathExtension.lowercased()
        let fileName = url.deletingPathExtension().lastPathComponent
        let parsedPackage: YGNodePackage? = (ext == "ygnode" || ext == "json") ? (try? VPNProfile.readNodeInput(from: url).package) : nil
        let preferredName = parsedPackage?.name?.trimmingCharacters(in: .whitespacesAndNewlines)
        let name = (preferredName?.isEmpty == false ? preferredName! : fileName)

        let match: VPNNode? = {
            if let pkgID = parsedPackage?.nodeID?.trimmingCharacters(in: .whitespacesAndNewlines), !pkgID.isEmpty,
               let byID = catalog.nodes.first(where: { $0.id == pkgID }) {
                return byID
            }
            return catalog.nodes.first {
                $0.alias.caseInsensitiveCompare(name) == .orderedSame || $0.serverLabel.caseInsensitiveCompare(name) == .orderedSame
            }
        }()

        // For .ygnode packages with no matching existing node (or empty catalog), create a new node rather than overwriting the active node.
        if catalog.nodes.isEmpty || ((ext == "ygnode" || ext == "json") && match == nil) {
            do {
                let alias = YGDisplay.safeText(name, fallback: "新节点")
                let region = parsedPackage?.regionCode
                try saveNode(VPNNodeDraft(alias: alias, serverLabel: name, profileURL: url, regionCode: region))
                if revealMenuPanel { showPanel() }
            } catch { showError("导入配置失败", error) }
            return
        }
        guard let node = match ?? catalog.selected else { return }
        if node.profile != nil {
            let alert = NSAlert()
            alert.messageText = "替换 \(option(node).displayName) 的配置？"
            alert.informativeText = replacementMessage(for: node.id)
            alert.addButton(withTitle: "替换配置")
            alert.addButton(withTitle: "取消")
            bringForward()
            guard alert.runModal() == .alertFirstButtonReturn else { return }
        }
        do {
            try installProfile(from: url, for: node.id)
            if !tunnelActive && retryTask == nil { selectStoredNode(node.id) }
            if revealMenuPanel { showPanel() }
        } catch { showError("导入配置失败", error) }
    }

    private func selectStoredNode(_ id: String) {
        guard catalog.nodes.contains(where: { $0.id == id }) else { return }
        try? catalog.select(id)
        if fallbackNodeID == nil { store.rememberSelection(id) }
        render()
    }

    private func selectNode(_ id: String) {
        guard canManageNodes, let node = catalog.nodes.first(where: { $0.id == id }) else { return }
        if node.isMaintenance {
            let name = option(node).displayName
            nodeNotice = "「\(name)」正在维护中，暂不可连接。"
            render()
            return
        }
        guard node.profile != nil else { return }
        guard id != (pendingNodeID ?? catalog.selectedID) || (!tunnelActive && retryTask == nil) else { return }
        nodeNotice = nil
        if localTunnel == nil && tunnelActive {
            pendingNodeID = id
            manager?.connection.stopVPNTunnel()
            render()
            return
        }
        if localTunnel != nil || retryTask != nil {
            if fallbackNodeID == nil { fallbackNodeID = catalog.selectedID }
            retryTask?.cancel()
            retryTask = nil
            restartRequested = false
            wantsConnection = true
            pendingNodeID = id
            if let tunnel = localTunnel {
                render()
                tunnel.stop(.nodeSwitch)
            } else {
                continueSwitch()
            }
        } else {
            selectStoredNode(id)
            toggleConnection()
        }
    }

    private func continueSwitch() {
        guard let id = pendingNodeID ?? fallbackNodeID,
              let profile = catalog.nodes.first(where: { $0.id == id })?.profile else { return }
        if pendingNodeID == nil {
            let failed = catalog.selected.map(option)?.displayName ?? "目标节点"
            nodeNotice = "\(failed) 连接失败，已选回原节点。"
        }
        pendingNodeID = nil
        if id == fallbackNodeID { fallbackNodeID = nil }
        retryCount = 0
        confirmedThisSession = false
        selectStoredNode(id)
        startLocal(profile)
    }

    private func saveNode(_ draft: VPNNodeDraft) throws {
        guard canManageNodes else { throw YGTunnelError("节点列表正在更新，请稍后再试。") }
        if let url = draft.profileURL, Self.isYAMLFile(url) {
            var targetID = draft.id
            if targetID != nil {
                var updated = catalog
                targetID = try updated.saveNode(draft)
                try applyCatalog(updated, changedProfile: nil)
            }
            let resolvedTargetID = targetID
            Task { @MainActor [weak self] in
                await self?.importYAMLFile(
                    url,
                    targetNodeID: resolvedTargetID,
                    preferredAlias: draft.alias,
                    preferredRegion: draft.regionCode
                )
            }
            return
        }
        var updated = catalog
        let id = try updated.saveNode(draft)
        if let url = draft.profileURL {
            let input = try VPNProfile.readNodeInput(from: url)
            if let package = input.package {
                try updated.importPackage(package, profile: input.profile, for: id)
            } else {
                try updated.saveProfile(input.profile, for: id)
            }
        }
        try applyCatalog(updated, changedProfile: draft.profileURL == nil ? nil : id)
    }

    private func applyCatalog(_ updated: VPNNodeCatalog, changedProfile id: String?) throws {
        // Edits to other nodes must not make an unverified destination the next launch default.
        var saved = updated
        if let fallbackNodeID { try saved.select(fallbackNodeID) }
        try store.save(saved)
        catalog = updated
        if let id {
            lineReadings[id] = nil
            if id == catalog.selectedID && tunnelActive {
                nodeNotice = "当前节点的配置已更新，重新连接后生效。"
            }
            measureNodes(false)
        }
        render()
    }

    private func measureNodes(_ force: Bool) {
        if force, localTunnel != nil { probeNow() }
        for node in catalog.nodes where node.profile != nil && !node.isMaintenance {
            if node.id == catalog.selectedID && localTunnel != nil { continue }
            if !force, let last = lineReadings[node.id], Date().timeIntervalSince(last.date) < 60 { continue }
            if measuringNodes.insert(node.id).inserted { measurementQueue.append(node.id) }
        }
        guard !measuring, !measurementQueue.isEmpty else { return }
        measuring = true
        render()
        Task {
            while !measurementQueue.isEmpty {
                let id = measurementQueue.removeFirst()
                if let profile = catalog.nodes.first(where: { $0.id == id })?.profile {
                    let reading = await YGLineReading.measure(profile)
                    if catalog.nodes.first(where: { $0.id == id })?.profile == profile {
                        lineReadings[id] = reading
                    } else {
                        measurementQueue.append(id)
                        continue
                    }
                }
                measuringNodes.remove(id)
                render()
            }
            measuring = false
        }
    }

    private var probeLoss: Bool {
        samples.count >= 3 && samples.suffix(3).allSatisfy { $0 == nil }
    }

    private var diagnostic: String? {
        if let lastProblem { return lastProblem }
        if probeLoss { return "连续三次测速超时，正在重试。" }
        if latest.error?.contains("exit IP") == true { return "暂时无法获取出口 IP，稍后重试。" }
        if latest.error?.contains("gateway") == true { return "本次测速超时。" }
        return nil
    }

    private func updateMetrics(_ sample: YGMeasurement) {
        if sample.latencyMeasuredAt != latest.latencyMeasuredAt, sample.latencyMeasuredAt != nil {
            let ms = sample.latencyMS.flatMap { $0 >= 0 ? $0 : nil }
            samples.append(ms)
            samples = Array(samples.suffix(60))
        }
        let rx = sample.rxBytes ?? 0, tx = sample.txBytes ?? 0
        if let directRx = sample.rxRate, let directTx = sample.txRate {
            rxRate = directRx
            txRate = directTx
            measuredAt = ProcessInfo.processInfo.systemUptime
            previousRX = rx
            previousTX = tx
            return
        }
        let now = ProcessInfo.processInfo.systemUptime
        if let previous = measuredAt {
            let seconds = now - previous
            guard seconds >= 1 else { return }
            rxRate = rx >= previousRX ? Double(rx - previousRX) / seconds : 0
            txRate = tx >= previousTX ? Double(tx - previousTX) / seconds : 0
        }
        measuredAt = now
        previousRX = rx
        previousTX = tx
    }

    @objc private func probeNow() {
        guard let tunnel = localTunnel else { return }
        do { try tunnel.probe() }
        catch { lastProblem = error.localizedDescription; render() }
    }

    @objc private func handleWake() {
        localTunnel?.handleSystemWake()
        triggerAutoSyncIfNeeded(minInterval: 10)
    }

    @objc private func reconnectNow() {
        reconnectActiveConnection(notice: nil)
    }

    private func reconnectActiveConnection(notice: String?) {
        guard message == nil, switchingID == nil, !applyingSettings, let selected = catalog.selected else { return }
        if selected.isMaintenance {
            let name = option(selected).displayName
            nodeNotice = "「\(name)」正在维护中，暂不可连接。"
            render()
            return
        }
        guard let profile = selected.profile else { return }
        nodeNotice = notice
        retryTask?.cancel()
        retryTask = nil
        wantsConnection = true
        retryCount = 0
        if let tunnel = localTunnel {
            restartRequested = true
            message = "正在重连…"
            render()
            tunnel.stop(.reconnectButton)
        } else if tunnelActive {
            if profile.hasWireGuardConfig {
                pendingNodeID = selected.id
                manager?.connection.stopVPNTunnel()
                render()
            }
        } else {
            startLocal(profile)
        }
    }

    private func scheduleRecovery() {
        guard wantsConnection, let selected = catalog.selected, selected.profile != nil, !selected.isMaintenance else { return }
        let manual = restartRequested
        restartRequested = false
        guard manual || (reconnectEnabled && (confirmedThisSession || retryCount < 3)) else {
            wantsConnection = false
            return
        }
        let delay = manual ? 0 : min(60, 2 << min(retryCount, 5))
        retryCount += 1
        lastProblem = delay == 0 ? "正在重连…" : "\(delay) 秒后重连"
        retryTask = Task { [weak self] in
            do { try await Task.sleep(for: .seconds(delay)) } catch { return }
            guard let self, wantsConnection else { return }
            retryTask = nil
            guard manual || reconnectEnabled,
                  let current = catalog.selected,
                  !current.isMaintenance,
                  let profile = current.profile else {
                wantsConnection = false
                lastProblem = nil
                render()
                return
            }
            startLocal(profile)
        }
    }

    private func toggleConnection() {
        if !tunnelActive && retryTask == nil, let selected = catalog.selected, selected.isMaintenance {
            let name = option(selected).displayName
            nodeNotice = "「\(name)」正在维护中，暂不可连接。"
            render()
            return
        }
        guard panelModel.state.canToggle else { return }
        nodeNotice = nil
        if switchingID != nil { store.rememberSelection(catalog.selectedID) }
        pendingNodeID = nil
        fallbackNodeID = nil
        restartRequested = false
        wantsConnection = false
        if let retryTask {
            retryTask.cancel()
            self.retryTask = nil
            lastProblem = nil
            render()
            return
        }
        if let tunnel = localTunnel {
            if proxyApplied || systemProxy.ownsSettings {
                if proxyAppliedViaHelper || tunHelperReady {
                    YGTunHelper.clearSystemProxySync(timeout: 2.0)
                    proxyAppliedViaHelper = false
                    proxyApplied = false
                    appliedSystemProxyPorts = nil
                } else {
                    do {
                        try systemProxy.disable()
                        proxyApplied = false
                        appliedSystemProxyPorts = nil
                    } catch { showError("恢复系统代理失败", error); return }
                }
            }
            message = "正在断开…"
            render()
            let eventType = NSApp.currentEvent.map { String(describing: $0.type) } ?? "no-event"
            YGTunnel.log.notice("disconnect action event=\(eventType, privacy: .public)")
            tunnel.stop(.disconnectButton)
            return
        }
        if tunnelActive {
            waitingForStart = false
            lastStatus = .disconnecting
            manager?.connection.stopVPNTunnel()
            render()
            return
        }
        guard let selected = catalog.selected, !selected.isMaintenance, let profile = selected.profile else {
            if let selected = catalog.selected, selected.isMaintenance {
                let name = option(selected).displayName
                nodeNotice = "「\(name)」正在维护中，暂不可连接。"
                render()
            }
            return
        }
        wantsConnection = true
        confirmedThisSession = false
        retryCount = 0
        startLocal(profile)
    }

    private func startLocal(_ profile: VPNProfile) {
        lastProblem = nil
        let tunnel = YGMihomoEngine()
        tunnel.setUIVisible(menuPanel.isVisible || (settingsWindow?.isVisible == true))
        localTunnel = tunnel
        latest = YGMeasurement()
        samples.removeAll()
        measuredAt = nil
        rxRate = 0
        txRate = 0
        connectedSince = nil
        let selectedID = catalog.selectedID
        tunnel.onStatus = { [weak self, weak tunnel] sample in
            guard let self, let tunnel, self.localTunnel === tunnel, self.pendingNodeID == nil else { return }
            self.updateMetrics(sample)
            self.latest = sample
            if sample.hasFreshHandshake(at: Date()) && sample.exitIP?.isEmpty == false && self.connectedSince == nil {
                if self.fallbackNodeID != nil {
                    self.fallbackNodeID = nil
                    self.store.rememberSelection(selectedID)
                }
                if self.nodeNotice == Self.cloudConfigReconnectNotice
                    || self.nodeNotice?.hasPrefix("连接超时：检测到本机开启了其他代理的 TUN 模式") == true {
                    self.nodeNotice = nil
                }
                self.connectedSince = Date()
                self.confirmedThisSession = true
                self.retryCount = 0
                if self.panelModel.settings.systemProxyEnabled {
                    let mixed = sample.mixedPort.flatMap { $0 > 0 ? $0 : nil }
                    let socks = mixed ?? sample.socksPort.flatMap { $0 > 0 ? $0 : nil }
                    let http = mixed ?? sample.httpPort.flatMap { $0 > 0 ? $0 : nil }
                    if let socks, let http {
                        let needsApply = !self.proxyApplied
                            || self.appliedSystemProxyPorts?.socks != socks
                            || self.appliedSystemProxyPorts?.http != http
                        if needsApply {
                            Task { [weak self] in
                                guard let self, self.localTunnel === tunnel, self.panelModel.settings.systemProxyEnabled else { return }
                                do {
                                    try await self.enableSystemProxy(socks: socks, http: http)
                                    self.render()
                                } catch {
                                    YGMihomoEngine.log.error("enable system proxy failed: \(error.localizedDescription, privacy: .public)")
                                    self.lastProblem = "设置系统代理失败（可在代理设置中安装后台服务免密接管）：\(error.localizedDescription)"
                                    self.render()
                                }
                            }
                        }
                    }
                }
            } else if self.connectedSince != nil && self.panelModel.settings.systemProxyEnabled && !self.enablingSystemProxy && !self.helperInstallDeclined {
                let mixed = sample.mixedPort.flatMap { $0 > 0 ? $0 : nil }
                let socks = mixed ?? sample.socksPort.flatMap { $0 > 0 ? $0 : nil }
                let http = mixed ?? sample.httpPort.flatMap { $0 > 0 ? $0 : nil }
                if let socks, let http,
                   (!self.proxyApplied || self.appliedSystemProxyPorts?.socks != socks || self.appliedSystemProxyPorts?.http != http) {
                    Task { [weak self] in
                        guard let self, self.localTunnel === tunnel, self.panelModel.settings.systemProxyEnabled else { return }
                        try? await self.enableSystemProxy(socks: socks, http: http)
                        self.render()
                    }
                }
            }
            self.render()
        }
        tunnel.onStop = { [weak self, weak tunnel] problem in
            guard let self, let tunnel, self.localTunnel === tunnel else { return }
            if self.proxyAppliedViaHelper || (self.tunHelperReady && (self.proxyApplied || self.systemProxy.ownsSettings)) {
                YGTunHelper.clearSystemProxySync(timeout: 2.0)
                self.proxyAppliedViaHelper = false
            } else if self.systemProxy.ownsSettings {
                do { try self.systemProxy.disable() } catch { self.showError("恢复系统代理失败", error) }
            }
            self.proxyApplied = false
            self.appliedSystemProxyPorts = nil
            let switching = self.wantsConnection && self.switchingID != nil
            self.localTunnel = nil
            self.latest = YGMeasurement()
            self.rxRate = 0
            self.txRate = 0
            self.samples.removeAll()
            self.connectedSince = nil
            self.statusTask?.cancel()
            self.message = nil
            self.lastProblem = problem
            if switching {
                self.continueSwitch()
                return
            }
            self.scheduleRecovery()
            self.render()
        }
        let requestedAt = Date()
        statusTask = Task { [weak self, weak tunnel] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(5))
                guard !Task.isCancelled, let self, let tunnel, self.localTunnel === tunnel else { return }
                if fallbackNodeID != nil && Date().timeIntervalSince(requestedAt) >= 75 {
                    tunnel.stop(.handshakeTimeout)
                    return
                }
                if let reason = latest.watchdogReason(at: Date(), started: requestedAt,
                                                     established: connectedSince != nil, reconnect: reconnectEnabled) {
                    let foreignTun: String? = (reason == .handshakeTimeout && !panelModel.settings.tunEnabled)
                        ? await YGMihomoEngine.detectForeignTunConflict()
                        : nil
                    guard !Task.isCancelled, self.localTunnel === tunnel else { return }
                    if latest.hasFreshHandshake(at: Date()) {
                        render()
                        continue
                    }
                    let isTerminalTimeout = reason == .handshakeTimeout
                        && (!reconnectEnabled || (!confirmedThisSession && retryCount >= 3))
                    tunnel.stop(reason)
                    if let iface = foreignTun {
                        let conflictMessage = YGMihomoEngine.foreignTunConflictMessage(for: iface)
                        self.nodeNotice = conflictMessage
                        render()
                        if isTerminalTimeout {
                            showError("连接超时", YGTunnelError(conflictMessage))
                        }
                    } else if isTerminalTimeout {
                        showError("连接超时", YGTunnelError("无法连接节点，请检查网络或更换节点。"))
                    }
                    return
                }
                render()
            }
        }
        render()
        Task {
            do {
                try await tunnel.start(profile: profile, settings: panelModel.settings, nodeID: selectedID)
                render()
            } catch let portError as YGPortBusyError {
                if localTunnel === tunnel {
                    wantsConnection = false
                    tunnel.failStart(portError)
                    await handlePortBusy(portError, retry: { [weak self = self] in
                        guard let self else { return }
                        self.wantsConnection = true
                        self.startLocal(profile)
                    })
                }
            } catch let tunError as YGTunHelperError where tunError == .helperNotInstalled {
                if localTunnel === tunnel {
                    wantsConnection = false
                    tunnel.failStart(tunError)
                    if confirmTunHelperInstall() {
                        do {
                            try await installTunHelper()
                            wantsConnection = true
                            startLocal(profile)
                        } catch {
                            showError("安装后台服务失败", error)
                        }
                    }
                }
            } catch {
                if localTunnel === tunnel {
                    let report = wantsConnection && switchingID == nil && !confirmedThisSession && retryCount == 0
                    if report { wantsConnection = false }
                    tunnel.failStart(error)
                    if report { showError("连接失败", error) }
                }
            }
        }
    }

    @objc private func startSystemTunnel() {
        guard !tunnelActive, let selected = catalog.selected, !selected.isMaintenance, let profile = selected.profile else { return }
        guard profile.hasWireGuardConfig else {
            showError(
                "无法使用系统 VPN 连接此节点",
                YGTunnelError("当前节点为 \(profile.displayProtocolName)（Mihomo）协议节点，请直接使用主开关连接（支持系统代理与 TUN 模式）。")
            )
            return
        }
        message = "正在连接系统 VPN…"
        lastProblem = nil
        render()
        Task {
            defer { message = nil; render() }
            do { try await connect(profile) }
            catch { waitingForStart = false; showError("系统 VPN 连接失败", error) }
        }
    }

    private func loadManager() async throws -> NETunnelProviderManager? {
        // Only control profiles owned by this app's system extension.
        try await NETunnelProviderManager.loadAllFromPreferences().first {
            ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == providerID
        }
    }

    private func connect(_ profile: VPNProfile) async throws {
        let parsed = try profile.parsed()
        try await activateExtension()

        let target = try await loadManager() ?? NETunnelProviderManager()
        let serverAddress = parsed.peers.compactMap(\.endpoint).first?.stringRepresentation ?? "YG VPN"
        let previous = target.protocolConfiguration as? NETunnelProviderProtocol
        if !target.isEnabled || previous?.serverAddress != serverAddress {
            let settings = NETunnelProviderProtocol()
            settings.providerBundleIdentifier = providerID
            settings.serverAddress = serverAddress
            target.protocolConfiguration = settings
            target.localizedDescription = "YG VPN"
            target.isEnabled = true
            try await target.saveToPreferences()
            try await target.loadFromPreferences()
        }
        guard let session = target.connection as? NETunnelProviderSession else { throw VPNError.noSession }
        manager = target
        guard target.connection.status == .disconnected || target.connection.status == .invalid else { return }

        // Network Extension carries this option only for this start request.
        waitingForStart = true
        try session.startTunnel(options: [VPNProfile.startOption: profile.configuration as NSString])
        Task { [weak self] in
            try? await Task.sleep(for: .seconds(10))
            guard let self, self.manager === target, self.waitingForStart else { return }
            self.waitingForStart = false
            self.render()
        }
    }

    private func activateExtension() async throws {
        try await withCheckedThrowingContinuation { continuation in
            activation = continuation
            let request = OSSystemExtensionRequest.activationRequest(forExtensionWithIdentifier: providerID, queue: .main)
            request.delegate = self
            OSSystemExtensionManager.shared.submitRequest(request)
        }
    }

    func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        message = "请在系统设置中允许网络扩展"
        render()
    }

    func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
        let continuation = activation
        activation = nil
        if result == .completed {
            continuation?.resume()
        } else {
            continuation?.resume(throwing: VPNError.restartRequired)
        }
    }

    func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        let continuation = activation
        activation = nil
        continuation?.resume(throwing: error)
    }

    func request(
        _ request: OSSystemExtensionRequest,
        actionForReplacingExtension existing: OSSystemExtensionProperties,
        withExtension proposed: OSSystemExtensionProperties
    ) -> OSSystemExtensionRequest.ReplacementAction {
        .replace
    }

    private func bringForward() {
        if #available(macOS 14.0, *) {
            NSApplication.shared.activate()
        } else {
            NSApplication.shared.activate(ignoringOtherApps: true)
        }
    }

    private func handlePortBusy(_ error: YGPortBusyError, retry: @escaping () -> Void) async {
        let occupant = error.occupant
        bringForward()
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = "端口 \(occupant.port) 被占用"
        let pidSuffix = occupant.pid.map { "（PID \($0)）" } ?? ""
        alert.informativeText = "「\(occupant.name)」\(pidSuffix)正在监听本地端口 127.0.0.1:\(occupant.port)。你可以关闭该端口占用并继续连接，或修改 YG VPN 的监听端口。"
        let closeButton = alert.addButton(withTitle: "关闭占用并连接")
        closeButton.isEnabled = occupant.pid != nil
        alert.addButton(withTitle: "修改端口…")
        alert.addButton(withTitle: "取消")
        let response = alert.runModal()
        switch response {
        case .alertFirstButtonReturn:
            let result = await ClashControl.terminateOccupant(occupant, timeout: 3.0)
            if result.released {
                retry()
            } else if result.permissionDenied {
                showError("无法关闭端口占用", YGTunnelError("「\(occupant.name)」以管理员权限运行，请先在「\(occupant.name)」中关闭内核或代理，或点击「修改端口」更换 YG VPN 监听端口。"))
            } else {
                showError("端口未释放", YGTunnelError("端口 \(occupant.port) 在 3 秒内仍未释放（可能被主程序重新拉起），请在「\(occupant.name)」中关闭内核或代理，或更换端口后重试。"))
            }
        case .alertSecondButtonReturn:
            let suggested = ClashControl.nextAvailablePort(startingFrom: occupant.port + 1)
            panelModel.openSettings(tab: .proxy, portPrefill: suggested)
            showSettings()
        default:
            break
        }
    }

    private func showError(_ title: String, _ error: Error) {
        bringForward()
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = title
        alert.informativeText = error.localizedDescription
        alert.runModal()
    }
}

private enum VPNError: LocalizedError {
    case noSession
    case restartRequired

    var errorDescription: String? {
        switch self {
        case .noSession: "macOS 未创建 VPN 会话。"
        case .restartRequired: "网络扩展需要 Mac 重启后生效。"
        }
    }
}

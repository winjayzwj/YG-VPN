import AppKit
import Combine
import Network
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
        let showInDock = UserDefaults.standard.bool(forKey: YGPreferenceKeys.showInDock)
        app.setActivationPolicy(showInDock ? .regular : .accessory)
        withExtendedLifetime(delegate) { app.run() }
    }
}

@MainActor
final class MenuApp: NSObject, NSApplicationDelegate, @preconcurrency OSSystemExtensionRequestDelegate {
    private let appID = Bundle.main.bundleIdentifier ?? "com.winjay.personalvpn"
    private lazy var store = ProfileStore(service: appID)
    private lazy var authClient = YGAuthClient(service: appID)
    private let subscriptionStore = YGSubscriptionStore()
    private var providerID: String { "\(appID).tunnel" }

    private enum ConnectionTarget {
        case companyNode(nodeID: String, profile: VPNProfile)
        case subscription(id: String, parsed: YGYAMLSubscriptionParseResult)
    }

    private var catalog = VPNNodeCatalog.initial
    private var activeSubscriptionParsed: YGYAMLSubscriptionParseResult? {
        didSet {
            if let parsed = activeSubscriptionParsed {
                var map: [String: YGYAMLProxyGroup] = [:]
                map.reserveCapacity(parsed.proxyGroups.count)
                for group in parsed.proxyGroups where map[group.name] == nil {
                    map[group.name] = group
                }
                activeSubscriptionGroupsByName = map
            } else {
                activeSubscriptionGroupsByName = [:]
            }
        }
    }
    private var activeSubscriptionGroupsByName: [String: YGYAMLProxyGroup] = [:]
    /// Tracks an active subscription whose YAML on disk was refreshed while Mihomo stayed on the previous version.
    private var activeSubscriptionPendingRefreshID: String?
    private var liveProxyGroups: [String: YGLiveProxyGroupState] = [:]
    private var proxyDelays: [String: YGProxyDelay] = [:]
    private var measuringProxyGroups = Set<String>()
    private var measuringProxies = Set<String>()
    private var switchingSubscriptionID: String?
    private var pendingSubscriptionID: String?
    private var refreshingSubscriptionIDs = Set<String>()
    private var subscriptionError: String?
    private var connectionGeneration: UInt64 = 0
    private var navPersistCancellables = Set<AnyCancellable>()
    private var liveGroupsRefreshTask: Task<Void, Never>?
    private var delayedProviderReplayTask: Task<Void, Never>?
    private var authSession: YGAuthSession?
    private var isSyncingAccount = false
    private var accountErrorMessage: String?
    private var lastAutoSyncAt: Date?
    private var periodicSyncTask: Task<Void, Never>?
    private var activeSyncTask: Task<YGCloudSyncSummary, Error>?
    private var trafficSessionNodeID: String?
    private var reportedRxBytes: UInt64 = 0
    private var reportedTxBytes: UInt64 = 0
    private var isReportingTraffic = false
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
    private var isTogglingQuickControl = false
    private var lineReadings: [String: YGLineReading] = [:]
    private var measuringNodes = Set<String>()
    private var measurementQueue: [String] = []
    private var measuring = false
    private var measurementRenderPending = false
    private static let maxConcurrentMeasurements = 6
    private var confirmedThisSession = false
    private var reconnectEnabled: Bool { UserDefaults.standard.bool(forKey: "ygAutoReconnect") }
    private var statusTask: Task<Void, Never>?
    private var isSystemSleeping = false
    private var lastWakeAt: Date?
    private let wakeGraceInterval: TimeInterval = 25
    private var staleDisconnectedSince: Date?
    private var pendingStopProblem: String?
    private var pathMonitor: NWPathMonitor?
    private let pathMonitorQueue = DispatchQueue(label: "com.winjay.personalvpn.netpath", qos: .utility)
    private var lastNetworkPathSignature: String?
    private var networkChangeTask: Task<Void, Never>?
    private var lastProblem: String?
    private let systemProxy = YGSystemProxy()
    private var proxyApplied = false {
        didSet {
            syncControlPlaneProxyPreference()
            if oldValue != proxyApplied {
                YGAuthClient.resetConnectionPools()
            }
        }
    }
    private var proxySuspendedForSwitch = false {
        didSet {
            syncControlPlaneProxyPreference()
        }
    }
    private var appliedSystemProxyPorts: (socks: Int, http: Int)?
    private var proxyAppliedViaHelper = false
    private var didAttemptDisconnectProxyCleanup = false
    private var tunHelperReady = YGTunHelper.isHelperInstalled
    private var tunHelperNeedsUpgrade = false
    private var isDisconnecting = false
    private var isInstallingTunHelper = false
    private var isUninstallingTunHelper = false
    private var helperInstallTask: Task<Void, Error>?
    private var helperInstallDeclined = false
    private var enablingSystemProxy = false
    private var pendingSystemProxyRequest: (socks: Int, http: Int, generation: UInt64, forceReapply: Bool)?
    private var systemProxyRetryAfter: Date?
    private let systemProxyRetryCooldown: TimeInterval = 5
    private var clashSnapshotMeta: YGClashSnapshotMeta? = YGRuleEngine.loadClashSnapshotMeta()
    private var cachedPreviewSnapshot: YGRuleSnapshot?
    private var settingsWindow: NSWindow?
    private var settingsTitleObservation: AnyCancellable?
    private var startupComplete = false
    private var incomingFiles: [URL] = []
    private var didPerformShutdownCleanup = false

    private let statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
    private let panelModel = VPNPanelModel()
    private var menuBarLatency: Double?
    private let menuPanel = YGStatusPanel()

    /// Installs standard App, Edit, and Window menus so Cmd+V/C/X/A/Z and Dock mode window commands
    /// work reliably across both `.accessory` and `.regular` activation policies.
    private func installMainMenu() {
        let mainMenu = NSMenu()

        let appMenuItem = NSMenuItem()
        let appMenu = NSMenu(title: "意构加速")
        appMenu.addItem(withTitle: "关闭窗口", action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w")
        appMenu.addItem(.separator())
        appMenu.addItem(withTitle: "隐藏意构加速", action: #selector(NSApplication.hide(_:)), keyEquivalent: "h")
        let hideOthersItem = NSMenuItem(title: "隐藏其他", action: #selector(NSApplication.hideOtherApplications(_:)), keyEquivalent: "h")
        hideOthersItem.keyEquivalentModifierMask = [.command, .option]
        appMenu.addItem(hideOthersItem)
        appMenu.addItem(withTitle: "全部显示", action: #selector(NSApplication.unhideAllApplications(_:)), keyEquivalent: "")
        appMenu.addItem(.separator())
        appMenu.addItem(withTitle: "退出意构加速", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        appMenuItem.submenu = appMenu
        mainMenu.addItem(appMenuItem)

        let editMenuItem = NSMenuItem()
        let editMenu = NSMenu(title: "编辑")
        editMenu.addItem(withTitle: "撤销", action: Selector(("undo:")), keyEquivalent: "z")
        let redoItem = NSMenuItem(title: "重做", action: Selector(("redo:")), keyEquivalent: "Z")
        redoItem.keyEquivalentModifierMask = [.command, .shift]
        editMenu.addItem(redoItem)
        editMenu.addItem(.separator())
        editMenu.addItem(withTitle: "剪切", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        editMenu.addItem(withTitle: "复制", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        editMenu.addItem(withTitle: "粘贴", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        editMenu.addItem(withTitle: "删除", action: #selector(NSText.delete(_:)), keyEquivalent: "")
        editMenu.addItem(withTitle: "全选", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        editMenuItem.submenu = editMenu
        mainMenu.addItem(editMenuItem)

        let windowMenuItem = NSMenuItem()
        let windowMenu = NSMenu(title: "窗口")
        windowMenu.addItem(withTitle: "最小化", action: #selector(NSWindow.performMiniaturize(_:)), keyEquivalent: "m")
        windowMenu.addItem(withTitle: "缩放", action: #selector(NSWindow.performZoom(_:)), keyEquivalent: "")
        windowMenu.addItem(.separator())
        windowMenu.addItem(withTitle: "前置全部窗口", action: #selector(NSApplication.arrangeInFront(_:)), keyEquivalent: "")
        windowMenuItem.submenu = windowMenu
        mainMenu.addItem(windowMenuItem)

        NSApplication.shared.mainMenu = mainMenu
        NSApplication.shared.windowsMenu = windowMenu
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        installMainMenu()
        UserDefaults.standard.register(defaults: ["ygAutoReconnect": true])
        NotificationCenter.default.addObserver(self, selector: #selector(probeNow), name: .init("YGProbeNow"), object: nil)
        NotificationCenter.default.addObserver(self, selector: #selector(reconnectNow), name: .init("YGReconnect"), object: nil)
        NSWorkspace.shared.notificationCenter.addObserver(self, selector: #selector(handleWillSleep), name: NSWorkspace.willSleepNotification, object: nil)
        NSWorkspace.shared.notificationCenter.addObserver(self, selector: #selector(handleWake), name: NSWorkspace.didWakeNotification, object: nil)
        startNetworkPathMonitor()
        NotificationCenter.default.addObserver(self, selector: #selector(syncUIVisibility), name: NSWindow.didResignKeyNotification, object: menuPanel)
        NotificationCenter.default.addObserver(self, selector: #selector(syncUIVisibility), name: NSWindow.willCloseNotification, object: menuPanel)
        menuPanel.install(VPNPanel(
            model: panelModel,
            onConnect: { [weak self] in self?.toggleConnection() },
            onImport: { [weak self] in self?.importConfiguration($0) },
            onMeasure: { [weak self] in self?.measureNodes($0) },
            onQuit: { NSApplication.shared.terminate(nil) },
            onSettings: { [weak self] in self?.showSettings() },
            onSetRouteMode: { [weak self] in self?.setRouteMode($0) },
            onOpenLogin: { [weak self] in self?.openLoginWindow() },
            onImportLocal: { [weak self] in self?.importLocalConfigOrSubscription() },
            onSyncAccount: { [weak self] in self?.refreshAccountFromPopover() },
            onSelectSubscription: { [weak self] in self?.selectSubscription($0) },
            onOpenPage: { [weak self] page in self?.openSettingsPage(page) },
            onQuickToggleSystemProxy: { [weak self] in self?.quickToggleSystemProxy() },
            onQuickToggleTun: { [weak self] in self?.quickToggleTunMode() }
        ))
        menuPanel.onVisibilityChange = { [weak self] _ in self?.syncUIVisibility() }
        NotificationCenter.default.addObserver(self, selector: #selector(preferencesChanged), name: UserDefaults.didChangeNotification, object: nil)
        statusItem.button?.target = self
        statusItem.button?.action = #selector(togglePanel)
        statusItem.button?.sendAction(on: [.leftMouseUp, .rightMouseUp])
        statusItem.button?.setAccessibilityLabel("意构加速")
        loadStoredSettings()
        updateDockVisibility()
        restorePersistedUIState()
        bindNavigationPersistence()
        message = "正在载入…"
        render()
        Task {
            do { catalog = try store.load() }
            catch { profileReadError = error.localizedDescription }
            authSession = authClient.loadSession()
            if hasSystemTunnelPermission { manager = try? await loadManager() }
            _ = await refreshTunHelperStatus()
            clashSnapshotMeta = YGRuleEngine.loadClashSnapshotMeta()
            await loadActiveSubscriptionIfNeeded()
            refreshPreviewSnapshotCache()
            message = nil
            startupComplete = true
            let shouldStart = incomingFiles.isEmpty && (
                subscriptionStore.state.wasConnected
                    || UserDefaults.standard.bool(forKey: "ygConnectOnLaunch")
            )
            let willAutoStart = shouldStart && !tunnelActive && activeConnectionTarget() != nil
            let willReuseSystemProxy: Bool = {
                guard willAutoStart,
                      panelModel.settings.systemProxyEnabled,
                      let socks = panelModel.settings.effectiveSOCKSPort,
                      let http = panelModel.settings.effectiveHTTPPort else { return false }
                return systemProxy.isAlreadyApplied(socksPort: socks, httpPort: http)
            }()
            let helperHasProxySnapshot = tunHelperReady && YGTunHelper.hasProxySnapshot
            let hasStaleSystemProxy = systemProxy.ownsSettings || helperHasProxySnapshot
            if !tunnelActive && hasStaleSystemProxy && !willReuseSystemProxy {
                let configuredPorts = [
                    panelModel.settings.mixedPort,
                    panelModel.settings.httpPort,
                    panelModel.settings.socksPort
                ].compactMap { $0 }
                let anyPortListening = await Task.detached(priority: .userInitiated) {
                    configuredPorts.contains { ClashControl.isPortListening($0) }
                }.value
                if !anyPortListening {
                    YGTunnel.log.notice("cleaning up stale system proxy receipt with no listening port on startup")
                    if tunHelperReady {
                        try? await YGTunHelper.clearSystemProxy()
                    }
                    if systemProxy.refreshOwnsSettings() {
                        try? systemProxy.disable()
                    }
                } else {
                    if helperHasProxySnapshot {
                        try? await YGTunHelper.clearSystemProxy()
                    }
                    if systemProxy.refreshOwnsSettings() {
                        do {
                            try systemProxy.disable()
                        } catch {
                            YGTunnel.log.error("failed to clear pre-existing system proxy on startup: \(error.localizedDescription, privacy: .public)")
                        }
                    }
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
            YGAppUpdater.shared.onRequestTerminate = { [weak self = self] in
                self?.terminateForAppUpdate()
            }
            YGAppUpdater.shared.startPeriodicChecks { [weak self = self] in
                self?.authSession?.serverURL ?? YGAuthClient.savedServerURL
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
        performShutdownCleanupOnce()
    }

    private func performShutdownCleanupOnce() {
        guard !didPerformShutdownCleanup else { return }
        didPerformShutdownCleanup = true
        subscriptionStore.flushPendingStateSync()
        // NOTE: Do NOT flip subscriptionStore.state.wasConnected to false on app quit so the next
        // launch restores the exact connection state that was active before quitting.
        bumpConnectionGeneration()
        flushCloudTrafficOnTerminate()
        resetTrafficTracking(for: nil)
        wantsConnection = false
        isDisconnecting = false
        isSystemSleeping = false
        lastWakeAt = nil
        staleDisconnectedSince = nil
        pendingStopProblem = nil
        proxySuspendedForSwitch = false
        didAttemptDisconnectProxyCleanup = false
        systemProxyRetryAfter = nil
        pendingNodeID = nil
        pendingSubscriptionID = nil
        switchingSubscriptionID = nil
        fallbackNodeID = nil
        retryTask?.cancel()
        statusTask?.cancel()
        liveGroupsRefreshTask?.cancel()
        stopNetworkPathMonitor()
        stopPeriodicSync()
        YGAppUpdater.shared.stopPeriodicChecks()
        activeSyncTask?.cancel()
        activeSyncTask = nil
        try? clearAppliedSystemProxySync(timeout: 1.5)
        localTunnel?.stop(.appQuit)
    }

    /// Cleanly dismisses modal sheets before asking AppKit to terminate.
    /// On macOS, calling `NSApp.terminate(nil)` while a window has an `attachedSheet` (such as
    /// SwiftUI `.sheet` for the update dialog) is silently cancelled by AppKit, which leaves the
    /// detached installer script waiting until timeout and freezes the update sheet on `.installing`.
    private func terminateForAppUpdate() {
        panelModel.showingUpdateSheet = false
        panelModel.showingLoginSheet = false
        menuPanel.dismiss()

        for window in NSApp.windows {
            if let sheet = window.attachedSheet {
                window.endSheet(sheet)
            }
            window.orderOut(nil)
        }

        // Let AppKit finish detaching sheets on the next tick, then request graceful termination.
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.08) {
            NSApp.terminate(nil)
        }

        // Failsafe: if AppKit still cancels termination for any reason, run the exact same
        // synchronous cleanup once and exit so the detached updater script can complete cleanly.
        DispatchQueue.main.asyncAfter(deadline: .now() + 4.5) { [weak self] in
            self?.performShutdownCleanupOnce()
            Darwin.exit(0)
        }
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
        startupComplete && profileReadError == nil && !applyingSettings && !isDisconnecting && message == nil && status != .disconnecting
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
                    saved.mixedPort = 7897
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

    @discardableResult
    private func bumpConnectionGeneration() -> UInt64 {
        connectionGeneration &+= 1
        delayedProviderReplayTask?.cancel()
        delayedProviderReplayTask = nil
        return connectionGeneration
    }

    private func refreshPreviewSnapshotCache() {
        let activeSubID = subscriptionStore.state.activeSubscriptionID
        if activeSubID != YGSubscriptionID.companyAssigned,
           let parsed = activeSubscriptionParsed {
            let customLines = YGSettingsView.formatSubscriptionCustomRulesPreview(
                panelModel.settings.rules,
                proxyAction: parsed.primaryGroupName
            )
            cachedPreviewSnapshot = YGMihomoEngine.makeSubscriptionRuleSnapshot(
                subscriptionID: activeSubID,
                parsed: parsed,
                customRules: customLines
            )
        } else if panelModel.settings.ruleSource == .clashSnapshot {
            cachedPreviewSnapshot = YGRuleEngine.loadClashSnapshotRules()
        } else {
            cachedPreviewSnapshot = YGRuleEngine.previewSnapshot(settings: panelModel.settings)
        }
    }

    @objc private func syncUIVisibility() {
        let visible = menuPanel.isVisible || (settingsWindow?.isVisible == true)
        localTunnel?.setUIVisible(visible)
    }

    private static let snapshotSummaryDateFormatter: DateFormatter = {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = .autoupdatingCurrent
        formatter.dateFormat = "MM-dd HH:mm"
        return formatter
    }()

    private func formatSnapshotSummary(_ meta: YGClashSnapshotMeta?) -> String? {
        guard let meta else { return nil }
        return "已离线固化 \(meta.ruleCount.formatted()) 条规则（直连 \(meta.directCount.formatted()) · 代理 \(meta.proxyCount.formatted())）· \(Self.snapshotSummaryDateFormatter.string(from: meta.syncedAt))"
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
            cloudStatus: node.cloudStatus,
            groupName: node.groupName,
            monthlyQuotaBytes: node.monthlyQuotaBytes,
            monthlyTraffic: node.monthlyTraffic
        )
    }

    private func resolveConnectionPhase(fresh: Bool) -> (phase: VPNConnectionPhase, description: String) {
        if pendingSubscriptionID != nil || switchingSubscriptionID != nil {
            return (.connecting, "正在切换订阅…")
        } else if pendingNodeID != nil {
            return (.connecting, "正在切换节点…")
        } else if restartRequested || retryTask != nil {
            return (.retrying, "正在重连…")
        } else if status == .disconnecting || isDisconnecting || (localTunnel != nil && !wantsConnection) {
            return (.disconnecting, "正在断开…")
        } else if localTunnel != nil {
            if fresh {
                return (.connected, "已连接")
            } else if connectedSince != nil {
                return (.recovering, "等待节点恢复")
            } else {
                return (.handshake, "正在连接节点…")
            }
        } else if status == .connected {
            return (.connected, "已连接")
        } else if status == .reasserting {
            return (.recovering, "正在恢复连接…")
        } else if waitingForStart || status == .connecting {
            return (.connecting, "正在连接…")
        } else {
            return (message == nil ? .idle : .preparing, "已断开")
        }
    }

    private func render() {
        let fresh = latest.hasFreshHandshake(at: Date())
        let (phase, description) = resolveConnectionPhase(fresh: fresh)
        let verified = phase == .connected
        let title = message ?? lastProblem ?? description
        let node = catalog.selected
        let activeSubID = subscriptionStore.state.activeSubscriptionID
        let isCompanyActive = activeSubID == YGSubscriptionID.companyAssigned
        let selectedCanConnect: Bool = {
            if isCompanyActive {
                return node?.profile != nil && node?.isMaintenance != true
            }
            return activeSubscriptionParsed != nil || subscriptionStore.subscription(id: activeSubID) != nil
        }()
        let orderedSubs = subscriptionStore.orderedSubscriptions(
            companyNodeCount: catalog.nodes.count,
            companyUsage: buildCompanySubscriptionUsage()
        )
        let savedSelections = subscriptionStore.savedGroupSelections(for: activeSubID)
        let collapsedSet = Set(subscriptionStore.state.collapsedGroups[activeSubID] ?? [])
        let categoryFilter = YGProxyGroupCategory(rawValue: subscriptionStore.state.proxyCategoryFilter) ?? .all
        let sortMode = subscriptionStore.state.proxySortMode
        panelModel.state = VPNPanelState(
            status: title,
            nodes: catalog.nodes.map(option),
            selectedID: catalog.selectedID,
            profileName: node?.profile?.name,
            profileError: profileReadError,
            phase: phase,
            shouldDisconnect: tunnelActive || status == .disconnecting || isDisconnecting || retryTask != nil,
            canToggle: !applyingSettings && !isDisconnecting && !isUninstallingTunHelper && message == nil && status != .disconnecting && switchingSubscriptionID == nil && (tunnelActive || selectedCanConnect),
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
            tunHelperNeedsUpgrade: tunHelperNeedsUpgrade,
            tunInstalling: isInstallingTunHelper,
            clashSnapshotSummary: formatSnapshotSummary(clashSnapshotMeta),
            tunnelAddressSummary: isCompanyActive ? node?.profile?.tunnelAddressSummary : nil,
            account: buildAccountUIState(),
            subscriptions: orderedSubs,
            activeSubscriptionID: activeSubID,
            activeSubscriptionParsed: isCompanyActive ? nil : activeSubscriptionParsed,
            activeSubscriptionGroupsByName: isCompanyActive ? [:] : activeSubscriptionGroupsByName,
            liveProxyGroups: liveProxyGroups,
            savedGroupSelections: savedSelections,
            proxyDelays: proxyDelays,
            measuringProxyGroups: measuringProxyGroups,
            measuringProxies: measuringProxies,
            switchingSubscriptionID: switchingSubscriptionID,
            refreshingSubscriptionIDs: refreshingSubscriptionIDs,
            subscriptionError: subscriptionError,
            collapsedProxyGroups: collapsedSet,
            proxyCategoryFilter: categoryFilter,
            proxySortMode: sortMode
        )
        if statusItem.button?.image == nil, let url = Bundle.main.url(forResource: "YGMenu", withExtension: "png"), let image = NSImage(contentsOf: url) {
            image.size = NSSize(width: 16, height: 16)
            image.isTemplate = true
            statusItem.button?.image = image
            statusItem.button?.imagePosition = .imageLeading
        }
        statusItem.button?.toolTip = "意构加速 · \(title)"
        menuBarLatency = verified ? (panelModel.telemetry.latestLatencyReading ?? panelModel.state.latencySamples.last.flatMap { $0 } ?? panelModel.state.latencyMS) : nil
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
            .font: NSFont.yg(12, weight: .medium, monospaced: true)
        ])
        statusItem.length = text.isEmpty ? NSStatusItem.squareLength : NSStatusItem.variableLength
    }

    @objc private func preferencesChanged() {
        updateStatusItemTitle()
        updateDockVisibility()
    }

    private func updateDockVisibility() {
        let showInDock = UserDefaults.standard.bool(forKey: YGPreferenceKeys.showInDock)
        let target: NSApplication.ActivationPolicy = showInDock ? .regular : .accessory
        guard NSApp.activationPolicy() != target else { return }
        let keepSettingsFront = settingsWindow?.isVisible == true
        NSApp.setActivationPolicy(target)
        if keepSettingsFront {
            DispatchQueue.main.async { [weak self] in
                guard let self, let window = self.settingsWindow, window.isVisible else { return }
                self.bringForward()
                window.orderFrontRegardless()
                window.makeKeyAndOrderFront(nil)
            }
        }
    }

    private func setRouteMode(_ mode: String) {
        guard !isTogglingQuickControl, !isBusyForSettingsApply,
              ["all", "rule", "direct"].contains(mode),
              panelModel.settings.mode != mode else { return }
        isTogglingQuickControl = true
        var updated = panelModel.settings
        updated.mode = mode
        Task { @MainActor [weak self] in
            guard let self else { return }
            defer { self.isTogglingQuickControl = false }
            guard !self.isBusyForSettingsApply else { return }
            do { try await self.applySettings(updated) }
            catch { self.showError("切换分流模式失败", error) }
        }
    }

    @objc private func togglePanel() {
        if NSApp.currentEvent?.type == .rightMouseUp, let button = statusItem.button {
            let menu = NSMenu()
            menu.font = .yg(NSFont.menuFont(ofSize: 0).pointSize)
            let settings = menu.addItem(withTitle: "设置…", action: #selector(showSettings), keyEquivalent: "")
            settings.target = self
            if hasSystemTunnelPermission, !tunnelActive {
                let system = menu.addItem(withTitle: "使用系统 VPN 连接", action: #selector(startSystemTunnel), keyEquivalent: "")
                system.target = self
            }
            menu.addItem(.separator())
            menu.addItem(withTitle: "退出意构加速", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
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
        refreshLiveProxyGroupsIfSubscriptionConnected()
        triggerAutoSyncIfNeeded(minInterval: 10)
    }

    private func openSettingsPage(_ page: YGSettingsView.Page) {
        panelModel.settingsPage = page
        showSettings()
    }

    @objc private func showSettings() {
        menuPanel.dismiss()
        if settingsWindow == nil {
            let view = YGSettingsView(model: panelModel, onSelect: selectNode, onImport: importConfiguration, onMeasure: measureNodes,
                                      onToggle: toggleConnection, onSaveNode: saveNode, onDelete: deleteConfiguration,
                                      onApply: applySettings,
                                      onSyncClashRules: syncClashRules,
                                      onInstallTunHelper: installTunHelper,
                                      onUninstallTunHelper: uninstallTunHelper,
                                      onQuickToggleSystemProxy: { [weak self] in self?.quickToggleSystemProxy() },
                                      onQuickToggleTun: { [weak self] in self?.quickToggleTunMode() },
                                      onExportNode: exportNodePackage,
                                      onUpdateGeoData: updateGeoData,
                                      onImportYAML: importYAMLConfiguration,
                                      onImportLocalConfig: { [weak self] in self?.importLocalConfigOrSubscription() },
                                      onImportYAMLRules: importYAMLRulesOnly,
                                      onLogin: performLogin,
                                      onSyncAccount: { [weak self] in
                                          guard let self else { throw YGAuthError.sessionExpired }
                                          return try await self.syncAccountNow(userInitiated: true)
                                      },
                                      onRevokeDevice: revokeAccountDevice,
                                      onUpdateProfile: updateAccountProfile,
                                      onChangePassword: changeAccountPassword,
                                      onLogoutAccount: signOutAccount,
                                      onToggleAutoSync: setAutoSyncOnLaunch,
                                      onRefreshNodes: { [weak self] in self?.refreshNodesFromUI() },
                                      onAutoSyncRequested: { [weak self] in self?.triggerAutoSyncIfNeeded(minInterval: 10) },
                                      onDeleteGroup: deleteNodeGroup,
                                      onSelectSubscription: { [weak self] in self?.selectSubscription($0) },
                                      onImportRemoteSubscription: { [weak self] url, viaProxy in
                                          guard let self else { throw YGSubscriptionError.storageFailure("窗口已关闭。") }
                                          return try await self.importRemoteSubscription(urlString: url, viaProxy: viaProxy)
                                      },
                                      onImportLocalSubscription: { [weak self] in
                                          guard let self else { return nil }
                                          return try await self.importLocalSubscriptionFile()
                                      },
                                      onRefreshSubscription: { [weak self] id in
                                          guard let self else { return }
                                          try await self.refreshSubscription(id: id)
                                      },
                                      onRenameSubscription: { [weak self] id, name in
                                          try self?.renameSubscription(id: id, name: name)
                                      },
                                      onDeleteSubscription: { [weak self] id in
                                          try self?.deleteSubscription(id: id)
                                      },
                                      onToggleFetchViaProxy: { [weak self] id in
                                          self?.toggleSubscriptionFetchViaProxy(id: id)
                                      },
                                      onRetryLoadSubscription: { [weak self] in
                                          self?.retryLoadActiveSubscription()
                                      },
                                      onSelectProxyInGroup: { [weak self] group, proxy in
                                          self?.selectProxyInGroup(group: group, proxy: proxy)
                                      },
                                      onMeasureProxyGroup: { [weak self] group, candidates in
                                          self?.measureProxyGroup(group: group, candidates: candidates)
                                      },
                                      onMeasureSingleProxy: { [weak self] name in
                                          self?.measureSingleProxy(name: name)
                                      },
                                      onToggleGroupCollapsed: { [weak self] groupName in
                                          self?.toggleGroupCollapsed(groupName)
                                      },
                                      onSetProxyCategoryFilter: { [weak self] category in
                                          self?.setProxyCategoryFilter(category)
                                      },
                                      onSetProxySortMode: { [weak self] mode in
                                          self?.setProxySortMode(mode)
                                      },
                                      onSettingsSectionChanged: { [weak self] section in
                                          self?.subscriptionStore.setLastNavigation(settingsTab: section.title)
                                      },
                                      onProxiesPageAppeared: { [weak self] in
                                          self?.refreshLiveProxyGroupsIfSubscriptionConnected()
                                      })
            let window = NSWindow(contentViewController: NSHostingController(rootView: view.fontDesign(.rounded)))
            window.styleMask = [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView]
            window.titleVisibility = .hidden
            settingsTitleObservation = panelModel.$settingsPage.removeDuplicates().sink { [weak window] page in
                let effective = page == .appearance ? YGSettingsView.Page.settings : page
                window?.title = "意构加速 · \(effective.rawValue)"
            }
            window.titlebarAppearsTransparent = true
            window.isOpaque = false
            window.backgroundColor = .clear
            window.isMovableByWindowBackground = true
            window.contentMinSize = NSSize(width: 800, height: 580)
            if !window.setFrameUsingName("YGMainWindowV7") {
                let visible = NSScreen.main?.visibleFrame.size ?? NSSize(width: 1280, height: 860)
                window.setContentSize(NSSize(width: min(960, visible.width - 48), height: min(660, visible.height - 56)))
                window.center()
            }
            window.setFrameAutosaveName("YGMainWindowV7")
            window.isReleasedWhenClosed = false
            NotificationCenter.default.addObserver(self, selector: #selector(syncUIVisibility), name: NSWindow.willCloseNotification, object: window)
            settingsWindow = window
        }
        bringForward()
        if settingsWindow?.isMiniaturized == true {
            settingsWindow?.deminiaturize(nil)
        }
        settingsWindow?.makeKeyAndOrderFront(nil)
        syncUIVisibility()
        if panelModel.settingsPage == .proxies {
            refreshLiveProxyGroupsIfSubscriptionConnected()
        }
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
                    isSelected: node.id == catalog.selectedID,
                    monthlyQuotaBytes: node.monthlyQuotaBytes,
                    monthlyTraffic: node.monthlyTraffic
                )
            }

        let resolvedAvatarID = session.avatarId.isEmpty ? (session.user.avatarId ?? "") : session.avatarId
        let resolvedMonthlyTraffic = session.monthlyTraffic ?? session.user.monthlyTraffic

        return YGAccountUIState(
            state: session.sessionExpired ? .expired : .signedIn,
            username: session.user.username,
            email: session.user.email ?? "",
            role: session.user.roleDisplayName,
            isAdmin: session.user.isAdminUser,
            avatarId: resolvedAvatarID,
            monthlyTraffic: resolvedMonthlyTraffic,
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
                await self.flushCloudTrafficAsync(minimumTotalBytes: 65_536)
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
        let serverURL = authSession?.serverURL ?? YGAuthClient.savedServerURL
        Task { @MainActor [weak self] in
            guard let self else { return }
            if let session = self.authSession, !session.sessionExpired {
                _ = try? await self.syncAccountNow(userInitiated: true)
            }
            self.measureNodes(true)
            self.refreshLiveProxyGroupsIfSubscriptionConnected()
            await YGAppUpdater.shared.checkForUpdates(serverURL: serverURL, userInitiated: true)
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
                YGAppUpdater.shared.applyServerRelease(syncResponse.latestRelease)

                let previousNodes = self.catalog.nodes
                let previousSelectedID = self.catalog.selectedID
                let previousProfiles = Dictionary(uniqueKeysWithValues: self.catalog.nodes.map { ($0.id, $0.profile) })
                var updatedCatalog = self.catalog
                let summary = updatedCatalog.reconcileCloudNodes(
                    syncResponse.nodes,
                    keepCurrentSelection: self.tunnelActive || self.retryTask != nil
                )

                if updatedCatalog.nodes != self.catalog.nodes || updatedCatalog.selectedID != self.catalog.selectedID {
                    try self.store.save(updatedCatalog)
                    self.catalog = updatedCatalog
                }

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

                let liveSelectionsSnapshot: [String: String] = self.liveProxyGroups.reduce(into: [:]) { acc, pair in
                    if let now = pair.value.now, !now.isEmpty {
                        acc[pair.key] = now
                    }
                }
                let runningActiveSubBeforeReconcile: (id: String, parsed: YGYAMLSubscriptionParseResult)? = {
                    let currentID = self.subscriptionStore.state.activeSubscriptionID
                    guard currentID != YGSubscriptionID.companyAssigned,
                          self.localTunnel?.isSubscriptionMode == true,
                          let parsed = self.activeSubscriptionParsed else {
                        return nil
                    }
                    return (id: currentID, parsed: parsed)
                }()
                let subReconcile = await self.subscriptionStore.reconcileCloudSubscriptions(
                    syncResponse.subscriptions,
                    liveGroupSelections: liveSelectionsSnapshot,
                    runningActiveSubscription: runningActiveSubBeforeReconcile
                )
                if !subReconcile.failedSubscriptions.isEmpty {
                    let firstFail = subReconcile.failedSubscriptions[0]
                    if subReconcile.failedSubscriptions.count == 1 {
                        self.subscriptionError = "公司订阅「\(firstFail.name)」解析失败：\(firstFail.reason)"
                    } else {
                        let names = subReconcile.failedSubscriptions.map(\.name).joined(separator: "、")
                        self.subscriptionError = "有 \(subReconcile.failedSubscriptions.count) 个公司订阅解析失败（\(names)）：\(firstFail.reason)"
                    }
                } else if self.subscriptionError?.hasPrefix("公司订阅「") == true
                            || self.subscriptionError?.hasPrefix("有 ") == true {
                    self.subscriptionError = nil
                }

                if subReconcile.activeSubRevoked {
                    self.bumpConnectionGeneration()
                    self.activeSubscriptionParsed = nil
                    self.activeSubscriptionPendingRefreshID = nil
                    self.liveProxyGroups = [:]
                    self.proxyDelays = [:]
                    self.refreshPreviewSnapshotCache()
                } else if subReconcile.activeSubUpdated {
                    let currentSubID = self.subscriptionStore.state.activeSubscriptionID
                    let isRunningSubConnection = (self.tunnelActive || self.retryTask != nil)
                        && (self.localTunnel?.isSubscriptionMode == true)
                    if isRunningSubConnection {
                        // Keep `activeSubscriptionParsed` and preview snapshot aligned with the running Mihomo process;
                        // mark disk refresh pending so reconnect or the next connection loads the updated YAML.
                        if currentSubID != YGSubscriptionID.companyAssigned {
                            self.activeSubscriptionPendingRefreshID = currentSubID
                        }
                    } else if currentSubID != YGSubscriptionID.companyAssigned,
                              self.subscriptionStore.subscription(id: currentSubID) != nil {
                        let parseGen = self.connectionGeneration
                        let reloadedParsed: YGYAMLSubscriptionParseResult?
                        if let cached = self.subscriptionStore.cachedParsedSubscription(for: currentSubID) {
                            reloadedParsed = cached
                        } else {
                            reloadedParsed = try? await self.subscriptionStore.parsedSubscription(for: currentSubID)
                        }
                        let stillNotRunningSub = !((self.tunnelActive || self.retryTask != nil)
                            && (self.localTunnel?.isSubscriptionMode == true))
                        if parseGen == self.connectionGeneration,
                           stillNotRunningSub,
                           self.subscriptionStore.state.activeSubscriptionID == currentSubID,
                           self.subscriptionStore.subscription(id: currentSubID) != nil {
                            self.activeSubscriptionParsed = reloadedParsed
                            self.activeSubscriptionPendingRefreshID = nil
                            self.refreshPreviewSnapshotCache()
                        } else if self.subscriptionStore.state.activeSubscriptionID == currentSubID,
                                  !stillNotRunningSub {
                            self.activeSubscriptionPendingRefreshID = currentSubID
                        }
                    }
                }

                let activeConnection = self.tunnelActive || self.retryTask != nil
                let runningCompanyMode = self.subscriptionStore.state.activeSubscriptionID == YGSubscriptionID.companyAssigned
                if subReconcile.activeSubRevoked {
                    if activeConnection && (self.localTunnel?.isSubscriptionMode == true) {
                        self.disconnectForCloudRevocation(reason: "当前公司订阅已被管理员收回，已断开并回退至「公司分配」。")
                    } else {
                        self.nodeNotice = "当前公司订阅已被管理员收回，已回退至「公司分配」。"
                    }
                } else if subReconcile.activeSubUpdated && activeConnection && (self.localTunnel?.isSubscriptionMode == true) {
                    if subReconcile.activeSubRequiresReconnect {
                        if self.switchingID == nil && self.switchingSubscriptionID == nil && !self.applyingSettings && self.message == nil && self.wantsConnection {
                            self.reconnectActiveConnection(notice: "当前公司订阅已更新，正在无缝重连…")
                        } else {
                            self.nodeNotice = "当前公司订阅已更新，重新连接后生效。"
                        }
                    } else {
                        self.nodeNotice = "订阅已刷新，下次连接生效。"
                    }
                } else if runningCompanyMode && summary.activeNodeRevoked && activeConnection {
                    self.disconnectForCloudRevocation(reason: "当前节点已被管理员停用或收回，已自动断开。")
                } else if runningCompanyMode && summary.activeNodeInMaintenance && activeConnection {
                    self.disconnectForCloudRevocation(reason: "当前节点已进入维护状态，已自动断开。")
                } else if runningCompanyMode
                    && !summary.activeNodeRevoked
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
                    let syncedCloudSubCount = self.subscriptionStore.state.subscriptions.filter { $0.source == .companyImported }.count
                    let failedSubs = subReconcile.failedSubscriptions
                    let failSuffix: String = {
                        guard !failedSubs.isEmpty else { return "" }
                        if failedSubs.count == 1 {
                            return "，订阅「\(failedSubs[0].name)」解析失败"
                        }
                        return "，\(failedSubs.count) 个订阅解析失败"
                    }()
                    let subSuffix = syncedCloudSubCount > 0 ? " · \(syncedCloudSubCount) 个公司订阅" : ""
                    if summary.totalCloudNodes == 0 && syncedCloudSubCount == 0 && failedSubs.isEmpty {
                        self.nodeNotice = "已同步（v\(syncResponse.syncVersion)）：管理员暂未分配可用节点或订阅"
                    } else {
                        let maintenanceText = summary.maintenanceCount > 0 ? "，\(summary.maintenanceCount) 个维护中" : ""
                        self.nodeNotice = "已同步（v\(syncResponse.syncVersion) · \(summary.onlineCount) 个节点可用\(maintenanceText)\(subSuffix)\(failSuffix)）"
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
                    let activeCloudSubRemoved = self.subscriptionStore.clearCloudSubscriptions()
                    if activeCloudSubRemoved {
                        self.bumpConnectionGeneration()
                        self.switchingSubscriptionID = nil
                        self.pendingSubscriptionID = nil
                        self.activeSubscriptionParsed = nil
                        self.activeSubscriptionPendingRefreshID = nil
                        self.liveProxyGroups = [:]
                        self.proxyDelays = [:]
                        self.refreshPreviewSnapshotCache()
                    }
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
                    let shouldDisconnect = (activeCloudSubRemoved && self.localTunnel?.isSubscriptionMode == true)
                        || ((activeCloudRemoved || pendingCloudRemoved) && self.localTunnel?.isSubscriptionMode != true)
                    if shouldDisconnect && activeConnection {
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

    private func updateAccountProfile(username: String?, avatarId: String?) async throws {
        guard let currentSession = authSession else {
            throw YGAuthError.sessionExpired
        }
        let previousUsername = currentSession.user.username
        do {
            let updatedSession = try await authClient.updateProfile(
                username: username,
                avatarId: avatarId,
                session: currentSession
            )
            if YGAuthClient.rememberAccount,
               YGAuthClient.rememberedIdentifier.caseInsensitiveCompare(previousUsername) == .orderedSame,
               updatedSession.user.username != previousUsername {
                YGAuthClient.rememberedIdentifier = updatedSession.user.username
            }
            authSession = updatedSession
            accountErrorMessage = nil
            render()
        } catch {
            if let reloaded = authClient.loadSession(), reloaded.sessionExpired {
                authSession = reloaded
                stopPeriodicSync()
                accountErrorMessage = error.localizedDescription
                render()
            }
            throw error
        }
    }

    private func changeAccountPassword(currentPassword: String, newPassword: String) async throws -> Int {
        guard let currentSession = authSession else {
            throw YGAuthError.sessionExpired
        }
        do {
            let (updatedSession, revokedOtherDevices) = try await authClient.changePassword(
                currentPassword: currentPassword,
                newPassword: newPassword,
                session: currentSession
            )
            authSession = updatedSession
            accountErrorMessage = nil
            render()
            return revokedOtherDevices
        } catch {
            if let authError = error as? YGAuthError, authError.isTerminalRevocation {
                if let reloaded = authClient.loadSession() {
                    authSession = reloaded
                }
                stopPeriodicSync()
                accountErrorMessage = error.localizedDescription
                render()
            }
            throw error
        }
    }

    // MARK: - Cloud Traffic Incremental Reporting

    private struct PendingTrafficSnapshot {
        let nodeID: String
        let rxDelta: UInt64
        let txDelta: UInt64
        let previousReportedRx: UInt64
        let previousReportedTx: UInt64
        let nextReportedRx: UInt64
        let nextReportedTx: UInt64
        let session: YGAuthSession
    }

    private func currentTunnelTrafficTotals() -> (rx: UInt64, tx: UInt64) {
        if let tunnel = localTunnel {
            let totals = tunnel.currentTrafficTotals
            return (max(totals.rxBytes, latest.rxBytes ?? 0), max(totals.txBytes, latest.txBytes ?? 0))
        }
        return (latest.rxBytes ?? 0, latest.txBytes ?? 0)
    }

    private func resetTrafficTracking(for node: VPNNode?) {
        trafficSessionNodeID = (node?.isCloudManaged == true) ? node?.id : nil
        reportedRxBytes = 0
        reportedTxBytes = 0
    }

    private func capturePendingCloudTraffic(
        minimumTotalBytes: UInt64,
        allowWhileReporting: Bool = false
    ) -> PendingTrafficSnapshot? {
        guard (allowWhileReporting || !isReportingTraffic),
              let session = authSession,
              !session.sessionExpired,
              let nodeID = trafficSessionNodeID,
              catalog.nodes.first(where: { $0.id == nodeID })?.isCloudManaged == true else {
            return nil
        }
        let current = currentTunnelTrafficTotals()
        let rxDelta = current.rx >= reportedRxBytes ? (current.rx - reportedRxBytes) : current.rx
        let txDelta = current.tx >= reportedTxBytes ? (current.tx - reportedTxBytes) : current.tx
        let (totalDelta, overflow) = rxDelta.addingReportingOverflow(txDelta)
        let safeTotal = overflow ? UInt64.max : totalDelta
        guard safeTotal > 0, safeTotal >= minimumTotalBytes else {
            return nil
        }
        let snapshot = PendingTrafficSnapshot(
            nodeID: nodeID,
            rxDelta: rxDelta,
            txDelta: txDelta,
            previousReportedRx: reportedRxBytes,
            previousReportedTx: reportedTxBytes,
            nextReportedRx: current.rx,
            nextReportedTx: current.tx,
            session: session
        )
        reportedRxBytes = current.rx
        reportedTxBytes = current.tx
        return snapshot
    }

    private func applyTrafficReportSuccess(
        nodeID: String,
        updatedSession: YGAuthSession,
        userMonthly: YGTrafficTotals?,
        nodeMonthly: YGNodeTrafficSummary?
    ) {
        if var current = authSession, current.user.id == updatedSession.user.id {
            current.accessToken = updatedSession.accessToken
            current.refreshToken = updatedSession.refreshToken
            if let userMonthly {
                current.monthlyTraffic = userMonthly
                current.user = current.user.withMonthlyTraffic(userMonthly)
            }
            authSession = current
        }
        if let nodeMonthly {
            catalog.updateNodeTraffic(nodeID: nodeID, monthlyTraffic: nodeMonthly)
        }
        render()
    }

    private func rollbackTrafficWatermarkIfUnchanged(_ snapshot: PendingTrafficSnapshot) {
        if trafficSessionNodeID == snapshot.nodeID,
           reportedRxBytes == snapshot.nextReportedRx,
           reportedTxBytes == snapshot.nextReportedTx {
            reportedRxBytes = snapshot.previousReportedRx
            reportedTxBytes = snapshot.previousReportedTx
        }
    }

    private func flushCloudTrafficAsync(minimumTotalBytes: UInt64, allowWhileReporting: Bool = false) async {
        guard let snapshot = capturePendingCloudTraffic(
            minimumTotalBytes: minimumTotalBytes,
            allowWhileReporting: allowWhileReporting
        ) else {
            return
        }
        let ownedReportingFlag = !isReportingTraffic
        if ownedReportingFlag {
            isReportingTraffic = true
        }
        defer {
            if ownedReportingFlag {
                isReportingTraffic = false
            }
        }
        do {
            let (updatedSession, userMonthly, nodeMonthly) = try await authClient.reportTraffic(
                nodeId: snapshot.nodeID,
                rxDelta: snapshot.rxDelta,
                txDelta: snapshot.txDelta,
                session: snapshot.session
            )
            applyTrafficReportSuccess(
                nodeID: snapshot.nodeID,
                updatedSession: updatedSession,
                userMonthly: userMonthly,
                nodeMonthly: nodeMonthly
            )
        } catch {
            rollbackTrafficWatermarkIfUnchanged(snapshot)
            if let reloaded = authClient.loadSession(), reloaded.sessionExpired {
                authSession = reloaded
                stopPeriodicSync()
                render()
            }
        }
    }

    private func flushCloudTrafficInBackground(minimumTotalBytes: UInt64 = 1) {
        guard let snapshot = capturePendingCloudTraffic(
            minimumTotalBytes: minimumTotalBytes,
            allowWhileReporting: true
        ) else {
            return
        }
        let ownedReportingFlag = !isReportingTraffic
        if ownedReportingFlag {
            isReportingTraffic = true
        }
        Task { @MainActor [weak self] in
            guard let self else { return }
            defer {
                if ownedReportingFlag {
                    self.isReportingTraffic = false
                }
            }
            do {
                let (updatedSession, userMonthly, nodeMonthly) = try await self.authClient.reportTraffic(
                    nodeId: snapshot.nodeID,
                    rxDelta: snapshot.rxDelta,
                    txDelta: snapshot.txDelta,
                    session: snapshot.session
                )
                self.applyTrafficReportSuccess(
                    nodeID: snapshot.nodeID,
                    updatedSession: updatedSession,
                    userMonthly: userMonthly,
                    nodeMonthly: nodeMonthly
                )
            } catch {
                self.rollbackTrafficWatermarkIfUnchanged(snapshot)
                if let reloaded = self.authClient.loadSession(), reloaded.sessionExpired {
                    self.authSession = reloaded
                    self.stopPeriodicSync()
                    self.render()
                }
            }
        }
    }

    private func flushCloudTrafficOnTerminate() {
        guard let snapshot = capturePendingCloudTraffic(minimumTotalBytes: 1, allowWhileReporting: true) else {
            return
        }
        authClient.reportTrafficSynchronouslyOnTerminate(
            nodeId: snapshot.nodeID,
            rxDelta: snapshot.rxDelta,
            txDelta: snapshot.txDelta,
            session: snapshot.session,
            timeout: 1.2
        )
    }

    private func signOutAccount() async {
        await flushCloudTrafficAsync(minimumTotalBytes: 1, allowWhileReporting: true)
        resetTrafficTracking(for: nil)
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
        let activeCloudSubRemoved = subscriptionStore.clearCloudSubscriptions()
        bumpConnectionGeneration()
        switchingSubscriptionID = nil
        pendingSubscriptionID = nil
        if activeCloudSubRemoved {
            activeSubscriptionParsed = nil
            activeSubscriptionPendingRefreshID = nil
            liveProxyGroups = [:]
            proxyDelays = [:]
            refreshPreviewSnapshotCache()
        }
        let runningSubMode = localTunnel?.isSubscriptionMode == true
        if activeCloudSubRemoved && runningSubMode && (tunnelActive || retryTask != nil) {
            disconnectActiveTunnel(notice: "已退出账号并断开公司订阅连接。")
        } else if activeCloudRemoved && !runningSubMode && (tunnelActive || retryTask != nil) {
            disconnectActiveTunnel(notice: "已退出账号并断开公司分配节点连接。")
        }
        try? store.save(updatedCatalog)
        catalog = updatedCatalog
        render()
    }

    private func disconnectForCloudRevocation(reason: String) {
        disconnectActiveTunnel(notice: reason)
    }

    private func disconnectActiveTunnel(notice: String?) {
        let gen = bumpConnectionGeneration()
        subscriptionStore.setWasConnected(false)
        flushCloudTrafficInBackground(minimumTotalBytes: 1)
        pendingNodeID = nil
        pendingSubscriptionID = nil
        switchingSubscriptionID = nil
        fallbackNodeID = nil
        restartRequested = false
        wantsConnection = false
        staleDisconnectedSince = nil
        pendingStopProblem = nil
        systemProxyRetryAfter = nil
        if let retryTask {
            retryTask.cancel()
            self.retryTask = nil
            lastProblem = nil
        }
        if let tunnel = localTunnel {
            message = "正在断开…"
            nodeNotice = notice
            if proxyApplied || proxyAppliedViaHelper || systemProxy.ownsSettings || enablingSystemProxy {
                isDisconnecting = true
                render()
                Task { @MainActor [weak self, weak tunnel] in
                    guard let self else { return }
                    do {
                        try await self.disableSystemProxy(expectedGeneration: gen)
                    } catch {
                        YGTunnel.log.error("disconnectActiveTunnel proxy cleanup failed (proceeding to stop tunnel): \(error.localizedDescription, privacy: .public)")
                    }
                    self.didAttemptDisconnectProxyCleanup = true
                    self.isDisconnecting = false
                    guard let tunnel, self.localTunnel === tunnel, !self.wantsConnection else {
                        self.render()
                        return
                    }
                    tunnel.stop(.disconnectButton)
                }
            } else {
                render()
                tunnel.stop(.disconnectButton)
            }
            return
        }
        if tunnelActive {
            waitingForStart = false
            lastStatus = .disconnecting
            manager?.connection.stopVPNTunnel()
        }
        cleanupRetainedProxyIfIdle(expectedGeneration: gen)
        nodeNotice = notice
        render()
    }

    private func syncClashRules() async throws {
        let meta = try await YGRuleEngine.syncFromLocalClash()
        clashSnapshotMeta = meta
        refreshPreviewSnapshotCache()
        render()
        if let tunnel = localTunnel,
           !tunnel.isSubscriptionMode,
           panelModel.settings.mode == "rule",
           panelModel.settings.ruleSource == .clashSnapshot {
            try await tunnel.apply(panelModel.settings, forceReload: true)
            render()
        }
    }

    private func activeLocalHTTPProxyPort() -> Int? {
        guard localTunnel != nil else { return nil }
        if let mixed = latest.mixedPort, mixed > 0 { return mixed }
        if let http = latest.httpPort, http > 0 { return http }
        guard panelModel.settings.proxyEnabled else { return nil }
        return panelModel.settings.effectiveHTTPPort
    }

    private func updateGeoData() async throws -> YGGeoDataUpdateResult {
        guard let tunnel = localTunnel else {
            throw YGTunnelError("请先连接意构加速后再更新离线分流库。")
        }
        let proxyPort = activeLocalHTTPProxyPort()
        guard proxyPort != nil || tunnel.isTunActive || panelModel.settings.tunEnabled else {
            throw YGTunnelError("请先连接意构加速后再更新离线分流库。")
        }
        let result = try await YGRuleEngine.updateGeoDataOnDemand(proxyPort: proxyPort)
        if let currentTunnel = localTunnel {
            await currentTunnel.reloadGeoDataIfNeeded()
        }
        render()
        return result
    }

    @discardableResult
    private func refreshTunHelperStatus() async -> YGTunHelper.HelperPingInfo {
        let info = await YGTunHelper.pingHelper()
        tunHelperReady = info.reachable
        tunHelperNeedsUpgrade = info.needsUpgrade
        return info
    }

    private func ensureHelperInstalled(allowPrompt: Bool, forceReinstall: Bool = false) async throws -> Bool {
        let info = await refreshTunHelperStatus()
        if !forceReinstall && info.reachable {
            helperInstallDeclined = false
            render()
            return true
        }
        guard allowPrompt, !helperInstallDeclined else {
            render()
            return tunHelperReady
        }
        if let existing = helperInstallTask {
            try await existing.value
            return tunHelperReady
        }
        let task = Task { @MainActor in
            try await YGTunHelper.installHelper()
            _ = await self.refreshTunHelperStatus()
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

    private func syncControlPlaneProxyPreference() {
        YGAuthClient.setPreferSystemProxyForPrimaryControlPlane(proxyApplied && !proxySuspendedForSwitch)
    }

    private func isSystemProxySessionValid(expectedGeneration: UInt64) -> Bool {
        localTunnel != nil
            && connectionGeneration == expectedGeneration
            && !isDisconnecting
            && !didPerformShutdownCleanup
    }

    private func hasNewerActiveTunnel(than expectedGeneration: UInt64?) -> Bool {
        guard let expectedGeneration else { return false }
        return localTunnel != nil
            && wantsConnection
            && !isDisconnecting
            && !didPerformShutdownCleanup
            && connectionGeneration != expectedGeneration
    }

    private func enableSystemProxy(
        socks: Int,
        http: Int,
        userInitiated: Bool = false,
        expectedGeneration: UInt64? = nil,
        forceReapply: Bool = false
    ) async throws {
        let expectedGen = expectedGeneration ?? connectionGeneration
        guard isSystemProxySessionValid(expectedGeneration: expectedGen) else { return }
        if userInitiated {
            helperInstallDeclined = false
            systemProxyRetryAfter = nil
        }
        if enablingSystemProxy {
            pendingSystemProxyRequest = (socks, http, expectedGen, forceReapply)
            if let existing = helperInstallTask {
                try? await existing.value
            }
            return
        }
        enablingSystemProxy = true
        defer {
            enablingSystemProxy = false
            pendingSystemProxyRequest = nil
        }

        var target = (socks: socks, http: http, generation: expectedGen, forceReapply: forceReapply)
        while true {
            pendingSystemProxyRequest = nil
            guard isSystemProxySessionValid(expectedGeneration: target.generation) else { break }
            try await applySystemProxyOnce(
                socks: target.socks,
                http: target.http,
                userInitiated: userInitiated,
                expectedGeneration: target.generation
            )
            guard let pending = pendingSystemProxyRequest,
                  isSystemProxySessionValid(expectedGeneration: pending.generation),
                  pending.forceReapply || (
                      panelModel.settings.systemProxyEnabled
                          && (pending.socks != appliedSystemProxyPorts?.socks || pending.http != appliedSystemProxyPorts?.http)
                  ) else {
                break
            }
            target = pending
        }
    }

    private func applySystemProxyOnce(
        socks: Int,
        http: Int,
        userInitiated: Bool,
        expectedGeneration: UInt64
    ) async throws {
        do {
            if try await ensureHelperInstalled(allowPrompt: true) {
                guard isSystemProxySessionValid(expectedGeneration: expectedGeneration) else { return }
                try await YGTunHelper.setSystemProxy(httpPort: http, socksPort: socks)
                guard isSystemProxySessionValid(expectedGeneration: expectedGeneration) else {
                    if !hasNewerActiveTunnel(than: expectedGeneration) && !(proxySuspendedForSwitch && wantsConnection) {
                        try? await YGTunHelper.clearSystemProxy()
                        if !hasNewerActiveTunnel(than: expectedGeneration) && !(proxySuspendedForSwitch && wantsConnection) {
                            proxySuspendedForSwitch = false
                            proxyAppliedViaHelper = false
                            proxyApplied = false
                            appliedSystemProxyPorts = nil
                        }
                    }
                    return
                }
                proxySuspendedForSwitch = false
                proxyApplied = true
                proxyAppliedViaHelper = true
                appliedSystemProxyPorts = (socks, http)
                systemProxyRetryAfter = nil
                return
            }
        } catch YGTunHelperError.authorizationCancelled {
            guard isSystemProxySessionValid(expectedGeneration: expectedGeneration) else { return }
            if systemProxy.isAlreadyApplied(socksPort: socks, httpPort: http) {
                proxySuspendedForSwitch = false
                proxyApplied = true
                proxyAppliedViaHelper = false
                appliedSystemProxyPorts = (socks, http)
                systemProxyRetryAfter = nil
                return
            }
            throw YGTunHelperError.authorizationCancelled
        } catch {
            YGTunHelper.log.error("one-time helper install failed, falling back to SCPreferences: \(error.localizedDescription, privacy: .public)")
            guard isSystemProxySessionValid(expectedGeneration: expectedGeneration) else { return }
            if !userInitiated && systemProxy.isAlreadyApplied(socksPort: socks, httpPort: http) {
                proxySuspendedForSwitch = false
                proxyApplied = true
                proxyAppliedViaHelper = false
                appliedSystemProxyPorts = (socks, http)
                systemProxyRetryAfter = nil
                return
            }
        }

        guard isSystemProxySessionValid(expectedGeneration: expectedGeneration) else { return }
        try systemProxy.enable(socksPort: socks, httpPort: http)
        guard isSystemProxySessionValid(expectedGeneration: expectedGeneration) else {
            if !hasNewerActiveTunnel(than: expectedGeneration) && !(proxySuspendedForSwitch && wantsConnection) {
                try? systemProxy.disable(matchingPorts: (socks: socks, http: http))
                proxySuspendedForSwitch = false
                proxyAppliedViaHelper = false
                proxyApplied = false
                appliedSystemProxyPorts = nil
            }
            return
        }
        proxySuspendedForSwitch = false
        proxyApplied = true
        proxyAppliedViaHelper = false
        appliedSystemProxyPorts = (socks, http)
        systemProxyRetryAfter = nil
    }

    private func clearAppliedSystemProxySync(timeout: TimeInterval) throws {
        pendingSystemProxyRequest = nil
        proxySuspendedForSwitch = false
        let portsToClear = appliedSystemProxyPorts
        if proxyAppliedViaHelper {
            YGTunHelper.clearSystemProxySync(timeout: timeout)
            proxyAppliedViaHelper = false
        }
        if systemProxy.refreshOwnsSettings() {
            try systemProxy.disable()
        } else if let portsToClear {
            try? systemProxy.disable(matchingPorts: portsToClear)
        }
        proxyApplied = false
        appliedSystemProxyPorts = nil
    }

    private func disableSystemProxy(expectedGeneration: UInt64? = nil) async throws {
        guard !hasNewerActiveTunnel(than: expectedGeneration) else { return }
        pendingSystemProxyRequest = nil
        let portsToClear = appliedSystemProxyPorts
        var helperError: Error?
        if proxyAppliedViaHelper {
            do {
                try await YGTunHelper.clearSystemProxy()
                guard !hasNewerActiveTunnel(than: expectedGeneration) else { return }
                proxyAppliedViaHelper = false
            } catch {
                helperError = error
                guard !hasNewerActiveTunnel(than: expectedGeneration) else { return }
                do {
                    try systemProxy.disable(matchingPorts: portsToClear)
                    proxyAppliedViaHelper = false
                    helperError = nil
                } catch {
                    helperError = error
                }
            }
        }
        guard !hasNewerActiveTunnel(than: expectedGeneration) else { return }
        if systemProxy.refreshOwnsSettings() {
            try systemProxy.disable()
        }
        if helperError == nil {
            proxySuspendedForSwitch = false
            proxyApplied = false
            appliedSystemProxyPorts = nil
        }
        if let helperError {
            throw helperError
        }
    }

    private func installTunHelper() async throws {
        guard !isUninstallingTunHelper else {
            throw YGTunnelError("正在卸载后台服务，请稍候。")
        }
        helperInstallDeclined = false
        _ = try await ensureHelperInstalled(allowPrompt: true, forceReinstall: true)
    }

    private func uninstallTunHelper() async throws {
        guard !isUninstallingTunHelper else { return }
        guard !isInstallingTunHelper, !isDisconnecting, helperInstallTask == nil, !applyingSettings,
              switchingID == nil, switchingSubscriptionID == nil else {
            throw YGTunnelError("正在切换连接或配置，请稍后再卸载后台服务。")
        }
        isUninstallingTunHelper = true
        defer {
            isUninstallingTunHelper = false
            render()
        }

        let helperRunningMihomo = await YGTunHelper.helperStatus()
        let activeTunnelUsesHelper = (localTunnel != nil && (
            localTunnel?.isTunActive == true
                || panelModel.settings.tunEnabled
                || proxyAppliedViaHelper
                || helperRunningMihomo
        )) || (retryTask != nil && panelModel.settings.tunEnabled)

        if activeTunnelUsesHelper {
            if proxyAppliedViaHelper || proxyApplied || systemProxy.ownsSettings {
                do {
                    try await disableSystemProxy()
                } catch {
                    proxyAppliedViaHelper = false
                    if systemProxy.ownsSettings {
                        try? systemProxy.disable()
                    }
                    proxyApplied = false
                    appliedSystemProxyPorts = nil
                }
            }
            disconnectActiveTunnel(notice: nil)
            let stopDeadline = ContinuousClock.now + .seconds(5)
            while localTunnel != nil && ContinuousClock.now < stopDeadline {
                try? await Task.sleep(for: .milliseconds(50))
            }
            if await YGTunHelper.helperStatus() {
                try? await YGTunHelper.stopMihomo()
            }
        } else {
            if proxyAppliedViaHelper {
                do {
                    try await disableSystemProxy()
                } catch {
                    proxyAppliedViaHelper = false
                    if systemProxy.ownsSettings {
                        try? systemProxy.disable()
                    }
                    proxyApplied = false
                    appliedSystemProxyPorts = nil
                }
            } else if YGTunHelper.isHelperInstalled {
                try? await YGTunHelper.clearSystemProxy()
            }
            if helperRunningMihomo {
                try? await YGTunHelper.stopMihomo()
            }
        }

        do {
            try await YGTunHelper.uninstallHelper()
        } catch {
            _ = await refreshTunHelperStatus()
            render()
            throw error
        }

        if panelModel.settings.tunEnabled {
            var next = panelModel.settings
            next.tunEnabled = false
            if !next.proxyEnabled {
                next.proxyEnabled = true
                next.mixedPort = next.mixedPort ?? 7897
            }
            if let encoded = try? JSONEncoder().encode(next) {
                UserDefaults.standard.set(encoded, forKey: "ygRoutingSettings")
            }
            panelModel.settings = next
            refreshPreviewSnapshotCache()
        }

        tunHelperReady = false
        tunHelperNeedsUpgrade = false
        helperInstallDeclined = false
        proxyAppliedViaHelper = false
        render()
    }

    private var isBusyForSettingsApply: Bool {
        applyingSettings
            || isDisconnecting
            || status == .disconnecting
            || (localTunnel != nil && !wantsConnection)
            || isInstallingTunHelper
            || isUninstallingTunHelper
            || switchingID != nil
            || switchingSubscriptionID != nil
            || pendingSubscriptionID != nil
            || message != nil
    }

    private func quickToggleSystemProxy() {
        guard !isTogglingQuickControl, !isBusyForSettingsApply else { return }
        isTogglingQuickControl = true
        helperInstallDeclined = false
        var updated = panelModel.settings
        updated.systemProxyEnabled.toggle()
        if updated.systemProxyEnabled && !updated.proxyEnabled {
            updated.proxyEnabled = true
            if updated.effectiveHTTPPort == nil || updated.effectiveSOCKSPort == nil {
                updated.mixedPort = updated.mixedPort ?? 7897
            }
        }
        Task { @MainActor [weak self] in
            guard let self else { return }
            defer { self.isTogglingQuickControl = false }
            guard !self.isBusyForSettingsApply else { return }
            do { try await self.applySettings(updated) }
            catch { self.showError("切换系统代理失败", error) }
        }
    }

    private func quickToggleTunMode() {
        guard !isTogglingQuickControl, !isBusyForSettingsApply else { return }
        isTogglingQuickControl = true
        if panelModel.settings.tunEnabled {
            var updated = panelModel.settings
            updated.tunEnabled = false
            if !updated.proxyEnabled {
                updated.proxyEnabled = true
                updated.mixedPort = updated.mixedPort ?? 7897
            }
            Task { @MainActor [weak self] in
                guard let self else { return }
                defer { self.isTogglingQuickControl = false }
                guard !self.isBusyForSettingsApply else { return }
                do { try await self.applySettings(updated) }
                catch { self.showError("关闭 TUN 模式失败", error) }
            }
            return
        }

        Task { @MainActor [weak self] in
            guard let self else { return }
            defer { self.isTogglingQuickControl = false }
            let info = await self.refreshTunHelperStatus()
            self.render()
            guard !self.isBusyForSettingsApply else { return }
            if !info.reachable {
                self.isInstallingTunHelper = true
                self.render()
                do {
                    try await self.installTunHelper()
                } catch YGTunHelperError.authorizationCancelled {
                    self.isInstallingTunHelper = false
                    self.render()
                    return
                } catch {
                    self.isInstallingTunHelper = false
                    self.render()
                    self.showError("安装 TUN 后台服务失败", error)
                    return
                }
                self.isInstallingTunHelper = false
                self.render()
            }

            guard !self.isBusyForSettingsApply else { return }
            var updated = self.panelModel.settings
            updated.tunEnabled = true
            do {
                try await self.applySettings(updated)
            } catch {
                self.showError("开启 TUN 模式失败", error)
            }
        }
    }

    private func confirmTunHelperInstall(isUpgrade: Bool = false) -> Bool {
        bringForward()
        let alert = NSAlert()
        alert.alertStyle = .informational
        if isUpgrade {
            alert.messageText = "检测到新版 TUN 后台服务"
            alert.informativeText = "更新后台服务可获得最新的系统代理与 TUN 稳定性修复，仅需输入一次管理员密码。暂不更新也可继续使用当前服务开启 TUN 模式。"
            alert.addButton(withTitle: "更新服务")
            alert.addButton(withTitle: "暂不更新")
        } else {
            alert.messageText = "首次开启 TUN 模式需安装后台服务"
            alert.informativeText = "安装时仅需输入一次管理员密码，之后开启或关闭 TUN 模式与切换节点均免输密码。后台服务仅允许运行意构加速内置核心。"
            alert.addButton(withTitle: "授权安装")
            alert.addButton(withTitle: "取消")
        }
        return alert.runModal() == .alertFirstButtonReturn
    }

    private func applySettings(_ settings: YGSettings) async throws {
        guard !isBusyForSettingsApply else { throw YGTunnelError("请等当前连接或切换完成后再应用设置。") }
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
        if settings.tunEnabled {
            let info = await refreshTunHelperStatus()
            if !info.reachable {
                if localTunnel != nil {
                    throw YGTunHelperError.helperNotInstalled
                }
            } else if info.needsUpgrade && !previous.tunEnabled {
                if confirmTunHelperInstall(isUpgrade: true) {
                    isInstallingTunHelper = true
                    render()
                    do {
                        try await installTunHelper()
                    } catch YGTunHelperError.authorizationCancelled {
                        // User cancelled upgrade authorization; keep using the existing reachable helper.
                    } catch {
                        _ = await refreshTunHelperStatus()
                        isInstallingTunHelper = false
                        render()
                        showError("更新 TUN 后台服务失败", error)
                        if !tunHelperReady && localTunnel != nil {
                            throw error
                        }
                    }
                    isInstallingTunHelper = false
                    render()
                }
            }
        }
        if let tunnel = localTunnel {
            try await tunnel.apply(settings)
            if tunnel.isSubscriptionMode {
                scheduleRefreshLiveProxyGroups(for: tunnel)
            }
        }
        do {
            if localTunnel != nil {
                if settings.systemProxyEnabled {
                    let liveMixed = latest.mixedPort.flatMap { $0 > 0 ? $0 : nil }
                    let liveSocks = latest.socksPort.flatMap { $0 > 0 ? $0 : nil }
                    let liveHTTP = latest.httpPort.flatMap { $0 > 0 ? $0 : nil }
                    if let socks = liveMixed ?? liveSocks ?? settings.effectiveSOCKSPort,
                       let http = liveMixed ?? liveHTTP ?? settings.effectiveHTTPPort {
                        let portsChanged = appliedSystemProxyPorts?.socks != socks || appliedSystemProxyPorts?.http != http
                        if !proxyApplied || portsChanged {
                            try await enableSystemProxy(
                                socks: socks,
                                http: http,
                                userInitiated: true,
                                expectedGeneration: connectionGeneration
                            )
                        }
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
        if connection.status == .connected {
            subscriptionStore.setWasConnected(true)
        } else if failedToStart {
            subscriptionStore.setWasConnected(false)
        }
        if status == .disconnected, pendingSubscriptionID != nil, localTunnel == nil {
            continueSwitch()
            return
        }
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

    /// Used by signed-out empty state and login sheet: routes `.yaml/.yml` through the full subscription importer
    /// so Clash/Mihomo profiles keep their proxy groups & rules intact instead of being flattened into single nodes.
    private func importLocalConfigOrSubscription() {
        guard canManageNodes else { return }
        let panel = NSOpenPanel()
        panel.title = "导入本地配置"
        panel.message = "支持完整 Clash / Mihomo 订阅（.yaml / .yml）以及单节点配置（.conf / .ygnode）。"
        panel.prompt = "导入"
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.allowedContentTypes = Self.allowedConfigTypes(includeYAML: true)
        let shouldReopenMenuPanel = menuPanel.isVisible
        menuPanel.dismiss()
        bringForward()
        guard panel.runModal() == .OK, let url = panel.url else { return }
        if Self.isYAMLFile(url) {
            Task { @MainActor [weak self] in
                guard let self else { return }
                do {
                    let record = try await self.subscriptionStore.importLocalFile(at: url)
                    self.subscriptionError = nil
                    self.selectSubscription(record.id)
                    self.nodeNotice = "已导入订阅「\(record.name)」（\(record.proxyCount) 个节点 · \(record.groupCount) 个代理组）"
                    self.render()
                    if shouldReopenMenuPanel {
                        self.showPanel()
                    }
                } catch {
                    self.showError("导入本地订阅失败", error)
                }
            }
            return
        }
        importSingleConfigFile(from: url, revealMenuPanel: shouldReopenMenuPanel)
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
        menuPanel.dismiss()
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
            checkbox.font = .yg(checkbox.font?.pointSize ?? NSFont.systemFontSize)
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

        let importGroup = VPNNodeCatalog.normalizedImportedGroupName(from: result.fileName)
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
            try updated.saveYAMLNode(first, for: newID, groupName: importGroup)
            changedID = newID
            if let importGroup {
                noticeSummary = "已导入节点「\(alias)」至分组「\(importGroup)」"
            } else {
                noticeSummary = "已导入节点「\(alias)」"
            }

        case .batchAll:
            let batch = try updated.importYAMLNodes(inputs, groupName: importGroup, replaceMatchingNames: true)
            changedID = batch.firstImportedNodeID
            var parts: [String] = []
            if batch.addedCount > 0 { parts.append("新增 \(batch.addedCount) 个节点") }
            if batch.updatedCount > 0 { parts.append("更新 \(batch.updatedCount) 个节点") }
            let actionText = parts.isEmpty ? "导入 \(inputs.count) 个节点" : parts.joined(separator: "、")
            if let importGroup {
                noticeSummary = "分组「\(importGroup)」已\(actionText)"
            } else {
                noticeSummary = "已" + actionText
            }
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
        if let tunnel = localTunnel, !tunnel.isSubscriptionMode, nextSettings.mode == "rule" {
            try await tunnel.apply(nextSettings, forceReload: true)
            render()
        }
    }

    private func deleteNodeGroup(_ groupName: String) {
        guard canManageNodes, switchingID == nil else { return }
        let targetNodes = catalog.nodes.filter { $0.isCloudManaged != true && $0.groupName == groupName }
        guard !targetNodes.isEmpty else { return }
        let targetIDs = Set(targetNodes.map(\.id))
        let disconnect = targetIDs.contains(catalog.selectedID) && (tunnelActive || retryTask != nil)
        let reopen = menuPanel.isVisible
        menuPanel.dismiss()
        defer { if reopen { showPanel() } }
        bringForward()

        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = "删除导入分组「\(groupName)」？"
        alert.informativeText = disconnect
            ? "将移除该分组内的 \(targetNodes.count) 个本地节点，并断开当前连接。不影响公司分配节点。"
            : "将移除该分组内的 \(targetNodes.count) 个本地节点。不影响公司分配节点。"
        alert.addButton(withTitle: "删除分组")
        alert.addButton(withTitle: "取消")
        guard alert.runModal() == .alertFirstButtonReturn else { return }

        var updated = catalog
        let result = updated.removeImportedGroup(named: groupName)
        guard result.removedCount > 0 else { return }
        do {
            try store.save(updated)
            catalog = updated
            for id in targetIDs {
                lineReadings[id] = nil
            }
            if disconnect {
                disconnectActiveTunnel(notice: "已删除分组「\(groupName)」并断开当前连接。")
            } else {
                nodeNotice = "已删除分组「\(groupName)」（\(result.removedCount) 个节点）。"
                render()
            }
        } catch {
            showError("无法删除分组", error)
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
        let switchingFromSubscription = subscriptionStore.state.activeSubscriptionID != YGSubscriptionID.companyAssigned
        let hadSwitchingSub = switchingSubscriptionID != nil || pendingSubscriptionID != nil
        if switchingFromSubscription || hadSwitchingSub {
            bumpConnectionGeneration()
            pendingSubscriptionID = nil
            switchingSubscriptionID = nil
            subscriptionStore.setActiveSubscription(YGSubscriptionID.companyAssigned)
            activeSubscriptionParsed = nil
            activeSubscriptionPendingRefreshID = nil
            liveProxyGroups = [:]
            proxyDelays = [:]
            subscriptionError = nil
            refreshPreviewSnapshotCache()
        }
        guard switchingFromSubscription || hadSwitchingSub || id != (pendingNodeID ?? catalog.selectedID) || (!tunnelActive && retryTask == nil) else { return }
        bumpConnectionGeneration()
        nodeNotice = nil
        if localTunnel == nil && tunnelActive {
            pendingNodeID = id
            manager?.connection.stopVPNTunnel()
            render()
            return
        }
        if localTunnel != nil || retryTask != nil {
            if !switchingFromSubscription && fallbackNodeID == nil { fallbackNodeID = catalog.selectedID }
            retryTask?.cancel()
            retryTask = nil
            restartRequested = false
            wantsConnection = true
            pendingSubscriptionID = nil
            switchingSubscriptionID = nil
            pendingNodeID = id
            if let tunnel = localTunnel {
                flushCloudTrafficInBackground(minimumTotalBytes: 1)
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

    private func cleanupRetainedProxyIfIdle(expectedGeneration: UInt64? = nil) {
        guard localTunnel == nil,
              proxyApplied || proxyAppliedViaHelper || systemProxy.ownsSettings else { return }
        let gen = expectedGeneration ?? connectionGeneration
        Task { @MainActor [weak self] in
            guard let self, self.localTunnel == nil else { return }
            try? await self.disableSystemProxy(expectedGeneration: gen)
            self.render()
        }
    }

    private func continueSwitch() {
        if let targetSubID = pendingSubscriptionID {
            pendingSubscriptionID = nil
            switchingSubscriptionID = nil
            retryCount = 0
            confirmedThisSession = false
            if targetSubID == YGSubscriptionID.companyAssigned {
                guard let selected = catalog.selected, !selected.isMaintenance, let profile = selected.profile else {
                    wantsConnection = false
                    subscriptionStore.setWasConnected(false)
                    nodeNotice = "已切换至「公司分配」，但当前没有可用节点。"
                    cleanupRetainedProxyIfIdle()
                    render()
                    return
                }
                startLocalTarget(.companyNode(nodeID: selected.id, profile: profile))
            } else {
                _ = syncPendingActiveSubscriptionFromCacheIfNeeded()
                if let parsed = activeSubscriptionParsed {
                    startLocalTarget(.subscription(id: targetSubID, parsed: parsed))
                } else {
                    let gen = bumpConnectionGeneration()
                    Task { @MainActor [weak self] in
                        guard let self else { return }
                        do {
                            let parsed = try await self.subscriptionStore.parsedSubscription(for: targetSubID)
                            guard gen == self.connectionGeneration,
                                  self.wantsConnection,
                                  self.localTunnel == nil,
                                  self.subscriptionStore.state.activeSubscriptionID == targetSubID,
                                  self.subscriptionStore.subscription(id: targetSubID) != nil else {
                                self.cleanupRetainedProxyIfIdle()
                                return
                            }
                            self.activeSubscriptionParsed = parsed
                            self.activeSubscriptionPendingRefreshID = nil
                            self.refreshPreviewSnapshotCache()
                            self.startLocalTarget(.subscription(id: targetSubID, parsed: parsed))
                        } catch {
                            guard gen == self.connectionGeneration else {
                                self.cleanupRetainedProxyIfIdle()
                                return
                            }
                            self.wantsConnection = false
                            self.subscriptionStore.setWasConnected(false)
                            self.subscriptionError = error.localizedDescription
                            self.cleanupRetainedProxyIfIdle(expectedGeneration: gen)
                            self.render()
                        }
                    }
                }
            }
            return
        }
        guard let id = pendingNodeID ?? fallbackNodeID,
              let profile = catalog.nodes.first(where: { $0.id == id })?.profile else {
            wantsConnection = false
            cleanupRetainedProxyIfIdle()
            render()
            return
        }
        if pendingNodeID == nil {
            let failed = catalog.selected.map(option)?.displayName ?? "目标节点"
            nodeNotice = "\(failed) 连接失败，已选回原节点。"
        }
        pendingNodeID = nil
        if id == fallbackNodeID { fallbackNodeID = nil }
        retryCount = 0
        confirmedThisSession = false
        selectStoredNode(id)
        startLocalTarget(.companyNode(nodeID: id, profile: profile))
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
        let workers = min(Self.maxConcurrentMeasurements, measurementQueue.count)
        Task { @MainActor [weak self] in
            await withTaskGroup(of: Void.self) { group in
                for _ in 0..<workers {
                    group.addTask { @MainActor [weak self] in
                        await self?.drainMeasurementQueue()
                    }
                }
            }
            guard let self else { return }
            self.measuring = false
            self.render()
        }
    }

    /// Each worker pulls node IDs from the shared main-actor queue so at most N probes run at once.
    private func drainMeasurementQueue() async {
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
            scheduleMeasurementRender()
        }
    }

    /// Coalesces per-node completions into at most one render every 150ms.
    private func scheduleMeasurementRender() {
        guard !measurementRenderPending else { return }
        measurementRenderPending = true
        Task { @MainActor [weak self] in
            try? await Task.sleep(for: .milliseconds(150))
            guard let self else { return }
            self.measurementRenderPending = false
            self.render()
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

    @objc private func handleWillSleep() {
        isSystemSleeping = true
    }

    @objc private func handleWake() {
        isSystemSleeping = false
        lastWakeAt = Date()
        localTunnel?.handleSystemWake()
        reconcileSystemProxyAfterWakeOrNetworkChange(reason: "system wake")
        triggerAutoSyncIfNeeded(minInterval: 10)
    }

    private func startNetworkPathMonitor() {
        guard pathMonitor == nil else { return }
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] path in
            let isSatisfied = path.status == .satisfied
            let signature = MenuApp.networkPathSignature(for: path)
            Task { @MainActor [weak self] in
                self?.handleNetworkPathUpdate(isSatisfied: isSatisfied, signature: signature)
            }
        }
        pathMonitor = monitor
        monitor.start(queue: pathMonitorQueue)
    }

    private func stopNetworkPathMonitor() {
        networkChangeTask?.cancel()
        networkChangeTask = nil
        pathMonitor?.pathUpdateHandler = nil
        pathMonitor?.cancel()
        pathMonitor = nil
        lastNetworkPathSignature = nil
    }

    private nonisolated static func networkPathSignature(for path: Network.NWPath) -> String {
        let statusLabel: String
        switch path.status {
        case .satisfied: statusLabel = "satisfied"
        case .unsatisfied: statusLabel = "unsatisfied"
        case .requiresConnection: statusLabel = "requiresConnection"
        @unknown default: statusLabel = "unknown"
        }
        var seenInterfaces = Set<String>()
        var orderedInterfaces: [String] = []
        for iface in path.availableInterfaces where !iface.name.hasPrefix("utun") {
            let entry = "\(iface.name):\(iface.type)"
            if seenInterfaces.insert(entry).inserted {
                orderedInterfaces.append(entry)
            }
        }
        let gateways = path.gateways.map { String(describing: $0) }.joined(separator: ",")
        return "\(statusLabel)|\(orderedInterfaces.joined(separator: ","))|\(gateways)"
    }

    private func handleNetworkPathUpdate(isSatisfied: Bool, signature: String) {
        guard !didPerformShutdownCleanup else { return }
        guard let previous = lastNetworkPathSignature else {
            lastNetworkPathSignature = signature
            return
        }
        guard signature != previous else { return }
        lastNetworkPathSignature = signature
        networkChangeTask?.cancel()
        networkChangeTask = nil
        guard isSatisfied else { return }

        networkChangeTask = Task { @MainActor [weak self] in
            try? await Task.sleep(for: .milliseconds(1200))
            guard let self, !Task.isCancelled, !self.didPerformShutdownCleanup else { return }
            self.networkChangeTask = nil
            self.handleSettledNetworkChange()
        }
    }

    private func handleSettledNetworkChange() {
        guard let tunnel = localTunnel else { return }
        YGTunnel.log.notice("network path changed; refreshing active tunnel and proxy state")
        lastWakeAt = Date()
        tunnel.handleSystemWake()
        reconcileSystemProxyAfterWakeOrNetworkChange(reason: "network change")
    }

    private func reconcileSystemProxyAfterWakeOrNetworkChange(reason: String) {
        guard let tunnel = localTunnel,
              proxyApplied,
              panelModel.settings.systemProxyEnabled,
              !applyingSettings, !isDisconnecting, !didPerformShutdownCleanup,
              let ports = appliedSystemProxyPorts else { return }
        let expectedGen = connectionGeneration
        if proxyAppliedViaHelper {
            guard tunHelperReady || YGTunHelper.hasProxySnapshot else { return }
            Task { @MainActor [weak self, weak tunnel] in
                guard let self, let tunnel,
                      self.localTunnel === tunnel,
                      self.connectionGeneration == expectedGen,
                      self.proxyApplied, self.proxyAppliedViaHelper,
                      self.panelModel.settings.systemProxyEnabled,
                      !self.applyingSettings, !self.isDisconnecting,
                      !self.didPerformShutdownCleanup else { return }
                let targetPorts = self.appliedSystemProxyPorts ?? ports
                do {
                    try await self.enableSystemProxy(
                        socks: targetPorts.socks,
                        http: targetPorts.http,
                        userInitiated: false,
                        expectedGeneration: expectedGen,
                        forceReapply: true
                    )
                    self.render()
                } catch {
                    YGTunnel.log.notice("failed to re-apply helper system proxy after \(reason, privacy: .public): \(error.localizedDescription, privacy: .public)")
                }
            }
        } else if !enablingSystemProxy, !systemProxy.isAlreadyApplied(socksPort: ports.socks, httpPort: ports.http) {
            do {
                try systemProxy.enable(socksPort: ports.socks, httpPort: ports.http)
                render()
            } catch {
                YGTunnel.log.notice("failed to re-apply system proxy after \(reason, privacy: .public): \(error.localizedDescription, privacy: .public)")
            }
        }
    }

    @objc private func reconnectNow() {
        reconnectActiveConnection(notice: nil)
    }

    private func reconnectActiveConnection(notice: String?) {
        guard message == nil, !isDisconnecting, switchingID == nil, switchingSubscriptionID == nil, !applyingSettings else { return }
        let activeSubID = subscriptionStore.state.activeSubscriptionID
        if activeSubID == YGSubscriptionID.companyAssigned {
            guard let selected = catalog.selected else { return }
            if selected.isMaintenance {
                let name = option(selected).displayName
                nodeNotice = "「\(name)」正在维护中，暂不可连接。"
                render()
                return
            }
            guard selected.profile != nil else { return }
        } else {
            if localTunnel == nil {
                _ = syncPendingActiveSubscriptionFromCacheIfNeeded()
            }
            guard activeSubscriptionParsed != nil || subscriptionStore.subscription(id: activeSubID) != nil else { return }
        }
        if let tunnel = localTunnel {
            bumpConnectionGeneration()
            nodeNotice = notice
            retryTask?.cancel()
            retryTask = nil
            wantsConnection = true
            retryCount = 0
            flushCloudTrafficInBackground(minimumTotalBytes: 1)
            restartRequested = true
            message = "正在重连…"
            render()
            tunnel.stop(.reconnectButton)
            return
        }
        if let target = activeConnectionTarget() {
            bumpConnectionGeneration()
            nodeNotice = notice
            retryTask?.cancel()
            retryTask = nil
            wantsConnection = true
            retryCount = 0
            if tunnelActive {
                if case let .companyNode(nodeID, profile) = target, profile.hasWireGuardConfig {
                    pendingNodeID = nodeID
                    manager?.connection.stopVPNTunnel()
                    render()
                }
            } else {
                startLocalTarget(target)
            }
            return
        }
        if activeSubID != YGSubscriptionID.companyAssigned,
           subscriptionStore.subscription(id: activeSubID) != nil {
            let gen = bumpConnectionGeneration()
            nodeNotice = notice
            retryTask?.cancel()
            retryTask = nil
            wantsConnection = true
            retryCount = 0
            message = "正在重连…"
            render()
            Task { @MainActor [weak self] in
                guard let self else { return }
                do {
                    let parsed = try await self.subscriptionStore.parsedSubscription(for: activeSubID)
                    guard gen == self.connectionGeneration,
                          self.wantsConnection,
                          self.localTunnel == nil,
                          self.subscriptionStore.state.activeSubscriptionID == activeSubID,
                          self.subscriptionStore.subscription(id: activeSubID) != nil else {
                        return
                    }
                    self.activeSubscriptionParsed = parsed
                    self.activeSubscriptionPendingRefreshID = nil
                    self.refreshPreviewSnapshotCache()
                    self.message = nil
                    self.startLocalTarget(.subscription(id: activeSubID, parsed: parsed))
                } catch {
                    guard gen == self.connectionGeneration else { return }
                    self.message = nil
                    self.wantsConnection = false
                    self.subscriptionStore.setWasConnected(false)
                    self.subscriptionError = error.localizedDescription
                    self.render()
                }
            }
        }
    }

    private func scheduleRecovery() {
        guard wantsConnection else {
            cleanupRetainedProxyIfIdle()
            return
        }
        guard activeConnectionTarget() != nil else {
            wantsConnection = false
            subscriptionStore.setWasConnected(false)
            cleanupRetainedProxyIfIdle()
            return
        }
        let manual = restartRequested
        restartRequested = false
        guard manual || (reconnectEnabled && (confirmedThisSession || retryCount < 3)) else {
            wantsConnection = false
            subscriptionStore.setWasConnected(false)
            cleanupRetainedProxyIfIdle()
            return
        }
        let delay = manual ? 0 : min(60, 2 << min(retryCount, 5))
        retryCount += 1
        lastProblem = delay == 0 ? "正在重连…" : "\(delay) 秒后重连"
        let gen = connectionGeneration
        retryTask = Task { [weak self] in
            do { try await Task.sleep(for: .seconds(delay)) } catch { return }
            guard let self, gen == self.connectionGeneration, wantsConnection else { return }
            retryTask = nil
            guard localTunnel == nil else { return }
            guard manual || reconnectEnabled,
                  let target = activeConnectionTarget() else {
                wantsConnection = false
                subscriptionStore.setWasConnected(false)
                lastProblem = nil
                cleanupRetainedProxyIfIdle(expectedGeneration: gen)
                render()
                return
            }
            startLocalTarget(target)
        }
    }

    private func toggleConnection() {
        let activeSubID = subscriptionStore.state.activeSubscriptionID
        let isCompanyActive = activeSubID == YGSubscriptionID.companyAssigned
        if isCompanyActive, !tunnelActive && retryTask == nil, let selected = catalog.selected, selected.isMaintenance {
            let name = option(selected).displayName
            nodeNotice = "「\(name)」正在维护中，暂不可连接。"
            render()
            return
        }
        guard !isDisconnecting, panelModel.state.canToggle else { return }
        nodeNotice = nil
        subscriptionError = nil
        if let retryTask {
            bumpConnectionGeneration()
            if switchingID != nil { store.rememberSelection(catalog.selectedID) }
            pendingNodeID = nil
            pendingSubscriptionID = nil
            switchingSubscriptionID = nil
            fallbackNodeID = nil
            restartRequested = false
            wantsConnection = false
            subscriptionStore.setWasConnected(false)
            retryTask.cancel()
            self.retryTask = nil
            lastProblem = nil
            cleanupRetainedProxyIfIdle()
            render()
            return
        }
        if let tunnel = localTunnel {
            let gen = bumpConnectionGeneration()
            let eventType = NSApp.currentEvent.map { String(describing: $0.type) } ?? "no-event"
            if switchingID != nil { store.rememberSelection(catalog.selectedID) }
            pendingNodeID = nil
            pendingSubscriptionID = nil
            switchingSubscriptionID = nil
            fallbackNodeID = nil
            restartRequested = false
            wantsConnection = false
            staleDisconnectedSince = nil
            pendingStopProblem = nil
            systemProxyRetryAfter = nil
            subscriptionStore.setWasConnected(false)
            flushCloudTrafficInBackground(minimumTotalBytes: 1)
            isDisconnecting = true
            message = "正在断开…"
            render()
            Task { @MainActor [weak self, weak tunnel] in
                guard let self else { return }
                var clearError: Error?
                do {
                    try await self.disableSystemProxy(expectedGeneration: gen)
                } catch {
                    clearError = error
                    YGTunnel.log.error("toggleConnection proxy cleanup failed (proceeding to stop tunnel): \(error.localizedDescription, privacy: .public)")
                }
                self.didAttemptDisconnectProxyCleanup = true
                self.isDisconnecting = false
                guard let tunnel, self.localTunnel === tunnel, !self.wantsConnection else {
                    if self.message == "正在断开…" {
                        self.message = nil
                    }
                    self.render()
                    if let clearError {
                        self.showError("恢复系统代理失败", clearError)
                    }
                    return
                }
                self.message = "正在断开…"
                self.render()
                YGTunnel.log.notice("disconnect action event=\(eventType, privacy: .public)")
                tunnel.stop(.disconnectButton)
                if let clearError {
                    self.showError("恢复系统代理失败", clearError)
                }
            }
            return
        }
        if tunnelActive {
            bumpConnectionGeneration()
            if switchingID != nil { store.rememberSelection(catalog.selectedID) }
            pendingNodeID = nil
            pendingSubscriptionID = nil
            switchingSubscriptionID = nil
            fallbackNodeID = nil
            restartRequested = false
            wantsConnection = false
            subscriptionStore.setWasConnected(false)
            waitingForStart = false
            lastStatus = .disconnecting
            manager?.connection.stopVPNTunnel()
            render()
            return
        }
        if switchingID != nil { store.rememberSelection(catalog.selectedID) }
        pendingNodeID = nil
        pendingSubscriptionID = nil
        switchingSubscriptionID = nil
        fallbackNodeID = nil
        restartRequested = false
        if !isCompanyActive {
            _ = syncPendingActiveSubscriptionFromCacheIfNeeded()
        }
        if let target = activeConnectionTarget() {
            bumpConnectionGeneration()
            wantsConnection = true
            confirmedThisSession = false
            retryCount = 0
            startLocalTarget(target)
            return
        }
        if !isCompanyActive {
            let gen = bumpConnectionGeneration()
            wantsConnection = true
            confirmedThisSession = false
            retryCount = 0
            Task { @MainActor [weak self] in
                guard let self else { return }
                do {
                    let parsed = try await self.subscriptionStore.parsedSubscription(for: activeSubID)
                    guard gen == self.connectionGeneration,
                          self.wantsConnection,
                          self.localTunnel == nil,
                          self.subscriptionStore.state.activeSubscriptionID == activeSubID,
                          self.subscriptionStore.subscription(id: activeSubID) != nil else {
                        return
                    }
                    self.activeSubscriptionParsed = parsed
                    self.activeSubscriptionPendingRefreshID = nil
                    self.refreshPreviewSnapshotCache()
                    self.startLocalTarget(.subscription(id: activeSubID, parsed: parsed))
                } catch {
                    guard gen == self.connectionGeneration else { return }
                    self.wantsConnection = false
                    self.subscriptionStore.setWasConnected(false)
                    self.subscriptionError = error.localizedDescription
                    self.render()
                }
            }
        } else if let selected = catalog.selected, selected.isMaintenance {
            let name = option(selected).displayName
            nodeNotice = "「\(name)」正在维护中，暂不可连接。"
            render()
        }
    }

    private func startLocalTarget(_ target: ConnectionTarget) {
        guard localTunnel == nil else { return }
        let launchGen = connectionGeneration
        lastProblem = nil
        pendingStopProblem = nil
        staleDisconnectedSince = nil
        didAttemptDisconnectProxyCleanup = false
        systemProxyRetryAfter = nil
        subscriptionError = nil
        let tunnel = YGMihomoEngine()
        tunnel.setUIVisible(menuPanel.isVisible || (settingsWindow?.isVisible == true))
        localTunnel = tunnel
        switch target {
        case .companyNode:
            resetTrafficTracking(for: catalog.selected)
        case .subscription:
            resetTrafficTracking(for: nil)
        }
        latest = YGMeasurement()
        samples.removeAll()
        measuredAt = nil
        rxRate = 0
        txRate = 0
        connectedSince = nil
        panelModel.telemetry.reset()
        liveProxyGroups = [:]
        proxyDelays = [:]
        let selectedNodeID: String? = {
            if case let .companyNode(nodeID, _) = target { return nodeID }
            return nil
        }()
        let targetSubID: String? = {
            if case let .subscription(subID, _) = target { return subID }
            return nil
        }()
        tunnel.onStatus = { [weak self, weak tunnel] sample in
            guard let self, let tunnel, self.localTunnel === tunnel,
                  self.pendingNodeID == nil, self.pendingSubscriptionID == nil else { return }
            let now = Date()
            let prevFresh = self.latest.hasFreshHandshake(at: now)
            let prevExitIP = self.latest.exitIP
            let prevMixedPort = self.latest.mixedPort
            let prevHttpPort = self.latest.httpPort
            let prevSocksPort = self.latest.socksPort
            let prevError = self.latest.error
            let prevDiagnostic = self.diagnostic
            let prevConnectedSince = self.connectedSince
            let prevLatencyMeasuredAt = self.latest.latencyMeasuredAt
            let prevUptime = self.measuredAt
            let prevNodeNotice = self.nodeNotice
            let prevTunActive = self.panelModel.state.tunActive
            let prevSysProxyActive = self.panelModel.state.systemProxyActive
            let prevPhase = self.panelModel.state.phase

            self.updateMetrics(sample)
            self.latest = sample

            // Push high-frequency telemetry directly to the isolated telemetry model.
            let didUpdateRate = (sample.rxRate != nil && sample.txRate != nil) || (self.measuredAt != prevUptime)
            let handshakeDate = sample.handshake.flatMap { $0 > 0 ? Date(timeIntervalSince1970: Double($0)) : nil }
            self.panelModel.telemetry.recordTrafficSample(
                rxRate: self.rxRate,
                txRate: self.txRate,
                rxBytes: sample.rxBytes ?? 0,
                txBytes: sample.txBytes ?? 0,
                handshakeDate: handshakeDate,
                appendHistory: didUpdateRate
            )
            if sample.latencyMeasuredAt != prevLatencyMeasuredAt, sample.latencyMeasuredAt != nil {
                let ms = sample.latencyMS.flatMap { $0 >= 0 ? $0 : nil }
                self.panelModel.telemetry.recordLatencySample(ms: ms, at: now)
            }

            let nowFresh = sample.hasFreshHandshake(at: now)
            if nowFresh {
                self.lastWakeAt = nil
                self.staleDisconnectedSince = nil
            }
            if nowFresh && self.connectedSince == nil {
                if let selectedNodeID, self.fallbackNodeID != nil {
                    self.fallbackNodeID = nil
                    self.store.rememberSelection(selectedNodeID)
                }
                if self.nodeNotice == Self.cloudConfigReconnectNotice
                    || self.nodeNotice == "当前公司订阅已更新，正在无缝重连…"
                    || self.nodeNotice?.hasPrefix("连接超时：检测到本机开启了其他代理的 TUN 模式") == true {
                    self.nodeNotice = nil
                }
                let establishedAt = Date()
                self.connectedSince = establishedAt
                self.panelModel.telemetry.connectedSince = establishedAt
                self.confirmedThisSession = true
                self.retryCount = 0
                self.subscriptionStore.setWasConnected(true)
                self.proxySuspendedForSwitch = false
                YGAuthClient.resetConnectionPools()
                if let targetSubID {
                    self.scheduleRefreshLiveProxyGroups(for: tunnel)
                    self.scheduleDelayedProviderRefresh(
                        for: tunnel,
                        subscriptionID: targetSubID,
                        generation: launchGen
                    )
                }
                if self.panelModel.settings.systemProxyEnabled {
                    let mixed = sample.mixedPort.flatMap { $0 > 0 ? $0 : nil }
                    let socks = mixed ?? sample.socksPort.flatMap { $0 > 0 ? $0 : nil }
                    let http = mixed ?? sample.httpPort.flatMap { $0 > 0 ? $0 : nil }
                    if let socks, let http {
                        let needsApply = !self.proxyApplied
                            || self.appliedSystemProxyPorts?.socks != socks
                            || self.appliedSystemProxyPorts?.http != http
                        let canRetryProxy = self.systemProxyRetryAfter.map { now >= $0 } ?? true
                        if needsApply && canRetryProxy {
                            Task { [weak self] in
                                guard let self, self.localTunnel === tunnel,
                                      self.connectionGeneration == launchGen,
                                      self.panelModel.settings.systemProxyEnabled else { return }
                                do {
                                    try await self.enableSystemProxy(
                                        socks: socks,
                                        http: http,
                                        expectedGeneration: launchGen
                                    )
                                    self.render()
                                } catch {
                                    self.systemProxyRetryAfter = Date().addingTimeInterval(self.systemProxyRetryCooldown)
                                    YGMihomoEngine.log.error("enable system proxy failed: \(error.localizedDescription, privacy: .public)")
                                    self.lastProblem = "设置系统代理失败（可在代理设置中安装后台服务免密接管）：\(error.localizedDescription)"
                                    self.render()
                                }
                            }
                        }
                    }
                }
            } else if self.connectedSince != nil && self.panelModel.settings.systemProxyEnabled && !self.enablingSystemProxy && !self.helperInstallDeclined {
                let canRetryProxy = self.systemProxyRetryAfter.map { now >= $0 } ?? true
                let mixed = sample.mixedPort.flatMap { $0 > 0 ? $0 : nil }
                let socks = mixed ?? sample.socksPort.flatMap { $0 > 0 ? $0 : nil }
                let http = mixed ?? sample.httpPort.flatMap { $0 > 0 ? $0 : nil }
                if canRetryProxy, let socks, let http,
                   (!self.proxyApplied || self.appliedSystemProxyPorts?.socks != socks || self.appliedSystemProxyPorts?.http != http) {
                    Task { [weak self] in
                        guard let self, self.localTunnel === tunnel,
                              self.connectionGeneration == launchGen,
                              self.panelModel.settings.systemProxyEnabled else { return }
                        do {
                            try await self.enableSystemProxy(
                                socks: socks,
                                http: http,
                                expectedGeneration: launchGen
                            )
                            self.render()
                        } catch {
                            self.systemProxyRetryAfter = Date().addingTimeInterval(self.systemProxyRetryCooldown)
                            YGMihomoEngine.log.error("retry enable system proxy failed: \(error.localizedDescription, privacy: .public)")
                            self.render()
                        }
                    }
                }
            }

            let nextPhase = self.resolveConnectionPhase(fresh: nowFresh).phase
            let nowTunActive = tunnel.isTunActive
            let nowSysProxyActive = self.proxyApplied && (self.proxyAppliedViaHelper || self.systemProxy.ownsSettings)
            let lowFrequencyChanged = nowFresh != prevFresh
                || nextPhase != prevPhase
                || sample.exitIP != prevExitIP
                || sample.mixedPort != prevMixedPort
                || sample.httpPort != prevHttpPort
                || sample.socksPort != prevSocksPort
                || sample.error != prevError
                || self.diagnostic != prevDiagnostic
                || (self.connectedSince == nil) != (prevConnectedSince == nil)
                || self.nodeNotice != prevNodeNotice
                || nowTunActive != prevTunActive
                || nowSysProxyActive != prevSysProxyActive

            if lowFrequencyChanged {
                self.render()
            } else if nextPhase == .connected {
                let nextMenuBarLatency = self.panelModel.telemetry.latestLatencyReading
                if nextMenuBarLatency != self.menuBarLatency {
                    self.menuBarLatency = nextMenuBarLatency
                    self.updateStatusItemTitle()
                }
            }
        }
        tunnel.onStop = { [weak self, weak tunnel] problem in
            guard let self, let tunnel, self.localTunnel === tunnel else { return }
            self.flushCloudTrafficInBackground(minimumTotalBytes: 1)
            self.resetTrafficTracking(for: nil)
            let switching = self.wantsConnection && (self.switchingID != nil || self.pendingSubscriptionID != nil)
            let reconnectingSamePorts = self.wantsConnection && self.restartRequested
            // Keep the system proxy across a node/subscription switch or same-port reconnect on unchanged ports:
            // tearing it down only opens a fail-open direct window and the next engine re-applies on any port change.
            let keepProxyForSwitch = (switching || reconnectingSamePorts)
                && self.proxyApplied
                && self.panelModel.settings.systemProxyEnabled
                && self.appliedSystemProxyPorts?.socks == self.panelModel.settings.effectiveSOCKSPort
                && self.appliedSystemProxyPorts?.http == self.panelModel.settings.effectiveHTTPPort
            if keepProxyForSwitch {
                self.proxySuspendedForSwitch = true
            }
            let didAlreadyCleanProxy = self.didAttemptDisconnectProxyCleanup
            self.didAttemptDisconnectProxyCleanup = false
            let needsProxyCleanup = !keepProxyForSwitch
                && !didAlreadyCleanProxy
                && (self.proxyApplied || self.proxyAppliedViaHelper || self.systemProxy.ownsSettings)
            let stopGen = self.connectionGeneration
            self.localTunnel = nil
            self.lastWakeAt = nil
            self.staleDisconnectedSince = nil
            self.systemProxyRetryAfter = nil
            self.latest = YGMeasurement()
            self.rxRate = 0
            self.txRate = 0
            self.samples.removeAll()
            self.connectedSince = nil
            self.panelModel.telemetry.reset()
            self.liveProxyGroups = [:]
            self.measuringProxyGroups.removeAll()
            self.measuringProxies.removeAll()
            self.liveGroupsRefreshTask?.cancel()
            self.liveGroupsRefreshTask = nil
            self.delayedProviderReplayTask?.cancel()
            self.delayedProviderReplayTask = nil
            self.statusTask?.cancel()
            self.message = nil
            self.lastProblem = problem ?? self.pendingStopProblem
            self.pendingStopProblem = nil
            if needsProxyCleanup {
                self.isDisconnecting = true
                self.render()
                Task { @MainActor [weak self] in
                    guard let self else { return }
                    var clearError: Error?
                    do {
                        try await self.disableSystemProxy(expectedGeneration: stopGen)
                    } catch {
                        clearError = error
                    }
                    self.isDisconnecting = false
                    if let clearError, self.connectionGeneration == stopGen {
                        self.showError("恢复系统代理失败", clearError)
                    }
                    guard self.connectionGeneration == stopGen, self.localTunnel == nil else {
                        self.render()
                        return
                    }
                    self.finishLocalTunnelStop(switching: switching)
                }
                return
            }
            self.finishLocalTunnelStop(switching: switching)
        }
        let requestedAt = Date()
        statusTask = Task { [weak self, weak tunnel] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(5))
                guard !Task.isCancelled, let self, let tunnel, self.localTunnel === tunnel else { return }
                if self.isSystemSleeping {
                    self.staleDisconnectedSince = nil
                    continue
                }
                let now = Date()
                let grace = self.wakeGraceInterval
                let inWakeGrace = self.lastWakeAt.map { now.timeIntervalSince($0) < grace } ?? false
                if self.fallbackNodeID != nil && now.timeIntervalSince(requestedAt) >= 75 {
                    if inWakeGrace { continue }
                    tunnel.stop(.handshakeTimeout)
                    return
                }
                let fresh = self.latest.hasFreshHandshake(at: now)
                if fresh {
                    self.lastWakeAt = nil
                    self.staleDisconnectedSince = nil
                } else if !inWakeGrace {
                    self.lastWakeAt = nil
                }
                if !fresh, self.connectedSince != nil, !self.reconnectEnabled {
                    if inWakeGrace {
                        self.staleDisconnectedSince = nil
                    } else if let since = self.staleDisconnectedSince {
                        if now.timeIntervalSince(since) >= grace {
                            self.staleDisconnectedSince = nil
                            self.wantsConnection = false
                            self.subscriptionStore.setWasConnected(false)
                            self.pendingStopProblem = "连接已中断，节点无响应，请重新连接"
                            tunnel.stop(.staleHandshake)
                            return
                        }
                    } else {
                        self.staleDisconnectedSince = now
                    }
                }
                if let reason = self.latest.watchdogReason(at: now, started: requestedAt,
                                                           established: self.connectedSince != nil, reconnect: self.reconnectEnabled) {
                    if reason == .staleHandshake && inWakeGrace {
                        let nextPhase = self.resolveConnectionPhase(fresh: fresh).phase
                        if nextPhase != self.panelModel.state.phase {
                            self.render()
                        }
                        continue
                    }
                    let foreignTun: String? = (reason == .handshakeTimeout && !panelModel.settings.tunEnabled)
                        ? await YGMihomoEngine.detectForeignTunConflict()
                        : nil
                    guard !Task.isCancelled, self.localTunnel === tunnel else { return }
                    if latest.hasFreshHandshake(at: Date()) {
                        lastWakeAt = nil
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
                let nextPhase = resolveConnectionPhase(fresh: fresh).phase
                if nextPhase != panelModel.state.phase {
                    render()
                }
            }
        }
        render()
        Task {
            do {
                let controlPlaneURL = authSession?.serverURL ?? YGAuthClient.savedServerURL
                switch target {
                case let .companyNode(nodeID, profile):
                    try await tunnel.start(
                        profile: profile,
                        settings: panelModel.settings,
                        nodeID: nodeID,
                        controlPlaneURL: controlPlaneURL
                    )
                case let .subscription(subID, parsed):
                    let saved = subscriptionStore.savedGroupSelections(for: subID)
                    try await tunnel.startSubscription(
                        subscriptionID: subID,
                        parsed: parsed,
                        settings: panelModel.settings,
                        savedGroupSelections: saved,
                        controlPlaneURL: controlPlaneURL
                    )
                    if localTunnel === tunnel {
                        await refreshLiveProxyGroups(for: tunnel)
                    }
                }
                render()
            } catch let portError as YGPortBusyError {
                if localTunnel === tunnel {
                    wantsConnection = false
                    subscriptionStore.setWasConnected(false)
                    tunnel.failStart(portError)
                    await handlePortBusy(portError, retry: { [weak self = self] in
                        guard let self,
                              self.connectionGeneration == launchGen,
                              self.localTunnel == nil else { return }
                        if let subID = targetSubID,
                           self.subscriptionStore.subscription(id: subID) == nil {
                            return
                        }
                        self.wantsConnection = true
                        self.startLocalTarget(target)
                    })
                }
            } catch let tunError as YGTunHelperError where tunError == .helperNotInstalled {
                if localTunnel === tunnel {
                    wantsConnection = false
                    subscriptionStore.setWasConnected(false)
                    tunnel.failStart(tunError)
                    if confirmTunHelperInstall() {
                        do {
                            try await installTunHelper()
                            guard self.connectionGeneration == launchGen,
                                  self.localTunnel == nil else { return }
                            if let subID = targetSubID,
                               self.subscriptionStore.subscription(id: subID) == nil {
                                return
                            }
                            wantsConnection = true
                            startLocalTarget(target)
                        } catch {
                            showError("安装后台服务失败", error)
                        }
                    }
                }
            } catch {
                if localTunnel === tunnel {
                    let report = wantsConnection && switchingID == nil && pendingSubscriptionID == nil && !confirmedThisSession && retryCount == 0
                    if report {
                        wantsConnection = false
                        subscriptionStore.setWasConnected(false)
                    }
                    tunnel.failStart(error)
                    if report { showError("连接失败", error) }
                }
            }
        }
    }

    private func finishLocalTunnelStop(switching: Bool) {
        if switching {
            continueSwitch()
            return
        }
        switchingSubscriptionID = nil
        if syncPendingActiveSubscriptionFromCacheIfNeeded() {
            scheduleRecovery()
            render()
        } else {
            reloadPendingActiveSubscriptionAfterStop()
        }
    }

    // MARK: - Subscriptions, Proxy Groups & State Persistence

    private static func settingsSection(fromPersisted raw: String) -> YGSettingsSection? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        return YGSettingsSection.allCases.first { $0.title == trimmed || $0.rawValue == trimmed }
    }

    private func restorePersistedUIState() {
        let persisted = subscriptionStore.loadState()
        panelModel.settingsPage = YGSettingsView.Page.fromPersisted(persisted.lastPage)
        if let restoredSection = Self.settingsSection(fromPersisted: persisted.lastSettingsTab) {
            panelModel.settingsScrollTarget = restoredSection
        }
    }

    private func bindNavigationPersistence() {
        navPersistCancellables.removeAll()
        panelModel.$settingsPage
            .dropFirst()
            .removeDuplicates()
            .sink { [weak self] page in
                guard let self else { return }
                self.subscriptionStore.setLastNavigation(page: page.rawValue)
                if page == .proxies {
                    self.refreshLiveProxyGroupsIfSubscriptionConnected()
                }
            }
            .store(in: &navPersistCancellables)
        panelModel.$settingsScrollTarget
            .dropFirst()
            .compactMap { $0 }
            .sink { [weak self] section in
                self?.subscriptionStore.setLastNavigation(settingsTab: section.title)
            }
            .store(in: &navPersistCancellables)
    }

    /// Synchronizes `activeSubscriptionParsed` from the store's latest cache when a disk update was
    /// deferred while Mihomo kept running the previous version.
    /// Returns `true` when `activeSubscriptionParsed` is ready (or no refresh is pending),
    /// and `false` when an async disk parse is required (in which case stale in-memory state is cleared).
    @discardableResult
    private func syncPendingActiveSubscriptionFromCacheIfNeeded() -> Bool {
        let activeSubID = subscriptionStore.state.activeSubscriptionID
        guard activeSubID != YGSubscriptionID.companyAssigned else {
            activeSubscriptionPendingRefreshID = nil
            return true
        }
        guard activeSubscriptionPendingRefreshID == activeSubID else {
            activeSubscriptionPendingRefreshID = nil
            return true
        }
        if let cached = subscriptionStore.cachedParsedSubscription(for: activeSubID) {
            activeSubscriptionParsed = cached
            activeSubscriptionPendingRefreshID = nil
            refreshPreviewSnapshotCache()
            return true
        }
        activeSubscriptionParsed = nil
        refreshPreviewSnapshotCache()
        return false
    }

    private func reloadPendingActiveSubscriptionAfterStop() {
        let activeSubID = subscriptionStore.state.activeSubscriptionID
        guard activeSubID != YGSubscriptionID.companyAssigned,
              subscriptionStore.subscription(id: activeSubID) != nil else {
            activeSubscriptionPendingRefreshID = nil
            scheduleRecovery()
            render()
            return
        }
        let gen = connectionGeneration
        if wantsConnection {
            lastProblem = "正在加载最新订阅…"
        }
        render()
        Task { @MainActor [weak self] in
            guard let self else { return }
            do {
                let parsed = try await self.subscriptionStore.parsedSubscription(for: activeSubID)
                guard gen == self.connectionGeneration,
                      self.localTunnel == nil,
                      self.subscriptionStore.state.activeSubscriptionID == activeSubID,
                      self.subscriptionStore.subscription(id: activeSubID) != nil else {
                    self.cleanupRetainedProxyIfIdle()
                    return
                }
                self.activeSubscriptionParsed = parsed
                self.activeSubscriptionPendingRefreshID = nil
                self.refreshPreviewSnapshotCache()
                if self.wantsConnection {
                    self.lastProblem = nil
                    self.scheduleRecovery()
                } else {
                    self.cleanupRetainedProxyIfIdle(expectedGeneration: gen)
                }
                self.render()
            } catch {
                guard gen == self.connectionGeneration else {
                    self.cleanupRetainedProxyIfIdle()
                    return
                }
                self.activeSubscriptionPendingRefreshID = nil
                self.wantsConnection = false
                self.restartRequested = false
                self.subscriptionStore.setWasConnected(false)
                self.subscriptionError = error.localizedDescription
                self.cleanupRetainedProxyIfIdle(expectedGeneration: gen)
                self.render()
            }
        }
    }

    private func loadActiveSubscriptionIfNeeded() async {
        let activeID = subscriptionStore.state.activeSubscriptionID
        guard activeID != YGSubscriptionID.companyAssigned else {
            activeSubscriptionParsed = nil
            activeSubscriptionPendingRefreshID = nil
            subscriptionError = nil
            refreshPreviewSnapshotCache()
            return
        }
        guard subscriptionStore.subscription(id: activeID) != nil else {
            subscriptionStore.setActiveSubscription(YGSubscriptionID.companyAssigned)
            activeSubscriptionParsed = nil
            activeSubscriptionPendingRefreshID = nil
            subscriptionError = nil
            refreshPreviewSnapshotCache()
            return
        }
        let gen = connectionGeneration
        do {
            let parsed = try await subscriptionStore.parsedSubscription(for: activeID)
            guard gen == connectionGeneration,
                  localTunnel?.isSubscriptionMode != true,
                  subscriptionStore.state.activeSubscriptionID == activeID,
                  subscriptionStore.subscription(id: activeID) != nil else {
                return
            }
            activeSubscriptionParsed = parsed
            activeSubscriptionPendingRefreshID = nil
            subscriptionError = nil
            refreshPreviewSnapshotCache()
        } catch {
            guard gen == connectionGeneration,
                  localTunnel?.isSubscriptionMode != true,
                  subscriptionStore.state.activeSubscriptionID == activeID else {
                return
            }
            activeSubscriptionParsed = nil
            activeSubscriptionPendingRefreshID = nil
            subscriptionError = error.localizedDescription
            refreshPreviewSnapshotCache()
        }
    }

    private func retryLoadActiveSubscription() {
        let activeID = subscriptionStore.state.activeSubscriptionID
        guard activeID != YGSubscriptionID.companyAssigned else { return }
        subscriptionStore.invalidateCache(for: activeID)
        subscriptionError = nil
        render()
        Task { @MainActor [weak self] in
            guard let self else { return }
            await self.loadActiveSubscriptionIfNeeded()
            self.render()
        }
    }

    private func activeConnectionTarget() -> ConnectionTarget? {
        let activeID = subscriptionStore.state.activeSubscriptionID
        if activeID == YGSubscriptionID.companyAssigned {
            guard let selected = catalog.selected, !selected.isMaintenance, let profile = selected.profile else {
                return nil
            }
            return .companyNode(nodeID: selected.id, profile: profile)
        }
        guard let parsed = activeSubscriptionParsed else { return nil }
        return .subscription(id: activeID, parsed: parsed)
    }

    private func buildCompanySubscriptionUsage() -> YGSubscriptionUsage? {
        let cloudNodes = catalog.nodes.filter { $0.isCloudManaged == true }
        var totalUpload: UInt64 = 0
        var totalDownload: UInt64 = 0
        var totalQuota: UInt64 = 0
        var hasAnyNodeTraffic = false
        for node in cloudNodes {
            if let mt = node.monthlyTraffic {
                hasAnyNodeTraffic = true
                totalUpload = totalUpload.addingReportingOverflow(mt.txBytes).partialValue
                totalDownload = totalDownload.addingReportingOverflow(mt.rxBytes).partialValue
                totalQuota = totalQuota.addingReportingOverflow(mt.monthlyQuotaBytes).partialValue
            } else if let q = node.monthlyQuotaBytes, q > 0 {
                totalQuota = totalQuota.addingReportingOverflow(q).partialValue
            }
        }
        if !hasAnyNodeTraffic, let userTraffic = authSession?.monthlyTraffic ?? authSession?.user.monthlyTraffic {
            totalUpload = userTraffic.txBytes
            totalDownload = userTraffic.rxBytes
        }
        let expireAt = YGAuthClient.parseISO8601(authSession?.user.expiresAt)
        if totalUpload == 0 && totalDownload == 0 && totalQuota == 0 && expireAt == nil {
            return nil
        }
        return YGSubscriptionUsage(
            uploadBytes: totalUpload,
            downloadBytes: totalDownload,
            totalBytes: totalQuota,
            expireAt: expireAt
        )
    }

    private func selectSubscription(_ id: String) {
        guard startupComplete, !applyingSettings, !isDisconnecting, switchingSubscriptionID == nil else { return }
        guard id != subscriptionStore.state.activeSubscriptionID else { return }
        guard id == YGSubscriptionID.companyAssigned || subscriptionStore.subscription(id: id) != nil else { return }

        subscriptionError = nil
        nodeNotice = nil

        if id == YGSubscriptionID.companyAssigned {
            applySubscriptionSelection(id: id, parsed: nil)
            return
        }

        if let cached = subscriptionStore.cachedParsedSubscription(for: id) {
            applySubscriptionSelection(id: id, parsed: cached)
            return
        }

        let gen = bumpConnectionGeneration()
        switchingSubscriptionID = id
        render()
        Task { @MainActor [weak self] in
            guard let self else { return }
            do {
                let parsed = try await self.subscriptionStore.parsedSubscription(for: id)
                guard gen == self.connectionGeneration,
                      self.switchingSubscriptionID == id,
                      self.subscriptionStore.subscription(id: id) != nil else {
                    return
                }
                self.switchingSubscriptionID = nil
                self.applySubscriptionSelection(id: id, parsed: parsed)
            } catch {
                guard gen == self.connectionGeneration else { return }
                self.switchingSubscriptionID = nil
                self.subscriptionError = error.localizedDescription
                self.render()
            }
        }
    }

    private func applySubscriptionSelection(id: String, parsed: YGYAMLSubscriptionParseResult?) {
        bumpConnectionGeneration()
        subscriptionStore.setActiveSubscription(id)
        activeSubscriptionParsed = parsed
        activeSubscriptionPendingRefreshID = nil
        liveProxyGroups = [:]
        proxyDelays = [:]
        measuringProxyGroups.removeAll()
        measuringProxies.removeAll()
        subscriptionError = nil
        refreshPreviewSnapshotCache()

        let wasActive = localTunnel != nil || retryTask != nil || (tunnelActive && status != .disconnecting)
        if wasActive {
            retryTask?.cancel()
            retryTask = nil
            restartRequested = false
            pendingNodeID = nil
            fallbackNodeID = nil
            wantsConnection = true
            pendingSubscriptionID = id
            switchingSubscriptionID = id
            if let tunnel = localTunnel {
                flushCloudTrafficInBackground(minimumTotalBytes: 1)
                render()
                tunnel.stop(.nodeSwitch)
            } else if tunnelActive {
                manager?.connection.stopVPNTunnel()
                render()
            } else {
                continueSwitch()
            }
        } else {
            render()
        }
    }

    private func importRemoteSubscription(urlString: String, viaProxy: Bool) async throws -> YGSubscriptionRecord {
        let localPort: Int? = viaProxy ? activeLocalHTTPProxyPort() : nil
        var record = try await subscriptionStore.importRemoteURL(urlString, viaProxyPort: localPort)
        // Preserve user's "fetch via proxy" preference even when imported via direct fallback while disconnected.
        if viaProxy && !record.fetchViaProxy {
            subscriptionStore.updateState { state in
                if let idx = state.subscriptions.firstIndex(where: { $0.id == record.id }) {
                    state.subscriptions[idx].fetchViaProxy = true
                }
            }
            record.fetchViaProxy = true
        }
        subscriptionError = nil
        render()
        return record
    }

    private func toggleSubscriptionFetchViaProxy(id: String) {
        subscriptionStore.updateState { state in
            guard let idx = state.subscriptions.firstIndex(where: { $0.id == id && $0.source == .localURL }) else { return }
            state.subscriptions[idx].fetchViaProxy.toggle()
        }
        render()
    }

    private func importLocalSubscriptionFile() async throws -> YGSubscriptionRecord? {
        let panel = NSOpenPanel()
        panel.title = "导入本地 Clash / Mihomo 订阅"
        panel.message = "选择完整的 .yaml 或 .yml 订阅配置文件（保留全部分流规则与代理组）。"
        panel.prompt = "导入订阅"
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.allowedContentTypes = Self.allowedYAMLTypes()
        menuPanel.dismiss()
        bringForward()
        guard panel.runModal() == .OK, let url = panel.url else {
            throw CancellationError()
        }
        let record = try await subscriptionStore.importLocalFile(at: url)
        subscriptionError = nil
        render()
        return record
    }

    private func refreshSubscription(id: String) async throws {
        if id == YGSubscriptionID.companyAssigned || subscriptionStore.subscription(id: id)?.source == .companyImported {
            _ = try await syncAccountNow(userInitiated: true)
            return
        }
        guard !refreshingSubscriptionIDs.contains(id) else { return }
        guard let existing = subscriptionStore.subscription(id: id) else {
            throw YGSubscriptionError.subscriptionNotFound
        }
        let previousHash = existing.contentHash
        let isActiveSub = (subscriptionStore.state.activeSubscriptionID == id)
        var fallbackPreviousParsed: YGYAMLSubscriptionParseResult? = isActiveSub
            ? (activeSubscriptionParsed ?? subscriptionStore.cachedParsedSubscription(for: id))
            : nil
        refreshingSubscriptionIDs.insert(id)
        subscriptionError = nil
        render()
        defer {
            refreshingSubscriptionIDs.remove(id)
            render()
        }
        if isActiveSub, fallbackPreviousParsed == nil {
            fallbackPreviousParsed = try? await subscriptionStore.parsedSubscription(for: id)
        }
        let proxyPort: Int? = existing.fetchViaProxy ? activeLocalHTTPProxyPort() : nil
        let updated = try await subscriptionStore.refreshRemoteSubscription(id: id, viaProxyPort: proxyPort)
        if subscriptionStore.state.activeSubscriptionID == id,
           subscriptionStore.subscription(id: id) != nil {
            let parseGen = connectionGeneration
            let refreshedParsed: YGYAMLSubscriptionParseResult?
            if let cached = subscriptionStore.cachedParsedSubscription(for: id) {
                refreshedParsed = cached
            } else {
                refreshedParsed = try? await subscriptionStore.parsedSubscription(for: id)
            }
            guard parseGen == connectionGeneration,
                  subscriptionStore.state.activeSubscriptionID == id,
                  subscriptionStore.subscription(id: id) != nil else {
                return
            }
            let activeConnection = tunnelActive || retryTask != nil
            let runningActiveSub = activeConnection && localTunnel?.isSubscriptionMode == true
            let contentChanged = (updated.contentHash != previousHash)
            let hadPendingRefresh = (activeSubscriptionPendingRefreshID == id)
            if runningActiveSub {
                guard contentChanged || hadPendingRefresh else {
                    render()
                    return
                }
                let liveSelectionsSnapshot: [String: String] = liveProxyGroups.reduce(into: [:]) { acc, pair in
                    if let now = pair.value.now, !now.isEmpty {
                        acc[pair.key] = now
                    }
                }
                let runningBaseline = activeSubscriptionParsed ?? fallbackPreviousParsed
                let requiresReconnect = refreshedParsed.map { parsed in
                    YGSubscriptionStore.subscriptionUpdateRequiresReconnect(
                        previous: runningBaseline,
                        updated: parsed,
                        savedSelections: subscriptionStore.savedGroupSelections(for: id),
                        liveGroupSelections: liveSelectionsSnapshot
                    )
                } ?? true
                // Keep `activeSubscriptionParsed` and preview snapshot aligned with the running Mihomo process;
                // reconnect or the next connection will load the refreshed YAML from disk/cache.
                activeSubscriptionPendingRefreshID = id
                if requiresReconnect {
                    if switchingID == nil && switchingSubscriptionID == nil && !applyingSettings && message == nil && wantsConnection {
                        reconnectActiveConnection(notice: "订阅「\(updated.name)」已更新，正在无缝重连…")
                    } else {
                        nodeNotice = "订阅「\(updated.name)」已更新，重新连接后生效。"
                    }
                } else {
                    nodeNotice = "订阅已刷新，下次连接生效。"
                }
            } else {
                activeSubscriptionParsed = refreshedParsed
                activeSubscriptionPendingRefreshID = nil
                refreshPreviewSnapshotCache()
            }
        }
        render()
    }

    private func renameSubscription(id: String, name: String) throws {
        try subscriptionStore.renameSubscription(id: id, name: name)
        render()
    }

    private func deleteSubscription(id: String) throws {
        guard switchingSubscriptionID == nil, pendingSubscriptionID == nil else {
            throw YGTunnelError("正在切换订阅，请等切换完成后再删除。")
        }
        let removedActive = try subscriptionStore.deleteLocalSubscription(id: id)
        bumpConnectionGeneration()
        if removedActive {
            activeSubscriptionParsed = nil
            activeSubscriptionPendingRefreshID = nil
            liveProxyGroups = [:]
            proxyDelays = [:]
            refreshPreviewSnapshotCache()
            if tunnelActive || retryTask != nil {
                disconnectActiveTunnel(notice: "已删除当前订阅并断开连接，已回退至「公司分配」。")
            } else {
                nodeNotice = "已删除当前订阅并回退至「公司分配」。"
            }
        }
        render()
    }

    private func selectProxyInGroup(group: String, proxy: String) {
        let subID = subscriptionStore.state.activeSubscriptionID
        guard subID != YGSubscriptionID.companyAssigned else { return }
        let previousSaved = subscriptionStore.savedGroupSelections(for: subID)[group]
        subscriptionStore.setGroupSelection(subscriptionID: subID, group: group, proxy: proxy)

        if let existing = liveProxyGroups[group] {
            liveProxyGroups[group] = YGLiveProxyGroupState(
                name: existing.name,
                type: existing.type,
                now: proxy,
                all: existing.all,
                delays: existing.delays
            )
        }
        render()

        guard let tunnel = localTunnel, tunnel.isSubscriptionMode else { return }
        let gen = connectionGeneration
        Task { @MainActor [weak self, weak tunnel] in
            guard let self, let tunnel, self.localTunnel === tunnel, self.connectionGeneration == gen else { return }
            do {
                let liveGroups = try await tunnel.selectProxy(group: group, proxy: proxy)
                guard self.localTunnel === tunnel, self.connectionGeneration == gen else { return }
                YGAuthClient.resetConnectionPools()
                if let liveGroups, !liveGroups.isEmpty {
                    self.applyLiveProxyGroups(liveGroups)
                } else {
                    await self.refreshLiveProxyGroups(for: tunnel)
                }
            } catch {
                guard self.localTunnel === tunnel, self.connectionGeneration == gen else { return }
                await self.refreshLiveProxyGroups(for: tunnel)
                guard self.localTunnel === tunnel, self.connectionGeneration == gen,
                      self.subscriptionStore.state.activeSubscriptionID == subID else { return }
                if let liveNow = self.liveProxyGroups[group]?.now, !liveNow.isEmpty {
                    self.subscriptionStore.setGroupSelection(subscriptionID: subID, group: group, proxy: liveNow)
                } else if let previousSaved, !previousSaved.isEmpty {
                    self.subscriptionStore.setGroupSelection(subscriptionID: subID, group: group, proxy: previousSaved)
                } else {
                    self.subscriptionStore.updateState { state in
                        state.groupSelections[subID]?.removeValue(forKey: group)
                    }
                }
                self.nodeNotice = "切换「\(group)」至「\(proxy)」失败，已恢复原选区：\(error.localizedDescription)"
                self.render()
            }
        }
    }

    private func measureProxyGroup(group: String, candidates: [String]) {
        guard let tunnel = localTunnel, tunnel.isSubscriptionMode else {
            nodeNotice = "请先连接当前订阅后再进行测速。"
            render()
            return
        }
        let testableCandidates = candidates.filter { !VPNPanelState.isBuiltinAction($0) }
        guard !testableCandidates.isEmpty else { return }
        guard !measuringProxyGroups.contains(group) else { return }
        measuringProxyGroups.insert(group)
        render()
        let skipNames = activeSubscriptionParsed?.proxyGroupNames ?? []
        Task { @MainActor [weak self, weak tunnel] in
            guard let self, let tunnel else { return }
            let results = await tunnel.measureGroupDelays(
                group: group,
                candidates: testableCandidates,
                skipTimeoutNames: skipNames
            )
            guard self.localTunnel === tunnel else { return }
            await self.refreshLiveProxyGroups(for: tunnel)
            guard self.localTunnel === tunnel else { return }
            for (name, delay) in results {
                guard !VPNPanelState.isBuiltinAction(name) else { continue }
                self.proxyDelays[name] = delay
            }
            self.measuringProxyGroups.remove(group)
            self.render()
        }
    }

    private func measureSingleProxy(name: String) {
        guard !VPNPanelState.isBuiltinAction(name) else { return }
        guard let tunnel = localTunnel, tunnel.isSubscriptionMode else {
            nodeNotice = "请先连接当前订阅后再进行测速。"
            render()
            return
        }
        guard !measuringProxies.contains(name) else { return }
        measuringProxies.insert(name)
        render()
        Task { @MainActor [weak self, weak tunnel] in
            guard let self, let tunnel else { return }
            let result = await tunnel.measureProxyDelay(name: name)
            guard self.localTunnel === tunnel else { return }
            if let result {
                self.proxyDelays[name] = result
            }
            self.measuringProxies.remove(name)
            self.render()
        }
    }

    private func refreshLiveProxyGroupsIfSubscriptionConnected() {
        guard let tunnel = localTunnel, tunnel.isSubscriptionMode else { return }
        scheduleRefreshLiveProxyGroups(for: tunnel)
    }

    private func scheduleRefreshLiveProxyGroups(for tunnel: YGMihomoEngine) {
        liveGroupsRefreshTask?.cancel()
        liveGroupsRefreshTask = Task { @MainActor [weak self, weak tunnel] in
            guard let self, let tunnel else { return }
            await self.refreshLiveProxyGroups(for: tunnel)
        }
    }

    private func scheduleDelayedProviderRefresh(
        for tunnel: YGMihomoEngine,
        subscriptionID: String,
        generation: UInt64
    ) {
        delayedProviderReplayTask?.cancel()
        delayedProviderReplayTask = Task { @MainActor [weak self, weak tunnel] in
            // Refresh at +3s and +10s after connect so async proxy-providers load & saved select choices replay.
            for intervalSeconds in [3, 7] {
                do {
                    try await Task.sleep(for: .seconds(intervalSeconds))
                } catch {
                    return
                }
                guard !Task.isCancelled,
                      let self, let tunnel,
                      self.localTunnel === tunnel,
                      self.connectionGeneration == generation,
                      self.subscriptionStore.state.activeSubscriptionID == subscriptionID else {
                    return
                }
                await self.refreshLiveProxyGroups(for: tunnel)
                guard !Task.isCancelled,
                      self.localTunnel === tunnel,
                      self.connectionGeneration == generation,
                      self.subscriptionStore.state.activeSubscriptionID == subscriptionID else {
                    return
                }
                let saved = self.subscriptionStore.savedGroupSelections(for: subscriptionID)
                guard !saved.isEmpty else { continue }
                let parsedGroupsByName = Dictionary(
                    uniqueKeysWithValues: (self.activeSubscriptionParsed?.proxyGroups ?? []).map { ($0.name, $0) }
                )
                var toReplay: [String: String] = [:]
                for (groupName, targetProxy) in saved where !targetProxy.isEmpty {
                    if let parsedGroup = parsedGroupsByName[groupName],
                       parsedGroup.type.lowercased() != "select" {
                        continue
                    }
                    guard let live = self.liveProxyGroups[groupName],
                          live.all.contains(targetProxy),
                          live.now != targetProxy else {
                        continue
                    }
                    toReplay[groupName] = targetProxy
                }
                if !toReplay.isEmpty {
                    await tunnel.replaySavedSelections(toReplay)
                    guard !Task.isCancelled,
                          self.localTunnel === tunnel,
                          self.connectionGeneration == generation else {
                        return
                    }
                    await self.refreshLiveProxyGroups(for: tunnel)
                }
            }
        }
    }

    private func refreshLiveProxyGroups(for tunnel: YGMihomoEngine) async {
        let fetched = await tunnel.fetchLiveProxyGroups()
        guard localTunnel === tunnel else { return }
        applyLiveProxyGroups(fetched)
    }

    private func applyLiveProxyGroups(_ fetched: [String: YGLiveProxyGroupState]) {
        liveProxyGroups = fetched
        var uniquePositiveDelays: [String: Int] = [:]
        for group in fetched.values {
            for (proxyName, ms) in group.delays where ms > 0 {
                if uniquePositiveDelays[proxyName] == nil {
                    uniquePositiveDelays[proxyName] = ms
                }
            }
        }
        for (proxyName, ms) in uniquePositiveDelays {
            guard !VPNPanelState.isBuiltinAction(proxyName) else { continue }
            proxyDelays[proxyName] = .ms(ms)
        }
        render()
    }

    private func toggleGroupCollapsed(_ groupName: String) {
        let subID = subscriptionStore.state.activeSubscriptionID
        var set = Set(subscriptionStore.state.collapsedGroups[subID] ?? [])
        if set.contains(groupName) {
            set.remove(groupName)
        } else {
            set.insert(groupName)
        }
        subscriptionStore.setCollapsedGroups(Array(set), for: subID)
        render()
    }

    private func setProxyCategoryFilter(_ category: YGProxyGroupCategory) {
        subscriptionStore.setProxyViewOptions(categoryFilter: category.rawValue)
        render()
    }

    private func setProxySortMode(_ mode: String) {
        let resolved = (mode == "latency") ? "latency" : "default"
        subscriptionStore.setProxyViewOptions(sortMode: resolved)
        render()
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
        let serverAddress = parsed.peers.compactMap(\.endpoint).first?.stringRepresentation ?? "意构加速"
        let previous = target.protocolConfiguration as? NETunnelProviderProtocol
        if !target.isEnabled || previous?.serverAddress != serverAddress {
            let settings = NETunnelProviderProtocol()
            settings.providerBundleIdentifier = providerID
            settings.serverAddress = serverAddress
            target.protocolConfiguration = settings
            target.localizedDescription = "意构加速"
            target.isEnabled = true
            try await target.saveToPreferences()
            try await target.loadFromPreferences()
        }
        guard let session = target.connection as? NETunnelProviderSession else { throw VPNError.noSession }
        manager = target
        if target.connection.status == .connected {
            subscriptionStore.setWasConnected(true)
            return
        }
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
        alert.informativeText = "「\(occupant.name)」\(pidSuffix)正在监听本地端口 127.0.0.1:\(occupant.port)。你可以关闭该端口占用并继续连接，或修改意构加速的监听端口。"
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
                showError("无法关闭端口占用", YGTunnelError("「\(occupant.name)」以管理员权限运行，请先在「\(occupant.name)」中关闭内核或代理，或点击「修改端口」更换意构加速监听端口。"))
            } else {
                showError("端口未释放", YGTunnelError("端口 \(occupant.port) 在 3 秒内仍未释放（可能被主程序重新拉起），请在「\(occupant.name)」中关闭内核或代理，或更换端口后重试。"))
            }
        case .alertSecondButtonReturn:
            let startPort = occupant.port + 1
            let suggested = await Task.detached(priority: .userInitiated) {
                ClashControl.nextAvailablePort(startingFrom: startPort)
            }.value
            panelModel.openSettings(section: .proxy, portPrefill: suggested)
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

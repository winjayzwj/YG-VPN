import AppKit
import Network
import ServiceManagement
import SwiftUI
import UniformTypeIdentifiers

struct YGRule: Codable, Equatable, Sendable {
    var kind: String = "suffix"
    var value: String = ""
    var action: String = "proxy"
}

enum YGRuleSource: String, Codable, CaseIterable, Equatable, Sendable {
    case builtin
    case clashSnapshot
    case custom

    var title: String {
        switch self {
        case .builtin: return "自动分流"
        case .clashSnapshot: return "Clash 规则"
        case .custom: return "自定义"
        }
    }
}

struct YGSettings: Codable, Equatable, Sendable {
    var mode: String = "rule"
    var rules: [YGRule] = [
        YGRule(kind: "cidr", value: "10.0.0.0/8", action: "direct"),
        YGRule(kind: "cidr", value: "172.16.0.0/12", action: "direct"),
        YGRule(kind: "cidr", value: "192.168.0.0/16", action: "direct"),
        YGRule(kind: "suffix", value: "local", action: "direct")
    ]
    var fallback: String = "proxy"
    var proxyEnabled: Bool = true
    var systemProxyEnabled: Bool = false
    var tunEnabled: Bool = false
    var socksPort: Int? = nil
    var httpPort: Int? = nil
    var mixedPort: Int? = 7897
    var ruleSource: YGRuleSource = .builtin
    var aiAppsViaVPN: Bool = true

    var useClashRules: Bool {
        get { ruleSource == .clashSnapshot }
        set { ruleSource = newValue ? .clashSnapshot : .custom }
    }

    var effectiveHTTPPort: Int? { mixedPort ?? httpPort }
    var effectiveSOCKSPort: Int? { mixedPort ?? socksPort }
}

extension YGSettings {
    private enum CodingKeys: String, CodingKey {
        case mode, rules, fallback, proxyEnabled, systemProxyEnabled
        case tunEnabled, autoCloseClashParty
        case socksPort, httpPort, mixedPort
        case ruleSource, useClashRules, aiAppsViaVPN
    }

    init(from decoder: Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        let isModern = values.contains(.ruleSource) || values.contains(.tunEnabled) || values.contains(.autoCloseClashParty)
        mode = try values.decodeIfPresent(String.self, forKey: .mode) ?? mode
        rules = try values.decodeIfPresent([YGRule].self, forKey: .rules) ?? rules
        fallback = try values.decodeIfPresent(String.self, forKey: .fallback) ?? fallback
        proxyEnabled = try values.decodeIfPresent(Bool.self, forKey: .proxyEnabled) ?? proxyEnabled
        systemProxyEnabled = try values.decodeIfPresent(Bool.self, forKey: .systemProxyEnabled) ?? systemProxyEnabled
        tunEnabled = try values.decodeIfPresent(Bool.self, forKey: .tunEnabled) ?? tunEnabled
        // Decode legacy autoCloseClashParty key if present, then discard.
        _ = try values.decodeIfPresent(Bool.self, forKey: .autoCloseClashParty)
        aiAppsViaVPN = try values.decodeIfPresent(Bool.self, forKey: .aiAppsViaVPN) ?? aiAppsViaVPN

        func validPort(_ key: CodingKeys) throws -> Int? {
            guard let port = try values.decodeIfPresent(Int.self, forKey: key), (1...65535).contains(port) else {
                return nil
            }
            return port
        }
        let decodedSocks = try validPort(.socksPort)
        let decodedHttp = try validPort(.httpPort)
        let decodedMixed = try validPort(.mixedPort)

        if isModern {
            socksPort = decodedSocks
            httpPort = decodedHttp
            mixedPort = decodedMixed
        } else if decodedMixed != nil || decodedSocks != nil || decodedHttp != nil {
            socksPort = decodedSocks
            httpPort = decodedHttp
            mixedPort = decodedMixed
        }

        if let decodedSource = try values.decodeIfPresent(YGRuleSource.self, forKey: .ruleSource) {
            ruleSource = decodedSource
        } else if let legacyUseClash = try values.decodeIfPresent(Bool.self, forKey: .useClashRules) {
            ruleSource = legacyUseClash ? .builtin : .custom
        }
    }

    func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(mode, forKey: .mode)
        try container.encode(rules, forKey: .rules)
        try container.encode(fallback, forKey: .fallback)
        try container.encode(proxyEnabled, forKey: .proxyEnabled)
        try container.encode(systemProxyEnabled, forKey: .systemProxyEnabled)
        try container.encode(tunEnabled, forKey: .tunEnabled)
        try container.encodeIfPresent(socksPort, forKey: .socksPort)
        try container.encodeIfPresent(httpPort, forKey: .httpPort)
        try container.encodeIfPresent(mixedPort, forKey: .mixedPort)
        try container.encode(ruleSource, forKey: .ruleSource)
        try container.encode(aiAppsViaVPN, forKey: .aiAppsViaVPN)
    }
}

private struct YGPortDraft: Equatable {
    var mixed: String
    var socks: String
    var http: String

    init(_ settings: YGSettings) {
        mixed = settings.mixedPort.map { String($0) } ?? ""
        socks = settings.socksPort.map { String($0) } ?? ""
        http = settings.httpPort.map { String($0) } ?? ""
    }

    struct InputError: LocalizedError {
        let message: String
        var errorDescription: String? { message }
    }

    func applying(to settings: YGSettings) throws -> YGSettings {
        func optionalPort(_ input: String, _ name: String) throws -> Int? {
            let text = input.trimmingCharacters(in: .whitespacesAndNewlines)
            if text.isEmpty { return nil }
            guard text.utf8.allSatisfy({ (48...57).contains($0) }),
                  let number = Int(text), (1...65535).contains(number) else {
                throw InputError(message: "\(name)端口须填写 1 至 65535 的整数。")
            }
            return number
        }

        var updated = settings
        updated.mixedPort = try optionalPort(mixed, "混合")
        updated.socksPort = try optionalPort(socks, "SOCKS5 ")
        updated.httpPort = try optionalPort(http, "HTTP ")

        if !updated.proxyEnabled && !updated.tunEnabled {
            throw InputError(message: "请至少开启「本地代理」或「TUN 模式」之一。")
        }
        if updated.proxyEnabled && updated.mixedPort == nil && updated.socksPort == nil && updated.httpPort == nil {
            throw InputError(message: "开启本地代理时，请至少填写一个端口（推荐混合端口 7897）。")
        }
        if updated.proxyEnabled && updated.systemProxyEnabled && updated.mixedPort == nil &&
            (updated.socksPort == nil || updated.httpPort == nil) {
            throw InputError(message: "开启系统代理时，请填写混合端口，或同时填写 SOCKS5 与 HTTP 端口。")
        }
        if let mixed = updated.mixedPort {
            if mixed == updated.socksPort {
                throw InputError(message: "混合端口与 SOCKS5 端口重复，请换一个端口。")
            }
            if mixed == updated.httpPort {
                throw InputError(message: "混合端口与 HTTP 端口重复，请换一个端口。")
            }
        }
        if let socks = updated.socksPort, let http = updated.httpPort, socks == http {
            throw InputError(message: "SOCKS5 与 HTTP 端口重复，请为两者填写不同的端口。")
        }
        return updated
    }
}

private struct YGSettingsSectionOffsetKey: PreferenceKey {
    static var defaultValue: [YGSettingsSection: CGFloat] = [:]

    static func reduce(value: inout [YGSettingsSection: CGFloat], nextValue: () -> [YGSettingsSection: CGFloat]) {
        value.merge(nextValue(), uniquingKeysWith: { _, new in new })
    }
}

private struct YGSettingsGroup<Rows: View>: View {
    @ViewBuilder let rows: () -> Rows

    var body: some View {
        VStack(alignment: .leading, spacing: 0, content: rows)
            .padding(.horizontal, 12)
            .modifier(YGCard(radius: 12))
    }
}

@MainActor
struct YGSettingsView: View {
    @ObservedObject var model: VPNPanelModel
    let onSelect: ((String) -> Void)?
    let onImport: ((String) -> Void)?
    let onMeasure: (Bool) -> Void
    let onToggle: (() -> Void)?
    let onSaveNode: ((VPNNodeDraft) throws -> Void)?
    let onDelete: (String) -> Void
    let onApply: (YGSettings) async throws -> Void
    let onSyncClashRules: (() async throws -> Void)?
    let onInstallTunHelper: (() async throws -> Void)?
    let onUninstallTunHelper: (() async throws -> Void)?
    let onQuickToggleSystemProxy: (() -> Void)?
    let onQuickToggleTun: (() -> Void)?
    let onExportNode: ((String) -> Void)?
    let onUpdateGeoData: (() async throws -> YGGeoDataUpdateResult)?
    let onImportYAML: (() -> Void)?
    let onImportLocalConfig: (() -> Void)?
    let onImportYAMLRules: (() async throws -> Void)?
    let onLogin: ((String, String, String, Bool) async throws -> YGAuthSession)?
    let onSyncAccount: (() async throws -> YGCloudSyncSummary)?
    let onRevokeDevice: ((String) async throws -> Void)?
    let onUpdateProfile: ((String?, String?) async throws -> Void)?
    let onChangePassword: ((String, String) async throws -> Int)?
    let onLogoutAccount: (() async -> Void)?
    let onToggleAutoSync: ((Bool) -> Void)?
    let onRefreshNodes: (() -> Void)?
    let onAutoSyncRequested: (() -> Void)?
    let onDeleteGroup: ((String) -> Void)?
    let onSelectSubscription: ((String) -> Void)?
    let onImportRemoteSubscription: ((String, Bool) async throws -> YGSubscriptionRecord)?
    let onImportLocalSubscription: (() async throws -> YGSubscriptionRecord?)?
    let onRefreshSubscription: ((String) async throws -> Void)?
    let onRenameSubscription: ((String, String) throws -> Void)?
    let onDeleteSubscription: ((String) throws -> Void)?
    let onToggleFetchViaProxy: ((String) -> Void)?
    let onRetryLoadSubscription: (() -> Void)?
    let onSelectProxyInGroup: ((String, String) -> Void)?
    let onMeasureProxyGroup: ((String, [String]) -> Void)?
    let onMeasureSingleProxy: ((String) -> Void)?
    let onToggleGroupCollapsed: ((String) -> Void)?
    let onSetProxyCategoryFilter: ((YGProxyGroupCategory) -> Void)?
    let onSetProxySortMode: ((String) -> Void)?
    let onSettingsSectionChanged: ((YGSettingsSection) -> Void)?
    let onProxiesPageAppeared: (() -> Void)?

    init(model: VPNPanelModel,
         onSelect: ((String) -> Void)? = nil,
         onImport: ((String) -> Void)? = nil,
         onMeasure: @escaping (Bool) -> Void = { _ in },
         onToggle: (() -> Void)? = nil,
         onSaveNode: ((VPNNodeDraft) throws -> Void)? = nil,
         onDelete: @escaping (String) -> Void = { _ in },
         onApply: @escaping (YGSettings) async throws -> Void,
         onSyncClashRules: (() async throws -> Void)? = nil,
         onInstallTunHelper: (() async throws -> Void)? = nil,
         onUninstallTunHelper: (() async throws -> Void)? = nil,
         onQuickToggleSystemProxy: (() -> Void)? = nil,
         onQuickToggleTun: (() -> Void)? = nil,
         onExportNode: ((String) -> Void)? = nil,
         onUpdateGeoData: (() async throws -> YGGeoDataUpdateResult)? = nil,
         onImportYAML: (() -> Void)? = nil,
         onImportLocalConfig: (() -> Void)? = nil,
         onImportYAMLRules: (() async throws -> Void)? = nil,
         onLogin: ((String, String, String, Bool) async throws -> YGAuthSession)? = nil,
         onSyncAccount: (() async throws -> YGCloudSyncSummary)? = nil,
         onRevokeDevice: ((String) async throws -> Void)? = nil,
         onUpdateProfile: ((String?, String?) async throws -> Void)? = nil,
         onChangePassword: ((String, String) async throws -> Int)? = nil,
         onLogoutAccount: (() async -> Void)? = nil,
         onToggleAutoSync: ((Bool) -> Void)? = nil,
         onRefreshNodes: (() -> Void)? = nil,
         onAutoSyncRequested: (() -> Void)? = nil,
         onDeleteGroup: ((String) -> Void)? = nil,
         onSelectSubscription: ((String) -> Void)? = nil,
         onImportRemoteSubscription: ((String, Bool) async throws -> YGSubscriptionRecord)? = nil,
         onImportLocalSubscription: (() async throws -> YGSubscriptionRecord?)? = nil,
         onRefreshSubscription: ((String) async throws -> Void)? = nil,
         onRenameSubscription: ((String, String) throws -> Void)? = nil,
         onDeleteSubscription: ((String) throws -> Void)? = nil,
         onToggleFetchViaProxy: ((String) -> Void)? = nil,
         onRetryLoadSubscription: (() -> Void)? = nil,
         onSelectProxyInGroup: ((String, String) -> Void)? = nil,
         onMeasureProxyGroup: ((String, [String]) -> Void)? = nil,
         onMeasureSingleProxy: ((String) -> Void)? = nil,
         onToggleGroupCollapsed: ((String) -> Void)? = nil,
         onSetProxyCategoryFilter: ((YGProxyGroupCategory) -> Void)? = nil,
         onSetProxySortMode: ((String) -> Void)? = nil,
         onSettingsSectionChanged: ((YGSettingsSection) -> Void)? = nil,
         onProxiesPageAppeared: (() -> Void)? = nil) {
        self.model = model
        self.onSelect = onSelect
        self.onImport = onImport
        self.onMeasure = onMeasure
        self.onToggle = onToggle
        self.onSaveNode = onSaveNode
        self.onDelete = onDelete
        self.onApply = onApply
        self.onSyncClashRules = onSyncClashRules
        self.onInstallTunHelper = onInstallTunHelper
        self.onUninstallTunHelper = onUninstallTunHelper
        self.onQuickToggleSystemProxy = onQuickToggleSystemProxy
        self.onQuickToggleTun = onQuickToggleTun
        self.onExportNode = onExportNode
        self.onUpdateGeoData = onUpdateGeoData
        self.onImportYAML = onImportYAML
        self.onImportLocalConfig = onImportLocalConfig
        self.onImportYAMLRules = onImportYAMLRules
        self.onLogin = onLogin
        self.onSyncAccount = onSyncAccount
        self.onRevokeDevice = onRevokeDevice
        self.onUpdateProfile = onUpdateProfile
        self.onChangePassword = onChangePassword
        self.onLogoutAccount = onLogoutAccount
        self.onToggleAutoSync = onToggleAutoSync
        self.onRefreshNodes = onRefreshNodes
        self.onAutoSyncRequested = onAutoSyncRequested
        self.onDeleteGroup = onDeleteGroup
        self.onSelectSubscription = onSelectSubscription
        self.onImportRemoteSubscription = onImportRemoteSubscription
        self.onImportLocalSubscription = onImportLocalSubscription
        self.onRefreshSubscription = onRefreshSubscription
        self.onRenameSubscription = onRenameSubscription
        self.onDeleteSubscription = onDeleteSubscription
        self.onToggleFetchViaProxy = onToggleFetchViaProxy
        self.onRetryLoadSubscription = onRetryLoadSubscription
        self.onSelectProxyInGroup = onSelectProxyInGroup
        self.onMeasureProxyGroup = onMeasureProxyGroup
        self.onMeasureSingleProxy = onMeasureSingleProxy
        self.onToggleGroupCollapsed = onToggleGroupCollapsed
        self.onSetProxyCategoryFilter = onSetProxyCategoryFilter
        self.onSetProxySortMode = onSetProxySortMode
        self.onSettingsSectionChanged = onSettingsSectionChanged
        self.onProxiesPageAppeared = onProxiesPageAppeared
    }

    enum Page: String, CaseIterable {
        case overview = "概览"
        case subscriptions = "订阅"
        case proxies = "代理"
        case rules = "分流"
        case diagnostics = "诊断"
        case appearance = "主题"
        case releases = "版本"
        case settings = "设置"
        case account = "账号"

        var symbol: String {
            switch self {
            case .overview:
                if #available(macOS 14.0, *) {
                    return "gauge.with.dots.needle.33percent"
                }
                return "speedometer"
            case .subscriptions: return "square.stack.3d.up"
            case .proxies: return "arrow.triangle.swap"
            case .rules: return "arrow.triangle.branch"
            case .diagnostics: return "waveform.path.ecg"
            case .appearance: return "circle.lefthalf.filled"
            case .releases: return "clock.arrow.circlepath"
            case .settings: return "gearshape"
            case .account: return "person.crop.circle"
            }
        }

        static func fromPersisted(_ raw: String) -> Page {
            if raw == "主题" || raw == "appearance" {
                return .settings
            }
            if let exact = Page(rawValue: raw) {
                return exact == .appearance ? .settings : exact
            }
            if raw == "节点" {
                return .proxies
            }
            if raw == "版本日志" {
                return .releases
            }
            return .overview
        }
    }

    private struct RuleSelection: Identifiable {
        let id = UUID()
        let index: Int?
        let rule: YGRule
    }

    private static let horizonNavPages: [Page] = [
        .overview, .subscriptions, .proxies, .rules, .diagnostics, .releases, .settings
    ]

    private static let routeModes: [(id: String, title: String)] = [
        ("all", "全局代理"),
        ("rule", "规则分流"),
        ("direct", "全局直连")
    ]

    private static let compactRouteModes: [(id: String, title: String)] = [
        ("all", "代理"),
        ("rule", "规则"),
        ("direct", "直连")
    ]

    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.colorScheme) private var colorScheme
    @Namespace private var sidebarNavNS
    @Namespace private var routeSegmentNS
    @AppStorage(YGThemeStore.colorKey) private var themeRaw: String = YGThemeColor.aurora.rawValue
    @AppStorage(YGThemeStore.selectionInkKey) private var selectionInkRaw: String = YGSelectionInk.accent.rawValue
    private var ygTheme: YGThemeColor { YGThemeColor(rawValue: themeRaw) ?? .aurora }
    private var selectedInk: Color { selectionInkRaw == YGSelectionInk.label.rawValue ? Color.primary : ygTheme.accentInk }

    private var page: Page {
        get { model.settingsPage }
        nonmutating set { model.settingsPage = newValue }
    }

    @AppStorage(YGPreferenceKeys.connectOnLaunch) private var connectOnLaunch = false
    @AppStorage(YGPreferenceKeys.autoReconnect) private var autoReconnect = true
    @AppStorage(YGPreferenceKeys.menuBarLatency) private var menuBarLatency = false
    @AppStorage(YGPreferenceKeys.showInDock) private var showInDock = false

    @State private var launchAtLogin = SMAppService.mainApp.status == .enabled
    @State private var launchAtLoginError: String?

    @State private var nodeQuery = ""
    @State private var ruleQuery = ""
    @State private var showingRuleSearch = false
    @State private var selectedCustomRuleIndex: Int?
    @State private var portEdits: YGPortDraft?
    @State private var editor: RuleSelection?
    @State private var applying = false
    @State private var applyingPorts = false
    @State private var applyError: String?
    @State private var applyErrorSection: YGSettingsSection?
    @State private var portApplyError: String?
    @State private var applySuccess = false
    @State private var applySuccessCount = 0
    @State private var syncingClashRules = false
    @State private var clashSyncError: String?
    @State private var clashSyncSuccess = false
    @State private var clashSyncCount = 0
    @State private var clashBrowserRevision = 0
    @State private var installingTunHelper = false
    @State private var uninstallingTunHelper = false
    @State private var showingUninstallTunHelperConfirm = false
    @State private var tunInstallError: String?
    @State private var tunInstallSuccess = false
    @State private var tunInstallCount = 0
    @State private var tunUninstallSuccess = false
    @State private var tunUninstallCount = 0
    @State private var copiedAddress = false
    @State private var copyAddressCount = 0
    @State private var copiedShellEnv = false
    @State private var copyShellEnvCount = 0
    @State private var copiedDiagnostic = false
    @State private var copyDiagnosticCount = 0
    @State private var updatingGeoData = false
    @State private var geoDataError: String?
    @State private var geoDataSuccess = false
    @State private var geoDataUpdateCount = 0
    @State private var geoDataFiles: [YGGeoDataFileStatus] = YGRuleEngine.currentGeoDataStatus()
    @State private var showingLogoutConfirm = false
    @State private var signingOut = false
    @State private var activeSettingsSection: YGSettingsSection = .general
    @State private var isProgrammaticSettingsScroll = false
    @ObservedObject private var appUpdater = YGAppUpdater.shared

    private static let geoDataDateFormatter: DateFormatter = {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = .autoupdatingCurrent
        formatter.dateFormat = "yyyy-MM-dd"
        return formatter
    }()

    private var settings: YGSettings { model.settings }
    private var ports: YGPortDraft { portEdits ?? YGPortDraft(settings) }
    private var submittedPortSettings: Result<YGSettings, Error> { Result { try ports.applying(to: settings) } }
    private var portError: String? {
        if case let .failure(error) = submittedPortSettings { return error.localizedDescription }
        return nil
    }
    private var hasPortEdits: Bool { portEdits != nil }

    var body: some View {
        VStack(spacing: 10) {
            horizonTopBar

            if page != .overview {
                rightTopBar
            }

            contentBody
                .id(page == .appearance ? Page.settings : page)
                .transition(.opacity)
                .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        }
        .padding(.horizontal, 16)
        .padding(.bottom, 14)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .animation(YGMotion.pageSwitch(reduced: reduceMotion), value: page)
        .font(.yg(12.5))
        .ignoresSafeArea(.container, edges: .top)
        .frame(minWidth: 800, idealWidth: 960, minHeight: 580, idealHeight: 650)
        .modifier(YGWindowSurface())
        .disabled(applying || applyingPorts)
        .sheet(item: $editor) { selection in
            YGRuleEditor(rule: selection.rule, adding: selection.index == nil) { newRule in
                var updated = settings
                if let index = selection.index {
                    guard updated.rules.indices.contains(index), updated.rules[index] == selection.rule else {
                        applyError = "规则列表已更改，请重新选择规则。"
                        editor = nil
                        return
                    }
                    updated.rules[index] = newRule
                } else {
                    updated.rules.append(newRule)
                }
                editor = nil
                commitImmediateSettings(updated)
            } onCancel: { editor = nil }
        }
        .sheet(item: $model.nodeEditor) { selection in
            if let onSaveNode {
                YGSettingsNodeEditor(model: model, node: selection.node, onSave: onSaveNode)
            }
        }
        .sheet(isPresented: $model.showingLoginSheet) {
            let account = model.state.account
            YGLoginSheetView(
                initialServerURL: account.serverURL,
                initialIdentifier: account.hasSession
                    ? (account.email.isEmpty ? account.username : account.email)
                    : YGAuthClient.rememberedIdentifier,
                initialRemember: YGAuthClient.rememberAccount,
                onLogin: { serverURL, identifier, password, remember in
                    guard let onLogin else { throw YGAuthError.serverUnreachable }
                    return try await onLogin(serverURL, identifier, password, remember)
                },
                onSyncAfterLogin: {
                    guard let onSyncAccount else {
                        return YGCloudSyncSummary(
                            totalCloudNodes: 0,
                            addedCount: 0,
                            updatedCount: 0,
                            removedCount: 0,
                            activeNodeRevoked: false,
                            activeNodeInMaintenance: false,
                            maintenanceCount: 0,
                            onlineCount: 0
                        )
                    }
                    return try await onSyncAccount()
                },
                onImportLocal: {
                    model.showingLoginSheet = false
                    DispatchQueue.main.async {
                        if let onImportLocalConfig {
                            onImportLocalConfig()
                        } else {
                            onImportYAML?()
                        }
                    }
                },
                onComplete: {
                    model.showingLoginSheet = false
                    model.settingsPage = .account
                },
                onCancel: {
                    model.showingLoginSheet = false
                }
            )
        }
        .sheet(isPresented: $model.showingUpdateSheet) {
            YGAppUpdateSheet(updater: appUpdater) {
                model.showingUpdateSheet = false
            }
        }
        .alert("退出登录？", isPresented: $showingLogoutConfirm) {
            Button("取消", role: .cancel) { }
            Button("退出登录", role: .destructive) {
                guard let onLogoutAccount, !signingOut else { return }
                signingOut = true
                Task { @MainActor in
                    defer { signingOut = false }
                    await onLogoutAccount()
                }
            }
        } message: {
            Text("退出后会吊销本机登录会话并移除公司分配节点；你手动导入的本地节点将继续保留。")
        }
        .onAppear {
            if model.settingsPage == .appearance {
                model.settingsPage = .settings
            }
            launchAtLogin = SMAppService.mainApp.status == .enabled
            consumePortPrefill(model.portPrefill)
            if page == .proxies {
                onProxiesPageAppeared?()
            }
        }
        .onChange(of: model.portPrefill) { newValue in
            consumePortPrefill(newValue)
        }
        .onChange(of: model.settings) { newSettings in
            if let draft = portEdits, draft == YGPortDraft(newSettings) {
                portEdits = nil
            }
        }
        .onChange(of: model.settingsPage) { newPage in
            if newPage == .subscriptions || newPage == .proxies || newPage == .account || newPage == .overview {
                onAutoSyncRequested?()
            }
            if newPage == .proxies {
                onProxiesPageAppeared?()
            }
        }
    }

    @ViewBuilder
    private var contentBody: some View {
        switch page {
        case .overview:
            ScrollView(.vertical, showsIndicators: false) {
                VStack(alignment: .leading, spacing: 10) {
                    overviewPage
                }
                .padding(.top, 5)
                .padding(.horizontal, 3)
                .padding(.bottom, 4)
            }
        case .subscriptions:
            YGSubscriptionsView(
                model: model,
                onSelectSubscription: onSelectSubscription,
                onImportRemoteURL: onImportRemoteSubscription,
                onImportLocalYAML: onImportLocalSubscription,
                onRefreshSubscription: onRefreshSubscription,
                onRenameSubscription: onRenameSubscription,
                onDeleteSubscription: onDeleteSubscription,
                onToggleFetchViaProxy: onToggleFetchViaProxy
            )
        case .proxies:
            YGProxyGroupsView(
                model: model,
                globalQuery: $nodeQuery,
                onSelectNode: onSelect,
                onImportNodeConfig: onImport,
                onMeasureNodes: onMeasure,
                onToggleConnection: onToggle,
                onSaveNode: onSaveNode,
                onDeleteNode: onDelete,
                onExportNode: onExportNode,
                onImportSingleConfig: onImportYAML,
                onRefreshNodes: { refreshNodesFromToolbar() },
                onDeleteNodeGroup: onDeleteGroup,
                onSelectProxyInGroup: onSelectProxyInGroup,
                onMeasureProxyGroup: onMeasureProxyGroup,
                onMeasureSingleProxy: onMeasureSingleProxy,
                onToggleGroupCollapsed: onToggleGroupCollapsed,
                onSetCategoryFilter: onSetProxyCategoryFilter,
                onOpenSubscriptions: { model.settingsPage = .subscriptions },
                onRetryLoadSubscription: onRetryLoadSubscription
            )
        case .rules:
            VStack(alignment: .leading, spacing: 8) {
                rulesPage
            }
        case .diagnostics:
            ScrollView(.vertical, showsIndicators: false) {
                VStack(alignment: .leading, spacing: 10) {
                    YGDiagnostics(state: model.state, telemetry: model.telemetry)
                }
            }
        case .releases:
            YGReleaseNotesView(
                updater: appUpdater,
                serverURL: currentControlPlaneURL,
                onOpenUpdateSheet: { model.showingUpdateSheet = true }
            )
        case .settings, .appearance:
            ScrollViewReader { scrollProxy in
                ScrollView(.vertical, showsIndicators: true) {
                    settingsPage
                        .padding(.bottom, 8)
                }
                .coordinateSpace(name: "ygSettingsScroll")
                .onPreferenceChange(YGSettingsSectionOffsetKey.self) { offsets in
                    guard !isProgrammaticSettingsScroll, !offsets.isEmpty else { return }
                    let passed = YGSettingsSection.allCases.filter { section in
                        guard let y = offsets[section] else { return false }
                        return y <= 36
                    }
                    let resolved = passed.last
                        ?? offsets.min(by: { abs($0.value) < abs($1.value) })?.key
                    if let resolved, resolved != activeSettingsSection {
                        activeSettingsSection = resolved
                        onSettingsSectionChanged?(resolved)
                    }
                }
                .onAppear {
                    scrollSettingsIfNeeded(with: scrollProxy)
                }
                .onChange(of: model.settingsScrollTarget) { _ in
                    scrollSettingsIfNeeded(with: scrollProxy)
                }
            }
        case .account:
            YGAccountPageView(
                account: model.state.account,
                onOpenLogin: { model.showingLoginSheet = true },
                onSyncNow: { triggerAccountSync() },
                onRevokeDevice: { deviceID in
                    guard let onRevokeDevice else { return }
                    try await onRevokeDevice(deviceID)
                },
                onToggleAutoSync: { enabled in
                    onToggleAutoSync?(enabled)
                },
                onSelectCloudNode: { nodeID in
                    model.settingsPage = .proxies
                    onSelect?(nodeID)
                },
                onUpdateProfile: onUpdateProfile,
                onChangePassword: onChangePassword
            )
        }
    }

    private var currentControlPlaneURL: String {
        let configured = model.state.account.serverURL.trimmingCharacters(in: .whitespacesAndNewlines)
        return configured.isEmpty ? YGAuthClient.savedServerURL : configured
    }

    private func consumePortPrefill(_ port: Int?) {
        guard let port else { return }
        var draft = ports
        draft.mixed = String(port)
        portEdits = draft == YGPortDraft(settings) ? nil : draft
        portApplyError = nil
        applySuccess = false
        model.portPrefill = nil
    }

    private func scrollSettingsIfNeeded(with scrollProxy: ScrollViewProxy) {
        guard let pendingTarget = model.settingsScrollTarget else { return }
        activeSettingsSection = pendingTarget
        isProgrammaticSettingsScroll = true
        DispatchQueue.main.async {
            guard let target = model.settingsScrollTarget else {
                isProgrammaticSettingsScroll = false
                return
            }
            model.settingsScrollTarget = nil
            activeSettingsSection = target
            if reduceMotion {
                scrollProxy.scrollTo(target, anchor: .top)
            } else {
                withAnimation(.easeOut(duration: 0.2)) {
                    scrollProxy.scrollTo(target, anchor: .top)
                }
            }
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.3) {
                isProgrammaticSettingsScroll = false
            }
        }
    }

    // MARK: - Aurora Horizon Floating Top Navigation Bar

    private var horizonTopBar: some View {
        let effectivePage: Page = page == .appearance ? .settings : page
        return ZStack {
            // Left: Brand lockup clear of macOS traffic lights
            HStack(spacing: 7) {
                YGLogo()
                    .frame(width: 22, height: 22)
                Text("意构加速")
                    .font(.yg(13.5, weight: .bold))
                    .foregroundStyle(.primary)
                    .lineLimit(1)
            }
            .padding(.leading, 64)
            .frame(maxWidth: .infinity, alignment: .leading)

            // Center: Floating glass capsule with electric aurora selected tab
            HStack(spacing: 2) {
                ForEach(Self.horizonNavPages, id: \.self) { item in
                    let isSelected = effectivePage == item
                    Button {
                        withAnimation(YGMotion.indicator(reduced: reduceMotion)) {
                            page = item
                        }
                    } label: {
                        HStack(spacing: 4.5) {
                            Image(systemName: item.symbol)
                                .font(.system(size: 11.5, weight: isSelected ? .semibold : .medium))
                                .foregroundStyle(isSelected ? ygTheme.buttonText : Color.secondary)
                            Text(item.rawValue)
                                .font(.yg(12, weight: isSelected ? .semibold : .medium))
                                .foregroundStyle(isSelected ? ygTheme.buttonText : Color.primary.opacity(0.86))
                                .lineLimit(1)
                        }
                        .padding(.horizontal, 10)
                        .frame(height: 27)
                        .background {
                            if isSelected {
                                YGAuroraSurface(shape: Capsule(), style: .accent, theme: ygTheme)
                                    .matchedGeometryEffect(id: "horizonNavSelection", in: sidebarNavNS)
                            }
                        }
                        .contentShape(Capsule())
                    }
                    .buttonStyle(HorizonNavTabButtonStyle(selected: isSelected, theme: ygTheme))
                    .accessibilityAddTraits(isSelected ? .isSelected : [])
                }
            }
            .padding(3)
            .background(
                YGAuroraSurface(shape: Capsule(), style: .elevated, theme: ygTheme)
            )
            .accessibilityElement(children: .contain)
            .accessibilityLabel("主导航")

            // Right: Optional update badge + Account pill
            HStack(spacing: 7) {
                if appUpdater.shouldShowSidebarBadge {
                    horizonUpdateCapsule
                        .transition(.opacity.combined(with: .scale(scale: 0.92)))
                }
                horizonAccountCapsule
            }
            .frame(maxWidth: .infinity, alignment: .trailing)
        }
        .padding(.top, 9)
        .frame(maxWidth: .infinity, minHeight: 38, maxHeight: 38, alignment: .center)
    }

    private var horizonUpdateCapsule: some View {
        let release = appUpdater.activeRelease
        let accent: Color = {
            switch appUpdater.phase {
            case .failed:
                return .red
            case .available(let r) where r.forceUpdate:
                return YGAuthPalette.amber
            default:
                return ygTheme.accentInk
            }
        }()
        let title: String = {
            switch appUpdater.phase {
            case .available(let r):
                return "v\(r.version)"
            case let .downloading(_, progress, _, total):
                return total > 0 ? "\(Int((progress * 100).rounded()))%" : "下载中"
            case .verifying:
                return "校验"
            case .installing:
                return "安装"
            case .failed:
                return "重试"
            case .idle:
                return ""
            }
        }()
        let helpText: String = {
            guard let release else { return "检查更新" }
            switch appUpdater.phase {
            case .available:
                return "发现新版本 v\(release.version)，点击查看更新并安装"
            case .downloading:
                return "正在下载 v\(release.version)，点击查看进度"
            case .verifying:
                return "正在校验 v\(release.version) 安装包"
            case .installing:
                return "正在准备安装 v\(release.version) 并重启"
            case let .failed(_, msg):
                return "更新失败：\(msg)"
            case .idle:
                return ""
            }
        }()

        return Button {
            model.showingUpdateSheet = true
        } label: {
            HStack(spacing: 4) {
                if case .verifying = appUpdater.phase {
                    ProgressView().controlSize(.mini).scaleEffect(0.68)
                } else if case .installing = appUpdater.phase {
                    ProgressView().controlSize(.mini).scaleEffect(0.68)
                } else {
                    Image(systemName: "arrow.down.circle.fill")
                        .font(.system(size: 11.5, weight: .semibold))
                        .foregroundStyle(accent)
                }
                Text(title)
                    .font(.ygMono(11, weight: .semibold))
                    .foregroundStyle(accent)
                    .lineLimit(1)
            }
            .padding(.horizontal, 9)
            .frame(height: 28)
            .background(
                YGAuroraSurface(shape: Capsule(), style: .tinted, theme: ygTheme)
            )
            .contentShape(Capsule())
        }
        .buttonStyle(YGSelectableCardButtonStyle(scale: 0.96))
        .accessibilityLabel(helpText)
        .help(helpText)
    }

    private var horizonAccountCapsule: some View {
        let account = model.state.account
        let isSelected = page == .account
        return Button {
            withAnimation(YGMotion.indicator(reduced: reduceMotion)) {
                page = .account
            }
        } label: {
            HStack(spacing: 6) {
                if account.hasSession {
                    ZStack(alignment: .bottomTrailing) {
                        YGAvatarView(
                            avatarID: account.avatarId,
                            fallbackInitial: account.avatarInitial,
                            size: 20
                        )
                        if account.isExpired {
                            Circle()
                                .fill(YGAuthPalette.amber)
                                .frame(width: 6.5, height: 6.5)
                                .overlay(Circle().strokeBorder(YGGlassTokens.canvasBackground, lineWidth: 1))
                                .offset(x: 1, y: 1)
                        }
                    }
                    Text(account.username.isEmpty ? "账号" : account.username)
                        .font(.yg(11.5, weight: .semibold))
                        .foregroundStyle(isSelected ? ygTheme.buttonText : selectedInk)
                        .lineLimit(1)
                        .truncationMode(.tail)
                        .frame(maxWidth: 74, alignment: .leading)
                } else {
                    Image(systemName: "person.crop.circle")
                        .font(.system(size: 13.5, weight: .semibold))
                        .foregroundStyle(isSelected ? ygTheme.buttonText : ygTheme.accentInk)
                    Text("登录")
                        .font(.yg(11.5, weight: .semibold))
                        .foregroundStyle(isSelected ? ygTheme.buttonText : selectedInk)
                        .lineLimit(1)
                }
            }
            .padding(.leading, account.hasSession ? 5 : 9)
            .padding(.trailing, 10)
            .frame(height: 28)
            .background(
                YGAuroraSurface(
                    shape: Capsule(),
                    style: isSelected ? .accent : .tinted,
                    theme: ygTheme
                )
            )
            .contentShape(Capsule())
        }
        .buttonStyle(YGSelectableCardButtonStyle(scale: 0.96))
        .accessibilityLabel(account.hasSession ? "账号：\(account.username)" : "登录账号")
        .accessibilityAddTraits(isSelected ? .isSelected : [])
        .help(account.isExpired ? "登录已过期，点击查看账号状态" : "账号与多机同步")
    }

    // MARK: - Secondary Page Toolbar

    private var rightTopBar: some View {
        let effectivePage: Page = page == .appearance ? .settings : page
        return HStack(spacing: 8) {
            pageHeaderTitle(for: effectivePage)
            Spacer(minLength: 8)
            headerTools
        }
        .frame(maxWidth: .infinity, minHeight: 28, maxHeight: 30, alignment: .center)
    }

    @ViewBuilder
    private func pageHeaderTitle(for currentPage: Page) -> some View {
        HStack(spacing: 6) {
            Text(topBarTitleText(for: currentPage))
                .font(.yg(14, weight: .semibold))
                .foregroundStyle(.primary)
                .lineLimit(1)
            if currentPage == .subscriptions {
                Text("\(model.state.subscriptions.count)")
                    .font(.yg(10.5, weight: .medium))
                    .monospacedDigit()
                    .foregroundStyle(.tertiary)
                    .padding(.horizontal, 6)
                    .padding(.vertical, 1)
                    .background(Capsule().fill(YGGlassTokens.wellBackground))
            } else if currentPage == .releases && !appUpdater.releaseHistory.isEmpty {
                Text("\(appUpdater.releaseHistory.count)")
                    .font(.yg(10.5, weight: .medium))
                    .monospacedDigit()
                    .foregroundStyle(.tertiary)
                    .padding(.horizontal, 6)
                    .padding(.vertical, 1)
                    .background(Capsule().fill(YGGlassTokens.wellBackground))
            }
        }
        .padding(.leading, 2)
        .frame(height: 26, alignment: .center)
    }

    private func topBarTitleText(for currentPage: Page) -> String {
        switch currentPage {
        case .overview: return "概览"
        case .subscriptions: return "订阅管理"
        case .proxies: return "代理"
        case .rules: return "分流规则"
        case .diagnostics: return "连接诊断"
        case .releases: return "版本"
        case .settings, .appearance: return "设置"
        case .account: return "账号与同步"
        }
    }

    private var routeModeBinding: Binding<String> {
        Binding(
            get: { settings.mode },
            set: { newMode in
                guard settings.mode != newMode else { return }
                var updated = settings
                updated.mode = newMode
                commitImmediateSettings(updated)
            }
        )
    }

    @ViewBuilder
    private var activeSubscriptionBadge: some View {
        let state = model.state
        glassCapsule {
            YGSubscriptionMenuButton(
                subscriptions: state.subscriptions,
                activeSubscription: state.activeSubscription,
                activeSubscriptionID: state.activeSubscriptionID,
                isSwitching: state.switchingSubscriptionID != nil,
                onSelect: { id in onSelectSubscription?(id) },
                onManage: {
                    withAnimation(YGMotion.indicator(reduced: reduceMotion)) {
                        page = .subscriptions
                    }
                }
            )
        }
    }

    @ViewBuilder
    private var headerTools: some View {
        switch page {
        case .overview:
            let state = model.state
            HStack(spacing: 8) {
                segmentedControl(
                    options: Self.routeModes,
                    selection: routeModeBinding,
                    id: \.id,
                    title: \.title
                )

                if state.isCompanyAssignedActive {
                    let isLiveNode = state.selectedNode.map { state.isLive($0) } ?? false
                    let nodeTiming = state.selectedNode.map { state.timing($0) }
                    let staticLatencyBadge: (text: String, color: Color)? = {
                        guard !isLiveNode, let t = nodeTiming, t.value != "—" else { return nil }
                        return (t.value, t.color)
                    }()
                    glassCapsule {
                        YGNodeMenuButton(
                            nodes: state.nodes,
                            selectedNode: state.selectedNode,
                            activeSelection: state.activeSelection,
                            canManageNodes: state.canManageNodes,
                            isLiveConnected: isLiveNode,
                            telemetry: model.telemetry,
                            latencyText: staticLatencyBadge?.text,
                            latencyColor: staticLatencyBadge?.color ?? .secondary,
                            onSelect: { onSelect?($0) }
                        )
                    }
                } else {
                    glassCapsule {
                        Button {
                            withAnimation(YGMotion.indicator(reduced: reduceMotion)) {
                                page = .proxies
                            }
                        } label: {
                            HStack(spacing: 6) {
                                YGNodeFlagBadge(regionCode: state.activeDisplayRegionCode)
                                Text(state.activeDisplayTitle)
                                    .font(.yg(12, weight: .medium))
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                                    .frame(maxWidth: 130, alignment: .leading)
                                if state.isConnected {
                                    YGTelemetryLatencyText(
                                        isConnected: true,
                                        telemetry: model.telemetry,
                                        font: .ygMono(11.5, weight: .semibold),
                                        showDashWhenDisconnected: false
                                    )
                                }
                                Image(systemName: "chevron.right")
                                    .font(.system(size: 9, weight: .semibold))
                                    .foregroundStyle(.secondary)
                            }
                            .padding(.horizontal, 10)
                            .frame(height: 26)
                            .contentShape(Capsule())
                        }
                        .buttonStyle(YGCapsuleButtonStyle())
                        .help("前往代理页切换分组节点")
                    }
                }

                glassCapsule {
                    Button {
                        NotificationCenter.default.post(name: NSNotification.Name("YGProbeNow"), object: nil)
                    } label: {
                        Image(systemName: "arrow.clockwise")
                            .font(.system(size: 11.5, weight: .medium))
                            .frame(width: 26, height: 26)
                            .contentShape(Circle())
                    }
                    .buttonStyle(YGCapsuleButtonStyle(circular: true))
                    .disabled(!state.isConnected)
                    .help("重新测速")
                    .accessibilityLabel("重新测速")
                }
            }

        case .subscriptions:
            let state = model.state
            if state.account.hasSession {
                glassCapsule {
                    Button {
                        triggerAccountSync()
                    } label: {
                        HStack(spacing: 4) {
                            YGRefreshSymbol(spinning: state.account.isSyncing)
                            Text(state.account.isSyncing ? "同步中" : "同步云端")
                                .font(.yg(12, weight: .medium))
                        }
                        .padding(.horizontal, 10)
                        .frame(height: 26)
                        .contentShape(Capsule())
                    }
                    .buttonStyle(YGCapsuleButtonStyle())
                    .disabled(state.account.isSyncing || onSyncAccount == nil)
                    .help("从控制面同步公司分配节点与公司导入订阅")
                }
            } else {
                EmptyView()
            }

        case .proxies:
            let state = model.state
            let sortLatency = state.proxySortMode == "latency"
            HStack(spacing: 6) {
                segmentedControl(
                    options: Self.compactRouteModes,
                    selection: routeModeBinding,
                    id: \.id,
                    title: \.title
                )

                YGSearchField(text: $nodeQuery, placeholder: "搜索节点/组")
                    .frame(width: 176, height: 26)

                activeSubscriptionBadge

                glassCapsule {
                    HStack(spacing: 0) {
                        Button {
                            onSetProxySortMode?(sortLatency ? "default" : "latency")
                        } label: {
                            HStack(spacing: 4) {
                                Image(systemName: sortLatency ? "arrow.up.arrow.down.circle.fill" : "arrow.up.arrow.down")
                                    .font(.system(size: 11, weight: .medium))
                                    .foregroundStyle(sortLatency ? selectedInk : Color.primary)
                                Text(sortLatency ? "延迟" : "默认")
                                    .font(.yg(11.5, weight: sortLatency ? .semibold : .medium))
                                    .foregroundStyle(sortLatency ? selectedInk : Color.primary)
                            }
                            .padding(.horizontal, 8)
                            .frame(height: 26)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(YGCapsuleButtonStyle())
                        .help(sortLatency ? "当前按延迟升序，点击切换默认顺序" : "当前默认顺序，点击按延迟升序")

                        if state.isCompanyAssignedActive {
                            let accountSyncing = state.account.hasSession && state.account.isSyncing
                            let canRefresh: Bool = state.account.hasSession
                                ? !state.account.isSyncing
                                : (state.hasAvailableOnlineNode && !state.nodes.contains(where: \.measuring))

                            Rectangle()
                                .fill(YGGlassTokens.hairline)
                                .frame(width: 1, height: 14)

                            Button { refreshNodesFromToolbar() } label: {
                                YGRefreshSymbol(spinning: accountSyncing)
                                    .frame(width: 26, height: 26)
                                    .contentShape(Circle())
                            }
                            .buttonStyle(YGCapsuleButtonStyle(circular: true))
                            .disabled(!canRefresh)
                            .help(state.account.hasSession ? "刷新云端节点并测速" : "重新测速本地节点")
                            .accessibilityLabel("刷新节点")
                        }
                    }
                }
            }

        case .rules:
            HStack(spacing: 8) {
                if showingRuleSearch {
                    YGSearchField(text: $ruleQuery, placeholder: "搜索规则")
                        .frame(width: 148, height: 26)
                }

                segmentedControl(
                    options: Self.routeModes,
                    selection: routeModeBinding,
                    id: \.id,
                    title: \.title
                )

                glassCapsule {
                    Button {
                        withAnimation(YGMotion.layout(reduced: reduceMotion)) {
                            showingRuleSearch.toggle()
                            if !showingRuleSearch { ruleQuery = "" }
                        }
                    } label: {
                        Image(systemName: "magnifyingglass")
                            .font(.system(size: 11.5, weight: .medium))
                            .foregroundStyle(showingRuleSearch ? selectedInk : Color.primary)
                            .frame(width: 26, height: 26)
                            .contentShape(Circle())
                    }
                    .buttonStyle(YGCapsuleButtonStyle(circular: true))
                    .help(showingRuleSearch ? "收起搜索" : "搜索规则")
                    .accessibilityLabel("搜索规则")
                }
            }

        case .diagnostics:
            let state = model.state
            glassCapsule {
                HStack(spacing: 0) {
                    Button {
                        NotificationCenter.default.post(name: NSNotification.Name("YGReconnect"), object: nil)
                    } label: {
                        HStack(spacing: 5) {
                            Image(systemName: "arrow.clockwise")
                                .font(.system(size: 11, weight: .medium))
                            Text("重新连接")
                                .font(.yg(12, weight: .medium))
                        }
                        .padding(.horizontal, 9)
                        .frame(height: 26)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(YGCapsuleButtonStyle())
                    .disabled(state.switchingID != nil || state.switchingSubscriptionID != nil || !state.canToggle)

                    Rectangle()
                        .fill(YGGlassTokens.hairline)
                        .frame(width: 1, height: 14)

                    Button {
                        let reportText = YGDiagnostics.buildReport(
                            state: model.state,
                            telemetry: model.telemetry,
                            autoReconnect: autoReconnect,
                            connectOnLaunch: connectOnLaunch
                        )
                        let board = NSPasteboard.general
                        board.clearContents()
                        copiedDiagnostic = board.setString(reportText, forType: .string)
                        copyDiagnosticCount += 1
                    } label: {
                        HStack(spacing: 5) {
                            Image(systemName: copiedDiagnostic ? "checkmark" : "doc.on.doc")
                                .font(.system(size: 11, weight: .medium))
                                .foregroundStyle(copiedDiagnostic ? YGPalette.connected : Color.secondary)
                            Text(copiedDiagnostic ? "已复制" : "复制诊断信息")
                                .font(.yg(12, weight: .medium))
                        }
                        .padding(.horizontal, 9)
                        .frame(height: 26)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(YGCapsuleButtonStyle())
                    .help("仅复制状态与统计，不含地址、节点名称和配置")
                    .task(id: copyDiagnosticCount) {
                        guard copiedDiagnostic else { return }
                        do {
                            try await Task.sleep(nanoseconds: 1_500_000_000)
                            copiedDiagnostic = false
                        } catch { }
                    }
                }
            }

        case .releases:
            glassCapsule {
                Button {
                    Task {
                        await appUpdater.fetchReleaseHistory(serverURL: currentControlPlaneURL)
                    }
                } label: {
                    HStack(spacing: 4) {
                        YGRefreshSymbol(spinning: appUpdater.isLoadingHistory)
                        Text(appUpdater.isLoadingHistory ? "刷新中" : "刷新")
                            .font(.yg(12, weight: .medium))
                    }
                    .padding(.horizontal, 10)
                    .frame(height: 26)
                    .contentShape(Capsule())
                }
                .buttonStyle(YGCapsuleButtonStyle())
                .disabled(appUpdater.isLoadingHistory)
                .help("从控制面重新拉取版本推送日志并检查更新")
            }

        case .settings, .appearance:
            EmptyView()

        case .account:
            let account = model.state.account
            if account.hasSession {
                HStack(spacing: 7) {
                    glassCapsule {
                        Button {
                            triggerAccountSync()
                        } label: {
                            HStack(spacing: 5) {
                                if account.isSyncing && !reduceMotion {
                                    ProgressView()
                                        .controlSize(.mini)
                                        .scaleEffect(0.75)
                                } else {
                                    Image(systemName: "arrow.clockwise")
                                        .font(.system(size: 11, weight: .medium))
                                }
                                Text(account.isSyncing ? "同步中…" : "立即同步")
                                    .font(.yg(12, weight: .medium))
                            }
                            .padding(.horizontal, 10)
                            .frame(height: 26)
                            .contentShape(Capsule())
                        }
                        .buttonStyle(YGCapsuleButtonStyle())
                        .disabled(account.isSyncing || signingOut || onSyncAccount == nil)
                        .help("立即从控制面同步账号专属节点与设备状态")
                    }

                    glassCapsule {
                        Button {
                            showingLogoutConfirm = true
                        } label: {
                            Text("退出登录")
                                .font(.yg(12, weight: .medium))
                                .foregroundStyle(YGPalette.destructive)
                                .padding(.horizontal, 10)
                                .frame(height: 26)
                                .contentShape(Capsule())
                        }
                        .buttonStyle(YGCapsuleButtonStyle())
                        .disabled(account.isSyncing || signingOut || onLogoutAccount == nil)
                        .help("退出当前账号并移除公司分配节点")
                    }
                }
            } else {
                glassCapsule {
                    Button {
                        model.showingLoginSheet = true
                    } label: {
                        HStack(spacing: 5) {
                            Image(systemName: "person.crop.circle")
                                .font(.system(size: 11.5, weight: .medium))
                            Text("登录账号")
                                .font(.yg(12, weight: .medium))
                        }
                        .padding(.horizontal, 10)
                        .frame(height: 26)
                        .contentShape(Capsule())
                    }
                    .buttonStyle(YGCapsuleButtonStyle())
                    .help("登录控制面账号并同步专属节点")
                }
            }
        }
    }

    private func glassCapsule<Content: View>(@ViewBuilder content: () -> Content) -> some View {
        content()
            .background(
                YGAuroraSurface(shape: Capsule(), style: .elevated, theme: ygTheme)
            )
    }

    private func segmentedControl<Option, ID: Hashable>(
        options: [Option],
        selection: Binding<ID>,
        id: KeyPath<Option, ID>,
        title: KeyPath<Option, String>
    ) -> some View {
        HStack(spacing: 2) {
            ForEach(options, id: id) { option in
                let optionID = option[keyPath: id]
                let isSelected = selection.wrappedValue == optionID
                Button {
                    withAnimation(YGMotion.indicator(reduced: reduceMotion)) {
                        selection.wrappedValue = optionID
                    }
                } label: {
                    Text(option[keyPath: title])
                        .font(.yg(12, weight: isSelected ? .semibold : .medium))
                        .foregroundStyle(isSelected ? ygTheme.buttonText : Color.primary.opacity(0.84))
                        .padding(.horizontal, 10)
                        .frame(height: 22)
                        .background {
                            if isSelected {
                                YGAuroraSurface(shape: Capsule(), style: .accent, theme: ygTheme)
                                    .matchedGeometryEffect(id: "routeSegPill", in: routeSegmentNS)
                            }
                        }
                        .contentShape(Capsule())
                }
                .buttonStyle(YGSelectableCardButtonStyle(scale: 0.96))
                .accessibilityAddTraits(isSelected ? .isSelected : [])
            }
        }
        .padding(2.5)
        .frame(height: 27)
        .background(
            Capsule()
                .fill(YGGlassTokens.wellBackground)
                .overlay(Capsule().strokeBorder(YGGlassTokens.hairline, lineWidth: 0.6))
        )
        .animation(YGMotion.indicator(reduced: reduceMotion), value: selection.wrappedValue)
    }

    // MARK: - Overview Page (Plan A · Aurora Horizon)

    @ViewBuilder
    private var overviewPage: some View {
        let state = model.state
        let isBusy = state.phase != .idle && state.phase != .connected
        let proxyAddr = YGDisplay.address(state.mixedPort)
            ?? YGDisplay.address(state.socksPort)
            ?? YGDisplay.address(state.httpPort)
        let regionName: String = {
            if state.isCompanyAssignedActive {
                return state.selectedNode?.resolvedRegionCode.flatMap { YGRegion.find($0)?.name } ?? "—"
            }
            if let code = state.activeDisplayRegionCode, let region = YGRegion.find(code) {
                return region.name
            }
            return state.activeSubscription?.name ?? "订阅"
        }()
        let localEndpointSub: String = {
            guard state.isConnected else { return "—" }
            guard let summary = state.tunnelAddressSummary?.trimmingCharacters(in: .whitespacesAndNewlines),
                  !summary.isEmpty else {
                return "已连接"
            }
            if summary.hasSuffix("/32") {
                return String(summary.dropLast(3))
            }
            return summary
        }()

        // 0. 仅当已连接但双接管均关闭时显示醒目琥珀提示条
        if state.isConnected && !state.systemProxyActive && !state.tunActive {
            overviewNoTakeoverBanner(state: state)
        }

        // 1. 极光视界首屏双栏：左极光主控台（大极光环 + 电光蓝紫光环外框 + 双接管） + 右实时吞吐曲线
        HStack(spacing: 10) {
            VStack(alignment: .leading, spacing: 12) {
                HStack(alignment: .center, spacing: 14) {
                    YGAuroraConnectOrb(state: state) {
                        onToggle?()
                    }
                    .disabled(!state.canToggle || onToggle == nil)

                    VStack(alignment: .leading, spacing: 6) {
                        HStack(spacing: 8) {
                            if state.showsProgress && !state.isConnected {
                                YGAuroraMiniSpinner(size: 13, lineWidth: 2.0)
                                    .accessibilityHidden(true)
                            } else {
                                Circle()
                                    .fill(state.isConnected ? YGPalette.connected : Color.secondary)
                                    .frame(width: 8, height: 8)
                                    .shadow(
                                        color: state.isConnected ? YGPalette.connected.opacity(0.55) : .clear,
                                        radius: 4
                                    )
                                    .accessibilityHidden(true)
                            }
                            Text(state.publicStatus)
                                .font(.yg(17, weight: .bold))
                                .lineLimit(1)
                            if state.isConnected {
                                YGTelemetryDurationView(isConnected: state.isConnected, telemetry: model.telemetry)
                                    .font(.ygMono(11.5, weight: .semibold))
                                    .foregroundStyle(selectedInk)
                                    .padding(.horizontal, 7)
                                    .padding(.vertical, 2)
                                    .background(
                                        Capsule()
                                            .fill(ygTheme.softGradient)
                                            .overlay(Capsule().strokeBorder(ygTheme.accent.opacity(0.26), lineWidth: 0.6))
                                    )
                                    .help("本次连接时长")
                            }
                            Spacer(minLength: 0)
                        }

                        HStack(spacing: 5) {
                            YGNodeFlagBadge(regionCode: state.activeDisplayRegionCode)
                            Text("\(state.activeDisplayTitle) · \(overviewSubtitle(state: state))")
                                .font(.yg(11.5))
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                                .truncationMode(.tail)
                        }

                        HStack(spacing: 7) {
                            segmentedControl(
                                options: Self.routeModes,
                                selection: routeModeBinding,
                                id: \.id,
                                title: \.title
                            )

                            glassCapsule {
                                Button {
                                    NotificationCenter.default.post(name: NSNotification.Name("YGProbeNow"), object: nil)
                                } label: {
                                    Image(systemName: "arrow.clockwise")
                                        .font(.system(size: 11, weight: .semibold))
                                        .frame(width: 26, height: 26)
                                        .contentShape(Circle())
                                }
                                .buttonStyle(YGCapsuleButtonStyle(circular: true))
                                .disabled(!state.isConnected)
                                .help("重新测速")
                                .accessibilityLabel("重新测速")
                            }
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }

                // 双交互接管胶囊（Tun 虚拟网卡 / 系统代理）
                overviewTakeoverCapsules(state: state)
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 12)
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .center)
            .modifier(YGCard(radius: 14))
            .overlay {
                YGElectricAuraBorder(
                    shape: RoundedRectangle(cornerRadius: 14, style: .continuous),
                    active: isBusy || state.isConnected,
                    busy: isBusy,
                    connected: state.isConnected,
                    theme: ygTheme,
                    lineWidth: 1.6
                )
            }
            .layoutPriority(1.2)

            YGThroughputAreaCard(isConnected: state.isConnected, telemetry: model.telemetry)
                .frame(minWidth: 270, idealWidth: 320, maxWidth: 370)
        }
        .frame(height: 186)

        // 2. 3 跳极光流光拓扑条：本机 —[流光特效]— 节点 —[流光特效]— 出口
        HStack(alignment: .top, spacing: 0) {
            routeEndpoint(
                title: "本机",
                sub: localEndpointSub,
                accented: state.isConnected
            ) {
                Image(systemName: "laptopcomputer")
                    .font(.system(size: 13.5, weight: .semibold))
                    .foregroundStyle(state.isConnected ? ygTheme.accentInk : Color.primary)
            }
            .frame(width: 96)

            YGOverviewRouteLatencySegment(
                isConnected: state.isConnected,
                isBusy: isBusy,
                telemetry: model.telemetry
            )

            routeEndpoint(
                title: state.isCompanyAssignedActive ? (state.selectedNode?.displayName ?? "—") : state.activeDisplayTitle,
                sub: regionName,
                accented: state.isConnected
            ) {
                YGNodeCircleFlag(regionCode: state.activeDisplayRegionCode)
            }
            .frame(width: 112)

            YGOverviewHandshakeSegment(
                isConnected: state.isConnected,
                isBusy: isBusy,
                telemetry: model.telemetry
            )

            routeEndpoint(
                title: "出口",
                sub: state.publicExitIP ?? "—",
                accented: state.isConnected
            ) {
                Image(systemName: "globe")
                    .font(.system(size: 13.5, weight: .semibold))
                    .foregroundStyle(state.isConnected ? ygTheme.accentInk : Color.primary)
            }
            .frame(width: 108)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
        .modifier(YGCard(radius: 13))

        // 3. 首屏 4 列常用节点快切（免跳转一键切换节点）
        overviewQuickNodesCard(state: state)

        // 4. 底部左右并排：本地代理端口卡 + 当前节点/配额卡
        HStack(alignment: .top, spacing: 10) {
            overviewLocalProxyCard(state: state, proxyAddr: proxyAddr)
                .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
            overviewActiveTargetCard(state: state)
                .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        }
        .fixedSize(horizontal: false, vertical: true)

        // 5. 链路延迟波形详情卡
        YGLatencySparklineCard(isConnected: state.isConnected, telemetry: model.telemetry)
            .frame(height: 128)

        if let applyError {
            Text(applyError)
                .font(.yg(11.5))
                .foregroundStyle(.red)
        }
    }

    @ViewBuilder
    private func overviewQuickNodesCard(state: VPNPanelState) -> some View {
        let columns = Array(repeating: GridItem(.flexible(), spacing: 8), count: 4)
        if state.isCompanyAssignedActive {
            let candidates = quickCompanyNodes(from: state)
            if !candidates.isEmpty {
                VStack(alignment: .leading, spacing: 8) {
                    HStack(spacing: 6) {
                        Text("常用节点快切")
                            .font(.yg(12, weight: .semibold))
                            .foregroundStyle(.secondary)
                        Text("\(state.nodes.filter(\.isConfigured).count) 可用")
                            .font(.yg(10.5, weight: .medium))
                            .monospacedDigit()
                            .foregroundStyle(.tertiary)
                            .padding(.horizontal, 6)
                            .padding(.vertical, 1)
                            .background(Capsule().fill(YGGlassTokens.wellBackground))
                        Spacer(minLength: 4)
                        Button {
                            withAnimation(YGMotion.indicator(reduced: reduceMotion)) {
                                page = .proxies
                            }
                        } label: {
                            Text("全部节点 ›")
                                .font(.yg(11, weight: .medium))
                                .foregroundStyle(selectedInk)
                        }
                        .buttonStyle(.plain)
                    }

                    LazyVGrid(columns: columns, spacing: 8) {
                        ForEach(candidates) { node in
                            let selected = node.id == state.selectedID
                            let timing = state.timing(node)
                            let isLive = state.isLive(node)
                            let canTap = node.isConfigured && !node.isMaintenance && state.canManageNodes
                            Button {
                                onSelect?(node.id)
                            } label: {
                                HStack(spacing: 6) {
                                    YGRegionFlag(regionCode: node.resolvedRegionCode, compact: true)
                                        .frame(width: 22, height: 15)
                                    Text(node.displayName)
                                        .font(.yg(12.5, weight: selected ? .semibold : .medium))
                                        .foregroundStyle(selected ? selectedInk : Color.primary)
                                        .lineLimit(1)
                                        .truncationMode(.middle)
                                    Spacer(minLength: 2)
                                    if isLive {
                                        YGTelemetryLatencyText(
                                            isConnected: true,
                                            telemetry: model.telemetry,
                                            font: .ygMono(11, weight: .semibold)
                                        )
                                    } else {
                                        Text(timing.value)
                                            .font(.ygMono(11, weight: .semibold))
                                            .monospacedDigit()
                                            .foregroundStyle(timing.color)
                                    }
                                }
                                .padding(.horizontal, 10)
                                .frame(height: 36)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .background(
                                    YGAuroraSurface(
                                        shape: RoundedRectangle(cornerRadius: 10, style: .continuous),
                                        style: selected ? .tinted : .elevated,
                                        theme: ygTheme
                                    )
                                )
                                .overlay {
                                    if selected && state.isConnected {
                                        RoundedRectangle(cornerRadius: 10, style: .continuous)
                                            .strokeBorder(ygTheme.barGradient, lineWidth: 1.15)
                                            .allowsHitTesting(false)
                                    }
                                }
                                .contentShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
                            }
                            .buttonStyle(YGSelectableCardButtonStyle(scale: 0.975))
                            .disabled(!canTap)
                            .opacity(canTap ? 1 : 0.55)
                        }
                    }
                }
                .padding(.horizontal, 13)
                .padding(.vertical, 10)
                .modifier(YGCard(radius: 13))
            }
        } else if let parsed = state.activeSubscriptionParsed,
                  let primaryName = state.activePrimaryGroupName,
                  let group = parsed.proxyGroups.first(where: { $0.name == primaryName }) {
            let current = state.currentSelection(for: group)
            let members = quickSubscriptionMembers(group: group, state: state, current: current)
            let selectable = group.type.lowercased() == "select"
            if !members.isEmpty {
                VStack(alignment: .leading, spacing: 8) {
                    HStack(spacing: 6) {
                        Text("常用节点快切")
                            .font(.yg(12, weight: .semibold))
                            .foregroundStyle(.secondary)
                        Text(group.name)
                            .font(.yg(10.5, weight: .medium))
                            .foregroundStyle(ygTheme.accentInk)
                            .padding(.horizontal, 6)
                            .padding(.vertical, 1)
                            .background(Capsule().fill(ygTheme.softGradient))
                        Spacer(minLength: 4)
                        Button {
                            withAnimation(YGMotion.indicator(reduced: reduceMotion)) {
                                page = .proxies
                            }
                        } label: {
                            Text("全部分组 ›")
                                .font(.yg(11, weight: .medium))
                                .foregroundStyle(selectedInk)
                        }
                        .buttonStyle(.plain)
                    }

                    LazyVGrid(columns: columns, spacing: 8) {
                        ForEach(members, id: \.self) { member in
                            let selected = member == current
                            let regionCode = YGRegion.infer(alias: member, serverLabel: "", id: "")
                            let delay = state.delay(for: member, in: group.name)
                            Button {
                                if selectable {
                                    onSelectProxyInGroup?(group.name, member)
                                } else {
                                    withAnimation(YGMotion.indicator(reduced: reduceMotion)) {
                                        page = .proxies
                                    }
                                }
                            } label: {
                                HStack(spacing: 6) {
                                    if let regionCode {
                                        YGRegionFlag(regionCode: regionCode, compact: true)
                                            .frame(width: 22, height: 15)
                                    } else {
                                        Image(systemName: "network")
                                            .font(.system(size: 10.5, weight: .medium))
                                            .foregroundStyle(selected ? selectedInk : .secondary)
                                    }
                                    Text(member)
                                        .font(.yg(12.5, weight: selected ? .semibold : .medium))
                                        .foregroundStyle(selected ? selectedInk : Color.primary)
                                        .lineLimit(1)
                                        .truncationMode(.middle)
                                    Spacer(minLength: 2)
                                    if let delay {
                                        switch delay {
                                        case .ms(let ms):
                                            Text("\(ms) ms")
                                                .font(.ygMono(11, weight: .semibold))
                                                .foregroundStyle(YGPalette.latency(Double(ms)))
                                                .fixedSize()
                                        case .timeout:
                                            Text("超时")
                                                .font(.yg(10.5, weight: .semibold))
                                                .foregroundStyle(YGPalette.latency(nil, timedOut: true))
                                        }
                                    }
                                }
                                .padding(.horizontal, 10)
                                .frame(height: 36)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .background(
                                    YGAuroraSurface(
                                        shape: RoundedRectangle(cornerRadius: 10, style: .continuous),
                                        style: selected ? .tinted : .elevated,
                                        theme: ygTheme
                                    )
                                )
                                .overlay {
                                    if selected && state.isConnected {
                                        RoundedRectangle(cornerRadius: 10, style: .continuous)
                                            .strokeBorder(ygTheme.barGradient, lineWidth: 1.15)
                                            .allowsHitTesting(false)
                                    }
                                }
                                .contentShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
                            }
                            .buttonStyle(YGSelectableCardButtonStyle(scale: 0.975))
                        }
                    }
                }
                .padding(.horizontal, 13)
                .padding(.vertical, 10)
                .modifier(YGCard(radius: 13))
            }
        }
    }

    private func quickCompanyNodes(from state: VPNPanelState) -> [VPNNodeOption] {
        let usable = state.nodes.filter { $0.isConfigured && !$0.isMaintenance }
        guard !usable.isEmpty else { return [] }
        var picked: [VPNNodeOption] = []
        if let active = usable.first(where: { $0.id == state.selectedID }) {
            picked.append(active)
        }
        for node in usable where !picked.contains(where: { $0.id == node.id }) {
            picked.append(node)
            if picked.count >= 4 { break }
        }
        return picked
    }

    private func quickSubscriptionMembers(
        group: YGYAMLProxyGroup,
        state: VPNPanelState,
        current: String?
    ) -> [String] {
        let usable = state.proxyMembers(for: group).filter { !VPNPanelState.isBuiltinAction($0) }
        guard !usable.isEmpty else { return [] }
        var picked: [String] = []
        if let current, usable.contains(current) {
            picked.append(current)
        }
        for item in usable where !picked.contains(item) {
            picked.append(item)
            if picked.count >= 4 { break }
        }
        return picked
    }

    private func overviewNoTakeoverBanner(state: VPNPanelState) -> some View {
        HStack(spacing: 8) {
            Image(systemName: "exclamationmark.triangle.fill")
                .font(.system(size: 12))
            Text("当前仅监听本地端口，浏览器与系统流量未走代理")
                .font(.yg(12, weight: .medium))
                .lineLimit(1)
                .truncationMode(.tail)
            Spacer(minLength: 6)
            Button {
                triggerOverviewTunToggle()
            } label: {
                Text(state.tunInstalling ? "授权中…" : "一键开启 Tun")
                    .font(.yg(11.5, weight: .semibold))
                    .padding(.horizontal, 10)
                    .frame(height: 23)
                    .background(Capsule().fill(YGAuthPalette.amber.opacity(0.20)))
                    .overlay(Capsule().strokeBorder(YGAuthPalette.amber.opacity(0.36), lineWidth: 0.7))
            }
            .buttonStyle(YGSelectableCardButtonStyle(scale: 0.96))
            .disabled(state.tunInstalling || applying)

            Button {
                triggerOverviewSystemProxyToggle(enableOnly: true)
            } label: {
                Text("开启系统代理")
                    .font(.yg(11.5, weight: .semibold))
                    .padding(.horizontal, 10)
                    .frame(height: 23)
                    .background(YGAuroraSurface(shape: Capsule(), style: .elevated, theme: ygTheme))
            }
            .buttonStyle(YGSelectableCardButtonStyle(scale: 0.96))
            .disabled(applying)
        }
        .foregroundStyle(YGAuthPalette.amber)
        .padding(.horizontal, 12)
        .frame(height: 34)
        .frame(maxWidth: .infinity)
        .background(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .fill(YGAuthPalette.amberSoft)
                .overlay(
                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                        .strokeBorder(YGAuthPalette.amber.opacity(0.28), lineWidth: 0.75)
                )
        )
    }

    private func overviewTakeoverCapsules(state: VPNPanelState) -> some View {
        let tunEnabled = state.tunActive || settings.tunEnabled
        let sysEnabled = state.systemProxyActive || settings.systemProxyEnabled

        let tunSubtitle: String = {
            if state.tunInstalling || installingTunHelper { return "正在授权安装后台服务…" }
            if state.tunActive { return "已接管全系统与终端流量" }
            if settings.tunEnabled { return "已开启 · 连接后接管全系统流量" }
            return state.tunHelperInstalled ? "未开启 · 点击一键接管" : "点击授权安装后台服务并开启"
        }()
        let tunBadge: String = {
            if state.tunInstalling || installingTunHelper { return "授权中…" }
            if state.tunActive { return "已接管" }
            if settings.tunEnabled { return "待连接" }
            return state.tunHelperInstalled ? "未开启" : "安装开启"
        }()

        let sysSubtitle: String = {
            if state.systemProxyActive { return "已接管浏览器与系统代理应用" }
            if settings.systemProxyEnabled { return "已开启 · 连接后接管系统代理" }
            return "未开启 · 点击切换系统代理"
        }()
        let sysBadge: String = {
            if state.systemProxyActive { return "已接管" }
            if settings.systemProxyEnabled { return "待连接" }
            return "未开启"
        }()

        return HStack(spacing: 8) {
            overviewTakeoverPill(
                symbol: "shield.lefthalf.filled",
                title: "Tun 虚拟网卡",
                subtitle: tunSubtitle,
                badge: tunBadge,
                active: tunEnabled,
                live: state.tunActive,
                busy: state.tunInstalling || installingTunHelper,
                disabled: state.tunInstalling || installingTunHelper || applying || state.switchingID != nil || state.switchingSubscriptionID != nil
            ) {
                triggerOverviewTunToggle()
            }

            overviewTakeoverPill(
                symbol: "globe",
                title: "系统代理",
                subtitle: sysSubtitle,
                badge: sysBadge,
                active: sysEnabled,
                live: state.systemProxyActive,
                busy: false,
                disabled: applying || state.switchingID != nil || state.switchingSubscriptionID != nil
            ) {
                triggerOverviewSystemProxyToggle(enableOnly: false)
            }
        }
    }

    private func overviewTakeoverPill(
        symbol: String,
        title: String,
        subtitle: String,
        badge: String,
        active: Bool,
        live: Bool,
        busy: Bool,
        disabled: Bool,
        action: @escaping () -> Void
    ) -> some View {
        let shape = RoundedRectangle(cornerRadius: 11, style: .continuous)
        return Button(action: action) {
            HStack(spacing: 9) {
                ZStack {
                    if active {
                        YGAuroraSurface(
                            shape: RoundedRectangle(cornerRadius: 8, style: .continuous),
                            style: .accent,
                            theme: ygTheme
                        )
                        .frame(width: 28, height: 28)
                    } else {
                        RoundedRectangle(cornerRadius: 8, style: .continuous)
                            .fill(YGGlassTokens.wellBackground)
                            .frame(width: 28, height: 28)
                    }
                    if busy && !reduceMotion {
                        ProgressView()
                            .controlSize(.mini)
                            .scaleEffect(0.75)
                    } else {
                        Image(systemName: symbol)
                            .font(.system(size: 12.5, weight: .semibold))
                            .foregroundStyle(active ? ygTheme.buttonText : Color.secondary)
                    }
                }

                VStack(alignment: .leading, spacing: 1.5) {
                    Text(title)
                        .font(.yg(12.5, weight: .semibold))
                        .foregroundStyle(active ? selectedInk : Color.primary)
                        .lineLimit(1)
                    Text(subtitle)
                        .font(.yg(10.5))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.tail)
                }

                Spacer(minLength: 4)

                Text(badge)
                    .font(.yg(10.5, weight: .semibold))
                    .foregroundStyle(live ? YGPalette.connected : (active ? ygTheme.accentInk : Color.secondary))
                    .padding(.horizontal, 7)
                    .padding(.vertical, 2.5)
                    .background(
                        Capsule().fill(
                            live ? YGAuthPalette.greenSoft : (active ? ygTheme.accent.opacity(0.14) : YGGlassTokens.wellBackground)
                        )
                    )
                    .overlay(
                        Capsule().strokeBorder(
                            live ? YGPalette.connected.opacity(0.24) : .clear,
                            lineWidth: 0.6
                        )
                    )
                    .fixedSize()
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 7)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background {
                if active {
                    YGAuroraSurface(shape: shape, style: .tinted, theme: ygTheme)
                } else {
                    shape
                        .fill(YGGlassTokens.insetCardBackground)
                        .overlay(shape.strokeBorder(YGGlassTokens.hairlineSubtle, lineWidth: 0.75))
                }
            }
            .contentShape(shape)
        }
        .buttonStyle(YGSelectableCardButtonStyle(scale: 0.98))
        .disabled(disabled)
        .opacity(disabled && !busy ? 0.6 : 1)
        .accessibilityAddTraits(active ? .isSelected : [])
    }

    private func triggerOverviewTunToggle() {
        if let onQuickToggleTun {
            onQuickToggleTun()
            return
        }
        if settings.tunEnabled {
            var updated = settings
            updated.tunEnabled = false
            if !updated.proxyEnabled {
                updated.proxyEnabled = true
                updated.mixedPort = updated.mixedPort ?? 7897
            }
            commitImmediateSettings(updated, section: .proxy)
            return
        }
        if model.state.tunHelperInstalled {
            var updated = settings
            updated.tunEnabled = true
            commitImmediateSettings(updated, section: .proxy)
        } else if let onInstallTunHelper {
            guard !installingTunHelper, !uninstallingTunHelper else { return }
            installingTunHelper = true
            tunInstallError = nil
            tunUninstallSuccess = false
            Task { @MainActor in
                defer { installingTunHelper = false }
                do {
                    try await onInstallTunHelper()
                    tunInstallSuccess = true
                    tunInstallCount += 1
                    var updated = settings
                    updated.tunEnabled = true
                    commitImmediateSettings(updated, section: .proxy)
                } catch YGTunHelperError.authorizationCancelled {
                    // User cancelled admin authorization; stay quiet.
                } catch {
                    applyError = YGDisplay.safeText(error.localizedDescription, fallback: "安装 TUN 后台服务失败。")
                }
            }
        }
    }

    private func triggerOverviewSystemProxyToggle(enableOnly: Bool) {
        if enableOnly && (model.state.systemProxyActive || settings.systemProxyEnabled) {
            return
        }
        if let onQuickToggleSystemProxy {
            onQuickToggleSystemProxy()
            return
        }
        var updated = settings
        updated.systemProxyEnabled = enableOnly ? true : !updated.systemProxyEnabled
        if updated.systemProxyEnabled && !updated.proxyEnabled {
            updated.proxyEnabled = true
            updated.mixedPort = updated.mixedPort ?? 7897
        }
        commitImmediateSettings(updated, section: .proxy)
    }

    private func overviewLocalProxyCard(state: VPNPanelState, proxyAddr: String?) -> some View {
        let listenPort = state.mixedPort ?? state.httpPort ?? state.socksPort ?? settings.mixedPort ?? settings.httpPort ?? settings.socksPort
        let displayAddr = proxyAddr ?? listenPort.map { "127.0.0.1:\($0)" }
        let shellExportCmd: String? = {
            guard let port = state.mixedPort ?? state.httpPort ?? settings.mixedPort ?? settings.httpPort else { return nil }
            let socks = state.mixedPort ?? state.socksPort ?? settings.mixedPort ?? settings.socksPort ?? port
            return "export https_proxy=http://127.0.0.1:\(port) http_proxy=http://127.0.0.1:\(port) all_proxy=socks5://127.0.0.1:\(socks)"
        }()

        return VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 6) {
                Text("本地代理端口")
                    .font(.yg(12, weight: .semibold))
                    .foregroundStyle(.secondary)
                if proxyAddr != nil {
                    Text("监听中")
                        .font(.yg(10, weight: .semibold))
                        .foregroundStyle(YGPalette.connected)
                        .padding(.horizontal, 5.5)
                        .padding(.vertical, 1)
                        .background(Capsule().fill(YGAuthPalette.greenSoft))
                }
                Spacer(minLength: 4)
                Button {
                    model.openSettings(section: .proxy)
                } label: {
                    Text("端口设置 ›")
                        .font(.yg(11, weight: .medium))
                        .foregroundStyle(selectedInk)
                }
                .buttonStyle(.plain)
            }

            HStack(spacing: 6) {
                Text(settings.mixedPort != nil ? "混合代理" : "本地监听")
                    .font(.yg(12))
                    .foregroundStyle(.secondary)
                Spacer(minLength: 4)
                Text(displayAddr ?? "未开启")
                    .font(.ygMono(12, weight: .semibold))
                    .monospacedDigit()
                    .foregroundStyle(displayAddr == nil ? .tertiary : .primary)
                    .textSelection(.enabled)
                if let displayAddr {
                    Button {
                        let board = NSPasteboard.general
                        board.clearContents()
                        copiedAddress = board.setString(displayAddr, forType: .string)
                        copyAddressCount += 1
                    } label: {
                        Image(systemName: copiedAddress ? "checkmark" : "doc.on.doc")
                            .font(.system(size: 11))
                            .foregroundStyle(copiedAddress ? YGPalette.connected : Color.secondary)
                            .frame(width: 22, height: 22)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(YGCapsuleButtonStyle(circular: true))
                    .help(copiedAddress ? "已复制" : "复制代理地址")
                    .task(id: copyAddressCount) {
                        guard copiedAddress else { return }
                        do {
                            try await Task.sleep(nanoseconds: 1_200_000_000)
                            copiedAddress = false
                        } catch { }
                    }
                }
            }

            Rectangle()
                .fill(YGGlassTokens.hairlineSubtle)
                .frame(height: 1)

            HStack(spacing: 8) {
                if let httpPort = state.httpPort ?? settings.httpPort, state.mixedPort == nil && settings.mixedPort == nil {
                    compactInfoChip(label: "HTTP", value: ":\(httpPort)")
                }
                if let socksPort = state.socksPort ?? settings.socksPort, state.mixedPort == nil && settings.mixedPort == nil {
                    compactInfoChip(label: "SOCKS5", value: ":\(socksPort)")
                }
                if settings.mixedPort != nil || state.mixedPort != nil {
                    compactInfoChip(label: "协议", value: "HTTP · SOCKS5")
                }
                compactInfoChip(label: "分流", value: YGDisplay.modeName(state.routeMode))
                Spacer(minLength: 4)
                if let shellExportCmd {
                    Button {
                        let board = NSPasteboard.general
                        board.clearContents()
                        copiedShellEnv = board.setString(shellExportCmd, forType: .string)
                        copyShellEnvCount += 1
                    } label: {
                        HStack(spacing: 3.5) {
                            Image(systemName: copiedShellEnv ? "checkmark" : "terminal")
                                .font(.system(size: 10, weight: .medium))
                            Text(copiedShellEnv ? "已复制" : "复制终端命令")
                                .font(.yg(10.5, weight: .medium))
                        }
                        .foregroundStyle(copiedShellEnv ? YGPalette.connected : Color.secondary)
                        .padding(.horizontal, 8)
                        .frame(height: 23)
                        .background(YGAuroraSurface(shape: Capsule(), style: .elevated, theme: ygTheme))
                    }
                    .buttonStyle(YGSelectableCardButtonStyle(scale: 0.96))
                    .help("复制 export https_proxy / http_proxy / all_proxy 命令到终端")
                    .task(id: copyShellEnvCount) {
                        guard copiedShellEnv else { return }
                        do {
                            try await Task.sleep(nanoseconds: 1_500_000_000)
                            copiedShellEnv = false
                        } catch { }
                    }
                }
            }
        }
        .padding(.horizontal, 13)
        .padding(.vertical, 11)
        .frame(maxWidth: .infinity, minHeight: 112, alignment: .topLeading)
        .modifier(YGCard(radius: 12))
    }

    private func overviewActiveTargetCard(state: VPNPanelState) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            if !state.isCompanyAssignedActive, let sub = state.activeSubscription {
                HStack(spacing: 6) {
                    Text(sub.name)
                        .font(.yg(12, weight: .semibold))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.tail)
                    Text(sub.source.displayLabel)
                        .font(.yg(10, weight: .semibold))
                        .foregroundStyle(ygTheme.accentInk)
                        .padding(.horizontal, 5.5)
                        .padding(.vertical, 1)
                        .background(Capsule().fill(ygTheme.accent.opacity(0.12)))
                    Spacer(minLength: 4)
                    Button {
                        withAnimation(YGMotion.indicator(reduced: reduceMotion)) {
                            page = .proxies
                        }
                    } label: {
                        Text("切换节点 ›")
                            .font(.yg(11, weight: .medium))
                            .foregroundStyle(selectedInk)
                    }
                    .buttonStyle(.plain)
                }

                HStack(spacing: 6) {
                    Text(state.activePrimaryGroupName ?? "主代理组")
                        .font(.yg(12))
                        .foregroundStyle(.secondary)
                    Spacer(minLength: 4)
                    Text(state.activePrimaryProxyName ?? "—")
                        .font(.yg(12, weight: .semibold))
                        .lineLimit(1)
                        .truncationMode(.middle)
                }

                Rectangle()
                    .fill(YGGlassTokens.hairlineSubtle)
                    .frame(height: 1)

                if let usage = sub.usage, usage.hasQuota {
                    let barColor: Color = (usage.isExpired || usage.usageFraction >= 1.0)
                        ? YGPalette.destructive
                        : (usage.usageFraction >= 0.8 ? YGAuthPalette.amber : ygTheme.accent)
                    VStack(alignment: .leading, spacing: 4) {
                        HStack(spacing: 4) {
                            Text(usage.formattedUsageSummary)
                                .font(.yg(10.5))
                                .monospacedDigit()
                                .foregroundStyle(.secondary)
                            Spacer(minLength: 4)
                            if let expire = usage.formattedExpireDate {
                                Text(usage.isExpired ? "已过期" : "到期 \(expire)")
                                    .font(.yg(10.5))
                                    .monospacedDigit()
                                    .foregroundStyle(usage.isExpired ? AnyShapeStyle(YGPalette.destructive) : AnyShapeStyle(.tertiary))
                            }
                        }
                        GeometryReader { geo in
                            Capsule()
                                .fill(YGGlassTokens.wellBackground)
                                .overlay(alignment: .leading) {
                                    Capsule()
                                        .fill(
                                            (usage.isExpired || usage.usageFraction >= 1.0 || usage.usageFraction >= 0.8)
                                                ? AnyShapeStyle(barColor)
                                                : AnyShapeStyle(ygTheme.barGradient)
                                        )
                                        .frame(width: max(usage.usedBytes > 0 ? 4 : 0, geo.size.width * usage.usageFraction))
                                }
                        }
                        .frame(height: 5.5)
                    }
                } else {
                    HStack(spacing: 8) {
                        compactInfoChip(label: "规模", value: "\(sub.proxyCount) 节点 · \(sub.groupCount) 组")
                        Spacer(minLength: 0)
                        if sub.ruleCount > 0 {
                            compactInfoChip(label: "规则", value: "\(sub.ruleCount) 条")
                        }
                    }
                }
            } else {
                let selectedNode = state.selectedNode
                let serverText = selectedNode.map {
                    let text = YGDisplay.safeText($0.serverLabel, fallback: "")
                    return text.isEmpty ? "—" : text
                } ?? "—"
                let channelText = selectedNode?.protocolSummary
                    ?? (state.isConnected ? (state.tunnelAddressSummary ?? "—") : "—")

                HStack(spacing: 6) {
                    Text(selectedNode?.displayName ?? "未选择节点")
                        .font(.yg(12, weight: .semibold))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                    Spacer(minLength: 4)
                    Text(selectedNode?.isCloudManaged == true ? "云端同步" : "本机钥匙串")
                        .font(.yg(10))
                        .foregroundStyle(.tertiary)
                }

                HStack(spacing: 6) {
                    Text(serverText)
                        .font(.yg(11.5))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                    Spacer(minLength: 6)
                    Text(channelText)
                        .font(.ygMono(11))
                        .foregroundStyle(.tertiary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }

                Rectangle()
                    .fill(YGGlassTokens.hairlineSubtle)
                    .frame(height: 1)

                if let selectedNode, selectedNode.isCloudManaged {
                    let fallbackQuota = selectedNode.monthlyQuotaBytes ?? YGNodeTrafficSummary.defaultMonthlyQuotaBytes
                    let mt = selectedNode.monthlyTraffic
                    let usedBytes = mt?.totalBytes ?? 0
                    let quotaBytes = mt?.monthlyQuotaBytes ?? fallbackQuota
                    let fraction = mt?.progressFraction ?? 0
                    let pctText = String(format: "%.1f%%", mt?.usagePercent ?? 0)
                    let barColor: Color = (mt?.isExceeded == true)
                        ? YGPalette.destructive
                        : ((mt?.isWarning == true) ? YGAuthPalette.amber : ygTheme.accent)

                    VStack(alignment: .leading, spacing: 4) {
                        HStack(spacing: 4) {
                            Text("本月配额")
                                .font(.yg(10.5))
                                .foregroundStyle(.secondary)
                            Spacer(minLength: 4)
                            Text("\(YGDisplay.bytes(Double(usedBytes))) / \(YGDisplay.bytes(Double(quotaBytes)))")
                                .font(.yg(10.5))
                                .monospacedDigit()
                                .foregroundStyle(.secondary)
                            Text(pctText)
                                .font(.ygMono(10.5, weight: .semibold))
                                .monospacedDigit()
                                .foregroundStyle((mt?.isExceeded == true) ? YGPalette.destructive : ((mt?.isWarning == true) ? YGAuthPalette.amber : .secondary))
                        }
                        GeometryReader { geo in
                            Capsule()
                                .fill(YGGlassTokens.wellBackground)
                                .overlay(alignment: .leading) {
                                    Capsule()
                                        .fill(
                                            (mt?.isExceeded == true || mt?.isWarning == true)
                                                ? AnyShapeStyle(barColor)
                                                : AnyShapeStyle(ygTheme.barGradient)
                                        )
                                        .frame(width: max(usedBytes > 0 ? 4 : 0, geo.size.width * fraction))
                                }
                        }
                        .frame(height: 5.5)
                    }
                    .help(mt.map {
                        "本月下行 \(YGDisplay.bytes(Double($0.rxBytes))) · 上行 \(YGDisplay.bytes(Double($0.txBytes)))"
                    } ?? "本月节点流量配额")
                } else {
                    HStack(spacing: 8) {
                        compactInfoChip(label: "节点数", value: "\(state.nodes.filter(\.isConfigured).count) 可用")
                        Spacer(minLength: 0)
                        Button {
                            withAnimation(YGMotion.indicator(reduced: reduceMotion)) {
                                page = .proxies
                            }
                        } label: {
                            Text("管理节点 ›")
                                .font(.yg(11, weight: .medium))
                                .foregroundStyle(selectedInk)
                        }
                        .buttonStyle(.plain)
                    }
                }
            }
        }
        .padding(.horizontal, 13)
        .padding(.vertical, 11)
        .frame(maxWidth: .infinity, minHeight: 112, alignment: .topLeading)
        .modifier(YGCard(radius: 12))
    }

    private func compactInfoChip(label: String, value: String) -> some View {
        HStack(spacing: 4) {
            Text(label)
                .font(.yg(10.5))
                .foregroundStyle(.tertiary)
            Text(value)
                .font(.yg(11, weight: .medium))
                .foregroundStyle(.secondary)
                .monospacedDigit()
        }
        .lineLimit(1)
    }

    private func overviewSubtitle(state: VPNPanelState) -> String {
        if let notice = state.nodeNotice { return notice }
        let modeTitle = YGDisplay.modeName(state.routeMode)
        if state.tunActive && state.systemProxyActive {
            return "\(modeTitle) · 系统代理与 TUN 已接管"
        }
        if state.tunActive {
            return "\(modeTitle) · TUN 已接管全系统流量"
        }
        if state.systemProxyActive {
            return "\(modeTitle) · 已接管 macOS 系统代理"
        }
        return "\(modeTitle) · 指定应用经本地代理出站"
    }

    private func routeEndpoint<Icon: View>(
        title: String,
        sub: String,
        accented: Bool = false,
        @ViewBuilder icon: () -> Icon
    ) -> some View {
        VStack(spacing: 3.5) {
            ZStack {
                YGAuroraSurface(
                    shape: Circle(),
                    style: accented ? .tinted : .elevated,
                    theme: ygTheme
                )
                if accented {
                    Circle()
                        .strokeBorder(ygTheme.barGradient, lineWidth: 1.0)
                        .opacity(0.65)
                }
                icon()
            }
            .frame(width: 32, height: 32)

            Text(title)
                .font(.yg(11.5, weight: .semibold))
                .lineLimit(1)
                .truncationMode(.middle)
            Text(sub)
                .font(.yg(10.5))
                .foregroundStyle(.secondary)
                .monospacedDigit()
                .lineLimit(1)
                .truncationMode(.middle)
        }
    }

    private var groupDivider: some View {
        Rectangle()
            .fill(YGGlassTokens.hairline)
            .frame(height: 1)
    }

    // MARK: - Rules Page

    @ViewBuilder
    private var rulesPage: some View {
        let state = model.state
        let isSubscriptionMode = !state.isCompanyAssignedActive
        let snapshot: YGRuleSnapshot? = {
            if isSubscriptionMode {
                if let live = state.ruleSnapshot, live.source.hasPrefix("subscription:") {
                    return live
                }
                if let parsed = state.activeSubscriptionParsed {
                    let customLines = Self.formatSubscriptionCustomRulesPreview(
                        settings.rules,
                        proxyAction: parsed.primaryGroupName
                    )
                    return YGMihomoEngine.makeSubscriptionRuleSnapshot(
                        subscriptionID: state.activeSubscriptionID,
                        parsed: parsed,
                        customRules: customLines
                    )
                }
                return nil
            }
            return state.ruleSnapshot ?? YGRuleEngine.previewSnapshot(settings: settings)
        }()
        let canEditCustom = settings.mode == "rule" && (isSubscriptionMode || settings.ruleSource != .clashSnapshot)

        HStack(spacing: 6) {
            if settings.mode != "rule" {
                Text(YGDisplay.modeName(settings.mode))
                    .font(.yg(12, weight: .semibold))
                Text("· 所有请求均按此模式处理")
                    .font(.yg(12))
                    .foregroundStyle(.secondary)
            } else if isSubscriptionMode {
                Text("当前订阅规则")
                    .font(.yg(12, weight: .semibold))
                if let snapshot {
                    let customSuffix = settings.rules.isEmpty ? "" : " · 含 \(settings.rules.count) 条自定义置顶"
                    Text("· \(snapshot.ruleCount.formatted()) 条\(customSuffix)")
                        .font(.yg(12))
                        .foregroundStyle(.secondary)
                } else {
                    Text("· 正在载入…")
                        .font(.yg(12))
                        .foregroundStyle(.secondary)
                }
            } else {
                Text(settings.ruleSource.title)
                    .font(.yg(12, weight: .semibold))
                Text("· \((snapshot?.ruleCount ?? 0).formatted()) 条 · " + (settings.aiAppsViaVPN ? "AI 应用优先已开启" : "AI 应用优先已关闭"))
                    .font(.yg(12))
                    .foregroundStyle(.secondary)
            }
            Spacer(minLength: 8)
            if isSubscriptionMode {
                Button {
                    page = .subscriptions
                } label: {
                    Text("管理订阅 ›")
                        .font(.yg(12))
                        .foregroundStyle(selectedInk)
                }
                .buttonStyle(.plain)
            } else {
                Button {
                    model.openSettings(section: .advanced)
                } label: {
                    Text("在设置中修改 ›")
                        .font(.yg(12))
                        .foregroundStyle(selectedInk)
                }
                .buttonStyle(.plain)
            }
        }
        .padding(.horizontal, 4)

        if settings.mode == "rule" {
            YGClashRuleBrowser(
                snapshot: snapshot,
                reloadToken: clashBrowserRevision,
                emptyHint: isSubscriptionMode
                    ? "当前订阅尚未载入规则，请在「订阅」页刷新或重新导入"
                    : "尚未导入离线规则副本，请在 设置 · 高级 中导入",
                fallbackToOfflineClashSnapshot: !isSubscriptionMode,
                externalQuery: $ruleQuery,
                customRuleCount: settings.rules.count,
                canEditCustomRules: canEditCustom,
                selectedCustomIndex: selectedCustomRuleIndex,
                onSelectCustomIndex: { idx in
                    selectedCustomRuleIndex = idx
                },
                onAddCustomRule: canEditCustom ? {
                    editor = RuleSelection(index: nil, rule: YGRule())
                } : nil,
                onEditCustomRule: canEditCustom ? { idx in
                    guard settings.rules.indices.contains(idx) else { return }
                    editor = RuleSelection(index: idx, rule: settings.rules[idx])
                } : nil,
                onRemoveCustomRule: canEditCustom ? { idx in
                    var updated = settings
                    guard updated.rules.indices.contains(idx) else { return }
                    updated.rules.remove(at: idx)
                    selectedCustomRuleIndex = nil
                    commitImmediateSettings(updated)
                } : nil
            )
            .frame(maxHeight: .infinity)
        } else {
            YGSettingsGroup {
                HStack(spacing: 10) {
                    Image(systemName: settings.mode == "all" ? "arrow.up.right.circle" : "arrow.right.circle")
                        .font(.system(size: 14))
                        .foregroundStyle(ygTheme.accent)
                    Text(settings.mode == "all"
                         ? "当前为全局代理模式，全部流量经当前节点出站。"
                         : "当前为全局直连模式，全部流量不经过代理。")
                        .foregroundStyle(.secondary)
                    Spacer()
                }
                .frame(minHeight: 44)
            }
            Spacer(minLength: 0)
        }
    }

    static func formatSubscriptionCustomRulesPreview(_ rules: [YGRule], proxyAction: String) -> [String] {
        var result: [String] = []
        result.reserveCapacity(rules.count)
        for rule in rules {
            let value = rule.value.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !value.isEmpty, !value.contains(",") else { continue }
            let action = rule.action.lowercased() == "direct" ? "DIRECT" : proxyAction
            switch rule.kind.lowercased() {
            case "cidr":
                let parts = value.split(separator: "/", omittingEmptySubsequences: false)
                guard parts.count == 2, let prefix = Int(parts[1]) else { continue }
                let address = String(parts[0])
                if IPv6Address(address) != nil, (0...128).contains(prefix) {
                    result.append("IP-CIDR6,\(value),\(action),no-resolve")
                } else if IPv4Address(address) != nil, (0...32).contains(prefix) {
                    result.append("IP-CIDR,\(value),\(action),no-resolve")
                }
            default:
                let cleaned = value.trimmingCharacters(in: CharacterSet(charactersIn: "."))
                guard !cleaned.isEmpty else { continue }
                result.append("DOMAIN-SUFFIX,\(cleaned.lowercased()),\(action)")
            }
        }
        return result
    }

    // MARK: - Settings Page (外观与主题 / 通用 / 代理 / 高级 全部平铺)

    private var settingsPage: some View {
        VStack(alignment: .leading, spacing: 0) {
            VStack(alignment: .leading, spacing: 0) {
                Text("外观与主题")
                    .font(.yg(10.5, weight: .semibold))
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 8)
                    .padding(.top, 0)
                    .padding(.bottom, 4)
                    .accessibilityAddTraits(.isHeader)
                YGThemeSettingsView()
            }

            settingsSection(.general) {
                generalSettingsContent
            }
            settingsSection(.proxy) {
                proxySettingsContent
            }
            settingsSection(.advanced) {
                advancedSettingsContent
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private func settingsSection<Content: View>(
        _ section: YGSettingsSection,
        isFirst: Bool = false,
        @ViewBuilder content: () -> Content
    ) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            Text(section.title)
                .font(.yg(10.5, weight: .semibold))
                .foregroundStyle(.secondary)
                .padding(.horizontal, 8)
                .padding(.top, isFirst ? 0 : 14)
                .padding(.bottom, 4)
                .accessibilityAddTraits(.isHeader)
                .background(
                    GeometryReader { geo in
                        Color.clear.preference(
                            key: YGSettingsSectionOffsetKey.self,
                            value: [section: geo.frame(in: .named("ygSettingsScroll")).minY]
                        )
                    }
                )

            VStack(alignment: .leading, spacing: 8) {
                content()
            }
        }
        .id(section)
    }

    @ViewBuilder
    private var generalSettingsContent: some View {
        YGSettingsGroup {
            HStack(spacing: 10) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("开机时启动意构加速")
                        .font(.yg(13))
                    if let launchAtLoginError {
                        Text(launchAtLoginError)
                            .font(.yg(11))
                            .foregroundStyle(.red)
                    }
                }
                Spacer()
                Toggle("开机时启动意构加速", isOn: Binding(
                    get: { launchAtLogin },
                    set: { toggleLaunchAtLogin($0) }
                ))
                .labelsHidden()
                .toggleStyle(YGSwitchStyle(size: .small))
            }
            .frame(minHeight: 36)

            groupDivider

            HStack(spacing: 10) {
                Text("启动时连接上次节点")
                    .font(.yg(13))
                Spacer()
                Toggle("启动时连接上次节点", isOn: $connectOnLaunch)
                    .labelsHidden()
                    .toggleStyle(YGSwitchStyle(size: .small))
            }
            .frame(minHeight: 36)

            groupDivider

            HStack(spacing: 10) {
                Text("意外断开时自动重连")
                    .font(.yg(13))
                Spacer()
                Toggle("意外断开时自动重连", isOn: $autoReconnect)
                    .labelsHidden()
                    .toggleStyle(YGSwitchStyle(size: .small))
            }
            .frame(minHeight: 36)
        }

        YGSettingsGroup {
            HStack(spacing: 10) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("在菜单栏显示延迟")
                        .font(.yg(13))
                    Text("在 Y 图标旁显示当前节点的整数毫秒")
                        .font(.yg(11))
                        .foregroundStyle(.tertiary)
                }
                Spacer(minLength: 8)
                HStack(spacing: 6) {
                    menuBarPreviewPill(text: nil)
                    menuBarPreviewPill(text: "115")
                }
                Toggle("在菜单栏显示延迟", isOn: $menuBarLatency)
                    .labelsHidden()
                    .toggleStyle(YGSwitchStyle(size: .small))
            }
            .padding(.vertical, 6)
            .frame(minHeight: 46)

            groupDivider

            HStack(spacing: 10) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("在 Dock 栏显示图标")
                        .font(.yg(13))
                    Text("开启后在程序坞与 ⌘Tab 应用切换器中显示")
                        .font(.yg(11))
                        .foregroundStyle(.tertiary)
                }
                Spacer(minLength: 8)
                Toggle("在 Dock 栏显示图标", isOn: $showInDock)
                    .labelsHidden()
                    .toggleStyle(YGSwitchStyle(size: .small))
            }
            .padding(.vertical, 6)
            .frame(minHeight: 46)
        }
    }

    private func menuBarPreviewPill(text: String?) -> some View {
        HStack(spacing: 3) {
            YGLogo()
                .frame(width: 11, height: 11)
            if let text {
                Text(text)
                    .font(.yg(10.5, weight: .medium))
                    .monospacedDigit()
            }
        }
        .padding(.horizontal, 7)
        .frame(height: 20)
        .background(
            RoundedRectangle(cornerRadius: 5, style: .continuous)
                .fill(YGGlassTokens.wellBackground)
                .overlay(
                    RoundedRectangle(cornerRadius: 5, style: .continuous)
                        .strokeBorder(YGGlassTokens.hairline, lineWidth: 0.5)
                )
        )
    }

    @ViewBuilder
    private var proxySettingsContent: some View {
        YGSettingsGroup {
            HStack(spacing: 10) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("系统代理")
                        .font(.yg(13))
                    Text(model.state.tunHelperInstalled
                         ? "让遵循系统代理的应用经意构加速出站（后台服务免密切换）"
                         : "让遵循系统代理的应用经意构加速出站（安装下方后台服务后可免密切换）")
                        .font(.yg(11))
                        .foregroundStyle(.tertiary)
                }
                Spacer()
                Toggle("系统代理", isOn: Binding(
                    get: { settings.systemProxyEnabled },
                    set: { enabled in
                        var updated = settings
                        updated.systemProxyEnabled = enabled
                        if enabled && !updated.proxyEnabled {
                            updated.proxyEnabled = true
                            updated.mixedPort = updated.mixedPort ?? 7897
                        }
                        commitImmediateSettings(updated, section: .proxy)
                    }
                ))
                .labelsHidden()
                .toggleStyle(YGSwitchStyle(size: .small))
                .disabled(!settings.proxyEnabled)
            }
            .padding(.vertical, 5)
            .frame(minHeight: 44)

            groupDivider

            HStack(spacing: 10) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Tun 虚拟网卡")
                        .font(.yg(13))
                    Text("接管终端和不走系统代理的应用，首次需要授权")
                        .font(.yg(11))
                        .foregroundStyle(.secondary)
                }
                Spacer()
                tunStatusControl
                Toggle("Tun 虚拟网卡", isOn: Binding(
                    get: { settings.tunEnabled },
                    set: { enabled in
                        var updated = settings
                        updated.tunEnabled = enabled
                        commitImmediateSettings(updated, section: .proxy)
                    }
                ))
                .labelsHidden()
                .toggleStyle(YGSwitchStyle(size: .small))
                .disabled(installingTunHelper || uninstallingTunHelper)
            }
            .padding(.vertical, 5)
            .frame(minHeight: 44)
        }
        .task(id: tunInstallCount) {
            guard tunInstallSuccess else { return }
            do {
                try await Task.sleep(nanoseconds: 2_000_000_000)
                tunInstallSuccess = false
            } catch { }
        }
        .task(id: tunUninstallCount) {
            guard tunUninstallSuccess else { return }
            do {
                try await Task.sleep(nanoseconds: 2_500_000_000)
                tunUninstallSuccess = false
            } catch { }
        }
        .alert("卸载后台服务？", isPresented: $showingUninstallTunHelperConfirm) {
            Button("取消", role: .cancel) { }
            Button("卸载服务", role: .destructive) {
                uninstallTunHelper()
            }
        } message: {
            Text("卸载将停止 TUN 模式并移除系统启动项（LaunchDaemon），需要管理员授权。之后再次开启 TUN 模式时需重新授权安装。")
        }

        if let tunInstallError {
            Text(tunInstallError)
                .font(.yg(11.5))
                .foregroundStyle(.red)
                .fixedSize(horizontal: false, vertical: true)
        } else if tunUninstallSuccess {
            Label("后台服务已卸载，下次开启 TUN 模式时将重新请求授权。", systemImage: "checkmark.circle.fill")
                .font(.yg(11.5))
                .foregroundStyle(YGPalette.connected)
        }

        YGSettingsGroup {
            HStack(spacing: 10) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("本地代理")
                        .font(.yg(13))
                    Text("开启后其他应用可填写下方本地端口地址")
                        .font(.yg(11))
                        .foregroundStyle(.tertiary)
                }
                Spacer()
                Toggle("本地代理", isOn: Binding(
                    get: { settings.proxyEnabled },
                    set: { enabled in
                        var updated = settings
                        updated.proxyEnabled = enabled
                        if !enabled { updated.systemProxyEnabled = false }
                        commitImmediateSettings(updated, section: .proxy)
                    }
                ))
                .labelsHidden()
                .toggleStyle(YGSwitchStyle(size: .small))
            }
            .padding(.vertical, 5)
            .frame(minHeight: 44)

            groupDivider

            portRow(title: "混合端口", subtitle: "HTTP 与 SOCKS5 共用", placeholder: "7897", key: \.mixed)
                .disabled(!settings.proxyEnabled)
                .opacity(settings.proxyEnabled ? 1 : 0.55)

            groupDivider

            portRow(title: "SOCKS5", subtitle: nil, placeholder: "可选", key: \.socks)
                .disabled(!settings.proxyEnabled)
                .opacity(settings.proxyEnabled ? 1 : 0.55)

            groupDivider

            portRow(title: "HTTP", subtitle: nil, placeholder: "可选", key: \.http)
                .disabled(!settings.proxyEnabled)
                .opacity(settings.proxyEnabled ? 1 : 0.55)
        }

        if hasPortEdits || applyingPorts || portApplyError != nil || applySuccess {
            applyBar
        }

        if let applyError, applyErrorSection == .proxy {
            Text(applyError)
                .font(.yg(11.5))
                .foregroundStyle(.red)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private func portRow(title: String, subtitle: String?, placeholder: String, key: WritableKeyPath<YGPortDraft, String>) -> some View {
        HStack(spacing: 8) {
            Text(title)
                .font(.yg(13))
            if let subtitle {
                Text(subtitle)
                    .font(.yg(11))
                    .foregroundStyle(.tertiary)
            }
            Spacer(minLength: 8)
            TextField(placeholder, text: Binding(
                get: { ports[keyPath: key] },
                set: { input in
                    var draft = ports
                    draft[keyPath: key] = input
                    portEdits = draft == YGPortDraft(settings) ? nil : draft
                    portApplyError = nil
                    applySuccess = false
                }
            ))
            .font(.ygMono(12.5))
            .textFieldStyle(.roundedBorder)
            .multilineTextAlignment(.trailing)
            .monospacedDigit()
            .frame(width: 104)
            .accessibilityLabel(title)
        }
        .frame(minHeight: 35)
    }

    @ViewBuilder
    private var advancedSettingsContent: some View {
        YGAIPriorityRules(enabled: Binding(
            get: { settings.aiAppsViaVPN },
            set: { enabled in
                var updated = settings
                updated.aiAppsViaVPN = enabled
                commitImmediateSettings(updated, section: .advanced)
            }
        ))

        YGSettingsGroup {
            HStack(spacing: 10) {
                Text("规则来源")
                    .font(.yg(13))
                Spacer()
                YGMenuPicker(
                    options: YGRuleSource.allCases,
                    selection: Binding(
                        get: { settings.ruleSource },
                        set: { newSource in
                            guard settings.ruleSource != newSource else { return }
                            var updated = settings
                            updated.ruleSource = newSource
                            commitImmediateSettings(updated, section: .advanced)
                        }
                    ),
                    id: \.self,
                    title: \.title
                )
            }
            .frame(minHeight: 36)

            groupDivider

            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 10) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("导入 Clash 规则")
                            .font(.yg(13))
                        Text(model.state.clashSnapshotSummary ?? "读取本机 Clash 或 YAML 文件中的规则并保存为离线副本")
                            .font(.yg(11))
                            .foregroundStyle(.tertiary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                    Spacer(minLength: 8)
                    if syncingClashRules {
                        HStack(spacing: 5) {
                            if !reduceMotion { ProgressView().controlSize(.small) }
                            Text("导入中…").font(.yg(11.5)).foregroundStyle(.secondary)
                        }
                        .fixedSize()
                    } else if clashSyncSuccess {
                        Label("已保存", systemImage: "checkmark.circle.fill")
                            .font(.yg(11.5))
                            .foregroundStyle(YGPalette.connected)
                            .fixedSize()
                    }
                    HStack(spacing: 6) {
                        Button("同步本机", action: syncClashRules)
                            .controlSize(.small)
                            .disabled(syncingClashRules || onSyncClashRules == nil)
                            .help("从本机 Clash Party 配置读取并固化规则")
                        Button("YAML 文件…", action: importYAMLRules)
                            .controlSize(.small)
                            .disabled(syncingClashRules || onImportYAMLRules == nil)
                            .help("从 .yaml / .yml 配置文件仅导入分流规则")
                    }
                    .fixedSize()
                }
                .padding(.vertical, 5)
                .frame(minHeight: 44)

                if let clashSyncError {
                    Text(clashSyncError)
                        .font(.yg(11.5))
                        .foregroundStyle(.red)
                        .fixedSize(horizontal: false, vertical: true)
                        .padding(.bottom, 4)
                }
            }
            .task(id: clashSyncCount) {
                guard clashSyncSuccess else { return }
                do {
                    try await Task.sleep(nanoseconds: 2_000_000_000)
                    clashSyncSuccess = false
                } catch { }
            }

            groupDivider

            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 10) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("离线分流库")
                            .font(.yg(13))
                        Text(geoDataSummaryText)
                            .font(.yg(11))
                            .foregroundStyle(.tertiary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                    Spacer(minLength: 8)
                    if updatingGeoData {
                        HStack(spacing: 5) {
                            if !reduceMotion { ProgressView().controlSize(.small) }
                            Text("更新中…").font(.yg(11.5)).foregroundStyle(.secondary)
                        }
                    } else if geoDataSuccess {
                        Label("已更新", systemImage: "checkmark.circle.fill")
                            .font(.yg(11.5))
                            .foregroundStyle(YGPalette.connected)
                    }
                    Button("更新", action: updateGeoData)
                        .controlSize(.small)
                        .disabled(updatingGeoData || onUpdateGeoData == nil)
                }
                .padding(.vertical, 5)
                .frame(minHeight: 44)

                if let geoDataError {
                    Text(geoDataError)
                        .font(.yg(11.5))
                        .foregroundStyle(.red)
                        .fixedSize(horizontal: false, vertical: true)
                        .padding(.bottom, 4)
                }
            }
            .task(id: geoDataUpdateCount) {
                guard geoDataSuccess else { return }
                do {
                    try await Task.sleep(nanoseconds: 2_000_000_000)
                    geoDataSuccess = false
                } catch { }
            }

            groupDivider

            HStack(spacing: 10) {
                Text("未匹配的请求")
                    .font(.yg(13))
                Spacer()
                YGMenuPicker(
                    options: [(id: "proxy", title: "代理"), (id: "direct", title: "直连")],
                    selection: Binding(
                        get: { settings.fallback },
                        set: { newFallback in
                            guard settings.fallback != newFallback else { return }
                            var updated = settings
                            updated.fallback = newFallback
                            commitImmediateSettings(updated, section: .advanced)
                        }
                    ),
                    id: \.id,
                    title: { $0.title }
                )
            }
            .frame(minHeight: 36)
        }

        if let applyError, applyErrorSection != .proxy {
            Text(applyError)
                .font(.yg(11.5))
                .foregroundStyle(.red)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    // MARK: - Apply Bar & Helpers

    private var applyBar: some View {
        HStack(spacing: 8) {
            if applyingPorts {
                if !reduceMotion { ProgressView().controlSize(.small) }
                Text("正在应用…").font(.yg(11.5)).foregroundStyle(.secondary)
            } else if let error = portError ?? portApplyError {
                Text(error).font(.yg(11.5)).foregroundStyle(.red)
                    .fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
            } else if hasPortEdits {
                Text("端口已修改，应用后重新连接生效")
                    .font(.yg(11.5))
                    .foregroundStyle(.secondary)
            } else if applySuccess {
                Label("端口设置已应用", systemImage: "checkmark.circle.fill")
                    .font(.yg(11.5))
                    .foregroundStyle(YGPalette.connected)
            }
            Spacer(minLength: 6)
            Button("还原") {
                portEdits = nil
                portApplyError = nil
                applySuccess = false
            }
            .controlSize(.small)
            .disabled(!hasPortEdits)

            Button("应用", action: applyPorts)
                .buttonStyle(YGProminentButtonStyle(compact: true))
                .keyboardShortcut("s", modifiers: .command)
                .disabled(!hasPortEdits || portError != nil)
        }
        .padding(.horizontal, 2)
        .task(id: applySuccessCount) {
            guard applySuccess else { return }
            do {
                try await Task.sleep(nanoseconds: 1_800_000_000)
                applySuccess = false
            } catch { }
        }
    }

    private var canUninstallTunHelper: Bool {
        onUninstallTunHelper != nil && (model.state.tunHelperInstalled || YGTunHelper.isHelperInstalled)
    }

    private func uninstallTunHelperButton(controlSize: ControlSize = .mini) -> some View {
        Button("卸载服务") {
            showingUninstallTunHelperConfirm = true
        }
        .controlSize(controlSize)
        .disabled(installingTunHelper || uninstallingTunHelper)
        .help("停止 TUN 模式并移除后台服务与系统启动项")
    }

    @ViewBuilder
    private var tunStatusControl: some View {
        if installingTunHelper {
            HStack(spacing: 4) {
                if !reduceMotion { ProgressView().controlSize(.mini) }
                Text("授权中…").font(.yg(NSFont.preferredFont(forTextStyle: .caption2).pointSize)).foregroundStyle(.secondary)
            }
        } else if uninstallingTunHelper {
            HStack(spacing: 4) {
                if !reduceMotion { ProgressView().controlSize(.mini) }
                Text("卸载中…").font(.yg(NSFont.preferredFont(forTextStyle: .caption2).pointSize)).foregroundStyle(.secondary)
            }
        } else if model.state.tunHelperInstalled && model.state.tunHelperNeedsUpgrade {
            HStack(spacing: 6) {
                statusPill("有新版服务", color: YGAuthPalette.amber)
                if onInstallTunHelper != nil {
                    Button("更新服务", action: installTunHelper)
                        .buttonStyle(.borderedProminent)
                        .controlSize(.mini)
                        .disabled(installingTunHelper || uninstallingTunHelper)
                        .help("更新后台服务至最新版本（需管理员授权）")
                }
                if canUninstallTunHelper {
                    uninstallTunHelperButton()
                }
            }
            .fixedSize()
        } else if model.state.tunActive {
            HStack(spacing: 6) {
                statusPill("运行中", color: YGPalette.connected)
                if canUninstallTunHelper {
                    uninstallTunHelperButton()
                }
            }
            .fixedSize()
        } else if model.state.tunHelperInstalled || tunInstallSuccess {
            HStack(spacing: 6) {
                statusPill("已就绪", color: YGPalette.connected)
                if onInstallTunHelper != nil {
                    Button("重装", action: installTunHelper)
                        .controlSize(.mini)
                        .disabled(installingTunHelper || uninstallingTunHelper)
                        .help("更新并重新注册受限后台服务")
                }
                if canUninstallTunHelper {
                    uninstallTunHelperButton()
                }
            }
            .fixedSize()
        } else if onInstallTunHelper != nil {
            HStack(spacing: 6) {
                Button("安装后台服务…", action: installTunHelper)
                    .controlSize(.small)
                    .disabled(installingTunHelper || uninstallingTunHelper)
                    .help("安装受限后台服务，授权后即可开启 TUN 模式")
                if canUninstallTunHelper {
                    uninstallTunHelperButton(controlSize: .small)
                }
            }
            .fixedSize()
        } else if canUninstallTunHelper {
            HStack(spacing: 6) {
                statusPill("已安装", color: .secondary)
                uninstallTunHelperButton()
            }
            .fixedSize()
        } else {
            statusPill("需首次授权", color: .secondary)
        }
    }

    private func statusPill(_ title: String, color: Color) -> some View {
        Text(title)
            .font(.yg(NSFont.preferredFont(forTextStyle: .caption2).pointSize, weight: .medium))
            .padding(.horizontal, 7)
            .frame(height: 20)
            .foregroundStyle(color)
            .background(Capsule().fill(color.opacity(0.12)))
    }

    private func toggleLaunchAtLogin(_ enabled: Bool) {
        launchAtLoginError = nil
        do {
            if enabled {
                try SMAppService.mainApp.register()
            } else {
                try SMAppService.mainApp.unregister()
            }
            launchAtLogin = SMAppService.mainApp.status == .enabled
        } catch {
            launchAtLogin = SMAppService.mainApp.status == .enabled
            launchAtLoginError = "更新开机启动失败：\(error.localizedDescription)"
        }
    }

    private var geoDataSummaryText: String {
        let valid = geoDataFiles.filter { $0.sizeBytes > 0 }
        guard !valid.isEmpty else { return "按需手动下载，平时不联网" }
        let source = valid.contains(where: { $0.source == "用户更新" }) ? "用户更新" : "应用内置"
        let latest = valid.compactMap(\.modifiedAt).max()
        let dateText = latest.map { " · \(Self.geoDataDateFormatter.string(from: $0))" } ?? ""
        return "\(source)（\(valid.count) 个文件\(dateText)）"
    }

    private func updateGeoData() {
        guard let onUpdateGeoData, !updatingGeoData else { return }
        updatingGeoData = true
        geoDataError = nil
        geoDataSuccess = false
        Task { @MainActor in
            defer { updatingGeoData = false }
            do {
                let result = try await onUpdateGeoData()
                geoDataFiles = result.files
                geoDataSuccess = true
                geoDataUpdateCount += 1
            } catch {
                geoDataError = YGDisplay.safeText(error.localizedDescription, fallback: "更新离线分流库失败。")
            }
        }
    }

    private func syncClashRules() {
        guard let onSyncClashRules, !syncingClashRules else { return }
        syncingClashRules = true
        clashSyncError = nil
        clashSyncSuccess = false
        Task { @MainActor in
            defer { syncingClashRules = false }
            do {
                try await onSyncClashRules()
                clashBrowserRevision += 1
                clashSyncSuccess = true
                clashSyncCount += 1
            } catch {
                clashSyncError = YGDisplay.safeText(error.localizedDescription, fallback: "导入离线规则失败。")
            }
        }
    }

    private func importYAMLRules() {
        guard let onImportYAMLRules, !syncingClashRules else { return }
        syncingClashRules = true
        clashSyncError = nil
        clashSyncSuccess = false
        Task { @MainActor in
            defer { syncingClashRules = false }
            do {
                try await onImportYAMLRules()
                clashBrowserRevision += 1
                clashSyncSuccess = true
                clashSyncCount += 1
            } catch is CancellationError {
                // 用户取消文件选择，保持静默
            } catch {
                clashSyncError = YGDisplay.safeText(error.localizedDescription, fallback: "导入 YAML 规则失败。")
            }
        }
    }

    private func installTunHelper() {
        guard let onInstallTunHelper, !installingTunHelper, !uninstallingTunHelper else { return }
        installingTunHelper = true
        tunInstallError = nil
        tunInstallSuccess = false
        tunUninstallSuccess = false
        Task { @MainActor in
            defer { installingTunHelper = false }
            do {
                try await onInstallTunHelper()
                tunInstallSuccess = true
                tunInstallCount += 1
            } catch {
                tunInstallError = YGDisplay.safeText(error.localizedDescription, fallback: "安装 TUN 后台服务失败。")
            }
        }
    }

    private func uninstallTunHelper() {
        guard let onUninstallTunHelper, !installingTunHelper, !uninstallingTunHelper else { return }
        uninstallingTunHelper = true
        tunInstallError = nil
        tunInstallSuccess = false
        tunUninstallSuccess = false
        Task { @MainActor in
            defer { uninstallingTunHelper = false }
            do {
                try await onUninstallTunHelper()
                tunUninstallSuccess = true
                tunUninstallCount += 1
            } catch {
                tunInstallError = YGDisplay.safeText(error.localizedDescription, fallback: "卸载 TUN 后台服务失败。")
            }
        }
    }

    private func commitImmediateSettings(_ updated: YGSettings, section: YGSettingsSection? = nil) {
        guard !applying && !applyingPorts else { return }
        applying = true
        applyError = nil
        applyErrorSection = section
        applySuccess = false
        Task { @MainActor in
            defer { applying = false }
            do {
                try await onApply(updated)
                model.settings = updated
            } catch {
                applyErrorSection = section
                applyError = YGDisplay.safeText(error.localizedDescription, fallback: "无法应用设置。")
            }
        }
    }

    private func triggerAccountSync() {
        guard let onSyncAccount, !model.state.account.isSyncing else { return }
        Task { @MainActor in
            _ = try? await onSyncAccount()
        }
    }

    private func refreshNodesFromToolbar() {
        if model.state.account.hasSession {
            if let onRefreshNodes {
                onRefreshNodes()
            } else {
                triggerAccountSync()
                onMeasure(true)
            }
        } else {
            onMeasure(true)
        }
    }

    private func applyPorts() {
        guard hasPortEdits, !applying && !applyingPorts, case let .success(submitted) = submittedPortSettings else { return }
        applyingPorts = true
        portApplyError = nil
        applySuccess = false
        Task { @MainActor in
            defer { applyingPorts = false }
            do {
                try await onApply(submitted)
                model.settings = submitted
                portEdits = nil
                applySuccess = true
                applySuccessCount += 1
            } catch {
                portApplyError = YGDisplay.safeText(error.localizedDescription, fallback: "无法应用端口设置。")
            }
        }
    }
}

private struct YGRefreshSymbol: View {
    let spinning: Bool
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        if spinning && !reduceMotion {
            TimelineView(.animation) { tick in
                let turns = tick.date.timeIntervalSinceReferenceDate / 1.1
                Image(systemName: "arrow.triangle.2.circlepath")
                    .font(.system(size: 11, weight: .medium))
                    .rotationEffect(.degrees(turns.truncatingRemainder(dividingBy: 1) * 360))
            }
        } else {
            Image(systemName: "arrow.triangle.2.circlepath")
                .font(.system(size: 11, weight: .medium))
        }
    }
}

private struct YGNodeMenuButton: View {
    let nodes: [VPNNodeOption]
    let selectedNode: VPNNodeOption?
    let activeSelection: String
    let canManageNodes: Bool
    var isLiveConnected: Bool = false
    var telemetry: YGTelemetryModel? = nil
    var latencyText: String? = nil
    var latencyColor: Color = .secondary
    let onSelect: (String) -> Void

    @State private var anchorView: NSView?
    @State private var hovering = false

    var body: some View {
        Button(action: openMenu) {
            HStack(spacing: 6) {
                YGNodeFlagBadge(regionCode: selectedNode?.resolvedRegionCode)
                Text(selectedNode?.displayName ?? "未选择节点")
                    .font(.yg(12, weight: .medium))
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                if isLiveConnected, let telemetry {
                    YGTelemetryLatencyText(
                        isConnected: true,
                        telemetry: telemetry,
                        font: .ygMono(11.5, weight: .semibold),
                        showDashWhenDisconnected: false
                    )
                } else if let latencyText {
                    Text(latencyText)
                        .font(.ygMono(11.5, weight: .semibold))
                        .foregroundStyle(latencyColor)
                        .monospacedDigit()
                        .lineLimit(1)
                }
                Image(systemName: "chevron.up.chevron.down")
                    .font(.system(size: 9, weight: .semibold))
                    .foregroundStyle(.secondary)
            }
            .padding(.horizontal, 10)
            .frame(height: 26)
            .background(
                Capsule()
                    .fill(hovering ? YGGlassTokens.wellBackground.opacity(0.75) : Color.clear)
            )
            .contentShape(Capsule())
        }
        .buttonStyle(.plain)
        .background(YGMenuAnchorRepresentable(anchorView: $anchorView))
        .onHover { hovering = $0 }
        .help("切换节点")
        .accessibilityLabel("切换节点")
    }

    private func openMenu() {
        guard let anchor = anchorView else { return }
        let menu = NSMenu()
        menu.font = .yg(NSFont.menuFont(ofSize: 0).pointSize)
        menu.autoenablesItems = false
        let target = YGMenuItemTarget { obj in
            if let id = obj as? String { onSelect(id) }
        }
        if nodes.isEmpty {
            let empty = NSMenuItem(title: "暂无可用节点", action: nil, keyEquivalent: "")
            empty.isEnabled = false
            menu.addItem(empty)
        } else {
            let groups = VPNPanelState.groupNodes(nodes)
            for (index, group) in groups.enumerated() {
                if index > 0 {
                    menu.addItem(.separator())
                }
                if #available(macOS 14.0, *) {
                    menu.addItem(.sectionHeader(title: "\(group.title)（\(group.nodes.count)）"))
                } else {
                    let header = NSMenuItem(title: "\(group.title)（\(group.nodes.count)）", action: nil, keyEquivalent: "")
                    header.isEnabled = false
                    menu.addItem(header)
                }
                for node in group.nodes {
                    let title = node.isMaintenance ? "\(node.displayName)（维护中）" : node.displayName
                    let item = NSMenuItem(
                        title: title,
                        action: #selector(YGMenuItemTarget.pick(_:)),
                        keyEquivalent: ""
                    )
                    item.target = target
                    item.representedObject = node.id
                    item.state = (node.id == activeSelection && !node.isMaintenance) ? .on : .off
                    item.isEnabled = node.isConfigured && !node.isMaintenance && canManageNodes
                    menu.addItem(item)
                }
            }
        }
        withExtendedLifetime(target) {
            _ = menu.popUp(positioning: nil, at: NSPoint(x: 0, y: anchor.bounds.height + 4), in: anchor)
        }
    }
}

private struct YGSubscriptionMenuButton: View {
    private enum MenuAction {
        case select(String)
        case manage
    }

    let subscriptions: [YGSubscriptionRecord]
    let activeSubscription: YGSubscriptionRecord?
    let activeSubscriptionID: String
    let isSwitching: Bool
    let onSelect: (String) -> Void
    let onManage: () -> Void

    @Environment(\.ygTheme) private var ygTheme
    @State private var anchorView: NSView?
    @State private var hovering = false

    private var displayTitle: String {
        activeSubscription?.name ?? "公司分配"
    }

    private var iconName: String {
        (activeSubscription?.isCompanyAssigned ?? true) ? "building.2" : "square.stack.3d.up"
    }

    private var titleWidth: CGFloat {
        let font = NSFont.yg(12, weight: .medium)
        let measured = ceil((displayTitle as NSString).size(withAttributes: [.font: font]).width)
        return min(max(measured + 2, 24), 118)
    }

    var body: some View {
        Button(action: openMenu) {
            HStack(spacing: 6) {
                Image(systemName: iconName)
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundStyle(ygTheme.accentInk)
                Text(displayTitle)
                    .font(.yg(12, weight: .medium))
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                    .truncationMode(.tail)
                    .frame(width: titleWidth, alignment: .leading)
                if isSwitching {
                    ProgressView()
                        .controlSize(.mini)
                        .scaleEffect(0.75)
                        .frame(width: 10, height: 10)
                } else {
                    Image(systemName: "chevron.up.chevron.down")
                        .font(.system(size: 9, weight: .semibold))
                        .foregroundStyle(.secondary)
                }
            }
            .padding(.horizontal, 10)
            .frame(height: 26)
            .background(
                Capsule()
                    .fill(hovering && !isSwitching ? YGGlassTokens.wellBackground.opacity(0.75) : Color.clear)
            )
            .contentShape(Capsule())
        }
        .buttonStyle(.plain)
        .disabled(isSwitching)
        .opacity(isSwitching ? 0.55 : 1)
        .background(YGMenuAnchorRepresentable(anchorView: $anchorView))
        .onHover { hovering = $0 }
        .help("切换当前订阅")
        .accessibilityLabel("切换当前订阅：\(displayTitle)")
    }

    private func openMenu() {
        guard let anchor = anchorView else { return }
        let menu = NSMenu()
        menu.font = .yg(NSFont.menuFont(ofSize: 0).pointSize)
        menu.autoenablesItems = false
        let target = YGMenuItemTarget { obj in
            guard let action = obj as? MenuAction else { return }
            switch action {
            case .select(let id):
                onSelect(id)
            case .manage:
                onManage()
            }
        }
        if subscriptions.isEmpty {
            let empty = NSMenuItem(title: "暂无订阅", action: nil, keyEquivalent: "")
            empty.isEnabled = false
            menu.addItem(empty)
        } else {
            for sub in subscriptions {
                let item = NSMenuItem(
                    title: sub.name,
                    action: #selector(YGMenuItemTarget.pick(_:)),
                    keyEquivalent: ""
                )
                item.target = target
                item.representedObject = MenuAction.select(sub.id)
                item.state = (sub.id == activeSubscriptionID) ? .on : .off
                item.isEnabled = !isSwitching
                menu.addItem(item)
            }
        }
        menu.addItem(.separator())
        let manageItem = NSMenuItem(
            title: "管理订阅…",
            action: #selector(YGMenuItemTarget.pick(_:)),
            keyEquivalent: ""
        )
        manageItem.target = target
        manageItem.representedObject = MenuAction.manage
        manageItem.isEnabled = true
        menu.addItem(manageItem)

        withExtendedLifetime(target) {
            _ = menu.popUp(positioning: nil, at: NSPoint(x: 0, y: anchor.bounds.height + 4), in: anchor)
        }
    }
}

private struct YGNodeFlagBadge: View {
    let regionCode: String?

    var body: some View {
        YGRegionFlag(regionCode: regionCode, compact: true)
            .frame(width: 22, height: 15)
    }
}

private struct YGNodeCircleFlag: View {
    let regionCode: String?
    @Environment(\.ygTheme) private var ygTheme

    var body: some View {
        let code = YGRegion.normalizedCode(regionCode)
        if let code, code != "OTHER" {
            Text(code)
                .font(.ygMono(11.5, weight: .bold))
                .foregroundStyle(ygTheme.accentInk)
        } else {
            Image(systemName: "server.rack")
                .font(.system(size: 13.5, weight: .semibold))
                .foregroundStyle(ygTheme.accentInk)
        }
    }
}

// MARK: - Isolated Live Telemetry Subviews (Overview & Diagnostics)

/// Tactile hover & press button style for the Aurora Horizon top navigation pill items.
private struct HorizonNavTabButtonStyle: ButtonStyle {
    let selected: Bool
    let theme: YGThemeColor

    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var hovering = false

    func makeBody(configuration: Configuration) -> some View {
        let pressed = configuration.isPressed
        configuration.label
            .background {
                if !selected && (hovering || pressed) {
                    Capsule()
                        .fill(YGGlassTokens.wellBackground.opacity(pressed ? 1.5 : 1.0))
                }
            }
            .scaleEffect(pressed && !reduceMotion ? 0.965 : 1.0)
            .animation(YGMotion.hover(reduced: reduceMotion), value: hovering)
            .animation(pressed ? nil : YGMotion.pressRelease(reduced: reduceMotion), value: pressed)
            .onHover { hovering = $0 }
    }
}

/// Animated electric blue-violet flowing data track between 本机 -> 节点 -> 出口.
private struct YGFlowingRouteTrack: View {
    let isConnected: Bool
    let isBusy: Bool
    let phaseOffset: Double
    let theme: YGThemeColor

    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.colorScheme) private var colorScheme

    var body: some View {
        if isConnected || isBusy {
            if reduceMotion {
                staticAuroraLine
            } else {
                TimelineView(.animation(minimumInterval: 1.0 / 60.0)) { tick in
                    let t = tick.date.timeIntervalSinceReferenceDate
                    Canvas { context, size in
                        let w = size.width
                        let midY = size.height * 0.5
                        guard w > 16 else { return }

                        let startPt = CGPoint(x: 6, y: midY)
                        let endPt = CGPoint(x: w - 6, y: midY)
                        var basePath = Path()
                        basePath.move(to: startPt)
                        basePath.addLine(to: endPt)

                        let railColors: [Color] = [
                            theme.gradientStart.opacity(0.35),
                            YGThemeColor.auroraIce.opacity(0.75),
                            YGThemeColor.auroraLavender.opacity(0.75),
                            theme.gradientEnd.opacity(0.45)
                        ]

                        // 1. Soft neon underglow when connected
                        if isConnected {
                            context.drawLayer { glow in
                                glow.addFilter(.blur(radius: 3.2))
                                glow.stroke(
                                    basePath,
                                    with: .linearGradient(
                                        Gradient(colors: railColors),
                                        startPoint: startPt,
                                        endPoint: endPt
                                    ),
                                    style: StrokeStyle(lineWidth: 4.0, lineCap: .round)
                                )
                            }
                        }

                        // 2. Crisp core track
                        context.stroke(
                            basePath,
                            with: .linearGradient(
                                Gradient(colors: railColors),
                                startPoint: startPt,
                                endPoint: endPt
                            ),
                            style: StrokeStyle(lineWidth: isConnected ? 2.0 : 1.6, lineCap: .round)
                        )

                        // 3. Flowing electric comet beams & micro data particles from left -> right
                        let speed: Double = isBusy ? 0.95 : 0.62
                        let beamCount = isConnected ? 2 : 1
                        let inset: CGFloat = 14
                        let span = max(8, w - inset * 2)

                        for i in 0..<beamCount {
                            let progress = (t * speed + phaseOffset + Double(i) * (1.0 / Double(beamCount)))
                                .truncatingRemainder(dividingBy: 1.0)
                            let edgeAlpha = min(1.0, min(progress / 0.12, (1.0 - progress) / 0.12))
                            guard edgeAlpha > 0.02 else { continue }

                            let headX = inset + CGFloat(progress) * span
                            let tailLen = min(span * (isBusy ? 0.32 : 0.26), 66)
                            let tailX = max(inset, headX - tailLen)

                            if headX > tailX + 2 {
                                var comet = Path()
                                comet.move(to: CGPoint(x: tailX, y: midY))
                                comet.addLine(to: CGPoint(x: headX, y: midY))

                                let cometGradient: Gradient = colorScheme == .dark
                                    ? Gradient(stops: [
                                        .init(color: theme.gradientStart.opacity(0.0), location: 0.0),
                                        .init(color: YGThemeColor.auroraIce.opacity(0.76 * edgeAlpha), location: 0.55),
                                        .init(color: YGThemeColor.auroraLavender.opacity(0.95 * edgeAlpha), location: 0.85),
                                        .init(color: Color.white.opacity(0.98 * edgeAlpha), location: 1.0),
                                    ])
                                    : Gradient(stops: [
                                        .init(color: theme.gradientStart.opacity(0.0), location: 0.0),
                                        .init(color: theme.gradientStart.opacity(0.72 * edgeAlpha), location: 0.45),
                                        .init(color: YGThemeColor.auroraPeriwinkle.opacity(0.92 * edgeAlpha), location: 0.78),
                                        .init(color: theme.gradientEnd.opacity(0.98 * edgeAlpha), location: 1.0),
                                    ])

                                // Glowing aura around comet
                                context.drawLayer { layer in
                                    layer.addFilter(.blur(radius: colorScheme == .dark ? 2.4 : 1.8))
                                    layer.stroke(
                                        comet,
                                        with: .linearGradient(
                                            cometGradient,
                                            startPoint: CGPoint(x: tailX, y: midY),
                                            endPoint: CGPoint(x: headX, y: midY)
                                        ),
                                        style: StrokeStyle(lineWidth: colorScheme == .dark ? 4.2 : 3.6, lineCap: .round)
                                    )
                                }

                                // Razor bright beam core
                                context.stroke(
                                    comet,
                                    with: .linearGradient(
                                        cometGradient,
                                        startPoint: CGPoint(x: tailX, y: midY),
                                        endPoint: CGPoint(x: headX, y: midY)
                                    ),
                                    style: StrokeStyle(lineWidth: 2.4, lineCap: .round)
                                )

                                // Bright spark head dot
                                let dotRect = CGRect(x: headX - 2.3, y: midY - 2.3, width: 4.6, height: 4.6)
                                context.fill(
                                    Path(ellipseIn: dotRect),
                                    with: .color((colorScheme == .dark ? Color.white : YGThemeColor.auroraViolet).opacity(edgeAlpha))
                                )
                            }
                        }

                        // 4. Breathing terminal anchor nodes
                        let pulse = 0.72 + 0.28 * sin(t * 3.0 + phaseOffset * 6.0)
                        for anchorX in [CGFloat(10), w - 10] {
                            let haloRect = CGRect(x: anchorX - 4.8, y: midY - 4.8, width: 9.6, height: 9.6)
                            context.fill(
                                Path(ellipseIn: haloRect),
                                with: .color(YGThemeColor.auroraIce.opacity(0.28 * pulse))
                            )
                            let coreRect = CGRect(x: anchorX - 2.6, y: midY - 2.6, width: 5.2, height: 5.2)
                            context.fill(
                                Path(ellipseIn: coreRect),
                                with: .color(anchorX < w * 0.5 ? theme.gradientStart : theme.gradientEnd)
                            )
                        }
                    }
                }
            }
        } else {
            // Calm dashed standby line when disconnected
            Canvas { context, size in
                let midY = size.height * 0.5
                var line = Path()
                line.move(to: CGPoint(x: 6, y: midY))
                line.addLine(to: CGPoint(x: max(6, size.width - 6), y: midY))
                context.stroke(
                    line,
                    with: .color(YGGlassTokens.hairline),
                    style: StrokeStyle(lineWidth: 1.5, lineCap: .round, dash: [4, 4])
                )
            }
        }
    }

    private var staticAuroraLine: some View {
        ZStack {
            Capsule()
                .fill(theme.barGradient)
                .frame(height: 2)
                .padding(.horizontal, 6)
            HStack {
                Circle().fill(theme.gradientStart).frame(width: 5.5, height: 5.5)
                Spacer()
                Circle().fill(theme.gradientEnd).frame(width: 5.5, height: 5.5)
            }
            .padding(.horizontal, 10)
        }
    }
}

private struct YGOverviewRouteLatencySegment: View {
    let isConnected: Bool
    let isBusy: Bool
    @ObservedObject var telemetry: YGTelemetryModel
    @Environment(\.ygTheme) private var ygTheme

    var body: some View {
        let pillText = isConnected ? telemetry.latestLatencyText : (isBusy ? "连接中…" : "—")
        let pillColor: Color = isConnected ? telemetry.latencyColor : (isBusy ? ygTheme.accentInk : .secondary)
        VStack(spacing: 4) {
            ZStack {
                YGFlowingRouteTrack(
                    isConnected: isConnected,
                    isBusy: isBusy,
                    phaseOffset: 0.0,
                    theme: ygTheme
                )

                Text(pillText)
                    .font(.ygMono(10.5, weight: .semibold))
                    .monospacedDigit()
                    .foregroundStyle(pillColor)
                    .padding(.horizontal, 9)
                    .frame(height: 20)
                    .background(
                        YGAuroraSurface(
                            shape: Capsule(),
                            style: .elevated,
                            theme: ygTheme
                        )
                    )
            }
            .frame(height: 32)

            Text("隧道往返")
                .font(.yg(10))
                .foregroundStyle(.tertiary)
                .lineLimit(1)
        }
        .frame(maxWidth: .infinity)
        .help("当前节点隧道往返延迟")
    }
}

private struct YGOverviewHandshakeSegment: View {
    let isConnected: Bool
    let isBusy: Bool
    @ObservedObject var telemetry: YGTelemetryModel
    @Environment(\.ygTheme) private var ygTheme

    var body: some View {
        VStack(spacing: 4) {
            ZStack {
                YGFlowingRouteTrack(
                    isConnected: isConnected,
                    isBusy: isBusy,
                    phaseOffset: 0.42,
                    theme: ygTheme
                )

                Text(telemetry.localTimeText)
                    .font(.ygMono(10.5, weight: .semibold))
                    .monospacedDigit()
                    .foregroundStyle(.primary)
                    .padding(.horizontal, 9)
                    .frame(height: 20)
                    .background(
                        YGAuroraSurface(
                            shape: Capsule(),
                            style: .elevated,
                            theme: ygTheme
                        )
                    )
            }
            .frame(height: 32)

            Text("最近握手")
                .font(.yg(10))
                .foregroundStyle(.tertiary)
                .lineLimit(1)
        }
        .frame(maxWidth: .infinity)
        .help(telemetry.handshakeDate == nil ? "连接后显示最近握手时间" : "最近握手 · " + telemetry.handshakeText)
    }
}

private struct YGThroughputAreaCard: View {
    let isConnected: Bool
    @ObservedObject var telemetry: YGTelemetryModel
    @Environment(\.ygTheme) private var ygTheme

    private static let uploadCyan = YGPalette.adaptive(
        light: (0.04, 0.56, 0.56),
        dark: (0.20, 0.84, 0.80)
    )

    var body: some View {
        let downRateText = YGDisplay.rate(Double(telemetry.rxRate), connected: isConnected)
        let upRateText = YGDisplay.rate(Double(telemetry.txRate), connected: isConnected)
        let peakBytes = max(telemetry.downHistory.max() ?? 0, telemetry.upHistory.max() ?? 0)
        let maxY = max(peakBytes * 1.15, 16_384) // >= 16 kB/s floor to prevent flat noise spikes

        VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .firstTextBaseline, spacing: 6) {
                Text("实时吞吐")
                    .font(.yg(12, weight: .semibold))
                    .foregroundStyle(.secondary)
                Spacer(minLength: 4)
                HStack(spacing: 8) {
                    HStack(spacing: 2.5) {
                        Image(systemName: "arrow.down")
                            .font(.system(size: 9, weight: .bold))
                            .foregroundStyle(ygTheme.accent)
                        Text(downRateText)
                            .font(.ygMono(11.5, weight: .semibold))
                            .monospacedDigit()
                            .foregroundStyle(.primary)
                    }
                    HStack(spacing: 2.5) {
                        Image(systemName: "arrow.up")
                            .font(.system(size: 9, weight: .bold))
                            .foregroundStyle(Self.uploadCyan)
                        Text(upRateText)
                            .font(.ygMono(11.5, weight: .semibold))
                            .monospacedDigit()
                            .foregroundStyle(.secondary)
                    }
                }
                .lineLimit(1)
            }

            ZStack(alignment: .topTrailing) {
                Canvas { context, size in
                    let w = size.width
                    let h = size.height
                    guard w > 4, h > 4 else { return }

                    // Subtle horizontal reference grid
                    let gridColor = Color.primary.opacity(0.06)
                    for frac in [0.25, 0.62] {
                        let y = h * frac
                        var line = Path()
                        line.move(to: CGPoint(x: 0, y: y))
                        line.addLine(to: CGPoint(x: w, y: y))
                        context.stroke(line, with: .color(gridColor), style: StrokeStyle(lineWidth: 0.75, dash: [3, 3]))
                    }

                    // Baseline
                    var base = Path()
                    base.move(to: CGPoint(x: 0, y: h - 0.5))
                    base.addLine(to: CGPoint(x: w, y: h - 0.5))
                    context.stroke(base, with: .color(Color.primary.opacity(0.09)), lineWidth: 0.75)

                    drawSeries(
                        in: &context,
                        size: size,
                        values: telemetry.upHistory,
                        maxY: maxY,
                        strokeColor: Self.uploadCyan.opacity(0.85),
                        topFill: Self.uploadCyan.opacity(0.20),
                        bottomFill: Self.uploadCyan.opacity(0.01),
                        lineWidth: 1.35
                    )
                    drawSeries(
                        in: &context,
                        size: size,
                        values: telemetry.downHistory,
                        maxY: maxY,
                        strokeGradient: [ygTheme.gradientStart, YGThemeColor.auroraIce, ygTheme.gradientEnd],
                        topFill: ygTheme.gradientStart.opacity(0.28),
                        bottomFill: ygTheme.gradientEnd.opacity(0.02),
                        lineWidth: 2.0
                    )
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)

                if peakBytes > 0 {
                    Text("峰值 \(YGDisplay.bytes(peakBytes))/s")
                        .font(.ygMono(9.5, weight: .medium))
                        .monospacedDigit()
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 1.5)
                        .background(Capsule().fill(YGGlassTokens.cardBackground.opacity(0.86)))
                } else if !isConnected {
                    Text("连接后实时绘制")
                        .font(.yg(10.5))
                        .foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .center)
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)

            HStack(spacing: 8) {
                Text("累计下行 \(isConnected || telemetry.rxBytes > 0 ? YGDisplay.bytes(Double(telemetry.rxBytes)) : "—")")
                    .font(.yg(10.5))
                    .monospacedDigit()
                    .foregroundStyle(.secondary)
                Spacer(minLength: 4)
                Text("累计上行 \(isConnected || telemetry.txBytes > 0 ? YGDisplay.bytes(Double(telemetry.txBytes)) : "—")")
                    .font(.yg(10.5))
                    .monospacedDigit()
                    .foregroundStyle(.secondary)
            }
            .lineLimit(1)
        }
        .padding(.horizontal, 13)
        .padding(.vertical, 10)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .modifier(YGCard(radius: 12))
    }

    private func drawSeries(
        in context: inout GraphicsContext,
        size: CGSize,
        values: [Double],
        maxY: Double,
        strokeColor: Color? = nil,
        strokeGradient: [Color]? = nil,
        topFill: Color,
        bottomFill: Color,
        lineWidth: CGFloat
    ) {
        let count = values.count
        guard count >= 2, maxY > 0 else { return }
        let slots = max(count - 1, 1)
        let stepX = size.width / CGFloat(slots)
        let startX: CGFloat = 0
        let bottomY = size.height - 1.5
        let usableH = max(4, size.height - 8)

        let points: [CGPoint] = values.enumerated().map { idx, val in
            let clamped = min(max(0, val), maxY)
            let x = startX + CGFloat(idx) * stepX
            let y = bottomY - CGFloat(clamped / maxY) * usableH
            return CGPoint(x: x, y: y)
        }

        var line = Path()
        line.move(to: points[0])
        for i in 1..<points.count {
            let prev = points[i - 1]
            let curr = points[i]
            let midX = (prev.x + curr.x) * 0.5
            line.addCurve(
                to: curr,
                control1: CGPoint(x: midX, y: prev.y),
                control2: CGPoint(x: midX, y: curr.y)
            )
        }

        var area = line
        if let last = points.last, let first = points.first {
            area.addLine(to: CGPoint(x: last.x, y: size.height))
            area.addLine(to: CGPoint(x: first.x, y: size.height))
            area.closeSubpath()
        }

        context.fill(
            area,
            with: .linearGradient(
                Gradient(colors: [topFill, bottomFill]),
                startPoint: CGPoint(x: 0, y: 0),
                endPoint: CGPoint(x: 0, y: size.height)
            )
        )
        if let strokeGradient {
            context.stroke(
                line,
                with: .linearGradient(
                    Gradient(colors: strokeGradient),
                    startPoint: CGPoint(x: 0, y: 0),
                    endPoint: CGPoint(x: size.width, y: 0)
                ),
                style: StrokeStyle(lineWidth: lineWidth, lineCap: .round, lineJoin: .round)
            )
        } else if let strokeColor {
            context.stroke(
                line,
                with: .color(strokeColor),
                style: StrokeStyle(lineWidth: lineWidth, lineCap: .round, lineJoin: .round)
            )
        }
    }
}

private struct YGLatencySparklineCard: View {
    let isConnected: Bool
    @ObservedObject var telemetry: YGTelemetryModel

    var body: some View {
        let window = YGLatencyWindow(samples: telemetry.latencySamples)
        let avgText = window.average.map { YGDisplay.latency($0) } ?? "—"
        let rangeText: String = {
            if let lo = window.values.min(), let hi = window.values.max() {
                return "\(Int(lo.rounded()))–\(Int(hi.rounded())) ms"
            }
            return "—"
        }()
        let fails = max(0, window.count - window.values.count)

        VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .firstTextBaseline, spacing: 6) {
                Text("链路延迟")
                    .font(.yg(12, weight: .semibold))
                    .foregroundStyle(.secondary)
                Spacer(minLength: 4)
                Text(isConnected ? telemetry.latestLatencyText : "—")
                    .font(.ygMono(12.5, weight: .semibold))
                    .monospacedDigit()
                    .foregroundStyle(isConnected ? telemetry.latencyColor : .secondary)
            }

            YGLatencySparklineCanvas(samples: telemetry.latencySamples, slotCount: 46)
                .frame(maxWidth: .infinity, maxHeight: .infinity)

            HStack(spacing: 8) {
                Text("平均 \(avgText)")
                    .font(.yg(10.5))
                    .monospacedDigit()
                    .foregroundStyle(window.average.map { YGPalette.latency($0) } ?? Color.secondary.opacity(0.72))
                Text("波动 \(rangeText)")
                    .font(.yg(10.5))
                    .monospacedDigit()
                    .foregroundStyle(.secondary)
                Spacer(minLength: 4)
                Text("超时 \(window.timeouts)")
                    .font(.yg(10.5, weight: fails > 0 ? .semibold : .regular))
                    .monospacedDigit()
                    .foregroundStyle(fails > 0 ? YGPalette.latency(nil, timedOut: true) : Color.secondary.opacity(0.72))
            }
            .lineLimit(1)
        }
        .padding(.horizontal, 13)
        .padding(.vertical, 10)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .modifier(YGCard(radius: 12))
    }
}

private struct YGLatencySparklineCanvas: View {
    let samples: [YGLatencySample]
    var slotCount: Int = 46

    var body: some View {
        let recent = Array(samples.suffix(slotCount))
        let maxObserved = recent.compactMap(\.ms).max() ?? 0
        let scaleMax = Double(max(240, Int(ceil(Double(maxObserved) * 1.15))))

        ZStack {
            Canvas { context, size in
                let w = size.width
                let h = size.height
                guard w > 8, h > 8, slotCount > 0 else { return }

                let bottomY = h - 2
                let usableH = max(6, h - 10)

                // 120ms threshold dashed reference line
                let threshY = bottomY - CGFloat(120.0 / scaleMax) * usableH
                if threshY >= 4 && threshY <= bottomY - 4 {
                    var dash = Path()
                    dash.move(to: CGPoint(x: 0, y: threshY))
                    dash.addLine(to: CGPoint(x: w, y: threshY))
                    context.stroke(
                        dash,
                        with: .color(Color.primary.opacity(0.14)),
                        style: StrokeStyle(lineWidth: 0.75, dash: [3, 3])
                    )
                    if !recent.isEmpty {
                        let label = Text("120ms")
                            .font(.ygMono(9, weight: .medium))
                            .foregroundColor(Color.secondary.opacity(0.72))
                        context.draw(
                            label,
                            at: CGPoint(x: w - 2, y: max(6, threshY - 6)),
                            anchor: .trailing
                        )
                    }
                }

                let visibleSlots = recent.isEmpty ? slotCount : min(slotCount, max(recent.count, 18))
                let spacing: CGFloat = 2.5
                let barWidth = max(2, (w - CGFloat(visibleSlots - 1) * spacing) / CGFloat(visibleSlots))
                let leadingEmptySlots = max(0, visibleSlots - recent.count)

                for slot in 0..<visibleSlots {
                    let x = CGFloat(slot) * (barWidth + spacing)
                    if slot < leadingEmptySlots {
                        let placeholderRect = CGRect(x: x, y: bottomY - 3, width: barWidth, height: 3)
                        context.fill(
                            Path(roundedRect: placeholderRect, cornerRadius: 1.5),
                            with: .color(Color.primary.opacity(0.07))
                        )
                        continue
                    }

                    let sample = recent[slot - leadingEmptySlots]
                    if let ms = sample.ms {
                        let ratio = min(1.0, max(0.0, Double(ms) / scaleMax))
                        let barH = max(3.5, CGFloat(ratio) * usableH)
                        let rect = CGRect(x: x, y: bottomY - barH, width: barWidth, height: barH)
                        let color = YGPalette.latency(Double(ms))
                        context.fill(
                            Path(roundedRect: rect, cornerRadius: min(2, barWidth * 0.45)),
                            with: .color(color.opacity(0.88))
                        )
                    } else {
                        // Timeout bar + red cross mark
                        let failColor = YGPalette.latency(nil, timedOut: true)
                        let bgRect = CGRect(x: x, y: bottomY - min(usableH * 0.45, 22), width: barWidth, height: min(usableH * 0.45, 22))
                        context.fill(
                            Path(roundedRect: bgRect, cornerRadius: 1.5),
                            with: .color(failColor.opacity(0.18))
                        )
                        let cx = x + barWidth * 0.5
                        let cy = bottomY - min(usableH * 0.22, 11)
                        let arm = max(1.8, min(3.2, barWidth * 0.42))
                        var cross = Path()
                        cross.move(to: CGPoint(x: cx - arm, y: cy - arm))
                        cross.addLine(to: CGPoint(x: cx + arm, y: cy + arm))
                        cross.move(to: CGPoint(x: cx + arm, y: cy - arm))
                        cross.addLine(to: CGPoint(x: cx - arm, y: cy + arm))
                        context.stroke(
                            cross,
                            with: .color(failColor),
                            style: StrokeStyle(lineWidth: 1.35, lineCap: .round)
                        )
                    }
                }
            }

            if recent.isEmpty {
                Text("等待测速采样")
                    .font(.yg(10.5))
                    .foregroundStyle(.tertiary)
                    .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .center)
            }
        }
    }
}

private struct YGDiagnosticHandshakeRow: View {
    @ObservedObject var telemetry: YGTelemetryModel

    var body: some View {
        let ok = telemetry.handshakeDate != nil
        HStack(spacing: 9) {
            Image(systemName: ok ? "checkmark.circle.fill" : "info.circle.fill")
                .font(.system(size: 14))
                .foregroundStyle(ok ? YGPalette.connected : Color.secondary.opacity(0.65))
                .frame(width: 15)
            Text("隧道握手")
                .font(.yg(12.5))
            Spacer()
            Text(ok ? telemetry.localTimeText : "未握手")
                .font(.yg(11.5))
                .foregroundStyle(.secondary)
                .monospacedDigit()
        }
        .padding(.horizontal, 12)
        .frame(height: 29)
        .help(ok ? telemetry.handshakeText : "未握手")
    }
}

private struct YGDiagnosticLatencySection: View {
    @ObservedObject var telemetry: YGTelemetryModel

    var body: some View {
        let window = YGLatencyWindow(samples: telemetry.latencySamples)

        HStack {
            Text("延迟样本")
                .font(.yg(11.5, weight: .semibold))
                .foregroundStyle(.secondary)
            Spacer()
            Text(window.count == 0 ? "等待测速" : "最近 \(min(46, telemetry.latencySamples.count)) 次")
                .font(.yg(11.5))
                .foregroundStyle(.tertiary)
        }
        .padding(.horizontal, 4)
        .padding(.bottom, -4)

        VStack(alignment: .leading, spacing: 0) {
            YGLatencySparklineCanvas(samples: telemetry.latencySamples, slotCount: 46)
                .frame(height: 68)
                .padding([.horizontal, .top], 12)

            HStack(spacing: 14) {
                statPair("最低", YGDisplay.latency(window.values.min()))
                statPair("平均", YGDisplay.latency(window.average), color: window.average.map { YGPalette.latency($0) } ?? .primary)
                statPair("最高", YGDisplay.latency(window.values.max()))
                Spacer()
                let failCount = window.count == 0 ? "—" : "\(window.count - window.values.count)"
                statPair("超时", failCount, color: (window.count - window.values.count) > 0 ? YGPalette.latency(nil, timedOut: true) : .primary)
            }
            .padding(.horizontal, 12)
            .padding(.top, 8)
            .padding(.bottom, 10)
        }
        .modifier(YGCard(radius: 12))
    }

    private func statPair(_ label: String, _ value: String, color: Color = .primary) -> some View {
        HStack(spacing: 4) {
            Text(label)
                .font(.yg(11))
                .foregroundStyle(.secondary)
            Text(value)
                .font(.ygMono(11.5, weight: .semibold))
                .foregroundStyle(color)
                .monospacedDigit()
        }
    }
}

private struct YGDiagnostics: View {
    let state: VPNPanelState
    let telemetry: YGTelemetryModel
    @AppStorage(YGPreferenceKeys.autoReconnect) private var autoReconnect = true
    @AppStorage(YGPreferenceKeys.connectOnLaunch) private var connectOnLaunch = false

    @MainActor
    static func buildReport(
        state: VPNPanelState,
        telemetry: YGTelemetryModel,
        autoReconnect: Bool,
        connectOnLaunch: Bool
    ) -> String {
        let appVersion = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "1.0"
        let osVersion = ProcessInfo.processInfo.operatingSystemVersionString
        let phaseDesc = state.isConnected ? "已连接" : (state.showsProgress ? "处理中" : "未连接")
        let resolvedNodeDisplayName: String? = {
            if state.isCompanyAssignedActive {
                return state.selectedNode?.displayName
            }
            if let subName = state.activeSubscription?.name,
               let proxyName = state.activePrimaryProxyName, !proxyName.isEmpty {
                return "\(subName) / \(proxyName)"
            }
            return state.activePrimaryProxyName ?? state.activeSubscription?.name
        }()
        let resolvedRegionCode: String? = state.activeDisplayRegionCode
        let resolvedRuleSource: String = {
            if !state.isCompanyAssignedActive {
                if let subName = state.activeSubscription?.name, !subName.isEmpty {
                    return "当前订阅规则（\(subName)）"
                }
                return "当前订阅规则"
            }
            return state.ruleSnapshot?.source ?? "内置"
        }()
        let effectiveLatencyMS = telemetry.latencyMS ?? state.latencyMS.map { Int($0.rounded()) }
        let effectiveHandshake = telemetry.handshakeDate ?? state.handshakeDate
        let effectiveRxRate = max(Double(telemetry.rxRate), state.rxRate)
        let effectiveTxRate = max(Double(telemetry.txRate), state.txRate)
        let effectiveRxBytes = max(telemetry.rxBytes, state.rxBytes)
        let effectiveTxBytes = max(telemetry.txBytes, state.txBytes)

        let input = YGDiagnosticsInput(
            appVersion: appVersion,
            osVersion: osVersion,
            phaseDescription: phaseDesc,
            nodeDisplayName: resolvedNodeDisplayName,
            regionCode: resolvedRegionCode,
            mode: state.routeMode,
            ruleSource: resolvedRuleSource,
            ruleCount: state.ruleSnapshot?.ruleCount ?? 0,
            mixedPort: state.mixedPort,
            httpPort: state.httpPort,
            socksPort: state.socksPort,
            systemProxyEnabled: state.systemProxyActive,
            tunEnabled: state.tunActive,
            helperInstalled: state.tunHelperInstalled,
            exitIP: state.exitIP,
            latencyMS: effectiveLatencyMS,
            handshakeTime: effectiveHandshake,
            geoDataFiles: YGRuleEngine.currentGeoDataStatus(),
            lastError: state.diagnostic ?? state.profileError
        )
        let window = telemetry.latencySamples.isEmpty
            ? YGLatencyWindow(state)
            : YGLatencyWindow(samples: telemetry.latencySamples)
        let extra = """

        [连接与采样补充]
        接管方式: \(state.takeoverSummary)
        自动恢复: \(autoReconnect ? "开启" : "关闭") | 启动连接: \(connectOnLaunch ? "开启" : "关闭")
        下载/上传速率: \(YGDisplay.rate(effectiveRxRate, connected: state.isConnected)) / \(YGDisplay.rate(effectiveTxRate, connected: state.isConnected))
        累计流量(字节): 接收 \(effectiveRxBytes) / 发送 \(effectiveTxBytes)
        窗口采样(\(window.label)): 最低 \(YGDisplay.latency(window.values.min())) · 平均 \(YGDisplay.latency(window.average)) · 最高 \(YGDisplay.latency(window.values.max())) · 超时 \(window.timeouts)
        """
        return YGDiagnosticsReport.sanitize(YGDiagnosticsReport.build(input) + extra)
    }

    var body: some View {
        let listenPort = YGDisplay.address(state.mixedPort)
            ?? YGDisplay.address(state.socksPort)
            ?? YGDisplay.address(state.httpPort)
        let ruleCountText: String = {
            if let snapshot = state.ruleSnapshot {
                return "已载入 \(snapshot.ruleCount.formatted()) 条"
            }
            return "未载入"
        }()
        let tunStatusText: String = {
            if state.tunActive { return "已接管（运行中）" }
            if state.tunHelperInstalled { return "未开启（后台服务已就绪）" }
            return "未开启（后台服务未安装）"
        }()

        // 连接检查（6 项，含 TUN 透明代理）
        HStack {
            Text("连接检查")
                .font(.yg(11.5, weight: .semibold))
                .foregroundStyle(.secondary)
            Spacer()
            Text("每 5 秒更新")
                .font(.yg(11.5))
                .foregroundStyle(.tertiary)
        }
        .padding(.horizontal, 4)
        .padding(.bottom, -4)

        VStack(alignment: .leading, spacing: 0) {
            YGDiagnosticHandshakeRow(telemetry: telemetry)
            checkDivider
            checkRow(
                ok: state.publicExitIP != nil,
                title: "出口验证",
                value: state.publicExitIP ?? "未验证"
            )
            checkDivider
            checkRow(
                ok: listenPort != nil,
                title: "本地监听",
                value: listenPort ?? "未监听"
            )
            checkDivider
            checkRow(
                ok: (state.ruleSnapshot?.ruleCount ?? 0) > 0,
                title: "分流规则",
                value: ruleCountText
            )
            checkDivider
            checkRow(
                ok: state.systemProxyActive,
                title: "系统代理",
                value: state.systemProxyActive ? "已开启" : "未开启"
            )
            checkDivider
            checkRow(
                ok: state.tunActive,
                title: "Tun 虚拟网卡",
                value: tunStatusText
            )
        }
        .modifier(YGCard(radius: 12))

        // 延迟样本（真高度波形，独立订阅 telemetry）
        YGDiagnosticLatencySection(telemetry: telemetry)

        if let guidance = state.diagnostic, !guidance.isEmpty, guidance != state.publicStatus {
            Text(guidance)
                .font(.yg(11.5))
                .foregroundStyle(.secondary)
                .textSelection(.enabled)
        }

        Text("复制的诊断信息只含状态与统计，不含地址、节点名称和配置")
            .font(.yg(11))
            .foregroundStyle(.tertiary)
            .padding(.horizontal, 4)

        Spacer(minLength: 0)
    }

    private func checkRow(ok: Bool, title: String, value: String, helpText: String? = nil) -> some View {
        HStack(spacing: 9) {
            Image(systemName: ok ? "checkmark.circle.fill" : "info.circle.fill")
                .font(.system(size: 14))
                .foregroundStyle(ok ? YGPalette.connected : Color.secondary.opacity(0.65))
                .frame(width: 15)
            Text(title)
                .font(.yg(12.5))
            Spacer()
            Text(value)
                .font(.yg(11.5))
                .foregroundStyle(.secondary)
                .monospacedDigit()
        }
        .padding(.horizontal, 12)
        .frame(height: 29)
        .help(helpText ?? value)
    }

    private var checkDivider: some View {
        Rectangle()
            .fill(YGGlassTokens.hairline)
            .frame(height: 1)
            .padding(.leading, 37)
            .padding(.trailing, 12)
    }
}

@MainActor
private struct YGSettingsNodeEditor: View {
    @ObservedObject var model: VPNPanelModel
    let nodeID: String?
    let onSave: (VPNNodeDraft) throws -> Void
    @State private var alias: String
    @State private var regionCode: String
    @State private var userPickedRegion: Bool
    @State private var profileURL: URL?
    @State private var errorText: String?
    @FocusState private var focused: Bool
    @Environment(\.dismiss) private var dismiss

    init(model: VPNPanelModel, node: VPNNodeOption?, onSave: @escaping (VPNNodeDraft) throws -> Void) {
        self.model = model
        nodeID = node?.id
        self.onSave = onSave
        _alias = State(initialValue: node?.displayName ?? "")
        if let node, let explicit = YGRegion.normalizedCode(node.regionCode), YGRegion.find(explicit) != nil {
            _regionCode = State(initialValue: explicit)
            _userPickedRegion = State(initialValue: true)
        } else if let inferred = node?.resolvedRegionCode, YGRegion.find(inferred) != nil {
            _regionCode = State(initialValue: inferred)
            _userPickedRegion = State(initialValue: false)
        } else {
            _regionCode = State(initialValue: "OTHER")
            _userPickedRegion = State(initialValue: false)
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text(nodeID == nil ? "新增节点" : "编辑节点").font(.yg(18, weight: .semibold))
            LabeledContent("节点别名") {
                TextField("输入别名", text: $alias)
                    .font(.yg(12.5))
                    .textFieldStyle(.roundedBorder).focused($focused)
            }
            LabeledContent("地区") {
                YGMenuPicker(
                    options: YGRegion.all,
                    selection: Binding(
                        get: { regionCode },
                        set: { newValue in
                            regionCode = newValue
                            userPickedRegion = true
                        }
                    ),
                    id: \.code,
                    title: { "\($0.flag) \($0.name)" },
                    expandWidth: true
                )
            }
            HStack {
                Text("配置文件")
                Spacer()
                if profileURL != nil {
                    Button { profileURL = nil } label: {
                        Image(systemName: "xmark.circle.fill")
                    }.buttonStyle(.plain).accessibilityLabel("移除所选文件")
                }
                Button(profileURL == nil ? "选择文件…" : "已选择，重新选择…", action: chooseProfile)
            }
            if let nodeID, model.state.nodes.first(where: { $0.id == nodeID })?.isConfigured == true {
                Text(model.state.selectedID == nodeID && model.state.shouldDisconnect
                     ? "保存将替换原配置，重连后生效"
                     : "选择新文件后，保存将替换原配置")
                    .font(.yg(12)).foregroundStyle(.secondary)
            } else {
                Text("支持 .conf、.ygnode 或 .yaml 文件，也可稍后导入")
                    .font(.yg(12)).foregroundStyle(.secondary)
            }
            if let errorText {
                Text(errorText).font(.yg(11.5)).foregroundStyle(.red)
            }
            HStack {
                Spacer()
                Button("取消") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("保存", action: save)
                    .buttonStyle(YGProminentButtonStyle())
                    .keyboardShortcut(.defaultAction)
                    .disabled(!model.state.canManageNodes || alias.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
        }.padding(24).frame(width: 360)
        .modifier(YGSheetSurface())
        .onAppear { focused = true }
        .onChange(of: alias) { newAlias in
            guard !userPickedRegion else { return }
            if let inferred = YGRegion.infer(alias: newAlias, serverLabel: "", id: nodeID ?? ""),
               YGRegion.find(inferred) != nil {
                regionCode = inferred
            } else if nodeID == nil {
                regionCode = "OTHER"
            }
        }
    }

    private func chooseProfile() {
        let panel = NSOpenPanel()
        panel.title = "选择节点配置文件"
        var allowedTypes: [UTType] = [UTType(filenameExtension: "conf") ?? .plainText]
        if let ygnodeType = UTType(filenameExtension: "ygnode") {
            allowedTypes.append(ygnodeType)
        }
        allowedTypes.append(.json)
        if let yamlType = UTType(filenameExtension: "yaml") {
            allowedTypes.append(yamlType)
        }
        if let ymlType = UTType(filenameExtension: "yml"), !allowedTypes.contains(ymlType) {
            allowedTypes.append(ymlType)
        }
        panel.allowedContentTypes = allowedTypes
        guard panel.runModal() == .OK, let url = panel.url else { return }
        profileURL = url
        errorText = nil
        if alias.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            alias = YGDisplay.safeText(url.deletingPathExtension().lastPathComponent, fallback: "")
        }
    }

    private func save() {
        guard model.state.canManageNodes else { return }
        let name = alias.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !YGDisplay.safeText(name, fallback: "").isEmpty else {
            errorText = "请使用简短的公开别名。"
            return
        }
        let nodes = model.state.nodes
        let original = nodes.first { $0.id == nodeID }
        guard nodeID == nil || original != nil else {
            errorText = "节点已移除，请重新选择。"
            return
        }
        let label = original?.serverLabel ?? name
        let publicName = VPNNodeOption(id: nodeID ?? "", alias: name, serverLabel: label).displayName
        let isYAML = profileURL.map { ["yaml", "yml"].contains($0.pathExtension.lowercased()) } ?? false
        if !(nodeID == nil && isYAML) {
            guard !nodes.contains(where: { $0.id != nodeID && $0.displayName.caseInsensitiveCompare(publicName) == .orderedSame }) else {
                errorText = "这个节点别名已存在。"
                return
            }
        }
        let selectedRegion: String? = (userPickedRegion || regionCode != "OTHER") ? regionCode : nil
        do {
            try onSave(VPNNodeDraft(id: nodeID, alias: name, serverLabel: label, profileURL: profileURL, regionCode: selectedRegion))
            dismiss()
        } catch {
            errorText = YGDisplay.safeText(error.localizedDescription, fallback: "无法保存节点。")
        }
    }
}

private struct YGRuleEditor: View {
    @State private var rule: YGRule
    let adding: Bool
    let onSave: (YGRule) -> Void
    let onCancel: () -> Void
    @FocusState private var valueFocused: Bool
    @AppStorage(YGThemeStore.colorKey) private var themeRaw: String = YGThemeColor.blue.rawValue
    @AppStorage(YGThemeStore.selectionInkKey) private var selectionInkRaw: String = YGSelectionInk.accent.rawValue
    private var ygTheme: YGThemeColor { YGThemeColor(rawValue: themeRaw) ?? .blue }
    private var selectedInk: Color { selectionInkRaw == YGSelectionInk.label.rawValue ? Color.primary : ygTheme.accentInk }

    init(rule: YGRule, adding: Bool, onSave: @escaping (YGRule) -> Void, onCancel: @escaping () -> Void) {
        _rule = State(initialValue: rule)
        self.adding = adding
        self.onSave = onSave
        self.onCancel = onCancel
    }

    private var cleanValue: String { rule.value.trimmingCharacters(in: .whitespacesAndNewlines) }

    private var valid: Bool {
        if rule.kind == "cidr" {
            let parts = cleanValue.components(separatedBy: "/")
            guard parts.count == 2, !parts[1].isEmpty, parts[1].allSatisfy({ $0.isNumber }),
                  let prefix = Int(parts[1]) else { return false }
            return (IPv4Address(parts[0]) != nil && (0...32).contains(prefix))
                || (IPv6Address(parts[0]) != nil && (0...128).contains(prefix))
        }
        let labels = cleanValue.split(separator: ".", omittingEmptySubsequences: false)
        return !cleanValue.isEmpty && cleanValue.utf8.count <= 253 && labels.allSatisfy { label in
            !label.isEmpty && label.utf8.count <= 63 && label.first != "-" && label.last != "-"
                && label.allSatisfy { $0.isLetter || $0.isNumber || $0 == "-" }
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 15) {
            Text(adding ? "添加分流规则" : "编辑分流规则")
                .font(.yg(18, weight: .semibold)).accessibilityAddTraits(.isHeader)
            Grid(alignment: .leading, horizontalSpacing: 16, verticalSpacing: 12) {
                GridRow {
                    Text("匹配类型")
                    YGMenuPicker(
                        options: [(id: "suffix", title: "域名后缀"), (id: "cidr", title: "IP 网段")],
                        selection: $rule.kind,
                        id: \.id,
                        title: { $0.title },
                        expandWidth: true
                    )
                }
                GridRow {
                    Text("匹配值")
                    TextField(rule.kind == "cidr" ? "地址/前缀长度" : "域名后缀", text: $rule.value)
                        .font(.yg(12.5))
                        .textFieldStyle(.roundedBorder).focused($valueFocused)
                }
                GridRow {
                    Color.clear.gridCellUnsizedAxes([.horizontal, .vertical])
                    Text(rule.kind == "cidr" ? "输入 IPv4 或 IPv6 网段及前缀长度" : "匹配此域名及其子域名")
                        .font(.yg(11.5)).foregroundStyle(.secondary)
                }
                Divider().gridCellColumns(2)
                GridRow {
                    Text("处理动作")
                    HStack(spacing: 2) {
                        ForEach([(id: "proxy", title: "代理"), (id: "direct", title: "直连")], id: \.id) { opt in
                            let on = rule.action == opt.id
                            Button { rule.action = opt.id } label: {
                                Text(opt.title)
                                    .font(.yg(12, weight: on ? .semibold : .regular))
                                    .foregroundStyle(on ? selectedInk : Color.primary)
                                    .frame(maxWidth: .infinity, minHeight: 24)
                                    .background {
                                        if on {
                                            Capsule()
                                                .fill(YGGlassTokens.segmentedActiveBackground)
                                                .overlay(Capsule().strokeBorder(YGGlassTokens.hairlineSubtle, lineWidth: 0.5))
                                                .shadow(color: .black.opacity(0.08), radius: 1.5, y: 0.5)
                                        }
                                    }
                                    .contentShape(Capsule())
                            }
                            .buttonStyle(.plain)
                        }
                    }
                    .padding(2)
                    .background(
                        Capsule()
                            .fill(YGGlassTokens.wellBackground)
                            .overlay(Capsule().strokeBorder(YGGlassTokens.hairline, lineWidth: 0.5))
                    )
                }
            }
            HStack {
                Spacer()
                Button("取消", action: onCancel).keyboardShortcut(.cancelAction)
                Button("保存规则") {
                    var updated = rule
                    updated.value = cleanValue
                    onSave(updated)
                }
                .keyboardShortcut(.defaultAction)
                .buttonStyle(YGProminentButtonStyle())
                .disabled(!valid)
            }.padding(.top, 4)
        }
        .padding(24).frame(width: 385)
        .modifier(YGSheetSurface())
        .onAppear { valueFocused = true }
    }
}

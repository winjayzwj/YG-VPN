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
    var mixedPort: Int? = 7890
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
            throw InputError(message: "开启本地代理时，请至少填写一个端口（推荐混合端口 7890）。")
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
    let onQuickToggleSystemProxy: (() -> Void)?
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
         onQuickToggleSystemProxy: (() -> Void)? = nil,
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
        self.onQuickToggleSystemProxy = onQuickToggleSystemProxy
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
            if let exact = Page(rawValue: raw) {
                return exact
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

    private static let sidebarSections: [(title: String, pages: [Page])] = [
        ("连接", [.overview, .subscriptions, .proxies, .rules]),
        ("通用", [.diagnostics, .appearance, .releases, .settings])
    ]

    private static let routeModes: [(id: String, title: String)] = [
        ("all", "全局代理"),
        ("rule", "规则分流"),
        ("direct", "全局直连")
    ]

    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.colorScheme) private var colorScheme
    @AppStorage(YGThemeStore.colorKey) private var themeRaw: String = YGThemeColor.blue.rawValue
    @AppStorage(YGThemeStore.selectionInkKey) private var selectionInkRaw: String = YGSelectionInk.accent.rawValue
    private var ygTheme: YGThemeColor { YGThemeColor(rawValue: themeRaw) ?? .blue }
    private var selectedInk: Color { selectionInkRaw == YGSelectionInk.label.rawValue ? Color.primary : ygTheme.accentInk }

    private var page: Page {
        get { model.settingsPage }
        nonmutating set { model.settingsPage = newValue }
    }

    @AppStorage(YGPreferenceKeys.connectOnLaunch) private var connectOnLaunch = false
    @AppStorage(YGPreferenceKeys.autoReconnect) private var autoReconnect = true
    @AppStorage(YGPreferenceKeys.menuBarLatency) private var menuBarLatency = false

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
    @State private var tunInstallError: String?
    @State private var tunInstallSuccess = false
    @State private var tunInstallCount = 0
    @State private var copiedAddress = false
    @State private var copyAddressCount = 0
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
        ZStack(alignment: .topLeading) {
            HStack(spacing: 9) {
                sidebar
                    .padding(.top, 32)
                    .padding(.bottom, 9)
                    .padding(.leading, 9)
                VStack(spacing: 9) {
                    rightTopBar
                    contentBody
                        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
                }
                .padding(.trailing, 9)
                .padding(.bottom, 9)
                .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
            }

            YGLogo()
                .frame(width: 16, height: 16)
                .padding(.leading, 78)
                .padding(.top, 8)
                .allowsHitTesting(false)
        }
        .font(.yg(12.5))
        .ignoresSafeArea(.container, edges: .top)
        .frame(minWidth: 620, idealWidth: 650, minHeight: 356, idealHeight: 364)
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
                VStack(alignment: .leading, spacing: 8) {
                    overviewPage
                }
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
                VStack(alignment: .leading, spacing: 8) {
                    YGDiagnostics(state: model.state)
                }
            }
        case .appearance:
            VStack(alignment: .leading, spacing: 8) {
                YGThemeSettingsView()
                Spacer(minLength: 0)
            }
        case .releases:
            YGReleaseNotesView(
                updater: appUpdater,
                serverURL: currentControlPlaneURL,
                onOpenUpdateSheet: { model.showingUpdateSheet = true }
            )
        case .settings:
            ScrollViewReader { scrollProxy in
                ScrollView(.vertical, showsIndicators: true) {
                    settingsPage
                        .padding(.bottom, 6)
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

    // MARK: - Sidebar

    private var sidebar: some View {
        VStack(alignment: .leading, spacing: 0) {
            ForEach(Self.sidebarSections, id: \.title) { section in
                Text(section.title)
                    .font(.yg(10.5, weight: .semibold))
                    .foregroundStyle(.tertiary)
                    .padding(.horizontal, 8)
                    .padding(.top, section.title == "连接" ? 2 : 14)
                    .padding(.bottom, 4)

                VStack(alignment: .leading, spacing: 3) {
                    ForEach(section.pages, id: \.self) { item in
                        let isSelected = page == item
                        Button {
                            page = item
                        } label: {
                            HStack(spacing: 6) {
                                Image(systemName: item.symbol)
                                    .font(.system(size: 13, weight: isSelected ? .semibold : .regular))
                                    .foregroundStyle(isSelected ? ygTheme.accentInk : ygTheme.accent)
                                    .frame(width: 15, alignment: .center)
                                Text(item.rawValue)
                                    .font(.yg(12.5, weight: isSelected ? .semibold : .regular))
                                    .foregroundStyle(isSelected ? selectedInk : Color.primary)
                                    .lineLimit(1)
                                Spacer(minLength: 0)
                            }
                            .padding(.horizontal, 8)
                            .frame(height: 28)
                        }
                        .buttonStyle(YGSidebarRowStyle(selected: isSelected, accent: ygTheme.accent))
                        .accessibilityAddTraits(isSelected ? .isSelected : [])
                    }
                }
            }

            Spacer(minLength: 0)

            if appUpdater.shouldShowSidebarBadge {
                sidebarUpdateCapsule
                    .padding(.bottom, 6)
                    .transition(.opacity.combined(with: .move(edge: .bottom)))
            }

            sidebarAccountCapsule
        }
        .padding(.top, 4)
        .padding(.bottom, 2)
        .frame(width: 86)
        .frame(maxHeight: .infinity)
        .accessibilityElement(children: .contain)
        .accessibilityLabel("导航栏")
    }

    private var sidebarUpdateCapsule: some View {
        let release = appUpdater.activeRelease
        let accent: Color = {
            switch appUpdater.phase {
            case .failed:
                return .red
            case .available(let r) where r.forceUpdate:
                return YGAuthPalette.amber
            default:
                return ygTheme.accent
            }
        }()
        let title: String = {
            switch appUpdater.phase {
            case .available(let r):
                return "v\(r.version)"
            case let .downloading(_, progress, _, total):
                return total > 0 ? "\(Int((progress * 100).rounded()))%" : "下载中"
            case .verifying:
                return "校验中"
            case .installing:
                return "安装中"
            case .failed:
                return "重试更新"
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
            VStack(spacing: 2) {
                HStack(spacing: 5) {
                    if case .verifying = appUpdater.phase {
                        ProgressView().controlSize(.mini).scaleEffect(0.75)
                    } else if case .installing = appUpdater.phase {
                        ProgressView().controlSize(.mini).scaleEffect(0.75)
                    } else {
                        ZStack(alignment: .topTrailing) {
                            Image(systemName: appUpdater.phase == .idle ? "arrow.down.circle" : "arrow.down.circle.fill")
                                .font(.system(size: 12.5, weight: .semibold))
                                .foregroundStyle(accent)
                                .frame(width: 15, alignment: .center)
                            if case .available = appUpdater.phase {
                                Circle()
                                    .fill(release?.forceUpdate == true ? YGAuthPalette.amber : Color.green)
                                    .frame(width: 5.5, height: 5.5)
                                    .overlay(Circle().strokeBorder(YGGlassTokens.canvasBackground, lineWidth: 1))
                                    .offset(x: 2, y: -1)
                            }
                        }
                    }

                    Text(title)
                        .font(.yg(11, weight: .semibold))
                        .foregroundStyle(accent)
                        .lineLimit(1)
                        .truncationMode(.tail)
                        .monospacedDigit()
                    Spacer(minLength: 0)
                }

                if case let .downloading(_, progress, _, total) = appUpdater.phase, total > 0 {
                    GeometryReader { geo in
                        Capsule()
                            .fill(accent.opacity(0.18))
                            .overlay(alignment: .leading) {
                                Capsule()
                                    .fill(accent)
                                    .frame(width: max(4, geo.size.width * progress))
                            }
                    }
                    .frame(height: 2.5)
                }
            }
            .padding(.horizontal, 6)
            .padding(.vertical, 5)
            .frame(minHeight: 28)
            .background(
                RoundedRectangle(cornerRadius: 9, style: .continuous)
                    .fill(accent.opacity(0.12))
                    .overlay(
                        RoundedRectangle(cornerRadius: 9, style: .continuous)
                            .strokeBorder(accent.opacity(0.24), lineWidth: 0.75)
                    )
            )
            .contentShape(RoundedRectangle(cornerRadius: 9, style: .continuous))
        }
        .buttonStyle(.plain)
        .accessibilityLabel(helpText)
        .help(helpText)
    }

    private var sidebarAccountCapsule: some View {
        let account = model.state.account
        let isSelected = page == .account
        return Button {
            page = .account
        } label: {
            HStack(spacing: 6) {
                if account.hasSession {
                    ZStack(alignment: .bottomTrailing) {
                        YGAvatarView(
                            avatarID: account.avatarId,
                            fallbackInitial: account.avatarInitial,
                            size: 18
                        )
                        if account.isExpired {
                            Circle()
                                .fill(YGAuthPalette.amber)
                                .frame(width: 6.5, height: 6.5)
                                .overlay(Circle().strokeBorder(YGGlassTokens.canvasBackground, lineWidth: 1))
                                .offset(x: 1.5, y: 1.5)
                        }
                    }
                    Text(account.username.isEmpty ? "账号" : account.username)
                        .font(.yg(11.5, weight: .semibold))
                        .foregroundStyle(isSelected ? selectedInk : ygTheme.accentInk)
                        .lineLimit(1)
                        .truncationMode(.tail)
                } else {
                    Image(systemName: "person.crop.circle")
                        .font(.system(size: 13.5, weight: isSelected ? .semibold : .regular))
                        .foregroundStyle(isSelected ? ygTheme.accentInk : ygTheme.accent)
                        .frame(width: 16, alignment: .center)
                    Text("登录账号")
                        .font(.yg(11.5, weight: isSelected ? .semibold : .medium))
                        .foregroundStyle(isSelected ? selectedInk : Color.primary)
                        .lineLimit(1)
                }
                Spacer(minLength: 0)
            }
            .padding(.horizontal, 6)
            .frame(height: 30)
            .background(
                RoundedRectangle(cornerRadius: 9, style: .continuous)
                    .fill(
                        isSelected
                            ? ygTheme.accent.opacity(0.16)
                            : (account.hasSession ? ygTheme.accent.opacity(0.10) : YGGlassTokens.wellBackground.opacity(0.8))
                    )
            )
            .contentShape(RoundedRectangle(cornerRadius: 9, style: .continuous))
        }
        .buttonStyle(.plain)
        .accessibilityLabel(account.hasSession ? "账号：\(account.username)" : "登录账号")
        .accessibilityAddTraits(isSelected ? .isSelected : [])
        .help(account.isExpired ? "登录已过期，点击查看账号状态" : "账号与多机同步")
    }

    // MARK: - Top Window Bar

    private var rightTopBar: some View {
        HStack(spacing: 8) {
            if page == .overview {
                segmentedControl(
                    options: Self.routeModes,
                    selection: Binding(
                        get: { settings.mode },
                        set: { newMode in
                            guard settings.mode != newMode else { return }
                            var updated = settings
                            updated.mode = newMode
                            commitImmediateSettings(updated)
                        }
                    ),
                    id: \.id,
                    title: \.title
                )
            } else if page == .subscriptions {
                HStack(spacing: 6) {
                    Text("订阅管理")
                        .font(.yg(12, weight: .semibold))
                        .foregroundStyle(.secondary)
                    Text("\(model.state.subscriptions.count)")
                        .font(.yg(10.5, weight: .medium))
                        .monospacedDigit()
                        .foregroundStyle(.tertiary)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 1)
                        .background(Capsule().fill(YGGlassTokens.wellBackground))
                }
                .padding(.leading, 2)
                .frame(height: 26, alignment: .center)
            } else if page == .proxies {
                segmentedControl(
                    options: Self.routeModes,
                    selection: Binding(
                        get: { settings.mode },
                        set: { newMode in
                            guard settings.mode != newMode else { return }
                            var updated = settings
                            updated.mode = newMode
                            commitImmediateSettings(updated)
                        }
                    ),
                    id: \.id,
                    title: \.title
                )
            } else if page == .releases {
                HStack(spacing: 6) {
                    Text("版本")
                        .font(.yg(12, weight: .semibold))
                        .foregroundStyle(.secondary)
                    if !appUpdater.releaseHistory.isEmpty {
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
            } else if page == .account {
                Text("账号与同步")
                    .font(.yg(12, weight: .semibold))
                    .foregroundStyle(.secondary)
                    .padding(.leading, 2)
                    .frame(height: 26, alignment: .center)
            }
            Spacer(minLength: 8)
            headerTools
        }
        .padding(.top, 9)
        .frame(maxWidth: .infinity, minHeight: 35, maxHeight: 35, alignment: .topLeading)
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
                onManage: { page = .subscriptions }
            )
        }
    }

    @ViewBuilder
    private var headerTools: some View {
        switch page {
        case .overview:
            let state = model.state
            HStack(spacing: 8) {
                if state.isCompanyAssignedActive {
                    let nodeTiming = state.selectedNode.map { state.timing($0) }
                    let latencyBadge: (text: String, color: Color)? = {
                        guard let t = nodeTiming, t.value != "—" else { return nil }
                        return (t.value, t.color)
                    }()
                    glassCapsule {
                        YGNodeMenuButton(
                            nodes: state.nodes,
                            selectedNode: state.selectedNode,
                            activeSelection: state.activeSelection,
                            canManageNodes: state.canManageNodes,
                            latencyText: latencyBadge?.text,
                            latencyColor: latencyBadge?.color ?? .secondary,
                            onSelect: { onSelect?($0) }
                        )
                    }
                } else {
                    glassCapsule {
                        Button {
                            page = .proxies
                        } label: {
                            HStack(spacing: 6) {
                                YGNodeFlagBadge(regionCode: state.activeDisplayRegionCode)
                                Text(state.activeDisplayTitle)
                                    .font(.yg(12, weight: .medium))
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                                    .frame(maxWidth: 130, alignment: .leading)
                                if state.isConnected, state.latestLatency != "—" {
                                    Text(state.latestLatency)
                                        .font(.ygMono(11.5, weight: .semibold))
                                        .foregroundStyle(state.latencyColor)
                                        .monospacedDigit()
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
                YGSearchField(text: $nodeQuery, placeholder: "搜索节点/组")
                    .frame(width: 112, height: 26)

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
                        .frame(width: 140, height: 26)
                }

                segmentedControl(
                    options: Self.routeModes,
                    selection: Binding(
                        get: { settings.mode },
                        set: { newMode in
                            guard settings.mode != newMode else { return }
                            var updated = settings
                            updated.mode = newMode
                            commitImmediateSettings(updated)
                        }
                    ),
                    id: \.id,
                    title: \.title
                )

                glassCapsule {
                    Button {
                        withAnimation(reduceMotion ? nil : .easeOut(duration: 0.16)) {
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
            let reportText = YGDiagnostics.buildReport(
                state: state,
                autoReconnect: autoReconnect,
                connectOnLaunch: connectOnLaunch
            )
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

        case .appearance:
            EmptyView()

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

        case .settings:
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
                Capsule()
                    .fill(YGGlassTokens.cardBackground)
                    .overlay(
                        Capsule().strokeBorder(YGGlassTokens.hairline, lineWidth: 0.75)
                    )
                    .shadow(color: .black.opacity(0.05), radius: 2, y: 1)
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
                    selection.wrappedValue = optionID
                } label: {
                    Text(option[keyPath: title])
                        .font(.yg(12, weight: isSelected ? .semibold : .regular))
                        .foregroundStyle(isSelected ? selectedInk : Color.primary)
                        .padding(.horizontal, 10)
                        .frame(height: 22)
                        .background {
                            if isSelected {
                                Capsule()
                                    .fill(YGGlassTokens.segmentedActiveBackground)
                                    .overlay(
                                        Capsule().strokeBorder(YGGlassTokens.hairlineSubtle, lineWidth: 0.5)
                                    )
                                    .shadow(color: .black.opacity(0.08), radius: 1.5, y: 0.5)
                            }
                        }
                        .contentShape(Capsule())
                }
                .buttonStyle(.plain)
                .accessibilityAddTraits(isSelected ? .isSelected : [])
            }
        }
        .padding(2)
        .frame(height: 26)
        .background(
            Capsule()
                .fill(YGGlassTokens.wellBackground)
                .overlay(Capsule().strokeBorder(YGGlassTokens.hairline, lineWidth: 0.5))
        )
        .animation(reduceMotion ? nil : .easeOut(duration: 0.16), value: selection.wrappedValue)
    }

    // MARK: - Overview Page

    @ViewBuilder
    private var overviewPage: some View {
        let state = model.state
        let window = YGLatencyWindow(state)
        let latestLatency = state.latencySamples.last ?? state.latencyMS
        let latencyText = latestLatency.map { $0 < 1 ? "<1 ms" : String(Int($0.rounded())) + " ms" }
            ?? (state.isConnected ? state.latestLatency : "—")
        let avgLatencyText = window.average.map { $0 < 1 ? "<1" : String(Int($0.rounded())) } ?? "—"
        let rangeText: String = {
            if let lo = window.values.min(), let hi = window.values.max() {
                return "\(Int(lo.rounded())) – \(Int(hi.rounded())) ms"
            }
            return "—"
        }()
        let timeoutParts: (num: String, denom: String) = {
            if window.count == 0 { return ("—", "") }
            let fails = window.count - window.values.count
            return ("\(fails)", "/ \(window.count)")
        }()
        let proxyAddr = YGDisplay.address(state.mixedPort)
            ?? YGDisplay.address(state.socksPort)
            ?? YGDisplay.address(state.httpPort)
        let systemProxyOn = state.systemProxyActive || settings.systemProxyEnabled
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

        // 1. 线路卡片
        VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .top, spacing: 10) {
                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 8) {
                        if state.showsProgress && !state.isConnected && !reduceMotion {
                            ProgressView()
                                .controlSize(.small)
                                .accessibilityHidden(true)
                        } else {
                            Circle()
                                .fill(state.isConnected ? YGPalette.connected : Color.secondary)
                                .frame(width: 8, height: 8)
                                .accessibilityHidden(true)
                        }
                        Text(state.publicStatus)
                            .font(.yg(15, weight: .semibold))
                        if state.isConnected, state.connectedSince != nil {
                            YGDuration(state: state)
                                .font(.ygMono(13))
                                .foregroundStyle(.secondary)
                        }
                    }
                    Text(overviewSubtitle(state: state))
                        .font(.yg(12))
                        .foregroundStyle(.secondary)
                        .padding(.leading, 16)
                        .lineLimit(1)
                }

                Spacer(minLength: 8)

                HStack(spacing: 8) {
                    Text("连接")
                        .font(.yg(12))
                        .foregroundStyle(.secondary)
                    if state.showsProgress && !reduceMotion {
                        ProgressView()
                            .controlSize(.small)
                            .frame(width: 44, height: 26)
                    } else {
                        Toggle("连接", isOn: Binding(
                            get: { state.shouldDisconnect },
                            set: { newValue in
                                guard newValue != state.shouldDisconnect else { return }
                                onToggle?()
                            }
                        ))
                        .labelsHidden()
                        .toggleStyle(YGSwitchStyle(size: .large))
                        .disabled(!state.canToggle || onToggle == nil)
                    }
                }
            }

            // 线路路径：本机 -> 节点 -> 出口
            HStack(alignment: .top, spacing: 0) {
                routeEndpoint(
                    title: "本机",
                    sub: localEndpointSub
                ) {
                    Image(systemName: "laptopcomputer")
                        .font(.system(size: 14, weight: .medium))
                }
                .frame(width: 82)

                routeSegment(
                    pill: latencyText,
                    pillColor: state.isConnected ? state.latencyColor : .secondary,
                    caption: "隧道往返",
                    helpText: "当前节点隧道往返延迟"
                )

                routeEndpoint(
                    title: state.isCompanyAssignedActive ? (state.selectedNode?.displayName ?? "—") : state.activeDisplayTitle,
                    sub: regionName
                ) {
                    YGNodeCircleFlag(regionCode: state.activeDisplayRegionCode)
                }
                .frame(width: 82)

                routeSegment(
                    pill: state.localTime,
                    pillColor: .primary,
                    caption: "本地时间 · 最近握手",
                    helpText: state.handshakeDate == nil
                        ? "连接后显示最近握手时间"
                        : "最近握手 · " + state.handshakeText
                )

                routeEndpoint(
                    title: "出口",
                    sub: state.publicExitIP ?? "—"
                ) {
                    Image(systemName: "globe")
                        .font(.system(size: 14, weight: .medium))
                }
                .frame(width: 82)
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 11)
        .modifier(YGCard(radius: 12))

        // 2. 4 格指标条
        HStack(spacing: 0) {
            metricCell(
                icon: "arrow.down",
                title: "下载",
                value: splitValueUnit(YGDisplay.rate(state.rxRate, connected: state.isConnected)).value,
                unit: splitValueUnit(YGDisplay.rate(state.rxRate, connected: state.isConnected)).unit,
                sub: "累计 " + (state.isConnected || state.rxBytes > 0 ? YGDisplay.bytes(Double(state.rxBytes)) : "—")
            )
            metricDivider
            metricCell(
                icon: "arrow.up",
                title: "上传",
                value: splitValueUnit(YGDisplay.rate(state.txRate, connected: state.isConnected)).value,
                unit: splitValueUnit(YGDisplay.rate(state.txRate, connected: state.isConnected)).unit,
                sub: "累计 " + (state.isConnected || state.txBytes > 0 ? YGDisplay.bytes(Double(state.txBytes)) : "—")
            )
            metricDivider
            metricCell(
                icon: nil,
                title: "平均延迟",
                value: avgLatencyText,
                unit: window.average == nil ? nil : "ms",
                valueColor: window.average.map { YGPalette.latency($0) } ?? .secondary,
                sub: rangeText
            )
            metricDivider
            metricCell(
                icon: nil,
                title: "超时",
                value: timeoutParts.num,
                unit: timeoutParts.denom.isEmpty ? nil : timeoutParts.denom,
                valueColor: (window.count - window.values.count) > 0 ? YGPalette.latency(nil, timedOut: true) : .primary,
                sub: window.count == 0 ? "等待测速" : "最近 \(window.count) 次测速"
            )
        }
        .fixedSize(horizontal: false, vertical: true)
        .modifier(YGCard(radius: 12))

        // 3. 分组表单
        YGSettingsGroup {
            HStack(spacing: 10) {
                Text("代理地址")
                    .font(.yg(13))
                Spacer(minLength: 8)
                Text(proxyAddr ?? "—")
                    .font(.ygMono(12.5))
                    .foregroundStyle(.secondary)
                    .monospacedDigit()
                    .textSelection(.enabled)
                if let proxyAddr {
                    Button {
                        let board = NSPasteboard.general
                        board.clearContents()
                        copiedAddress = board.setString(proxyAddr, forType: .string)
                        copyAddressCount += 1
                    } label: {
                        Image(systemName: copiedAddress ? "checkmark" : "doc.on.doc")
                            .font(.system(size: 12))
                            .foregroundStyle(copiedAddress ? YGPalette.connected : Color.secondary)
                            .frame(width: 22, height: 22)
                    }
                    .buttonStyle(.plain)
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
            .frame(minHeight: 34)

            groupDivider

            HStack(spacing: 10) {
                Text("系统代理")
                    .font(.yg(13))
                Spacer(minLength: 8)
                Toggle("系统代理", isOn: Binding(
                    get: { systemProxyOn },
                    set: { newValue in
                        if let onQuickToggleSystemProxy {
                            onQuickToggleSystemProxy()
                        } else {
                            var updated = settings
                            updated.systemProxyEnabled = newValue
                            if newValue && !updated.proxyEnabled {
                                updated.proxyEnabled = true
                                updated.mixedPort = updated.mixedPort ?? 7890
                            }
                            commitImmediateSettings(updated)
                        }
                    }
                ))
                .labelsHidden()
                .toggleStyle(YGSwitchStyle(size: .small))
                .disabled(!state.canToggle && onQuickToggleSystemProxy != nil)
            }
            .frame(minHeight: 34)
        }

        // 4. 当前节点详情
        selectedNodeDetailSection

        if let applyError {
            Text(applyError)
                .font(.yg(NSFont.preferredFont(forTextStyle: .caption1).pointSize))
                .foregroundStyle(.red)
        }
    }

    @ViewBuilder
    private var selectedNodeDetailSection: some View {
        let state = model.state
        if !state.isCompanyAssignedActive, let sub = state.activeSubscription {
            HStack {
                Text(sub.name)
                    .font(.yg(11.5, weight: .semibold))
                    .foregroundStyle(.secondary)
                Spacer()
                Text(sub.source.displayLabel)
                    .font(.yg(11))
                    .foregroundStyle(.tertiary)
            }
            .padding(.horizontal, 4)
            .padding(.top, 2)
            .padding(.bottom, -4)

            YGSettingsGroup {
                detailRow(title: "主代理组", value: state.activePrimaryGroupName ?? "—")
                groupDivider
                detailRow(title: "当前节点", value: state.activePrimaryProxyName ?? "—")
                groupDivider
                detailRow(title: "订阅规模", value: "\(sub.proxyCount) 节点 · \(sub.groupCount) 代理组")
                if let usage = sub.usage, !usage.formattedUsageSummary.isEmpty {
                    groupDivider
                    detailRow(title: "订阅流量", value: usage.formattedUsageSummary)
                }
            }
        } else {
            let selectedNode = state.selectedNode

            HStack {
                Text(selectedNode?.displayName ?? "未选择节点")
                    .font(.yg(11.5, weight: .semibold))
                    .foregroundStyle(.secondary)
                Spacer()
                Text("配置保存在本机钥匙串")
                    .font(.yg(11))
                    .foregroundStyle(.tertiary)
            }
            .padding(.horizontal, 4)
            .padding(.top, 2)
            .padding(.bottom, -4)

            YGSettingsGroup {
                detailRow(title: "服务器", value: selectedNode.map {
                    let text = YGDisplay.safeText($0.serverLabel, fallback: "")
                    return text.isEmpty ? "—" : text
                } ?? "—")
                groupDivider
                detailRow(
                    title: "通道信息",
                    value: state.selectedNode?.protocolSummary ?? (state.isConnected ? (state.tunnelAddressSummary ?? "—") : "—")
                )
                groupDivider
                detailRow(
                    title: "最近握手",
                    value: state.handshakeDate == nil ? "—" : state.localTime,
                    helpText: state.handshakeDate == nil ? nil : state.handshakeText
                )
                if let selectedNode, selectedNode.isCloudManaged {
                    let fallbackQuota = selectedNode.monthlyQuotaBytes ?? YGNodeTrafficSummary.defaultMonthlyQuotaBytes
                    let mt = selectedNode.monthlyTraffic
                    let usedText = YGDisplay.bytes(Double(mt?.totalBytes ?? 0))
                    let quotaText = YGDisplay.bytes(Double(mt?.monthlyQuotaBytes ?? fallbackQuota))
                    let pctText = String(format: "%.1f%%", mt?.usagePercent ?? 0)
                    let warningSuffix = (mt?.isExceeded == true) ? " · 已超额" : ((mt?.isWarning == true) ? " · 高用量" : "")
                    let helpDetail = mt.map {
                        "本月下行 \(YGDisplay.bytes(Double($0.rxBytes))) · 上行 \(YGDisplay.bytes(Double($0.txBytes)))"
                    }
                    groupDivider
                    detailRow(
                        title: "本月流量",
                        value: "\(usedText) / \(quotaText)（\(pctText)\(warningSuffix)）",
                        helpText: helpDetail
                    )
                }
            }
        }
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

    private func routeEndpoint<Icon: View>(title: String, sub: String, @ViewBuilder icon: () -> Icon) -> some View {
        VStack(spacing: 4) {
            ZStack {
                Circle()
                    .fill(colorScheme == .dark ? Color(white: 0.24) : Color.white)
                    .overlay(Circle().strokeBorder(YGGlassTokens.hairline, lineWidth: 0.75))
                    .shadow(color: .black.opacity(0.08), radius: 3, y: 1.5)
                icon()
            }
            .frame(width: 34, height: 34)

            Text(title)
                .font(.yg(12, weight: .semibold))
                .lineLimit(1)
                .truncationMode(.middle)
            Text(sub)
                .font(.yg(11))
                .foregroundStyle(.secondary)
                .monospacedDigit()
                .lineLimit(1)
                .truncationMode(.middle)
        }
    }

    private func routeSegment(pill: String, pillColor: Color, caption: String, helpText: String) -> some View {
        VStack(spacing: 5) {
            ZStack {
                Rectangle()
                    .fill(ygTheme.accent.opacity(0.42))
                    .frame(height: 2)
                HStack {
                    Circle().fill(ygTheme.accent).frame(width: 6, height: 6)
                    Spacer()
                    Circle().fill(ygTheme.accent).frame(width: 6, height: 6)
                }
                .padding(.horizontal, 12)

                Text(pill)
                    .font(.ygMono(11, weight: .semibold))
                    .monospacedDigit()
                    .foregroundStyle(pillColor)
                    .padding(.horizontal, 9)
                    .frame(height: 20)
                    .background(
                        Capsule()
                            .fill(colorScheme == .dark ? Color(white: 0.24) : Color.white)
                            .overlay(Capsule().strokeBorder(YGGlassTokens.hairline, lineWidth: 0.75))
                            .shadow(color: .black.opacity(0.08), radius: 2, y: 1)
                    )
            }
            .frame(height: 34)

            Text(caption)
                .font(.yg(10.5))
                .foregroundStyle(.tertiary)
                .lineLimit(1)
        }
        .frame(maxWidth: .infinity)
        .help(helpText)
    }

    private func splitValueUnit(_ formatted: String) -> (value: String, unit: String?) {
        let parts = formatted.split(separator: " ", maxSplits: 1).map(String.init)
        if parts.count == 2 { return (parts[0], parts[1]) }
        return (formatted, nil)
    }

    private func metricCell(icon: String?, title: String, value: String, unit: String?, valueColor: Color = .primary, sub: String) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            HStack(spacing: 4) {
                if let icon {
                    Image(systemName: icon)
                        .font(.system(size: 9.5, weight: .semibold))
                }
                Text(title)
                    .font(.yg(11))
            }
            .foregroundStyle(.secondary)

            HStack(alignment: .firstTextBaseline, spacing: 3) {
                Text(value)
                    .font(.ygMono(15, weight: .semibold))
                    .foregroundStyle(valueColor)
                    .monospacedDigit()
                if let unit {
                    Text(unit)
                        .font(.yg(11, weight: .medium))
                        .foregroundStyle(.secondary)
                }
            }
            .lineLimit(1)
            .minimumScaleFactor(0.85)

            Text(sub)
                .font(.yg(10.5))
                .foregroundStyle(.tertiary)
                .lineLimit(1)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .combine)
    }

    private var metricDivider: some View {
        Rectangle()
            .fill(YGGlassTokens.hairline)
            .frame(width: 1)
            .padding(.vertical, 10)
    }

    private var groupDivider: some View {
        Rectangle()
            .fill(YGGlassTokens.hairline)
            .frame(height: 1)
    }

    private func detailRow(title: String, value: String, helpText: String? = nil) -> some View {
        HStack(spacing: 10) {
            Text(title)
                .font(.yg(13))
            Spacer(minLength: 8)
            Text(value)
                .font(.yg(12.5))
                .foregroundStyle(.secondary)
                .monospacedDigit()
                .lineLimit(1)
                .truncationMode(.middle)
                .textSelection(.enabled)
        }
        .frame(minHeight: 35)
        .help(helpText ?? value)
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

    // MARK: - Settings Page (通用 / 代理 / 高级)

    private var settingsPage: some View {
        VStack(alignment: .leading, spacing: 0) {
            settingsSection(.general, isFirst: true) {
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
                .foregroundStyle(.tertiary)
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
                    Text("开机时启动 YG VPN")
                        .font(.yg(13))
                    if let launchAtLoginError {
                        Text(launchAtLoginError)
                            .font(.yg(11))
                            .foregroundStyle(.red)
                    }
                }
                Spacer()
                Toggle("开机时启动 YG VPN", isOn: Binding(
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
                         ? "让遵循系统代理的应用经 YG VPN 出站（后台服务免密切换）"
                         : "让遵循系统代理的应用经 YG VPN 出站（安装下方后台服务后可免密切换）")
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
                            updated.mixedPort = updated.mixedPort ?? 7890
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
                    Text("TUN 模式")
                        .font(.yg(13))
                    Text("接管终端和不走系统代理的应用，首次需要授权")
                        .font(.yg(11))
                        .foregroundStyle(.tertiary)
                }
                Spacer()
                tunStatusControl
                Toggle("TUN 模式", isOn: Binding(
                    get: { settings.tunEnabled },
                    set: { enabled in
                        var updated = settings
                        updated.tunEnabled = enabled
                        commitImmediateSettings(updated, section: .proxy)
                    }
                ))
                .labelsHidden()
                .toggleStyle(YGSwitchStyle(size: .small))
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

        if let tunInstallError {
            Text(tunInstallError)
                .font(.yg(11.5))
                .foregroundStyle(.red)
                .fixedSize(horizontal: false, vertical: true)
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

            portRow(title: "混合端口", subtitle: "HTTP 与 SOCKS5 共用", placeholder: "7890", key: \.mixed)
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

    @ViewBuilder
    private var tunStatusControl: some View {
        if installingTunHelper {
            HStack(spacing: 4) {
                if !reduceMotion { ProgressView().controlSize(.mini) }
                Text("授权中…").font(.yg(NSFont.preferredFont(forTextStyle: .caption2).pointSize)).foregroundStyle(.secondary)
            }
        } else if model.state.tunActive {
            statusPill("运行中", color: YGPalette.connected)
        } else if model.state.tunHelperInstalled || tunInstallSuccess {
            HStack(spacing: 6) {
                statusPill("已就绪", color: YGPalette.connected)
                if onInstallTunHelper != nil {
                    Button("重装", action: installTunHelper)
                        .controlSize(.mini)
                        .disabled(installingTunHelper)
                        .help("更新并重新注册受限后台服务")
                }
            }
        } else if onInstallTunHelper != nil {
            Button("安装后台服务…", action: installTunHelper)
                .controlSize(.small)
                .disabled(installingTunHelper)
                .help("安装受限后台服务，授权后即可开启 TUN 模式")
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
        guard let onInstallTunHelper, !installingTunHelper else { return }
        installingTunHelper = true
        tunInstallError = nil
        tunInstallSuccess = false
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
            TimelineView(.animation(minimumInterval: 1.0 / 30)) { tick in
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
                if let latencyText {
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
        let shape = RoundedRectangle(cornerRadius: 2.5, style: .continuous)
        if regionCode == "JP" {
            shape.fill(.white)
                .overlay(Circle().fill(Color(red: 0.74, green: 0, blue: 0.18)).frame(width: 5.5, height: 5.5))
                .overlay(shape.strokeBorder(Color.primary.opacity(0.18), lineWidth: 0.5))
                .frame(width: 15, height: 10.5)
        } else if let flag = YGRegion.flag(for: regionCode) {
            shape.fill(.white)
                .overlay {
                    Text(flag)
                        .font(.system(size: 11))
                        .minimumScaleFactor(0.5)
                }
                .clipShape(shape)
                .overlay(shape.strokeBorder(Color.primary.opacity(0.18), lineWidth: 0.5))
                .frame(width: 15, height: 10.5)
        } else {
            Image(systemName: "globe")
                .font(.system(size: 11))
                .foregroundStyle(.secondary)
        }
    }
}

private struct YGNodeCircleFlag: View {
    let regionCode: String?

    var body: some View {
        if regionCode == "JP" {
            Circle()
                .fill(.white)
                .overlay(Circle().fill(Color(red: 0.74, green: 0, blue: 0.18)).frame(width: 13, height: 13))
        } else if let flag = YGRegion.flag(for: regionCode) {
            Text(flag)
                .font(.system(size: 20))
        } else {
            Image(systemName: "server.rack")
                .font(.system(size: 14, weight: .medium))
        }
    }
}

private struct YGDiagnostics: View {
    let state: VPNPanelState
    @AppStorage(YGPreferenceKeys.autoReconnect) private var autoReconnect = true
    @AppStorage(YGPreferenceKeys.connectOnLaunch) private var connectOnLaunch = false

    static func buildReport(state: VPNPanelState, autoReconnect: Bool, connectOnLaunch: Bool) -> String {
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
            latencyMS: state.latencyMS.map { Int($0.rounded()) },
            handshakeTime: state.handshakeDate,
            geoDataFiles: YGRuleEngine.currentGeoDataStatus(),
            lastError: state.diagnostic ?? state.profileError
        )
        let window = YGLatencyWindow(state)
        let extra = """

        [连接与采样补充]
        接管方式: \(state.takeoverSummary)
        自动恢复: \(autoReconnect ? "开启" : "关闭") | 启动连接: \(connectOnLaunch ? "开启" : "关闭")
        下载/上传速率: \(YGDisplay.rate(state.rxRate, connected: state.isConnected)) / \(YGDisplay.rate(state.txRate, connected: state.isConnected))
        累计流量(字节): 接收 \(state.rxBytes) / 发送 \(state.txBytes)
        窗口采样(\(window.label)): 最低 \(YGDisplay.latency(window.values.min())) · 平均 \(YGDisplay.latency(window.average)) · 最高 \(YGDisplay.latency(window.values.max())) · 超时 \(window.timeouts)
        """
        return YGDiagnosticsReport.sanitize(YGDiagnosticsReport.build(input) + extra)
    }

    var body: some View {
        let window = YGLatencyWindow(state)
        let listenPort = YGDisplay.address(state.mixedPort)
            ?? YGDisplay.address(state.socksPort)
            ?? YGDisplay.address(state.httpPort)
        let ruleCountText: String = {
            if let snapshot = state.ruleSnapshot {
                return "已载入 \(snapshot.ruleCount.formatted()) 条"
            }
            return "未载入"
        }()

        // 连接检查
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
            checkRow(
                ok: state.handshakeDate != nil,
                title: "隧道握手",
                value: state.handshakeDate == nil ? "未握手" : state.localTime,
                helpText: state.handshakeDate == nil ? nil : state.handshakeText
            )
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
        }
        .modifier(YGCard(radius: 12))

        // 延迟样本
        HStack {
            Text("延迟样本")
                .font(.yg(11.5, weight: .semibold))
                .foregroundStyle(.secondary)
            Spacer()
            Text(window.count == 0 ? "等待测速" : "最近 \(min(46, state.latencySamples.count)) 次")
                .font(.yg(11.5))
                .foregroundStyle(.tertiary)
        }
        .padding(.horizontal, 4)
        .padding(.bottom, -4)

        VStack(alignment: .leading, spacing: 0) {
            let ticks = Array(state.latencySamples.suffix(46))
            if ticks.isEmpty {
                HStack(spacing: 2) {
                    ForEach(0..<46, id: \.self) { _ in
                        RoundedRectangle(cornerRadius: 2, style: .continuous)
                            .fill(YGGlassTokens.wellBackground)
                    }
                }
                .frame(height: 22)
                .padding([.horizontal, .top], 12)
            } else {
                HStack(spacing: 2) {
                    ForEach(Array(ticks.enumerated()), id: \.offset) { _, sample in
                        RoundedRectangle(cornerRadius: 2, style: .continuous)
                            .fill(sample.map { YGPalette.latency($0).opacity(0.9) } ?? YGPalette.latency(nil, timedOut: true).opacity(0.9))
                    }
                }
                .frame(height: 22)
                .padding([.horizontal, .top], 12)
            }

            HStack(spacing: 14) {
                statPair("最低", YGDisplay.latency(window.values.min()))
                statPair("平均", YGDisplay.latency(window.average), color: window.average.map { YGPalette.latency($0) } ?? .primary)
                statPair("最高", YGDisplay.latency(window.values.max()))
                Spacer()
                let failCount = window.count == 0 ? "—" : "\(window.count - window.values.count)"
                statPair("超时", failCount)
            }
            .padding(.horizontal, 12)
            .padding(.top, 8)
            .padding(.bottom, 10)
        }
        .modifier(YGCard(radius: 12))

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

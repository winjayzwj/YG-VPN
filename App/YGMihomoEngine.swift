import CryptoKit
import Darwin
import Foundation
import Network
import OSLog
import WireGuardKit

struct YGLiveProxyGroupState: Equatable, Sendable {
    let name: String
    let type: String
    let now: String?
    let all: [String]
    /// Latest positive delay (in ms) from Mihomo proxy history. Absent means unmeasured or no positive history.
    let delays: [String: Int]
}

/// Resumes a `CheckedContinuation` at most once (first of result vs. timeout wins).
private final class YGOnceContinuation<T: Sendable>: @unchecked Sendable {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<T, Never>?

    init(_ continuation: CheckedContinuation<T, Never>) {
        self.continuation = continuation
    }

    func resume(returning value: T) {
        lock.lock()
        let cont = continuation
        continuation = nil
        lock.unlock()
        cont?.resume(returning: value)
    }
}

/// Native Mihomo-backed VPN engine supporting direct WireGuard, generic SSH relay,
/// optional UDP source-port pinning, hot rule/mode reloads, full Clash subscriptions, and privileged TUN mode.
@MainActor
final class YGMihomoEngine {
    static let log = Logger(subsystem: "com.winjay.personalvpn", category: "MihomoEngine")
    nonisolated static let internalDNSProxyGroupName = "YG-DNS-PROXY"
    private nonisolated static let virtualActionNames: Set<String> = [
        "DIRECT", "REJECT", "REJECT-DROP", "PASS", "PASS-RULE", "COMPATIBLE"
    ]
    private nonisolated static let complexRuleKinds: Set<String> = [
        "AND", "OR", "NOT", "PROCESS-PATH-REGEX", "PROCESS-NAME-REGEX", "DOMAIN-REGEX"
    ]

    private nonisolated static func isVirtualActionName(_ name: String) -> Bool {
        virtualActionNames.contains(name.trimmingCharacters(in: .whitespacesAndNewlines).uppercased())
    }

    var onStatus: ((YGMeasurement) -> Void)?
    var onStop: ((String?) -> Void)?
    private(set) var ruleSnapshot: YGRuleSnapshot?

    /// True while `yg-mihomo` is actively running TUN mode under the privileged helper.
    var isTunActive: Bool { runningUnderHelper && routing?.tunEnabled == true && !stopping }

    /// Current cumulative session traffic counters even while UI publishing is throttled.
    var currentTrafficTotals: (rxBytes: UInt64, txBytes: UInt64) {
        (lastSample.rxBytes ?? 0, lastSample.txBytes ?? 0)
    }

    /// Controls whether UI-facing traffic ticks and frequent latency probes should run.
    private(set) var isUIVisible = false

    func setUIVisible(_ visible: Bool) {
        guard isUIVisible != visible else { return }
        isUIVisible = visible
        if visible && !stopping && !changing && (mihomoProcess?.isRunning == true || runningUnderHelper) {
            publish()
        }
    }

    private struct TrafficTick: Decodable, Sendable {
        let up: UInt64?
        let down: UInt64?
        let upTotal: UInt64?
        let downTotal: UInt64?
    }

    private struct RelayFileConfig: Decodable {
        let endpoint: String
        let serverPublicKey: String
        let host: String
        let user: String
        let port: Int?
        let identityFile: String
        let knownHostsFile: String
    }

    private struct ResolvedRelayConfig {
        let host: String
        let user: String
        let port: Int?
        let identityFile: String
        let knownHostsFile: String
    }

    private struct RelayBridgeReady: Decodable {
        let type: String
        let endpoint: String?
        let error: String?
    }

    private struct DelaySummary: Decodable {
        let delay: Int?
    }

    private struct HTTPResponse: Sendable {
        let statusCode: Int
        let body: Data
    }

    private final class RelayBridgeHandle: @unchecked Sendable {
        let process: Process
        let stdinHandle: FileHandle
        let localServer: String
        let localPort: Int
        let mode: String
        let remoteHost: String?
        let pinnedIP: String?
        private let lock = NSLock()
        private var closed = false

        init(
            process: Process,
            stdinHandle: FileHandle,
            localServer: String,
            localPort: Int,
            mode: String,
            remoteHost: String? = nil,
            pinnedIP: String? = nil
        ) {
            self.process = process
            self.stdinHandle = stdinHandle
            self.localServer = localServer
            self.localPort = localPort
            self.mode = mode
            self.remoteHost = remoteHost
            self.pinnedIP = pinnedIP
        }

        func requestRedial() {
            lock.lock()
            defer { lock.unlock() }
            guard !closed, process.isRunning else { return }
            if let payload = "redial\n".data(using: .utf8) {
                try? stdinHandle.write(contentsOf: payload)
            }
        }

        func stopSync() {
            lock.lock()
            if closed {
                lock.unlock()
                return
            }
            closed = true
            if let stopPayload = "{\"type\":\"stop\"}\n".data(using: .utf8) {
                try? stdinHandle.write(contentsOf: stopPayload)
            }
            try? stdinHandle.close()
            lock.unlock()

            if process.isRunning {
                let deadline = ProcessInfo.processInfo.systemUptime + 1.2
                while process.isRunning && ProcessInfo.processInfo.systemUptime < deadline {
                    Thread.sleep(forTimeInterval: 0.02)
                }
                if process.isRunning {
                    process.terminate()
                    let killDeadline = ProcessInfo.processInfo.systemUptime + 0.4
                    while process.isRunning && ProcessInfo.processInfo.systemUptime < killDeadline {
                        Thread.sleep(forTimeInterval: 0.02)
                    }
                    if process.isRunning {
                        Darwin.kill(process.processIdentifier, SIGKILL)
                    }
                }
            }
        }
    }

    private let sessionID = String(UUID().uuidString.replacingOccurrences(of: "-", with: "").prefix(8)).lowercased()
    private var mihomoProcess: Process?
    private var runningUnderHelper = false
    private var relayBridge: RelayBridgeHandle?
    private var workDirURL: URL?
    private var configFileURL: URL?
    private var controlSocketPath: String?
    private var exitProbePort: Int?

    private var currentProfile: VPNProfile?
    private var currentTunnelConfig: TunnelConfiguration?
    private var currentNodeID: String?
    private var currentControlPlaneURL: String?
    private var activeSubscriptionID: String?
    private var activeSubscriptionParsed: YGYAMLSubscriptionParseResult?
    private var activeSubscriptionGroupSelections: [String: String] = [:]
    private var lastLiveProxyGroups: [String: YGLiveProxyGroupState] = [:]
    private var selectGeneration: UInt64 = 0
    private var configSyncTask: Task<Void, Never>?
    private var resolvedRelayExcludeCIDRs: [String] = []
    private var effectiveServer: String?
    private var effectivePort: Int?
    private var routing: YGSettings?
    private var effectiveRuntimeSettings: YGSettings?

    /// True while the engine is running in full Clash subscription mode.
    var isSubscriptionMode: Bool { activeSubscriptionParsed != nil }

    private var primaryProbeProxyName: String {
        activeSubscriptionParsed?.primaryGroupName ?? "YG"
    }

    private var lastSample = YGMeasurement()
    private var consecutiveProbeFailures = 0
    private var baseRxBytes: UInt64 = 0
    private var baseTxBytes: UInt64 = 0
    private var currentProcessRxBytes: UInt64 = 0
    private var currentProcessTxBytes: UInt64 = 0

    private var trafficTask: Task<Void, Never>?
    private var latencyTask: Task<Void, Never>?
    private var exitIPTask: Task<Void, Never>?
    private var manualProbeTask: Task<Void, Never>?
    private var wakeTask: Task<Void, Never>?

    private var isStarting = false
    private var changing = false
    private var stopping = false
    private var finished = false
    private var failure: String?

    // MARK: - Public Lifecycle API

    func start(
        profile: VPNProfile,
        settings: YGSettings,
        nodeID: String,
        controlPlaneURL: String? = nil
    ) async throws {
        guard !stopping else { throw CancellationError() }
        guard !isStarting && mihomoProcess == nil && !runningUnderHelper else {
            throw YGTunnelError("连接引擎正在运行，请先断开当前连接。")
        }
        isStarting = true
        defer { isStarting = false }
        selectGeneration &+= 1
        resolvedRelayExcludeCIDRs = []
        consecutiveProbeFailures = 0
        lastSample.consecutiveProbeFailures = 0
        lastLiveProxyGroups = [:]

        try validateSettings(settings)
        do {
            try profile.validate()
        } catch let error as YGNodeBundleError {
            throw YGTunnelError(error.localizedDescription)
        }

        let tunnelConfig: TunnelConfiguration?
        let peer: PeerConfiguration?
        let peerEndpoint: Endpoint?
        if profile.hasWireGuardConfig {
            let parsedTunnel = try profile.parsed()
            guard let firstPeer = parsedTunnel.peers.first, let endpoint = firstPeer.endpoint else {
                throw YGTunnelError("节点配置缺少服务器地址，请重新导入。")
            }
            tunnelConfig = parsedTunnel
            peer = firstPeer
            peerEndpoint = endpoint
        } else if profile.isMihomoOnly {
            tunnelConfig = nil
            peer = nil
            peerEndpoint = nil
        } else {
            throw YGTunnelError("节点缺少有效的代理配置，请重新导入。")
        }

        // Validate rules before closing Clash Party or opening processes.
        let rules = try YGRuleEngine.buildMihomoRules(settings: settings)
        let preview = YGRuleEngine.previewSnapshot(settings: settings)

        if settings.tunEnabled {
            guard await YGTunHelper.isHelperReachable() else {
                if YGTunHelper.isHelperInstalled {
                    throw YGTunHelperError.helperUnreachable("TUN 后台服务未运行，请在代理设置中重新安装后台服务。")
                }
                throw YGTunHelperError.helperNotInstalled
            }
        }

        let neededPorts = listeningPorts(for: settings)
        guard !stopping else { throw CancellationError() }

        // Clean up any orphaned yg-mihomo left by an abrupt termination of a previous YG VPN instance
        // (strictly scoped to current UID + our own Runtime directory, never touching Clash Party).
        await reclaimOrphanedYGMihomo()
        guard !stopping else { throw CancellationError() }

        // If another process is actively listening on a required port, surface a structured error so the user can choose
        // to stop the occupant or change the port. Only cross-UID TIME_WAIT (no listener) auto-handles seamlessly.
        var launchSettings = settings
        var useHelperForLaunch = settings.tunEnabled
        if !neededPorts.isEmpty {
            if let busyPort = neededPorts.first(where: ClashControl.isPortListening) {
                let occupant = await Task.detached(priority: .userInitiated) {
                    ClashControl.portOccupant(for: busyPort)
                }.value
                throw YGPortBusyError(occupant: occupant)
            }
            let allDirectlyBindable = neededPorts.allSatisfy(ClashControl.isPortAvailable)
            if !allDirectlyBindable && !useHelperForLaunch {
                if await YGTunHelper.isHelperReachable() {
                    useHelperForLaunch = true
                    Self.log.notice("using privileged helper to immediately bind TIME_WAIT ports \(neededPorts.description, privacy: .public)")
                } else {
                    launchSettings = substituteTimeWaitPorts(in: settings)
                    Self.log.notice("ports in cross-UID TIME_WAIT; temporarily shifted to mixed=\(launchSettings.mixedPort ?? 0) http=\(launchSettings.httpPort ?? 0) socks=\(launchSettings.socksPort ?? 0)")
                }
            }
        }

        if settings.tunEnabled {
            let ownTunActive = self.isTunActive
            let foreignIface = await Task.detached(priority: .userInitiated) {
                Self.detectForeignTunConflict(tunEnabled: true, ownTunActive: ownTunActive)
            }.value
            guard !stopping else { throw CancellationError() }
            if let foreignIface {
                Self.log.error("refusing to start TUN due to foreign TUN route on \(foreignIface, privacy: .public)")
                throw YGTunnelError("检测到其他代理软件（如 Clash Party）已开启 TUN 虚拟网卡，请先关闭对方的 TUN 模式后再开启意构加速 TUN。")
            }
        }

        let runtimeDir = try prepareRuntimeDirectory(
            useHelper: useHelperForLaunch,
            selectedCacheOwner: nil
        )
        let configURL = runtimeDir.appendingPathComponent("config.yaml", isDirectory: false)
        let socketPath = makeControlSocketPath(in: runtimeDir)
        let probePort = Self.allocateLoopbackPort(excluding: Set(neededPorts + listeningPorts(for: launchSettings)))

        workDirURL = runtimeDir
        configFileURL = configURL
        controlSocketPath = socketPath
        exitProbePort = probePort
        currentProfile = profile
        currentTunnelConfig = tunnelConfig
        currentNodeID = nodeID
        currentControlPlaneURL = controlPlaneURL
        activeSubscriptionID = nil
        activeSubscriptionParsed = nil
        activeSubscriptionGroupSelections = [:]

        do {
            let resolvedServer: String?
            let resolvedPort: Int?
            if let tunnelConfig, let peer, let peerEndpoint {
                let endpoint = try await resolveWireGuardEndpoint(
                    nodeID: nodeID,
                    tunnelConfig: tunnelConfig,
                    peer: peer,
                    peerEndpoint: peerEndpoint,
                    tunEnabled: launchSettings.tunEnabled
                )
                guard !stopping else { throw CancellationError() }
                resolvedServer = endpoint.server
                resolvedPort = endpoint.port
            } else {
                resolvedServer = profile.endpointHost
                resolvedPort = profile.endpointPort
            }
            effectiveServer = resolvedServer
            effectivePort = resolvedPort

            let activeRelayHost = relayBridge?.mode == "ssh"
                ? (relayBridge?.remoteHost ?? profile.relay?.host)
                : profile.relay?.host
            if launchSettings.tunEnabled,
               resolvedRelayExcludeCIDRs.isEmpty,
               let rawRelayHost = activeRelayHost?.trimmingCharacters(in: .whitespacesAndNewlines),
               !rawRelayHost.isEmpty {
                let cleanRelayHost = Self.stripIPv6Brackets(rawRelayHost)
                if !Self.isValidIP(cleanRelayHost) {
                    resolvedRelayExcludeCIDRs = await Self.resolveHostCIDRs(cleanRelayHost, timeout: 3.0)
                    guard !stopping else { throw CancellationError() }
                    if resolvedRelayExcludeCIDRs.isEmpty {
                        throw YGTunnelError("TUN 模式下无法解析 SSH 中继域名「\(cleanRelayHost)」，已阻止启动以防路由自环，请检查网络或 DNS 后重试。")
                    }
                }
            }

            let yaml = try buildMihomoConfigYAML(
                tunnelConfig: tunnelConfig,
                peer: peer,
                server: resolvedServer,
                port: resolvedPort,
                settings: launchSettings,
                rules: rules,
                runtimeDir: runtimeDir
            )
            try writeConfigFile(yaml, to: configURL)

            do {
                try await launchMihomo(
                    settings: launchSettings,
                    useHelper: useHelperForLaunch,
                    workDir: runtimeDir,
                    configURL: configURL,
                    controlSocket: socketPath
                )
            } catch {
                guard !stopping, hasCustomGeoDataFiles() else { throw error }
                Self.log.error("mihomo launch failed with custom GeoData, falling back to bundled GeoData: \(error.localizedDescription, privacy: .public)")
                syncBundledGeoData(to: runtimeDir, preferCustom: false)
                try await launchMihomo(
                    settings: launchSettings,
                    useHelper: useHelperForLaunch,
                    workDir: runtimeDir,
                    configURL: configURL,
                    controlSocket: socketPath
                )
            }
            guard !stopping else { throw CancellationError() }

            routing = settings
            effectiveRuntimeSettings = launchSettings
            ruleSnapshot = preview
            applyPortFields(from: launchSettings, to: &lastSample)
            publish()
            startMonitors()
            Self.log.notice("mihomo engine started tun=\(settings.tunEnabled) helper=\(useHelperForLaunch) mode=\(settings.mode, privacy: .public)")
        } catch {
            if !stopping {
                failure = error.localizedDescription
            }
            await cleanupSubprocessesAndFilesAsync()
            throw error
        }
    }

    func startSubscription(
        subscriptionID: String,
        parsed: YGYAMLSubscriptionParseResult,
        settings: YGSettings,
        savedGroupSelections: [String: String] = [:],
        controlPlaneURL: String? = nil
    ) async throws {
        guard !stopping else { throw CancellationError() }
        guard !isStarting && mihomoProcess == nil && !runningUnderHelper else {
            throw YGTunnelError("连接引擎正在运行，请先断开当前连接。")
        }
        isStarting = true
        defer { isStarting = false }
        selectGeneration &+= 1
        resolvedRelayExcludeCIDRs = []
        consecutiveProbeFailures = 0
        lastSample.consecutiveProbeFailures = 0
        lastLiveProxyGroups = [:]

        try validateSettings(settings)
        guard !parsed.proxies.isEmpty || (parsed.proxyProvidersYAML != nil && !parsed.proxyGroups.isEmpty) else {
            throw YGTunnelError("订阅配置中没有可用的代理节点。")
        }

        let primaryGroup = parsed.primaryGroupName
        let customRules = try Self.formatCustomRulesForSubscription(settings.rules, proxyAction: primaryGroup)

        if settings.tunEnabled {
            guard await YGTunHelper.isHelperReachable() else {
                if YGTunHelper.isHelperInstalled {
                    throw YGTunHelperError.helperUnreachable("TUN 后台服务未运行，请在代理设置中重新安装后台服务。")
                }
                throw YGTunHelperError.helperNotInstalled
            }
        }

        let neededPorts = listeningPorts(for: settings)
        guard !stopping else { throw CancellationError() }

        await reclaimOrphanedYGMihomo()
        guard !stopping else { throw CancellationError() }

        var launchSettings = settings
        var useHelperForLaunch = settings.tunEnabled
        if !neededPorts.isEmpty {
            if let busyPort = neededPorts.first(where: ClashControl.isPortListening) {
                let occupant = await Task.detached(priority: .userInitiated) {
                    ClashControl.portOccupant(for: busyPort)
                }.value
                throw YGPortBusyError(occupant: occupant)
            }
            let allDirectlyBindable = neededPorts.allSatisfy(ClashControl.isPortAvailable)
            if !allDirectlyBindable && !useHelperForLaunch {
                if await YGTunHelper.isHelperReachable() {
                    useHelperForLaunch = true
                    Self.log.notice("using privileged helper to immediately bind TIME_WAIT ports \(neededPorts.description, privacy: .public)")
                } else {
                    launchSettings = substituteTimeWaitPorts(in: settings)
                    Self.log.notice("ports in cross-UID TIME_WAIT; temporarily shifted to mixed=\(launchSettings.mixedPort ?? 0) http=\(launchSettings.httpPort ?? 0) socks=\(launchSettings.socksPort ?? 0)")
                }
            }
        }

        if settings.tunEnabled {
            let ownTunActive = self.isTunActive
            let foreignIface = await Task.detached(priority: .userInitiated) {
                Self.detectForeignTunConflict(tunEnabled: true, ownTunActive: ownTunActive)
            }.value
            guard !stopping else { throw CancellationError() }
            if let foreignIface {
                Self.log.error("refusing to start subscription TUN due to foreign TUN route on \(foreignIface, privacy: .public)")
                throw YGTunnelError("检测到其他代理软件（如 Clash Party）已开启 TUN 虚拟网卡，请先关闭对方的 TUN 模式后再开启意构加速 TUN。")
            }
        }

        let selectedCacheOwner = Self.makeSelectedCacheOwnerToken(
            subscriptionID: subscriptionID,
            primaryGroup: primaryGroup,
            savedSelections: savedGroupSelections
        )
        let runtimeDir = try prepareRuntimeDirectory(
            useHelper: useHelperForLaunch,
            selectedCacheOwner: selectedCacheOwner
        )
        let configURL = runtimeDir.appendingPathComponent("config.yaml", isDirectory: false)
        let socketPath = makeControlSocketPath(in: runtimeDir)
        let probePort = Self.allocateLoopbackPort(excluding: Set(neededPorts + listeningPorts(for: launchSettings)))

        workDirURL = runtimeDir
        configFileURL = configURL
        controlSocketPath = socketPath
        exitProbePort = probePort
        currentProfile = nil
        currentTunnelConfig = nil
        currentNodeID = nil
        effectiveServer = nil
        effectivePort = nil
        currentControlPlaneURL = controlPlaneURL
        activeSubscriptionID = subscriptionID
        activeSubscriptionParsed = parsed
        activeSubscriptionGroupSelections = savedGroupSelections

        do {
            let providerSubdir = resolveSubscriptionProviderSubdir(
                for: subscriptionID,
                in: runtimeDir,
                useHelper: useHelperForLaunch
            )
            let yaml = try buildSubscriptionConfigYAML(
                subscriptionID: subscriptionID,
                parsed: parsed,
                settings: launchSettings,
                customRules: customRules,
                runtimeDir: runtimeDir,
                providerSubdir: providerSubdir
            )
            try writeConfigFile(yaml, to: configURL)

            do {
                try await launchMihomo(
                    settings: launchSettings,
                    useHelper: useHelperForLaunch,
                    workDir: runtimeDir,
                    configURL: configURL,
                    controlSocket: socketPath
                )
            } catch {
                guard !stopping, hasCustomGeoDataFiles() else { throw error }
                Self.log.error("mihomo subscription launch failed with custom GeoData, falling back to bundled GeoData: \(error.localizedDescription, privacy: .public)")
                syncBundledGeoData(to: runtimeDir, preferCustom: false)
                try await launchMihomo(
                    settings: launchSettings,
                    useHelper: useHelperForLaunch,
                    workDir: runtimeDir,
                    configURL: configURL,
                    controlSocket: socketPath
                )
            }
            guard !stopping else { throw CancellationError() }

            await Self.replaySavedGroupSelections(
                socketPath: socketPath,
                parsed: parsed,
                selections: savedGroupSelections
            )
            guard !stopping else { throw CancellationError() }

            routing = settings
            effectiveRuntimeSettings = launchSettings
            ruleSnapshot = Self.makeSubscriptionRuleSnapshot(
                subscriptionID: subscriptionID,
                parsed: parsed,
                customRules: customRules
            )
            applyPortFields(from: launchSettings, to: &lastSample)
            publish()
            startMonitors()
            Self.log.notice("mihomo subscription engine started sub=\(subscriptionID, privacy: .public) proxies=\(parsed.proxies.count) groups=\(parsed.proxyGroups.count) tun=\(settings.tunEnabled) mode=\(settings.mode, privacy: .public)")
        } catch {
            if !stopping {
                failure = error.localizedDescription
            }
            await cleanupSubprocessesAndFilesAsync()
            throw error
        }
    }

    func apply(_ settings: YGSettings, forceReload: Bool = false) async throws {
        guard !stopping else { throw YGTunnelError("连接已关闭。") }
        guard !changing,
              let previous = routing,
              let runtimeDir = workDirURL,
              let configURL = configFileURL,
              let socketPath = controlSocketPath else {
            throw YGTunnelError("正在切换设置或尚未建立连接，请稍后再试。")
        }

        if let parsed = activeSubscriptionParsed {
            try await applySubscriptionSettings(
                settings,
                parsed: parsed,
                previous: previous,
                runtimeDir: runtimeDir,
                configURL: configURL,
                socketPath: socketPath,
                forceReload: forceReload
            )
            return
        }

        guard let profile = currentProfile else {
            throw YGTunnelError("正在切换设置或尚未建立连接，请稍后再试。")
        }

        let tunnelConfig: TunnelConfiguration?
        let peer: PeerConfiguration?
        var server: String?
        var port: Int?
        if profile.hasWireGuardConfig {
            guard let activeTunnel = currentTunnelConfig,
                  let activePeer = activeTunnel.peers.first,
                  let activeServer = effectiveServer,
                  let activePort = effectivePort else {
                throw YGTunnelError("正在切换设置或尚未建立连接，请稍后再试。")
            }
            tunnelConfig = activeTunnel
            peer = activePeer
            server = activeServer
            port = activePort
        } else {
            tunnelConfig = nil
            peer = nil
            server = effectiveServer
            port = effectivePort
        }

        try validateSettings(settings)

        var previousComparable = previous
        previousComparable.systemProxyEnabled = settings.systemProxyEnabled
        if !forceReload && previousComparable == settings {
            routing = settings
            return
        }

        // Validate rules and helper readiness before interrupting a working session.
        let newRules = try YGRuleEngine.buildMihomoRules(settings: settings)
        let newPreview = YGRuleEngine.previewSnapshot(settings: settings)

        // Fast path: mode-only change uses PATCH /configs {"mode": ...} without dropping active connections.
        var previousModeAdjusted = previous
        previousModeAdjusted.systemProxyEnabled = settings.systemProxyEnabled
        previousModeAdjusted.mode = settings.mode
        if !forceReload && previousModeAdjusted == settings {
            changing = true
            defer {
                changing = false
                publish()
            }
            try await Self.patchMihomoMode(socketPath: socketPath, mode: settings.mode)
            if settings.mode == "all" {
                do {
                    try await Self.selectGlobalProxy(socketPath: socketPath, proxyName: "YG")
                } catch {
                    try? await Self.patchMihomoMode(socketPath: socketPath, mode: previous.mode)
                    throw error
                }
            }
            var updatedEffective = effectiveRuntimeSettings ?? settings
            updatedEffective.mode = settings.mode
            updatedEffective.systemProxyEnabled = settings.systemProxyEnabled
            if let syncedYAML = try? buildMihomoConfigYAML(
                tunnelConfig: tunnelConfig,
                peer: peer,
                server: server,
                port: port,
                settings: updatedEffective,
                rules: newRules,
                runtimeDir: runtimeDir
            ) {
                try? writeConfigFile(syncedYAML, to: configURL)
            }
            routing = settings
            effectiveRuntimeSettings = updatedEffective
            ruleSnapshot = newPreview
            scheduleExitRefresh()
            Self.log.notice("mihomo patched mode=\(settings.mode, privacy: .public)")
            return
        }

        if settings.tunEnabled && !previous.tunEnabled {
            guard await YGTunHelper.isHelperReachable() else {
                if YGTunHelper.isHelperInstalled {
                    throw YGTunHelperError.helperUnreachable("TUN 后台服务未运行，请在代理设置中重新安装后台服务。")
                }
                throw YGTunHelperError.helperNotInstalled
            }
            await reclaimStaleHelperMihomoIfNeeded()
            guard !stopping else { throw CancellationError() }
            let ownTunActive = self.isTunActive
            let foreignIface = await Task.detached(priority: .userInitiated) {
                Self.detectForeignTunConflict(tunEnabled: true, ownTunActive: ownTunActive)
            }.value
            guard !stopping else { throw CancellationError() }
            if let foreignIface {
                Self.log.error("refusing to enable TUN during settings apply due to foreign TUN route on \(foreignIface, privacy: .public)")
                throw YGTunnelError("检测到其他代理软件（如 Clash Party）已开启 TUN 虚拟网卡，请先关闭对方的 TUN 模式后再开启意构加速 TUN。")
            }
        }

        let oldPorts = Set(listeningPorts(for: effectiveRuntimeSettings ?? previous))
        let requestedPorts = listeningPorts(for: settings)
        let addedPorts = requestedPorts.filter { !oldPorts.contains($0) }
        var effectiveNewSettings = settings
        if let busyPort = addedPorts.first(where: ClashControl.isPortListening) {
            let occupant = await Task.detached(priority: .userInitiated) {
                ClashControl.portOccupant(for: busyPort)
            }.value
            throw YGPortBusyError(occupant: occupant)
        }
        if !addedPorts.isEmpty && addedPorts.contains(where: { !ClashControl.isPortAvailable($0) }) && !settings.tunEnabled && !runningUnderHelper {
            effectiveNewSettings = substituteTimeWaitPorts(in: settings, preserving: oldPorts)
            Self.log.notice("ports in cross-UID TIME_WAIT during apply; shifted to mixed=\(effectiveNewSettings.mixedPort ?? 0) http=\(effectiveNewSettings.httpPort ?? 0) socks=\(effectiveNewSettings.socksPort ?? 0)")
        }
        let newPorts = listeningPorts(for: effectiveNewSettings)

        var replacementRelayBridge: RelayBridgeHandle?
        if effectiveNewSettings.tunEnabled {
            let activeRelayHost = relayBridge?.mode == "ssh"
                ? (relayBridge?.remoteHost ?? profile.relay?.host)
                : profile.relay?.host
            if let rawRelayHost = activeRelayHost?.trimmingCharacters(in: .whitespacesAndNewlines),
               !rawRelayHost.isEmpty {
                let cleanRelayHost = Self.stripIPv6Brackets(rawRelayHost)
                if !Self.isValidIP(cleanRelayHost) {
                    if resolvedRelayExcludeCIDRs.isEmpty {
                        resolvedRelayExcludeCIDRs = await Self.resolveHostCIDRs(cleanRelayHost, timeout: 3.0)
                        guard !stopping else { throw CancellationError() }
                        if resolvedRelayExcludeCIDRs.isEmpty {
                            throw YGTunnelError("TUN 模式下无法解析 SSH 中继域名「\(cleanRelayHost)」，已阻止开启 TUN 以防路由自环，请检查网络或 DNS 后重试。")
                        }
                    }
                    if relayBridge?.mode == "ssh",
                       relayBridge?.pinnedIP == nil,
                       let pinnedIP = Self.selectPinnedIP(from: resolvedRelayExcludeCIDRs),
                       let nodeID = currentNodeID,
                       let activePeer = peer,
                       let relay = try resolveRelayConfig(nodeID: nodeID, peer: activePeer) {
                        var payload: [String: Any] = [
                            "mode": "ssh",
                            "host": pinnedIP,
                            "hostKeyAlias": cleanRelayHost,
                            "user": relay.user,
                            "identityFile": relay.identityFile,
                            "knownHostsFile": relay.knownHostsFile
                        ]
                        if let sshPort = relay.port {
                            payload["port"] = sshPort
                        }
                        let pinnedHandle = try await startRelayBridge(
                            payload: payload,
                            mode: "ssh",
                            remoteHost: relay.host,
                            pinnedIP: pinnedIP
                        )
                        replacementRelayBridge = pinnedHandle
                        server = pinnedHandle.localServer
                        port = pinnedHandle.localPort
                    }
                }
            }
        }

        let isHotReloadPath = settings.tunEnabled == previous.tunEnabled && (runningUnderHelper == settings.tunEnabled || runningUnderHelper)
        let previousProbePort = exitProbePort
        if !isHotReloadPath {
            var excluded = Set(newPorts + Array(oldPorts))
            if let previousProbePort {
                excluded.insert(previousProbePort)
            }
            exitProbePort = Self.allocateLoopbackPort(excluding: excluded) ?? previousProbePort
        }

        let previousYAML = (try? String(contentsOf: configURL, encoding: .utf8)) ?? ""
        let newYAML: String
        do {
            newYAML = try buildMihomoConfigYAML(
                tunnelConfig: tunnelConfig,
                peer: peer,
                server: server,
                port: port,
                settings: effectiveNewSettings,
                rules: newRules,
                runtimeDir: runtimeDir
            )
        } catch {
            exitProbePort = previousProbePort
            if let replacementRelayBridge {
                await Task.detached(priority: .utility) { replacementRelayBridge.stopSync() }.value
            }
            throw error
        }

        changing = true
        defer {
            changing = false
            publish()
        }

        if isHotReloadPath {
            // Hot reload in place via controller socket; fall back to clean restart if listener ports did not rebind.
            let portsChanged = Set(newPorts) != oldPorts || settings.proxyEnabled != previous.proxyEnabled
            let wasUsingHelper = runningUnderHelper
            var stoppedForRestart = false
            do {
                try writeConfigFile(newYAML, to: configURL)
                try await Self.reloadMihomoConfig(socketPath: socketPath, configPath: configURL.path)
                if portsChanged && !newPorts.allSatisfy({ ClashControl.isPortListening($0) }) {
                    Self.log.notice("hot reload did not rebind changed ports, performing seamless restart")
                    cancelMonitors()
                    baseRxBytes += currentProcessRxBytes
                    baseTxBytes += currentProcessTxBytes
                    currentProcessRxBytes = 0
                    currentProcessTxBytes = 0
                    let keepHelper = wasUsingHelper || settings.tunEnabled
                    stoppedForRestart = true
                    await stopMihomoInstance()
                    try await waitForPortsRelease(Array(oldPorts), timeout: 3.0)
                    try await launchMihomo(
                        settings: effectiveNewSettings,
                        useHelper: keepHelper,
                        workDir: runtimeDir,
                        configURL: configURL,
                        controlSocket: socketPath
                    )
                    startMonitors()
                } else if settings.mode == "all" {
                    try await Self.selectGlobalProxy(socketPath: socketPath, proxyName: "YG")
                }
                if effectiveNewSettings.tunEnabled {
                    await YGTunHelper.flushDNSCache()
                }
                if let replacementRelayBridge {
                    let oldBridge = relayBridge
                    relayBridge = replacementRelayBridge
                    effectiveServer = replacementRelayBridge.localServer
                    effectivePort = replacementRelayBridge.localPort
                    if let oldBridge {
                        await Task.detached(priority: .utility) { oldBridge.stopSync() }.value
                    }
                }
                routing = settings
                effectiveRuntimeSettings = effectiveNewSettings
                ruleSnapshot = newPreview
                applyPortFields(from: effectiveNewSettings, to: &lastSample)
                scheduleExitRefresh()
                Self.log.notice("mihomo hot-reloaded mode=\(settings.mode, privacy: .public)")
            } catch {
                if let replacementRelayBridge {
                    await Task.detached(priority: .utility) { replacementRelayBridge.stopSync() }.value
                }
                guard !stopping else { throw error }
                let original = error
                Self.log.error("hot reload failed, rolling back: \(original.localizedDescription, privacy: .public)")
                do {
                    if !previousYAML.isEmpty {
                        try writeConfigFile(previousYAML, to: configURL)
                        if stoppedForRestart {
                            try await launchMihomo(
                                settings: effectiveRuntimeSettings ?? previous,
                                useHelper: wasUsingHelper || previous.tunEnabled,
                                workDir: runtimeDir,
                                configURL: configURL,
                                controlSocket: socketPath
                            )
                            routing = previous
                            startMonitors()
                        } else {
                            try await Self.reloadMihomoConfig(socketPath: socketPath, configPath: configURL.path)
                            if previous.mode == "all" {
                                try await Self.selectGlobalProxy(socketPath: socketPath, proxyName: "YG")
                            }
                        }
                    } else if stoppedForRestart {
                        throw original
                    }
                } catch {
                    failure = "无法恢复原代理配置：\(error.localizedDescription)"
                    stop(.settingsRollback)
                }
                throw original
            }
            return
        }

        // Switching between user-space mihomo and privileged helper TUN mode.
        cancelMonitors()
        baseRxBytes += currentProcessRxBytes
        baseTxBytes += currentProcessTxBytes
        currentProcessRxBytes = 0
        currentProcessTxBytes = 0

        await stopMihomoInstance()

        do {
            try await waitForPortsRelease(Array(oldPorts), timeout: 3.0)
            try writeConfigFile(newYAML, to: configURL)
            try await launchMihomo(
                settings: effectiveNewSettings,
                useHelper: settings.tunEnabled,
                workDir: runtimeDir,
                configURL: configURL,
                controlSocket: socketPath
            )
            if effectiveNewSettings.tunEnabled {
                await YGTunHelper.flushDNSCache()
            }
            if let replacementRelayBridge {
                let oldBridge = relayBridge
                relayBridge = replacementRelayBridge
                effectiveServer = replacementRelayBridge.localServer
                effectivePort = replacementRelayBridge.localPort
                if let oldBridge {
                    await Task.detached(priority: .utility) { oldBridge.stopSync() }.value
                }
            }
            routing = settings
            effectiveRuntimeSettings = effectiveNewSettings
            ruleSnapshot = newPreview
            applyPortFields(from: effectiveNewSettings, to: &lastSample)
            startMonitors()
            Self.log.notice("mihomo switched runtime mode tun=\(settings.tunEnabled)")
        } catch {
            exitProbePort = previousProbePort
            if let replacementRelayBridge {
                await Task.detached(priority: .utility) { replacementRelayBridge.stopSync() }.value
            }
            guard !stopping else { throw error }
            let original = error
            Self.log.error("runtime switch failed, attempting rollback: \(original.localizedDescription, privacy: .public)")
            do {
                if !previousYAML.isEmpty {
                    try writeConfigFile(previousYAML, to: configURL)
                    try await launchMihomo(
                        settings: effectiveRuntimeSettings ?? previous,
                        useHelper: previous.tunEnabled,
                        workDir: runtimeDir,
                        configURL: configURL,
                        controlSocket: socketPath
                    )
                    routing = previous
                    startMonitors()
                } else {
                    throw original
                }
            } catch {
                failure = "切换 TUN 模式失败且无法恢复原连接：\(error.localizedDescription)"
                stop(.settingsRollback)
            }
            throw original
        }
    }

    private func applySubscriptionSettings(
        _ settings: YGSettings,
        parsed: YGYAMLSubscriptionParseResult,
        previous: YGSettings,
        runtimeDir: URL,
        configURL: URL,
        socketPath: String,
        forceReload: Bool = false
    ) async throws {
        configSyncTask?.cancel()
        configSyncTask = nil
        try validateSettings(settings)

        var previousComparable = previous
        previousComparable.systemProxyEnabled = settings.systemProxyEnabled
        if !forceReload && previousComparable == settings {
            routing = settings
            return
        }

        let primaryGroup = parsed.primaryGroupName
        let customRules = try Self.formatCustomRulesForSubscription(settings.rules, proxyAction: primaryGroup)
        let subID = activeSubscriptionID ?? "subscription"

        // Fast path: mode-only change uses PATCH /configs {"mode": ...} without dropping connections or resetting group choices.
        var previousModeAdjusted = previous
        previousModeAdjusted.systemProxyEnabled = settings.systemProxyEnabled
        previousModeAdjusted.mode = settings.mode
        if !forceReload && previousModeAdjusted == settings {
            changing = true
            defer {
                changing = false
                publish()
            }
            try await Self.patchMihomoMode(socketPath: socketPath, mode: settings.mode)
            if settings.mode == "all" && primaryGroup != "GLOBAL" {
                do {
                    try await Self.selectGlobalProxy(socketPath: socketPath, proxyName: primaryGroup)
                } catch {
                    try? await Self.patchMihomoMode(socketPath: socketPath, mode: previous.mode)
                    throw error
                }
            }
            var updatedEffective = effectiveRuntimeSettings ?? settings
            updatedEffective.mode = settings.mode
            updatedEffective.systemProxyEnabled = settings.systemProxyEnabled
            let providerSubdir = resolveSubscriptionProviderSubdir(
                for: subID,
                in: runtimeDir,
                useHelper: runningUnderHelper || updatedEffective.tunEnabled
            )
            if let syncedYAML = try? buildSubscriptionConfigYAML(
                subscriptionID: subID,
                parsed: parsed,
                settings: updatedEffective,
                customRules: customRules,
                runtimeDir: runtimeDir,
                providerSubdir: providerSubdir
            ) {
                try? writeConfigFile(syncedYAML, to: configURL)
            }
            routing = settings
            effectiveRuntimeSettings = updatedEffective
            scheduleExitRefresh()
            Self.log.notice("mihomo subscription patched mode=\(settings.mode, privacy: .public)")
            return
        }

        if settings.tunEnabled && !previous.tunEnabled {
            guard await YGTunHelper.isHelperReachable() else {
                if YGTunHelper.isHelperInstalled {
                    throw YGTunHelperError.helperUnreachable("TUN 后台服务未运行，请在代理设置中重新安装后台服务。")
                }
                throw YGTunHelperError.helperNotInstalled
            }
            await reclaimStaleHelperMihomoIfNeeded()
            guard !stopping else { throw CancellationError() }
            let ownTunActive = self.isTunActive
            let foreignIface = await Task.detached(priority: .userInitiated) {
                Self.detectForeignTunConflict(tunEnabled: true, ownTunActive: ownTunActive)
            }.value
            guard !stopping else { throw CancellationError() }
            if let foreignIface {
                Self.log.error("refusing to enable TUN during settings apply due to foreign TUN route on \(foreignIface, privacy: .public)")
                throw YGTunnelError("检测到其他代理软件（如 Clash Party）已开启 TUN 虚拟网卡，请先关闭对方的 TUN 模式后再开启意构加速 TUN。")
            }
        }

        let oldPorts = Set(listeningPorts(for: effectiveRuntimeSettings ?? previous))
        let requestedPorts = listeningPorts(for: settings)
        let addedPorts = requestedPorts.filter { !oldPorts.contains($0) }
        var effectiveNewSettings = settings
        if let busyPort = addedPorts.first(where: ClashControl.isPortListening) {
            let occupant = await Task.detached(priority: .userInitiated) {
                ClashControl.portOccupant(for: busyPort)
            }.value
            throw YGPortBusyError(occupant: occupant)
        }
        if !addedPorts.isEmpty && addedPorts.contains(where: { !ClashControl.isPortAvailable($0) }) && !settings.tunEnabled && !runningUnderHelper {
            effectiveNewSettings = substituteTimeWaitPorts(in: settings, preserving: oldPorts)
            Self.log.notice("ports in cross-UID TIME_WAIT during subscription apply; shifted to mixed=\(effectiveNewSettings.mixedPort ?? 0) http=\(effectiveNewSettings.httpPort ?? 0) socks=\(effectiveNewSettings.socksPort ?? 0)")
        }
        let newPorts = listeningPorts(for: effectiveNewSettings)

        let isHotReloadPath = settings.tunEnabled == previous.tunEnabled && (runningUnderHelper == settings.tunEnabled || runningUnderHelper)
        let previousProbePort = exitProbePort
        if !isHotReloadPath {
            var excluded = Set(newPorts + Array(oldPorts))
            if let previousProbePort {
                excluded.insert(previousProbePort)
            }
            exitProbePort = Self.allocateLoopbackPort(excluding: excluded) ?? previousProbePort
        }

        let previousYAML = (try? String(contentsOf: configURL, encoding: .utf8)) ?? ""
        let targetUseHelper = (settings.tunEnabled == previous.tunEnabled)
            ? (runningUnderHelper || settings.tunEnabled)
            : settings.tunEnabled
        let providerSubdir = resolveSubscriptionProviderSubdir(
            for: subID,
            in: runtimeDir,
            useHelper: targetUseHelper
        )
        let newYAML: String
        do {
            newYAML = try buildSubscriptionConfigYAML(
                subscriptionID: subID,
                parsed: parsed,
                settings: effectiveNewSettings,
                customRules: customRules,
                runtimeDir: runtimeDir,
                providerSubdir: providerSubdir
            )
        } catch {
            exitProbePort = previousProbePort
            throw error
        }
        let savedSelections = activeSubscriptionGroupSelections

        changing = true
        defer {
            changing = false
            publish()
        }

        if isHotReloadPath {
            let portsChanged = Set(newPorts) != oldPorts || settings.proxyEnabled != previous.proxyEnabled
            let wasUsingHelper = runningUnderHelper
            var stoppedForRestart = false
            do {
                try writeConfigFile(newYAML, to: configURL)
                try await Self.reloadMihomoConfig(socketPath: socketPath, configPath: configURL.path)
                if portsChanged && !newPorts.allSatisfy({ ClashControl.isPortListening($0) }) {
                    Self.log.notice("subscription hot reload did not rebind changed ports, performing seamless restart")
                    cancelMonitors()
                    baseRxBytes += currentProcessRxBytes
                    baseTxBytes += currentProcessTxBytes
                    currentProcessRxBytes = 0
                    currentProcessTxBytes = 0
                    let keepHelper = wasUsingHelper || settings.tunEnabled
                    stoppedForRestart = true
                    await stopMihomoInstance()
                    try await waitForPortsRelease(Array(oldPorts), timeout: 3.0)
                    try await launchMihomo(
                        settings: effectiveNewSettings,
                        useHelper: keepHelper,
                        workDir: runtimeDir,
                        configURL: configURL,
                        controlSocket: socketPath
                    )
                    await Self.replaySavedGroupSelections(
                        socketPath: socketPath,
                        parsed: parsed,
                        selections: savedSelections
                    )
                    startMonitors()
                } else {
                    if settings.mode == "all" && primaryGroup != "GLOBAL" {
                        try await Self.selectGlobalProxy(socketPath: socketPath, proxyName: primaryGroup)
                    }
                    await Self.replaySavedGroupSelections(
                        socketPath: socketPath,
                        parsed: parsed,
                        selections: savedSelections
                    )
                }
                if effectiveNewSettings.tunEnabled {
                    await YGTunHelper.flushDNSCache()
                }
                routing = settings
                effectiveRuntimeSettings = effectiveNewSettings
                ruleSnapshot = Self.makeSubscriptionRuleSnapshot(
                    subscriptionID: subID,
                    parsed: parsed,
                    customRules: customRules
                )
                applyPortFields(from: effectiveNewSettings, to: &lastSample)
                scheduleExitRefresh()
                Self.log.notice("mihomo subscription hot-reloaded mode=\(settings.mode, privacy: .public)")
            } catch {
                guard !stopping else { throw error }
                let original = error
                Self.log.error("subscription hot reload failed, rolling back: \(original.localizedDescription, privacy: .public)")
                do {
                    if !previousYAML.isEmpty {
                        try writeConfigFile(previousYAML, to: configURL)
                        if stoppedForRestart {
                            try await launchMihomo(
                                settings: effectiveRuntimeSettings ?? previous,
                                useHelper: wasUsingHelper || previous.tunEnabled,
                                workDir: runtimeDir,
                                configURL: configURL,
                                controlSocket: socketPath
                            )
                            await Self.replaySavedGroupSelections(
                                socketPath: socketPath,
                                parsed: parsed,
                                selections: savedSelections
                            )
                            routing = previous
                            startMonitors()
                        } else {
                            try await Self.reloadMihomoConfig(socketPath: socketPath, configPath: configURL.path)
                            if previous.mode == "all" && primaryGroup != "GLOBAL" {
                                try await Self.selectGlobalProxy(socketPath: socketPath, proxyName: primaryGroup)
                            }
                            await Self.replaySavedGroupSelections(
                                socketPath: socketPath,
                                parsed: parsed,
                                selections: savedSelections
                            )
                        }
                    } else if stoppedForRestart {
                        throw original
                    }
                } catch {
                    failure = "无法恢复原代理配置：\(error.localizedDescription)"
                    stop(.settingsRollback)
                }
                throw original
            }
            return
        }

        // Switching between user-space mihomo and privileged helper TUN mode in subscription mode.
        cancelMonitors()
        baseRxBytes += currentProcessRxBytes
        baseTxBytes += currentProcessTxBytes
        currentProcessRxBytes = 0
        currentProcessTxBytes = 0

        await stopMihomoInstance()

        do {
            try await waitForPortsRelease(Array(oldPorts), timeout: 3.0)
            if !settings.tunEnabled {
                Self.removeUnwritableCacheDBIfNeeded(in: runtimeDir)
            }
            try writeConfigFile(newYAML, to: configURL)
            try await launchMihomo(
                settings: effectiveNewSettings,
                useHelper: settings.tunEnabled,
                workDir: runtimeDir,
                configURL: configURL,
                controlSocket: socketPath
            )
            if effectiveNewSettings.tunEnabled {
                await YGTunHelper.flushDNSCache()
            }
            await Self.replaySavedGroupSelections(
                socketPath: socketPath,
                parsed: parsed,
                selections: savedSelections
            )
            routing = settings
            effectiveRuntimeSettings = effectiveNewSettings
            ruleSnapshot = Self.makeSubscriptionRuleSnapshot(
                subscriptionID: subID,
                parsed: parsed,
                customRules: customRules
            )
            applyPortFields(from: effectiveNewSettings, to: &lastSample)
            startMonitors()
            Self.log.notice("mihomo subscription switched runtime mode tun=\(settings.tunEnabled)")
        } catch {
            exitProbePort = previousProbePort
            guard !stopping else { throw error }
            let original = error
            Self.log.error("subscription runtime switch failed, attempting rollback: \(original.localizedDescription, privacy: .public)")
            do {
                if !previousYAML.isEmpty {
                    try writeConfigFile(previousYAML, to: configURL)
                    try await launchMihomo(
                        settings: effectiveRuntimeSettings ?? previous,
                        useHelper: previous.tunEnabled,
                        workDir: runtimeDir,
                        configURL: configURL,
                        controlSocket: socketPath
                    )
                    await Self.replaySavedGroupSelections(
                        socketPath: socketPath,
                        parsed: parsed,
                        selections: savedSelections
                    )
                    routing = previous
                    startMonitors()
                } else {
                    throw original
                }
            } catch {
                failure = "切换 TUN 模式失败且无法恢复原连接：\(error.localizedDescription)"
                stop(.settingsRollback)
            }
            throw original
        }
    }

    // MARK: - Live Proxy Group Control API

    /// Queries Mihomo `GET /proxies` and returns all live proxy groups with their active selection and member delays.
    /// Preserves the last known snapshot when a transient controller read fails while connected.
    func fetchLiveProxyGroups() async -> [String: YGLiveProxyGroupState] {
        guard !stopping, let socketPath = controlSocketPath,
              (mihomoProcess?.isRunning == true || runningUnderHelper) else {
            return [:]
        }
        if let fetched = await Self.fetchLiveProxyGroups(socketPath: socketPath) {
            lastLiveProxyGroups = fetched
            return fetched
        }
        Self.log.warning("GET /proxies failed; preserving previous live proxy groups snapshot")
        return lastLiveProxyGroups
    }

    /// Hot-switches a `select` proxy group via `PUT /proxies/{group}`.
    /// Returns the live groups fetched right after the switch so callers can skip a second `GET /proxies`.
    @discardableResult
    func selectProxy(group: String, proxy: String) async throws -> [String: YGLiveProxyGroupState]? {
        guard !stopping, let socketPath = controlSocketPath,
              (mihomoProcess?.isRunning == true || runningUnderHelper) else {
            throw YGTunnelError("请先连接节点。")
        }
        selectGeneration &+= 1
        let gen = selectGeneration
        try await Self.putProxySelection(socketPath: socketPath, group: group, proxy: proxy)
        guard gen == selectGeneration, !stopping else { return nil }
        activeSubscriptionGroupSelections[group] = proxy
        scheduleLiveSubscriptionConfigSync()
        // Immediately close only stale connections routed through this group so browser sessions
        // never send mixed-IP concurrent requests while unrelated long-lived sessions stay alive.
        // The live group snapshot is fetched concurrently with the close sweep.
        async let closeWarning = Self.closeConnections(socketPath: socketPath, matchingGroup: group)
        async let fetchedGroups = Self.fetchLiveProxyGroups(socketPath: socketPath)
        if let warning = await closeWarning {
            Self.log.warning("\(warning, privacy: .public)")
        }
        let fetched = await fetchedGroups
        guard gen == selectGeneration, !stopping else { return nil }
        if let fetched {
            lastLiveProxyGroups = fetched
        }
        let liveGroups = fetched ?? lastLiveProxyGroups

        var affectsPrimaryExit = (group == primaryProbeProxyName)
        if !affectsPrimaryExit {
            var groupNowMap: [String: String] = [:]
            if let parsed = activeSubscriptionParsed {
                for parsedGroup in parsed.proxyGroups {
                    if let first = parsedGroup.proxies.first, !first.isEmpty {
                        groupNowMap[parsedGroup.name] = first
                    }
                }
            }
            for (g, sel) in activeSubscriptionGroupSelections where !sel.isEmpty {
                groupNowMap[g] = sel
            }
            for (g, state) in liveGroups {
                if let now = state.now, !now.isEmpty {
                    groupNowMap[g] = now
                }
            }
            affectsPrimaryExit = Self.isGroupInPrimaryChain(
                targetGroup: group,
                primaryGroup: primaryProbeProxyName,
                groupNowMap: groupNowMap
            ) || (routing?.mode == "all" && Self.isGroupInPrimaryChain(
                targetGroup: group,
                primaryGroup: "GLOBAL",
                groupNowMap: groupNowMap
            ))
        }

        if affectsPrimaryExit {
            scheduleExitRefresh()
            manualProbeTask?.cancel()
            manualProbeTask = Task { [weak self] in
                guard let self else { return }
                _ = await self.performLatencyProbe(socketPath: socketPath)
            }
        }
        return fetched ?? (lastLiveProxyGroups.isEmpty ? nil : lastLiveProxyGroups)
    }

    /// Replays saved `select` group selections to the live controller (e.g. after async `proxy-providers` load).
    func replaySavedSelections(_ selections: [String: String]) async {
        guard !stopping,
              let socketPath = controlSocketPath,
              let parsed = activeSubscriptionParsed,
              (mihomoProcess?.isRunning == true || runningUnderHelper) else {
            return
        }
        var appliedAny = false
        for (group, proxy) in selections where !group.isEmpty && !proxy.isEmpty {
            activeSubscriptionGroupSelections[group] = proxy
            appliedAny = true
        }
        let replayedGroups = await Self.replaySavedGroupSelections(
            socketPath: socketPath,
            parsed: parsed,
            selections: selections
        )
        if !replayedGroups.isEmpty {
            if let closeWarning = await Self.closeConnections(socketPath: socketPath, matchingGroups: replayedGroups) {
                Self.log.warning("\(closeWarning, privacy: .public)")
            }
        }
        if appliedAny {
            scheduleLiveSubscriptionConfigSync()
        }
    }

    /// Measures a single proxy delay via `GET /proxies/{name}/delay`.
    /// Returns `nil` for built-in virtual actions (`DIRECT`/`REJECT`/etc.) or when disconnected.
    func measureProxyDelay(name: String, timeoutMS: Int = 5000) async -> YGProxyDelay? {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !Self.isVirtualActionName(trimmed) else {
            return nil
        }
        guard !stopping, let socketPath = controlSocketPath,
              (mihomoProcess?.isRunning == true || runningUnderHelper) else {
            return nil
        }
        return await Self.measureSingleProxyDelay(socketPath: socketPath, name: trimmed, timeoutMS: timeoutMS)
    }

    /// Measures delays for candidate proxies in a group.
    /// Prefers Mihomo's native `GET /group/{group}/delay`, falling back to bounded-concurrency per-proxy probes.
    /// Built-in actions and names in `skipTimeoutNames` (plus known sub-group names) are never recorded as `.timeout`.
    func measureGroupDelays(
        group: String,
        candidates: [String],
        skipTimeoutNames: Set<String> = [],
        timeoutMS: Int = 5000
    ) async -> [String: YGProxyDelay] {
        guard !stopping, let socketPath = controlSocketPath,
              (mihomoProcess?.isRunning == true || runningUnderHelper) else {
            return [:]
        }
        let effectiveSkipNames = skipTimeoutNames.union(activeSubscriptionParsed?.proxyGroupNames ?? [])
        return await Self.measureGroupDelays(
            socketPath: socketPath,
            group: group,
            candidates: candidates,
            skipTimeoutNames: effectiveSkipNames,
            timeoutMS: timeoutMS
        )
    }

    func probe() throws {
        guard !stopping, let socketPath = controlSocketPath,
              (mihomoProcess?.isRunning == true || runningUnderHelper) else {
            throw YGTunnelError("请先连接节点。")
        }
        manualProbeTask?.cancel()
        manualProbeTask = Task { [weak self] in
            guard let self else { return }
            await self.performLatencyProbe(socketPath: socketPath)
            await self.performExitIPProbe()
        }
    }

    /// Re-probes after system sleep/wake and hot-reloads mihomo if network interfaces changed and the tunnel stalled.
    func handleSystemWake() {
        guard !stopping, !changing, wakeTask == nil, let socketPath = controlSocketPath,
              (mihomoProcess?.isRunning == true || runningUnderHelper) else { return }
        manualProbeTask?.cancel()
        wakeTask = Task { [weak self] in
            defer { self?.wakeTask = nil }
            guard let self, !Task.isCancelled, !self.stopping else { return }

            // Actively drop half-open sockets and bounce relay bridge before probing so wake recovery
            // completes within a few seconds instead of hanging on dead TCP/UDP bindings.
            await Self.closeAllConnections(socketPath: socketPath)
            self.relayBridge?.requestRedial()
            try? await Task.sleep(for: .milliseconds(250))
            guard !Task.isCancelled, !self.stopping, !self.changing else { return }

            if await self.performLatencyProbe(socketPath: socketPath, timeoutMS: 2500, singleURL: true) {
                guard !Task.isCancelled, !self.stopping, !self.changing else { return }
                await self.performExitIPProbe()
                return
            }

            guard !Task.isCancelled, !self.stopping, !self.changing,
                  let configURL = self.configFileURL else { return }
            await self.performWakeReload(socketPath: socketPath, configURL: configURL)

            guard !Task.isCancelled, !self.stopping, !self.changing else { return }
            _ = await self.performLatencyProbe(socketPath: socketPath, timeoutMS: 3000, singleURL: true)
            guard !Task.isCancelled, !self.stopping, !self.changing else { return }
            await self.performExitIPProbe()
        }
    }

    private func performWakeReload(socketPath: String, configURL: URL) async {
        guard !Task.isCancelled, !stopping, !changing else { return }
        changing = true
        defer {
            changing = false
            publish()
        }

        Self.log.notice("post-wake tunnel stalled; forcing mihomo reload to refresh sockets")
        if activeSubscriptionParsed != nil {
            syncLiveSubscriptionConfigFile()
        } else if routing?.tunEnabled == true,
                  let runtimeDir = workDirURL,
                  let runtimeSettings = effectiveRuntimeSettings ?? routing {
            let activeRelayHost = relayBridge?.mode == "ssh"
                ? (relayBridge?.remoteHost ?? currentProfile?.relay?.host)
                : currentProfile?.relay?.host
            if let rawRelayHost = activeRelayHost?.trimmingCharacters(in: .whitespacesAndNewlines),
               !rawRelayHost.isEmpty {
                let cleanRelayHost = Self.stripIPv6Brackets(rawRelayHost)
                if !Self.isValidIP(cleanRelayHost) {
                    let freshCIDRs = await Self.resolveHostCIDRs(cleanRelayHost, timeout: 3.0)
                    guard !Task.isCancelled, !stopping else { return }
                    var mergedCIDRs: [String] = []
                    var seen = Set<String>()
                    if let pinnedIP = relayBridge?.pinnedIP, let pinnedCIDR = Self.cidrString(forIP: pinnedIP), seen.insert(pinnedCIDR).inserted {
                        mergedCIDRs.append(pinnedCIDR)
                    }
                    for cidr in freshCIDRs where seen.insert(cidr).inserted {
                        mergedCIDRs.append(cidr)
                    }
                    if !mergedCIDRs.isEmpty {
                        resolvedRelayExcludeCIDRs = mergedCIDRs
                        let peer = currentTunnelConfig?.peers.first
                        if let rules = try? YGRuleEngine.buildMihomoRules(settings: runtimeSettings),
                           let refreshedYAML = try? buildMihomoConfigYAML(
                               tunnelConfig: currentTunnelConfig,
                               peer: peer,
                               server: effectiveServer,
                               port: effectivePort,
                               settings: runtimeSettings,
                               rules: rules,
                               runtimeDir: runtimeDir
                           ) {
                            try? writeConfigFile(refreshedYAML, to: configURL)
                        }
                    }
                }
            }
        }

        do {
            try await Self.reloadMihomoConfig(socketPath: socketPath, configPath: configURL.path)
            guard !Task.isCancelled, !stopping else { return }
            if routing?.tunEnabled == true {
                await YGTunHelper.flushDNSCache()
            }
            let targetGroup = primaryProbeProxyName
            if routing?.mode == "all" && targetGroup != "GLOBAL" {
                try await Self.selectGlobalProxy(socketPath: socketPath, proxyName: targetGroup)
            }
        } catch {
            Self.log.error("post-wake mihomo reload failed: \(error.localizedDescription, privacy: .public)")
        }

        guard !Task.isCancelled, !stopping else { return }
        if let parsed = activeSubscriptionParsed {
            await Self.replaySavedGroupSelections(
                socketPath: socketPath,
                parsed: parsed,
                selections: activeSubscriptionGroupSelections
            )
        }
    }

    func failStart(_ error: Error) {
        guard !stopping else { return }
        Self.log.error("start failed: \(error.localizedDescription, privacy: .public)")
        failure = error.localizedDescription
        stop(.startupFailure)
    }

    func stop(_ reason: YGStopReason) {
        if stopping { return }
        Self.log.notice("stop requested reason=\(reason.rawValue, privacy: .public) tun=\(self.runningUnderHelper)")
        stopping = true
        lastLiveProxyGroups = [:]
        cancelMonitors()

        if reason == .appQuit {
            let shouldFlushDNS = !runningUnderHelper && mihomoProcess != nil
            cleanupSubprocessesAndFiles(syncHelperStop: true)
            if shouldFlushDNS {
                Self.flushSystemDNSCacheAsync()
            }
            finishStop()
            return
        }

        let helperWasRunning = runningUnderHelper
        runningUnderHelper = false
        let process = mihomoProcess
        mihomoProcess = nil
        let shouldFlushDNS = !helperWasRunning && process != nil
        let bridge = relayBridge
        relayBridge = nil
        let configToRemove = configFileURL
        let socketToRemove = controlSocketPath

        Task { [weak self] in
            if helperWasRunning {
                try? await YGTunHelper.stopMihomo()
            }
            await Task.detached(priority: .userInitiated) {
                Self.terminateProcessGracefully(process)
                if shouldFlushDNS {
                    Self.flushSystemDNSCacheAsync()
                }
                bridge?.stopSync()
                Self.removeRuntimeArtifacts(configURL: configToRemove, socketPath: socketToRemove)
            }.value
            self?.finishStop()
        }
    }

    // MARK: - Runtime & Process Management

    private func defaultRuntimeDirectoryURL() -> URL {
        let fm = FileManager.default
        let appSupport = fm.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? fm.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support", isDirectory: true)
        return appSupport
            .appendingPathComponent("YG VPN", isDirectory: true)
            .appendingPathComponent("Runtime", isDirectory: true)
    }

    private func reclaimStaleHelperMihomoIfNeeded() async {
        guard !runningUnderHelper,
              (YGTunHelper.isHelperInstalled || FileManager.default.fileExists(atPath: YGTunHelper.socketPath)) else {
            return
        }
        if await YGTunHelper.helperStatus() {
            Self.log.notice("reclaiming stale helper-managed yg-mihomo before launch")
            try? await YGTunHelper.stopMihomo()
            try? await Task.sleep(for: .milliseconds(100))
        }
    }

    private func reclaimOrphanedYGMihomo() async {
        await reclaimStaleHelperMihomoIfNeeded()
        guard !stopping else { return }
        let runtimePath = defaultRuntimeDirectoryURL().path
        let currentPID = mihomoProcess?.processIdentifier
        let uid = getuid()
        let terminated = await Task.detached(priority: .utility) { () -> [pid_t] in
            func run(_ exe: String, _ args: [String]) -> String {
                let p = Process()
                let pipe = Pipe()
                p.executableURL = URL(fileURLWithPath: exe)
                p.arguments = args
                p.standardInput = FileHandle.nullDevice
                p.standardOutput = pipe
                p.standardError = FileHandle.nullDevice
                guard (try? p.run()) != nil else { return "" }
                let data = (try? pipe.fileHandleForReading.readToEnd()) ?? Data()
                p.waitUntilExit()
                return String(data: data, encoding: .utf8) ?? ""
            }
            let pidsOutput = run("/usr/bin/pgrep", ["-u", "\(uid)", "-x", "yg-mihomo"])
            var killed: [pid_t] = []
            for line in pidsOutput.split(whereSeparator: \.isNewline) {
                guard let pid = pid_t(line.trimmingCharacters(in: .whitespaces)),
                      pid > 1, pid != currentPID else { continue }
                let args = run("/bin/ps", ["-ww", "-p", "\(pid)", "-o", "args="])
                guard args.contains("yg-mihomo"), args.contains(runtimePath) else { continue }
                if Darwin.kill(pid, SIGTERM) == 0 {
                    killed.append(pid)
                }
            }
            guard !killed.isEmpty else { return [] }
            let deadline = ProcessInfo.processInfo.systemUptime + 1.5
            while ProcessInfo.processInfo.systemUptime < deadline {
                if killed.allSatisfy({ Darwin.kill($0, 0) != 0 && errno == ESRCH }) {
                    break
                }
                try? await Task.sleep(nanoseconds: 50_000_000)
            }
            return killed
        }.value
        if !terminated.isEmpty {
            Self.log.notice("reclaimed orphaned yg-mihomo pids=\(terminated.description, privacy: .public)")
        }
    }

    private nonisolated static let selectedCacheOwnerFileName = ".selected-cache-owner"

    nonisolated static func makeSelectedCacheOwnerToken(
        subscriptionID: String,
        primaryGroup: String,
        savedSelections: [String: String]
    ) -> String {
        let sortedPairs = savedSelections
            .filter { !$0.key.isEmpty && !$0.value.isEmpty }
            .sorted { $0.key < $1.key }
            .map { "\($0.key)=\($0.value)" }
            .joined(separator: "\n")
        let material = "\(subscriptionID)\n\(primaryGroup)\n\(sortedPairs)"
        let digest = SHA256.hash(data: Data(material.utf8))
        return digest.map { String(format: "%02x", $0) }.joined()
    }

    private nonisolated static func writeSelectedCacheOwner(_ token: String?, in runtimeDir: URL) {
        let fm = FileManager.default
        let ownerURL = runtimeDir.appendingPathComponent(selectedCacheOwnerFileName, isDirectory: false)
        guard let token else {
            try? fm.removeItem(at: ownerURL)
            return
        }
        try? Data(token.utf8).write(to: ownerURL, options: [.atomic])
        _ = Darwin.chmod(ownerURL.path, mode_t(0o600))
    }

    private nonisolated static func removeUnwritableCacheDBIfNeeded(in runtimeDir: URL) {
        let fm = FileManager.default
        let cacheDBURL = runtimeDir.appendingPathComponent("cache.db", isDirectory: false)
        if fm.fileExists(atPath: cacheDBURL.path) && !fm.isWritableFile(atPath: cacheDBURL.path) {
            try? fm.removeItem(at: cacheDBURL)
        }
    }

    private func prepareRuntimeDirectory(
        useHelper: Bool = false,
        selectedCacheOwner: String? = nil
    ) throws -> URL {
        let fm = FileManager.default
        let runtimeDir = defaultRuntimeDirectoryURL()

        if !fm.fileExists(atPath: runtimeDir.path) {
            try fm.createDirectory(at: runtimeDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        }
        _ = Darwin.chmod(runtimeDir.path, mode_t(0o700))

        // Remove stale runtime config or sockets left behind by an unclean crash/power loss.
        if let items = try? fm.contentsOfDirectory(at: runtimeDir, includingPropertiesForKeys: nil) {
            for item in items {
                let name = item.lastPathComponent
                if name == "config.yaml" || name.hasPrefix(".config-") || name.hasPrefix("ctl-") || name == "c.sock" {
                    try? fm.removeItem(at: item)
                }
            }
        }

        // Keep Mihomo's `cache.db` across restarts only when launching the exact same subscription
        // with unchanged saved selections; clear stale or root-owned unwritable `cache.db` so
        // cold starts always honor the freshly ordered YAML from millisecond 0.
        let cacheDBURL = runtimeDir.appendingPathComponent("cache.db", isDirectory: false)
        let ownerURL = runtimeDir.appendingPathComponent(Self.selectedCacheOwnerFileName, isDirectory: false)
        if let selectedCacheOwner {
            let existingOwner = (try? String(contentsOf: ownerURL, encoding: .utf8))?
                .trimmingCharacters(in: .whitespacesAndNewlines)
            if existingOwner != selectedCacheOwner {
                try? fm.removeItem(at: cacheDBURL)
            } else if !useHelper {
                Self.removeUnwritableCacheDBIfNeeded(in: runtimeDir)
            }
            Self.writeSelectedCacheOwner(selectedCacheOwner, in: runtimeDir)
        } else {
            Self.writeSelectedCacheOwner(nil, in: runtimeDir)
            if !useHelper {
                Self.removeUnwritableCacheDBIfNeeded(in: runtimeDir)
            }
        }

        syncBundledGeoData(to: runtimeDir)
        return runtimeDir
    }

    private func hasCustomGeoDataFiles() -> Bool {
        let fm = FileManager.default
        let dir = YGRuleEngine.customGeoDataDirectoryURL
        return YGRuleEngine.geoDataFileNames.contains { fm.fileExists(atPath: dir.appendingPathComponent($0).path) }
    }

    private func syncBundledGeoData(to runtimeDir: URL, preferCustom: Bool = true) {
        let fm = FileManager.default
        let customGeoDir = YGRuleEngine.customGeoDataDirectoryURL
        let bundleGeoDir = Bundle.main.resourceURL?.appendingPathComponent("GeoData", isDirectory: true)
        let candidateNames = ["geosite.dat", "country.mmdb", "geoip.metadb", "geoip.dat"]
        for fileName in candidateNames {
            let customSource = customGeoDir.appendingPathComponent(fileName)
            let bundleSource = bundleGeoDir?.appendingPathComponent(fileName)
            let source: URL
            if preferCustom && fm.fileExists(atPath: customSource.path) {
                source = customSource
            } else if let bundleSource, fm.fileExists(atPath: bundleSource.path) {
                source = bundleSource
            } else {
                continue
            }
            let destination = runtimeDir.appendingPathComponent(fileName)
            if filesMatchSizeAndMTime(source, destination) {
                continue
            }
            let temp = runtimeDir.appendingPathComponent(".\(fileName).\(UUID().uuidString).tmp")
            do {
                try fm.copyItem(at: source, to: temp)
                _ = Darwin.chmod(temp.path, mode_t(0o644))
                if fm.fileExists(atPath: destination.path) {
                    _ = try fm.replaceItemAt(destination, withItemAt: temp)
                } else {
                    try fm.moveItem(at: temp, to: destination)
                }
                _ = Darwin.chmod(destination.path, mode_t(0o644))
            } catch {
                try? fm.removeItem(at: temp)
                Self.log.error("failed to sync GeoData file=\(fileName, privacy: .public): \(error.localizedDescription, privacy: .public)")
            }
        }
    }

    /// Re-syncs updated GeoData into the live runtime directory and hot-reloads mihomo when running.
    func reloadGeoDataIfNeeded() async {
        guard let runtimeDir = workDirURL, let configURL = configFileURL, let socketPath = controlSocketPath, !stopping else {
            return
        }
        syncBundledGeoData(to: runtimeDir)
        syncLiveSubscriptionConfigFile()
        do {
            try await Self.reloadMihomoConfig(socketPath: socketPath, configPath: configURL.path)
            if routing?.tunEnabled == true {
                await YGTunHelper.flushDNSCache()
            }
            let targetGroup = primaryProbeProxyName
            if routing?.mode == "all" && targetGroup != "GLOBAL" {
                try await Self.selectGlobalProxy(socketPath: socketPath, proxyName: targetGroup)
            }
            if let parsed = activeSubscriptionParsed {
                await Self.replaySavedGroupSelections(
                    socketPath: socketPath,
                    parsed: parsed,
                    selections: activeSubscriptionGroupSelections
                )
            }
            Self.log.notice("reloaded mihomo after GeoData update")
        } catch {
            Self.log.error("reload after GeoData update failed: \(error.localizedDescription, privacy: .public)")
        }
    }

    private func filesMatchSizeAndMTime(_ lhs: URL, _ rhs: URL) -> Bool {
        let fm = FileManager.default
        guard fm.fileExists(atPath: rhs.path),
              let a = try? fm.attributesOfItem(atPath: lhs.path),
              let b = try? fm.attributesOfItem(atPath: rhs.path),
              let sizeA = a[.size] as? NSNumber,
              let sizeB = b[.size] as? NSNumber,
              let mtimeA = a[.modificationDate] as? Date,
              let mtimeB = b[.modificationDate] as? Date else {
            return false
        }
        return sizeA == sizeB && abs(mtimeA.timeIntervalSince(mtimeB)) < 1.0
    }

    private func makeControlSocketPath(in runtimeDir: URL) -> String {
        let candidate = runtimeDir.appendingPathComponent("ctl-\(sessionID).sock").path
        if candidate.utf8.count < 100 {
            return candidate
        }
        return runtimeDir.appendingPathComponent("c.sock").path
    }

    private func launchMihomo(
        settings: YGSettings,
        useHelper: Bool,
        workDir: URL,
        configURL: URL,
        controlSocket: String
    ) async throws {
        guard let mihomoURL = Bundle.main.url(forAuxiliaryExecutable: "yg-mihomo") else {
            throw YGTunnelError("缺少内置核心程序 yg-mihomo，请重新安装意构加速。")
        }
        guard FileManager.default.isExecutableFile(atPath: mihomoURL.path) else {
            throw YGTunnelError("内置核心程序 yg-mihomo 无法执行，请重新安装意构加速。")
        }

        try? FileManager.default.removeItem(atPath: controlSocket)

        if useHelper {
            try await YGTunHelper.startMihomo(
                mihomoPath: mihomoURL.path,
                workDir: workDir.path,
                configPath: configURL.path,
                controlSocket: controlSocket
            )
            runningUnderHelper = true
            mihomoProcess = nil
        } else {
            let process = Process()
            process.executableURL = mihomoURL
            process.arguments = [
                "-d", workDir.path,
                "-f", configURL.path,
                "-ext-ctl-unix", controlSocket
            ]
            process.currentDirectoryURL = workDir
            process.environment = [
                "HOME": workDir.path,
                "TMPDIR": workDir.path,
                "PATH": "/usr/bin:/bin",
                "LANG": "C"
            ]
            process.standardInput = FileHandle.nullDevice
            process.standardOutput = FileHandle.nullDevice
            process.standardError = FileHandle.nullDevice
            process.terminationHandler = { [weak self] ended in
                Task { @MainActor [weak self] in
                    guard let self, self.mihomoProcess === ended else { return }
                    self.mihomoProcess = nil
                    guard !self.stopping, !self.changing else { return }
                    Self.log.error("yg-mihomo exited unexpectedly code=\(ended.terminationStatus)")
                    self.failure = "代理核心意外退出，请重新连接。"
                    self.stop(.policyExit)
                }
            }
            try process.run()
            mihomoProcess = process
            runningUnderHelper = false
        }

        do {
            try await waitForControllerReady(socketPath: controlSocket, timeout: 10.0)
            let targetGroup = primaryProbeProxyName
            if settings.mode == "all" && targetGroup != "GLOBAL" {
                try await Self.selectGlobalProxy(socketPath: controlSocket, proxyName: targetGroup)
            }
        } catch {
            await stopMihomoInstance()
            throw error
        }
    }

    private func waitForControllerReady(socketPath: String, timeout: TimeInterval) async throws {
        let deadline = ContinuousClock.now + .milliseconds(Int(timeout * 1000))
        while ContinuousClock.now < deadline {
            guard !stopping else { throw CancellationError() }
            if !runningUnderHelper, let process = mihomoProcess, !process.isRunning {
                throw YGTunnelError("代理核心启动失败（退出码 \(process.terminationStatus)），请检查节点配置或端口占用。")
            }
            if FileManager.default.fileExists(atPath: socketPath) {
                if let response = try? await Self.unixHTTPRequest(
                    socketPath: socketPath,
                    method: "GET",
                    path: "/version",
                    body: nil,
                    timeout: 1.5
                ), response.statusCode == 200 {
                    return
                }
            }
            try await Task.sleep(for: .milliseconds(80))
        }
        throw YGTunnelError("等待代理核心就绪超时，请检查配置或重试。")
    }

    private func stopMihomoInstance() async {
        let helperRunning = runningUnderHelper
        runningUnderHelper = false
        let process = mihomoProcess
        mihomoProcess = nil
        if helperRunning {
            try? await YGTunHelper.stopMihomo()
        }
        if let process {
            await Task.detached(priority: .userInitiated) {
                Self.terminateProcessGracefully(process)
            }.value
        }
        if let socketPath = controlSocketPath {
            try? FileManager.default.removeItem(atPath: socketPath)
        }
    }

    private func cleanupSubprocessesAndFilesAsync() async {
        selectGeneration &+= 1
        configSyncTask?.cancel()
        configSyncTask = nil
        resolvedRelayExcludeCIDRs = []
        lastLiveProxyGroups = [:]
        let helperWasRunning = runningUnderHelper
        runningUnderHelper = false
        let process = mihomoProcess
        mihomoProcess = nil
        let bridge = relayBridge
        relayBridge = nil
        let configToRemove = configFileURL
        let socketToRemove = controlSocketPath

        if helperWasRunning {
            try? await YGTunHelper.stopMihomo()
        }
        await Task.detached(priority: .userInitiated) {
            Self.terminateProcessGracefully(process)
            bridge?.stopSync()
            Self.removeRuntimeArtifacts(configURL: configToRemove, socketPath: socketToRemove)
        }.value
    }

    private func cleanupSubprocessesAndFiles(syncHelperStop: Bool) {
        configSyncTask?.cancel()
        configSyncTask = nil
        lastLiveProxyGroups = [:]
        let helperWasRunning = runningUnderHelper
        runningUnderHelper = false
        if helperWasRunning {
            if syncHelperStop {
                YGTunHelper.stopMihomoSync(timeout: 2.0)
            } else {
                Task { try? await YGTunHelper.stopMihomo() }
            }
        }
        let process = mihomoProcess
        mihomoProcess = nil
        Self.terminateProcessGracefully(process)

        let bridge = relayBridge
        relayBridge = nil
        bridge?.stopSync()

        Self.removeRuntimeArtifacts(configURL: configFileURL, socketPath: controlSocketPath)
    }

    private func finishStop() {
        guard !finished else { return }
        finished = true
        let callback = onStop
        onStop = nil
        let problem = failure ?? (stopping ? nil : "连接意外中断")
        callback?(problem)
    }

    private nonisolated static func terminateProcessGracefully(_ process: Process?) {
        guard let process, process.isRunning else { return }
        process.terminate()
        let deadline = ProcessInfo.processInfo.systemUptime + 2.0
        while process.isRunning && ProcessInfo.processInfo.systemUptime < deadline {
            Thread.sleep(forTimeInterval: 0.02)
        }
        if process.isRunning {
            kill(process.processIdentifier, SIGKILL)
        }
    }

    private nonisolated static func removeRuntimeArtifacts(configURL: URL?, socketPath: String?) {
        if let configURL {
            try? FileManager.default.removeItem(at: configURL)
        }
        if let socketPath {
            try? FileManager.default.removeItem(atPath: socketPath)
        }
    }

    /// Best-effort non-blocking DNS cache flush for non-helper teardown so stale 198.18.0.0/16 fake-ip entries do not linger in mDNSResponder.
    private nonisolated static func flushSystemDNSCacheAsync() {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/dscacheutil")
        process.arguments = ["-flushcache"]
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        do {
            try process.run()
            DispatchQueue.global(qos: .utility).async {
                process.waitUntilExit()
            }
        } catch {
            // Silently ignore cache-flush errors on teardown.
        }
    }

    // MARK: - Relay & Source Port Pinning Bridge

    private func resolveWireGuardEndpoint(
        nodeID: String,
        tunnelConfig: TunnelConfiguration,
        peer: PeerConfiguration,
        peerEndpoint: Endpoint,
        tunEnabled: Bool
    ) async throws -> (server: String, port: Int) {
        if let relay = try resolveRelayConfig(nodeID: nodeID, peer: peer) {
            let cleanHost = Self.stripIPv6Brackets(relay.host.trimmingCharacters(in: .whitespacesAndNewlines))
            var connectHost = relay.host
            var pinnedIP: String?
            if tunEnabled && !Self.isValidIP(cleanHost) {
                let cidrs = await Self.resolveHostCIDRs(cleanHost, timeout: 3.0)
                guard !stopping else { throw CancellationError() }
                guard let resolvedIP = Self.selectPinnedIP(from: cidrs) else {
                    throw YGTunnelError("TUN 模式下无法解析 SSH 中继域名「\(cleanHost)」，已阻止启动以防路由自环，请检查网络或 DNS 后重试。")
                }
                resolvedRelayExcludeCIDRs = cidrs
                connectHost = resolvedIP
                pinnedIP = resolvedIP
            }
            var payload: [String: Any] = [
                "mode": "ssh",
                "host": connectHost,
                "user": relay.user,
                "identityFile": relay.identityFile,
                "knownHostsFile": relay.knownHostsFile
            ]
            if pinnedIP != nil {
                payload["hostKeyAlias"] = cleanHost
            }
            if let sshPort = relay.port {
                payload["port"] = sshPort
            }
            let handle = try await startRelayBridge(
                payload: payload,
                mode: "ssh",
                remoteHost: relay.host,
                pinnedIP: pinnedIP
            )
            relayBridge = handle
            Self.log.notice("started SSH relay bridge for node=\(nodeID, privacy: .public) localPort=\(handle.localPort) pinned=\(pinnedIP != nil)")
            return (handle.localServer, handle.localPort)
        }

        // Mihomo otherwise chooses a new source port on every node switch. A literal
        // endpoint also lets TUN keep the bridge's outer packets on the physical route.
        if peerEndpoint.hasHostAsIPAddress(), let listenPort = tunnelConfig.interface.listenPort, listenPort > 0 {
            let payload: [String: Any] = [
                "mode": "udp-pin",
                "remoteEndpoint": peerEndpoint.stringRepresentation,
                "listenPort": Int(listenPort)
            ]
            let handle = try await startRelayBridge(payload: payload, mode: "udp-pin")
            relayBridge = handle
            Self.log.notice("started UDP source-port pin bridge listenPort=\(listenPort) localPort=\(handle.localPort)")
            return (handle.localServer, handle.localPort)
        }

        let hostString = Self.extractHostString(from: peerEndpoint)
        return (hostString, Int(peerEndpoint.port.rawValue))
    }

    private func resolveRelayConfig(nodeID: String, peer: PeerConfiguration) throws -> ResolvedRelayConfig? {
        if let profileRelay = currentProfile?.relay {
            do {
                try profileRelay.validate()
            } catch let error as YGNodeBundleError {
                throw YGTunnelError(error.localizedDescription)
            }
            if let identityFile = profileRelay.identityFile,
               let knownHostsFile = profileRelay.knownHostsFile,
               FileManager.default.fileExists(atPath: identityFile),
               FileManager.default.fileExists(atPath: knownHostsFile) {
                return ResolvedRelayConfig(
                    host: profileRelay.host,
                    user: profileRelay.user,
                    port: profileRelay.port,
                    identityFile: identityFile,
                    knownHostsFile: knownHostsFile
                )
            }
        }
        guard let fileRelay = try loadMatchingRelayConfig(nodeID: nodeID, peer: peer) else {
            return nil
        }
        return ResolvedRelayConfig(
            host: fileRelay.host,
            user: fileRelay.user,
            port: fileRelay.port,
            identityFile: fileRelay.identityFile,
            knownHostsFile: fileRelay.knownHostsFile
        )
    }

    private func loadMatchingRelayConfig(nodeID: String, peer: PeerConfiguration) throws -> RelayFileConfig? {
        guard !nodeID.isEmpty, nodeID != ".", !nodeID.hasPrefix("."), nodeID.count <= 64,
              !nodeID.contains("/"), !nodeID.contains("\\"), !nodeID.contains("..") else {
            return nil
        }
        let fm = FileManager.default
        let appSupport = fm.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? fm.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support", isDirectory: true)
        let relayBase = appSupport
            .appendingPathComponent("YG VPN", isDirectory: true)
            .appendingPathComponent("Relay", isDirectory: true)

        var candidates = [relayBase.appendingPathComponent(nodeID, isDirectory: true).appendingPathComponent("relay.json")]
        if nodeID == "tokyo3-001" {
            candidates.append(relayBase.appendingPathComponent("Japan01", isDirectory: true).appendingPathComponent("relay.json"))
        }

        guard let fileURL = candidates.first(where: { fm.fileExists(atPath: $0.path) }) else {
            return nil
        }
        let data = try Data(contentsOf: fileURL)
        let decoded = try JSONDecoder().decode(RelayFileConfig.self, from: data)
        guard decoded.endpoint == peer.endpoint?.stringRepresentation,
              decoded.serverPublicKey == peer.publicKey.base64Key else {
            return nil
        }
        return decoded
    }

    /// Optional mihomo proxy list items (`  - name:` entries) for this node.
    /// Prefers embedded `currentProfile?.extraProxiesYAML` from `.ygnode`, falling back to the legacy 0600 local file.
    private func extraProxyLines(nodeID: String?) throws -> (lines: [String], names: [String]) {
        if let embedded = currentProfile?.extraProxiesYAML,
           !embedded.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            do {
                return try YGNodePackage.validateExtraProxiesYAML(embedded)
            } catch let error as YGNodeBundleError {
                throw YGTunnelError(error.localizedDescription)
            }
        }
        guard let nodeID, !nodeID.isEmpty, nodeID != ".", !nodeID.hasPrefix("."), nodeID.count <= 64,
              !nodeID.contains("/"), !nodeID.contains("\\"), !nodeID.contains("..") else { return ([], []) }
        let fm = FileManager.default
        let appSupport = fm.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? fm.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support", isDirectory: true)
        let file = appSupport.appendingPathComponent("YG VPN/Nodes/\(nodeID)/proxies.yaml", isDirectory: false)
        guard fm.fileExists(atPath: file.path) else { return ([], []) }
        let mode = (try fm.attributesOfItem(atPath: file.path)[.posixPermissions] as? NSNumber)?.intValue ?? 0o777
        guard mode & 0o077 == 0 else { throw YGTunnelError("节点附加协议文件权限过宽，请设为仅本人可读写（0600）。") }
        let raw = try String(contentsOf: file, encoding: .utf8)
        do {
            return try YGNodePackage.validateExtraProxiesYAML(raw)
        } catch {
            throw YGTunnelError("节点附加协议文件格式无效。")
        }
    }

    private func startRelayBridge(
        payload: [String: Any],
        mode: String,
        remoteHost: String? = nil,
        pinnedIP: String? = nil
    ) async throws -> RelayBridgeHandle {
        guard let binary = Bundle.main.url(forAuxiliaryExecutable: "yg-tunnel") else {
            throw YGTunnelError("缺少连接组件 yg-tunnel，请重新安装意构加速。")
        }
        var requestData = try JSONSerialization.data(withJSONObject: payload)
        requestData.append(10)

        let process = Process()
        let stdinPipe = Pipe()
        let stdoutPipe = Pipe()
        process.executableURL = binary
        process.arguments = ["relay-bridge"]
        process.standardInput = stdinPipe
        process.standardOutput = stdoutPipe
        process.standardError = FileHandle.nullDevice
        process.terminationHandler = { [weak self] ended in
            Task { @MainActor [weak self] in
                guard let self, self.relayBridge?.process === ended else { return }
                guard !self.stopping else { return }
                Self.log.error("relay-bridge exited unexpectedly mode=\(mode, privacy: .public) code=\(ended.terminationStatus)")
                self.failure = mode == "ssh" ? "SSH 中继连接已断开，请重试。" : "本地端口桥接已断开，请重试。"
                self.stop(.policyExit)
            }
        }

        try process.run()
        try stdinPipe.fileHandleForWriting.write(contentsOf: requestData)

        let stdoutHandle = stdoutPipe.fileHandleForReading
        let lineData: Data
        do {
            lineData = try await Self.readSingleLineAsync(handle: stdoutHandle, timeout: 30.0)
        } catch {
            Self.terminateProcessGracefully(process)
            throw error
        }

        let reply: RelayBridgeReady
        do {
            reply = try JSONDecoder().decode(RelayBridgeReady.self, from: lineData)
        } catch {
            Self.terminateProcessGracefully(process)
            throw YGTunnelError(mode == "ssh" ? "SSH 中继启动返回异常。" : "本地端口桥接启动返回异常。")
        }

        guard reply.type == "ready", let endpointString = reply.endpoint,
              let parsed = Self.parseHostPort(endpointString) else {
            Self.terminateProcessGracefully(process)
            let detail = reply.error.flatMap { $0.isEmpty ? nil : $0 } ?? "中继桥接未能就绪。"
            throw YGTunnelError(detail)
        }

        return RelayBridgeHandle(
            process: process,
            stdinHandle: stdinPipe.fileHandleForWriting,
            localServer: parsed.host,
            localPort: parsed.port,
            mode: mode,
            remoteHost: remoteHost,
            pinnedIP: pinnedIP
        )
    }

    private nonisolated static func selectPinnedIP(from cidrs: [String]) -> String? {
        var firstV6: String?
        for raw in cidrs {
            let parts = raw.split(separator: "/", omittingEmptySubsequences: false)
            guard parts.count == 2 else { continue }
            let host = String(parts[0])
            if IPv4Address(host) != nil {
                return host
            }
            if firstV6 == nil, IPv6Address(host) != nil {
                firstV6 = host
            }
        }
        return firstV6
    }

    private nonisolated static func cidrString(forIP ip: String) -> String? {
        let clean = stripIPv6Brackets(ip.trimmingCharacters(in: .whitespacesAndNewlines))
        if IPv4Address(clean) != nil { return "\(clean)/32" }
        if IPv6Address(clean) != nil { return "\(clean)/128" }
        return nil
    }

    private nonisolated static func readSingleLineAsync(handle: FileHandle, timeout: TimeInterval) async throws -> Data {
        try await Task.detached(priority: .userInitiated) {
            let fd = handle.fileDescriptor
            let deadline = ProcessInfo.processInfo.systemUptime + timeout
            var data = Data()
            var buffer = [UInt8](repeating: 0, count: 1024)
            while data.count < 8192 {
                let remaining = deadline - ProcessInfo.processInfo.systemUptime
                if remaining <= 0 {
                    throw YGTunnelError("等待中继连接就绪超时，请检查网络后重试。")
                }
                var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
                let waitMS = Int32(min(500.0, max(10.0, remaining * 1000.0)))
                let ready = Darwin.poll(&pfd, 1, waitMS)
                if ready < 0 {
                    if errno == EINTR { continue }
                    throw YGTunnelError("读取中继连接状态失败。")
                }
                if ready == 0 { continue }
                let count = buffer.withUnsafeMutableBytes { ptr -> ssize_t in
                    guard let base = ptr.baseAddress else { return -1 }
                    return Darwin.read(fd, base, ptr.count)
                }
                if count < 0 {
                    if errno == EINTR { continue }
                    throw YGTunnelError("读取中继连接状态失败。")
                }
                if count == 0 { break }
                data.append(contentsOf: buffer.prefix(Int(count)))
                if let newline = data.firstIndex(of: 10) {
                    return Data(data[..<newline])
                }
            }
            guard !data.isEmpty else {
                throw YGTunnelError("中继服务在就绪前退出，请检查中继配置和网络。")
            }
            return data
        }.value
    }

    // MARK: - Mihomo Config YAML Generation

    nonisolated static func subscriptionProviderSubdir(for subscriptionID: String) -> String {
        let digest = SHA256.hash(data: Data(subscriptionID.utf8))
        let hex12 = digest.prefix(6).map { String(format: "%02x", $0) }.joined()
        return "providers/\(hex12)"
    }

    nonisolated static func scopeProviderPaths(in providersYAML: String, providerSubdir: String) -> String {
        let cleanSubdir = providerSubdir.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        guard !cleanSubdir.isEmpty else { return providersYAML }
        let lines = providersYAML.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
        let rewritten = lines.map { line -> String in
            for kind in ["proxy-providers", "rule-providers"] {
                let needle = "path: \"./\(kind)/"
                if let range = line.range(of: needle) {
                    return line.replacingCharacters(
                        in: range,
                        with: "path: \"./\(cleanSubdir)/\(kind)/"
                    )
                }
            }
            return line
        }
        return rewritten.joined(separator: "\n")
    }

    private func resolveSubscriptionProviderSubdir(
        for subscriptionID: String,
        in runtimeDir: URL,
        useHelper: Bool
    ) -> String {
        let baseSubdir = Self.subscriptionProviderSubdir(for: subscriptionID)
        guard !useHelper else { return baseSubdir }

        let fm = FileManager.default
        let baseURL = runtimeDir.appendingPathComponent(baseSubdir, isDirectory: true)
        let providersRoot = runtimeDir.appendingPathComponent("providers", isDirectory: true)
        let checkTargets = [
            providersRoot,
            baseURL,
            baseURL.appendingPathComponent("proxy-providers", isDirectory: true),
            baseURL.appendingPathComponent("rule-providers", isDirectory: true)
        ]
        for url in checkTargets where fm.fileExists(atPath: url.path) {
            if !fm.isWritableFile(atPath: url.path) {
                let fallbackSubdir = "\(baseSubdir)-user"
                Self.log.warning("provider dir not writable in non-TUN mode (\(url.lastPathComponent, privacy: .public)); isolating to \(fallbackSubdir, privacy: .public)")
                return fallbackSubdir
            }
        }
        return baseSubdir
    }

    private nonisolated static func buildCommonMihomoHeaderLines(
        settings: YGSettings,
        runtimeDir: URL,
        controlPlaneDirects: [(rule: String, fakeIPFilterHost: String?)],
        extraFakeIPFilterHosts: [String],
        tunExcludeCIDRs: [String] = [],
        probePort: Int?,
        probeListenerProxy: String,
        storeSelected: Bool = false
    ) throws -> [String] {
        let mihomoMode: String
        switch settings.mode {
        case "all": mihomoMode = "global"
        case "direct": mihomoMode = "direct"
        default: mihomoMode = "rule"
        }

        // Only enable geodata-mode when geoip.dat is present locally; otherwise MMDB/MetaDB + geosite.dat loads offline in <100ms.
        let hasGeoIPDat = FileManager.default.fileExists(
            atPath: runtimeDir.appendingPathComponent("geoip.dat").path
        )

        var fakeIPFilters = [
            "*.lan",
            "*.local",
            "*.internal",
            "*.home.arpa",
            "+.push.apple.com",
            "localhost.ptlogin2.qq.com",
            "+.stun.*.*",
            "+.stun.*.*.*",
            "time.*.com",
            "ntp.*.com",
            "captive.apple.com",
            "+.msftconnecttest.com",
            "+.msftncsi.com"
        ]
        var fakeIPFilterSet = Set(fakeIPFilters)
        var systemDNSPolicyDomains = [
            "*.local",
            "*.internal",
            "*.home.arpa",
            "captive.apple.com",
            "connectivitycheck.gstatic.com"
        ]
        var systemDNSPolicySet = Set(systemDNSPolicyDomains)
        for entry in controlPlaneDirects {
            if let cpHost = entry.fakeIPFilterHost, !cpHost.isEmpty {
                if fakeIPFilterSet.insert(cpHost).inserted {
                    fakeIPFilters.append(cpHost)
                }
                if systemDNSPolicySet.insert(cpHost).inserted {
                    systemDNSPolicyDomains.append(cpHost)
                }
            }
        }
        for host in extraFakeIPFilterHosts {
            if !host.isEmpty, fakeIPFilterSet.insert(host).inserted {
                fakeIPFilters.append(host)
            }
        }

        var lines: [String] = []
        if settings.proxyEnabled {
            if let mixed = settings.mixedPort {
                lines.append("mixed-port: \(mixed)")
            }
            if let http = settings.httpPort {
                lines.append("port: \(http)")
            }
            if let socks = settings.socksPort {
                lines.append("socks-port: \(socks)")
            }
        }
        lines.append("bind-address: \"127.0.0.1\"")
        lines.append("allow-lan: false")
        lines.append("mode: \(mihomoMode)")
        lines.append("log-level: warning")
        lines.append("ipv6: true")
        lines.append("tcp-concurrent: false")
        lines.append("unified-delay: true")
        lines.append("find-process-mode: strict")
        lines.append("keep-alive-interval: 15")
        lines.append("geodata-mode: \(hasGeoIPDat ? "true" : "false")")
        lines.append("geo-auto-update: false")
        lines.append("geox-url:")
        lines.append("  geoip: \"disabled:\"")
        lines.append("  mmdb: \"disabled:\"")
        lines.append("  asn: \"disabled:\"")
        lines.append("  geosite: \"disabled:\"")
        lines.append("profile:")
        lines.append("  store-selected: \(storeSelected ? "true" : "false")")
        lines.append("  store-fake-ip: false")
        lines.append("sniffer:")
        lines.append("  enable: true")
        lines.append("  parse-pure-ip: true")
        lines.append("  force-dns-mapping: true")
        lines.append("  override-destination: false")
        lines.append("  sniff:")
        lines.append("    HTTP:")
        lines.append("      ports:")
        lines.append("        - 80")
        lines.append("        - 443")
        lines.append("      override-destination: false")
        lines.append("    TLS:")
        lines.append("      ports:")
        lines.append("        - 443")
        lines.append("      override-destination: true")
        lines.append("    QUIC:")
        lines.append("      ports:")
        lines.append("        - 443")
        lines.append("      override-destination: true")
        lines.append("  skip-domain:")
        lines.append("    - \"+.push.apple.com\"")

        lines.append("dns:")
        lines.append("  enable: true")
        lines.append("  ipv6: false")
        lines.append("  enhanced-mode: fake-ip")
        lines.append("  fake-ip-range: 198.18.0.1/16")
        lines.append("  fake-ip-filter:")
        for filter in fakeIPFilters {
            lines.append("    - \(try yamlQuote(filter))")
        }
        lines.append("  default-nameserver:")
        lines.append("    - 223.5.5.5")
        lines.append("    - 119.29.29.29")
        lines.append("  nameserver-policy:")
        for domain in systemDNSPolicyDomains {
            lines.append("    \(try yamlQuote(domain)): system")
        }
        lines.append("  proxy-server-nameserver:")
        lines.append("    - 223.5.5.5")
        lines.append("    - 119.29.29.29")
        lines.append("    - system")
        lines.append("    - https://223.5.5.5/dns-query")
        lines.append("    - https://1.12.12.12/dns-query")
        lines.append("  direct-nameserver:")
        lines.append("    - 223.5.5.5")
        lines.append("    - 119.29.29.29")
        lines.append("    - system")
        lines.append("    - https://223.5.5.5/dns-query")
        lines.append("    - https://1.12.12.12/dns-query")
        lines.append("  nameserver:")
        lines.append("    - 223.5.5.5")
        lines.append("    - 119.29.29.29")

        lines.append("tun:")
        if settings.tunEnabled {
            lines.append("  enable: true")
            lines.append("  stack: mixed")
            lines.append("  auto-route: true")
            lines.append("  auto-detect-interface: true")
            if !tunExcludeCIDRs.isEmpty {
                lines.append("  route-exclude-address:")
                for cidr in tunExcludeCIDRs {
                    lines.append("    - \(try yamlQuote(cidr))")
                }
            }
            lines.append("  dns-hijack:")
            lines.append("    - \"any:53\"")
            lines.append("    - \"tcp://any:53\"")
            lines.append("  strict-route: false")
        } else {
            lines.append("  enable: false")
        }

        if let probePort {
            lines.append("listeners:")
            lines.append("  - name: \"yg-probe\"")
            lines.append("    type: http")
            lines.append("    port: \(probePort)")
            lines.append("    listen: \"127.0.0.1\"")
            lines.append("    proxy: \(try yamlQuote(probeListenerProxy))")
        }

        return lines
    }

    private func buildMihomoConfigYAML(
        tunnelConfig: TunnelConfiguration?,
        peer: PeerConfiguration?,
        server: String?,
        port: Int?,
        settings: YGSettings,
        rules: [String],
        runtimeDir: URL
    ) throws -> String {
        let extra = try extraProxyLines(nodeID: currentNodeID)
        let activeRelayHost = relayBridge?.mode == "ssh"
            ? (relayBridge?.remoteHost ?? currentProfile?.relay?.host)
            : currentProfile?.relay?.host
        return try Self.renderCompanyNodeConfigYAML(
            tunnelConfig: tunnelConfig,
            peer: peer,
            server: server,
            port: port,
            settings: settings,
            rules: rules,
            runtimeDir: runtimeDir,
            extraLines: extra.lines,
            extraNames: extra.names,
            endpointHost: currentProfile?.endpointHost,
            relayMode: relayBridge?.mode,
            relayHost: activeRelayHost,
            relayResolvedCIDRs: resolvedRelayExcludeCIDRs,
            controlPlaneURL: currentControlPlaneURL ?? YGAuthClient.savedServerURL,
            probePort: exitProbePort
        )
    }

    /// Resolves a hostname into `/32` (IPv4) and `/128` (IPv6) CIDRs with a bounded timeout so
    /// TUN mode excludes SSH relay outer packets from `utun` routing and avoids self-loop deadlocks.
    nonisolated static func resolveHostCIDRs(_ host: String, timeout: TimeInterval = 2.0) async -> [String] {
        let clean = stripIPv6Brackets(host.trimmingCharacters(in: .whitespacesAndNewlines))
        guard !clean.isEmpty else { return [] }
        if IPv4Address(clean) != nil { return ["\(clean)/32"] }
        if IPv6Address(clean) != nil { return ["\(clean)/128"] }
        guard isValidDomainHostname(clean.lowercased()) else { return [] }

        let clampedTimeout = max(0.2, min(timeout, 5.0))
        return await withCheckedContinuation { continuation in
            let once = YGOnceContinuation(continuation)
            DispatchQueue.global(qos: .userInitiated).async {
                once.resume(returning: Self.resolveHostCIDRsSync(clean))
            }
            DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + clampedTimeout) {
                once.resume(returning: [])
            }
        }
    }

    private nonisolated static func resolveHostCIDRsSync(_ host: String) -> [String] {
        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        hints.ai_socktype = SOCK_STREAM
        var infoPtr: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, nil, &hints, &infoPtr) == 0, let head = infoPtr else {
            return []
        }
        defer { freeaddrinfo(head) }

        var cidrs: [String] = []
        var seen = Set<String>()
        var current: UnsafeMutablePointer<addrinfo>? = head
        while let ptr = current {
            let info = ptr.pointee
            if let sa = info.ai_addr {
                if info.ai_family == AF_INET {
                    var sin = sockaddr_in()
                    memcpy(&sin, sa, MemoryLayout<sockaddr_in>.size)
                    var addr = sin.sin_addr
                    var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                    if inet_ntop(AF_INET, &addr, &buf, socklen_t(buf.count)) != nil {
                        let cidr = "\(String(cString: buf))/32"
                        if seen.insert(cidr).inserted {
                            cidrs.append(cidr)
                        }
                    }
                } else if info.ai_family == AF_INET6 {
                    var sin6 = sockaddr_in6()
                    memcpy(&sin6, sa, MemoryLayout<sockaddr_in6>.size)
                    var addr = sin6.sin6_addr
                    var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
                    if inet_ntop(AF_INET6, &addr, &buf, socklen_t(buf.count)) != nil {
                        let cidr = "\(String(cString: buf))/128"
                        if seen.insert(cidr).inserted {
                            cidrs.append(cidr)
                        }
                    }
                }
            }
            current = info.ai_next
        }
        return cidrs
    }

    private nonisolated static func isValidExcludeCIDR(_ cidr: String) -> Bool {
        let parts = cidr.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2, let prefix = Int(parts[1]) else { return false }
        let host = String(parts[0])
        if IPv4Address(host) != nil { return (0...32).contains(prefix) }
        if IPv6Address(host) != nil { return (0...128).contains(prefix) }
        return false
    }

    nonisolated static func renderCompanyNodeConfigYAML(
        tunnelConfig: TunnelConfiguration?,
        peer: PeerConfiguration?,
        server: String?,
        port: Int?,
        settings: YGSettings,
        rules: [String],
        runtimeDir: URL,
        extraLines: [String] = [],
        extraNames: [String] = [],
        endpointHost: String? = nil,
        relayMode: String? = nil,
        relayHost: String? = nil,
        relayResolvedCIDRs: [String] = [],
        controlPlaneURL: String? = nil,
        probePort: Int? = nil
    ) throws -> String {
        var ipv4Address: String?
        var ipv6Address: String?
        var mtuValue = 1360
        var keepalive = 25
        var wgDNS: [String] = ["1.1.1.1", "8.8.8.8"]
        if let tunnelConfig {
            guard let peer, server != nil, port != nil else {
                throw YGTunnelError("节点配置缺少服务器地址，请重新导入。")
            }
            ipv4Address = tunnelConfig.interface.addresses
                .first(where: { $0.address is IPv4Address })
                .map { String(describing: $0.address) }
            ipv6Address = tunnelConfig.interface.addresses
                .first(where: { $0.address is IPv6Address })
                .map { String(describing: $0.address) }
            guard ipv4Address != nil || ipv6Address != nil else {
                throw YGTunnelError("节点配置缺少隧道 IP 地址，请重新导入。")
            }
            mtuValue = max(1280, min(1500, Int(tunnelConfig.interface.mtu ?? 1360)))
            keepalive = max(15, Int(peer.persistentKeepAlive ?? 25))
            let configuredDNS = tunnelConfig.interface.dns.map(\.stringRepresentation)
            if !configuredDNS.isEmpty {
                wgDNS = configuredDNS
            }
        }

        let controlPlaneDirects = controlPlaneDirectRules(for: controlPlaneURL)

        var extraHosts: [String] = []
        if let peerHostname = peer?.endpoint?.hostname(), !peerHostname.isEmpty {
            extraHosts.append(peerHostname)
        }
        if let rawHost = endpointHost?.trimmingCharacters(in: .whitespacesAndNewlines),
           !rawHost.isEmpty {
            let cleanHost = stripIPv6Brackets(rawHost)
            if !cleanHost.isEmpty, !isValidIP(cleanHost) {
                extraHosts.append(cleanHost)
            }
        }
        for proxyHost in extractProxyServerHostnames(from: extraLines) where !isValidIP(proxyHost) {
            extraHosts.append(proxyHost)
        }

        var tunExcludeCIDRs: [String] = []
        if settings.tunEnabled, relayMode == "udp-pin", let endpoint = peer?.endpoint {
            let host = stripIPv6Brackets(extractHostString(from: endpoint))
            if IPv4Address(host) != nil {
                tunExcludeCIDRs.append("\(host)/32")
            } else if IPv6Address(host) != nil {
                tunExcludeCIDRs.append("\(host)/128")
            }
        }
        var relayDirectRule: String?
        if let rawRelayHost = relayHost?.trimmingCharacters(in: .whitespacesAndNewlines),
           !rawRelayHost.isEmpty {
            let cleanRelayHost = stripIPv6Brackets(rawRelayHost)
            if settings.tunEnabled {
                if IPv4Address(cleanRelayHost) != nil {
                    let cidr = "\(cleanRelayHost)/32"
                    if !tunExcludeCIDRs.contains(cidr) {
                        tunExcludeCIDRs.append(cidr)
                    }
                } else if IPv6Address(cleanRelayHost) != nil {
                    let cidr = "\(cleanRelayHost)/128"
                    if !tunExcludeCIDRs.contains(cidr) {
                        tunExcludeCIDRs.append(cidr)
                    }
                } else {
                    for rawCIDR in relayResolvedCIDRs {
                        let cidr = rawCIDR.trimmingCharacters(in: .whitespacesAndNewlines)
                        if isValidExcludeCIDR(cidr), !tunExcludeCIDRs.contains(cidr) {
                            tunExcludeCIDRs.append(cidr)
                        }
                    }
                    let normalizedHost = cleanRelayHost.lowercased()
                    if isValidDomainHostname(normalizedHost) {
                        relayDirectRule = "DOMAIN,\(normalizedHost),DIRECT"
                    }
                }
            }
            if !cleanRelayHost.isEmpty, !isValidIP(cleanRelayHost) {
                extraHosts.append(cleanRelayHost)
            }
        }

        var lines = try buildCommonMihomoHeaderLines(
            settings: settings,
            runtimeDir: runtimeDir,
            controlPlaneDirects: controlPlaneDirects,
            extraFakeIPFilterHosts: extraHosts,
            tunExcludeCIDRs: tunExcludeCIDRs,
            probePort: probePort,
            probeListenerProxy: "YG",
            storeSelected: false
        )

        if let tunnelConfig, let peer, let server, let port {
            // Extra protocols for this node (e.g. Hysteria2/Reality) benchmark alongside WireGuard in the YG url-test group.
            let sanitizedExtra = try avoidReservedProxyNames(
                lines: extraLines,
                names: extraNames,
                reserved: ["YG", "YG-WG"]
            )
            lines.append("proxies:")
            lines.append(contentsOf: sanitizedExtra.lines)
            lines.append(sanitizedExtra.lines.isEmpty ? "  - name: \"YG\"" : "  - name: \"YG-WG\"")
            lines.append("    type: wireguard")
            lines.append("    server: \(try yamlQuote(server))")
            lines.append("    port: \(port)")
            if let ipv4Address {
                lines.append("    ip: \(try yamlQuote(ipv4Address))")
            }
            if let ipv6Address {
                lines.append("    ipv6: \(try yamlQuote(ipv6Address))")
            }
            lines.append("    private-key: \(try yamlQuote(tunnelConfig.interface.privateKey.base64Key))")
            lines.append("    public-key: \(try yamlQuote(peer.publicKey.base64Key))")
            if let psk = peer.preSharedKey?.base64Key, !psk.isEmpty {
                lines.append("    pre-shared-key: \(try yamlQuote(psk))")
            }
            lines.append("    mtu: \(mtuValue)")
            lines.append("    udp: true")
            lines.append("    persistent-keepalive: \(keepalive)")
            lines.append("    remote-dns-resolve: true")
            lines.append("    dns:")
            for dnsServer in wgDNS {
                lines.append("      - \(try yamlQuote(dnsServer))")
            }

            if !sanitizedExtra.lines.isEmpty {
                lines.append("proxy-groups:")
                lines.append("  - name: \"YG\"")
                lines.append("    type: url-test")
                lines.append("    url: \"http://www.gstatic.com/generate_204\"")
                lines.append("    interval: 30")
                lines.append("    tolerance: 80")
                lines.append("    timeout: 3000")
                lines.append("    expected-status: \"204\"")
                lines.append("    max-failed-times: 2")
                lines.append("    lazy: false")
                if !sanitizedExtra.names.isEmpty {
                    lines.append("    proxies:")
                    for proxyName in sanitizedExtra.names {
                        lines.append("      - \(try yamlQuote(proxyName))")
                    }
                    lines.append("      - \"YG-WG\"")
                } else {
                    lines.append("    include-all-proxies: true")
                }
            }
        } else {
            guard !extraLines.isEmpty, !extraNames.isEmpty else {
                throw YGTunnelError("节点缺少有效的代理配置，请重新导入。")
            }
            let sanitizedExtra = try avoidReservedProxyNames(
                lines: extraLines,
                names: extraNames,
                reserved: ["YG"]
            )
            lines.append("proxies:")
            lines.append(contentsOf: sanitizedExtra.lines)
            lines.append("proxy-groups:")
            lines.append("  - name: \"YG\"")
            if sanitizedExtra.names.count > 1 {
                lines.append("    type: url-test")
                lines.append("    url: \"http://www.gstatic.com/generate_204\"")
                lines.append("    interval: 30")
                lines.append("    tolerance: 80")
                lines.append("    timeout: 3000")
                lines.append("    expected-status: \"204\"")
                lines.append("    max-failed-times: 2")
                lines.append("    lazy: false")
            } else {
                lines.append("    type: select")
            }
            lines.append("    proxies:")
            for proxyName in sanitizedExtra.names {
                lines.append("      - \(try yamlQuote(proxyName))")
            }
        }

        lines.append("rules:")
        var emittedTopRules = Set<String>()
        for entry in controlPlaneDirects where emittedTopRules.insert(entry.rule).inserted {
            lines.append("  - \(try yamlQuote(entry.rule))")
        }
        if let relayDirectRule, emittedTopRules.insert(relayDirectRule).inserted {
            lines.append("  - \(try yamlQuote(relayDirectRule))")
        }
        for rule in rules {
            let normalizedRule = ensureIPCIDRNoResolve(rule)
            if emittedTopRules.contains(normalizedRule) {
                continue
            }
            lines.append("  - \(try yamlQuote(normalizedRule))")
        }

        return lines.joined(separator: "\n") + "\n"
    }

    /// Debounces selection-driven config rewrites so rapid group switches cost one YAML build + write.
    private func scheduleLiveSubscriptionConfigSync() {
        configSyncTask?.cancel()
        configSyncTask = Task { [weak self] in
            try? await Task.sleep(for: .milliseconds(400))
            guard let self, !Task.isCancelled, !self.stopping, !self.changing else { return }
            self.configSyncTask = nil
            self.syncLiveSubscriptionConfigFile()
        }
    }

    private func syncLiveSubscriptionConfigFile() {
        configSyncTask?.cancel()
        configSyncTask = nil
        guard let parsed = activeSubscriptionParsed,
              let subID = activeSubscriptionID,
              let settings = effectiveRuntimeSettings ?? routing,
              let runtimeDir = workDirURL,
              let configURL = configFileURL else {
            return
        }
        let primaryGroup = parsed.primaryGroupName
        guard let customRules = try? Self.formatCustomRulesForSubscription(settings.rules, proxyAction: primaryGroup) else {
            return
        }
        let providerSubdir = resolveSubscriptionProviderSubdir(
            for: subID,
            in: runtimeDir,
            useHelper: runningUnderHelper || settings.tunEnabled
        )
        if let syncedYAML = try? buildSubscriptionConfigYAML(
            subscriptionID: subID,
            parsed: parsed,
            settings: settings,
            customRules: customRules,
            runtimeDir: runtimeDir,
            providerSubdir: providerSubdir
        ) {
            try? writeConfigFile(syncedYAML, to: configURL)
            let owner = Self.makeSelectedCacheOwnerToken(
                subscriptionID: subID,
                primaryGroup: primaryGroup,
                savedSelections: activeSubscriptionGroupSelections
            )
            Self.writeSelectedCacheOwner(owner, in: runtimeDir)
        }
    }

    private func buildSubscriptionConfigYAML(
        subscriptionID: String,
        parsed: YGYAMLSubscriptionParseResult,
        settings: YGSettings,
        customRules: [String],
        runtimeDir: URL,
        providerSubdir: String
    ) throws -> String {
        try Self.renderSubscriptionConfigYAML(
            subscriptionID: subscriptionID,
            parsed: parsed,
            settings: settings,
            customRules: customRules,
            runtimeDir: runtimeDir,
            providerSubdir: providerSubdir,
            controlPlaneURL: currentControlPlaneURL ?? YGAuthClient.savedServerURL,
            probePort: exitProbePort,
            savedGroupSelections: activeSubscriptionGroupSelections
        )
    }

    nonisolated static func renderSubscriptionConfigYAML(
        subscriptionID: String,
        parsed: YGYAMLSubscriptionParseResult,
        settings: YGSettings,
        customRules: [String],
        runtimeDir: URL,
        providerSubdir: String? = nil,
        controlPlaneURL: String? = nil,
        probePort: Int? = nil,
        savedGroupSelections: [String: String] = [:]
    ) throws -> String {
        let primaryGroup = parsed.primaryGroupName
        let resolvedSubdir = providerSubdir ?? subscriptionProviderSubdir(for: subscriptionID)
        let controlPlaneDirects = controlPlaneDirectRules(for: controlPlaneURL)

        var extraHosts: [String] = []
        for proxy in parsed.proxies {
            let cleanHost = stripIPv6Brackets(proxy.server.trimmingCharacters(in: .whitespacesAndNewlines))
            if !cleanHost.isEmpty, !isValidIP(cleanHost) {
                extraHosts.append(cleanHost)
            }
        }

        var lines = try buildCommonMihomoHeaderLines(
            settings: settings,
            runtimeDir: runtimeDir,
            controlPlaneDirects: controlPlaneDirects,
            extraFakeIPFilterHosts: extraHosts,
            probePort: probePort,
            probeListenerProxy: primaryGroup,
            storeSelected: true
        )

        if !parsed.proxiesYAML.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            lines.append("proxies:")
            lines.append(parsed.proxiesYAML)
        }

        if let proxyProvidersYAML = parsed.proxyProvidersYAML,
           !proxyProvidersYAML.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            lines.append("proxy-providers:")
            lines.append(scopeProviderPaths(in: proxyProvidersYAML, providerSubdir: resolvedSubdir))
        }

        let trimmedGroupsYAML = parsed.proxyGroupsYAML.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmedGroupsYAML.isEmpty {
            let orderedGroupsYAML = try rewriteSubscriptionProxyGroupsYAML(
                parsed: parsed,
                savedGroupSelections: savedGroupSelections
            )
            lines.append("proxy-groups:")
            lines.append(orderedGroupsYAML)
        }

        if let ruleProvidersYAML = parsed.ruleProvidersYAML,
           !ruleProvidersYAML.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            lines.append("rule-providers:")
            lines.append(scopeProviderPaths(in: ruleProvidersYAML, providerSubdir: resolvedSubdir))
        }

        // Rules order:
        // 1) control plane direct rules on top
        // 2) user's custom settings.rules
        // 3) unified Google Auth/Session rules (pin all login/OAuth domains to one exit group)
        // 4) subscription's rawRules
        lines.append("rules:")
        var emittedTopRules = Set<String>()
        for entry in controlPlaneDirects where emittedTopRules.insert(entry.rule).inserted {
            lines.append("  - \(try yamlQuote(entry.rule))")
        }
        for rule in customRules {
            if !emittedTopRules.insert(rule).inserted {
                continue
            }
            lines.append("  - \(try yamlQuote(rule))")
        }

        let googleAuthTarget = electGoogleAuthGroupName(in: parsed)
            ?? (primaryGroup != "GLOBAL" ? primaryGroup : nil)
        if let googleAuthTarget {
            for authRule in googleAuthSessionRules(target: googleAuthTarget) {
                if emittedTopRules.insert(authRule).inserted {
                    lines.append("  - \(try yamlQuote(authRule))")
                }
            }
        }

        var hasMatchRule = false
        for rule in parsed.rawRules {
            let normalizedRule = ensureIPCIDRNoResolve(rule)
            if emittedTopRules.contains(normalizedRule) {
                continue
            }
            let upper = normalizedRule.uppercased()
            if upper.hasPrefix("MATCH,") || upper.hasPrefix("FINAL,") {
                hasMatchRule = true
            }
            lines.append("  - \(try yamlQuote(normalizedRule))")
        }
        if !hasMatchRule {
            lines.append("  - \(try yamlQuote("MATCH,\(primaryGroup)"))")
        }

        return lines.joined(separator: "\n") + "\n"
    }

    // MARK: - Subscription Anti-Drift Ordering & Google Session Pinning

    private nonisolated static let airportInfoKeywords: [String] = [
        "traffic reset", "expire date", "expired:", "expire:", "expiring",
        "next reset", "days left", "remaining traffic", "traffic remaining",
        "data remaining", "used traffic", "traffic used",
        "official site", "official website", "latest url", "update sub", "sub update",
        "剩余流量", "已用流量", "流量剩余", "流量重置", "下次重置", "距离重置",
        "重置流量", "重置剩余", "套餐到期", "到期时间", "过期时间", "有效期至",
        "账号到期", "订阅到期", "最新网址", "最新官网", "官网地址", "官方群组",
        "防失联", "更新订阅", "订阅更新", "联系客服", "官网通知"
    ]

    private nonisolated static let airportQuotaRatioRegex = try? NSRegularExpression(
        pattern: #"(?i)\b\d+(?:\.\d+)?\s*(?:[kmgt]?i?b|[kmgt])\s*[|/]\s*\d+(?:\.\d+)?\s*(?:[kmgt]?i?b|[kmgt])\b"#
    )
    private nonisolated static let airportQuotaPipePrefixRegex = try? NSRegularExpression(
        pattern: #"(?i)(?:^|[\s:：|\[\(])\d+(?:\.\d+)?\s*(?:gb|tb|mb|g)\s*\|"#
    )
    private nonisolated static let airportExpireDateRegex = try? NSRegularExpression(
        pattern: #"(?i)\bexp(?:ire|ires|ired)?\s*[:：\-]?\s*\d{4}[-/.]\d{1,2}[-/.]\d{1,2}"#
    )
    private nonisolated static let standaloneAIGroupRegex = try? NSRegularExpression(
        pattern: #"(?:^|[^a-z0-9])ai(?:$|[^a-z0-9])"#
    )

    /// Returns true if a proxy name looks like an airport status/quota/expiry informational pseudo-node
    /// (e.g. `2.00 G | 500.00 G`, `Traffic Reset：12 Days Left`, `Expire Date: 2026-12-31`, `剩余流量: 99GB`).
    nonisolated static func isAirportInfoProxyName(_ name: String) -> Bool {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !isVirtualActionName(trimmed) else { return false }
        let lower = trimmed.lowercased()
        if airportInfoKeywords.contains(where: { lower.contains($0) }) {
            return true
        }
        let range = NSRange(trimmed.startIndex..<trimmed.endIndex, in: trimmed)
        if let regex = airportQuotaRatioRegex, regex.firstMatch(in: trimmed, options: [], range: range) != nil {
            return true
        }
        if let regex = airportQuotaPipePrefixRegex, regex.firstMatch(in: trimmed, options: [], range: range) != nil {
            return true
        }
        if let regex = airportExpireDateRegex, regex.firstMatch(in: trimmed, options: [], range: range) != nil {
            return true
        }
        return false
    }

    private nonisolated static let googleAuthSessionRuleSpecs: [(kind: String, domain: String)] = [
        ("DOMAIN", "accounts.google.com"),
        ("DOMAIN", "accounts.youtube.com"),
        ("DOMAIN", "oauth2.googleapis.com"),
        ("DOMAIN", "oauthaccountmanager.googleapis.com"),
        ("DOMAIN", "myaccount.google.com"),
        ("DOMAIN", "clients1.google.com"),
        ("DOMAIN", "clients2.google.com"),
        ("DOMAIN", "clients3.google.com"),
        ("DOMAIN", "clients4.google.com"),
        ("DOMAIN", "clients5.google.com"),
        ("DOMAIN", "clients6.google.com"),
        ("DOMAIN", "apis.google.com"),
        ("DOMAIN", "ssl.gstatic.com"),
        ("DOMAIN", "www.gstatic.com")
    ]

    private nonisolated static func googleAuthSessionRules(target: String) -> [String] {
        googleAuthSessionRuleSpecs.map { "\($0.kind),\($0.domain),\(target)" }
    }

    private nonisolated static func isRoutableNonBuiltinGroup(_ group: YGYAMLProxyGroup) -> Bool {
        if group.hasIncludeAll { return true }
        return group.proxies.contains { member in
            let trimmed = member.trimmingCharacters(in: .whitespacesAndNewlines)
            return !trimmed.isEmpty && !isVirtualActionName(trimmed)
        }
    }

    private nonisolated static func normalizedGroupText(_ name: String) -> String {
        let filtered = name.unicodeScalars.filter { scalar in
            CharacterSet.alphanumerics.contains(scalar)
                || scalar == " "
                || (scalar.value >= 0x4E00 && scalar.value <= 0x9FFF)
        }
        return String(String.UnicodeScalarView(filtered))
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
    }

    private nonisolated static func matchesStandaloneAI(_ lower: String) -> Bool {
        guard let regex = standaloneAIGroupRegex else { return false }
        let range = NSRange(lower.startIndex..<lower.endIndex, in: lower)
        return regex.firstMatch(in: lower, options: [], range: range) != nil
    }

    /// Finds the dedicated `Google` proxy group in a subscription when present, excluding sub-services like Voice/FCM/Scholar/AI.
    nonisolated static func electGoogleAuthGroupName(in parsed: YGYAMLSubscriptionParseResult) -> String? {
        let routable = parsed.proxyGroups.filter(isRoutableNonBuiltinGroup)
        // Priority 1: exact normalized name "google" / "谷歌" / "谷歌服务".
        if let exact = routable.first(where: { group in
            let norm = normalizedGroupText(group.name)
            return norm == "google" || norm == "谷歌" || norm == "谷歌服务"
        }) {
            return exact.name
        }
        // Priority 2: contains "google" / "谷歌" without sub-service qualifiers or direct/reject markers.
        let excludedTokens = [
            "voice", "fcm", "scholar", "pay", "gemini", "direct", "直连",
            "广告", "拦截", "adblock", "reject"
        ]
        if let matched = routable.first(where: { group in
            let lower = group.name.lowercased()
            guard lower.contains("google") || lower.contains("谷歌") else { return false }
            if matchesStandaloneAI(lower) { return false }
            return !excludedTokens.contains(where: { lower.contains($0) })
        }) {
            return matched.name
        }
        return nil
    }

    private nonisolated static func isExcludedUtilityGroupName(_ lower: String) -> Bool {
        if lower.contains("广告") || lower.contains("拦截") || lower.contains("adblock") || lower.contains("reject") {
            return true
        }
        if (lower.contains("直连") || lower.contains("direct"))
            && !lower.contains("代理") && !lower.contains("proxy") && !lower.contains("google") {
            return true
        }
        return false
    }

    nonisolated static func isStrictGoogleAccountGroupName(_ name: String) -> Bool {
        let lower = name.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !lower.isEmpty, !isExcludedUtilityGroupName(lower) else { return false }
        let tokens = ["google", "谷歌", "youtube", "油管", "scholar", "学术", "gemini", "gmail", "bard"]
        return tokens.contains(where: { lower.contains($0) })
    }

    nonisolated static func isGoogleEcosystemGroupName(_ name: String) -> Bool {
        let lower = name.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !lower.isEmpty, !isExcludedUtilityGroupName(lower) else { return false }
        if isStrictGoogleAccountGroupName(name) {
            return true
        }
        if matchesStandaloneAI(lower) {
            return true
        }
        let aiTokens = ["aigc", "人工智能", "openai", "chatgpt", "claude", "anthropic"]
        return aiTokens.contains(where: { lower.contains($0) })
    }

    private struct ParsedGroupYAMLBlock {
        let name: String
        let type: String
        var lines: [String]
        let proxiesHeaderLineIndex: Int?
        let proxiesItemRange: Range<Int>?
        let explicitProxies: [String]
        let hasDynamicInclude: Bool
    }

    private nonisolated static func decodeYAMLScalar(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespaces)
        if trimmed.hasPrefix("\""), trimmed.hasSuffix("\""),
           let data = trimmed.data(using: .utf8),
           let decoded = try? JSONSerialization.jsonObject(with: data, options: [.fragmentsAllowed]) as? String {
            return decoded
        }
        return unquoteYAMLValue(trimmed)
    }

    private nonisolated static func parseGroupYAMLBlocks(_ yaml: String) -> [ParsedGroupYAMLBlock] {
        let allLines = yaml.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
        var rawBlocks: [[String]] = []
        var current: [String] = []
        for line in allLines {
            if line.hasPrefix("  - name:") {
                if !current.isEmpty {
                    rawBlocks.append(current)
                }
                current = [line]
            } else {
                current.append(line)
            }
        }
        if !current.isEmpty {
            rawBlocks.append(current)
        }

        var blocks: [ParsedGroupYAMLBlock] = []
        blocks.reserveCapacity(rawBlocks.count)

        for blockLines in rawBlocks {
            guard let first = blockLines.first, first.hasPrefix("  - name:") else {
                blocks.append(ParsedGroupYAMLBlock(
                    name: "",
                    type: "",
                    lines: blockLines,
                    proxiesHeaderLineIndex: nil,
                    proxiesItemRange: nil,
                    explicitProxies: [],
                    hasDynamicInclude: false
                ))
                continue
            }
            let nameRaw = String(first.dropFirst("  - name:".count))
            let name = decodeYAMLScalar(nameRaw)
            var groupType = ""
            var proxiesHeaderIndex: Int?
            var proxiesItemsEnd: Int?
            var explicitProxies: [String] = []
            var hasDynamicInclude = false

            var i = 1
            while i < blockLines.count {
                let line = blockLines[i]
                if line.hasPrefix("    type:") {
                    groupType = decodeYAMLScalar(String(line.dropFirst("    type:".count))).lowercased()
                } else if line == "    proxies:" || line.hasPrefix("    proxies: ") {
                    proxiesHeaderIndex = i
                    var j = i + 1
                    while j < blockLines.count && blockLines[j].hasPrefix("      - ") {
                        let itemRaw = String(blockLines[j].dropFirst("      - ".count))
                        explicitProxies.append(decodeYAMLScalar(itemRaw))
                        j += 1
                    }
                    proxiesItemsEnd = j
                    i = j
                    continue
                } else if line == "    include-all: true" || line == "    include-all-proxies: true" {
                    hasDynamicInclude = true
                }
                i += 1
            }

            let range: Range<Int>? = {
                guard let header = proxiesHeaderIndex, let end = proxiesItemsEnd else { return nil }
                return (header + 1)..<end
            }()

            blocks.append(ParsedGroupYAMLBlock(
                name: name,
                type: groupType,
                lines: blockLines,
                proxiesHeaderLineIndex: proxiesHeaderIndex,
                proxiesItemRange: range,
                explicitProxies: explicitProxies,
                hasDynamicInclude: hasDynamicInclude
            ))
        }
        return blocks
    }

    private nonisolated static func demoteAirportInfoProxies(
        in members: [String],
        groupNames: Set<String>
    ) -> [String] {
        var real: [String] = []
        var info: [String] = []
        var seen = Set<String>()
        for member in members where seen.insert(member).inserted {
            if !groupNames.contains(member) && !isVirtualActionName(member) && isAirportInfoProxyName(member) {
                info.append(member)
            } else {
                real.append(member)
            }
        }
        guard !real.isEmpty else { return members }
        return real + info
    }

    private nonisolated static func moveMemberToFront(
        _ target: String,
        in members: [String],
        groupNames: Set<String>
    ) -> [String] {
        let base = demoteAirportInfoProxies(in: members, groupNames: groupNames)
        var result: [String] = [target]
        result.reserveCapacity(base.count + 1)
        for item in base where item != target {
            result.append(item)
        }
        return result
    }

    nonisolated static func wouldCreateGroupCycle(
        group: String,
        candidate: String,
        chosenFirstByGroup: [String: String]
    ) -> Bool {
        if group == candidate { return true }
        var cursor = candidate
        var visited: Set<String> = [group]
        while !cursor.isEmpty {
            if !visited.insert(cursor).inserted {
                return cursor == group
            }
            guard let next = chosenFirstByGroup[cursor], !next.isEmpty else {
                return false
            }
            cursor = next
        }
        return false
    }

    private nonisolated static func rewriteSubscriptionProxyGroupsYAML(
        parsed: YGYAMLSubscriptionParseResult,
        savedGroupSelections: [String: String]
    ) throws -> String {
        var blocks = parseGroupYAMLBlocks(parsed.proxyGroupsYAML)
        guard !blocks.isEmpty else { return parsed.proxyGroupsYAML }

        let allGroupNames = parsed.proxyGroupNames
        let allStaticProxyNames = Set(parsed.proxies.map(\.proxyName))
        let parsedGroupByName = Dictionary(uniqueKeysWithValues: parsed.proxyGroups.map { ($0.name, $0) })
        let primaryGroup = parsed.primaryGroupName
        let googleGroup = electGoogleAuthGroupName(in: parsed)

        func isValidStaticTarget(_ target: String, for block: ParsedGroupYAMLBlock) -> Bool {
            guard !target.isEmpty, target != block.name else { return false }
            if block.explicitProxies.contains(target) {
                return true
            }
            if block.hasDynamicInclude,
               parsedGroupByName[block.name]?.proxies.contains(target) == true,
               (allStaticProxyNames.contains(target) || allGroupNames.contains(target) || isVirtualActionName(target)) {
                return true
            }
            return false
        }

        func firstRealDynamicCandidate(for block: ParsedGroupYAMLBlock) -> String? {
            guard block.hasDynamicInclude,
                  let preview = parsedGroupByName[block.name]?.proxies,
                  !preview.isEmpty else {
                return nil
            }
            let hasAnyInfoNode = preview.contains {
                !allGroupNames.contains($0) && !isVirtualActionName($0) && isAirportInfoProxyName($0)
            }
            guard hasAnyInfoNode else { return nil }
            return preview.first { candidate in
                candidate != block.name
                    && (allStaticProxyNames.contains(candidate) || allGroupNames.contains(candidate))
                    && !isAirportInfoProxyName(candidate)
            }
        }

        // Seed default first-hop mapping for cycle detection.
        var chosenFirstByGroup: [String: String] = [:]
        for block in blocks where !block.name.isEmpty {
            let demoted = demoteAirportInfoProxies(in: block.explicitProxies, groupNames: allGroupNames)
            if let first = demoted.first {
                chosenFirstByGroup[block.name] = first
            } else if let previewFirst = parsedGroupByName[block.name]?.proxies.first(where: {
                !isAirportInfoProxyName($0)
            }) {
                chosenFirstByGroup[block.name] = previewFirst
            }
        }

        var updatedExplicitProxies: [Int: [String]] = [:]

        func applyChoice(at index: Int, preferredTarget: String?) {
            let block = blocks[index]
            let newList: [String]
            if let target = preferredTarget, !target.isEmpty {
                newList = moveMemberToFront(target, in: block.explicitProxies, groupNames: allGroupNames)
                updatedExplicitProxies[index] = newList
                chosenFirstByGroup[block.name] = target
                return
            }
            if !block.explicitProxies.isEmpty {
                let demoted = demoteAirportInfoProxies(in: block.explicitProxies, groupNames: allGroupNames)
                if demoted != block.explicitProxies {
                    updatedExplicitProxies[index] = demoted
                }
                if let first = demoted.first {
                    chosenFirstByGroup[block.name] = first
                }
            } else if let fallbackReal = firstRealDynamicCandidate(for: block) {
                updatedExplicitProxies[index] = [fallbackReal]
                chosenFirstByGroup[block.name] = fallbackReal
            }
        }

        func isSelectBlock(_ block: ParsedGroupYAMLBlock) -> Bool {
            block.type == "select" || block.type == "selector"
        }

        var processedIndices = Set<Int>()

        // Phase 1: Primary group first so downstream Google/AI/YouTube/Scholar groups can align with it.
        var primaryEffectiveFirst: String?
        if let primaryIdx = blocks.firstIndex(where: { $0.name == primaryGroup }) {
            let block = blocks[primaryIdx]
            if isSelectBlock(block) {
                let saved = savedGroupSelections[primaryGroup]?.trimmingCharacters(in: .whitespacesAndNewlines)
                let chosen = (saved.flatMap { isValidStaticTarget($0, for: block) ? $0 : nil })
                applyChoice(at: primaryIdx, preferredTarget: chosen)
                processedIndices.insert(primaryIdx)
            }
            primaryEffectiveFirst = chosenFirstByGroup[primaryGroup]
        }

        // Phase 2: Dedicated Google group (if distinct from primaryGroup).
        var googleHasExplicitSelection = false
        var googleEffectiveFirst: String?
        if let gName = googleGroup, gName != primaryGroup,
           let googleIdx = blocks.firstIndex(where: { $0.name == gName }) {
            let block = blocks[googleIdx]
            if isSelectBlock(block) {
                let saved = savedGroupSelections[gName]?.trimmingCharacters(in: .whitespacesAndNewlines)
                if let saved, isValidStaticTarget(saved, for: block) {
                    applyChoice(at: googleIdx, preferredTarget: saved)
                    googleHasExplicitSelection = true
                } else {
                    let candidates = [primaryGroup, primaryEffectiveFirst].compactMap { $0 }
                    let aligned = candidates.first { candidate in
                        !isVirtualActionName(candidate)
                            && !isAirportInfoProxyName(candidate)
                            && isValidStaticTarget(candidate, for: block)
                            && !wouldCreateGroupCycle(group: gName, candidate: candidate, chosenFirstByGroup: chosenFirstByGroup)
                    }
                    applyChoice(at: googleIdx, preferredTarget: aligned)
                }
                processedIndices.insert(googleIdx)
            }
            googleEffectiveFirst = chosenFirstByGroup[gName]
        }

        // Phase 3: Remaining select groups.
        for idx in blocks.indices where !processedIndices.contains(idx) {
            let block = blocks[idx]
            guard !block.name.isEmpty, isSelectBlock(block) else { continue }

            let saved = savedGroupSelections[block.name]?.trimmingCharacters(in: .whitespacesAndNewlines)
            if let saved, isValidStaticTarget(saved, for: block) {
                applyChoice(at: idx, preferredTarget: saved)
                continue
            }

            if isGoogleEcosystemGroupName(block.name) {
                let candidates: [String]
                if let gName = googleGroup, googleHasExplicitSelection, isStrictGoogleAccountGroupName(block.name) {
                    candidates = [gName, googleEffectiveFirst, primaryGroup, primaryEffectiveFirst].compactMap { $0 }
                } else {
                    candidates = [primaryGroup, primaryEffectiveFirst, googleGroup].compactMap { $0 }
                }
                let aligned = candidates.first { candidate in
                    !isVirtualActionName(candidate)
                        && !isAirportInfoProxyName(candidate)
                        && isValidStaticTarget(candidate, for: block)
                        && !wouldCreateGroupCycle(group: block.name, candidate: candidate, chosenFirstByGroup: chosenFirstByGroup)
                }
                applyChoice(at: idx, preferredTarget: aligned)
            } else {
                applyChoice(at: idx, preferredTarget: nil)
            }
        }

        // Apply rewritten `proxies:` sections back to each YAML block while preserving all other fields verbatim.
        for (idx, newMembers) in updatedExplicitProxies {
            var blockLines = blocks[idx].lines
            let formattedItems = try newMembers.map { "      - \(try yamlQuote($0))" }
            if let headerIdx = blocks[idx].proxiesHeaderLineIndex,
               let itemRange = blocks[idx].proxiesItemRange {
                blockLines[headerIdx] = "    proxies:"
                blockLines.replaceSubrange(itemRange, with: formattedItems)
            } else {
                let insertAfter = blockLines.firstIndex(where: { $0.hasPrefix("    type:") }) ?? 0
                let insertPos = min(insertAfter + 1, blockLines.count)
                blockLines.insert(contentsOf: ["    proxies:"] + formattedItems, at: insertPos)
            }
            blocks[idx].lines = blockLines
        }

        return blocks.flatMap(\.lines).joined(separator: "\n")
    }

    private nonisolated static func formatCustomRulesForSubscription(
        _ rules: [YGRule],
        proxyAction: String
    ) throws -> [String] {
        var result: [String] = []
        result.reserveCapacity(rules.count)
        for rule in rules {
            let value = rule.value.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !value.isEmpty else { continue }
            guard !value.unicodeScalars.contains(where: { $0.value < 0x20 || $0.value == 0x7F }),
                  !value.contains(",") else {
                throw YGTunnelError("自定义规则「\(value)」包含不支持的字符。")
            }
            let action = rule.action.lowercased() == "direct" ? "DIRECT" : proxyAction
            switch rule.kind.lowercased() {
            case "cidr":
                let parts = value.split(separator: "/", omittingEmptySubsequences: false)
                guard parts.count == 2, let prefix = Int(parts[1]) else {
                    throw YGTunnelError("IP 网段规则格式无效：\(value)")
                }
                let address = String(parts[0])
                if IPv6Address(address) != nil, (0...128).contains(prefix) {
                    result.append("IP-CIDR6,\(value),\(action),no-resolve")
                } else if IPv4Address(address) != nil, (0...32).contains(prefix) {
                    result.append("IP-CIDR,\(value),\(action),no-resolve")
                } else {
                    throw YGTunnelError("IP 网段规则格式无效：\(value)")
                }
            default:
                let cleaned = value.trimmingCharacters(in: CharacterSet(charactersIn: "."))
                guard !cleaned.isEmpty,
                      cleaned.range(of: #"^[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*$"#, options: .regularExpression) != nil else {
                    throw YGTunnelError("域名后缀规则格式无效：\(value)")
                }
                result.append("DOMAIN-SUFFIX,\(cleaned.lowercased()),\(action)")
            }
        }
        return result
    }

    nonisolated static func makeSubscriptionRuleSnapshot(
        subscriptionID: String,
        parsed: YGYAMLSubscriptionParseResult,
        customRules: [String] = []
    ) -> YGRuleSnapshot {
        let allLines = customRules + parsed.rawRules
        let items: [YGRuleSnapshot.Rule] = allLines.enumerated().compactMap { index, line in
            let parts = line.split(separator: ",", omittingEmptySubsequences: false).map {
                $0.trimmingCharacters(in: .whitespaces)
            }
            guard let rawKind = parts.first?.uppercased(), !rawKind.isEmpty else { return nil }
            let kind = (rawKind == "FINAL") ? "MATCH" : rawKind

            let parsedCondition: String
            let rawAction: String
            if kind == "MATCH" {
                if parts.count == 2, !parts[1].isEmpty {
                    parsedCondition = "其余请求"
                    rawAction = parts[1]
                } else if parts.count == 3, parts[1].isEmpty, !parts[2].isEmpty {
                    parsedCondition = "其余请求"
                    rawAction = parts[2]
                } else {
                    return nil
                }
            } else if complexRuleKinds.contains(kind) {
                guard parts.count >= 3 else { return nil }
                rawAction = parts[parts.count - 1]
                parsedCondition = parts[1..<(parts.count - 1)].joined(separator: ",").trimmingCharacters(in: .whitespaces)
                guard !parsedCondition.isEmpty, !rawAction.isEmpty else { return nil }
            } else {
                guard parts.count >= 3 else { return nil }
                let base = parts[1]
                rawAction = parts[2]
                guard !base.isEmpty, !rawAction.isEmpty else { return nil }
                let opts = parts.dropFirst(3).filter { !$0.isEmpty }
                parsedCondition = opts.isEmpty ? base : ([base] + opts).joined(separator: ",")
            }

            let upperAction = rawAction.uppercased()
            let action = YGRuleSnapshot.Action(rawValue: upperAction) ?? .proxy
            let displayCondition: String
            if action == .proxy && upperAction != "YG" {
                displayCondition = "\(parsedCondition) → \(rawAction)"
            } else {
                displayCondition = parsedCondition
            }
            let searchText = "\(index + 1) \(kind) \(parsedCondition) \(rawAction) \(action.title)".lowercased()
            return YGRuleSnapshot.Rule(
                id: index + 1,
                kind: kind,
                condition: displayCondition,
                action: action,
                searchText: searchText
            )
        }
        return YGRuleSnapshot(source: "subscription:\(subscriptionID)", aiEnabled: nil, rules: items)
    }

    nonisolated static func isGroupInPrimaryChain(
        targetGroup: String,
        primaryGroup: String,
        groupNowMap: [String: String]
    ) -> Bool {
        var cursor = primaryGroup
        var visited = Set<String>()
        while !cursor.isEmpty, visited.insert(cursor).inserted {
            if cursor == targetGroup {
                return true
            }
            guard let next = groupNowMap[cursor], !next.isEmpty else {
                break
            }
            cursor = next
        }
        return false
    }

    /// Appends `,no-resolve` to `IP-CIDR` / `IP-CIDR6` rules that omit it so rule evaluation
    /// never stalls on a premature local DNS lookup for non-IP domain requests.
    nonisolated static func ensureIPCIDRNoResolve(_ rule: String) -> String {
        let trimmed = rule.trimmingCharacters(in: .whitespacesAndNewlines)
        let upper = trimmed.uppercased()
        guard upper.hasPrefix("IP-CIDR,") || upper.hasPrefix("IP-CIDR6,") else {
            return rule
        }
        let parts = trimmed.split(separator: ",", omittingEmptySubsequences: false).map {
            $0.trimmingCharacters(in: .whitespaces)
        }
        guard parts.count >= 3 else {
            return rule
        }
        if parts.dropFirst(3).contains(where: { $0.lowercased() == "no-resolve" }) {
            return trimmed
        }
        return "\(trimmed),no-resolve"
    }

    /// Built-in custom control-plane domains forced DIRECT while connected.
    /// NOTE: `vpn.zelya.ai` and `*.workers.dev` are intentionally excluded so connected traffic routes
    /// through the proxy for low-latency overseas Cloudflare edge access (~26-30ms), while disconnected
    /// login/sync continues to connect directly to `vpn.zelya.ai`.
    nonisolated static let defaultDirectControlPlaneHosts: [String] = []

    /// Derives a top-priority DIRECT rule and optional fake-ip-filter host for control-plane endpoints
    /// (private custom domains, localhost, *.local, and private/loopback IPs; excludes `vpn.zelya.ai` and `*.workers.dev`).
    nonisolated static func controlPlaneDirectRule(for serverURL: String) -> (rule: String, fakeIPFilterHost: String?)? {
        let trimmed = serverURL.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty,
              let components = URLComponents(string: trimmed),
              let rawHost = components.host else {
            return nil
        }
        let cleanHost = stripIPv6Brackets(rawHost.trimmingCharacters(in: .whitespacesAndNewlines)).lowercased()
        guard !cleanHost.isEmpty,
              !cleanHost.contains(where: { $0.isWhitespace || $0 == "," || $0 == "\n" || $0 == "\r" }) else {
            return nil
        }
        if let v4 = IPv4Address(cleanHost) {
            guard isPrivateOrLoopbackIPv4(v4) else { return nil }
            return ("IP-CIDR,\(cleanHost)/32,DIRECT,no-resolve", nil)
        }
        if let v6 = IPv6Address(cleanHost) {
            guard isPrivateOrLoopbackIPv6(v6) else { return nil }
            return ("IP-CIDR6,\(cleanHost)/128,DIRECT,no-resolve", nil)
        }
        if cleanHost == "vpn.zelya.ai" || cleanHost == "workers.dev" || cleanHost.hasSuffix(".workers.dev") {
            return nil
        }
        guard isValidDomainHostname(cleanHost) else {
            return nil
        }
        return ("DOMAIN,\(cleanHost),DIRECT", cleanHost)
    }

    /// Returns deduplicated top-priority DIRECT rules and fake-ip-filter hosts for both the active
    /// `controlPlaneURL` (when directly reachable) and built-in direct control-plane domains (`vpn.zelya.ai`).
    nonisolated static func controlPlaneDirectRules(for serverURL: String?) -> [(rule: String, fakeIPFilterHost: String?)] {
        var entries: [(rule: String, fakeIPFilterHost: String?)] = []
        var seenRules = Set<String>()
        if let serverURL, let entry = controlPlaneDirectRule(for: serverURL) {
            if seenRules.insert(entry.rule).inserted {
                entries.append(entry)
            }
        }
        for host in defaultDirectControlPlaneHosts {
            let rule = "DOMAIN,\(host),DIRECT"
            if seenRules.insert(rule).inserted {
                entries.append((rule: rule, fakeIPFilterHost: host))
            }
        }
        return entries
    }

    private nonisolated static func isPrivateOrLoopbackIPv4(_ address: IPv4Address) -> Bool {
        let b = [UInt8](address.rawValue)
        guard b.count == 4 else { return false }
        if b[0] == 127 || b[0] == 10 { return true }
        if b[0] == 172 && (16...31).contains(b[1]) { return true }
        if b[0] == 192 && b[1] == 168 { return true }
        if b[0] == 169 && b[1] == 254 { return true }
        return false
    }

    private nonisolated static func isPrivateOrLoopbackIPv6(_ address: IPv6Address) -> Bool {
        let b = [UInt8](address.rawValue)
        guard b.count == 16 else { return false }
        let isLoopback = b[0..<15].allSatisfy { $0 == 0 } && b[15] == 1
        let isULA = (b[0] & 0xfe) == 0xfc
        let isLinkLocal = b[0] == 0xfe && (b[1] & 0xc0) == 0x80
        return isLoopback || isULA || isLinkLocal
    }

    private nonisolated static func isValidDomainHostname(_ host: String) -> Bool {
        guard !host.isEmpty, host.count <= 253, !host.hasPrefix("."), !host.hasSuffix(".") else {
            return false
        }
        let labels = host.split(separator: ".", omittingEmptySubsequences: false)
        guard !labels.isEmpty else { return false }
        for label in labels {
            guard !label.isEmpty, label.count <= 63,
                  !label.hasPrefix("-"), !label.hasSuffix("-") else {
                return false
            }
            for scalar in label.unicodeScalars {
                let v = scalar.value
                let isLower = v >= 97 && v <= 122
                let isDigit = v >= 48 && v <= 57
                let isHyphen = v == 45
                guard isLower || isDigit || isHyphen else {
                    return false
                }
            }
        }
        return true
    }

    private func writeConfigFile(_ yaml: String, to destination: URL) throws {
        let fm = FileManager.default
        let dir = destination.deletingLastPathComponent()
        let tempURL = dir.appendingPathComponent(".config-\(UUID().uuidString).tmp")
        guard fm.createFile(atPath: tempURL.path, contents: nil, attributes: [.posixPermissions: 0o600]) else {
            throw YGTunnelError("无法写入运行时配置文件。")
        }
        do {
            try Data(yaml.utf8).write(to: tempURL, options: [])
            _ = Darwin.chmod(tempURL.path, mode_t(0o600))
            if fm.fileExists(atPath: destination.path) {
                _ = try fm.replaceItemAt(destination, withItemAt: tempURL)
            } else {
                try fm.moveItem(at: tempURL, to: destination)
            }
            _ = Darwin.chmod(destination.path, mode_t(0o600))
        } catch {
            try? fm.removeItem(at: tempURL)
            throw YGTunnelError("写入代理配置文件失败：\(error.localizedDescription)")
        }
    }

    // MARK: - Health, Traffic, Delay & Exit IP Monitors

    private func startMonitors() {
        cancelMonitors()
        guard let socketPath = controlSocketPath else { return }

        trafficTask = Task { [weak self] in
            var consecutiveVersionFailures = 0
            var lastSelfHealAt: TimeInterval = 0
            while !Task.isCancelled {
                guard let self, !self.stopping else { return }
                let failed = await Self.streamTraffic(socketPath: socketPath) { [weak self] tick in
                    Task { @MainActor [weak self] in
                        guard let self, !self.stopping else { return }
                        if let downTotal = tick.downTotal {
                            self.currentProcessRxBytes = downTotal
                        } else if let down = tick.down {
                            self.currentProcessRxBytes &+= down
                        }
                        if let upTotal = tick.upTotal {
                            self.currentProcessTxBytes = upTotal
                        } else if let up = tick.up {
                            self.currentProcessTxBytes &+= up
                        }
                        self.lastSample.rxBytes = self.baseRxBytes + self.currentProcessRxBytes
                        self.lastSample.txBytes = self.baseTxBytes + self.currentProcessTxBytes
                        self.lastSample.rxRate = tick.down.map(Double.init)
                        self.lastSample.txRate = tick.up.map(Double.init)
                        if self.isUIVisible {
                            self.publish()
                        }
                    }
                }
                guard !Task.isCancelled, !self.stopping else { return }
                if failed {
                    if self.changing {
                        try? await Task.sleep(for: .milliseconds(500))
                        continue
                    }
                    let controllerAlive: Bool
                    if let resp = try? await Self.unixHTTPRequest(
                        socketPath: socketPath,
                        method: "GET",
                        path: "/version",
                        body: nil,
                        timeout: 2.0
                    ), resp.statusCode == 200 {
                        controllerAlive = true
                    } else {
                        controllerAlive = false
                    }
                    guard !Task.isCancelled, !self.stopping else { return }
                    if controllerAlive {
                        consecutiveVersionFailures = 0
                        try? await Task.sleep(for: .milliseconds(500))
                        continue
                    }

                    consecutiveVersionFailures += 1
                    Self.log.warning("traffic stream stalled and /version probe failed count=\(consecutiveVersionFailures)")
                    if self.runningUnderHelper && !self.changing {
                        let alive = await YGTunHelper.helperStatus()
                        if !alive && !self.stopping && !self.changing {
                            self.failure = "TUN 代理核心已意外退出，请重新连接。"
                            self.stop(.policyExit)
                            return
                        }
                    }
                    if consecutiveVersionFailures >= 3 && !self.stopping && !self.changing {
                        let nowUptime = ProcessInfo.processInfo.systemUptime
                        if nowUptime - lastSelfHealAt >= 120.0 {
                            lastSelfHealAt = nowUptime
                            let healed = await self.selfHealHungCore()
                            guard !Task.isCancelled, !self.stopping else { return }
                            if healed {
                                consecutiveVersionFailures = 0
                                try? await Task.sleep(for: .milliseconds(300))
                                continue
                            }
                        }
                        self.failure = "代理核心无响应，请重新连接。"
                        self.stop(.policyExit)
                        return
                    }
                    let retryDelay: Duration = consecutiveVersionFailures == 1 ? .milliseconds(500) : .seconds(2)
                    try? await Task.sleep(for: retryDelay)
                } else {
                    consecutiveVersionFailures = 0
                    try? await Task.sleep(for: .milliseconds(500))
                }
            }
        }

        latencyTask = Task { [weak self] in
            while !Task.isCancelled {
                guard let self, !self.stopping else { return }
                let succeeded = await self.performLatencyProbe(socketPath: socketPath)
                let hasExit = self.lastSample.exitIP?.isEmpty == false
                let intervalSeconds: Int
                if !succeeded || !hasExit {
                    intervalSeconds = 2
                } else {
                    intervalSeconds = self.isUIVisible ? 8 : 30
                }
                // Sleep in 2s slices so opening the UI wakes up quickly instead of waiting a full 30s.
                var slept = 0
                while slept < intervalSeconds && !Task.isCancelled {
                    try? await Task.sleep(for: .seconds(min(2, intervalSeconds - slept)))
                    slept += 2
                    if intervalSeconds > 8 && self.isUIVisible && slept >= 8 {
                        break
                    }
                }
            }
        }

        scheduleExitRefresh()
    }

    private func scheduleExitRefresh() {
        exitIPTask?.cancel()
        exitIPTask = Task { [weak self] in
            // Give the proxy listener a brief moment on initial start.
            try? await Task.sleep(for: .milliseconds(350))
            while !Task.isCancelled {
                guard let self, !self.stopping else { return }
                let verified = await self.performExitIPProbe()
                let delaySeconds = verified ? 300 : 5
                try? await Task.sleep(for: .seconds(delaySeconds))
            }
        }
    }

    private func selfHealHungCore() async -> Bool {
        guard !stopping, !changing,
              let runtimeDir = workDirURL,
              let configURL = configFileURL,
              let socketPath = controlSocketPath,
              let runtimeSettings = effectiveRuntimeSettings ?? routing else {
            return false
        }
        Self.log.error("mihomo controller unresponsive for 3 consecutive probes; attempting in-place core restart")
        changing = true
        defer {
            changing = false
            publish()
        }
        let useHelper = runningUnderHelper || runtimeSettings.tunEnabled
        let oldPorts = listeningPorts(for: runtimeSettings)
        baseRxBytes += currentProcessRxBytes
        baseTxBytes += currentProcessTxBytes
        currentProcessRxBytes = 0
        currentProcessTxBytes = 0

        await stopMihomoInstance()
        try? await waitForPortsRelease(oldPorts, timeout: 3.0)
        guard !stopping else { return false }

        do {
            try await launchMihomo(
                settings: runtimeSettings,
                useHelper: useHelper,
                workDir: runtimeDir,
                configURL: configURL,
                controlSocket: socketPath
            )
            if runtimeSettings.tunEnabled {
                await YGTunHelper.flushDNSCache()
            }
            if let parsed = activeSubscriptionParsed {
                await Self.replaySavedGroupSelections(
                    socketPath: socketPath,
                    parsed: parsed,
                    selections: activeSubscriptionGroupSelections
                )
            }
            consecutiveProbeFailures = 0
            lastSample.consecutiveProbeFailures = 0
            Self.log.notice("in-place mihomo core self-heal succeeded")
            return true
        } catch {
            Self.log.error("in-place mihomo core self-heal failed: \(error.localizedDescription, privacy: .public)")
            return false
        }
    }

    private func cancelMonitors() {
        trafficTask?.cancel()
        trafficTask = nil
        latencyTask?.cancel()
        latencyTask = nil
        exitIPTask?.cancel()
        exitIPTask = nil
        manualProbeTask?.cancel()
        manualProbeTask = nil
        wakeTask?.cancel()
        wakeTask = nil
    }

    private func substituteTimeWaitPorts(in settings: YGSettings, preserving ownedPorts: Set<Int> = []) -> YGSettings {
        var adjusted = settings
        var reserved = Set<Int>()
        func pickPort(_ preferred: Int?) -> Int? {
            guard let preferred else { return nil }
            if (ownedPorts.contains(preferred) || ClashControl.isPortAvailable(preferred)) && !reserved.contains(preferred) {
                reserved.insert(preferred)
                return preferred
            }
            for offset in 1...40 {
                let candidate = preferred + offset
                if candidate <= 65535 && !reserved.contains(candidate) && (ownedPorts.contains(candidate) || ClashControl.isPortAvailable(candidate)) {
                    reserved.insert(candidate)
                    return candidate
                }
            }
            if let ephemeral = Self.allocateLoopbackPort(excluding: reserved) {
                reserved.insert(ephemeral)
                return ephemeral
            }
            return preferred
        }
        adjusted.mixedPort = pickPort(settings.mixedPort)
        adjusted.httpPort = pickPort(settings.httpPort)
        adjusted.socksPort = pickPort(settings.socksPort)
        return adjusted
    }

    @discardableResult
    private func performLatencyProbe(
        socketPath: String,
        timeoutMS: Int = 5000,
        singleURL: Bool = false
    ) async -> Bool {
        guard !stopping, !changing else { return false }
        let measuredAt = Int64(Date().timeIntervalSince1970 * 1000)
        let targetName = primaryProbeProxyName
        do {
            let delayMS = try await Self.fetchProxyDelay(
                socketPath: socketPath,
                proxyName: targetName,
                timeoutMS: timeoutMS,
                singleURL: singleURL
            )
            guard !stopping else { return false }
            consecutiveProbeFailures = 0
            lastSample.consecutiveProbeFailures = 0
            lastSample.latencyMS = Double(delayMS)
            lastSample.latencyMeasuredAt = measuredAt
            lastSample.handshake = Int64(Date().timeIntervalSince1970)
            if lastSample.error?.contains("gateway") == true {
                lastSample.error = nil
            }
            publish()
            return true
        } catch {
            guard !stopping else { return false }
            if error is CancellationError || Task.isCancelled {
                return false
            }
            consecutiveProbeFailures += 1
            lastSample.consecutiveProbeFailures = consecutiveProbeFailures
            lastSample.latencyMS = -1
            lastSample.latencyMeasuredAt = measuredAt
            lastSample.error = "gateway delay probe failed"
            publish()
            return false
        }
    }

    @discardableResult
    private func performExitIPProbe() async -> Bool {
        guard !stopping, !changing, let settings = routing else { return false }
        let proxyArgument: String?
        if let probePort = exitProbePort {
            proxyArgument = "http://127.0.0.1:\(probePort)"
        } else if settings.proxyEnabled, let httpPort = settings.effectiveHTTPPort {
            proxyArgument = "http://127.0.0.1:\(httpPort)"
        } else if settings.proxyEnabled, let socksPort = settings.effectiveSOCKSPort {
            proxyArgument = "socks5h://127.0.0.1:\(socksPort)"
        } else if settings.tunEnabled {
            proxyArgument = nil
        } else {
            return false
        }

        let result = await Task.detached(priority: .utility) {
            Self.probeExitIP(proxyURL: proxyArgument)
        }.value

        guard !stopping else { return false }
        let nowMS = Int64(Date().timeIntervalSince1970 * 1000)
        lastSample.exitMeasuredAt = nowMS

        if let ip = result.ip {
            lastSample.exitIP = ip
            lastSample.exitProbe = result.detail
            if lastSample.error?.contains("exit IP") == true {
                lastSample.error = nil
            }
            publish()
            return true
        } else {
            // Preserve existing verified exitIP and keep tunnel alive when a periodic check fails.
            lastSample.exitProbe = result.detail
            if lastSample.error == nil {
                lastSample.error = "exit IP probe failed"
            }
            publish()
            return false
        }
    }

    private nonisolated static func allocateLoopbackPort(excluding excluded: Set<Int>) -> Int? {
        for _ in 0..<8 {
            let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
            guard fd >= 0 else { return nil }
            var addr = sockaddr_in()
            addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            addr.sin_family = sa_family_t(AF_INET)
            addr.sin_port = 0
            addr.sin_addr.s_addr = inet_addr("127.0.0.1")
            let bound = withUnsafePointer(to: &addr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
            var assigned = sockaddr_in()
            var length = socklen_t(MemoryLayout<sockaddr_in>.size)
            let named = bound == 0 ? withUnsafeMutablePointer(to: &assigned) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.getsockname(fd, $0, &length)
                }
            } : -1
            Darwin.close(fd)
            if named == 0 {
                let port = Int(UInt16(bigEndian: assigned.sin_port))
                if (1024...65535).contains(port) && !excluded.contains(port) {
                    return port
                }
            }
        }
        return nil
    }

    private nonisolated static func probeExitIP(proxyURL: String?) -> (ip: String?, detail: String) {
        if let traceBody = runCurl(url: "https://1.1.1.1/cdn-cgi/trace", proxyURL: proxyURL),
           let ip = parseCloudflareTraceIP(traceBody) {
            return (ip, "cloudflare-trace")
        }
        if let ipifyBody = runCurl(url: "https://api.ipify.org", proxyURL: proxyURL),
           let ip = parsePlainIP(ipifyBody) {
            return (ip, "ipify")
        }
        return (nil, "exit-probe-failed")
    }

    private nonisolated static func runCurl(url: String, proxyURL: String?) -> String? {
        let process = Process()
        let output = Pipe()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/curl")
        var args = ["-qfsS", "--max-time", "8", "--connect-timeout", "5"]
        if let proxyURL {
            args += ["--noproxy", "", "--proxy", proxyURL]
        } else {
            args += ["--noproxy", "*"]
        }
        args.append(url)
        process.arguments = args
        process.environment = ["PATH": "/usr/bin:/bin", "LANG": "C"]
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = output
        process.standardError = FileHandle.nullDevice
        do {
            try process.run()
        } catch {
            return nil
        }
        let data = (try? output.fileHandleForReading.readToEnd()) ?? Data()
        process.waitUntilExit()
        guard process.terminationStatus == 0 else { return nil }
        return String(data: data, encoding: .utf8)
    }

    private nonisolated static func parseCloudflareTraceIP(_ body: String) -> String? {
        for rawLine in body.split(whereSeparator: \.isNewline) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("ip=") {
                let candidate = String(line.dropFirst(3)).trimmingCharacters(in: .whitespaces)
                if isValidIP(candidate) {
                    return candidate
                }
            }
        }
        return nil
    }

    private nonisolated static func parsePlainIP(_ body: String) -> String? {
        let candidate = body.trimmingCharacters(in: .whitespacesAndNewlines)
        return isValidIP(candidate) ? candidate : nil
    }

    private nonisolated static func isValidIP(_ value: String) -> Bool {
        !value.isEmpty && (IPv4Address(value) != nil || IPv6Address(value) != nil)
    }

    // MARK: - Mihomo Controller Unix Socket HTTP Client

    private nonisolated static let pathSegmentAllowed: CharacterSet = {
        var set = CharacterSet.urlPathAllowed
        set.remove(charactersIn: "/?#%")
        return set
    }()

    private nonisolated static func encodePathSegment(_ value: String) -> String {
        value.addingPercentEncoding(withAllowedCharacters: pathSegmentAllowed) ?? value
    }

    private struct MihomoProxiesEnvelope: Decodable {
        struct ProxyHistoryItem: Decodable {
            let delay: Int?
        }

        struct ProxyItem: Decodable {
            let name: String?
            let type: String?
            let now: String?
            let all: [String]?
            let history: [ProxyHistoryItem]?
        }

        let proxies: [String: ProxyItem]
    }

    private nonisolated static func selectGlobalProxy(socketPath: String, proxyName: String) async throws {
        try await putProxySelection(socketPath: socketPath, group: "GLOBAL", proxy: proxyName)
    }

    private nonisolated static func putProxySelection(
        socketPath: String,
        group: String,
        proxy: String
    ) async throws {
        let encodedGroup = encodePathSegment(group)
        let payload = try JSONSerialization.data(withJSONObject: ["name": proxy])
        let response = try await unixHTTPRequest(
            socketPath: socketPath,
            method: "PUT",
            path: "/proxies/\(encodedGroup)",
            body: payload,
            timeout: 4.0
        )
        guard (200...299).contains(response.statusCode) else {
            throw YGTunnelError("无法将代理组「\(group)」切换到「\(proxy)」（HTTP \(response.statusCode)）。")
        }
    }

    private struct MihomoConnectionsEnvelope: Decodable {
        struct ConnectionItem: Decodable {
            let id: String?
            let chains: [String]?
        }

        let connections: [ConnectionItem]?
    }

    /// Parses Mihomo `GET /connections` JSON and returns unique non-empty connection IDs
    /// whose `chains` array contains the exact proxy group name.
    nonisolated static func connectionIDsMatchingGroup(
        _ group: String,
        from connectionsJSON: Data
    ) -> [String] {
        guard !group.isEmpty else { return [] }
        return connectionIDsMatchingGroups([group], from: connectionsJSON)
    }

    /// Parses Mihomo `GET /connections` JSON and returns unique non-empty connection IDs
    /// whose `chains` array contains at least one of the exact proxy group names.
    nonisolated static func connectionIDsMatchingGroups(
        _ groups: Set<String>,
        from connectionsJSON: Data
    ) -> [String] {
        let validGroups = groups.filter { !$0.isEmpty }
        guard !validGroups.isEmpty,
              !connectionsJSON.isEmpty,
              let envelope = try? JSONDecoder().decode(MihomoConnectionsEnvelope.self, from: connectionsJSON),
              let connections = envelope.connections,
              !connections.isEmpty else {
            return []
        }
        var seen = Set<String>()
        var matchedIDs: [String] = []
        matchedIDs.reserveCapacity(connections.count)
        for item in connections {
            guard let rawID = item.id else { continue }
            let id = rawID.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !id.isEmpty,
                  let chains = item.chains,
                  chains.contains(where: { validGroups.contains($0) }),
                  seen.insert(id).inserted else {
                continue
            }
            matchedIDs.append(id)
        }
        return matchedIDs
    }

    private nonisolated static func closeSingleConnection(
        socketPath: String,
        id: String
    ) async -> String? {
        guard id != ".", id != ".." else {
            return "\(id): invalid connection id"
        }
        let encodedID = encodePathSegment(id)
        do {
            let response = try await unixHTTPRequest(
                socketPath: socketPath,
                method: "DELETE",
                path: "/connections/\(encodedID)",
                body: nil,
                timeout: 3.0
            )
            if (200...299).contains(response.statusCode) || response.statusCode == 404 {
                return nil
            }
            return "\(id): HTTP \(response.statusCode)"
        } catch {
            return "\(id): \(error.localizedDescription)"
        }
    }

    /// Closes only active proxied connections whose `chains` pass through `group`
    /// via `GET /connections` followed by per-connection `DELETE /connections/{id}`.
    /// Never falls back to global `DELETE /connections` on error.
    nonisolated static func closeConnections(
        socketPath: String,
        matchingGroup group: String
    ) async -> String? {
        guard !group.isEmpty else { return nil }
        return await closeConnections(socketPath: socketPath, matchingGroups: [group])
    }

    nonisolated static func closeConnections(
        socketPath: String,
        matchingGroups groups: Set<String>
    ) async -> String? {
        let validGroups = groups.filter { !$0.isEmpty }
        guard !validGroups.isEmpty else { return nil }

        let listResponse: HTTPResponse
        do {
            listResponse = try await unixHTTPRequest(
                socketPath: socketPath,
                method: "GET",
                path: "/connections",
                body: nil,
                timeout: 3.0
            )
        } catch {
            return "GET /connections failed: \(error.localizedDescription)"
        }
        guard (200...299).contains(listResponse.statusCode) else {
            return "GET /connections returned HTTP \(listResponse.statusCode)"
        }

        let matchedIDs = connectionIDsMatchingGroups(validGroups, from: listResponse.body)
        guard !matchedIDs.isEmpty else { return nil }

        let maxConcurrency = 8
        let failures = await withTaskGroup(of: String?.self, returning: [String].self) { taskGroup in
            var nextIndex = 0
            let initialCount = min(maxConcurrency, matchedIDs.count)
            for _ in 0..<initialCount {
                let id = matchedIDs[nextIndex]
                nextIndex += 1
                taskGroup.addTask {
                    await closeSingleConnection(socketPath: socketPath, id: id)
                }
            }
            var errors: [String] = []
            while let maybeError = await taskGroup.next() {
                if let err = maybeError {
                    errors.append(err)
                }
                if nextIndex < matchedIDs.count {
                    let upcoming = matchedIDs[nextIndex]
                    nextIndex += 1
                    taskGroup.addTask {
                        await closeSingleConnection(socketPath: socketPath, id: upcoming)
                    }
                }
            }
            return errors
        }

        guard !failures.isEmpty else { return nil }
        let preview = failures.prefix(3).joined(separator: "; ")
        let suffix = failures.count > 3 ? "; ... (\(failures.count) total)" : ""
        return "DELETE /connections/{id} failed for \(failures.count)/\(matchedIDs.count) connection(s): \(preview)\(suffix)"
    }

    private nonisolated static func patchMihomoMode(socketPath: String, mode: String) async throws {
        let mihomoMode: String
        switch mode {
        case "all": mihomoMode = "global"
        case "direct": mihomoMode = "direct"
        default: mihomoMode = "rule"
        }
        let payload = try JSONSerialization.data(withJSONObject: ["mode": mihomoMode])
        let response = try await unixHTTPRequest(
            socketPath: socketPath,
            method: "PATCH",
            path: "/configs",
            body: payload,
            timeout: 4.0
        )
        guard (200...299).contains(response.statusCode) else {
            throw YGTunnelError("切换代理模式失败（HTTP \(response.statusCode)）。")
        }
    }

    @discardableResult
    private nonisolated static func replaySavedGroupSelections(
        socketPath: String,
        parsed: YGYAMLSubscriptionParseResult,
        selections: [String: String]
    ) async -> Set<String> {
        guard !selections.isEmpty else { return [] }
        let selectableGroups = Set(
            parsed.proxyGroups
                .filter {
                    let t = $0.type.lowercased()
                    return t == "select" || t == "selector"
                }
                .map(\.name)
        )
        let pairs = selections.filter { group, proxy in
            !proxy.isEmpty && selectableGroups.contains(group)
        }
        guard !pairs.isEmpty else { return [] }

        return await withTaskGroup(of: String?.self, returning: Set<String>.self) { group in
            for (groupName, proxyName) in pairs {
                group.addTask {
                    do {
                        try await putProxySelection(socketPath: socketPath, group: groupName, proxy: proxyName)
                        return groupName
                    } catch {
                        return nil
                    }
                }
            }
            var applied = Set<String>()
            for await succeeded in group {
                if let succeeded {
                    applied.insert(succeeded)
                }
            }
            return applied
        }
    }

    private nonisolated static func closeAllConnections(socketPath: String) async {
        _ = try? await unixHTTPRequest(
            socketPath: socketPath,
            method: "DELETE",
            path: "/connections",
            body: nil,
            timeout: 2.0
        )
    }

    private nonisolated static func fetchLiveProxyGroups(socketPath: String) async -> [String: YGLiveProxyGroupState]? {
        guard let response = try? await unixHTTPRequest(
            socketPath: socketPath,
            method: "GET",
            path: "/proxies",
            body: nil,
            timeout: 4.0,
            maxBytes: 16 * 1024 * 1024
        ), response.statusCode == 200,
              let envelope = try? JSONDecoder().decode(MihomoProxiesEnvelope.self, from: response.body) else {
            return nil
        }

        // Collect latest positive delay from each proxy's history.
        var latestDelayByName: [String: Int] = [:]
        latestDelayByName.reserveCapacity(envelope.proxies.count)
        for (name, item) in envelope.proxies {
            if let last = item.history?.last, let delay = last.delay, delay > 0 {
                latestDelayByName[name] = delay
            }
        }

        var result: [String: YGLiveProxyGroupState] = [:]
        for (name, item) in envelope.proxies {
            // Never expose internal hidden DNS bridge group to UI.
            if name == internalDNSProxyGroupName || item.name == internalDNSProxyGroupName {
                continue
            }
            guard let rawAll = item.all, !rawAll.isEmpty else { continue }
            var seenVisible = Set<String>()
            let visibleAll = rawAll.filter { candidate in
                candidate != internalDNSProxyGroupName && seenVisible.insert(candidate).inserted
            }
            guard !visibleAll.isEmpty else { continue }
            var memberDelays: [String: Int] = [:]
            memberDelays.reserveCapacity(visibleAll.count)
            for member in visibleAll {
                if let delay = latestDelayByName[member] {
                    memberDelays[member] = delay
                }
            }
            result[name] = YGLiveProxyGroupState(
                name: item.name ?? name,
                type: item.type ?? "Selector",
                now: item.now,
                all: visibleAll,
                delays: memberDelays
            )
        }
        return result
    }

    private nonisolated static func measureSingleProxyDelay(
        socketPath: String,
        name: String,
        timeoutMS: Int
    ) async -> YGProxyDelay {
        let clampedTimeout = max(500, min(30_000, timeoutMS))
        let encoded = encodePathSegment(name)
        let path = "/proxies/\(encoded)/delay?url=http%3A%2F%2Fwww.gstatic.com%2Fgenerate_204&timeout=\(clampedTimeout)"
        guard let response = try? await unixHTTPRequest(
            socketPath: socketPath,
            method: "GET",
            path: path,
            body: nil,
            timeout: Double(clampedTimeout) / 1000.0 + 2.0
        ), response.statusCode == 200,
              let decoded = try? JSONDecoder().decode(DelaySummary.self, from: response.body),
              let delay = decoded.delay, delay > 0 else {
            return .timeout
        }
        return .ms(delay)
    }

    private nonisolated static func measureGroupDelays(
        socketPath: String,
        group: String,
        candidates: [String],
        skipTimeoutNames: Set<String>,
        timeoutMS: Int
    ) async -> [String: YGProxyDelay] {
        let clampedTimeout = max(500, min(30_000, timeoutMS))
        let encodedGroup = encodePathSegment(group)
        let batchPath = "/group/\(encodedGroup)/delay?url=http%3A%2F%2Fwww.gstatic.com%2Fgenerate_204&timeout=\(clampedTimeout)"

        if let response = try? await unixHTTPRequest(
            socketPath: socketPath,
            method: "GET",
            path: batchPath,
            body: nil,
            timeout: Double(clampedTimeout) / 1000.0 + 3.0
        ), response.statusCode == 200,
           let rawMap = try? JSONDecoder().decode([String: Int].self, from: response.body),
           !rawMap.isEmpty {
            var results: [String: YGProxyDelay] = [:]
            for candidate in candidates {
                if isVirtualActionName(candidate) {
                    continue
                }
                if let ms = rawMap[candidate], ms > 0 {
                    results[candidate] = .ms(ms)
                } else if !skipTimeoutNames.contains(candidate) {
                    results[candidate] = .timeout
                }
            }
            for (name, ms) in rawMap where results[name] == nil && !isVirtualActionName(name) {
                if ms > 0 {
                    results[name] = .ms(ms)
                } else if !skipTimeoutNames.contains(name) {
                    results[name] = .timeout
                }
            }
            return results
        }

        // Fallback: bounded-concurrency individual proxy delay probes for real leaf proxies only.
        let probeTargets = candidates.filter { !isVirtualActionName($0) && !skipTimeoutNames.contains($0) }
        var results: [String: YGProxyDelay] = [:]
        guard !probeTargets.isEmpty else { return results }

        let maxConcurrency = 6
        await withTaskGroup(of: (String, YGProxyDelay).self) { taskGroup in
            var nextIndex = 0
            let initialCount = min(maxConcurrency, probeTargets.count)
            for _ in 0..<initialCount {
                let target = probeTargets[nextIndex]
                nextIndex += 1
                taskGroup.addTask {
                    let delay = await measureSingleProxyDelay(
                        socketPath: socketPath,
                        name: target,
                        timeoutMS: clampedTimeout
                    )
                    return (target, delay)
                }
            }
            while let (target, delay) = await taskGroup.next() {
                results[target] = delay
                if nextIndex < probeTargets.count {
                    let upcoming = probeTargets[nextIndex]
                    nextIndex += 1
                    taskGroup.addTask {
                        let d = await measureSingleProxyDelay(
                            socketPath: socketPath,
                            name: upcoming,
                            timeoutMS: clampedTimeout
                        )
                        return (upcoming, d)
                    }
                }
            }
        }
        return results
    }

    private nonisolated static func reloadMihomoConfig(socketPath: String, configPath: String) async throws {
        let payload = try JSONSerialization.data(withJSONObject: ["path": configPath])
        let response = try await unixHTTPRequest(
            socketPath: socketPath,
            method: "PUT",
            path: "/configs?force=true",
            body: payload,
            timeout: 8.0
        )
        guard (200...299).contains(response.statusCode) else {
            throw YGTunnelError("热重载代理配置失败（HTTP \(response.statusCode)）。")
        }
    }

    /// Streams lightweight ~60-byte JSON ticks from mihomo `GET /traffic` over a single Unix socket.
    /// Returns true if the stream failed to connect, stalled beyond the read timeout, or dropped unexpectedly.
    private nonisolated static func streamTraffic(
        socketPath: String,
        onTick: @escaping @Sendable (TrafficTick) -> Void
    ) async -> Bool {
        let detached = Task.detached(priority: .utility) { () -> Bool in
            let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
            guard fd >= 0 else { return true }
            defer { Darwin.close(fd) }

            var noSigPipe: Int32 = 1
            _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))

            let idleTimeoutSeconds: TimeInterval = 9.0
            var rcvTV = timeval(tv_sec: Int(idleTimeoutSeconds), tv_usec: 0)
            _ = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &rcvTV, socklen_t(MemoryLayout<timeval>.size))
            var sndTV = timeval(tv_sec: 5, tv_usec: 0)
            _ = setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &sndTV, socklen_t(MemoryLayout<timeval>.size))

            var addr = sockaddr_un()
            addr.sun_family = sa_family_t(AF_UNIX)
            let pathBytes = Array(socketPath.utf8)
            let maxPathLen = MemoryLayout.size(ofValue: addr.sun_path)
            guard pathBytes.count < maxPathLen else { return true }
            withUnsafeMutablePointer(to: &addr.sun_path) { ptr in
                ptr.withMemoryRebound(to: UInt8.self, capacity: maxPathLen) { dest in
                    for (index, byte) in pathBytes.enumerated() {
                        dest[index] = byte
                    }
                    dest[pathBytes.count] = 0
                }
            }
            addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)

            let rc = withUnsafePointer(to: &addr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
                }
            }
            guard rc == 0 else { return true }

            let request = Data("GET /traffic HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n".utf8)
            let writeDeadline = ProcessInfo.processInfo.systemUptime + 5.0
            guard (try? writeAllBytes(fd: fd, data: request, deadline: writeDeadline)) != nil else { return true }

            let decoder = JSONDecoder()
            var pending = Data()
            var readBuf = [UInt8](repeating: 0, count: 1024)
            var headersDone = false
            let headerSep = Data("\r\n\r\n".utf8)
            var lastActivity = ProcessInfo.processInfo.systemUptime

            while !Task.isCancelled {
                var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
                let ready = Darwin.poll(&pfd, 1, 250)
                if ready < 0 {
                    if errno == EINTR { continue }
                    return !Task.isCancelled
                }
                if ready == 0 {
                    if ProcessInfo.processInfo.systemUptime - lastActivity >= idleTimeoutSeconds {
                        return !Task.isCancelled
                    }
                    continue
                }

                let count = readBuf.withUnsafeMutableBytes { ptr -> ssize_t in
                    guard let base = ptr.baseAddress else { return -1 }
                    return Darwin.read(fd, base, ptr.count)
                }
                if count < 0 {
                    if errno == EINTR { continue }
                    return !Task.isCancelled
                }
                if count == 0 {
                    return !Task.isCancelled
                }
                lastActivity = ProcessInfo.processInfo.systemUptime
                pending.append(contentsOf: readBuf.prefix(Int(count)))
                if pending.count > 65536 {
                    pending.removeAll(keepingCapacity: true)
                    continue
                }
                if !headersDone {
                    guard let range = pending.range(of: headerSep) else { continue }
                    pending.removeSubrange(..<range.upperBound)
                    headersDone = true
                }
                while let nl = pending.firstIndex(of: 10) {
                    let lineData = Data(pending[..<nl])
                    pending.removeSubrange(...nl)
                    guard let firstByte = lineData.first(where: { $0 != 32 && $0 != 9 && $0 != 13 }),
                          firstByte == 123 else { // '{'
                        continue
                    }
                    if let tick = try? decoder.decode(TrafficTick.self, from: lineData) {
                        onTick(tick)
                    }
                }
            }
            return false
        }
        return await withTaskCancellationHandler {
            await detached.value
        } onCancel: {
            detached.cancel()
        }
    }

    private nonisolated static func fetchProxyDelay(
        socketPath: String,
        proxyName: String,
        timeoutMS: Int,
        singleURL: Bool = false
    ) async throws -> Int {
        let encodedProxy = encodePathSegment(proxyName)
        let probeURLs = singleURL
            ? ["http%3A%2F%2Fwww.gstatic.com%2Fgenerate_204"]
            : [
                "http%3A%2F%2Fwww.gstatic.com%2Fgenerate_204",
                "http%3A%2F%2F1.1.1.1%2Fcdn-cgi%2Ftrace"
            ]
        var lastError: Error = YGTunnelError("节点测速失败。")
        let requestTimeout = Double(timeoutMS) / 1000.0 + (singleURL ? 1.0 : 2.0)
        for probeURL in probeURLs {
            try Task.checkCancellation()
            let path = "/proxies/\(encodedProxy)/delay?url=\(probeURL)&timeout=\(timeoutMS)"
            do {
                let response = try await unixHTTPRequest(
                    socketPath: socketPath,
                    method: "GET",
                    path: path,
                    body: nil,
                    timeout: requestTimeout
                )
                guard response.statusCode == 200 else {
                    lastError = YGTunnelError("节点测速失败（HTTP \(response.statusCode)）。")
                    continue
                }
                let decoded = try JSONDecoder().decode(DelaySummary.self, from: response.body)
                if let delay = decoded.delay, delay > 0 {
                    return delay
                }
                lastError = YGTunnelError("节点测速无有效结果。")
            } catch is CancellationError {
                throw CancellationError()
            } catch {
                lastError = error
            }
        }
        throw lastError
    }

    private nonisolated static func unixHTTPRequest(
        socketPath: String,
        method: String,
        path: String,
        body: Data?,
        timeout: TimeInterval,
        maxBytes: Int = 16 * 1024 * 1024
    ) async throws -> HTTPResponse {
        try Task.checkCancellation()
        let detached = Task.detached(priority: .userInitiated) { () throws -> HTTPResponse in
            try Task.checkCancellation()
            let clamped = max(0.5, timeout)
            let deadline = ProcessInfo.processInfo.systemUptime + clamped

            let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
            guard fd >= 0 else {
                throw YGTunnelError("无法连接代理控制接口。")
            }
            defer { Darwin.close(fd) }

            var noSigPipe: Int32 = 1
            _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))

            let flags = fcntl(fd, F_GETFL, 0)
            if flags >= 0 {
                _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
            }

            var addr = sockaddr_un()
            addr.sun_family = sa_family_t(AF_UNIX)
            let pathBytes = Array(socketPath.utf8)
            let maxPathLen = MemoryLayout.size(ofValue: addr.sun_path)
            guard pathBytes.count < maxPathLen else {
                throw YGTunnelError("控制套接字路径超出系统限制。")
            }
            withUnsafeMutablePointer(to: &addr.sun_path) { ptr in
                ptr.withMemoryRebound(to: UInt8.self, capacity: maxPathLen) { dest in
                    for (index, byte) in pathBytes.enumerated() {
                        dest[index] = byte
                    }
                    dest[pathBytes.count] = 0
                }
            }
            addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)

            let rc = withUnsafePointer(to: &addr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
                }
            }
            if rc != 0 {
                let err = errno
                guard err == EINPROGRESS || err == EAGAIN || err == EWOULDBLOCK else {
                    throw YGTunnelError("无法连接代理控制接口（errno \(err)）。")
                }
                try waitSocketReady(fd: fd, events: Int16(POLLOUT), deadline: deadline, timeoutMessage: "连接代理控制接口超时。")
                var socketError: Int32 = 0
                var errorLength = socklen_t(MemoryLayout<Int32>.size)
                guard getsockopt(fd, SOL_SOCKET, SO_ERROR, &socketError, &errorLength) == 0, socketError == 0 else {
                    throw YGTunnelError("无法连接代理控制接口（errno \(socketError)）。")
                }
            }

            let bodyData = body ?? Data()
            var headerLines = [
                "\(method) \(path) HTTP/1.1",
                "Host: localhost",
                "Connection: close"
            ]
            if !bodyData.isEmpty {
                headerLines.append("Content-Type: application/json")
                headerLines.append("Content-Length: \(bodyData.count)")
            }
            var requestBytes = Data((headerLines.joined(separator: "\r\n") + "\r\n\r\n").utf8)
            requestBytes.append(bodyData)

            try writeAllBytes(fd: fd, data: requestBytes, deadline: deadline)
            let rawResponse = try readAllBytes(fd: fd, maxBytes: maxBytes, deadline: deadline)
            return try parseHTTPResponse(rawResponse)
        }
        return try await withTaskCancellationHandler {
            try await detached.value
        } onCancel: {
            detached.cancel()
        }
    }

    private nonisolated static func waitSocketReady(
        fd: Int32,
        events: Int16,
        deadline: TimeInterval,
        timeoutMessage: String
    ) throws {
        while true {
            if Task.isCancelled {
                throw CancellationError()
            }
            let remaining = deadline - ProcessInfo.processInfo.systemUptime
            if remaining <= 0 {
                throw YGTunnelError(timeoutMessage)
            }
            var pfd = pollfd(fd: fd, events: events, revents: 0)
            let waitMS = Int32(min(100.0, max(1.0, remaining * 1000.0)))
            let ready = Darwin.poll(&pfd, 1, waitMS)
            if ready < 0 {
                if errno == EINTR { continue }
                throw YGTunnelError("代理控制接口通信失败（errno \(errno)）。")
            }
            if ready > 0 {
                return
            }
        }
    }

    private nonisolated static func writeAllBytes(fd: Int32, data: Data, deadline: TimeInterval) throws {
        try data.withUnsafeBytes { rawBuffer in
            guard let base = rawBuffer.baseAddress else { return }
            var offset = 0
            while offset < rawBuffer.count {
                try waitSocketReady(fd: fd, events: Int16(POLLOUT), deadline: deadline, timeoutMessage: "发送代理控制请求超时。")
                let written = Darwin.write(fd, base.advanced(by: offset), rawBuffer.count - offset)
                if written < 0 {
                    let err = errno
                    if err == EINTR || err == EAGAIN || err == EWOULDBLOCK { continue }
                    throw YGTunnelError("发送代理控制请求失败。")
                }
                if written == 0 {
                    throw YGTunnelError("代理控制接口提前断开。")
                }
                offset += written
            }
        }
    }

    private nonisolated static func readAllBytes(fd: Int32, maxBytes: Int, deadline: TimeInterval) throws -> Data {
        var result = Data()
        var buffer = [UInt8](repeating: 0, count: 8192)
        while result.count < maxBytes {
            try waitSocketReady(fd: fd, events: Int16(POLLIN), deadline: deadline, timeoutMessage: "读取代理控制接口响应超时。")
            let count = buffer.withUnsafeMutableBytes { ptr -> ssize_t in
                guard let base = ptr.baseAddress else { return -1 }
                return Darwin.read(fd, base, min(ptr.count, maxBytes - result.count))
            }
            if count < 0 {
                let err = errno
                if err == EINTR || err == EAGAIN || err == EWOULDBLOCK { continue }
                throw YGTunnelError("读取代理控制接口响应失败。")
            }
            if count == 0 { break }
            result.append(contentsOf: buffer.prefix(Int(count)))
        }
        return result
    }

    private nonisolated static func parseHTTPResponse(_ raw: Data) throws -> HTTPResponse {
        let separator = Data("\r\n\r\n".utf8)
        guard let headerEnd = raw.range(of: separator) else {
            throw YGTunnelError("代理控制接口返回了无效响应。")
        }
        let headerData = raw[..<headerEnd.lowerBound]
        let bodyRaw = Data(raw[headerEnd.upperBound...])
        guard let headerText = String(data: headerData, encoding: .utf8) else {
            throw YGTunnelError("代理控制接口响应头解码失败。")
        }
        let headerLines = headerText.components(separatedBy: "\r\n")
        guard let statusLine = headerLines.first else {
            throw YGTunnelError("代理控制接口缺少状态行。")
        }
        let statusParts = statusLine.split(separator: " ")
        guard statusParts.count >= 2, let statusCode = Int(statusParts[1]) else {
            throw YGTunnelError("代理控制接口状态码无效。")
        }

        let isChunked = headerLines.dropFirst().contains { line in
            let lower = line.lowercased()
            return lower.hasPrefix("transfer-encoding:") && lower.contains("chunked")
        }
        let decodedBody = isChunked ? decodeChunkedBody(bodyRaw) : bodyRaw
        return HTTPResponse(statusCode: statusCode, body: decodedBody)
    }

    private nonisolated static func decodeChunkedBody(_ data: Data) -> Data {
        var output = Data()
        var cursor = data.startIndex
        let crlf = Data("\r\n".utf8)
        while cursor < data.endIndex {
            guard let lineEnd = data.range(of: crlf, in: cursor..<data.endIndex) else { break }
            let sizeLine = String(data: data[cursor..<lineEnd.lowerBound], encoding: .ascii)?
                .split(separator: ";").first?
                .trimmingCharacters(in: .whitespaces) ?? ""
            guard let chunkSize = Int(sizeLine, radix: 16) else { break }
            if chunkSize == 0 { break }
            let chunkStart = lineEnd.upperBound
            guard let chunkEnd = data.index(chunkStart, offsetBy: chunkSize, limitedBy: data.endIndex) else { break }
            output.append(data[chunkStart..<chunkEnd])
            cursor = data.index(chunkEnd, offsetBy: 2, limitedBy: data.endIndex) ?? data.endIndex
        }
        return output
    }

    // MARK: - Validation & Formatting Utilities

    private func validateSettings(_ settings: YGSettings) throws {
        guard settings.proxyEnabled || settings.tunEnabled else {
            throw YGTunnelError("请至少开启「本地代理」或「TUN 模式」之一。")
        }
        if settings.proxyEnabled {
            let ports = listeningPorts(for: settings)
            guard !ports.isEmpty else {
                throw YGTunnelError("已开启本地代理，请至少填写一个有效监听端口。")
            }
            guard Set(ports).count == ports.count, ports.allSatisfy({ (1...65535).contains($0) }) else {
                throw YGTunnelError("监听端口必须在 1–65535 之间，且不能重复。")
            }
        }
    }

    private func listeningPorts(for settings: YGSettings) -> [Int] {
        guard settings.proxyEnabled else { return [] }
        return [settings.mixedPort, settings.httpPort, settings.socksPort].compactMap { $0 }
    }

    private func waitForPortsRelease(_ ports: [Int], timeout: TimeInterval) async throws {
        guard !ports.isEmpty else { return }
        let deadline = ContinuousClock.now + .milliseconds(Int(timeout * 1000))
        while ContinuousClock.now < deadline {
            if ports.allSatisfy(ClashControl.isPortAvailable) {
                return
            }
            try await Task.sleep(for: .milliseconds(100))
        }
    }

    private func applyPortFields(from settings: YGSettings, to measurement: inout YGMeasurement) {
        if settings.proxyEnabled {
            measurement.mixedPort = settings.mixedPort
            measurement.httpPort = settings.httpPort
            measurement.socksPort = settings.socksPort
        } else {
            measurement.mixedPort = nil
            measurement.httpPort = nil
            measurement.socksPort = nil
        }
    }

    private func publish() {
        guard !stopping, !changing else { return }
        onStatus?(lastSample)
    }

    private nonisolated static func extractHostString(from endpoint: Endpoint) -> String {
        switch endpoint.host {
        case .name(let hostname, _):
            return hostname
        case .ipv4(let address):
            return "\(address)"
        case .ipv6(let address):
            return "\(address)"
        @unknown default:
            let raw = endpoint.stringRepresentation
            if let parsed = parseHostPort(raw) {
                return parsed.host
            }
            return raw
        }
    }

    private nonisolated static func parseHostPort(_ endpoint: String) -> (host: String, port: Int)? {
        let trimmed = endpoint.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        if trimmed.hasPrefix("[") {
            guard let closeBracket = trimmed.firstIndex(of: "]") else { return nil }
            let afterBracket = trimmed.index(after: closeBracket)
            guard afterBracket < trimmed.endIndex, trimmed[afterBracket] == ":" else { return nil }
            let host = String(trimmed[trimmed.index(after: trimmed.startIndex)..<closeBracket])
            let portString = String(trimmed[trimmed.index(after: afterBracket)...])
            guard let port = Int(portString), (1...65535).contains(port), !host.isEmpty else { return nil }
            return (host, port)
        }
        guard let colon = trimmed.lastIndex(of: ":") else { return nil }
        let host = String(trimmed[..<colon])
        let portString = String(trimmed[trimmed.index(after: colon)...])
        guard let port = Int(portString), (1...65535).contains(port), !host.isEmpty else { return nil }
        return (host, port)
    }

    private nonisolated static func avoidReservedProxyNames(
        lines: [String],
        names: [String],
        reserved: Set<String>
    ) throws -> (lines: [String], names: [String]) {
        guard names.contains(where: { reserved.contains($0) }) else {
            return (lines, names)
        }
        var existing = Set(names).union(reserved)
        var mapping: [String: String] = [:]
        for name in names where reserved.contains(name) && mapping[name] == nil {
            var candidate = "\(name)-Node"
            var suffix = 2
            while existing.contains(candidate) {
                candidate = "\(name)-Node-\(suffix)"
                suffix += 1
            }
            existing.insert(candidate)
            mapping[name] = candidate
        }
        var rewrittenLines: [String] = []
        rewrittenLines.reserveCapacity(lines.count)
        for line in lines {
            if line.hasPrefix("  - name:") {
                let rawValue = line.dropFirst("  - name:".count).trimmingCharacters(in: .whitespaces)
                let unquoted = unquoteYAMLValue(rawValue)
                if let replacement = mapping[unquoted] {
                    rewrittenLines.append("  - name: \(try yamlQuote(replacement))")
                    continue
                }
            }
            rewrittenLines.append(line)
        }
        let rewrittenNames = names.map { mapping[$0] ?? $0 }
        return (rewrittenLines, rewrittenNames)
    }

    nonisolated static func extractProxyServerHostnames(from lines: [String]) -> [String] {
        var hosts: [String] = []
        var seenHosts = Set<String>()
        for line in lines {
            var body = line.trimmingCharacters(in: .whitespaces)
            if body.hasPrefix("-") {
                let afterDash = body.dropFirst()
                if afterDash.first?.isWhitespace == true {
                    body = afterDash.trimmingCharacters(in: .whitespaces)
                }
            }
            guard body.hasPrefix("server:") else { continue }
            let rawValue = body.dropFirst("server:".count).trimmingCharacters(in: .whitespaces)
            let unquoted = unquoteYAMLValue(rawValue)
            let host = stripIPv6Brackets(unquoted)
            guard !host.isEmpty,
                  !host.contains("#"),
                  !host.contains(where: { $0.isWhitespace }),
                  !host.unicodeScalars.contains(where: { $0.value < 0x20 || $0.value == 0x7F }) else {
                continue
            }
            if seenHosts.insert(host).inserted {
                hosts.append(host)
            }
        }
        return hosts
    }

    private nonisolated static func stripIPv6Brackets(_ host: String) -> String {
        if host.hasPrefix("["), host.hasSuffix("]"), host.count > 2 {
            return String(host.dropFirst().dropLast())
        }
        return host
    }

    private nonisolated static func unquoteYAMLValue(_ value: String) -> String {
        if value.count >= 2 && (
            (value.hasPrefix("\"") && value.hasSuffix("\"")) ||
            (value.hasPrefix("'") && value.hasSuffix("'"))
        ) {
            return String(value.dropFirst().dropLast())
        }
        return value
    }

    private nonisolated static func yamlQuote(_ value: String) throws -> String {
        if value.unicodeScalars.contains(where: { $0.value < 0x20 || $0.value == 0x7F }) {
            throw YGTunnelError("配置字段包含非法控制字符。")
        }
        var escaped = ""
        escaped.reserveCapacity(value.count + 4)
        for char in value {
            switch char {
            case "\\": escaped.append("\\\\")
            case "\"": escaped.append("\\\"")
            default: escaped.append(char)
            }
        }
        return "\"\(escaped)\""
    }

    // MARK: - Foreign TUN Conflict Detection

    nonisolated static func foreignTunConflictMessage(for iface: String) -> String {
        "连接超时：检测到本机开启了其他代理的 TUN 模式（\(iface)，如 Clash Party），可能拦截了节点流量；请先关闭对方 TUN 后重试。"
    }

    /// Parses `netstat -rn -f inet` output to detect a foreign proxy TUN interface
    /// hijacking traffic via FakeIP gateway `198.18.0.1`, FakeIP range `198.18.0.0/16`,
    /// default route, or half-global routes (`1`, `0/1`, `128.0/1`).
    nonisolated static func detectForeignTunRoute(in netstatOutput: String) -> String? {
        let halfGlobalDestinations: Set<String> = ["1", "0/1", "128.0/1", "0.0.0.0/1", "128.0.0.0/1"]
        for rawLine in netstatOutput.split(whereSeparator: \.isNewline) {
            let cols = rawLine.split(whereSeparator: \.isWhitespace).map(String.init)
            guard cols.count >= 4 else { continue }
            let destination = cols[0]
            if destination == "Destination" || destination == "Routing" || destination == "Internet:" {
                continue
            }
            let gateway = cols[1]
            let netif = isUtunInterface(cols[3])
                ? cols[3]
                : cols.dropFirst(3).first(where: isUtunInterface)
            guard let iface = netif else { continue }
            let isFakeIPDestination = destination == "198.18"
                || destination.hasPrefix("198.18/")
                || destination.hasPrefix("198.18.")
            if gateway == "198.18.0.1"
                || halfGlobalDestinations.contains(destination)
                || destination == "default"
                || isFakeIPDestination {
                return iface
            }
        }
        return nil
    }

    nonisolated static func detectForeignTunConflict(timeout: TimeInterval = 2.0) async -> String? {
        guard let output = await runCommandAsync(
            executablePath: "/usr/sbin/netstat",
            arguments: ["-rn", "-f", "inet"],
            timeout: timeout
        ) else {
            return nil
        }
        return detectForeignTunRoute(in: output)
    }

    /// Synchronous pre-flight check before enabling TUN mode.
    /// Skips the `netstat` probe only when this engine already owns an active TUN session.
    nonisolated static func detectForeignTunConflict(tunEnabled: Bool, ownTunActive: Bool = false) -> String? {
        guard tunEnabled, !ownTunActive else { return nil }
        guard let output = runCommandSync(
            executablePath: "/usr/sbin/netstat",
            arguments: ["-rn", "-f", "inet"],
            timeout: 2.0
        ) else {
            return nil
        }
        return detectForeignTunRoute(in: output)
    }

    private nonisolated static func runCommandSync(
        executablePath: String,
        arguments: [String],
        timeout: TimeInterval
    ) -> String? {
        let process = Process()
        let stdoutPipe = Pipe()
        process.executableURL = URL(fileURLWithPath: executablePath)
        process.arguments = arguments
        process.environment = ["LC_ALL": "C", "PATH": "/usr/sbin:/sbin:/usr/bin:/bin"]
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = stdoutPipe
        process.standardError = FileHandle.nullDevice

        let done = DispatchSemaphore(value: 0)
        process.terminationHandler = { _ in
            done.signal()
        }

        do {
            try process.run()
        } catch {
            process.terminationHandler = nil
            try? stdoutPipe.fileHandleForReading.close()
            try? stdoutPipe.fileHandleForWriting.close()
            return nil
        }

        try? stdoutPipe.fileHandleForWriting.close()

        let readGroup = DispatchGroup()
        let lock = NSLock()
        var outputData = Data()
        readGroup.enter()
        DispatchQueue.global(qos: .utility).async {
            let data = (try? stdoutPipe.fileHandleForReading.readToEnd()) ?? Data()
            try? stdoutPipe.fileHandleForReading.close()
            lock.lock()
            outputData = data
            lock.unlock()
            readGroup.leave()
        }

        if done.wait(timeout: .now() + max(0.2, timeout)) == .timedOut {
            if process.isRunning {
                process.terminate()
            }
            return nil
        }

        _ = readGroup.wait(timeout: .now() + 0.5)
        guard process.terminationStatus == 0 else { return nil }
        lock.lock()
        let result = outputData
        lock.unlock()
        return String(data: result, encoding: .utf8)
    }

    private nonisolated static func isUtunInterface(_ iface: String) -> Bool {
        guard iface.hasPrefix("utun") else { return false }
        let digits = iface.dropFirst(4)
        return !digits.isEmpty && digits.allSatisfy { $0 >= "0" && $0 <= "9" }
    }

    /// Runs a short-lived process asynchronously using `terminationHandler` + GCD pipe drain
    /// so Swift's cooperative thread pool is never blocked by `waitUntilExit()`.
    private nonisolated static func runCommandAsync(
        executablePath: String,
        arguments: [String],
        timeout: TimeInterval
    ) async -> String? {
        await withCheckedContinuation { continuation in
            final class RunnerState: @unchecked Sendable {
                let process = Process()
                let stdoutPipe = Pipe()
                private let lock = NSLock()
                private var continuation: CheckedContinuation<String?, Never>?
                private var outputData = Data()

                init(_ continuation: CheckedContinuation<String?, Never>) {
                    self.continuation = continuation
                }

                func setOutput(_ data: Data) {
                    lock.lock()
                    outputData = data
                    lock.unlock()
                }

                func takeOutput() -> Data {
                    lock.lock()
                    let data = outputData
                    lock.unlock()
                    return data
                }

                func finish(_ value: String?) {
                    lock.lock()
                    let cont = continuation
                    continuation = nil
                    lock.unlock()
                    cont?.resume(returning: value)
                }
            }

            let state = RunnerState(continuation)
            state.process.executableURL = URL(fileURLWithPath: executablePath)
            state.process.arguments = arguments
            state.process.environment = ["LC_ALL": "C", "PATH": "/usr/sbin:/sbin:/usr/bin:/bin"]
            state.process.standardInput = FileHandle.nullDevice
            state.process.standardOutput = state.stdoutPipe
            state.process.standardError = FileHandle.nullDevice

            let group = DispatchGroup()
            let queue = DispatchQueue.global(qos: .utility)

            group.enter()
            state.process.terminationHandler = { _ in
                group.leave()
            }

            do {
                try state.process.run()
            } catch {
                state.process.terminationHandler = nil
                group.leave()
                try? state.stdoutPipe.fileHandleForReading.close()
                try? state.stdoutPipe.fileHandleForWriting.close()
                state.finish(nil)
                return
            }

            try? state.stdoutPipe.fileHandleForWriting.close()

            group.enter()
            queue.async {
                let data = (try? state.stdoutPipe.fileHandleForReading.readToEnd()) ?? Data()
                try? state.stdoutPipe.fileHandleForReading.close()
                state.setOutput(data)
                group.leave()
            }

            let timeoutItem = DispatchWorkItem {
                if state.process.isRunning {
                    state.process.terminate()
                }
                state.finish(nil)
            }
            queue.asyncAfter(deadline: .now() + max(0.2, timeout), execute: timeoutItem)

            group.notify(queue: queue) {
                timeoutItem.cancel()
                guard state.process.terminationStatus == 0 else {
                    state.finish(nil)
                    return
                }
                state.finish(String(data: state.takeOutput(), encoding: .utf8))
            }
        }
    }
}

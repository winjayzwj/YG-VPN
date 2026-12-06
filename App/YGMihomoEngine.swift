import Darwin
import Foundation
import Network
import OSLog
import WireGuardKit

/// Native Mihomo-backed VPN engine supporting direct WireGuard, generic SSH relay,
/// optional UDP source-port pinning, hot rule/mode reloads, and privileged TUN mode.
@MainActor
final class YGMihomoEngine {
    static let log = Logger(subsystem: "com.winjay.personalvpn", category: "MihomoEngine")

    var onStatus: ((YGMeasurement) -> Void)?
    var onStop: ((String?) -> Void)?
    private(set) var ruleSnapshot: YGRuleSnapshot?

    /// When true and no SSH relay is configured, pins the WireGuard UDP source port
    /// via `yg-tunnel relay-bridge` (`mode: "udp-pin"`) if the profile declares `ListenPort`.
    var pinSourcePort = false

    /// True while `yg-mihomo` is actively running TUN mode under the privileged helper.
    var isTunActive: Bool { runningUnderHelper && routing?.tunEnabled == true && !stopping }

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

    private final class RelayBridgeHandle {
        let process: Process
        let stdinHandle: FileHandle
        let localServer: String
        let localPort: Int
        let mode: String
        private var closed = false

        init(process: Process, stdinHandle: FileHandle, localServer: String, localPort: Int, mode: String) {
            self.process = process
            self.stdinHandle = stdinHandle
            self.localServer = localServer
            self.localPort = localPort
            self.mode = mode
        }

        func stopSync() {
            guard !closed else { return }
            closed = true
            if let stopPayload = "{\"type\":\"stop\"}\n".data(using: .utf8) {
                try? stdinHandle.write(contentsOf: stopPayload)
            }
            try? stdinHandle.close()
            if process.isRunning {
                let deadline = ProcessInfo.processInfo.systemUptime + 1.2
                while process.isRunning && ProcessInfo.processInfo.systemUptime < deadline {
                    Thread.sleep(forTimeInterval: 0.02)
                }
                if process.isRunning {
                    process.terminate()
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
    private var effectiveServer: String?
    private var effectivePort: Int?
    private var routing: YGSettings?
    private var effectiveRuntimeSettings: YGSettings?
    private var consecutiveLatencyFailures = 0

    private var lastSample = YGMeasurement()
    private var baseRxBytes: UInt64 = 0
    private var baseTxBytes: UInt64 = 0
    private var currentProcessRxBytes: UInt64 = 0
    private var currentProcessTxBytes: UInt64 = 0

    private var trafficTask: Task<Void, Never>?
    private var latencyTask: Task<Void, Never>?
    private var exitIPTask: Task<Void, Never>?
    private var manualProbeTask: Task<Void, Never>?

    private var changing = false
    private var stopping = false
    private var finished = false
    private var failure: String?

    // MARK: - Public Lifecycle API

    func start(profile: VPNProfile, settings: YGSettings, nodeID: String) async throws {
        guard !stopping else { throw CancellationError() }
        guard mihomoProcess == nil && !runningUnderHelper else {
            throw YGTunnelError("连接引擎正在运行，请先断开当前连接。")
        }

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

        let runtimeDir = try prepareRuntimeDirectory()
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

        do {
            let resolvedServer: String?
            let resolvedPort: Int?
            if let tunnelConfig, let peer, let peerEndpoint {
                let endpoint = try await resolveWireGuardEndpoint(
                    nodeID: nodeID,
                    tunnelConfig: tunnelConfig,
                    peer: peer,
                    peerEndpoint: peerEndpoint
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
            cleanupSubprocessesAndFiles(syncHelperStop: false)
            throw error
        }
    }

    func apply(_ settings: YGSettings) async throws {
        guard !stopping else { throw YGTunnelError("连接已关闭。") }
        guard !changing,
              let previous = routing,
              let profile = currentProfile,
              let runtimeDir = workDirURL,
              let configURL = configFileURL,
              let socketPath = controlSocketPath else {
            throw YGTunnelError("正在切换设置或尚未建立连接，请稍后再试。")
        }

        let tunnelConfig: TunnelConfiguration?
        let peer: PeerConfiguration?
        let server: String?
        let port: Int?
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
        if previousComparable == settings {
            routing = settings
            return
        }

        // Validate rules and helper readiness before interrupting a working session.
        let newRules = try YGRuleEngine.buildMihomoRules(settings: settings)
        let newPreview = YGRuleEngine.previewSnapshot(settings: settings)

        if settings.tunEnabled && !previous.tunEnabled {
            guard await YGTunHelper.isHelperReachable() else {
                if YGTunHelper.isHelperInstalled {
                    throw YGTunHelperError.helperUnreachable("TUN 后台服务未运行，请在代理设置中重新安装后台服务。")
                }
                throw YGTunHelperError.helperNotInstalled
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

        let previousYAML = (try? String(contentsOf: configURL, encoding: .utf8)) ?? ""
        let newYAML = try buildMihomoConfigYAML(
            tunnelConfig: tunnelConfig,
            peer: peer,
            server: server,
            port: port,
            settings: effectiveNewSettings,
            rules: newRules,
            runtimeDir: runtimeDir
        )

        changing = true
        defer {
            changing = false
            publish()
        }

        if settings.tunEnabled == previous.tunEnabled && (runningUnderHelper == settings.tunEnabled || runningUnderHelper) {
            // Hot reload in place via controller socket; fall back to clean restart if listener ports did not rebind.
            let portsChanged = Set(newPorts) != oldPorts || settings.proxyEnabled != previous.proxyEnabled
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
                    let keepHelper = runningUnderHelper || settings.tunEnabled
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
                routing = settings
                effectiveRuntimeSettings = effectiveNewSettings
                ruleSnapshot = newPreview
                applyPortFields(from: effectiveNewSettings, to: &lastSample)
                scheduleExitRefresh()
                Self.log.notice("mihomo hot-reloaded mode=\(settings.mode, privacy: .public)")
            } catch {
                guard !stopping else { throw error }
                let original = error
                Self.log.error("hot reload failed, rolling back: \(original.localizedDescription, privacy: .public)")
                do {
                    if !previousYAML.isEmpty {
                        try writeConfigFile(previousYAML, to: configURL)
                        try await Self.reloadMihomoConfig(socketPath: socketPath, configPath: configURL.path)
                        if previous.mode == "all" {
                            try await Self.selectGlobalProxy(socketPath: socketPath, proxyName: "YG")
                        }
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
        try await waitForPortsRelease(Array(oldPorts), timeout: 3.0)

        do {
            try writeConfigFile(newYAML, to: configURL)
            try await launchMihomo(
                settings: effectiveNewSettings,
                useHelper: settings.tunEnabled,
                workDir: runtimeDir,
                configURL: configURL,
                controlSocket: socketPath
            )
            routing = settings
            effectiveRuntimeSettings = effectiveNewSettings
            ruleSnapshot = newPreview
            applyPortFields(from: effectiveNewSettings, to: &lastSample)
            startMonitors()
            Self.log.notice("mihomo switched runtime mode tun=\(settings.tunEnabled)")
        } catch {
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
        guard !stopping, !changing, let socketPath = controlSocketPath,
              (mihomoProcess?.isRunning == true || runningUnderHelper) else { return }
        manualProbeTask?.cancel()
        manualProbeTask = Task { [weak self] in
            try? await Task.sleep(for: .milliseconds(800))
            guard let self, !self.stopping, !self.changing else { return }
            if await self.performLatencyProbe(socketPath: socketPath) {
                await self.performExitIPProbe()
                return
            }
            try? await Task.sleep(for: .seconds(1))
            guard !self.stopping, !self.changing else { return }
            if await self.performLatencyProbe(socketPath: socketPath) {
                await self.performExitIPProbe()
                return
            }
            if let configPath = self.configFileURL?.path {
                Self.log.notice("post-wake tunnel stalled; forcing mihomo reload to refresh sockets")
                try? await Self.reloadMihomoConfig(socketPath: socketPath, configPath: configPath)
                if self.routing?.mode == "all" {
                    try? await Self.selectGlobalProxy(socketPath: socketPath, proxyName: "YG")
                }
                _ = await self.performLatencyProbe(socketPath: socketPath)
                await self.performExitIPProbe()
            }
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
        cancelMonitors()

        if reason == .appQuit {
            cleanupSubprocessesAndFiles(syncHelperStop: true)
            finishStop()
            return
        }

        let helperWasRunning = runningUnderHelper
        runningUnderHelper = false
        let process = mihomoProcess
        mihomoProcess = nil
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

    private func reclaimOrphanedYGMihomo() async {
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

    private func prepareRuntimeDirectory() throws -> URL {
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
        do {
            try await Self.reloadMihomoConfig(socketPath: socketPath, configPath: configURL.path)
            if routing?.mode == "all" {
                try await Self.selectGlobalProxy(socketPath: socketPath, proxyName: "YG")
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
            throw YGTunnelError("缺少内置核心程序 yg-mihomo，请重新安装 YG VPN。")
        }
        guard FileManager.default.isExecutableFile(atPath: mihomoURL.path) else {
            throw YGTunnelError("内置核心程序 yg-mihomo 无法执行，请重新安装 YG VPN。")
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
            if settings.mode == "all" {
                try await Self.selectGlobalProxy(socketPath: controlSocket, proxyName: "YG")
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

    private func cleanupSubprocessesAndFiles(syncHelperStop: Bool) {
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

    // MARK: - Relay & Source Port Pinning Bridge

    private func resolveWireGuardEndpoint(
        nodeID: String,
        tunnelConfig: TunnelConfiguration,
        peer: PeerConfiguration,
        peerEndpoint: Endpoint
    ) async throws -> (server: String, port: Int) {
        if let relay = try resolveRelayConfig(nodeID: nodeID, peer: peer) {
            var payload: [String: Any] = [
                "mode": "ssh",
                "host": relay.host,
                "user": relay.user,
                "identityFile": relay.identityFile,
                "knownHostsFile": relay.knownHostsFile
            ]
            if let sshPort = relay.port {
                payload["port"] = sshPort
            }
            let handle = try await startRelayBridge(payload: payload, mode: "ssh")
            relayBridge = handle
            Self.log.notice("started SSH relay bridge for node=\(nodeID, privacy: .public) localPort=\(handle.localPort)")
            return (handle.localServer, handle.localPort)
        }

        if pinSourcePort, let listenPort = tunnelConfig.interface.listenPort, listenPort > 0 {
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
        guard !nodeID.isEmpty, !nodeID.contains("/"), !nodeID.contains("..") else {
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
        guard let nodeID, !nodeID.isEmpty, !nodeID.contains("/"), !nodeID.contains("..") else { return ([], []) }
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

    private func startRelayBridge(payload: [String: Any], mode: String) async throws -> RelayBridgeHandle {
        guard let binary = Bundle.main.url(forAuxiliaryExecutable: "yg-tunnel") else {
            throw YGTunnelError("缺少连接组件 yg-tunnel，请重新安装 YG VPN。")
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
            mode: mode
        )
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

    private func buildMihomoConfigYAML(
        tunnelConfig: TunnelConfiguration?,
        peer: PeerConfiguration?,
        server: String?,
        port: Int?,
        settings: YGSettings,
        rules: [String],
        runtimeDir: URL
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

        let extra = try extraProxyLines(nodeID: currentNodeID)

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
            "localhost.ptlogin2.qq.com",
            "+.stun.*.*",
            "+.stun.*.*.*",
            "time.*.com",
            "ntp.*.com",
            "+.msftconnecttest.com",
            "+.msftncsi.com"
        ]
        if let peerHostname = peer?.endpoint?.hostname(), !peerHostname.isEmpty, !fakeIPFilters.contains(peerHostname) {
            fakeIPFilters.append(peerHostname)
        }
        if tunnelConfig == nil {
            if let rawHost = currentProfile?.endpointHost?.trimmingCharacters(in: .whitespacesAndNewlines),
               !rawHost.isEmpty {
                let cleanHost = Self.stripIPv6Brackets(rawHost)
                if !cleanHost.isEmpty, !Self.isValidIP(cleanHost), !fakeIPFilters.contains(cleanHost) {
                    fakeIPFilters.append(cleanHost)
                }
            }
            for proxyHost in Self.extractProxyServerHostnames(from: extra.lines) {
                if !Self.isValidIP(proxyHost), !fakeIPFilters.contains(proxyHost) {
                    fakeIPFilters.append(proxyHost)
                }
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
        lines.append("  store-selected: false")
        lines.append("  store-fake-ip: false")

        lines.append("dns:")
        lines.append("  enable: true")
        lines.append("  ipv6: true")
        lines.append("  enhanced-mode: fake-ip")
        lines.append("  fake-ip-range: 198.18.0.1/16")
        lines.append("  fake-ip-filter:")
        for filter in fakeIPFilters {
            lines.append("    - \(try Self.yamlQuote(filter))")
        }
        lines.append("  default-nameserver:")
        lines.append("    - 223.5.5.5")
        lines.append("    - 119.29.29.29")
        lines.append("  proxy-server-nameserver:")
        lines.append("    - 223.5.5.5")
        lines.append("    - 119.29.29.29")
        lines.append("  nameserver:")
        lines.append("    - https://doh.pub/dns-query")
        lines.append("    - https://dns.alidns.com/dns-query")
        lines.append("  nameserver-policy:")
        lines.append("    \"geosite:cn,private\":")
        lines.append("      - 223.5.5.5")
        lines.append("      - 119.29.29.29")
        lines.append("    \"geosite:gfw\":")
        lines.append("      - https://1.1.1.1/dns-query#YG")
        lines.append("      - https://dns.google/dns-query#YG")
        lines.append("  fallback:")
        lines.append("    - https://1.1.1.1/dns-query#YG")
        lines.append("    - https://dns.google/dns-query#YG")
        lines.append("  fallback-filter:")
        lines.append("    geoip: true")
        lines.append("    geoip-code: CN")
        lines.append("    ipcidr:")
        lines.append("      - 240.0.0.0/4")

        lines.append("tun:")
        if settings.tunEnabled {
            lines.append("  enable: true")
            lines.append("  stack: mixed")
            lines.append("  auto-route: true")
            lines.append("  auto-detect-interface: true")
            lines.append("  dns-hijack:")
            lines.append("    - \"any:53\"")
            lines.append("    - \"tcp://any:53\"")
            lines.append("  strict-route: false")
        } else {
            lines.append("  enable: false")
        }

        if let probePort = exitProbePort {
            lines.append("listeners:")
            lines.append("  - name: \"yg-probe\"")
            lines.append("    type: http")
            lines.append("    port: \(probePort)")
            lines.append("    listen: \"127.0.0.1\"")
            lines.append("    proxy: \"YG\"")
        }

        if let tunnelConfig, let peer, let server, let port {
            // Extra protocols for this node (e.g. Hysteria2/Reality) are listed first so the YG fallback group tries them before WireGuard in file order.
            let sanitizedExtra = try Self.avoidReservedProxyNames(
                lines: extra.lines,
                names: extra.names,
                reserved: ["YG", "YG-WG"]
            )
            lines.append("proxies:")
            lines.append(contentsOf: sanitizedExtra.lines)
            lines.append(sanitizedExtra.lines.isEmpty ? "  - name: \"YG\"" : "  - name: \"YG-WG\"")
            lines.append("    type: wireguard")
            lines.append("    server: \(try Self.yamlQuote(server))")
            lines.append("    port: \(port)")
            if let ipv4Address {
                lines.append("    ip: \(try Self.yamlQuote(ipv4Address))")
            }
            if let ipv6Address {
                lines.append("    ipv6: \(try Self.yamlQuote(ipv6Address))")
            }
            lines.append("    private-key: \(try Self.yamlQuote(tunnelConfig.interface.privateKey.base64Key))")
            lines.append("    public-key: \(try Self.yamlQuote(peer.publicKey.base64Key))")
            if let psk = peer.preSharedKey?.base64Key, !psk.isEmpty {
                lines.append("    pre-shared-key: \(try Self.yamlQuote(psk))")
            }
            lines.append("    mtu: \(mtuValue)")
            lines.append("    udp: true")
            lines.append("    persistent-keepalive: \(keepalive)")
            lines.append("    remote-dns-resolve: true")
            lines.append("    dns:")
            for dnsServer in wgDNS {
                lines.append("      - \(try Self.yamlQuote(dnsServer))")
            }

            if !sanitizedExtra.lines.isEmpty {
                lines.append("proxy-groups:")
                lines.append("  - name: \"YG\"")
                lines.append("    type: fallback")
                lines.append("    url: \"http://www.gstatic.com/generate_204\"")
                lines.append("    interval: 120")
                lines.append("    lazy: true")
                if !sanitizedExtra.names.isEmpty {
                    lines.append("    proxies:")
                    for proxyName in sanitizedExtra.names {
                        lines.append("      - \(try Self.yamlQuote(proxyName))")
                    }
                    lines.append("      - \"YG-WG\"")
                } else {
                    lines.append("    include-all-proxies: true")
                }
            }
        } else {
            guard !extra.lines.isEmpty, !extra.names.isEmpty else {
                throw YGTunnelError("节点缺少有效的代理配置，请重新导入。")
            }
            let sanitizedExtra = try Self.avoidReservedProxyNames(
                lines: extra.lines,
                names: extra.names,
                reserved: ["YG"]
            )
            lines.append("proxies:")
            lines.append(contentsOf: sanitizedExtra.lines)
            lines.append("proxy-groups:")
            lines.append("  - name: \"YG\"")
            lines.append("    type: fallback")
            lines.append("    url: \"http://www.gstatic.com/generate_204\"")
            lines.append("    interval: 120")
            lines.append("    lazy: true")
            lines.append("    proxies:")
            for proxyName in sanitizedExtra.names {
                lines.append("      - \(try Self.yamlQuote(proxyName))")
            }
        }

        lines.append("rules:")
        for rule in rules {
            lines.append("  - \(try Self.yamlQuote(rule))")
        }

        return lines.joined(separator: "\n") + "\n"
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
            var consecutiveStreamFailures = 0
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
                    consecutiveStreamFailures += 1
                    if self.runningUnderHelper && consecutiveStreamFailures >= 3 && !self.changing {
                        let alive = await YGTunHelper.helperStatus()
                        if !alive && !self.stopping && !self.changing {
                            self.failure = "TUN 代理核心已意外退出，请重新连接。"
                            self.stop(.policyExit)
                            return
                        }
                    }
                    try? await Task.sleep(for: .seconds(2))
                } else {
                    consecutiveStreamFailures = 0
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

    private func cancelMonitors() {
        trafficTask?.cancel()
        trafficTask = nil
        latencyTask?.cancel()
        latencyTask = nil
        exitIPTask?.cancel()
        exitIPTask = nil
        manualProbeTask?.cancel()
        manualProbeTask = nil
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
    private func performLatencyProbe(socketPath: String) async -> Bool {
        guard !stopping, !changing else { return false }
        let measuredAt = Int64(Date().timeIntervalSince1970 * 1000)
        do {
            let delayMS = try await Self.fetchProxyDelay(socketPath: socketPath, proxyName: "YG", timeoutMS: 5000)
            guard !stopping else { return false }
            consecutiveLatencyFailures = 0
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
            consecutiveLatencyFailures += 1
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

    private nonisolated static func selectGlobalProxy(socketPath: String, proxyName: String) async throws {
        let payload = try JSONSerialization.data(withJSONObject: ["name": proxyName])
        let response = try await unixHTTPRequest(
            socketPath: socketPath,
            method: "PUT",
            path: "/proxies/GLOBAL",
            body: payload,
            timeout: 4.0
        )
        guard (200...299).contains(response.statusCode) else {
            throw YGTunnelError("无法将全局代理切换到当前节点（HTTP \(response.statusCode)）。")
        }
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
    /// Returns true if the stream failed to connect or dropped unexpectedly.
    private nonisolated static func streamTraffic(
        socketPath: String,
        onTick: @escaping @Sendable (TrafficTick) -> Void
    ) async -> Bool {
        await Task.detached(priority: .utility) {
            let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
            guard fd >= 0 else { return true }
            defer { Darwin.close(fd) }

            var noSigPipe: Int32 = 1
            _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))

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
            guard (try? writeAllBytes(fd: fd, data: request)) != nil else { return true }

            let decoder = JSONDecoder()
            var pending = Data()
            var readBuf = [UInt8](repeating: 0, count: 1024)
            var headersDone = false
            var receivedAnyTick = false
            let headerSep = Data("\r\n\r\n".utf8)

            while !Task.isCancelled {
                var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
                let ready = Darwin.poll(&pfd, 1, 250)
                if ready < 0 {
                    if errno == EINTR { continue }
                    return !receivedAnyTick
                }
                if ready == 0 { continue }

                let count = readBuf.withUnsafeMutableBytes { ptr -> ssize_t in
                    guard let base = ptr.baseAddress else { return -1 }
                    return Darwin.read(fd, base, ptr.count)
                }
                if count < 0 {
                    if errno == EINTR { continue }
                    return !receivedAnyTick
                }
                if count == 0 {
                    return !receivedAnyTick
                }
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
                        receivedAnyTick = true
                        onTick(tick)
                    }
                }
            }
            return false
        }.value
    }

    private nonisolated static func fetchProxyDelay(socketPath: String, proxyName: String, timeoutMS: Int) async throws -> Int {
        let encodedProxy = proxyName.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? proxyName
        let probeURLs = [
            "http%3A%2F%2Fwww.gstatic.com%2Fgenerate_204",
            "http%3A%2F%2F1.1.1.1%2Fcdn-cgi%2Ftrace"
        ]
        var lastError: Error = YGTunnelError("节点测速失败。")
        for probeURL in probeURLs {
            let path = "/proxies/\(encodedProxy)/delay?url=\(probeURL)&timeout=\(timeoutMS)"
            do {
                let response = try await unixHTTPRequest(
                    socketPath: socketPath,
                    method: "GET",
                    path: path,
                    body: nil,
                    timeout: Double(timeoutMS) / 1000.0 + 2.0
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
        timeout: TimeInterval
    ) async throws -> HTTPResponse {
        try await Task.detached(priority: .userInitiated) {
            let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
            guard fd >= 0 else {
                throw YGTunnelError("无法连接代理控制接口。")
            }
            defer { Darwin.close(fd) }

            var noSigPipe: Int32 = 1
            _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))

            let clamped = max(0.5, timeout)
            var tv = timeval(
                tv_sec: Int(clamped),
                tv_usec: __darwin_suseconds_t((clamped - floor(clamped)) * 1_000_000)
            )
            _ = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
            _ = setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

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
            guard rc == 0 else {
                throw YGTunnelError("无法连接代理控制接口（errno \(errno)）。")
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

            try writeAllBytes(fd: fd, data: requestBytes)
            let rawResponse = try readAllBytes(fd: fd, maxBytes: 4 * 1024 * 1024)
            return try parseHTTPResponse(rawResponse)
        }.value
    }

    private nonisolated static func writeAllBytes(fd: Int32, data: Data) throws {
        try data.withUnsafeBytes { rawBuffer in
            guard let base = rawBuffer.baseAddress else { return }
            var offset = 0
            while offset < rawBuffer.count {
                let written = Darwin.write(fd, base.advanced(by: offset), rawBuffer.count - offset)
                if written < 0 {
                    if errno == EINTR { continue }
                    throw YGTunnelError("发送代理控制请求失败。")
                }
                if written == 0 {
                    throw YGTunnelError("代理控制接口提前断开。")
                }
                offset += written
            }
        }
    }

    private nonisolated static func readAllBytes(fd: Int32, maxBytes: Int) throws -> Data {
        var result = Data()
        var buffer = [UInt8](repeating: 0, count: 8192)
        while result.count < maxBytes {
            let count = buffer.withUnsafeMutableBytes { ptr -> ssize_t in
                guard let base = ptr.baseAddress else { return -1 }
                return Darwin.read(fd, base, min(ptr.count, maxBytes - result.count))
            }
            if count < 0 {
                if errno == EINTR { continue }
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

    private func checkPortsAvailable(_ ports: [Int]) throws {
        for port in ports {
            guard ClashControl.isPortAvailable(port) else {
                throw YGTunnelError("127.0.0.1:\(port) 已被其他程序占用，请关闭占用程序或更换端口。")
            }
        }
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

    private nonisolated static func extractProxyServerHostnames(from lines: [String]) -> [String] {
        var hosts: [String] = []
        for line in lines {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            guard trimmed.hasPrefix("server:") else { continue }
            let rawValue = trimmed.dropFirst("server:".count).trimmingCharacters(in: .whitespaces)
            let unquoted = unquoteYAMLValue(rawValue)
            let host = stripIPv6Brackets(unquoted)
            guard !host.isEmpty,
                  !host.contains("#"),
                  !host.contains(where: { $0.isWhitespace }),
                  !host.unicodeScalars.contains(where: { $0.value < 0x20 || $0.value == 0x7F }) else {
                continue
            }
            if !hosts.contains(host) {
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
    /// hijacking traffic via FakeIP gateway `198.18.0.1` or half-global routes (`1`, `0/1`, `128.0/1`).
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
            if gateway == "198.18.0.1" || halfGlobalDestinations.contains(destination) {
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

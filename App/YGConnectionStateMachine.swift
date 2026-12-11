import Foundation
import Network

enum YGWatchdogDecision: Equatable {
    case noop
    case clearWakeGrace
    case stopHandshakeTimeout
    case stopStaleWithoutReconnect
    case markStaleSince(Date)
    case recover(YGStopReason)
}

enum YGConnectionStateMachine {
    static let handshakeTimeoutInterval: TimeInterval = 75

    struct NetworkInterfaceDescriptor: Equatable, Sendable {
        var name: String
        var typeDescription: String

        init(name: String, typeDescription: String) {
            self.name = name
            self.typeDescription = typeDescription
        }
    }

    struct ProxyPorts: Equatable, Sendable {
        var socks: Int
        var http: Int

        init(socks: Int, http: Int) {
            self.socks = socks
            self.http = http
        }
    }

    struct WatchdogInput {
        var now: Date
        var startedAt: Date
        var isSystemSleeping: Bool
        var lastWakeAt: Date?
        var wakeGraceInterval: TimeInterval
        var hasFallbackNode: Bool
        var established: Bool
        var reconnectEnabled: Bool
        var staleDisconnectedSince: Date?
        var measurement: YGMeasurement

        init(
            now: Date,
            startedAt: Date,
            isSystemSleeping: Bool,
            lastWakeAt: Date?,
            wakeGraceInterval: TimeInterval = 25,
            hasFallbackNode: Bool,
            established: Bool,
            reconnectEnabled: Bool,
            staleDisconnectedSince: Date?,
            measurement: YGMeasurement
        ) {
            self.now = now
            self.startedAt = startedAt
            self.isSystemSleeping = isSystemSleeping
            self.lastWakeAt = lastWakeAt
            self.wakeGraceInterval = wakeGraceInterval
            self.hasFallbackNode = hasFallbackNode
            self.established = established
            self.reconnectEnabled = reconnectEnabled
            self.staleDisconnectedSince = staleDisconnectedSince
            self.measurement = measurement
        }
    }

    struct ProxyGuardState: Equatable, Sendable {
        var hasLocalTunnel: Bool
        var connectionGeneration: UInt64
        var wantsConnection: Bool
        var isDisconnecting: Bool
        var didPerformShutdownCleanup: Bool
        var proxyApplied: Bool
        var proxySuspendedForSwitch: Bool
        var systemProxyEnabled: Bool

        init(
            hasLocalTunnel: Bool,
            connectionGeneration: UInt64,
            wantsConnection: Bool,
            isDisconnecting: Bool,
            didPerformShutdownCleanup: Bool,
            proxyApplied: Bool = false,
            proxySuspendedForSwitch: Bool = false,
            systemProxyEnabled: Bool = false
        ) {
            self.hasLocalTunnel = hasLocalTunnel
            self.connectionGeneration = connectionGeneration
            self.wantsConnection = wantsConnection
            self.isDisconnecting = isDisconnecting
            self.didPerformShutdownCleanup = didPerformShutdownCleanup
            self.proxyApplied = proxyApplied
            self.proxySuspendedForSwitch = proxySuspendedForSwitch
            self.systemProxyEnabled = systemProxyEnabled
        }

        func isSessionValid(expectedGeneration: UInt64) -> Bool {
            hasLocalTunnel
                && connectionGeneration == expectedGeneration
                && !isDisconnecting
                && !didPerformShutdownCleanup
        }

        func hasNewerActiveTunnel(than expectedGeneration: UInt64?) -> Bool {
            guard let expectedGeneration else { return false }
            return hasLocalTunnel
                && wantsConnection
                && !isDisconnecting
                && !didPerformShutdownCleanup
                && connectionGeneration != expectedGeneration
        }

        func shouldClearStaleApply(expectedGeneration: UInt64) -> Bool {
            !isSessionValid(expectedGeneration: expectedGeneration)
                && !hasNewerActiveTunnel(than: expectedGeneration)
                && !(proxySuspendedForSwitch && wantsConnection)
        }

        func shouldSkipDisable(expectedGeneration: UInt64?) -> Bool {
            hasNewerActiveTunnel(than: expectedGeneration)
        }

        func shouldKeepProxyForSwitch(
            isManualSwitch: Bool,
            isRestartRequested: Bool,
            currentPorts: ProxyPorts?,
            targetPorts: ProxyPorts?
        ) -> Bool {
            guard wantsConnection,
                  !isDisconnecting,
                  !didPerformShutdownCleanup,
                  (isManualSwitch || isRestartRequested),
                  proxyApplied,
                  systemProxyEnabled,
                  let currentPorts,
                  let targetPorts else {
                return false
            }
            return currentPorts == targetPorts
        }
    }

    static func networkPathSignature(
        statusLabel: String,
        interfaces: [NetworkInterfaceDescriptor],
        gateways: [String]
    ) -> String {
        var seenInterfaces = Set<String>()
        var orderedInterfaces: [String] = []
        orderedInterfaces.reserveCapacity(interfaces.count)
        for iface in interfaces where !iface.name.hasPrefix("utun") {
            let entry = "\(iface.name):\(iface.typeDescription)"
            if seenInterfaces.insert(entry).inserted {
                orderedInterfaces.append(entry)
            }
        }
        let gatewaySummary = gateways.joined(separator: ",")
        return "\(statusLabel)|\(orderedInterfaces.joined(separator: ","))|\(gatewaySummary)"
    }

    static func networkPathSignature(for path: Network.NWPath) -> String {
        let statusLabel: String
        switch path.status {
        case .satisfied: statusLabel = "satisfied"
        case .unsatisfied: statusLabel = "unsatisfied"
        case .requiresConnection: statusLabel = "requiresConnection"
        @unknown default: statusLabel = "unknown"
        }
        let interfaces = path.availableInterfaces.map {
            NetworkInterfaceDescriptor(name: $0.name, typeDescription: String(describing: $0.type))
        }
        let gateways = path.gateways.map { String(describing: $0) }
        return networkPathSignature(statusLabel: statusLabel, interfaces: interfaces, gateways: gateways)
    }

    static func evaluateWatchdog(input: WatchdogInput) -> YGWatchdogDecision {
        if input.isSystemSleeping {
            return .noop
        }

        let grace = input.wakeGraceInterval
        let inWakeGrace = input.lastWakeAt.map { input.now.timeIntervalSince($0) < grace } ?? false

        if input.hasFallbackNode && input.now.timeIntervalSince(input.startedAt) >= handshakeTimeoutInterval {
            return inWakeGrace ? .noop : .stopHandshakeTimeout
        }

        let fresh = input.measurement.hasFreshHandshake(at: input.now)
        if fresh {
            return (input.lastWakeAt != nil || input.staleDisconnectedSince != nil) ? .clearWakeGrace : .noop
        }

        if input.established && !input.reconnectEnabled {
            if inWakeGrace {
                return .noop
            }
            if let since = input.staleDisconnectedSince {
                if input.now.timeIntervalSince(since) >= grace {
                    return .stopStaleWithoutReconnect
                }
                return input.lastWakeAt != nil ? .clearWakeGrace : .noop
            }
            return .markStaleSince(input.now)
        }

        if let reason = input.measurement.watchdogReason(
            at: input.now,
            started: input.startedAt,
            established: input.established,
            reconnect: input.reconnectEnabled
        ) {
            if reason == .staleHandshake && inWakeGrace {
                return .noop
            }
            return .recover(reason)
        }

        return (!inWakeGrace && input.lastWakeAt != nil) ? .clearWakeGrace : .noop
    }
}

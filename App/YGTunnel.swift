import Foundation
import OSLog

struct YGTunnelError: LocalizedError {
    let message: String
    init(_ message: String) { self.message = message }
    var errorDescription: String? { message }
}

enum YGStopReason: String {
    case disconnectButton, reconnectButton, appQuit, handshakeTimeout, staleHandshake
    case policyStartup, policyExit, settingsRollback, nodeSwitch, startupFailure
}

struct YGMeasurement: Decodable {
    var rxBytes: UInt64?
    var txBytes: UInt64?
    var rxRate: Double?
    var txRate: Double?
    var handshake: Int64?
    var exitIP: String?
    var exitProbe: String?
    var exitMeasuredAt: Int64?
    var latencyMS: Double?
    var latencyMeasuredAt: Int64?
    var socksPort: Int?
    var httpPort: Int?
    var mixedPort: Int?
    var error: String?
    var consecutiveProbeFailures: Int?

    func hasFreshHandshake(at now: Date) -> Bool {
        if (consecutiveProbeFailures ?? 0) >= 3 { return false }
        guard let handshake, handshake > 0 else { return false }
        return abs(now.timeIntervalSince1970 - Double(handshake)) < 195
    }

    // Public IP services and ICMP can both fail while the authenticated tunnel is healthy.
    func watchdogReason(at now: Date, started: Date, established: Bool, reconnect: Bool) -> YGStopReason? {
        if hasFreshHandshake(at: now) { return nil }
        if established { return reconnect ? .staleHandshake : nil }
        return now.timeIntervalSince(started) >= 75 ? .handshakeTimeout : nil
    }
}

enum YGTunnel {
    static let log = Logger(subsystem: "com.winjay.personalvpn", category: "TunnelLifecycle")
}

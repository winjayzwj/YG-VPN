import Darwin
import Foundation
import OSLog

/// Typed errors for privileged TUN helper installation and IPC communication.
enum YGTunHelperError: LocalizedError, Equatable, Sendable {
    case helperNotInstalled
    case helperUnreachable(String)
    case missingBundledHelper
    case authorizationCancelled
    case installFailed(String)
    case uninstallFailed(String)
    case requestFailed(String)

    var errorDescription: String? {
        switch self {
        case .helperNotInstalled:
            return "TUN 后台服务尚未安装，请先授权安装后台服务后再开启 TUN 模式。"
        case .helperUnreachable(let detail):
            return detail.isEmpty ? "无法连接 TUN 后台服务，请重新安装后台服务或重启后重试。" : detail
        case .missingBundledHelper:
            return "应用包内缺少连接组件，请重新安装意构加速。"
        case .authorizationCancelled:
            return "已取消管理员授权，未更改后台服务。"
        case .installFailed(let detail):
            return detail.isEmpty ? "安装 TUN 后台服务失败，请稍后重试。" : "安装 TUN 后台服务失败：\(detail)"
        case .uninstallFailed(let detail):
            return detail.isEmpty ? "卸载 TUN 后台服务失败，请稍后重试。" : "卸载 TUN 后台服务失败：\(detail)"
        case .requestFailed(let detail):
            return detail.isEmpty ? "TUN 后台服务执行请求失败。" : detail
        }
    }
}

/// Manages the root LaunchDaemon (`yg-tunnel helper-daemon`) that runs `yg-mihomo` when TUN mode is enabled.
@MainActor
enum YGTunHelper {
    static let log = Logger(subsystem: "com.winjay.personalvpn", category: "TunHelper")

    nonisolated static let label = "com.winjay.personalvpn.helper"
    nonisolated static let socketPath = "/var/run/com.winjay.personalvpn.helper.sock"
    nonisolated static let helperInstallPath = "/Library/PrivilegedHelperTools/com.winjay.personalvpn.helper"
    nonisolated static let plistPath = "/Library/LaunchDaemons/com.winjay.personalvpn.helper.plist"
    nonisolated static let requiredProtocolVersion = "3"
    nonisolated static let proxySnapshotPaths = [
        "/var/db/com.winjay.personalvpn.helper-proxy.json",
        "/var/run/com.winjay.personalvpn.helper-proxy.json"
    ]

    /// True when the privileged helper still holds a persisted system-proxy snapshot on disk.
    nonisolated static var hasProxySnapshot: Bool {
        proxySnapshotPaths.contains { path in
            var st = stat()
            return lstat(path, &st) == 0
        }
    }

    struct HelperPingInfo: Equatable, Sendable {
        let reachable: Bool
        let version: String?
        var needsUpgrade: Bool {
            reachable && version != YGTunHelper.requiredProtocolVersion
        }
    }

    struct HelperStatus: Equatable, Sendable {
        let running: Bool
        let pid: Int
        let configPath: String?
        let ownerPid: Int?
        let version: String?
    }

    private struct HelperResponse: Decodable, Sendable {
        let ok: Bool
        let version: String?
        let running: Bool?
        let pid: Int?
        let configPath: String?
        let ownerPid: Int?
        let error: String?
    }

    private struct PingRequest: Encodable {
        let action = "ping"
    }

    private struct StatusRequest: Encodable {
        let action = "status"
    }

    private struct StopRequest: Encodable {
        let action = "stop"
    }

    private struct SetSystemProxyRequest: Encodable {
        let action = "set-system-proxy"
        let httpPort: Int
        let socksPort: Int
    }

    private struct ClearSystemProxyRequest: Encodable {
        let action = "clear-system-proxy"
    }

    private struct FlushDNSRequest: Encodable {
        let action = "flush-dns"
    }

    private struct StartRequest: Encodable {
        let action = "start"
        let mihomoPath: String
        let workDir: String
        let configPath: String
        let controlSocket: String
        let ownerPid: Int
    }

    /// True if the helper binary and LaunchDaemon plist exist at their system paths.
    nonisolated static var isHelperInstalled: Bool {
        FileManager.default.isExecutableFile(atPath: helperInstallPath)
            && FileManager.default.fileExists(atPath: plistPath)
    }

    /// Pings the helper Unix socket and returns reachability along with its protocol version.
    static func pingHelper() async -> HelperPingInfo {
        do {
            let response = try await send(PingRequest(), timeout: 1.5)
            guard response.ok else {
                return HelperPingInfo(reachable: false, version: nil)
            }
            return HelperPingInfo(reachable: true, version: response.version)
        } catch {
            return HelperPingInfo(reachable: false, version: nil)
        }
    }

    /// Pings the helper Unix socket and verifies `{"ok": true}`.
    static func isHelperReachable() async -> Bool {
        await pingHelper().reachable
    }

    /// Returns whether `yg-mihomo` is currently running under the helper daemon.
    static func helperStatus() async -> Bool {
        (await detailedStatus())?.running ?? false
    }

    /// Queries full runtime state from the helper daemon.
    static func detailedStatus() async -> HelperStatus? {
        do {
            let response = try await send(StatusRequest(), timeout: 2.0)
            guard response.ok else { return nil }
            return HelperStatus(
                running: response.running ?? false,
                pid: response.pid ?? 0,
                configPath: response.configPath,
                ownerPid: response.ownerPid,
                version: response.version
            )
        } catch {
            return nil
        }
    }

    /// Installs or updates the LaunchDaemon helper using a single macOS administrator prompt,
    /// then waits up to 5 seconds until the helper Unix socket becomes reachable.
    static func installHelper() async throws {
        guard let bundledBinary = Bundle.main.url(forAuxiliaryExecutable: "yg-tunnel") else {
            throw YGTunHelperError.missingBundledHelper
        }
        let binaryPath = bundledBinary.standardizedFileURL.path
        guard FileManager.default.isExecutableFile(atPath: binaryPath) else {
            throw YGTunHelperError.missingBundledHelper
        }
        guard !binaryPath.unicodeScalars.contains(where: { $0.value < 0x20 || $0.value == 0x7F }) else {
            throw YGTunHelperError.installFailed("应用路径包含非法字符。")
        }

        let tempPlistURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("com.winjay.personalvpn.helper-\(UUID().uuidString).plist")
        let plistContent = launchDaemonPlistXML()
        try plistContent.write(to: tempPlistURL, atomically: true, encoding: .utf8)
        _ = Darwin.chmod(tempPlistURL.path, mode_t(0o644))
        defer { try? FileManager.default.removeItem(at: tempPlistURL) }

        let shellCommand = [
            "set -e",
            "/bin/mkdir -p /Library/PrivilegedHelperTools /Library/LaunchDaemons",
            "/bin/launchctl bootout system/\(label) >/dev/null 2>&1 || true",
            "i=0; while /bin/launchctl print system/\(label) >/dev/null 2>&1 && [ \"$i\" -lt 15 ]; do /bin/sleep 0.2; i=$((i+1)); done",
            "/bin/rm -f \(shellQuote(socketPath))",
            "/usr/bin/install -o root -g wheel -m 755 \(shellQuote(binaryPath)) \(shellQuote(helperInstallPath))",
            "/usr/bin/install -o root -g wheel -m 644 \(shellQuote(tempPlistURL.path)) \(shellQuote(plistPath))",
            "/usr/bin/xattr -c \(shellQuote(helperInstallPath)) \(shellQuote(plistPath)) >/dev/null 2>&1 || true",
            "/bin/launchctl enable system/\(label) >/dev/null 2>&1 || true",
            "/bin/launchctl bootstrap system \(shellQuote(plistPath))",
            "/bin/launchctl kickstart -k system/\(label) >/dev/null 2>&1 || true"
        ].joined(separator: " && ")

        log.notice("installing privileged TUN helper via administrator authorization")
        try await runPrivilegedShell(
            shellCommand,
            prompt: "意构加速需要安装一次性后台服务，此后切换系统代理与 TUN 模式无需重复输入密码。"
        )

        let deadline = ContinuousClock.now + .seconds(5)
        while ContinuousClock.now < deadline {
            if await isHelperReachable() {
                log.notice("privileged TUN helper is installed and reachable")
                return
            }
            try await Task.sleep(for: .milliseconds(150))
        }

        throw YGTunHelperError.helperUnreachable("TUN 后台服务已安装，但未在 5 秒内响应，请重试。")
    }

    /// Stops, unloads, and removes the root LaunchDaemon helper and its runtime artifacts
    /// using a single macOS administrator prompt.
    static func uninstallHelper() async throws {
        let filesToRemove = ([helperInstallPath, plistPath, socketPath] + proxySnapshotPaths)
            .map(shellQuote)
            .joined(separator: " ")

        let shellCommand = [
            "set -e",
            "/bin/launchctl bootout system/\(label) >/dev/null 2>&1 || true",
            "i=0; while /bin/launchctl print system/\(label) >/dev/null 2>&1 && [ \"$i\" -lt 15 ]; do /bin/sleep 0.2; i=$((i+1)); done",
            "/bin/rm -f \(filesToRemove)"
        ].joined(separator: " && ")

        log.notice("uninstalling privileged TUN helper via administrator authorization")
        try await runPrivilegedShell(
            shellCommand,
            prompt: "意构加速需要管理员权限以卸载后台服务并清理系统启动项。",
            isUninstall: true
        )

        guard !isHelperInstalled,
              !FileManager.default.fileExists(atPath: helperInstallPath),
              !FileManager.default.fileExists(atPath: plistPath) else {
            throw YGTunHelperError.uninstallFailed("后台服务文件未能完全清理，请重试。")
        }
        log.notice("privileged TUN helper uninstalled")
    }

    /// Asks the helper daemon to launch `yg-mihomo` as root for TUN mode.
    static func startMihomo(
        mihomoPath: String,
        workDir: String,
        configPath: String,
        controlSocket: String
    ) async throws {
        guard isHelperInstalled else {
            throw YGTunHelperError.helperNotInstalled
        }
        let request = StartRequest(
            mihomoPath: mihomoPath,
            workDir: workDir,
            configPath: configPath,
            controlSocket: controlSocket,
            ownerPid: Int(getpid())
        )
        let response = try await send(request, timeout: 15.0)
        guard response.ok else {
            throw YGTunHelperError.requestFailed(response.error ?? "启动 TUN 核心失败。")
        }
        log.notice("helper started mihomo pid=\(response.pid ?? 0)")
    }

    /// Asks the helper daemon to gracefully stop `yg-mihomo` and release the `utun` interface.
    static func stopMihomo() async throws {
        guard isHelperInstalled || FileManager.default.fileExists(atPath: socketPath) else {
            return
        }
        let response = try await send(StopRequest(), timeout: 8.0)
        guard response.ok else {
            throw YGTunHelperError.requestFailed(response.error ?? "停止 TUN 核心失败。")
        }
        log.notice("helper stopped mihomo")
    }

    /// Enables macOS system proxy via the root helper without triggering an interactive password prompt.
    static func setSystemProxy(httpPort: Int, socksPort: Int) async throws {
        guard isHelperInstalled || FileManager.default.fileExists(atPath: socketPath) else {
            throw YGTunHelperError.helperNotInstalled
        }
        let response = try await send(SetSystemProxyRequest(httpPort: httpPort, socksPort: socksPort), timeout: 6.0)
        guard response.ok else {
            throw YGTunHelperError.requestFailed(response.error ?? "设置系统代理失败。")
        }
        log.notice("helper enabled system proxy http=\(httpPort) socks=\(socksPort)")
    }

    /// Disables macOS system proxy via the root helper without triggering an interactive password prompt.
    static func clearSystemProxy() async throws {
        guard isHelperInstalled || FileManager.default.fileExists(atPath: socketPath) else {
            return
        }
        let response = try await send(ClearSystemProxyRequest(), timeout: 6.0)
        guard response.ok else {
            throw YGTunHelperError.requestFailed(response.error ?? "关闭系统代理失败。")
        }
        log.notice("helper cleared system proxy")
    }

    /// Asks the helper daemon to flush the macOS DNS cache (best-effort; silently ignored on failure or when uninstalled).
    static func flushDNSCache() async {
        guard isHelperInstalled || FileManager.default.fileExists(atPath: socketPath) else {
            return
        }
        _ = try? await send(FlushDNSRequest(), timeout: 3.0)
    }

    /// Synchronous system proxy cleanup for `applicationWillTerminate`.
    nonisolated static func clearSystemProxySync(timeout: TimeInterval = 2.0) {
        guard FileManager.default.fileExists(atPath: socketPath) else { return }
        guard let data = try? JSONEncoder().encode(ClearSystemProxyRequest()) else { return }
        _ = try? sendRawSync(payloadData: data, timeout: timeout)
    }

    /// Synchronous stop intended strictly for `applicationWillTerminate` so `utun` routes are torn down before process exit.
    nonisolated static func stopMihomoSync(timeout: TimeInterval = 2.0) {
        guard FileManager.default.fileExists(atPath: socketPath) else { return }
        guard let data = try? JSONEncoder().encode(StopRequest()) else { return }
        _ = try? sendRawSync(payloadData: data, timeout: timeout)
    }

    // MARK: - Private Helpers

    private static func launchDaemonPlistXML() -> String {
        """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0">
        <dict>
            <key>Label</key>
            <string>\(label)</string>
            <key>AssociatedBundleIdentifiers</key>
            <array>
                <string>com.winjay.personalvpn</string>
            </array>
            <key>ProgramArguments</key>
            <array>
                <string>\(helperInstallPath)</string>
                <string>helper-daemon</string>
            </array>
            <key>RunAtLoad</key>
            <true/>
            <key>KeepAlive</key>
            <true/>
        </dict>
        </plist>
        """
    }

    private nonisolated static func shellQuote(_ value: String) -> String {
        "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    private nonisolated static func appleScriptQuote(_ value: String) -> String {
        let escaped = value
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
        return "\"\(escaped)\""
    }

    private static func runPrivilegedShell(_ command: String, prompt: String, isUninstall: Bool = false) async throws {
        let source = "do shell script \(appleScriptQuote(command)) with prompt \(appleScriptQuote(prompt)) with administrator privileges"
        try await Task.detached(priority: .userInitiated) {
            let makeError: (String) -> YGTunHelperError = { detail in
                isUninstall ? .uninstallFailed(detail) : .installFailed(detail)
            }
            guard let script = NSAppleScript(source: source) else {
                throw makeError("无法创建系统授权脚本。")
            }
            var errorInfo: NSDictionary?
            _ = script.executeAndReturnError(&errorInfo)
            if let errorInfo {
                let code = errorInfo[NSAppleScript.errorNumber] as? Int ?? 0
                if code == -128 {
                    throw YGTunHelperError.authorizationCancelled
                }
                let brief = (errorInfo[NSAppleScript.errorBriefMessage] as? String)
                    ?? (errorInfo[NSAppleScript.errorMessage] as? String)
                    ?? "错误代码 \(code)"
                throw makeError(brief)
            }
        }.value
    }

    private static func send<Request: Encodable>(_ request: Request, timeout: TimeInterval) async throws -> HelperResponse {
        let payloadData = try JSONEncoder().encode(request)
        return try await Task.detached(priority: .userInitiated) {
            try sendRawSync(payloadData: payloadData, timeout: timeout)
        }.value
    }

    private nonisolated static func sendRawSync(payloadData: Data, timeout: TimeInterval) throws -> HelperResponse {
        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw YGTunHelperError.helperUnreachable("无法创建本地通信套接字。")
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
            throw YGTunHelperError.helperUnreachable("后台服务套接字路径超出长度限制。")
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

        let connectRC = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        if connectRC != 0 {
            let err = errno
            if !isHelperInstalled {
                throw YGTunHelperError.helperNotInstalled
            }
            let detail = err == ENOENT || err == ECONNREFUSED
                ? "TUN 后台服务未运行，请重新授权安装后台服务。"
                : "无法连接 TUN 后台服务（errno \(err)）。"
            throw YGTunHelperError.helperUnreachable(detail)
        }

        var lineData = payloadData
        lineData.append(10)
        try writeAll(fd: fd, data: lineData)

        let replyData = try readLine(fd: fd, maxBytes: 65536)
        guard !replyData.isEmpty else {
            throw YGTunHelperError.helperUnreachable("TUN 后台服务未返回响应。")
        }
        do {
            return try JSONDecoder().decode(HelperResponse.self, from: replyData)
        } catch {
            throw YGTunHelperError.requestFailed("TUN 后台服务响应格式异常。")
        }
    }

    private nonisolated static func writeAll(fd: Int32, data: Data) throws {
        try data.withUnsafeBytes { rawBuffer in
            guard let base = rawBuffer.baseAddress else { return }
            var offset = 0
            while offset < rawBuffer.count {
                let written = Darwin.write(fd, base.advanced(by: offset), rawBuffer.count - offset)
                if written < 0 {
                    if errno == EINTR { continue }
                    throw YGTunHelperError.helperUnreachable("向 TUN 后台服务发送请求失败。")
                }
                if written == 0 {
                    throw YGTunHelperError.helperUnreachable("TUN 后台服务提前关闭了连接。")
                }
                offset += written
            }
        }
    }

    private nonisolated static func readLine(fd: Int32, maxBytes: Int) throws -> Data {
        var result = Data()
        var buffer = [UInt8](repeating: 0, count: 4096)
        while result.count < maxBytes {
            let count = buffer.withUnsafeMutableBytes { ptr -> ssize_t in
                guard let base = ptr.baseAddress else { return -1 }
                return Darwin.read(fd, base, min(ptr.count, maxBytes - result.count))
            }
            if count < 0 {
                if errno == EINTR { continue }
                if errno == EAGAIN || errno == EWOULDBLOCK {
                    throw YGTunHelperError.helperUnreachable("等待 TUN 后台服务响应超时。")
                }
                throw YGTunHelperError.helperUnreachable("读取 TUN 后台服务响应失败。")
            }
            if count == 0 { break }
            result.append(contentsOf: buffer.prefix(Int(count)))
            if let newlineIndex = result.firstIndex(of: 10) {
                return Data(result[..<newlineIndex])
            }
        }
        return result
    }
}

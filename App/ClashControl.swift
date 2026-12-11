import Darwin
import Foundation

struct YGPortOccupant: Equatable, Sendable {
    let port: Int
    let pid: pid_t?
    let name: String
}

struct YGPortBusyError: LocalizedError, Equatable, Sendable {
    let occupant: YGPortOccupant

    var errorDescription: String? {
        "端口 \(occupant.port) 已被「\(occupant.name)」占用。"
    }
}

/// Read-only loopback TCP port checks and user-confirmed occupant cleanup.
/// Only terminates a listening process after explicit user confirmation; never quits Clash Party GUI.
enum ClashControl {
    /// True if any process is actively listening on loopback TCP for `port` (unaffected by cross-UID TIME_WAIT).
    static func isPortListening(_ port: Int) -> Bool {
        guard (1...65535).contains(port) else { return false }
        return isLoopbackPortListeningIPv4(port) || isLoopbackPortListeningIPv6(port)
    }

    /// True if the current user can immediately bind and listen on loopback IPv4 `port`.
    static func isPortAvailable(_ port: Int) -> Bool {
        guard (1...65535).contains(port) else { return false }
        if isPortListening(port) {
            return false
        }
        return canBindLoopbackIPv4(port)
    }

    /// Returns the next loopback port that is immediately bindable, starting from `preferred`.
    static func nextAvailablePort(startingFrom preferred: Int, excluding reserved: Set<Int> = []) -> Int {
        let start = max(1024, min(65535, preferred))
        for offset in 0...60 {
            let candidate = start + offset
            if candidate <= 65535 && !reserved.contains(candidate) && isPortAvailable(candidate) {
                return candidate
            }
        }
        return min(65535, start + 1)
    }

    /// Identifies the process listening on `port` via `lsof -Fpc`, falling back to `netstat -anv` and
    /// Clash Party process/config matching when macOS hides root sockets from non-privileged apps.
    static func portOccupant(for port: Int) -> YGPortOccupant {
        if let info = lsofListener(port: port) {
            return YGPortOccupant(port: port, pid: info.pid, name: friendlyProcessName(pid: info.pid, command: info.command))
        }
        if let info = netstatListener(port: port) {
            return YGPortOccupant(port: port, pid: info.pid, name: friendlyProcessName(pid: info.pid, command: info.command))
        }
        if let info = clashPartyFallbackListener(port: port) {
            return YGPortOccupant(port: port, pid: info.pid, name: "Clash Party")
        }
        return YGPortOccupant(port: port, pid: nil, name: "其他程序")
    }

    /// Sends SIGTERM to the confirmed listening PID (never to YG VPN itself) and waits up to `timeout` seconds for the port to stop listening.
    static func terminateOccupant(_ occupant: YGPortOccupant, timeout: TimeInterval = 3.0) async -> (released: Bool, permissionDenied: Bool) {
        guard let pid = occupant.pid, pid > 1, pid != getpid() else {
            return (false, false)
        }
        let selfBundle = Bundle.main.bundlePath
        let targetPath = processPath(for: pid)
        if !selfBundle.isEmpty && targetPath.hasPrefix(selfBundle) {
            return (false, false)
        }
        return await Task.detached(priority: .userInitiated) {
            if Darwin.kill(pid, SIGTERM) != 0 {
                let err = errno
                if err == EPERM {
                    return (false, true)
                }
                if err == ESRCH {
                    return (!isPortListening(occupant.port), false)
                }
                return (false, false)
            }
            let deadline = ProcessInfo.processInfo.systemUptime + max(0.5, timeout)
            while ProcessInfo.processInfo.systemUptime < deadline {
                if !isPortListening(occupant.port) {
                    return (true, false)
                }
                try? await Task.sleep(nanoseconds: 80_000_000)
            }
            return (!isPortListening(occupant.port), false)
        }.value
    }

    private static func lsofListener(port: Int) -> (pid: pid_t, command: String)? {
        let output = runCapture("/usr/sbin/lsof", ["-nP", "-b", "-iTCP:\(port)", "-sTCP:LISTEN", "-Fpc"], timeout: 2.0)
        var pid: pid_t?
        var command: String?
        for line in output.split(whereSeparator: \.isNewline) {
            if line.hasPrefix("p"), let parsed = pid_t(line.dropFirst()) {
                pid = parsed
            } else if line.hasPrefix("c") {
                command = String(line.dropFirst())
            }
            if let p = pid, let c = command, p > 1 {
                return (p, c)
            }
        }
        if let p = pid, p > 1 {
            return (p, command ?? "")
        }
        return nil
    }

    private static func netstatListener(port: Int) -> (pid: pid_t, command: String)? {
        let output = runCapture("/usr/sbin/netstat", ["-anv", "-p", "tcp"])
        let suffix = ".\(port)"
        for line in output.split(whereSeparator: \.isNewline) {
            guard line.contains("LISTEN"), line.contains(suffix) else { continue }
            let columns = line.split(whereSeparator: { $0 == " " || $0 == "\t" })
            guard columns.count >= 11 else { continue }
            let local = String(columns[3])
            guard local == "127.0.0.1.\(port)" || local == "::1.\(port)" || local == "*.\(port)" || local == "::.\(port)" else { continue }
            // macOS netstat -anv includes "<procname>:<pid>" in column 10 (or nearby).
            for token in columns.dropFirst(6) {
                let str = String(token)
                guard let colon = str.lastIndex(of: ":") else { continue }
                let pidPart = str[str.index(after: colon)...]
                let cmdPart = str[..<colon]
                if let p = pid_t(pidPart), p > 1, !cmdPart.isEmpty {
                    return (p, String(cmdPart))
                }
            }
        }
        return nil
    }

    /// On macOS 27+, non-platform apps cannot enumerate root sockets via `lsof` or `netstat`.
    /// When `port` is actively listening and matches Clash Party's configured listener ports while its sidecar is running,
    /// identify the Clash Party sidecar PID so the alert shows the exact app name and PID.
    private static func clashPartyFallbackListener(port: Int) -> (pid: pid_t, command: String)? {
        guard isPortListening(port) else { return nil }
        let psOutput = runCapture("/bin/ps", ["-axo", "pid=,comm="])
        var sidecarPID: pid_t?
        for line in psOutput.split(whereSeparator: \.isNewline) {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            guard trimmed.contains("Clash Party.app/Contents/Resources/sidecar/") else { continue }
            let parts = trimmed.split(maxSplits: 1, whereSeparator: { $0 == " " || $0 == "\t" })
            if let first = parts.first, let pid = pid_t(first), pid > 1 {
                sidecarPID = pid
                break
            }
        }
        guard let pid = sidecarPID else { return nil }
        let configuredPorts = clashPartyConfiguredPorts()
        if configuredPorts.contains(port) || (configuredPorts.isEmpty && port == 7890) {
            return (pid, "mihomo")
        }
        return nil
    }

    private static func clashPartyConfiguredPorts() -> Set<Int> {
        let configURL = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/mihomo-party/work/config.yaml")
        guard let content = try? String(contentsOf: configURL, encoding: .utf8) else { return [] }
        let keys = ["mixed-port:", "port:", "socks-port:"]
        var ports: Set<Int> = []
        for rawLine in content.split(whereSeparator: \.isNewline) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            for key in keys where line.hasPrefix(key) {
                let value = line.dropFirst(key.count).trimmingCharacters(in: .whitespaces)
                if let port = Int(value), (1...65535).contains(port) {
                    ports.insert(port)
                }
            }
        }
        return ports
    }

    private static func friendlyProcessName(pid: pid_t, command: String) -> String {
        let path = processPath(for: pid)
        if path.contains("Clash Party.app") {
            return "Clash Party"
        }
        if path.isEmpty {
            let psLine = runCapture("/bin/ps", ["-ww", "-p", "\(pid)", "-o", "comm="]).trimmingCharacters(in: .whitespacesAndNewlines)
            if psLine.contains("Clash Party.app") {
                return "Clash Party"
            }
            if !psLine.isEmpty {
                return URL(fileURLWithPath: psLine).lastPathComponent
            }
        }
        if !path.isEmpty {
            return URL(fileURLWithPath: path).lastPathComponent
        }
        let cleaned = command.trimmingCharacters(in: .whitespacesAndNewlines)
        return cleaned.isEmpty ? "其他程序" : cleaned
    }

    private static func processPath(for pid: pid_t) -> String {
        var buffer = [CChar](repeating: 0, count: 4096)
        let length = proc_pidpath(pid, &buffer, UInt32(buffer.count))
        guard length > 0 else { return "" }
        return String(cString: buffer)
    }

    private static func runCapture(_ executable: String, _ arguments: [String], timeout: TimeInterval = 2.0) -> String {
        let process = Process()
        let pipe = Pipe()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = arguments
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = pipe
        process.standardError = FileHandle.nullDevice

        let exitSemaphore = DispatchSemaphore(value: 0)
        process.terminationHandler = { _ in
            exitSemaphore.signal()
        }

        do {
            try process.run()
        } catch {
            process.terminationHandler = nil
            try? pipe.fileHandleForReading.close()
            try? pipe.fileHandleForWriting.close()
            return ""
        }
        try? pipe.fileHandleForWriting.close()

        let readGroup = DispatchGroup()
        let lock = NSLock()
        var outputData = Data()
        readGroup.enter()
        DispatchQueue.global(qos: .utility).async {
            let data = (try? pipe.fileHandleForReading.readToEnd()) ?? Data()
            try? pipe.fileHandleForReading.close()
            lock.lock()
            outputData = data
            lock.unlock()
            readGroup.leave()
        }

        if exitSemaphore.wait(timeout: .now() + max(0.2, timeout)) == .timedOut {
            if process.isRunning {
                process.terminate()
                let killDeadline = ProcessInfo.processInfo.systemUptime + 0.2
                while process.isRunning && ProcessInfo.processInfo.systemUptime < killDeadline {
                    Thread.sleep(forTimeInterval: 0.02)
                }
                if process.isRunning {
                    Darwin.kill(process.processIdentifier, SIGKILL)
                }
            }
            return ""
        }

        _ = readGroup.wait(timeout: .now() + 0.3)
        lock.lock()
        let data = outputData
        lock.unlock()
        return String(decoding: data, as: UTF8.self)
    }

    private static func isLoopbackPortListeningIPv4(_ port: Int) -> Bool {
        let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return false }
        defer { Darwin.close(fd) }
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = UInt16(port).bigEndian
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        return nonBlockingConnectSucceeded(fd: fd) {
            withUnsafePointer(to: &addr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        }
    }

    private static func isLoopbackPortListeningIPv6(_ port: Int) -> Bool {
        let fd = Darwin.socket(AF_INET6, SOCK_STREAM, 0)
        guard fd >= 0 else { return false }
        defer { Darwin.close(fd) }
        var addr = sockaddr_in6()
        addr.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
        addr.sin6_family = sa_family_t(AF_INET6)
        addr.sin6_port = UInt16(port).bigEndian
        addr.sin6_addr = in6addr_loopback
        return nonBlockingConnectSucceeded(fd: fd) {
            withUnsafePointer(to: &addr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in6>.size))
                }
            }
        }
    }

    private static func nonBlockingConnectSucceeded(fd: Int32, connectCall: () -> Int32) -> Bool {
        let flags = fcntl(fd, F_GETFL, 0)
        if flags >= 0 {
            _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
        }
        let rc = connectCall()
        if rc == 0 {
            return true
        }
        guard errno == EINPROGRESS else {
            return false
        }
        var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
        let ready = Darwin.poll(&pfd, 1, 80)
        guard ready > 0 else { return false }
        var socketError: Int32 = 0
        var errorLength = socklen_t(MemoryLayout<Int32>.size)
        guard getsockopt(fd, SOL_SOCKET, SO_ERROR, &socketError, &errorLength) == 0 else {
            return false
        }
        return socketError == 0
    }

    private static func canBindLoopbackIPv4(_ port: Int) -> Bool {
        let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return false }
        defer { Darwin.close(fd) }
        var reuse: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, socklen_t(MemoryLayout.size(ofValue: reuse)))
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = UInt16(port).bigEndian
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        let bindResult = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        return bindResult == 0 && Darwin.listen(fd, 1) == 0
    }
}

import Darwin
import Foundation

struct YGYAMLImportedProxy: Codable, Equatable, Sendable {
    let name: String
    let proxyName: String
    let type: String
    let server: String
    let port: Int
    let proxyYAML: String
}

struct YGYAMLImportedRules: Equatable, Sendable {
    let entries: [YGClashSnapshotFile.Entry]
    let directCount: Int
    let proxyCount: Int
    let rejectCount: Int
    let skippedCount: Int
    let skippedRuleSetCount: Int
}

struct YGYAMLImportResult: Equatable, Sendable {
    let fileName: String
    let proxies: [YGYAMLImportedProxy]
    let rules: YGYAMLImportedRules?
    let skippedProxyCount: Int
}

enum YGYAMLImportError: LocalizedError, Equatable, Sendable {
    case missingParserScript
    case fileTooLarge
    case invalidYAML
    case emptyContent
    case parseTimeout
    case executionFailed(String)

    var errorDescription: String? {
        switch self {
        case .missingParserScript:
            return "缺少 YAML 解析脚本，请重新安装 YG VPN。"
        case .fileTooLarge:
            return "YAML 文件体积超过 16 MB 上限，已取消导入。"
        case .invalidYAML:
            return "YAML 文件格式无效或包含不受支持的结构，请检查文件后重试。"
        case .emptyContent:
            return "YAML 文件中未包含可导入的代理节点或分流规则。"
        case .parseTimeout:
            return "解析 YAML 文件超时，请检查文件大小或内容后重试。"
        case .executionFailed(let reason):
            return reason
        }
    }
}

enum YGYAMLImporter {
    static let maxInputBytes: Int = 16 * 1024 * 1024
    private static let maxStdoutBytes: Int = 32 * 1024 * 1024
    private static let maxStderrBytes: Int = 64 * 1024
    private static let timeoutSeconds: Int = 20

    private struct ParserOutput: Decodable {
        struct RulesPayload: Decodable {
            let entries: [YGClashSnapshotFile.Entry]
            let directCount: Int
            let proxyCount: Int
            let rejectCount: Int
            let skippedCount: Int
            let skippedRuleSetCount: Int
        }

        let ok: Bool
        let code: String?
        let proxies: [YGYAMLImportedProxy]?
        let skippedProxyCount: Int?
        let rules: RulesPayload?
    }

    static func parseFile(at url: URL, scriptURL: URL? = nil) async throws -> YGYAMLImportResult {
        guard let resolvedScriptURL = scriptURL ?? Bundle.main.url(forResource: "yaml_import", withExtension: "rb"),
              FileManager.default.fileExists(atPath: resolvedScriptURL.path) else {
            throw YGYAMLImportError.missingParserScript
        }

        let fm = FileManager.default
        var isDirectory: ObjCBool = false
        guard fm.fileExists(atPath: url.path, isDirectory: &isDirectory), !isDirectory.boolValue else {
            throw YGYAMLImportError.executionFailed("无法读取所选 YAML 文件。")
        }

        if let attrs = try? fm.attributesOfItem(atPath: url.path),
           let fileSize = (attrs[.size] as? NSNumber)?.int64Value,
           fileSize > Int64(maxInputBytes) {
            throw YGYAMLImportError.fileTooLarge
        }

        let (stdoutData, _) = try await runParserProcess(scriptURL: resolvedScriptURL, inputURL: url)

        let decoded: ParserOutput
        do {
            decoded = try JSONDecoder().decode(ParserOutput.self, from: stdoutData)
        } catch {
            // Never expose raw stdout/stderr or parser diagnostics, which might contain secrets.
            throw YGYAMLImportError.executionFailed("解析 YAML 文件失败，请确认文件为有效的 Clash/Mihomo 配置。")
        }

        guard decoded.ok else {
            throw mapParserError(code: decoded.code)
        }

        let rawProxies = decoded.proxies ?? []
        var validatedProxies: [YGYAMLImportedProxy] = []
        validatedProxies.reserveCapacity(rawProxies.count)

        for proxy in rawProxies {
            guard (1...65535).contains(proxy.port),
                  !proxy.server.isEmpty,
                  !proxy.name.isEmpty,
                  !proxy.proxyName.isEmpty else {
                throw YGYAMLImportError.invalidYAML
            }
            let validated: (lines: [String], names: [String])
            do {
                validated = try YGNodePackage.validateExtraProxiesYAML(proxy.proxyYAML)
            } catch {
                throw YGYAMLImportError.invalidYAML
            }
            guard validated.names.count == 1, validated.names.first == proxy.proxyName else {
                throw YGYAMLImportError.invalidYAML
            }
            validatedProxies.append(proxy)
        }

        let importedRules: YGYAMLImportedRules? = decoded.rules.map { payload in
            YGYAMLImportedRules(
                entries: payload.entries,
                directCount: payload.directCount,
                proxyCount: payload.proxyCount,
                rejectCount: payload.rejectCount,
                skippedCount: payload.skippedCount,
                skippedRuleSetCount: payload.skippedRuleSetCount
            )
        }

        let skippedProxyCount = max(0, decoded.skippedProxyCount ?? 0)
        if validatedProxies.isEmpty && importedRules == nil && skippedProxyCount == 0 {
            throw YGYAMLImportError.emptyContent
        }

        let fileName = sanitizeFileName(url.lastPathComponent)
        return YGYAMLImportResult(
            fileName: fileName,
            proxies: validatedProxies,
            rules: importedRules,
            skippedProxyCount: skippedProxyCount
        )
    }

    static func parseData(_ data: Data, fileName: String, scriptURL: URL? = nil) async throws -> YGYAMLImportResult {
        guard data.count <= maxInputBytes else {
            throw YGYAMLImportError.fileTooLarge
        }
        guard !data.isEmpty else {
            throw YGYAMLImportError.emptyContent
        }

        let fm = FileManager.default
        let tempURL = fm.temporaryDirectory.appendingPathComponent(".yg-yaml-import-\(UUID().uuidString).yaml", isDirectory: false)
        guard fm.createFile(atPath: tempURL.path, contents: nil, attributes: [.posixPermissions: 0o600]) else {
            throw YGYAMLImportError.executionFailed("无法创建临时文件以解析 YAML 内容。")
        }
        defer {
            try? fm.removeItem(at: tempURL)
        }

        _ = Darwin.chmod(tempURL.path, mode_t(0o600))
        do {
            try data.write(to: tempURL, options: [])
            _ = Darwin.chmod(tempURL.path, mode_t(0o600))
        } catch {
            throw YGYAMLImportError.executionFailed("写入临时 YAML 文件失败。")
        }

        let parsed = try await parseFile(at: tempURL, scriptURL: scriptURL)
        return YGYAMLImportResult(
            fileName: sanitizeFileName(fileName),
            proxies: parsed.proxies,
            rules: parsed.rules,
            skippedProxyCount: parsed.skippedProxyCount
        )
    }

    static func protocolDisplayName(_ type: String) -> String {
        let trimmed = type.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return "Unknown" }

        switch trimmed.lowercased() {
        case "hysteria2":
            return "Hysteria2"
        case "hysteria":
            return "Hysteria"
        case "vless":
            return "VLESS"
        case "vmess":
            return "VMess"
        case "ss", "shadowsocks":
            return "Shadowsocks"
        case "ssr", "shadowsocksr":
            return "SSR"
        case "trojan":
            return "Trojan"
        case "wireguard":
            return "WireGuard"
        case "tuic":
            return "TUIC"
        case "socks5":
            return "SOCKS5"
        case "http":
            return "HTTP"
        case "snell":
            return "Snell"
        case "ssh":
            return "SSH"
        case "anytls":
            return "AnyTLS"
        case "mieru":
            return "Mieru"
        case "sudoku":
            return "Sudoku"
        case "masque":
            return "MASQUE"
        case "trusttunnel":
            return "TrustTunnel"
        case "shadowquic":
            return "ShadowQUIC"
        case "openvpn":
            return "OpenVPN"
        case "tailscale":
            return "Tailscale"
        case "zerotier":
            return "ZeroTier"
        case "easytier":
            return "EasyTier"
        case "gost-relay", "gostrelay":
            return "GOST Relay"
        default:
            if trimmed.count <= 4 {
                return trimmed.uppercased()
            }
            return trimmed.prefix(1).uppercased() + trimmed.dropFirst()
        }
    }

    static func protocolSummary(for proxies: [YGYAMLImportedProxy]) -> String {
        guard !proxies.isEmpty else { return "" }
        var counts: [String: Int] = [:]
        for proxy in proxies {
            let display = protocolDisplayName(proxy.type)
            counts[display, default: 0] += 1
        }
        return counts
            .sorted { lhs, rhs in
                if lhs.value != rhs.value {
                    return lhs.value > rhs.value
                }
                return lhs.key < rhs.key
            }
            .map { "\($0.key) ×\($0.value)" }
            .joined(separator: " · ")
    }

    // MARK: - Private Helpers

    private static func mapParserError(code: String?) -> YGYAMLImportError {
        switch code {
        case "file_too_large":
            return .fileTooLarge
        case "empty_content":
            return .emptyContent
        case "invalid_yaml", "invalid_encoding", "unsafe_yaml_tag", "yaml_too_complex":
            return .invalidYAML
        case "file_not_found", "read_failed":
            return .executionFailed("无法读取所选 YAML 文件。")
        default:
            let safeCode = code.flatMap {
                $0.range(of: #"^[a-z0-9_]{1,48}$"#, options: .regularExpression) != nil ? $0 : nil
            } ?? "parse_failed"
            return .executionFailed("解析 YAML 文件失败（\(safeCode)）。")
        }
    }

    private static func sanitizeFileName(_ raw: String) -> String {
        let cleaned = raw
            .unicodeScalars
            .filter { $0.value >= 0x20 && $0.value != 0x7F }
            .map(String.init)
            .joined()
            .trimmingCharacters(in: .whitespacesAndNewlines)
        return cleaned.isEmpty ? "import.yaml" : cleaned
    }

    private static func runParserProcess(scriptURL: URL, inputURL: URL) async throws -> (Data, Data) {
        let process = Process()
        let stdoutPipe = Pipe()
        let stderrPipe = Pipe()

        process.executableURL = URL(fileURLWithPath: "/usr/bin/ruby")
        process.arguments = ["--disable-gems", scriptURL.path, "parse", inputURL.path]
        process.environment = [
            "PATH": "/usr/bin:/bin",
            "LANG": "en_US.UTF-8",
            "LC_ALL": "en_US.UTF-8"
        ]
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = stdoutPipe
        process.standardError = stderrPipe

        let exitSemaphore = DispatchSemaphore(value: 0)
        process.terminationHandler = { _ in
            exitSemaphore.signal()
        }

        do {
            try process.run()
        } catch {
            process.terminationHandler = nil
            throw YGYAMLImportError.executionFailed("无法启动 YAML 解析器。")
        }
        try? stdoutPipe.fileHandleForWriting.close()
        try? stderrPipe.fileHandleForWriting.close()

        let outFD = stdoutPipe.fileHandleForReading.fileDescriptor
        let errFD = stderrPipe.fileHandleForReading.fileDescriptor
        let timeoutSec = timeoutSeconds
        let maxOut = maxStdoutBytes
        let maxErr = maxStderrBytes

        defer {
            try? stdoutPipe.fileHandleForReading.close()
            try? stderrPipe.fileHandleForReading.close()
        }

        return try await withThrowingTaskGroup(of: (Data, Data).self) { group in
            group.addTask {
                await withCheckedContinuation { (continuation: CheckedContinuation<(Data, Data), Never>) in
                    final class PipeResultBox: @unchecked Sendable {
                        var out = Data()
                        var err = Data()
                    }
                    let box = PipeResultBox()
                    let ioGroup = DispatchGroup()
                    // Drain stdout and stderr concurrently on GCD threads (never block Swift cooperative threads
                    // or call NSConcreteTask.waitUntilExit() which spins a CFRunLoop and can miss wakeups).
                    ioGroup.enter()
                    DispatchQueue.global(qos: .userInitiated).async {
                        box.out = Self.readAllFD(outFD, maxBytes: maxOut)
                        ioGroup.leave()
                    }
                    ioGroup.enter()
                    DispatchQueue.global(qos: .userInitiated).async {
                        box.err = Self.readAllFD(errFD, maxBytes: maxErr)
                        ioGroup.leave()
                    }
                    ioGroup.notify(queue: DispatchQueue.global(qos: .userInitiated)) {
                        _ = exitSemaphore.wait(timeout: .now() + .seconds(2))
                        continuation.resume(returning: (box.out, box.err))
                    }
                }
            }
            group.addTask {
                try await Task.sleep(for: .seconds(timeoutSec))
                if process.isRunning {
                    process.terminate()
                }
                throw YGYAMLImportError.parseTimeout
            }

            defer {
                group.cancelAll()
                if process.isRunning {
                    process.terminate()
                    kill(process.processIdentifier, SIGKILL)
                }
            }

            guard let first = try await group.next() else {
                throw YGYAMLImportError.executionFailed("解析 YAML 文件失败。")
            }
            return first
        }
    }

    private nonisolated static func readAllFD(_ fd: Int32, maxBytes: Int) -> Data {
        var result = Data()
        var buffer = [UInt8](repeating: 0, count: 8192)
        while result.count < maxBytes {
            let count = buffer.withUnsafeMutableBytes { ptr -> ssize_t in
                guard let base = ptr.baseAddress else { return -1 }
                return Darwin.read(fd, base, min(ptr.count, maxBytes - result.count))
            }
            if count < 0 {
                if errno == EINTR { continue }
                break
            }
            if count == 0 { break }
            result.append(contentsOf: buffer.prefix(Int(count)))
        }
        return result
    }
}

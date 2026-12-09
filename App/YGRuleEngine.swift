import Darwin
import Foundation
import Network
import OSLog

/// Metadata stored alongside the offline sanitized Clash rule snapshot.
struct YGClashSnapshotMeta: Codable, Equatable, Sendable {
    let syncedAt: Date
    let source: String
    let ruleCount: Int
    let directCount: Int
    let proxyCount: Int
}

/// Offline rule snapshot persisted at `~/Library/Application Support/YG VPN/Policy/clash-snapshot.json`.
/// Never contains proxy node credentials, server addresses, or subscription URLs.
struct YGClashSnapshotFile: Codable, Sendable {
    struct Entry: Codable, Equatable, Sendable {
        let kind: String
        let condition: String
        let action: String
    }

    struct ProviderSummary: Codable, Equatable, Sendable {
        let name: String
        let ruleCount: Int?
    }

    let meta: YGClashSnapshotMeta
    let entries: [Entry]
    let ruleProviders: [ProviderSummary]?
}

/// Builds offline Mihomo routing rules and manages sanitized Clash rule snapshots.
enum YGRuleEngine {
    static let log = Logger(subsystem: "com.winjay.personalvpn", category: "RuleEngine")

    private struct AIPolicy: Decodable {
        let bundles: [String]
        let domains: [String]
    }

    private struct DiscoveryNotice: Decodable {
        let event: String
        let code: String?
        let source: String?
        let ruleCount: Int?
        let providerCount: Int?
        let actions: [String: Int]?
    }

    private static let allowedActions: Set<String> = [
        "YG", "DIRECT", "REJECT", "REJECT-DROP", "PASS", "PASS-RULE"
    ]

    private static let offlineExecutableKinds: Set<String> = [
        "MATCH",
        "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-WILDCARD", "DOMAIN-REGEX",
        "GEOIP", "GEOSITE",
        "IP-CIDR", "IP-CIDR6", "IP-SUFFIX",
        "DST-PORT", "NETWORK",
        "PROCESS-NAME", "PROCESS-PATH", "PROCESS-NAME-WILDCARD", "PROCESS-PATH-WILDCARD",
        "PROCESS-NAME-REGEX", "PROCESS-PATH-REGEX",
        "AND", "OR", "NOT"
    ]

    private static let complexKinds: Set<String> = [
        "AND", "OR", "NOT", "PROCESS-PATH-REGEX", "PROCESS-NAME-REGEX", "DOMAIN-REGEX"
    ]

    private static let builtinGeoRules: [String] = [
        "GEOSITE,private,DIRECT",
        "GEOIP,private,DIRECT,no-resolve",
        "DOMAIN-SUFFIX,local,DIRECT",
        "GEOSITE,cn,DIRECT",
        "GEOIP,CN,DIRECT,no-resolve",
        "MATCH,YG"
    ]

    private static let fallbackAIPolicy = AIPolicy(
        bundles: [
            "Gemini.app",
            "Google Gemini.app",
            "Gemini via Clash Party.app",
            "Antigravity.app",
            "ChatGPT.app"
        ],
        domains: [
            "gemini.google.com",
            "aistudio.google.com",
            "generativelanguage.googleapis.com",
            "gemini-pa.googleapis.com",
            "geminiweb-pa.clients6.google.com",
            "geminiweb-pa.clients.google.com",
            "businessaicode.googleapis.com",
            "antigravity.google",
            "antigravity.google.com",
            "antigravity-pa.googleapis.com",
            "cloudcode-pa.googleapis.com",
            "daily-cloudcode-pa.googleapis.com",
            "chatgpt.com",
            "openai.com",
            "oaistatic.com",
            "oaiusercontent.com",
            "chatgpt.livekit.cloud"
        ]
    )

    static var policyDirectoryURL: URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support", isDirectory: true)
        return base
            .appendingPathComponent("YG VPN", isDirectory: true)
            .appendingPathComponent("Policy", isDirectory: true)
    }

    static var snapshotFileURL: URL {
        policyDirectoryURL.appendingPathComponent("clash-snapshot.json", isDirectory: false)
    }

    // MARK: - Snapshot Loading

    private struct SnapshotFingerprint: Equatable {
        let path: String
        let mtimeSec: Int
        let mtimeNsec: Int
        let size: Int64
    }

    private static let snapshotCacheLock = NSLock()
    nonisolated(unsafe) private static var snapshotCache: (fingerprint: SnapshotFingerprint, file: YGClashSnapshotFile)?

    private static func snapshotFingerprint(at url: URL) -> SnapshotFingerprint? {
        var st = stat()
        guard stat(url.path, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG else { return nil }
        return SnapshotFingerprint(
            path: url.path,
            mtimeSec: Int(st.st_mtimespec.tv_sec),
            mtimeNsec: Int(st.st_mtimespec.tv_nsec),
            size: Int64(st.st_size)
        )
    }

    /// Drops the in-process snapshot cache; called after every snapshot write.
    static func invalidateClashSnapshotCache() {
        snapshotCacheLock.lock()
        snapshotCache = nil
        snapshotCacheLock.unlock()
    }

    static func loadClashSnapshotFile() -> YGClashSnapshotFile? {
        loadClashSnapshotFile(at: snapshotFileURL)
    }

    /// Decodes the snapshot at most once per `(path, mtime, size)`; repeated main-actor reads hit memory.
    static func loadClashSnapshotFile(at url: URL) -> YGClashSnapshotFile? {
        guard let fingerprint = snapshotFingerprint(at: url) else { return nil }
        snapshotCacheLock.lock()
        if let cached = snapshotCache, cached.fingerprint == fingerprint {
            snapshotCacheLock.unlock()
            return cached.file
        }
        snapshotCacheLock.unlock()

        guard let data = try? Data(contentsOf: url) else { return nil }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        guard let decoded = (try? decoder.decode(YGClashSnapshotFile.self, from: data))
                ?? (try? JSONDecoder().decode(YGClashSnapshotFile.self, from: data)) else {
            return nil
        }
        // Re-check so a concurrent writer never leaves a stale decode cached under the new fingerprint.
        if snapshotFingerprint(at: url) == fingerprint {
            snapshotCacheLock.lock()
            snapshotCache = (fingerprint, decoded)
            snapshotCacheLock.unlock()
        }
        return decoded
    }

    static func loadClashSnapshotMeta() -> YGClashSnapshotMeta? {
        loadClashSnapshotMeta(in: policyDirectoryURL)
    }

    /// Prefers the tiny `clash-snapshot.meta.json` sidecar so cold start never decodes a multi-MB snapshot.
    static func loadClashSnapshotMeta(in directoryURL: URL) -> YGClashSnapshotMeta? {
        let snapshotURL = directoryURL.appendingPathComponent("clash-snapshot.json", isDirectory: false)
        let metaURL = directoryURL.appendingPathComponent("clash-snapshot.meta.json", isDirectory: false)
        guard let snapshotPrint = snapshotFingerprint(at: snapshotURL) else { return nil }
        if let metaPrint = snapshotFingerprint(at: metaURL),
           (metaPrint.mtimeSec, metaPrint.mtimeNsec) >= (snapshotPrint.mtimeSec, snapshotPrint.mtimeNsec),
           let data = try? Data(contentsOf: metaURL) {
            let decoder = JSONDecoder()
            decoder.dateDecodingStrategy = .iso8601
            if let meta = try? decoder.decode(YGClashSnapshotMeta.self, from: data) {
                return meta
            }
        }
        guard let meta = loadClashSnapshotFile(at: snapshotURL)?.meta else { return nil }
        try? writeMetaSidecar(meta, in: directoryURL)
        return meta
    }

    private static func writeMetaSidecar(_ meta: YGClashSnapshotMeta, in dir: URL) throws {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.sortedKeys]
        let data = try encoder.encode(meta)
        let fm = FileManager.default
        let destinationURL = dir.appendingPathComponent("clash-snapshot.meta.json", isDirectory: false)
        let tempURL = dir.appendingPathComponent(".clash-snapshot-meta-\(UUID().uuidString).tmp")
        guard fm.createFile(atPath: tempURL.path, contents: data, attributes: [.posixPermissions: 0o600]) else {
            throw YGTunnelError("无法保存 Clash 规则快照摘要。")
        }
        if rename(tempURL.path, destinationURL.path) != 0 {
            try? fm.removeItem(at: tempURL)
            throw YGTunnelError("无法保存 Clash 规则快照摘要。")
        }
    }

    static func loadClashSnapshotRuleItems() -> [YGRuleSnapshot.Rule]? {
        guard let file = loadClashSnapshotFile() else { return nil }
        return makeSnapshotRules(from: file.entries)
    }

    static func loadClashSnapshotRules() -> YGRuleSnapshot? {
        guard let file = loadClashSnapshotFile() else { return nil }
        let items = makeSnapshotRules(from: file.entries)
        return YGRuleSnapshot(source: file.meta.source, aiEnabled: nil, rules: items)
    }

    // MARK: - One-Shot Sync From Local Clash Party

    static func syncFromLocalClash() async throws -> YGClashSnapshotMeta {
        guard let scriptURL = Bundle.main.url(forResource: "clash_policy", withExtension: "rb") else {
            throw YGTunnelError("缺少本机 Clash 规则同步脚本，请重新安装意构加速。")
        }

        let (stdoutData, stderrData) = try await runClashDiscovery(scriptURL: scriptURL)

        let firstLine: Data
        if let newline = stdoutData.firstIndex(of: 10) {
            firstLine = Data(stdoutData[..<newline])
        } else {
            firstLine = stdoutData
        }
        guard !firstLine.isEmpty else {
            throw YGTunnelError("未能读取本机 Clash 规则状态，请确认 Clash Party 已配置有效规则。")
        }

        let notice: DiscoveryNotice
        do {
            notice = try JSONDecoder().decode(DiscoveryNotice.self, from: firstLine)
        } catch {
            throw YGTunnelError("本机 Clash 规则同步返回格式异常。")
        }

        guard notice.event == "discovered" else {
            throw YGTunnelError(friendlyDiscoveryError(code: notice.code))
        }

        let rawEntries: [YGClashSnapshotFile.Entry]
        do {
            rawEntries = try JSONDecoder().decode([YGClashSnapshotFile.Entry].self, from: stderrData)
        } catch {
            throw YGTunnelError("读取本机 Clash 规则列表失败，请重试。")
        }

        let executableEntries = rawEntries.compactMap(sanitizeOfflineEntry)
        guard !executableEntries.isEmpty else {
            throw YGTunnelError("本机 Clash 配置中没有可离线执行的分流规则（外部规则集需联网订阅，建议使用「自动分流」）。")
        }

        let directCount = executableEntries.reduce(into: 0) { count, entry in
            if entry.action == "DIRECT" { count += 1 }
        }
        let proxyCount = executableEntries.reduce(into: 0) { count, entry in
            if entry.action == "YG" { count += 1 }
        }

        let meta = YGClashSnapshotMeta(
            syncedAt: Date(),
            source: notice.source ?? "local-clash-snapshot",
            ruleCount: executableEntries.count,
            directCount: directCount,
            proxyCount: proxyCount
        )

        let providerSummary: [YGClashSnapshotFile.ProviderSummary]? = {
            guard let count = notice.providerCount, count > 0 else { return nil }
            return [YGClashSnapshotFile.ProviderSummary(name: "skipped-external-providers", ruleCount: count)]
        }()

        let snapshotFile = YGClashSnapshotFile(
            meta: meta,
            entries: executableEntries,
            ruleProviders: providerSummary
        )
        try writeSnapshotFile(snapshotFile)
        log.notice("synced offline Clash snapshot count=\(meta.ruleCount) direct=\(meta.directCount) proxy=\(meta.proxyCount)")
        return meta
    }

    // MARK: - Save Imported YAML Rules

    static func saveImportedClashRules(
        entries: [YGClashSnapshotFile.Entry],
        sourceName: String,
        skippedRuleSetCount: Int = 0
    ) throws -> YGClashSnapshotMeta {
        try saveImportedClashRules(
            entries: entries,
            sourceName: sourceName,
            skippedRuleSetCount: skippedRuleSetCount,
            to: policyDirectoryURL
        )
    }

    static func saveImportedClashRules(
        entries: [YGClashSnapshotFile.Entry],
        sourceName: String,
        skippedRuleSetCount: Int = 0,
        to directoryURL: URL
    ) throws -> YGClashSnapshotMeta {
        let executableEntries = entries.compactMap(sanitizeOfflineEntry)
        guard !executableEntries.isEmpty else {
            throw YGTunnelError("YAML 文件中没有可离线执行的分流规则（外部规则集需联网订阅，建议使用「自动分流」）。")
        }

        let directCount = executableEntries.reduce(into: 0) { count, entry in
            if entry.action == "DIRECT" { count += 1 }
        }
        let proxyCount = executableEntries.reduce(into: 0) { count, entry in
            if entry.action == "YG" { count += 1 }
        }

        let cleanedSource = sourceName
            .unicodeScalars
            .filter { $0.value >= 0x20 && $0.value != 0x7F }
            .map(String.init)
            .joined()
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let safeSourceName = cleanedSource.isEmpty ? "yaml-import" : String(cleanedSource.prefix(120))

        let meta = YGClashSnapshotMeta(
            syncedAt: Date(),
            source: safeSourceName,
            ruleCount: executableEntries.count,
            directCount: directCount,
            proxyCount: proxyCount
        )

        let providerSummary: [YGClashSnapshotFile.ProviderSummary]? = {
            guard skippedRuleSetCount > 0 else { return nil }
            return [YGClashSnapshotFile.ProviderSummary(name: "skipped-external-rule-sets", ruleCount: skippedRuleSetCount)]
        }()

        let snapshotFile = YGClashSnapshotFile(
            meta: meta,
            entries: executableEntries,
            ruleProviders: providerSummary
        )
        try writeSnapshotFile(snapshotFile, to: directoryURL)
        log.notice("saved imported YAML rule snapshot count=\(meta.ruleCount) direct=\(meta.directCount) proxy=\(meta.proxyCount)")
        return meta
    }

    // MARK: - Mihomo Rules Construction

    static func buildMihomoRules(settings: YGSettings) throws -> [String] {
        var rules: [String] = []

        if settings.aiAppsViaVPN {
            rules.append(contentsOf: loadAIRules())
        }

        for customRule in settings.rules {
            let formatted = try formatCustomRule(customRule)
            if !formatted.isEmpty {
                rules.append(formatted)
            }
        }

        switch settings.ruleSource {
        case .builtin:
            rules.append(contentsOf: builtinGeoRules)

        case .clashSnapshot:
            guard let file = loadClashSnapshotFile(), !file.entries.isEmpty else {
                throw YGTunnelError("尚未同步本机 Clash 规则，请先在「分流规则」中点击「同步本机 Clash」。")
            }
            var hasMatch = false
            for entry in file.entries {
                guard let sanitized = sanitizeOfflineEntry(entry),
                      let formatted = formatSnapshotEntry(sanitized) else {
                    continue
                }
                if sanitized.kind == "MATCH" {
                    hasMatch = true
                }
                rules.append(formatted)
            }
            if !hasMatch {
                rules.append("MATCH,YG")
            }

        case .custom:
            let fallbackAction = settings.fallback.lowercased() == "direct" ? "DIRECT" : "YG"
            rules.append("MATCH,\(fallbackAction)")
        }

        return rules
    }

    static func previewRuleItems(settings: YGSettings) -> [YGRuleSnapshot.Rule] {
        if settings.ruleSource == .clashSnapshot, loadClashSnapshotFile() == nil {
            return []
        }
        let lines = (try? buildMihomoRules(settings: settings)) ?? builtinGeoRules
        let entries = lines.compactMap(parseMihomoRuleToEntry)
        return makeSnapshotRules(from: entries)
    }

    static func previewSnapshot(settings: YGSettings) -> YGRuleSnapshot {
        let sourceLabel: String
        switch settings.ruleSource {
        case .builtin:
            sourceLabel = "builtin-auto"
        case .clashSnapshot:
            sourceLabel = loadClashSnapshotMeta()?.source ?? "clash-snapshot"
        case .custom:
            sourceLabel = "custom-rules"
        }
        let items = previewRuleItems(settings: settings)
        return YGRuleSnapshot(source: sourceLabel, aiEnabled: settings.aiAppsViaVPN, rules: items)
    }

    // MARK: - Internal Helpers

    /// Runs a bundled Ruby script with concurrent GCD pipe draining and a bounded timeout.
    /// Shared by `YGRuleEngine` and `YGYAMLImporter` so neither blocks Swift cooperative threads.
    static func runRubyScript(
        scriptURL: URL,
        arguments: [String],
        environment: [String: String],
        timeoutSeconds: Int,
        maxStdoutBytes: Int,
        maxStderrBytes: Int,
        launchError: Error? = nil,
        timeoutError: Error,
        emptyResultError: Error
    ) async throws -> (Data, Data) {
        let process = Process()
        let stdoutPipe = Pipe()
        let stderrPipe = Pipe()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/ruby")
        process.arguments = ["--disable-gems", scriptURL.path] + arguments
        process.environment = environment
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
            throw launchError ?? error
        }
        try? stdoutPipe.fileHandleForWriting.close()
        try? stderrPipe.fileHandleForWriting.close()

        let outFD = stdoutPipe.fileHandleForReading.fileDescriptor
        let errFD = stderrPipe.fileHandleForReading.fileDescriptor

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
                    // Drain stdout and stderr concurrently on GCD threads without NSConcreteTask.waitUntilExit()
                    // so cooperative threads are never blocked and RunLoop wakeup races cannot hang.
                    ioGroup.enter()
                    DispatchQueue.global(qos: .userInitiated).async {
                        box.out = Self.readAllFD(outFD, maxBytes: maxStdoutBytes)
                        ioGroup.leave()
                    }
                    ioGroup.enter()
                    DispatchQueue.global(qos: .userInitiated).async {
                        box.err = Self.readAllFD(errFD, maxBytes: maxStderrBytes)
                        ioGroup.leave()
                    }
                    ioGroup.notify(queue: DispatchQueue.global(qos: .userInitiated)) {
                        _ = exitSemaphore.wait(timeout: .now() + .seconds(2))
                        continuation.resume(returning: (box.out, box.err))
                    }
                }
            }
            group.addTask {
                try await Task.sleep(for: .seconds(timeoutSeconds))
                if process.isRunning {
                    process.terminate()
                }
                throw timeoutError
            }

            defer {
                group.cancelAll()
                if process.isRunning {
                    process.terminate()
                    kill(process.processIdentifier, SIGKILL)
                }
            }

            guard let first = try await group.next() else {
                throw emptyResultError
            }
            return first
        }
    }

    private static func runClashDiscovery(scriptURL: URL) async throws -> (Data, Data) {
        let homePath = FileManager.default.homeDirectoryForCurrentUser.path
        return try await runRubyScript(
            scriptURL: scriptURL,
            arguments: ["discover", "--ai", "off"],
            environment: [
                "HOME": homePath,
                "PATH": "/usr/bin:/bin",
                "LANG": "en_US.UTF-8",
                "YG_RULE_SNAPSHOT": "1"
            ],
            timeoutSeconds: 20,
            maxStdoutBytes: 128 * 1024,
            maxStderrBytes: 16 * 1024 * 1024,
            timeoutError: YGTunnelError("读取本机 Clash 规则超时，请稍后重试。"),
            emptyResultError: YGTunnelError("读取本机 Clash 规则失败。")
        )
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

    private static func writeSnapshotFile(
        _ file: YGClashSnapshotFile,
        to directoryURL: URL = policyDirectoryURL
    ) throws {
        let fm = FileManager.default
        let dir = directoryURL
        let destinationURL = dir.appendingPathComponent("clash-snapshot.json", isDirectory: false)
        if !fm.fileExists(atPath: dir.path) {
            try fm.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        }
        _ = Darwin.chmod(dir.path, mode_t(0o700))

        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let data = try encoder.encode(file)

        let tempURL = dir.appendingPathComponent(".clash-snapshot-\(UUID().uuidString).tmp")
        guard fm.createFile(atPath: tempURL.path, contents: nil, attributes: [.posixPermissions: 0o600]) else {
            throw YGTunnelError("无法保存 Clash 规则快照文件。")
        }
        do {
            try data.write(to: tempURL, options: [])
            _ = Darwin.chmod(tempURL.path, mode_t(0o600))
            if fm.fileExists(atPath: destinationURL.path) {
                _ = try fm.replaceItemAt(destinationURL, withItemAt: tempURL)
            } else {
                try fm.moveItem(at: tempURL, to: destinationURL)
            }
            _ = Darwin.chmod(destinationURL.path, mode_t(0o600))
        } catch {
            try? fm.removeItem(at: tempURL)
            invalidateClashSnapshotCache()
            throw YGTunnelError("保存 Clash 规则快照失败：\(error.localizedDescription)")
        }
        invalidateClashSnapshotCache()
        try? writeMetaSidecar(file.meta, in: dir)
    }

    /// Exact number of leading AI priority rules emitted when `aiAppsViaVPN` is enabled.
    static var aiRuleCount: Int {
        loadAIRules().count
    }

    private static func loadAIRules() -> [String] {
        let policy: AIPolicy
        if let url = Bundle.main.url(forResource: "ai-policy", withExtension: "json"),
           let data = try? Data(contentsOf: url),
           let decoded = try? JSONDecoder().decode(AIPolicy.self, from: data),
           !decoded.bundles.isEmpty, !decoded.domains.isEmpty {
            policy = decoded
        } else {
            policy = fallbackAIPolicy
        }

        var rules: [String] = []
        let escapedBundles = policy.bundles.compactMap { raw -> String? in
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            guard trimmed.lowercased().hasSuffix(".app"),
                  trimmed.range(of: #"^[A-Za-z0-9 ._+-]+\.app$"#, options: [.regularExpression, .caseInsensitive]) != nil else {
                return nil
            }
            return trimmed
                .replacingOccurrences(of: ".", with: "\\.")
                .replacingOccurrences(of: "+", with: "\\+")
        }
        if !escapedBundles.isEmpty {
            rules.append("PROCESS-PATH-REGEX,(?i)^/(?:.*/)?(?:\(escapedBundles.joined(separator: "|")))/Contents/,YG")
        }

        for rawDomain in policy.domains {
            let domain = rawDomain.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            guard domain.range(of: #"^[a-z0-9-]+(?:\.[a-z0-9-]+)+$"#, options: .regularExpression) != nil else {
                continue
            }
            rules.append("DOMAIN-SUFFIX,\(domain),YG")
        }
        return rules
    }

    private static func formatCustomRule(_ rule: YGRule) throws -> String {
        let value = rule.value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !value.isEmpty else { return "" }
        guard !containsUnsafeCharacters(value), !value.contains(",") else {
            throw YGTunnelError("自定义规则「\(value)」包含不支持的字符。")
        }

        let action = rule.action.lowercased() == "direct" ? "DIRECT" : "YG"
        switch rule.kind.lowercased() {
        case "cidr":
            let parts = value.split(separator: "/", omittingEmptySubsequences: false)
            guard parts.count == 2, let prefix = Int(parts[1]) else {
                throw YGTunnelError("IP 网段规则格式无效：\(value)")
            }
            let address = String(parts[0])
            if IPv6Address(address) != nil, (0...128).contains(prefix) {
                return "IP-CIDR6,\(value),\(action),no-resolve"
            }
            if IPv4Address(address) != nil, (0...32).contains(prefix) {
                return "IP-CIDR,\(value),\(action),no-resolve"
            }
            throw YGTunnelError("IP 网段规则格式无效：\(value)")

        default:
            let cleaned = value.trimmingCharacters(in: CharacterSet(charactersIn: "."))
            guard !cleaned.isEmpty,
                  cleaned.range(of: #"^[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*$"#, options: .regularExpression) != nil else {
                throw YGTunnelError("域名后缀规则格式无效：\(value)")
            }
            return "DOMAIN-SUFFIX,\(cleaned.lowercased()),\(action)"
        }
    }

    private static func sanitizeOfflineEntry(_ entry: YGClashSnapshotFile.Entry) -> YGClashSnapshotFile.Entry? {
        let kind = entry.kind.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        let condition = entry.condition.trimmingCharacters(in: .whitespacesAndNewlines)
        let action = entry.action.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()

        guard offlineExecutableKinds.contains(kind), allowedActions.contains(action) else {
            return nil
        }
        if kind == "MATCH" {
            return YGClashSnapshotFile.Entry(kind: "MATCH", condition: "", action: action)
        }
        guard !condition.isEmpty,
              !containsUnsafeCharacters(condition),
              !condition.contains("://"),
              condition != "已隐藏",
              !condition.contains("已隐藏"),
              !condition.contains("/Users/…") else {
            return nil
        }

        if kind == "AND" || kind == "OR" || kind == "NOT" {
            let upper = condition.uppercased()
            if upper.contains("RULE-SET") || upper.contains("IP-ASN") || upper.contains("SRC-") {
                return nil
            }
        }
        return YGClashSnapshotFile.Entry(kind: kind, condition: condition, action: action)
    }

    /// Formats a snapshot entry back into Mihomo rule syntax.
    /// `clash_policy.rb` places trailing options (e.g. `,no-resolve`) inside `condition`,
    /// whereas Mihomo expects options after the target action: `IP-CIDR,<cidr>,<action>,no-resolve`.
    private static func formatSnapshotEntry(_ entry: YGClashSnapshotFile.Entry) -> String? {
        let mihomoAction = entry.action == "PASS-RULE" ? "PASS" : entry.action
        if entry.kind == "MATCH" {
            return "MATCH,\(mihomoAction)"
        }
        if complexKinds.contains(entry.kind) {
            return "\(entry.kind),\(entry.condition),\(mihomoAction)"
        }

        var parts = entry.condition.split(separator: ",", omittingEmptySubsequences: false).map {
            $0.trimmingCharacters(in: .whitespaces)
        }
        guard !parts.isEmpty else { return nil }
        var options: [String] = []
        while parts.count > 1, let tail = parts.last?.lowercased(), tail == "no-resolve" {
            options.insert(parts.removeLast(), at: 0)
        }
        let baseCondition = parts.joined(separator: ",")
        guard !baseCondition.isEmpty else { return nil }
        if (entry.kind == "IP-CIDR" || entry.kind == "IP-CIDR6"),
           !options.contains(where: { $0.lowercased() == "no-resolve" }) {
            options.append("no-resolve")
        }
        if options.isEmpty {
            return "\(entry.kind),\(baseCondition),\(mihomoAction)"
        }
        return "\(entry.kind),\(baseCondition),\(mihomoAction),\(options.joined(separator: ","))"
    }

    private static func parseMihomoRuleToEntry(_ line: String) -> YGClashSnapshotFile.Entry? {
        let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let parts = trimmed.split(separator: ",", omittingEmptySubsequences: false).map {
            $0.trimmingCharacters(in: .whitespaces)
        }
        guard let rawKind = parts.first?.uppercased(), !rawKind.isEmpty else { return nil }
        if rawKind == "MATCH", parts.count >= 2 {
            return YGClashSnapshotFile.Entry(kind: "MATCH", condition: "其余请求", action: parts[1].uppercased())
        }
        if complexKinds.contains(rawKind), parts.count >= 3, let action = parts.last?.uppercased() {
            let condition = parts.dropFirst().dropLast().joined(separator: ",")
            return YGClashSnapshotFile.Entry(kind: rawKind, condition: condition, action: action)
        }
        guard parts.count >= 3 else { return nil }
        let action = parts[2].uppercased()
        let options = parts.dropFirst(3)
        let condition = options.isEmpty ? parts[1] : ([parts[1]] + options).joined(separator: ",")
        return YGClashSnapshotFile.Entry(kind: rawKind, condition: condition, action: action)
    }

    private static func makeSnapshotRules(from entries: [YGClashSnapshotFile.Entry]) -> [YGRuleSnapshot.Rule] {
        entries.enumerated().compactMap { index, entry in
            let action = YGRuleSnapshot.Action(rawValue: entry.action) ?? .proxy
            let condition = entry.kind == "MATCH" ? "其余请求" : entry.condition
            let text = "\(index + 1) \(entry.kind) \(condition) \(action.title) \(action.rawValue)"
            return YGRuleSnapshot.Rule(
                id: index + 1,
                kind: entry.kind,
                condition: condition,
                action: action,
                searchText: text.lowercased()
            )
        }
    }

    private static func containsUnsafeCharacters(_ text: String) -> Bool {
        text.unicodeScalars.contains { $0.value < 0x20 || $0.value == 0x7F }
    }

    private static func friendlyDiscoveryError(code: String?) -> String {
        switch code {
        case "missing_effective_config", "missing_local_file":
            return "未找到本机 Clash Party 的有效配置，请先在 Clash Party 中启用一套规则配置。"
        case "source_mode_not_rule":
            return "Clash Party 当前未处于规则分流模式，请切换为规则模式后再同步。"
        case "empty_rules":
            return "本机 Clash 配置中没有可同步的分流规则。"
        case "active_controller_unavailable", "controller_read_failed":
            return "无法读取运行中的 Clash Party 状态，请稍后重试。"
        case "core_signature_invalid":
            return "本机 Clash Party 核心校验未通过，无法同步规则。"
        default:
            let safeCode = code.flatMap {
                $0.range(of: #"^[a-z_]{1,48}$"#, options: .regularExpression) != nil ? $0 : nil
            } ?? "policy_error"
            return "无法同步本机 Clash 规则（\(safeCode)）。"
        }
    }
}

// MARK: - Offline GeoData Management

/// Metadata describing an active or missing offline GeoData database file.
struct YGGeoDataFileStatus: Equatable, Sendable {
    let name: String
    let sizeBytes: Int64
    let modifiedAt: Date?
    let source: String
}

/// Summary returned after validating and atomically installing updated GeoData files.
struct YGGeoDataUpdateResult: Equatable, Sendable {
    let updatedAt: Date
    let files: [YGGeoDataFileStatus]
}

extension YGRuleEngine {
    static let geoDataFileNames: [String] = [
        "geosite.dat",
        "geoip.metadb",
        "country.mmdb"
    ]

    static let officialGeoDataURLs: [(name: String, url: URL)] = [
        ("geosite.dat", URL(string: "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geosite.dat")!),
        ("geoip.metadb", URL(string: "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geoip.metadb")!),
        ("country.mmdb", URL(string: "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/country.mmdb")!)
    ]

    private static let geoDataMinimumSizes: [String: Int64] = [
        "geosite.dat": 512 * 1024,
        "geoip.metadb": 512 * 1024,
        "country.mmdb": 64 * 1024
    ]

    private static let maxGeoDataFileSizeBytes: Int64 = 256 * 1024 * 1024
    private static let mmdbMetadataSearchWindowBytes: Int64 = 128 * 1024
    /// MaxMind DB metadata delimiter: raw bytes 0xAB 0xCD 0xEF followed by ASCII "MaxMind.com".
    private static let mmdbMetadataMarker: Data = Data([0xAB, 0xCD, 0xEF]) + Data("MaxMind.com".utf8)

    static var customGeoDataDirectoryURL: URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support", isDirectory: true)
        return base
            .appendingPathComponent("YG VPN", isDirectory: true)
            .appendingPathComponent("GeoData", isDirectory: true)
    }

    static func currentGeoDataStatus(bundleResourceURL: URL? = Bundle.main.resourceURL) -> [YGGeoDataFileStatus] {
        currentGeoDataStatus(
            customDirectoryURL: customGeoDataDirectoryURL,
            bundleResourceURL: bundleResourceURL
        )
    }

    static func currentGeoDataStatus(
        customDirectoryURL: URL,
        bundleResourceURL: URL? = Bundle.main.resourceURL
    ) -> [YGGeoDataFileStatus] {
        let bundledDir = bundleResourceURL?.appendingPathComponent("GeoData", isDirectory: true)
        return geoDataFileNames.map { fileName in
            let customFile = customDirectoryURL.appendingPathComponent(fileName, isDirectory: false)
            if let status = inspectGeoDataFile(named: fileName, at: customFile, source: "用户更新") {
                return status
            }
            if let bundledDir {
                let bundledFile = bundledDir.appendingPathComponent(fileName, isDirectory: false)
                if let status = inspectGeoDataFile(named: fileName, at: bundledFile, source: "应用内置") {
                    return status
                }
            }
            return YGGeoDataFileStatus(name: fileName, sizeBytes: 0, modifiedAt: nil, source: "未安装")
        }
    }

    static func validateGeoDataFile(named fileName: String, at url: URL) throws {
        guard let minimumBytes = geoDataMinimumSizes[fileName],
              !fileName.contains("/"),
              !fileName.contains("..") else {
            throw YGTunnelError("不支持的离线数据文件：\(fileName)。")
        }

        let fm = FileManager.default
        var isDirectory: ObjCBool = false
        guard fm.fileExists(atPath: url.path, isDirectory: &isDirectory), !isDirectory.boolValue else {
            throw YGTunnelError("离线数据文件不存在或无效：\(fileName)。")
        }

        let attrs: [FileAttributeKey: Any]
        do {
            attrs = try fm.attributesOfItem(atPath: url.path)
        } catch {
            throw YGTunnelError("无法读取离线数据文件属性（\(fileName)）：\(error.localizedDescription)")
        }

        let fileSize = (attrs[.size] as? NSNumber)?.int64Value ?? 0
        guard fileSize > 0 else {
            throw YGTunnelError("\(fileName) 为空文件，已拒绝替换。")
        }
        guard fileSize >= minimumBytes else {
            throw YGTunnelError("\(fileName) 体积过小（\(fileSize) 字节，至少需要 \(minimumBytes / 1024) KB），可能下载不完整，已拒绝替换。")
        }
        guard fileSize <= maxGeoDataFileSizeBytes else {
            throw YGTunnelError("\(fileName) 体积异常过大（\(fileSize) 字节），已拒绝替换。")
        }

        if fileName == "geosite.dat" {
            let headByte: UInt8?
            do {
                let handle = try FileHandle(forReadingFrom: url)
                defer { try? handle.close() }
                headByte = try handle.read(upToCount: 1)?.first
            } catch {
                throw YGTunnelError("读取 \(fileName) 内容失败：\(error.localizedDescription)")
            }
            // V2Ray/MetaCubeX GeoSiteList protobuf starts with field 1 length-delimited tag (0x0A).
            guard headByte == 0x0A else {
                throw YGTunnelError("\(fileName) 文件格式无效（非有效的 GeoSite 数据），已拒绝替换。")
            }
        }

        if fileName == "country.mmdb" || fileName == "geoip.metadb" {
            let hasMarker: Bool
            do {
                let handle = try FileHandle(forReadingFrom: url)
                defer { try? handle.close() }
                let tailLength = min(fileSize, mmdbMetadataSearchWindowBytes)
                let startOffset = UInt64(max(0, fileSize - tailLength))
                try handle.seek(toOffset: startOffset)
                let tailData = try handle.readToEnd() ?? Data()
                hasMarker = tailData.range(of: mmdbMetadataMarker, options: .backwards) != nil
            } catch {
                throw YGTunnelError("读取 \(fileName) 内容失败：\(error.localizedDescription)")
            }

            guard hasMarker else {
                throw YGTunnelError("\(fileName) 缺少 MaxMind 数据库元数据标记，文件可能已损坏或不是有效的 MMDB 文件。")
            }
        }
    }

    static func installValidatedGeoDataFiles(
        _ stagingFiles: [String: URL],
        into destinationDir: URL = customGeoDataDirectoryURL
    ) throws -> YGGeoDataUpdateResult {
        guard !stagingFiles.isEmpty else {
            throw YGTunnelError("没有待安装的离线数据文件。")
        }

        let orderedNames = stagingFiles.keys.sorted { lhs, rhs in
            let leftIndex = geoDataFileNames.firstIndex(of: lhs) ?? Int.max
            let rightIndex = geoDataFileNames.firstIndex(of: rhs) ?? Int.max
            if leftIndex != rightIndex { return leftIndex < rightIndex }
            return lhs < rhs
        }

        // Phase 0: Validate every staged file before touching the destination directory.
        for fileName in orderedNames {
            guard let sourceURL = stagingFiles[fileName] else { continue }
            try validateGeoDataFile(named: fileName, at: sourceURL)
        }

        let fm = FileManager.default
        if !fm.fileExists(atPath: destinationDir.path) {
            do {
                try fm.createDirectory(
                    at: destinationDir,
                    withIntermediateDirectories: true,
                    attributes: [.posixPermissions: 0o755]
                )
            } catch {
                throw YGTunnelError("无法创建离线数据目录：\(error.localizedDescription)")
            }
        }

        struct PreparedEntry {
            let name: String
            let stagedURL: URL
            let destinationURL: URL
            let backupURL: URL?
            let destinationExisted: Bool
        }

        let batchID = UUID().uuidString.lowercased()
        var prepared: [PreparedEntry] = []

        func cleanupTemporaryFiles(includeBackups: Bool) {
            for entry in prepared {
                try? fm.removeItem(at: entry.stagedURL)
                if includeBackups, let backupURL = entry.backupURL {
                    try? fm.removeItem(at: backupURL)
                }
            }
        }

        // Phase 1: Copy validated files into destinationDir temp files and snapshot existing targets.
        do {
            for fileName in orderedNames {
                guard let sourceURL = stagingFiles[fileName] else { continue }
                let destURL = destinationDir.appendingPathComponent(fileName, isDirectory: false)
                let stagedURL = destinationDir.appendingPathComponent(".\(fileName).\(batchID).stage.tmp", isDirectory: false)
                try fm.copyItem(at: sourceURL, to: stagedURL)
                _ = Darwin.chmod(stagedURL.path, mode_t(0o644))

                let existed = fm.fileExists(atPath: destURL.path)
                var backupURL: URL?
                if existed {
                    let candidateBackup = destinationDir.appendingPathComponent(".\(fileName).\(batchID).bak.tmp", isDirectory: false)
                    if Darwin.link(destURL.path, candidateBackup.path) != 0 {
                        try fm.copyItem(at: destURL, to: candidateBackup)
                    }
                    backupURL = candidateBackup
                }

                prepared.append(PreparedEntry(
                    name: fileName,
                    stagedURL: stagedURL,
                    destinationURL: destURL,
                    backupURL: backupURL,
                    destinationExisted: existed
                ))
            }
        } catch {
            cleanupTemporaryFiles(includeBackups: true)
            throw YGTunnelError("准备替换离线数据文件失败，已保留原有文件：\(error.localizedDescription)")
        }

        // Phase 2: Atomically rename each staged file into place; roll back all committed files on any failure.
        var committed: [PreparedEntry] = []
        for entry in prepared {
            if Darwin.rename(entry.stagedURL.path, entry.destinationURL.path) != 0 {
                let code = errno
                let detail = String(cString: Darwin.strerror(code))
                for prior in committed.reversed() {
                    if let backupURL = prior.backupURL {
                        _ = Darwin.rename(backupURL.path, prior.destinationURL.path)
                    } else if !prior.destinationExisted {
                        _ = Darwin.unlink(prior.destinationURL.path)
                    }
                }
                cleanupTemporaryFiles(includeBackups: true)
                throw YGTunnelError("替换离线数据文件 \(entry.name) 失败（\(detail)），已回滚至原有文件。")
            }
            _ = Darwin.chmod(entry.destinationURL.path, mode_t(0o644))
            committed.append(entry)
        }

        // Phase 3: Remove backup snapshots and report installed file metadata.
        cleanupTemporaryFiles(includeBackups: true)

        let updatedAt = Date()
        let statuses: [YGGeoDataFileStatus] = prepared.map { entry in
            inspectGeoDataFile(named: entry.name, at: entry.destinationURL, source: "用户更新")
                ?? YGGeoDataFileStatus(name: entry.name, sizeBytes: 0, modifiedAt: updatedAt, source: "用户更新")
        }
        log.notice("installed validated GeoData files count=\(statuses.count)")
        return YGGeoDataUpdateResult(updatedAt: updatedAt, files: statuses)
    }

    static func makeGeoDataURLSessionConfiguration(proxyPort: Int?) -> URLSessionConfiguration {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 45
        config.timeoutIntervalForResource = 45
        config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        config.urlCache = nil
        config.httpCookieStorage = nil
        config.httpShouldSetCookies = false
        if let proxyPort, (1...65535).contains(proxyPort) {
            config.connectionProxyDictionary = [
                "HTTPEnable": 1,
                "HTTPProxy": "127.0.0.1",
                "HTTPPort": proxyPort,
                "HTTPSEnable": 1,
                "HTTPSProxy": "127.0.0.1",
                "HTTPSPort": proxyPort
            ]
        }
        return config
    }

    /// Manually downloads MetaCubeX/meta-rules-dat release assets on demand, validates them,
    /// and atomically installs them into `customGeoDataDirectoryURL`. Never schedules background work.
    static func updateGeoDataOnDemand(proxyPort: Int?) async throws -> YGGeoDataUpdateResult {
        if let proxyPort, !(1...65535).contains(proxyPort) {
            throw YGTunnelError("代理端口无效（\(proxyPort)），无法更新离线数据。")
        }
        let config = makeGeoDataURLSessionConfiguration(proxyPort: proxyPort)
        return try await downloadAndInstallGeoData(
            assets: officialGeoDataURLs,
            sessionConfiguration: config,
            destinationDir: customGeoDataDirectoryURL
        )
    }

    static func downloadAndInstallGeoData(
        assets: [(name: String, url: URL)],
        sessionConfiguration: URLSessionConfiguration,
        destinationDir: URL
    ) async throws -> YGGeoDataUpdateResult {
        guard !assets.isEmpty else {
            throw YGTunnelError("没有可更新的离线数据资产列表。")
        }

        let fm = FileManager.default
        let tempDir = fm.temporaryDirectory.appendingPathComponent("yg-geodata-update-\(UUID().uuidString)", isDirectory: true)
        do {
            try fm.createDirectory(at: tempDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        } catch {
            throw YGTunnelError("无法创建离线数据临时下载目录：\(error.localizedDescription)")
        }
        defer {
            try? fm.removeItem(at: tempDir)
        }

        let session = URLSession(configuration: sessionConfiguration)
        defer {
            session.finishTasksAndInvalidate()
        }

        var stagingFiles: [String: URL] = [:]
        for asset in assets {
            try Task.checkCancellation()
            var request = URLRequest(url: asset.url, cachePolicy: .reloadIgnoringLocalAndRemoteCacheData, timeoutInterval: 45)
            request.httpMethod = "GET"
            request.setValue("YG-VPN/GeoData-Updater", forHTTPHeaderField: "User-Agent")

            let downloadedURL: URL
            let response: URLResponse
            do {
                (downloadedURL, response) = try await session.download(for: request)
            } catch is CancellationError {
                throw CancellationError()
            } catch {
                throw YGTunnelError("下载 \(asset.name) 失败：\(error.localizedDescription)")
            }

            if let httpResponse = response as? HTTPURLResponse,
               !(200...299).contains(httpResponse.statusCode) {
                try? fm.removeItem(at: downloadedURL)
                throw YGTunnelError("下载 \(asset.name) 失败（HTTP \(httpResponse.statusCode)）。")
            }
            if response.expectedContentLength > maxGeoDataFileSizeBytes {
                try? fm.removeItem(at: downloadedURL)
                throw YGTunnelError("\(asset.name) 远端文件体积超出安全上限，已取消更新。")
            }

            let targetURL = tempDir.appendingPathComponent(asset.name, isDirectory: false)
            try? fm.removeItem(at: targetURL)
            do {
                try fm.moveItem(at: downloadedURL, to: targetURL)
            } catch {
                do {
                    try fm.copyItem(at: downloadedURL, to: targetURL)
                    try? fm.removeItem(at: downloadedURL)
                } catch let copyError {
                    try? fm.removeItem(at: downloadedURL)
                    throw YGTunnelError("暂存 \(asset.name) 失败：\(copyError.localizedDescription)")
                }
            }
            stagingFiles[asset.name] = targetURL
        }

        return try installValidatedGeoDataFiles(stagingFiles, into: destinationDir)
    }

    private static func inspectGeoDataFile(named fileName: String, at url: URL, source: String) -> YGGeoDataFileStatus? {
        let fm = FileManager.default
        var isDirectory: ObjCBool = false
        guard fm.fileExists(atPath: url.path, isDirectory: &isDirectory),
              !isDirectory.boolValue,
              let attrs = try? fm.attributesOfItem(atPath: url.path) else {
            return nil
        }
        let sizeBytes = (attrs[.size] as? NSNumber)?.int64Value ?? 0
        let modifiedAt = attrs[.modificationDate] as? Date
        return YGGeoDataFileStatus(
            name: fileName,
            sizeBytes: sizeBytes,
            modifiedAt: modifiedAt,
            source: source
        )
    }
}

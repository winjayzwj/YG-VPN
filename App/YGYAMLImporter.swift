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

struct YGYAMLProxyGroup: Codable, Equatable, Identifiable, Sendable {
    var id: String { name }
    let name: String
    let type: String
    let proxies: [String]
    let icon: String?
    let url: String?
    let interval: Int?
    let hasIncludeAll: Bool

    enum CodingKeys: String, CodingKey {
        case name, type, proxies, icon, url, interval, hasIncludeAll
    }

    init(
        name: String,
        type: String,
        proxies: [String],
        icon: String? = nil,
        url: String? = nil,
        interval: Int? = nil,
        hasIncludeAll: Bool = false
    ) {
        self.name = name
        self.type = type
        self.proxies = proxies
        self.icon = icon
        self.url = url
        self.interval = interval
        self.hasIncludeAll = hasIncludeAll
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.name = try container.decode(String.self, forKey: .name)
        self.type = try container.decode(String.self, forKey: .type)
        self.proxies = try container.decodeIfPresent([String].self, forKey: .proxies) ?? []
        self.icon = try container.decodeIfPresent(String.self, forKey: .icon)
        self.url = try container.decodeIfPresent(String.self, forKey: .url)
        self.interval = try container.decodeIfPresent(Int.self, forKey: .interval)
        self.hasIncludeAll = try container.decodeIfPresent(Bool.self, forKey: .hasIncludeAll) ?? false
    }
}

enum YGProxyGroupCategory: String, CaseIterable, Identifiable, Codable, Sendable {
    case all = "全部"
    case core = "主代理"
    case ai = "AI"
    case streaming = "流媒体"
    case social = "通讯与常用"
    case other = "其他"

    var id: String { rawValue }
    var title: String { rawValue }

    private static let aiSubstrings: [String] = [
        "openai", "chatgpt", "gemini", "claude", "codex", "antigravity",
        "copilot", "perplexity", "anthropic", "bing", "deepseek", "grok",
        "aigc", "人工智能", "cursor", "midjourney", "bard", "poe"
    ]

    private static let streamingSubstrings: [String] = [
        "netflix", "hbo", "disney", "youtube", "bilibili", "bahamut",
        "mytvsuper", "spotify", "tiktok", "appletv", "apple tv", "twitch",
        "prime", "hulu", "media", "媒体", "流媒体", "国外媒体", "国内媒体",
        "港台番剧", "港澳台", "番剧", "哔哩哔哩", "巴哈姆特", "奈飞", "油管",
        "emby", "abema", "dazn", "niconico", "viu", "iqiyi", "youku", "music"
    ]

    private static let socialSubstrings: [String] = [
        "telegram", "discord", "twitter", "google", "microsoft", "apple",
        "github", "paypal", "steam", "whatsapp", "line", "meta", "facebook",
        "instagram", "电报", "谷歌", "微软", "苹果", "推特", "社交", "通讯",
        "slack", "reddit", "linkedin", "notion", "dropbox", "onedrive"
    ]

    private static let coreSubstrings: [String] = [
        "proxies", "proxy", "节点选择", "自动选择", "故障转移", "手动切换",
        "手动选择", "负载均衡", "global", "漏网之鱼", "兜底", "主力", "默认代理",
        "fallback", "url-test", "select", "final"
    ]

    private static let standaloneAIRegex = try? NSRegularExpression(pattern: #"(?:^|[^a-z0-9])ai(?:$|[^a-z0-9])"#)
    private static let standaloneAutoRegex = try? NSRegularExpression(pattern: #"(?:^|[^a-z0-9])auto(?:$|[^a-z0-9])"#)

    static func classify(groupName: String, index: Int = 0) -> YGProxyGroupCategory {
        let trimmed = groupName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return index == 0 ? .core : .other }
        let lower = trimmed.lowercased()

        // Match AI first (use word boundary for short "ai" token to avoid matching "taiwan", "mail", "daily").
        if aiSubstrings.contains(where: { lower.contains($0) }) || matchesRegex(standaloneAIRegex, in: lower) {
            return .ai
        }

        // Match streaming before social so AppleTV / YouTube map to streaming rather than Apple / Google.
        if streamingSubstrings.contains(where: { lower.contains($0) }) {
            return .streaming
        }

        if socialSubstrings.contains(where: { lower.contains($0) }) {
            return .social
        }

        if coreSubstrings.contains(where: { lower.contains($0) }) || matchesRegex(standaloneAutoRegex, in: lower) {
            return .core
        }

        if index == 0 {
            return .core
        }
        return .other
    }

    private static func matchesRegex(_ regex: NSRegularExpression?, in text: String) -> Bool {
        guard let regex else { return false }
        let nsRange = NSRange(text.startIndex..<text.endIndex, in: text)
        return regex.firstMatch(in: text, options: [], range: nsRange) != nil
    }
}

struct YGYAMLSubscriptionParseResult: Codable, Equatable, Sendable {
    let fileName: String
    let proxies: [YGYAMLImportedProxy]
    let proxiesYAML: String
    let proxyGroups: [YGYAMLProxyGroup]
    let proxyGroupsYAML: String
    let proxyProvidersYAML: String?
    let ruleProvidersYAML: String?
    let rawRules: [String]
    let skippedProxyCount: Int
    let skippedRuleCount: Int

    /// Precomputed primary proxy group name used for exit-IP probing, fallback routing, DNS bridging, and GLOBAL selection.
    let primaryGroupName: String
    /// Precomputed category classification per proxy group name.
    let groupCategories: [String: YGProxyGroupCategory]
    /// Precomputed protocol type lookup keyed by proxyName (with display name fallback).
    let proxyTypeByName: [String: String]
    /// Precomputed set of proxy group names for O(1) sub-group membership checks.
    let proxyGroupNames: Set<String>

    enum CodingKeys: String, CodingKey {
        case fileName, proxies, proxiesYAML, proxyGroups, proxyGroupsYAML
        case proxyProvidersYAML, ruleProvidersYAML, rawRules
        case skippedProxyCount, skippedRuleCount
    }

    init(
        fileName: String,
        proxies: [YGYAMLImportedProxy],
        proxiesYAML: String,
        proxyGroups: [YGYAMLProxyGroup],
        proxyGroupsYAML: String,
        proxyProvidersYAML: String?,
        ruleProvidersYAML: String?,
        rawRules: [String],
        skippedProxyCount: Int,
        skippedRuleCount: Int
    ) {
        self.fileName = fileName
        self.proxies = proxies
        self.proxiesYAML = proxiesYAML
        self.proxyGroups = proxyGroups
        self.proxyGroupsYAML = proxyGroupsYAML
        self.proxyProvidersYAML = proxyProvidersYAML
        self.ruleProvidersYAML = ruleProvidersYAML
        self.rawRules = rawRules
        self.skippedProxyCount = skippedProxyCount
        self.skippedRuleCount = skippedRuleCount
        self.primaryGroupName = Self.electPrimaryGroupName(proxyGroups: proxyGroups, rawRules: rawRules)
        self.groupCategories = Self.buildGroupCategories(proxyGroups: proxyGroups)
        self.proxyTypeByName = Self.buildProxyTypeByName(proxies: proxies)
        self.proxyGroupNames = Set(proxyGroups.map(\.name))
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let fileName = try container.decode(String.self, forKey: .fileName)
        let proxies = try container.decodeIfPresent([YGYAMLImportedProxy].self, forKey: .proxies) ?? []
        let proxiesYAML = try container.decodeIfPresent(String.self, forKey: .proxiesYAML) ?? ""
        let proxyGroups = try container.decodeIfPresent([YGYAMLProxyGroup].self, forKey: .proxyGroups) ?? []
        let proxyGroupsYAML = try container.decodeIfPresent(String.self, forKey: .proxyGroupsYAML) ?? ""
        let proxyProvidersYAML = try container.decodeIfPresent(String.self, forKey: .proxyProvidersYAML)
        let ruleProvidersYAML = try container.decodeIfPresent(String.self, forKey: .ruleProvidersYAML)
        let rawRules = try container.decodeIfPresent([String].self, forKey: .rawRules) ?? []
        let skippedProxyCount = try container.decodeIfPresent(Int.self, forKey: .skippedProxyCount) ?? 0
        let skippedRuleCount = try container.decodeIfPresent(Int.self, forKey: .skippedRuleCount) ?? 0
        self.init(
            fileName: fileName,
            proxies: proxies,
            proxiesYAML: proxiesYAML,
            proxyGroups: proxyGroups,
            proxyGroupsYAML: proxyGroupsYAML,
            proxyProvidersYAML: proxyProvidersYAML,
            ruleProvidersYAML: ruleProvidersYAML,
            rawRules: rawRules,
            skippedProxyCount: skippedProxyCount,
            skippedRuleCount: skippedRuleCount
        )
    }

    private static let builtinActionNames: Set<String> = [
        "DIRECT", "REJECT", "REJECT-DROP", "PASS", "PASS-RULE", "COMPATIBLE"
    ]

    private static let routableGroupTypes: Set<String> = [
        "select", "selector", "url-test", "urltest", "fallback", "smart"
    ]

    private static let coreGroupKeywords: [String] = [
        "proxies", "proxy", "节点", "选择", "自动", "手动", "代理", "兜底", "漏网",
        "主力", "默认", "fallback", "url-test", "select", "final"
    ]

    private static let standaloneAutoRegex = try? NSRegularExpression(pattern: #"(?:^|[^a-z0-9])auto(?:$|[^a-z0-9])"#)

    private static func hasNonBuiltinMember(_ group: YGYAMLProxyGroup) -> Bool {
        if group.hasIncludeAll { return true }
        return group.proxies.contains { member in
            let upper = member.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
            return !upper.isEmpty && !builtinActionNames.contains(upper)
        }
    }

    private static func isCoreGroupName(_ name: String) -> Bool {
        let lower = name.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !lower.isEmpty else { return false }
        // Exclude explicit adblock/reject or direct-only groups from core election.
        if lower.contains("广告") || lower.contains("拦截") || lower.contains("adblock") || lower.contains("reject") {
            return false
        }
        if (lower.contains("直连") || lower.contains("direct"))
            && !lower.contains("代理") && !lower.contains("proxy") && !lower.contains("节点") {
            return false
        }
        if coreGroupKeywords.contains(where: { lower.contains($0) }) {
            return true
        }
        if let regex = standaloneAutoRegex {
            let range = NSRange(lower.startIndex..<lower.endIndex, in: lower)
            return regex.firstMatch(in: lower, options: [], range: range) != nil
        }
        return false
    }

    /// Elects the primary proxy group in priority order:
    /// 1) Target of the last MATCH/FINAL rule if it exists in `proxyGroups` and isn't purely built-in actions.
    /// 2) First core-named routable (`select`/`url-test`/`fallback`/`smart`) group with non-builtin members.
    /// 3) First routable (`select`/`url-test`/`fallback`/`smart`) group with non-builtin members or `hasIncludeAll`.
    /// 4) Fallback to `proxyGroups.first?.name ?? "GLOBAL"`.
    private static func electPrimaryGroupName(
        proxyGroups: [YGYAMLProxyGroup],
        rawRules: [String]
    ) -> String {
        guard !proxyGroups.isEmpty else { return "GLOBAL" }

        // Priority 1: Last MATCH / FINAL rule pointing to a non-builtin-only proxy group.
        for line in rawRules.reversed() {
            let parts = line.split(separator: ",", omittingEmptySubsequences: false).map {
                $0.trimmingCharacters(in: .whitespacesAndNewlines)
            }
            guard let kind = parts.first?.uppercased(), kind == "MATCH" || kind == "FINAL" else {
                continue
            }
            let target: String?
            if parts.count == 2, !parts[1].isEmpty {
                target = parts[1]
            } else if parts.count == 3, parts[1].isEmpty, !parts[2].isEmpty {
                target = parts[2]
            } else {
                target = nil
            }
            if let target,
               let matchedGroup = proxyGroups.first(where: { $0.name == target }),
               hasNonBuiltinMember(matchedGroup) {
                return matchedGroup.name
            }
            break
        }

        // Priority 2: First core-named routable group with non-builtin members.
        if let coreGroup = proxyGroups.first(where: { group in
            routableGroupTypes.contains(group.type.lowercased())
                && hasNonBuiltinMember(group)
                && isCoreGroupName(group.name)
        }) {
            return coreGroup.name
        }

        // Priority 3: First routable group with non-builtin members or include-all.
        if let routable = proxyGroups.first(where: { group in
            routableGroupTypes.contains(group.type.lowercased())
                && hasNonBuiltinMember(group)
        }) {
            return routable.name
        }

        // Priority 4: Ultimate fallback.
        return proxyGroups.first?.name ?? "GLOBAL"
    }

    private static func buildGroupCategories(proxyGroups: [YGYAMLProxyGroup]) -> [String: YGProxyGroupCategory] {
        var result: [String: YGProxyGroupCategory] = [:]
        result.reserveCapacity(proxyGroups.count)
        for (index, group) in proxyGroups.enumerated() {
            result[group.name] = YGProxyGroupCategory.classify(groupName: group.name, index: index)
        }
        return result
    }

    private static func buildProxyTypeByName(proxies: [YGYAMLImportedProxy]) -> [String: String] {
        var result: [String: String] = [:]
        result.reserveCapacity(proxies.count)
        for proxy in proxies {
            result[proxy.proxyName] = proxy.type
            if proxy.name != proxy.proxyName, result[proxy.name] == nil {
                result[proxy.name] = proxy.type
            }
        }
        return result
    }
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

    private struct SubscriptionParserOutput: Decodable {
        let ok: Bool
        let code: String?
        let proxies: [YGYAMLImportedProxy]?
        let proxiesYAML: String?
        let skippedProxyCount: Int?
        let proxyGroups: [YGYAMLProxyGroup]?
        let proxyGroupsYAML: String?
        let proxyProvidersYAML: String?
        let ruleProvidersYAML: String?
        let rawRules: [String]?
        let ruleCount: Int?
        let skippedRuleCount: Int?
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
        try await withTempYAMLFile(data: data) { tempURL in
            let parsed = try await parseFile(at: tempURL, scriptURL: scriptURL)
            return YGYAMLImportResult(
                fileName: sanitizeFileName(fileName),
                proxies: parsed.proxies,
                rules: parsed.rules,
                skippedProxyCount: parsed.skippedProxyCount
            )
        }
    }

    static func parseSubscription(at url: URL, scriptURL: URL? = nil) async throws -> YGYAMLSubscriptionParseResult {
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

        let (stdoutData, _) = try await runParserProcess(
            scriptURL: resolvedScriptURL,
            command: "parse_subscription",
            inputURL: url
        )

        let decoded: SubscriptionParserOutput
        do {
            decoded = try JSONDecoder().decode(SubscriptionParserOutput.self, from: stdoutData)
        } catch {
            // Never expose raw stdout/stderr or parser diagnostics, which might contain secrets.
            throw YGYAMLImportError.executionFailed("解析订阅 YAML 失败，请确认内容为有效的 Clash/Mihomo 订阅配置。")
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

        let proxyGroups = decoded.proxyGroups ?? []
        let proxyGroupsYAML = decoded.proxyGroupsYAML ?? ""
        let proxyProvidersYAML = decoded.proxyProvidersYAML?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty == false
            ? decoded.proxyProvidersYAML
            : nil
        let ruleProvidersYAML = decoded.ruleProvidersYAML?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty == false
            ? decoded.ruleProvidersYAML
            : nil

        guard !validatedProxies.isEmpty || (proxyProvidersYAML != nil && !proxyGroups.isEmpty) else {
            throw YGYAMLImportError.emptyContent
        }

        let proxiesYAML = validatedProxies.map(\.proxyYAML).joined(separator: "\n")
        return YGYAMLSubscriptionParseResult(
            fileName: sanitizeFileName(url.lastPathComponent),
            proxies: validatedProxies,
            proxiesYAML: proxiesYAML,
            proxyGroups: proxyGroups,
            proxyGroupsYAML: proxyGroupsYAML,
            proxyProvidersYAML: proxyProvidersYAML,
            ruleProvidersYAML: ruleProvidersYAML,
            rawRules: decoded.rawRules ?? [],
            skippedProxyCount: max(0, decoded.skippedProxyCount ?? 0),
            skippedRuleCount: max(0, decoded.skippedRuleCount ?? 0)
        )
    }

    static func parseSubscriptionData(
        _ data: Data,
        fileName: String,
        scriptURL: URL? = nil
    ) async throws -> YGYAMLSubscriptionParseResult {
        try await withTempYAMLFile(data: data) { tempURL in
            let parsed = try await parseSubscription(at: tempURL, scriptURL: scriptURL)
            return YGYAMLSubscriptionParseResult(
                fileName: sanitizeFileName(fileName),
                proxies: parsed.proxies,
                proxiesYAML: parsed.proxiesYAML,
                proxyGroups: parsed.proxyGroups,
                proxyGroupsYAML: parsed.proxyGroupsYAML,
                proxyProvidersYAML: parsed.proxyProvidersYAML,
                ruleProvidersYAML: parsed.ruleProvidersYAML,
                rawRules: parsed.rawRules,
                skippedProxyCount: parsed.skippedProxyCount,
                skippedRuleCount: parsed.skippedRuleCount
            )
        }
    }

    private static func withTempYAMLFile<T>(
        data: Data,
        body: (URL) async throws -> T
    ) async throws -> T {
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

        return try await body(tempURL)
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

    private static func runParserProcess(
        scriptURL: URL,
        command: String = "parse",
        inputURL: URL
    ) async throws -> (Data, Data) {
        let process = Process()
        let stdoutPipe = Pipe()
        let stderrPipe = Pipe()

        process.executableURL = URL(fileURLWithPath: "/usr/bin/ruby")
        process.arguments = ["--disable-gems", scriptURL.path, command, inputURL.path]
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

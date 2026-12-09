import Foundation
import Network
import WireGuardKit

struct YGLineReading {
    let milliseconds: Double?
    let date = Date()

    private static let probeTimeout: TimeInterval = 2.5
    private static let udpOnlyProtocols: Set<String> = ["hysteria", "hysteria2", "hy2", "tuic", "wireguard", "wg"]

    // An idle endpoint can be timed without starting a second WireGuard session
    // or binding the configured ListenPort. The UI labels this separately.
    static func measure(_ profile: VPNProfile) async -> Self {
        if profile.hasWireGuardConfig {
            guard let config = try? profile.parsed(),
                  let host = config.peers.compactMap(\.endpoint).first?.host else {
                return Self(milliseconds: nil)
            }
            switch host {
            case .ipv4(let ip):
                return Self(milliseconds: await ping(String(describing: ip), ipv6: false))
            case .ipv6(let ip):
                return Self(milliseconds: await ping(String(describing: ip), ipv6: true))
            case .name(let name, _):
                return Self(milliseconds: await pingEither(name))
            @unknown default:
                return Self(milliseconds: nil)
            }
        }

        guard let rawHost = profile.endpointHost?.trimmingCharacters(in: .whitespacesAndNewlines),
              !rawHost.isEmpty else {
            return Self(milliseconds: nil)
        }
        let cleanHost: String
        if rawHost.hasPrefix("["), rawHost.hasSuffix("]"), rawHost.count > 2 {
            cleanHost = String(rawHost.dropFirst().dropLast())
        } else {
            cleanHost = rawHost
        }
        guard !cleanHost.isEmpty,
              !cleanHost.hasPrefix("-"),
              !cleanHost.contains(where: { $0.isWhitespace }) else {
            return Self(milliseconds: nil)
        }
        // A TCP handshake to the known proxy port is faster and more accurate than spawning ping.
        let protocolName = profile.protocolType?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() ?? ""
        if let port = profile.endpointPort, (1...65535).contains(port), !udpOnlyProtocols.contains(protocolName),
           let rtt = await tcpConnectRTT(host: cleanHost, port: port) {
            return Self(milliseconds: rtt)
        }
        if IPv4Address(cleanHost) != nil {
            return Self(milliseconds: await ping(cleanHost, ipv6: false))
        }
        if IPv6Address(cleanHost) != nil {
            return Self(milliseconds: await ping(cleanHost, ipv6: true))
        }
        return Self(milliseconds: await pingEither(cleanHost))
    }

    /// Pings IPv4 and IPv6 concurrently (bounded by one timeout) and prefers the IPv4 result.
    private static func pingEither(_ host: String) async -> Double? {
        async let v4 = ping(host, ipv6: false)
        async let v6 = ping(host, ipv6: true)
        let first = await v4
        let second = await v6
        return first ?? second
    }

    private final class ProbeState: @unchecked Sendable {
        // Only touched on the probe's serial queue.
        var finished = false
    }

    private static func tcpConnectRTT(host: String, port: Int) async -> Double? {
        guard let nwPort = NWEndpoint.Port(rawValue: UInt16(port)) else { return nil }
        let params = NWParameters.tcp
        params.preferNoProxies = true
        let connection = NWConnection(host: NWEndpoint.Host(host), port: nwPort, using: params)
        let queue = DispatchQueue(label: "com.winjay.personalvpn.tcp-probe")
        let state = ProbeState()
        let started = DispatchTime.now().uptimeNanoseconds
        return await withCheckedContinuation { (continuation: CheckedContinuation<Double?, Never>) in
            let finish: @Sendable (Double?) -> Void = { value in
                guard !state.finished else { return }
                state.finished = true
                connection.stateUpdateHandler = nil
                connection.cancel()
                continuation.resume(returning: value)
            }
            connection.stateUpdateHandler = { newState in
                switch newState {
                case .ready:
                    let elapsed = DispatchTime.now().uptimeNanoseconds &- started
                    finish(Double(elapsed) / 1_000_000)
                case .failed, .cancelled, .waiting:
                    finish(nil)
                default:
                    break
                }
            }
            connection.start(queue: queue)
            queue.asyncAfter(deadline: .now() + probeTimeout) { finish(nil) }
        }
    }

    /// Runs ping without blocking a cooperative thread; terminated after `probeTimeout`.
    private static func ping(_ host: String, ipv6: Bool) async -> Double? {
        guard !host.isEmpty, !host.hasPrefix("-") else { return nil }
        let process = Process()
        let output = Pipe()
        process.executableURL = URL(fileURLWithPath: ipv6 ? "/sbin/ping6" : "/sbin/ping")
        process.arguments = ["-n", "-c", "1", host]
        process.environment = ["LC_ALL": "C", "PATH": "/usr/bin:/bin:/usr/sbin:/sbin"]
        process.standardOutput = output
        process.standardError = FileHandle.nullDevice
        return await withCheckedContinuation { (continuation: CheckedContinuation<Double?, Never>) in
            process.terminationHandler = { _ in
                let text = String(decoding: output.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
                guard let range = text.range(of: "time[=<][0-9.]+", options: .regularExpression) else {
                    continuation.resume(returning: nil)
                    return
                }
                continuation.resume(returning: Double(text[range].dropFirst(5)))
            }
            do {
                try process.run()
            } catch {
                process.terminationHandler = nil
                continuation.resume(returning: nil)
                return
            }
            DispatchQueue.global().asyncAfter(deadline: .now() + probeTimeout) {
                if process.isRunning { process.terminate() }
            }
        }
    }
}

struct YGRegion: Identifiable, Hashable, Sendable {
    let code: String
    let name: String
    let flag: String

    var id: String { code }

    static let all: [YGRegion] = [
        YGRegion(code: "JP", name: "日本", flag: "🇯🇵"),
        YGRegion(code: "US", name: "美国", flag: "🇺🇸"),
        YGRegion(code: "SG", name: "新加坡", flag: "🇸🇬"),
        YGRegion(code: "HK", name: "中国香港", flag: "🇭🇰"),
        YGRegion(code: "TW", name: "中国台湾", flag: "🇹🇼"),
        YGRegion(code: "KR", name: "韩国", flag: "🇰🇷"),
        YGRegion(code: "GB", name: "英国", flag: "🇬🇧"),
        YGRegion(code: "DE", name: "德国", flag: "🇩🇪"),
        YGRegion(code: "FR", name: "法国", flag: "🇫🇷"),
        YGRegion(code: "NL", name: "荷兰", flag: "🇳🇱"),
        YGRegion(code: "AU", name: "澳大利亚", flag: "🇦🇺"),
        YGRegion(code: "CA", name: "加拿大", flag: "🇨🇦"),
        YGRegion(code: "OTHER", name: "其他", flag: "🌐"),
    ]

    static func normalizedCode(_ code: String?) -> String? {
        guard let raw = code?.trimmingCharacters(in: .whitespacesAndNewlines), !raw.isEmpty else { return nil }
        let upper = raw.uppercased()
        if upper == "UK" { return "GB" }
        return upper
    }

    static func find(_ code: String?) -> YGRegion? {
        guard let normalized = normalizedCode(code) else { return nil }
        return all.first { $0.code == normalized }
    }

    static func flag(for code: String?) -> String? {
        guard let normalized = normalizedCode(code), normalized != "OTHER" else { return nil }
        if let preset = all.first(where: { $0.code == normalized }) {
            return preset.flag
        }
        let scalars = Array(normalized.unicodeScalars)
        guard scalars.count == 2, scalars.allSatisfy({ $0.value >= 65 && $0.value <= 90 }) else { return nil }
        let indicatorBase: UInt32 = 0x1F1E6 - 65
        var result = String.UnicodeScalarView()
        for scalar in scalars {
            guard let regional = UnicodeScalar(indicatorBase + scalar.value) else { return nil }
            result.append(regional)
        }
        return String(result)
    }

    private struct InferCacheKey: Hashable {
        let alias: String
        let serverLabel: String
        let id: String
    }

    private static let inferCacheLock = NSLock()
    private static var inferCache: [InferCacheKey: String?] = [:]
    private static let inferCacheLimit = 4096

    static func infer(alias: String, serverLabel: String, id: String) -> String? {
        let key = InferCacheKey(alias: alias, serverLabel: serverLabel, id: id)
        inferCacheLock.lock()
        if let cached = inferCache[key] {
            inferCacheLock.unlock()
            return cached
        }
        inferCacheLock.unlock()

        let resolved: String?
        if let code = infer(from: alias) {
            resolved = code
        } else if let code = infer(from: serverLabel) {
            resolved = code
        } else {
            resolved = infer(from: id)
        }

        inferCacheLock.lock()
        if inferCache.count >= inferCacheLimit {
            inferCache.removeAll(keepingCapacity: true)
        }
        inferCache[key] = resolved
        inferCacheLock.unlock()
        return resolved
    }

    private static let phraseRules: [(code: String, keywords: [String])] = [
        ("JP", ["🇯🇵", "japan", "tokyo", "osaka", "fukuoka", "sapporo", "日本", "东京", "大阪", "福冈", "北海道"]),
        ("US", ["🇺🇸", "united states", "america", "los angeles", "san jose", "silicon valley", "seattle", "new york", "dallas", "chicago", "miami", "ashburn", "fremont", "phoenix", "美国", "美西", "美东", "洛杉矶", "圣何塞", "西雅图", "硅谷", "纽约", "达拉斯", "芝加哥", "迈阿密", "弗里蒙特"]),
        ("SG", ["🇸🇬", "singapore", "新加坡", "狮城"]),
        ("HK", ["🇭🇰", "hong kong", "hongkong", "香港"]),
        ("TW", ["🇹🇼", "taiwan", "taipei", "台湾", "台北", "高雄"]),
        ("KR", ["🇰🇷", "korea", "seoul", "busan", "韩国", "首尔", "釜山"]),
        ("GB", ["🇬🇧", "united kingdom", "britain", "england", "london", "manchester", "英国", "伦敦"]),
        ("DE", ["🇩🇪", "germany", "frankfurt", "berlin", "munich", "德国", "法兰克福", "柏林", "慕尼黑"]),
        ("FR", ["🇫🇷", "france", "paris", "marseille", "法国", "巴黎", "马赛"]),
        ("NL", ["🇳🇱", "netherlands", "holland", "amsterdam", "荷兰", "阿姆斯特丹"]),
        ("AU", ["🇦🇺", "australia", "sydney", "melbourne", "澳大利亚", "澳洲", "悉尼", "墨尔本"]),
        ("CA", ["🇨🇦", "canada", "toronto", "vancouver", "montreal", "加拿大", "多伦多", "温哥华", "蒙特利尔"]),
    ]

    private static let tokenRules: [(code: String, tokens: Set<String>)] = [
        ("JP", ["jp", "jpn", "tyo", "nrt", "kix"]),
        ("US", ["us", "usa", "lax", "sjc", "sea", "nyc", "iad", "dfw", "ord"]),
        ("SG", ["sg", "sgp", "sin"]),
        ("HK", ["hk", "hkg"]),
        ("TW", ["tw", "twn", "tpe"]),
        ("KR", ["kr", "kor", "icn"]),
        ("GB", ["gb", "uk", "gbr", "lhr"]),
        ("DE", ["de", "deu", "fra"]),
        ("FR", ["fr", "cdg", "par"]),
        ("NL", ["nl", "nld", "ams"]),
        ("AU", ["au", "aus", "syd", "mel"]),
        ("CA", ["ca", "yyz", "yvr"]),
    ]

    private static func infer(from text: String) -> String? {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let lower = trimmed.lowercased()
        for rule in phraseRules where rule.keywords.contains(where: { lower.contains($0) }) {
            return rule.code
        }
        let tokens = asciiLetterTokens(in: lower)
        guard !tokens.isEmpty else { return nil }
        for rule in tokenRules where !rule.tokens.isDisjoint(with: tokens) {
            return rule.code
        }
        return nil
    }

    private static func asciiLetterTokens(in text: String) -> Set<String> {
        var tokens = Set<String>()
        var current = ""
        for scalar in text.unicodeScalars {
            if scalar.value >= 97 && scalar.value <= 122 {
                current.unicodeScalars.append(scalar)
            } else if !current.isEmpty {
                tokens.insert(current)
                current.removeAll(keepingCapacity: true)
            }
        }
        if !current.isEmpty { tokens.insert(current) }
        return tokens
    }
}

struct YGYAMLNodeInput: Equatable, Sendable {
    let name: String
    let protocolType: String
    let server: String
    let port: Int
    let proxyYAML: String
}

struct YGYAMLBatchImportSummary: Equatable, Sendable {
    let addedCount: Int
    let updatedCount: Int
    let firstImportedNodeID: String?
}

struct YGCloudNodePayload: Codable, Equatable, Sendable {
    let id: String
    let name: String
    let regionCode: String?
    let serverLabel: String?
    let exitIP: String?
    let status: String?
    let latencyMs: Int?
    let protocols: [String]?
    let wireGuardConfig: String?
    let extraProxiesYAML: String?
    let protocolType: String?
    let endpointHost: String?
    let endpointPort: Int?
    let relay: YGNodeRelayConfig?
    let isDefault: Bool?
    let monthlyQuotaBytes: UInt64?
    let monthlyTraffic: YGNodeTrafficSummary?

    enum CodingKeys: String, CodingKey {
        case id, name, regionCode, serverLabel, exitIP, status, latencyMs, protocols
        case wireGuardConfig, extraProxiesYAML, protocolType, endpointHost, endpointPort
        case relay, isDefault, monthlyQuotaBytes, monthlyTraffic
    }

    init(
        id: String,
        name: String,
        regionCode: String? = nil,
        serverLabel: String? = nil,
        exitIP: String? = nil,
        status: String? = nil,
        latencyMs: Int? = nil,
        protocols: [String]? = nil,
        wireGuardConfig: String? = nil,
        extraProxiesYAML: String? = nil,
        protocolType: String? = nil,
        endpointHost: String? = nil,
        endpointPort: Int? = nil,
        relay: YGNodeRelayConfig? = nil,
        isDefault: Bool? = nil,
        monthlyQuotaBytes: UInt64? = nil,
        monthlyTraffic: YGNodeTrafficSummary? = nil
    ) {
        self.id = id
        self.name = name
        self.regionCode = regionCode
        self.serverLabel = serverLabel
        self.exitIP = exitIP
        self.status = status
        self.latencyMs = latencyMs
        self.protocols = protocols
        self.wireGuardConfig = wireGuardConfig
        self.extraProxiesYAML = extraProxiesYAML
        self.protocolType = protocolType
        self.endpointHost = endpointHost
        self.endpointPort = endpointPort
        self.relay = relay
        self.isDefault = isDefault
        self.monthlyQuotaBytes = monthlyQuotaBytes
        self.monthlyTraffic = monthlyTraffic
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.id = try container.decode(String.self, forKey: .id)
        self.name = try container.decode(String.self, forKey: .name)
        self.regionCode = try container.decodeIfPresent(String.self, forKey: .regionCode)
        self.serverLabel = try container.decodeIfPresent(String.self, forKey: .serverLabel)
        self.exitIP = try container.decodeIfPresent(String.self, forKey: .exitIP)
        self.status = try container.decodeIfPresent(String.self, forKey: .status)
        self.latencyMs = try container.decodeIfPresent(Int.self, forKey: .latencyMs)
        self.protocols = try container.decodeIfPresent([String].self, forKey: .protocols)
        self.wireGuardConfig = try container.decodeIfPresent(String.self, forKey: .wireGuardConfig)
        self.extraProxiesYAML = try container.decodeIfPresent(String.self, forKey: .extraProxiesYAML)
        self.protocolType = try container.decodeIfPresent(String.self, forKey: .protocolType)
        self.endpointHost = try container.decodeIfPresent(String.self, forKey: .endpointHost)
        self.endpointPort = try container.decodeIfPresent(Int.self, forKey: .endpointPort)
        self.relay = try container.decodeIfPresent(YGNodeRelayConfig.self, forKey: .relay)
        self.isDefault = try container.decodeIfPresent(Bool.self, forKey: .isDefault)
        self.monthlyQuotaBytes = container.decodeFlexibleUInt64IfPresent(forKey: .monthlyQuotaBytes)
        self.monthlyTraffic = try container.decodeIfPresent(YGNodeTrafficSummary.self, forKey: .monthlyTraffic)
    }
}

struct YGCloudSyncSummary: Equatable, Sendable {
    let totalCloudNodes: Int
    let addedCount: Int
    let updatedCount: Int
    let removedCount: Int
    let activeNodeRevoked: Bool
    let activeNodeInMaintenance: Bool
    let maintenanceCount: Int
    let onlineCount: Int
}

struct VPNNode: Codable, Identifiable, Equatable, Sendable {
    let id: String
    var alias: String
    var serverLabel: String
    var profile: VPNProfile?
    var regionCode: String? = nil
    var isCloudManaged: Bool? = nil
    var cloudStatus: String? = nil
    var cloudProtocols: [String]? = nil
    var isBundledDefault: Bool? = nil
    var groupName: String? = nil
    var monthlyQuotaBytes: UInt64? = nil
    var monthlyTraffic: YGNodeTrafficSummary? = nil

    var isMaintenance: Bool {
        cloudStatus?.lowercased() == "maintenance"
    }
}

struct VPNNodeCatalog: Codable, Sendable {
    private var formatVersion: Int? = 2
    private(set) var nodes: [VPNNode]
    private(set) var selectedID: String

    static var initial: Self {
        let japan = VPNNode(
            id: "tokyo3-001",
            alias: "Japan 01",
            serverLabel: "VPN-Tokyo3-Japan-01",
            regionCode: "JP",
            isBundledDefault: true
        )
        return Self(nodes: [japan], selectedID: japan.id)
    }

    var selected: VPNNode? { nodes.first { $0.id == selectedID } }

    static func decode(_ data: Data, onMigration: () -> Void = {}) throws -> Self {
        let decoder = JSONDecoder()
        do {
            var catalog = try decoder.decode(Self.self, from: data)
            let validSelection = catalog.nodes.isEmpty ? catalog.selectedID.isEmpty : catalog.selected != nil
            guard validSelection, Set(catalog.nodes.map(\.id)).count == catalog.nodes.count else {
                throw VPNNodeError.invalidCatalog
            }
            if catalog.formatVersion == nil {
                catalog.migrateExamples()
                catalog.formatVersion = 2
                onMigration()
            }
            if let index = catalog.nodes.firstIndex(where: { $0.id == "tokyo3-001" && $0.regionCode == nil }) {
                catalog.nodes[index].regionCode = "JP"
            }
            return catalog
        } catch {
            guard let profile = try? decoder.decode(VPNProfile.self, from: data) else { throw error }
            var catalog = Self.initial
            let inferred = YGRegion.infer(alias: profile.name, serverLabel: "原有 WireGuard 配置", id: "legacy")
            let node = VPNNode(id: "legacy", alias: "原配置 · \(profile.name)", serverLabel: "原有 WireGuard 配置",
                               profile: profile, regionCode: inferred)
            catalog.nodes.append(node)
            catalog.selectedID = node.id
            return catalog
        }
    }

    private mutating func migrateExamples() {
        // Match both historical spellings, but only for the original built-in IDs.
        for number in 1...5 {
            let old = String(format: "%03d", number)
            let suffix = String(format: "%02d", number)
            guard let index = nodes.firstIndex(where: { $0.id == "tokyo3-" + old }) else { continue }
            let alias = "Japan " + suffix
            let label = "VPN-Tokyo3-Japan-" + suffix
            if nodes[index].alias == "Japan-" + old {
                nodes[index].alias = alias
            }
            if nodes[index].serverLabel == "VPN-Tokyo3-Japan-" + old {
                nodes[index].serverLabel = label
            }
            if number > 1, nodes[index].profile == nil, nodes[index].alias == alias, nodes[index].serverLabel == label {
                nodes.remove(at: index)
            }
        }
        restoreSelection()
    }

    private mutating func restoreSelection() {
        guard selected?.profile == nil || selected?.isMaintenance == true else { return }
        selectedID = nodes.first(where: { $0.profile != nil && !$0.isMaintenance })?.id
            ?? nodes.first(where: { $0.profile != nil })?.id
            ?? nodes.first?.id
            ?? ""
    }

    mutating func markBundledDefault(for id: String) {
        guard let index = nodes.firstIndex(where: { $0.id == id }) else { return }
        nodes[index].isBundledDefault = true
    }

    mutating func deleteProfile(for id: String, removeNode: Bool) throws {
        guard let index = nodes.firstIndex(where: { $0.id == id }) else { throw VPNNodeError.unknownNode }
        if removeNode { nodes.remove(at: index) }
        else { nodes[index].profile = nil }
        restoreSelection()
    }

    mutating func select(_ id: String) throws {
        guard let node = nodes.first(where: { $0.id == id }) else { throw VPNNodeError.unknownNode }
        guard node.profile != nil else { throw VPNNodeError.missingProfile }
        selectedID = id
    }

    mutating func saveProfile(_ profile: VPNProfile, for id: String) throws {
        guard let index = nodes.firstIndex(where: { $0.id == id }) else { throw VPNNodeError.unknownNode }
        nodes[index].profile = profile
        nodes[index].isBundledDefault = false
        if selected?.profile == nil { selectedID = id }
    }

    static func normalizedImportedGroupName(from fileName: String) -> String? {
        let last = URL(fileURLWithPath: fileName).lastPathComponent
        let stem = URL(fileURLWithPath: last).deletingPathExtension().lastPathComponent
        let cleaned = stem
            .unicodeScalars
            .filter { $0.value >= 0x20 && $0.value != 0x7F }
            .map(String.init)
            .joined()
            .trimmingCharacters(in: .whitespacesAndNewlines)
        return cleaned.isEmpty ? nil : cleaned
    }

    mutating func saveYAMLNode(_ input: YGYAMLNodeInput, for id: String, groupName: String? = nil) throws {
        guard let index = nodes.firstIndex(where: { $0.id == id }) else { throw VPNNodeError.unknownNode }
        let built = try Self.buildYAMLNodeEntry(from: input)
        nodes[index].profile = built.profile
        nodes[index].isBundledDefault = false
        if let cleanGroup = Self.nonEmptyText(groupName) {
            nodes[index].groupName = cleanGroup
        }
        if YGRegion.normalizedCode(nodes[index].regionCode) == nil,
           let inferred = YGRegion.infer(alias: built.alias, serverLabel: built.serverLabel, id: id) {
            nodes[index].regionCode = inferred
        }
        if selected?.profile == nil { selectedID = id }
    }

    @discardableResult
    mutating func importYAMLNodes(
        _ inputs: [YGYAMLNodeInput],
        groupName: String? = nil,
        replaceMatchingNames: Bool = true
    ) throws -> YGYAMLBatchImportSummary {
        guard !inputs.isEmpty else {
            return YGYAMLBatchImportSummary(addedCount: 0, updatedCount: 0, firstImportedNodeID: nil)
        }

        let resolvedGroup = Self.nonEmptyText(groupName)
        var updatedNodes = nodes
        var addedCount = 0
        var updatedCount = 0
        var firstImportedNodeID: String?

        for input in inputs {
            let built = try Self.buildYAMLNodeEntry(from: input)
            let matchIndex: Int? = {
                guard replaceMatchingNames else { return nil }
                if let resolvedGroup {
                    return updatedNodes.firstIndex(where: {
                        $0.isCloudManaged != true
                            && $0.groupName == resolvedGroup
                            && $0.alias.caseInsensitiveCompare(built.alias) == .orderedSame
                    })
                }
                return updatedNodes.firstIndex(where: {
                    $0.isCloudManaged != true
                        && $0.groupName == nil
                        && $0.alias.caseInsensitiveCompare(built.alias) == .orderedSame
                })
            }()
            if let index = matchIndex {
                updatedNodes[index].profile = built.profile
                updatedNodes[index].serverLabel = built.serverLabel
                updatedNodes[index].isBundledDefault = false
                if let resolvedGroup {
                    updatedNodes[index].groupName = resolvedGroup
                }
                if YGRegion.normalizedCode(updatedNodes[index].regionCode) == nil {
                    updatedNodes[index].regionCode = YGRegion.infer(
                        alias: built.alias,
                        serverLabel: built.serverLabel,
                        id: updatedNodes[index].id
                    )
                }
                updatedCount += 1
                if firstImportedNodeID == nil {
                    firstImportedNodeID = updatedNodes[index].id
                }
            } else {
                let uniqueAlias = Self.makeUniqueAlias(built.alias, in: updatedNodes)
                let finalProfile: VPNProfile
                if uniqueAlias == built.profile.name {
                    finalProfile = built.profile
                } else {
                    finalProfile = VPNProfile(
                        name: uniqueAlias,
                        configuration: "",
                        extraProxiesYAML: built.profile.extraProxiesYAML,
                        relay: nil,
                        protocolType: built.profile.protocolType,
                        endpointHost: built.profile.endpointHost,
                        endpointPort: built.profile.endpointPort
                    )
                }
                let newID = UUID().uuidString
                let inferredRegion = YGRegion.infer(alias: uniqueAlias, serverLabel: built.serverLabel, id: newID)
                let node = VPNNode(
                    id: newID,
                    alias: uniqueAlias,
                    serverLabel: built.serverLabel,
                    profile: finalProfile,
                    regionCode: inferredRegion,
                    isBundledDefault: false,
                    groupName: resolvedGroup
                )
                updatedNodes.append(node)
                addedCount += 1
                if firstImportedNodeID == nil {
                    firstImportedNodeID = newID
                }
            }
        }

        let hadConfiguredSelection = selected?.profile != nil
        nodes = updatedNodes
        if !hadConfiguredSelection, let firstImportedNodeID {
            selectedID = firstImportedNodeID
        }
        return YGYAMLBatchImportSummary(
            addedCount: addedCount,
            updatedCount: updatedCount,
            firstImportedNodeID: firstImportedNodeID
        )
    }

    /// Removes all non-company nodes belonging to an imported group.
    @discardableResult
    mutating func removeImportedGroup(named groupName: String) -> (removedCount: Int, removedSelected: Bool) {
        guard let target = Self.nonEmptyText(groupName) else { return (0, false) }
        let removedIDs = Set(
            nodes
                .filter { $0.isCloudManaged != true && $0.groupName == target }
                .map(\.id)
        )
        guard !removedIDs.isEmpty else { return (0, false) }
        let removedSelected = removedIDs.contains(selectedID)
        nodes.removeAll { removedIDs.contains($0.id) }
        if removedSelected || !nodes.contains(where: { $0.id == selectedID }) {
            selectedID = nodes.first(where: { $0.profile != nil && !$0.isMaintenance })?.id
                ?? nodes.first(where: { $0.profile != nil })?.id
                ?? nodes.first?.id
                ?? ""
        }
        return (removedIDs.count, removedSelected)
    }

    mutating func importPackage(_ package: YGNodePackage, profile: VPNProfile, for id: String) throws {
        guard let index = nodes.firstIndex(where: { $0.id == id }) else { throw VPNNodeError.unknownNode }
        try package.validate()
        let mergedProfile = VPNProfile(
            name: profile.name,
            configuration: profile.configuration,
            extraProxiesYAML: profile.extraProxiesYAML ?? package.extraProxiesYAML,
            relay: profile.relay ?? package.relay,
            protocolType: profile.protocolType ?? package.protocolType,
            endpointHost: profile.endpointHost ?? package.endpointHost,
            endpointPort: profile.endpointPort ?? package.endpointPort
        )
        try mergedProfile.validate()
        nodes[index].profile = mergedProfile
        nodes[index].isBundledDefault = false
        if YGRegion.normalizedCode(nodes[index].regionCode) == nil,
           let importedRegion = YGRegion.normalizedCode(package.regionCode) {
            nodes[index].regionCode = importedRegion
        }
        if selected?.profile == nil { selectedID = id }
    }

    func exportNodePackage(
        for id: String,
        fallbackExtraProxiesYAML: String? = nil,
        fallbackRelay: YGNodeRelayConfig? = nil
    ) throws -> Data {
        guard let node = nodes.first(where: { $0.id == id }) else { throw VPNNodeError.unknownNode }
        guard let profile = node.profile else { throw VPNNodeError.missingProfile }

        let extraYAML = Self.nonEmptyText(profile.extraProxiesYAML)
            ?? Self.nonEmptyText(fallbackExtraProxiesYAML)
        let rawRelay = profile.relay ?? fallbackRelay
        // Strip machine-local absolute SSH key paths so exported .ygnode files remain portable across Macs.
        let relay = rawRelay.map { YGNodeRelayConfig(host: $0.host, user: $0.user, port: $0.port) }
        let resolvedName = Self.nonEmptyText(node.alias) ?? profile.name
        let resolvedRegion = YGRegion.normalizedCode(node.regionCode)
            ?? YGRegion.infer(alias: node.alias, serverLabel: node.serverLabel, id: node.id)

        let package = YGNodePackage(
            version: YGNodePackage.currentVersion,
            nodeID: node.id,
            name: resolvedName,
            regionCode: resolvedRegion,
            wireGuardConfig: profile.configuration,
            extraProxiesYAML: extraYAML,
            relay: relay,
            protocolType: Self.nonEmptyText(profile.protocolType),
            endpointHost: Self.nonEmptyText(profile.endpointHost),
            endpointPort: profile.endpointPort
        )
        return try package.encode()
    }

    private static func buildYAMLNodeEntry(from input: YGYAMLNodeInput) throws -> (alias: String, serverLabel: String, profile: VPNProfile) {
        let cleanProtocol = input.protocolType.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanServer = input.server.trimmingCharacters(in: .whitespacesAndNewlines)
        let protocolDisplay = VPNProfile.normalizedProtocolDisplayName(cleanProtocol)
        let rawAlias = input.name.trimmingCharacters(in: .whitespacesAndNewlines)
        let alias = rawAlias.isEmpty
            ? (cleanServer.isEmpty ? protocolDisplay : "\(protocolDisplay) \(cleanServer)")
            : rawAlias
        let serverLabel = cleanServer.isEmpty
            ? protocolDisplay
            : "\(protocolDisplay) · \(cleanServer):\(input.port)"
        let profile = VPNProfile(
            name: alias,
            configuration: "",
            extraProxiesYAML: input.proxyYAML,
            relay: nil,
            protocolType: cleanProtocol.isEmpty ? nil : cleanProtocol,
            endpointHost: cleanServer.isEmpty ? nil : cleanServer,
            endpointPort: input.port
        )
        try profile.validate()
        return (alias, serverLabel, profile)
    }

    private static func makeUniqueAlias(_ base: String, in nodes: [VPNNode]) -> String {
        if !nodes.contains(where: { $0.alias.caseInsensitiveCompare(base) == .orderedSame }) {
            return base
        }
        var suffix = 2
        while true {
            let candidate = "\(base) (\(suffix))"
            if !nodes.contains(where: { $0.alias.caseInsensitiveCompare(candidate) == .orderedSame }) {
                return candidate
            }
            suffix += 1
        }
    }

    private static func nonEmptyText(_ text: String?) -> String? {
        guard let text, !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return nil }
        return text
    }

    private static func isValidCloudNodeID(_ id: String) -> Bool {
        guard !id.isEmpty, !id.contains("/"), !id.contains("..") else { return false }
        return !id.unicodeScalars.contains { $0.value < 0x20 || $0.value == 0x7f }
    }

    private static func isCloudOrBundledManaged(_ node: VPNNode) -> Bool {
        if node.isCloudManaged == true { return true }
        if node.isBundledDefault == true { return true }
        // Legacy untagged bundled default Japan 01 created before isBundledDefault existed.
        if node.isCloudManaged == nil
            && node.isBundledDefault == nil
            && node.id == "tokyo3-001"
            && node.alias == "Japan 01"
            && node.serverLabel == "VPN-Tokyo3-Japan-01" {
            return true
        }
        return false
    }

    /// Extracts the `[Peer]` `PublicKey` from a WireGuard config or public template without requiring a `PrivateKey`.
    static func extractWireGuardPeerPublicKey(from config: String) -> String? {
        let text = config.hasPrefix("\u{FEFF}") ? String(config.dropFirst()) : config
        var inPeerSection = false
        for rawLine in text.split(whereSeparator: \.isNewline) {
            let trimmed = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.isEmpty || trimmed.hasPrefix("#") || trimmed.hasPrefix(";") {
                continue
            }
            if trimmed.hasPrefix("[") && trimmed.hasSuffix("]") {
                let section = trimmed.dropFirst().dropLast().trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                inPeerSection = (section == "peer")
                continue
            }
            guard inPeerSection, let eqIdx = trimmed.firstIndex(of: "=") else { continue }
            let key = trimmed[..<eqIdx].trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            guard key == "publickey" else { continue }
            var value = String(trimmed[trimmed.index(after: eqIdx)...])
            if let hashIdx = value.firstIndex(of: "#") {
                value = String(value[..<hashIdx])
            }
            let clean = value.trimmingCharacters(in: .whitespacesAndNewlines)
            guard (40...48).contains(clean.count), !clean.contains(where: \.isWhitespace) else { continue }
            return clean
        }
        return nil
    }

    /// Reconciles server-assigned cloud nodes with local catalog without touching manually imported local nodes.
    @discardableResult
    mutating func reconcileCloudNodes(
        _ payloads: [YGCloudNodePayload],
        keepCurrentSelection: Bool = false
    ) -> YGCloudSyncSummary {
        let previousSelectedID = selectedID
        let previousSelectedNode = selected
        let hadValidSelection = previousSelectedNode?.profile != nil && previousSelectedNode?.isMaintenance != true
        let existingByID = Dictionary(uniqueKeysWithValues: nodes.map { ($0.id, $0) })
        var existingConfiguredByPeerKey: [String: VPNNode] = [:]
        for existing in nodes {
            guard let profile = existing.profile,
                  let peerKey = Self.extractWireGuardPeerPublicKey(from: profile.configuration),
                  existingConfiguredByPeerKey[peerKey] == nil else { continue }
            existingConfiguredByPeerKey[peerKey] = existing
        }

        var seenCloudIDs = Set<String>()
        var validEntries: [(node: VPNNode, isDefault: Bool)] = []
        var cloudPeerPublicKeys: [String: String] = [:]
        validEntries.reserveCapacity(payloads.count)

        for payload in payloads {
            let cleanID = payload.id.trimmingCharacters(in: .whitespacesAndNewlines)
            guard Self.isValidCloudNodeID(cleanID), seenCloudIDs.insert(cleanID).inserted else {
                continue
            }
            let resolvedStatus = (Self.nonEmptyText(payload.status) ?? "online").lowercased()
            if resolvedStatus == "offline" {
                continue
            }
            if let relay = payload.relay, (try? relay.validate()) == nil {
                continue
            }

            let cleanName = payload.name.trimmingCharacters(in: .whitespacesAndNewlines)
            let alias = cleanName.isEmpty ? cleanID : cleanName
            let cleanWG = payload.wireGuardConfig ?? ""
            let cleanExtra = Self.nonEmptyText(payload.extraProxiesYAML)
            let cleanProtoType = Self.nonEmptyText(payload.protocolType)
            let cleanHost = Self.nonEmptyText(payload.endpointHost)
            let payloadPeerKey = Self.extractWireGuardPeerPublicKey(from: cleanWG)

            let candidateProfile = VPNProfile(
                name: alias,
                configuration: cleanWG,
                extraProxiesYAML: cleanExtra,
                relay: payload.relay,
                protocolType: cleanProtoType,
                endpointHost: cleanHost,
                endpointPort: payload.endpointPort
            )
            let validatedProfile: VPNProfile?
            if (try? candidateProfile.validate()) != nil {
                validatedProfile = candidateProfile
            } else if let peerKey = payloadPeerKey,
                      let localMatch = existingByID[cleanID]?.profile ?? existingConfiguredByPeerKey[peerKey]?.profile {
                // Server sent a public WireGuard template (missing device PrivateKey/Address),
                // while this Mac already holds a locally-issued WireGuard profile for the same server peer.
                let mergedProfile = VPNProfile(
                    name: alias,
                    configuration: localMatch.configuration,
                    extraProxiesYAML: cleanExtra ?? localMatch.extraProxiesYAML,
                    relay: payload.relay ?? localMatch.relay,
                    protocolType: cleanProtoType ?? localMatch.protocolType,
                    endpointHost: cleanHost ?? localMatch.endpointHost,
                    endpointPort: payload.endpointPort ?? localMatch.endpointPort
                )
                guard (try? mergedProfile.validate()) != nil else { continue }
                validatedProfile = mergedProfile
            } else if resolvedStatus == "maintenance"
                && cleanWG.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                && cleanExtra == nil
                && payload.relay == nil
                && (payload.endpointPort == nil || (1...65535).contains(payload.endpointPort!)) {
                validatedProfile = nil
            } else {
                continue
            }

            let resolvedServerLabel = Self.nonEmptyText(payload.serverLabel)
                ?? Self.nonEmptyText(payload.exitIP)
                ?? alias
            let resolvedRegion = YGRegion.normalizedCode(payload.regionCode)
                ?? YGRegion.infer(alias: alias, serverLabel: resolvedServerLabel, id: cleanID)
            let resolvedProtocols: [String]? = {
                guard let raw = payload.protocols else { return nil }
                let cleaned = raw
                    .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                    .filter { !$0.isEmpty }
                return cleaned.isEmpty ? nil : cleaned
            }()

            let node = VPNNode(
                id: cleanID,
                alias: alias,
                serverLabel: resolvedServerLabel,
                profile: validatedProfile,
                regionCode: resolvedRegion,
                isCloudManaged: true,
                cloudStatus: resolvedStatus,
                cloudProtocols: resolvedProtocols,
                isBundledDefault: nil,
                monthlyQuotaBytes: payload.monthlyQuotaBytes ?? payload.monthlyTraffic?.monthlyQuotaBytes,
                monthlyTraffic: payload.monthlyTraffic
            )
            validEntries.append((node: node, isDefault: payload.isDefault == true))
            if let peerKey = payloadPeerKey ?? validatedProfile.flatMap({ Self.extractWireGuardPeerPublicKey(from: $0.configuration) }) {
                cloudPeerPublicKeys[peerKey] = cleanID
            }
        }

        // Preserve server order while placing default cloud node(s) first.
        let orderedCloud = validEntries.filter(\.isDefault) + validEntries.filter { !$0.isDefault }
        let cloudIDSet = Set(orderedCloud.map { $0.node.id })
        let maintenanceCount = orderedCloud.filter { $0.node.isMaintenance }.count
        let onlineCount = orderedCloud.filter { $0.node.cloudStatus?.lowercased() == "online" }.count

        var addedCount = 0
        var updatedCount = 0
        for entry in orderedCloud {
            if let old = existingByID[entry.node.id] {
                if old != entry.node {
                    updatedCount += 1
                }
            } else {
                addedCount += 1
            }
        }

        let removedCloudIDs = Set(
            nodes
                .filter { Self.isCloudOrBundledManaged($0) && !cloudIDSet.contains($0.id) }
                .map(\.id)
        )
        let removedCount = removedCloudIDs.count
        let activeNodeRevoked = !previousSelectedID.isEmpty && removedCloudIDs.contains(previousSelectedID)

        // Keep only truly user-imported local nodes intact after cloud nodes.
        // Deduplicate manually imported local copies that share the exact same WireGuard server PublicKey as a synced cloud node.
        var absorbedLocalToCloudID: [String: String] = [:]
        let preservedLocalNodes = nodes.filter { node in
            if Self.isCloudOrBundledManaged(node) || cloudIDSet.contains(node.id) {
                return false
            }
            if node.groupName == nil,
               let profile = node.profile,
               let peerKey = Self.extractWireGuardPeerPublicKey(from: profile.configuration),
               let matchedCloudID = cloudPeerPublicKeys[peerKey] {
                absorbedLocalToCloudID[node.id] = matchedCloudID
                return false
            }
            return true
        }
        nodes = orderedCloud.map(\.node) + preservedLocalNodes

        if let migratedCloudID = absorbedLocalToCloudID[previousSelectedID] {
            selectedID = migratedCloudID
        }
        let effectiveSelectedID = selectedID
        let activeNodeInMaintenance = !effectiveSelectedID.isEmpty
            && orderedCloud.contains(where: { $0.node.id == effectiveSelectedID && $0.node.isMaintenance })

        let firstOnlineConfiguredID = nodes.first(where: { $0.profile != nil && !$0.isMaintenance })?.id
        let defaultOnlineCloudID = orderedCloud.first(where: { $0.isDefault && !$0.node.isMaintenance })?.node.id
        let firstOnlineCloudID = orderedCloud.first(where: { !$0.node.isMaintenance })?.node.id

        let fallbackSelectionID = defaultOnlineCloudID
            ?? firstOnlineCloudID
            ?? firstOnlineConfiguredID
            ?? nodes.first?.id
            ?? ""

        if nodes.isEmpty {
            selectedID = ""
        } else if activeNodeRevoked {
            selectedID = fallbackSelectionID
        } else if activeNodeInMaintenance && !keepCurrentSelection {
            selectedID = fallbackSelectionID
        } else if !hadValidSelection {
            selectedID = fallbackSelectionID
        } else if !nodes.contains(where: { $0.id == selectedID }) {
            selectedID = fallbackSelectionID
        }

        return YGCloudSyncSummary(
            totalCloudNodes: orderedCloud.count,
            addedCount: addedCount,
            updatedCount: updatedCount,
            removedCount: removedCount,
            activeNodeRevoked: activeNodeRevoked,
            activeNodeInMaintenance: activeNodeInMaintenance,
            maintenanceCount: maintenanceCount,
            onlineCount: onlineCount
        )
    }

    /// Updates the in-memory monthly traffic summary for a cloud-managed node after a traffic report.
    mutating func updateNodeTraffic(nodeID: String, monthlyTraffic: YGNodeTrafficSummary) {
        guard let index = nodes.firstIndex(where: { $0.id == nodeID && $0.isCloudManaged == true }) else {
            return
        }
        nodes[index].monthlyTraffic = monthlyTraffic
        if monthlyTraffic.monthlyQuotaBytes > 0 {
            nodes[index].monthlyQuotaBytes = monthlyTraffic.monthlyQuotaBytes
        }
    }

    /// Removes all cloud-managed nodes while keeping manually imported local nodes intact.
    /// Returns true if the previously selected node was a cloud-managed node that got removed.
    @discardableResult
    mutating func clearCloudNodes() -> Bool {
        let hadCloudSelected = selected?.isCloudManaged == true
        nodes.removeAll { $0.isCloudManaged == true }
        if nodes.isEmpty {
            selectedID = ""
        } else if !nodes.contains(where: { $0.id == selectedID }) {
            selectedID = nodes.first(where: { $0.profile != nil })?.id ?? nodes.first?.id ?? ""
        }
        return hadCloudSelected
    }

    @discardableResult
    mutating func saveNode(_ draft: VPNNodeDraft) throws -> String {
        let alias = draft.alias.trimmingCharacters(in: .whitespacesAndNewlines)
        let serverLabel = draft.serverLabel.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !alias.isEmpty, !serverLabel.isEmpty else { throw VPNNodeError.missingName }
        guard !nodes.contains(where: { $0.id != draft.id && $0.alias.caseInsensitiveCompare(alias) == .orderedSame }) else {
            throw VPNNodeError.duplicateAlias
        }
        let resolvedRegion = YGRegion.normalizedCode(draft.regionCode)
            ?? YGRegion.infer(alias: alias, serverLabel: serverLabel, id: draft.id ?? "")
        if let id = draft.id {
            guard let index = nodes.firstIndex(where: { $0.id == id }) else { throw VPNNodeError.unknownNode }
            nodes[index].alias = alias
            nodes[index].serverLabel = serverLabel
            nodes[index].regionCode = resolvedRegion
            return id
        } else {
            let id = UUID().uuidString
            let node = VPNNode(
                id: id,
                alias: alias,
                serverLabel: serverLabel,
                regionCode: resolvedRegion,
                isBundledDefault: false
            )
            nodes.append(node)
            if selectedID.isEmpty { selectedID = node.id }
            return node.id
        }
    }
}

enum VPNNodeError: LocalizedError {
    case invalidCatalog
    case unknownNode
    case missingProfile
    case missingName
    case duplicateAlias

    var errorDescription: String? {
        switch self {
        case .invalidCatalog: "钥匙串中的节点列表无法读取。"
        case .unknownNode: "找不到这个节点。"
        case .missingProfile: "请先为此节点导入配置。"
        case .missingName: "请填写节点名称和服务器标签。"
        case .duplicateAlias: "这个节点名称已存在。"
        }
    }
}

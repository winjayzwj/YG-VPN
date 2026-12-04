import Foundation
import Network
import WireGuardKit

struct YGLineReading {
    let milliseconds: Double?
    let date = Date()

    // An idle endpoint can be timed without starting a second WireGuard session
    // or binding the configured ListenPort. The UI labels this separately.
    static func measure(_ profile: VPNProfile) async -> Self {
        await Task.detached(priority: .utility) {
            guard let config = try? profile.parsed(),
                  let host = config.peers.compactMap(\.endpoint).first?.host else {
                return Self(milliseconds: nil)
            }
            switch host {
            case .ipv4(let ip):
                return Self(milliseconds: ping(String(describing: ip), ipv6: false))
            case .ipv6(let ip):
                return Self(milliseconds: ping(String(describing: ip), ipv6: true))
            case .name(let name, _):
                return Self(milliseconds: ping(name, ipv6: false) ?? ping(name, ipv6: true))
            @unknown default:
                return Self(milliseconds: nil)
            }
        }.value
    }

    private static func ping(_ host: String, ipv6: Bool) -> Double? {
        guard !host.isEmpty, !host.hasPrefix("-") else { return nil }
        let process = Process()
        let output = Pipe()
        process.executableURL = URL(fileURLWithPath: ipv6 ? "/sbin/ping6" : "/sbin/ping")
        process.arguments = ["-n", "-c", "1", host]
        process.environment = ["LC_ALL": "C", "PATH": "/usr/bin:/bin:/usr/sbin:/sbin"]
        process.standardOutput = output
        process.standardError = FileHandle.nullDevice
        do { try process.run() } catch { return nil }
        DispatchQueue.global().asyncAfter(deadline: .now() + 4) {
            if process.isRunning { process.terminate() }
        }
        process.waitUntilExit()
        let text = String(decoding: output.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        guard let range = text.range(of: "time[=<][0-9.]+", options: .regularExpression) else { return nil }
        return Double(text[range].dropFirst(5))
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

    static func infer(alias: String, serverLabel: String, id: String) -> String? {
        for candidate in [alias, serverLabel, id] {
            if let code = infer(from: candidate) { return code }
        }
        return nil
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

struct VPNNode: Codable, Identifiable {
    let id: String
    var alias: String
    var serverLabel: String
    var profile: VPNProfile?
    var regionCode: String? = nil
}

struct VPNNodeCatalog: Codable {
    private var formatVersion: Int? = 2
    private(set) var nodes: [VPNNode]
    private(set) var selectedID: String

    static var initial: Self {
        let japan = VPNNode(id: "tokyo3-001", alias: "Japan 01", serverLabel: "VPN-Tokyo3-Japan-01", regionCode: "JP")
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
        guard selected?.profile == nil else { return }
        selectedID = nodes.first(where: { $0.profile != nil })?.id ?? nodes.first?.id ?? ""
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
        if selected?.profile == nil { selectedID = id }
    }

    mutating func importPackage(_ package: YGNodePackage, profile: VPNProfile, for id: String) throws {
        guard let index = nodes.firstIndex(where: { $0.id == id }) else { throw VPNNodeError.unknownNode }
        try package.validate()
        let mergedProfile = VPNProfile(
            name: profile.name,
            configuration: profile.configuration,
            extraProxiesYAML: profile.extraProxiesYAML ?? package.extraProxiesYAML,
            relay: profile.relay ?? package.relay
        )
        nodes[index].profile = mergedProfile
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
            relay: relay
        )
        return try package.encode()
    }

    private static func nonEmptyText(_ text: String?) -> String? {
        guard let text, !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return nil }
        return text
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
            let node = VPNNode(id: id, alias: alias, serverLabel: serverLabel, regionCode: resolvedRegion)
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

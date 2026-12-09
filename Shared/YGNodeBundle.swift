import Foundation

enum YGNodeBundleError: LocalizedError, Equatable, Sendable {
    case invalidEncoding
    case invalidPackageFormat
    case unsupportedVersion(Int)
    case missingWireGuardConfig
    case invalidNodeID
    case invalidExtraProxiesFormat
    case invalidRelayHost
    case invalidRelayUser
    case invalidRelayPort
    case invalidRelayFilePath
    case invalidEndpointPort
    case encodingFailed

    var errorDescription: String? {
        switch self {
        case .invalidEncoding:
            return "节点包需要使用 UTF-8 编码。"
        case .invalidPackageFormat:
            return "节点包格式无效，请重新选择有效的 .ygnode 文件。"
        case .unsupportedVersion(let version):
            return "不支持的节点包版本（v\(version)），请更新 YG VPN 后重试。"
        case .missingWireGuardConfig:
            return "节点包缺少有效的 WireGuard 或代理配置内容。"
        case .invalidNodeID:
            return "节点包中的节点标识无效。"
        case .invalidExtraProxiesFormat:
            return "节点附加协议配置格式无效，首行须以“  - name:”开头且所有有效行均须以两个空格缩进。"
        case .invalidRelayHost:
            return "SSH 中继主机地址无效，必须为合法 IP 或域名且不能包含空格、引号或以“-”开头。"
        case .invalidRelayUser:
            return "SSH 中继用户名无效，仅支持字母、数字、点、下划线或连字符，且不能以“-”开头。"
        case .invalidRelayPort:
            return "SSH 中继端口无效，有效范围为 1–65535。"
        case .invalidRelayFilePath:
            return "SSH 中继密钥或主机校验文件路径无效，必须为不含引号、换行或展开符号的绝对路径。"
        case .invalidEndpointPort:
            return "节点服务器端口无效，有效范围为 1–65535。"
        case .encodingFailed:
            return "无法导出节点包，请检查节点配置后重试。"
        }
    }
}

struct YGNodeRelayConfig: Codable, Equatable, Sendable {
    var host: String
    var user: String
    var port: Int?
    var identityFile: String?
    var knownHostsFile: String?

    init(
        host: String,
        user: String,
        port: Int? = nil,
        identityFile: String? = nil,
        knownHostsFile: String? = nil
    ) {
        self.host = host
        self.user = user
        self.port = port
        self.identityFile = identityFile
        self.knownHostsFile = knownHostsFile
    }

    var effectivePort: Int { port ?? 22 }

    var hasCompletePaths: Bool {
        guard let identityFile, !identityFile.isEmpty,
              let knownHostsFile, !knownHostsFile.isEmpty else {
            return false
        }
        return true
    }

    func validate() throws {
        try Self.validateHost(host)
        try Self.validateUser(user)
        if let port {
            guard (1...65535).contains(port) else {
                throw YGNodeBundleError.invalidRelayPort
            }
        }
        if let identityFile {
            try Self.validateFilePath(identityFile)
        }
        if let knownHostsFile {
            try Self.validateFilePath(knownHostsFile)
        }
    }

    static func validateHost(_ raw: String) throws {
        guard !raw.isEmpty, raw.utf8.count <= 253, !raw.hasPrefix("-") else {
            throw YGNodeBundleError.invalidRelayHost
        }
        let forbidden: Set<UnicodeScalar> = Set(" \t\"'\\/@%$,;()[]{}".unicodeScalars)
        for scalar in raw.unicodeScalars {
            if scalar.value < 0x20 || scalar.value >= 0x7f || forbidden.contains(scalar) {
                throw YGNodeBundleError.invalidRelayHost
            }
        }
        if raw.contains(":") {
            guard isValidIPv6Address(raw) else {
                throw YGNodeBundleError.invalidRelayHost
            }
            return
        }
        if let octets = parseIPv4Octets(raw) {
            guard isAllowedIPv4(octets) else {
                throw YGNodeBundleError.invalidRelayHost
            }
            return
        }
        guard isValidHostname(raw) else {
            throw YGNodeBundleError.invalidRelayHost
        }
    }

    static func validateUser(_ raw: String) throws {
        guard !raw.isEmpty, raw.utf8.count <= 64,
              !raw.hasPrefix("-"), raw != ".", raw != ".." else {
            throw YGNodeBundleError.invalidRelayUser
        }
        for scalar in raw.unicodeScalars {
            let v = scalar.value
            let allowed = (v >= 0x30 && v <= 0x39) // 0-9
                || (v >= 0x41 && v <= 0x5A) // A-Z
                || (v >= 0x61 && v <= 0x7A) // a-z
                || v == 0x2E // .
                || v == 0x5F // _
                || v == 0x2D // -
            if !allowed {
                throw YGNodeBundleError.invalidRelayUser
            }
        }
    }

    static func validateFilePath(_ raw: String) throws {
        guard !raw.isEmpty, raw.hasPrefix("/"), !raw.hasSuffix("/"),
              !raw.hasPrefix(" "), !raw.hasSuffix(" ") else {
            throw YGNodeBundleError.invalidRelayFilePath
        }
        // Reject quotes, escapes, ssh_config token/env expansion (%/$), and all control characters.
        let forbidden: Set<UnicodeScalar> = Set("\"'\\$%".unicodeScalars)
        for scalar in raw.unicodeScalars {
            if scalar.value < 0x20 || scalar.value == 0x7f || forbidden.contains(scalar) {
                throw YGNodeBundleError.invalidRelayFilePath
            }
        }
        let segments = raw.split(separator: "/", omittingEmptySubsequences: false)
        if segments.contains("..") {
            throw YGNodeBundleError.invalidRelayFilePath
        }
    }

    private static func parseIPv4Octets(_ raw: String) -> [UInt8]? {
        let parts = raw.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return nil }
        var octets: [UInt8] = []
        octets.reserveCapacity(4)
        for part in parts {
            guard !part.isEmpty, part.count <= 3 else { return nil }
            if part.count > 1, part.first == "0" { return nil }
            var value = 0
            for scalar in part.unicodeScalars {
                guard scalar.value >= 0x30 && scalar.value <= 0x39 else { return nil }
                value = value * 10 + Int(scalar.value - 0x30)
            }
            guard value <= 255 else { return nil }
            octets.append(UInt8(value))
        }
        return octets
    }

    private static func isAllowedIPv4(_ octets: [UInt8]) -> Bool {
        guard octets.count == 4 else { return false }
        let isUnspecified = octets[0] == 0 && octets[1] == 0 && octets[2] == 0 && octets[3] == 0
        let isMulticast = (octets[0] & 0xF0) == 0xE0 // 224.0.0.0/4
        return !isUnspecified && !isMulticast
    }

    private static func isValidIPv6Address(_ raw: String) -> Bool {
        guard !raw.isEmpty, !raw.contains("%") else { return false }
        let doubleColonParts = raw.components(separatedBy: "::")
        guard doubleColonParts.count <= 2 else { return false }

        let hasCompression = doubleColonParts.count == 2
        let headText = doubleColonParts[0]
        let tailText = hasCompression ? doubleColonParts[1] : ""

        guard let headGroups = parseIPv6Groups(headText, allowTrailingIPv4: !hasCompression),
              let tailGroups = parseIPv6Groups(tailText, allowTrailingIPv4: hasCompression) else {
            return false
        }

        let groups: [UInt16]
        if hasCompression {
            let missing = 8 - headGroups.count - tailGroups.count
            guard missing >= 1 else { return false }
            groups = headGroups + Array(repeating: 0, count: missing) + tailGroups
        } else {
            guard headGroups.count == 8 else { return false }
            groups = headGroups
        }

        let isUnspecified = groups.allSatisfy { $0 == 0 }
        let isMulticast = (groups[0] & 0xFF00) == 0xFF00
        if isUnspecified || isMulticast {
            return false
        }
        // Reject unspecified or multicast IPv4-mapped IPv6 addresses (::ffff:a.b.c.d).
        if groups[0] == 0 && groups[1] == 0 && groups[2] == 0 && groups[3] == 0
            && groups[4] == 0 && groups[5] == 0xFFFF {
            let mapped = [
                UInt8(groups[6] >> 8), UInt8(groups[6] & 0xFF),
                UInt8(groups[7] >> 8), UInt8(groups[7] & 0xFF)
            ]
            return isAllowedIPv4(mapped)
        }
        return true
    }

    private static func parseIPv6Groups(_ text: String, allowTrailingIPv4: Bool) -> [UInt16]? {
        if text.isEmpty { return [] }
        let parts = text.split(separator: ":", omittingEmptySubsequences: false)
        var groups: [UInt16] = []
        groups.reserveCapacity(8)
        for (index, part) in parts.enumerated() {
            if part.isEmpty { return nil }
            if allowTrailingIPv4 && index == parts.count - 1 && part.contains(".") {
                guard let octets = parseIPv4Octets(String(part)) else { return nil }
                groups.append((UInt16(octets[0]) << 8) | UInt16(octets[1]))
                groups.append((UInt16(octets[2]) << 8) | UInt16(octets[3]))
                continue
            }
            guard part.count <= 4 else { return nil }
            var value: UInt16 = 0
            for scalar in part.unicodeScalars {
                let digit: UInt16
                switch scalar.value {
                case 0x30...0x39: digit = UInt16(scalar.value - 0x30)
                case 0x41...0x46: digit = UInt16(scalar.value - 0x41 + 10)
                case 0x61...0x66: digit = UInt16(scalar.value - 0x61 + 10)
                default: return nil
                }
                value = (value << 4) | digit
            }
            groups.append(value)
        }
        return groups
    }

    private static func isValidHostname(_ host: String) -> Bool {
        guard !host.isEmpty, host.utf8.count <= 253,
              !host.hasPrefix("."), !host.hasSuffix(".") else {
            return false
        }
        let labels = host.split(separator: ".", omittingEmptySubsequences: false)
        guard !labels.isEmpty else { return false }
        for label in labels {
            guard !label.isEmpty, label.utf8.count <= 63 else { return false }
            guard label.first != "-", label.last != "-" else { return false }
            for scalar in label.unicodeScalars {
                let v = scalar.value
                let ok = (v >= 0x30 && v <= 0x39)
                    || (v >= 0x41 && v <= 0x5A)
                    || (v >= 0x61 && v <= 0x7A)
                    || v == 0x2D
                if !ok { return false }
            }
        }
        guard let last = labels.last else { return false }
        return last.unicodeScalars.contains { scalar in
            let v = scalar.value
            return (v >= 0x41 && v <= 0x5A) || (v >= 0x61 && v <= 0x7A)
        }
    }
}

struct YGNodePackage: Codable, Equatable, Sendable {
    static let currentVersion = 1

    var version: Int
    var nodeID: String?
    var name: String?
    var regionCode: String?
    var wireGuardConfig: String
    var extraProxiesYAML: String?
    var relay: YGNodeRelayConfig?
    var protocolType: String?
    var endpointHost: String?
    var endpointPort: Int?

    enum CodingKeys: String, CodingKey {
        case version
        case nodeID
        case name
        case regionCode
        case wireGuardConfig
        case extraProxiesYAML
        case relay
        case protocolType
        case endpointHost
        case endpointPort
    }

    init(
        version: Int = YGNodePackage.currentVersion,
        nodeID: String? = nil,
        name: String? = nil,
        regionCode: String? = nil,
        wireGuardConfig: String = "",
        extraProxiesYAML: String? = nil,
        relay: YGNodeRelayConfig? = nil,
        protocolType: String? = nil,
        endpointHost: String? = nil,
        endpointPort: Int? = nil
    ) {
        self.version = version
        self.nodeID = nodeID
        self.name = name
        self.regionCode = regionCode
        self.wireGuardConfig = wireGuardConfig
        self.extraProxiesYAML = extraProxiesYAML
        self.relay = relay
        self.protocolType = protocolType
        self.endpointHost = endpointHost
        self.endpointPort = endpointPort
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.version = try container.decodeIfPresent(Int.self, forKey: .version) ?? Self.currentVersion
        self.nodeID = try container.decodeIfPresent(String.self, forKey: .nodeID)
        self.name = try container.decodeIfPresent(String.self, forKey: .name)
        self.regionCode = try container.decodeIfPresent(String.self, forKey: .regionCode)
        self.wireGuardConfig = try container.decodeIfPresent(String.self, forKey: .wireGuardConfig) ?? ""
        self.extraProxiesYAML = try container.decodeIfPresent(String.self, forKey: .extraProxiesYAML)
        self.relay = try container.decodeIfPresent(YGNodeRelayConfig.self, forKey: .relay)
        self.protocolType = try container.decodeIfPresent(String.self, forKey: .protocolType)
        self.endpointHost = try container.decodeIfPresent(String.self, forKey: .endpointHost)
        self.endpointPort = try container.decodeIfPresent(Int.self, forKey: .endpointPort)
    }

    static func looksLikePackage(data: Data, pathExtension: String = "") -> Bool {
        if pathExtension.lowercased() == "ygnode" {
            return true
        }
        var slice = data[...]
        if slice.starts(with: [0xEF, 0xBB, 0xBF]) {
            slice = slice.dropFirst(3)
        }
        for byte in slice {
            if byte == 0x20 || byte == 0x09 || byte == 0x0A || byte == 0x0D {
                continue
            }
            return byte == 0x7B // '{'
        }
        return false
    }

    static func decode(from data: Data) throws -> YGNodePackage {
        guard String(data: data, encoding: .utf8) != nil else {
            throw YGNodeBundleError.invalidEncoding
        }
        let payload: Data
        if data.starts(with: [0xEF, 0xBB, 0xBF]) {
            payload = Data(data.dropFirst(3))
        } else {
            payload = data
        }

        let decoded: YGNodePackage
        do {
            decoded = try JSONDecoder().decode(YGNodePackage.self, from: payload)
        } catch let error as YGNodeBundleError {
            throw error
        } catch {
            // Never surface underlying JSONDecoder descriptions, which can contain key/password fragments.
            throw YGNodeBundleError.invalidPackageFormat
        }
        try decoded.validate()
        return decoded
    }

    func encode() throws -> Data {
        try validate()
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        do {
            return try encoder.encode(self)
        } catch {
            throw YGNodeBundleError.encodingFailed
        }
    }

    func validate() throws {
        guard version == Self.currentVersion else {
            throw YGNodeBundleError.unsupportedVersion(version)
        }
        let cleanedWG = wireGuardConfig.hasPrefix("\u{FEFF}")
            ? String(wireGuardConfig.dropFirst())
            : wireGuardConfig
        let hasWG = !cleanedWG.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        let hasExtra = !(extraProxiesYAML?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true)
        guard hasWG || hasExtra else {
            throw YGNodeBundleError.missingWireGuardConfig
        }
        if let nodeID {
            let trimmed = nodeID.trimmingCharacters(in: .whitespacesAndNewlines)
            let hasControl = nodeID.unicodeScalars.contains { $0.value < 0x20 || $0.value == 0x7f }
            if trimmed.isEmpty
                || nodeID != trimmed
                || nodeID.count > 64
                || nodeID == "."
                || nodeID.hasPrefix(".")
                || nodeID.contains("/")
                || nodeID.contains("\\")
                || nodeID.contains("..")
                || hasControl {
                throw YGNodeBundleError.invalidNodeID
            }
        }
        if let extraProxiesYAML, hasExtra {
            _ = try Self.validateExtraProxiesYAML(extraProxiesYAML)
        }
        if let endpointPort {
            guard (1...65535).contains(endpointPort) else {
                throw YGNodeBundleError.invalidEndpointPort
            }
        }
        if let relay {
            try relay.validate()
        }
    }

    static func validateExtraProxiesYAML(_ raw: String) throws -> (lines: [String], names: [String]) {
        guard !raw.unicodeScalars.contains(where: { $0.value == 0 }) else {
            throw YGNodeBundleError.invalidExtraProxiesFormat
        }
        let withoutBOM = raw.hasPrefix("\u{FEFF}") ? String(raw.dropFirst()) : raw
        let normalized = withoutBOM.replacingOccurrences(of: "\r\n", with: "\n")
        let lines = normalized
            .components(separatedBy: .newlines)
            .filter { line in
                let trimmed = line.trimmingCharacters(in: .whitespaces)
                return !trimmed.isEmpty && !trimmed.hasPrefix("#")
            }

        // Every effective line must stay indented inside `proxies:` so top-level keys cannot be injected.
        guard lines.first?.hasPrefix("  - name:") == true,
              lines.allSatisfy({ $0.hasPrefix("  ") }) else {
            throw YGNodeBundleError.invalidExtraProxiesFormat
        }

        var names: [String] = []
        for line in lines where line.hasPrefix("  - name:") {
            let value = line.dropFirst("  - name:".count).trimmingCharacters(in: .whitespaces)
            let unquoted: String
            if value.count >= 2 && (
                (value.hasPrefix("\"") && value.hasSuffix("\"")) ||
                (value.hasPrefix("'") && value.hasSuffix("'"))
            ) {
                unquoted = String(value.dropFirst().dropLast())
            } else {
                unquoted = value
            }
            if !unquoted.isEmpty && !names.contains(unquoted) {
                names.append(unquoted)
            }
        }

        guard !names.isEmpty else {
            throw YGNodeBundleError.invalidExtraProxiesFormat
        }
        return (lines, names)
    }

    /// Redacts WireGuard keys, UUIDs, and secret key-value assignments before displaying or logging text.
    static func sanitizeSensitiveText(_ text: String) -> String {
        var result = text
        let patterns: [(String, String)] = [
            ("(?i)\\b(private[-_]?key|pre[-_]?shared[-_]?key|presharedkey|password|secret|token|uuid|short[-_]?id)\\s*([:=])\\s*([\"']?)[^\\s,\"'\\]}]+\\3", "$1$2 <redacted>"),
            ("(?i)\\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\\b", "<redacted-uuid>"),
            ("(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{42,43}=(?![A-Za-z0-9+/=])", "<redacted-key>")
        ]
        for (pattern, template) in patterns {
            if let regex = try? NSRegularExpression(pattern: pattern) {
                let range = NSRange(result.startIndex..<result.endIndex, in: result)
                result = regex.stringByReplacingMatches(in: result, options: [], range: range, withTemplate: template)
            }
        }
        return result
    }
}

import Foundation
import WireGuardKit

struct VPNProfile: Codable, Equatable, Sendable {
    static let startOption = "WireGuardQuickConfiguration"

    let name: String
    let configuration: String
    let extraProxiesYAML: String?
    let relay: YGNodeRelayConfig?
    let protocolType: String?
    let endpointHost: String?
    let endpointPort: Int?

    init(
        name: String,
        configuration: String = "",
        extraProxiesYAML: String? = nil,
        relay: YGNodeRelayConfig? = nil,
        protocolType: String? = nil,
        endpointHost: String? = nil,
        endpointPort: Int? = nil
    ) {
        self.name = name
        self.configuration = configuration
        self.extraProxiesYAML = extraProxiesYAML
        self.relay = relay
        self.protocolType = protocolType
        self.endpointHost = endpointHost
        self.endpointPort = endpointPort
    }

    var hasWireGuardConfig: Bool {
        let text = configuration.hasPrefix("\u{FEFF}") ? String(configuration.dropFirst()) : configuration
        return !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    var isMihomoOnly: Bool {
        !hasWireGuardConfig && !(extraProxiesYAML?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true)
    }

    var displayProtocolName: String {
        if let raw = protocolType?.trimmingCharacters(in: .whitespacesAndNewlines), !raw.isEmpty {
            return Self.normalizedProtocolDisplayName(raw)
        }
        if hasWireGuardConfig {
            let hasExtra = !(extraProxiesYAML?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true)
            return hasExtra ? "多协议 · WireGuard" : "WireGuard"
        }
        return "Mihomo"
    }

    /// Content-keyed cache so `render()` never re-parses WireGuard INI + keys for every node.
    nonisolated(unsafe) private static let addressSummaryCache: NSCache<NSString, NSString> = {
        let cache = NSCache<NSString, NSString>()
        cache.countLimit = 256
        return cache
    }()

    var tunnelAddressSummary: String? {
        if hasWireGuardConfig {
            let key = configuration as NSString
            if let cached = Self.addressSummaryCache.object(forKey: key) {
                return cached.length == 0 ? nil : cached as String
            }
            let summary = (try? parsed())?.interface.addresses.first?.stringRepresentation
            Self.addressSummaryCache.setObject((summary ?? "") as NSString, forKey: key)
            return summary
        }
        return displayProtocolName
    }

    static func normalizedProtocolDisplayName(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return "Mihomo" }
        switch trimmed.lowercased() {
        case "hysteria2", "hy2":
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
        case "wireguard", "wg":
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

    func validate() throws {
        if hasWireGuardConfig {
            _ = try parsed()
            if let extra = extraProxiesYAML,
               !extra.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                _ = try YGNodePackage.validateExtraProxiesYAML(extra)
            }
        } else if isMihomoOnly {
            _ = try YGNodePackage.validateExtraProxiesYAML(extraProxiesYAML!)
        } else {
            throw ConfigurationError.invalidConfiguration
        }
        if let endpointPort {
            guard (1...65535).contains(endpointPort) else {
                throw YGNodeBundleError.invalidEndpointPort
            }
        }
    }

    static func readNodeInput(from url: URL) throws -> (profile: VPNProfile, package: YGNodePackage?) {
        let data = try Data(contentsOf: url)
        return try readNodeInput(
            from: data,
            defaultName: url.deletingPathExtension().lastPathComponent,
            pathExtension: url.pathExtension
        )
    }

    static func readNodeInput(
        from data: Data,
        defaultName: String,
        pathExtension: String = ""
    ) throws -> (profile: VPNProfile, package: YGNodePackage?) {
        if YGNodePackage.looksLikePackage(data: data, pathExtension: pathExtension) {
            let package = try YGNodePackage.decode(from: data)
            let trimmedName = package.name?.trimmingCharacters(in: .whitespacesAndNewlines)
            let resolvedName = (trimmedName?.isEmpty == false ? trimmedName! : defaultName)
            let profile = Self(
                name: resolvedName,
                configuration: package.wireGuardConfig,
                extraProxiesYAML: package.extraProxiesYAML,
                relay: package.relay,
                protocolType: package.protocolType,
                endpointHost: package.endpointHost,
                endpointPort: package.endpointPort
            )
            try profile.validate()
            return (profile, package)
        }

        guard let text = String(data: data, encoding: .utf8) else {
            throw ConfigurationError.invalidEncoding
        }
        let profile = Self(
            name: defaultName,
            configuration: text
        )
        _ = try profile.parsed()
        return (profile, nil)
    }

    static func read(from url: URL) throws -> Self {
        try readNodeInput(from: url).profile
    }

    func parsed() throws -> TunnelConfiguration {
        let text = configuration.hasPrefix("\u{FEFF}") ? String(configuration.dropFirst()) : configuration
        let tunnel: TunnelConfiguration
        do {
            tunnel = try TunnelConfiguration(fromWgQuickConfig: text, called: name)
        } catch {
            // The upstream parser can include key material in its errors.
            throw ConfigurationError.invalidConfiguration
        }
        guard !tunnel.peers.isEmpty else {
            throw ConfigurationError.missingPeer
        }
        return tunnel
    }
}

enum ConfigurationError: LocalizedError {
    case invalidEncoding
    case invalidConfiguration
    case missingPeer

    var errorDescription: String? {
        switch self {
        case .invalidEncoding:
            "配置文件需要使用 UTF-8 编码。"
        case .invalidConfiguration:
            "配置文件无效，请重新选择这台 Mac 的节点配置文件。"
        case .missingPeer:
            "文件中缺少节点信息，请重新选择配置文件。"
        }
    }
}

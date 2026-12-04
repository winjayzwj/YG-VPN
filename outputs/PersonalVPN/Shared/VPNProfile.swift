import Foundation
import WireGuardKit

struct VPNProfile: Codable, Equatable, Sendable {
    static let startOption = "WireGuardQuickConfiguration"

    let name: String
    let configuration: String
    let extraProxiesYAML: String?
    let relay: YGNodeRelayConfig?

    init(
        name: String,
        configuration: String,
        extraProxiesYAML: String? = nil,
        relay: YGNodeRelayConfig? = nil
    ) {
        self.name = name
        self.configuration = configuration
        self.extraProxiesYAML = extraProxiesYAML
        self.relay = relay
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
                relay: package.relay
            )
            _ = try profile.parsed()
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

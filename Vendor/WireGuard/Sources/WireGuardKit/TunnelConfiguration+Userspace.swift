import Foundation

public extension TunnelConfiguration {
    /// Use the same validated keys, endpoint resolution and peer encoding as the macOS provider.
    func userspaceConfiguration() throws -> String {
        let results = DNSResolver.resolveSync(endpoints: peers.map(\.endpoint))
        let endpoints = try results.map { try $0?.get() }
        let generator = PacketTunnelSettingsGenerator(tunnelConfiguration: self, resolvedEndpoints: endpoints)
        let (uapi, refreshed) = generator.uapiConfiguration()
        for result in refreshed { _ = try result?.get() }
        return uapi
    }
}

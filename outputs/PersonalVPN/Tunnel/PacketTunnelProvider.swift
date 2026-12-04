import Foundation
import NetworkExtension
import WireGuardKit

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private lazy var adapter = WireGuardAdapter(with: self) { _, _ in }

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        guard let text = options?[VPNProfile.startOption] as? String else {
            completionHandler(ProviderError.openMenuApp)
            return
        }
        do {
            let tunnel = try VPNProfile(name: "Personal VPN", configuration: text).parsed()
            adapter.start(tunnelConfiguration: tunnel) { error in
                completionHandler(error == nil ? nil : ProviderError.wireGuardStart)
            }
        } catch {
            completionHandler(error)
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        adapter.stop { _ in completionHandler() }
    }
}

private enum ProviderError: LocalizedError {
    case openMenuApp
    case wireGuardStart

    var errorDescription: String? {
        switch self {
        case .openMenuApp: "请从个人 VPN 的菜单栏图标启动隧道。"
        case .wireGuardStart: "WireGuard 无法启动。请检查配置和网络状态。"
        }
    }
}

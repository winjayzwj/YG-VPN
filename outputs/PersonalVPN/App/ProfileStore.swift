import Foundation
import Security

struct ProfileStore {
    let service: String
    private static let selectionKey = "selectedNodeID"

    private func query(protected: Bool) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: "wireguard",
            kSecUseDataProtectionKeychain as String: protected
        ]
    }

    func load() throws -> VPNNodeCatalog {
        var catalog = VPNNodeCatalog.initial
        var migrated = false
        // Local builds use the login keychain. Also read profiles saved by an earlier entitled build.
        for protected in [false, true] {
            var request = query(protected: protected)
            request[kSecReturnData as String] = true
            request[kSecMatchLimit as String] = kSecMatchLimitOne
            var item: CFTypeRef?
            let status = SecItemCopyMatching(request as CFDictionary, &item)
            if status == errSecItemNotFound || (protected && status == errSecMissingEntitlement) { continue }
            guard status == errSecSuccess, let data = item as? Data else { throw KeychainError(status: status) }
            catalog = try VPNNodeCatalog.decode(data) { migrated = true }
            break
        }
        if let id = UserDefaults.standard.string(forKey: Self.selectionKey),
           catalog.nodes.contains(where: { $0.id == id && $0.profile != nil }) {
            try catalog.select(id)
        }
        if migrated { try save(catalog) }
        return catalog
    }

    func rememberSelection(_ id: String) {
        UserDefaults.standard.set(id, forKey: Self.selectionKey)
    }

    func save(_ catalog: VPNNodeCatalog) throws {
        let data = try JSONEncoder().encode(catalog)
        let query = query(protected: false)
        var item = query
        item[kSecValueData as String] = data
        item[kSecAttrLabel as String] = "YG VPN · 本机 WireGuard 配置"

        var status = SecItemAdd(item as CFDictionary, nil)
        if status == errSecDuplicateItem {
            status = SecItemUpdate(query as CFDictionary, [kSecValueData as String: data] as CFDictionary)
        }
        guard status == errSecSuccess else { throw KeychainError(status: status) }
        rememberSelection(catalog.selectedID)
    }
}

private struct KeychainError: LocalizedError {
    let status: OSStatus

    var errorDescription: String? {
        if status == errSecMissingEntitlement {
            return "此构建缺少钥匙串所需的 Apple 签名权限。"
        }
        return "无法访问配置钥匙串（\(status)）。"
    }
}

import Darwin
import Foundation
import Security
import SystemConfiguration

/// Call enable only after both loopback listeners are ready. An explicit enable
/// reconciles a changed primary service. A restart can offer disable using the
/// durable receipt, even when the original network is no longer connected.
@MainActor
final class YGSystemProxy {
    private typealias Settings = [String: Any]
    private typealias Receipt = [String: [String: Settings]]

    // Stored in the same privileged SCPreferences transaction as the proxies.
    // An empty receipt means the final apply/cleanup may still be outstanding.
    private let receiptKey = "com.winjay.personalvpn.system-proxy.v1" as CFString
    private let clientName = "意构加速 系统代理" as CFString
    // Keep the network-preferences authorization alive for this process so back-to-back
    // proxy updates within macOS's authorization grace period do not re-prompt.
    private nonisolated(unsafe) var cachedAuth: AuthorizationRef?
    private var cachedOwnsSettings: Bool?

    deinit {
        if let auth = cachedAuth {
            AuthorizationFree(auth, [])
        }
    }

    /// Another proxy manager can reclaim the service while YG VPN is running.
    /// A historical receipt alone must never trigger an authorization prompt.
    var ownsSettings: Bool {
        if let cached = cachedOwnsSettings {
            return cached
        }
        return refreshOwnsSettings()
    }

    /// Re-verifies live proxy ownership against SCPreferences and refreshes the cache.
    @discardableResult
    func refreshOwnsSettings() -> Bool {
        let owned = readOwnsSettings()
        cachedOwnsSettings = owned
        return owned
    }

    private func readOwnsSettings() -> Bool {
        guard let prefs = SCPreferencesCreate(nil, clientName, nil),
              let receipt = try? readReceipt(prefs),
              let services = SCPreferencesGetValue(prefs, kSCPrefNetworkServices) as? [String: Settings] else { return false }
        return receipt.contains { id, entry in
            guard let current = services[id]?[kSCEntNetProxies as String] as? Settings,
                  let written = entry["written"] else { return false }
            return ownsEndpoint(current, written)
        }
    }

    /// Read-only check (no authorization prompt): true when all active primary services
    /// are already managed by YG VPN with the exact target ports and no stale service remains.
    func isAlreadyApplied(socksPort: Int, httpPort: Int) -> Bool {
        guard (1...65535).contains(socksPort), (1...65535).contains(httpPort),
              let prefs = SCPreferencesCreate(nil, clientName, nil),
              let receipt = try? readReceipt(prefs),
              let targets = try? primaryServices(prefs),
              !targets.isEmpty,
              Set(receipt.keys) == targets,
              let services = SCPreferencesGetValue(prefs, kSCPrefNetworkServices) as? [String: Settings] else {
            return false
        }
        for id in targets {
            guard let service = services[id],
                  let current = service[kSCEntNetProxies as String] as? Settings,
                  let written = receipt[id]?["written"],
                  ownsEndpoint(current, written),
                  managedGroups.allSatisfy({ matches($0, current, written) }) else {
                return false
            }
            let desired = proxySettings(current, socks: socksPort, http: httpPort)
            if !equal(current, desired) {
                return false
            }
        }
        cachedOwnsSettings = true
        return true
    }

    private func ownsEndpoint(_ current: Settings, _ written: Settings) -> Bool {
        ["HTTP", "HTTPS", "SOCKS"].contains { scheme in
            current[scheme + "Enable"] as? Int == 1 && matches(endpointKeys(scheme), current, written)
        }
    }

    func enable(socksPort: Int, httpPort: Int) throws {
        guard (1...65535).contains(socksPort), (1...65535).contains(httpPort) else {
            throw ProxyError("系统代理端口必须在 1 至 65535 之间。")
        }
        if isAlreadyApplied(socksPort: socksPort, httpPort: httpPort) { return }
        try update(ports: (socksPort, httpPort))
    }

    func disable(matchingPorts: (socks: Int, http: Int)? = nil) throws {
        // Always re-verify live ownership so a reclaimed service never triggers an admin prompt.
        if refreshOwnsSettings() {
            try update(ports: nil)
            return
        }
        if let ports = matchingPorts, hasMatchingLoopbackProxy(ports: ports) {
            try clearMatchingLoopbackProxies(ports: ports)
        }
    }

    private struct Change {
        let path: CFString
        let before: Settings?
        let after: Settings?
    }

    private func obtainNetworkAuthorization() throws -> AuthorizationRef {
        let flags: AuthorizationFlags = [.interactionAllowed, .extendRights, .preAuthorize]
        if let existing = cachedAuth {
            let status = "system.services.systemconfiguration.network".withCString { rightName in
                var item = AuthorizationItem(name: rightName, valueLength: 0, value: nil, flags: 0)
                return withUnsafeMutablePointer(to: &item) { itemPtr in
                    var rights = AuthorizationRights(count: 1, items: itemPtr)
                    return AuthorizationCopyRights(existing, &rights, nil, flags, nil)
                }
            }
            if status == errAuthorizationSuccess {
                return existing
            }
            AuthorizationFree(existing, [])
            cachedAuth = nil
            if status == errAuthorizationCanceled {
                throw ProxyError("已取消系统网络设置授权。")
            }
        }
        var auth: AuthorizationRef?
        let status = "system.services.systemconfiguration.network".withCString { rightName in
            var item = AuthorizationItem(name: rightName, valueLength: 0, value: nil, flags: 0)
            return withUnsafeMutablePointer(to: &item) { itemPtr in
                var rights = AuthorizationRights(count: 1, items: itemPtr)
                return AuthorizationCreate(&rights, nil, flags, &auth)
            }
        }
        guard status == errAuthorizationSuccess, let auth else {
            if status == errAuthorizationCanceled {
                throw ProxyError("已取消系统网络设置授权。")
            }
            throw ProxyError("无法获取系统网络设置授权（\(status)）。")
        }
        cachedAuth = auth
        return auth
    }

    private func update(ports: (socks: Int, http: Int)?) throws {
        let auth = try obtainNetworkAuthorization()
        guard let prefs = SCPreferencesCreateWithAuthorization(nil, clientName, nil, auth) else {
            throw scError("创建网络设置会话")
        }
        // The SC helper obtains the network-preferences right using this
        // authorization. Do not block the main actor waiting on another writer.
        guard SCPreferencesLock(prefs, false) else { throw scError("锁定网络设置") }
        defer { SCPreferencesUnlock(prefs) }

        let previous = try readReceipt(prefs)
        if ports == nil && previous == nil {
            cachedOwnsSettings = false
            return
        }
        let old = previous ?? [:]
        let targets: Set<String> = ports == nil ? [] : try primaryServices(prefs)
        var next = Receipt()
        var changes = [Change]()
        guard let services = SCPreferencesGetValue(prefs, kSCPrefNetworkServices) as? [String: Settings] else {
            throw scError("读取网络服务")
        }

        for id in targets.union(old.keys).sorted() {
            let takingOver = targets.contains(id)
            guard let service = services[id] else {
                if takingOver { throw ProxyError("出网服务已消失，请重新打开系统代理。") }
                continue // Never recreate a deleted service to restore its proxies.
            }
            let raw = service[kSCEntNetProxies as String]
            let current = raw as? Settings
            guard (raw == nil || current != nil), current?[kSCResvLink as String] == nil,
                  service[kSCResvLink as String] == nil else {
                if takingOver { throw ProxyError("出网服务使用了无法独立修改的代理配置。") }
                continue // A replacement or linked entity is externally owned.
            }
            var record = old[id]
            if let current, let written = record?["written"], !ownsEndpoint(current, written) {
                // No YG endpoint remains: an explicit new takeover must save the new owner's settings.
                record = nil
            }
            let desired: Settings?
            if takingOver, let ports {
                if let written = record?["written"] {
                    guard let current, managedGroups.allSatisfy({ matches($0, current, written) }) else {
                        throw ProxyError("系统代理已被其他程序或用户更改。请先关闭 YG 系统代理，再决定是否重新接管。")
                    }
                }
                // Preserve absence as well as an empty dictionary across repeated enables.
                var entry = record ?? [:]
                if record == nil, let current { entry["original"] = sanitizedOriginal(current) }
                let baseline = record?["written"] ?? current ?? [:]
                entry["written"] = proxySettings(baseline, socks: ports.socks, http: ports.http)
                next[id] = entry
                // Keep unrelated live edits in the service, without claiming them in the receipt.
                desired = proxySettings(current ?? [:], socks: ports.socks, http: ports.http)
            } else if let current, let record, let written = record["written"] {
                desired = restored(current, original: record["original"], written: written)
            } else {
                continue
            }

            if !equal(current, desired) {
                let path = "/\(kSCPrefNetworkServices)/\(id)/\(kSCEntNetProxies)" as CFString
                changes.append(Change(path: path, before: current, after: desired))
            }
        }

        if ports != nil, try primaryServices(prefs) != targets {
            throw ProxyError("操作期间出网服务发生变化，请重新打开系统代理。")
        }
        // Staging errors are session-local. All services and the receipt cross
        // the durable commit boundary together, with the same lock through apply.
        for change in changes { try stage(change.after, at: change.path, in: prefs) }
        try stageReceipt(next, in: prefs)
        do {
            try commitAndApply(prefs)
        } catch let failure {
            cachedOwnsSettings = nil
            // A failed commit can have an uncertain outcome. Reinstall the
            // exact locked preimages, including any pre-existing user edits.
            do {
                for change in changes { try stage(change.before, at: change.path, in: prefs) }
                try stageReceipt(old, in: prefs)
                try commitAndApply(prefs)
                if old.isEmpty { try clearReceipt(prefs) }
            } catch {
                throw ProxyError("\(failure.localizedDescription) 回滚未完成（\(error.localizedDescription)），请重试系统代理操作。")
            }
            throw ProxyError("\(failure.localizedDescription) 已回滚本次更改。")
        }
        // A crash before this metadata-only commit leaves a retryable receipt.
        if next.isEmpty {
            do {
                try clearReceipt(prefs)
                cachedOwnsSettings = false
            } catch {
                cachedOwnsSettings = nil
                throw error
            }
        } else {
            cachedOwnsSettings = true
        }
    }

    private func matchesLoopbackPort(_ settings: Settings, scheme: String, port: Int) -> Bool {
        guard settings[scheme + "Enable"] as? Int == 1,
              let host = settings[scheme + "Proxy"] as? String,
              isLoopbackHost(host),
              let currentPort = settings[scheme + "Port"] as? Int else {
            return false
        }
        return currentPort == port
    }

    private func hasMatchingLoopbackProxy(ports: (socks: Int, http: Int)) -> Bool {
        guard (1...65535).contains(ports.socks), (1...65535).contains(ports.http),
              let prefs = SCPreferencesCreate(nil, clientName, nil),
              let services = SCPreferencesGetValue(prefs, kSCPrefNetworkServices) as? [String: Settings] else {
            return false
        }
        return services.values.contains { service in
            guard service[kSCResvLink as String] == nil,
                  let current = service[kSCEntNetProxies as String] as? Settings,
                  current[kSCResvLink as String] == nil else {
                return false
            }
            return matchesLoopbackPort(current, scheme: "HTTP", port: ports.http)
                || matchesLoopbackPort(current, scheme: "HTTPS", port: ports.http)
                || matchesLoopbackPort(current, scheme: "SOCKS", port: ports.socks)
        }
    }

    private func clearMatchingLoopbackProxies(ports: (socks: Int, http: Int)) throws {
        guard (1...65535).contains(ports.socks), (1...65535).contains(ports.http) else { return }
        let auth = try obtainNetworkAuthorization()
        guard let prefs = SCPreferencesCreateWithAuthorization(nil, clientName, nil, auth) else {
            throw scError("创建网络设置会话")
        }
        guard SCPreferencesLock(prefs, false) else { throw scError("锁定网络设置") }
        defer { SCPreferencesUnlock(prefs) }

        guard let services = SCPreferencesGetValue(prefs, kSCPrefNetworkServices) as? [String: Settings] else {
            throw scError("读取网络服务")
        }

        var changes = [Change]()
        for id in services.keys.sorted() where validServiceID(id) {
            guard let service = services[id],
                  service[kSCResvLink as String] == nil,
                  let current = service[kSCEntNetProxies as String] as? Settings,
                  current[kSCResvLink as String] == nil else {
                continue
            }
            var desired = current
            var modified = false
            for (scheme, port) in [("HTTP", ports.http), ("HTTPS", ports.http), ("SOCKS", ports.socks)]
                where matchesLoopbackPort(desired, scheme: scheme, port: port) {
                for key in endpointKeys(scheme) { desired.removeValue(forKey: key) }
                desired[scheme + "Enable"] = 0
                modified = true
            }
            if modified && !equal(current, desired) {
                let path = "/\(kSCPrefNetworkServices)/\(id)/\(kSCEntNetProxies)" as CFString
                changes.append(Change(path: path, before: current, after: desired))
            }
        }
        guard !changes.isEmpty else {
            cachedOwnsSettings = false
            return
        }
        for change in changes { try stage(change.after, at: change.path, in: prefs) }
        do {
            try commitAndApply(prefs)
            cachedOwnsSettings = false
        } catch let failure {
            cachedOwnsSettings = nil
            do {
                for change in changes { try stage(change.before, at: change.path, in: prefs) }
                try commitAndApply(prefs)
            } catch {
                throw ProxyError("\(failure.localizedDescription) 回滚未完成（\(error.localizedDescription)），请重试系统代理操作。")
            }
            throw ProxyError("\(failure.localizedDescription) 已回滚本次更改。")
        }
    }

    private func primaryServices(_ prefs: SCPreferences) throws -> Set<String> {
        let keys = ["State:/Network/Global/IPv4", "State:/Network/Global/IPv6"]
        guard let states = SCDynamicStoreCopyMultiple(nil, keys as CFArray, nil) as? [String: Settings],
              let set = SCNetworkSetCopyCurrent(prefs),
              let members = SCNetworkSetCopyServices(set) as? [SCNetworkService] else {
            throw scError("识别当前出网服务")
        }
        let primary = Set(states.values.compactMap { $0[kSCDynamicStorePropNetPrimaryService as String] as? String })
        let enabled = Set(members.filter { SCNetworkServiceGetEnabled($0) }.compactMap {
            SCNetworkServiceGetServiceID($0) as String?
        })
        guard !primary.isEmpty, primary.isSubset(of: enabled), primary.allSatisfy(validServiceID) else {
            throw ProxyError("当前网络没有可识别的活动出网服务。")
        }
        return primary
    }

    private func validServiceID(_ id: String) -> Bool {
        !id.isEmpty && !id.contains("/")
    }

    private func endpointKeys(_ scheme: String) -> [String] {
        [scheme + "Enable", scheme + "Proxy", scheme + "Port", scheme + "User",
         scheme + "ProxyAuthenticated", scheme + "ProxyUsername", scheme + "ProxyPassword"]
    }

    private static let endpointSchemes = ["HTTP", "HTTPS", "SOCKS"]
    private static let defaultBypassDomains = [
        "127.0.0.1",
        "::1",
        "localhost",
        "*.local",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "fe80::/10",
        "fc00::/7",
    ]
    private static let defaultExcludeSimpleHostnames = 1

    private var nonEndpointManagedGroups: [[String]] {
        [
            ["ProxyAutoConfigEnable", "ProxyAutoConfigURLString", "ProxyAutoConfigJavaScript"],
            ["ProxyAutoDiscoveryEnable"],
            [kSCPropNetProxiesExceptionsList as String],
            [kSCPropNetProxiesExcludeSimpleHostnames as String],
            [kSCResvInactive as String],
        ]
    }

    private var managedGroups: [[String]] {
        Self.endpointSchemes.map(endpointKeys) + nonEndpointManagedGroups
    }

    private func isLoopbackHost(_ host: String) -> Bool {
        var normalized = host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if normalized.hasPrefix("[") && normalized.hasSuffix("]") {
            normalized = String(normalized.dropFirst().dropLast())
        }
        if normalized == "127.0.0.1" || normalized == "localhost" || normalized == "::1" {
            return true
        }
        var addr4 = in_addr()
        if inet_pton(AF_INET, normalized, &addr4) == 1 {
            return (UInt32(bigEndian: addr4.s_addr) >> 24) == 127
        }
        return false
    }

    private func isLoopbackPortAlive(_ port: Int) -> Bool {
        guard (1...65535).contains(port) else { return false }
        return isLoopbackPortAliveIPv4(port) || isLoopbackPortAliveIPv6(port)
    }

    private func isLoopbackPortAliveIPv4(_ port: Int) -> Bool {
        let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return false }
        defer { Darwin.close(fd) }

        let flags = Darwin.fcntl(fd, F_GETFL, 0)
        guard flags >= 0, Darwin.fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0 else {
            return false
        }

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = UInt16(port).bigEndian
        guard inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr) == 1 else {
            return false
        }

        let rc = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.connect(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        return finishNonBlockingConnectCheck(fd: fd, connectResult: rc)
    }

    private func isLoopbackPortAliveIPv6(_ port: Int) -> Bool {
        let fd = Darwin.socket(AF_INET6, SOCK_STREAM, 0)
        guard fd >= 0 else { return false }
        defer { Darwin.close(fd) }

        let flags = Darwin.fcntl(fd, F_GETFL, 0)
        guard flags >= 0, Darwin.fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0 else {
            return false
        }

        var addr = sockaddr_in6()
        addr.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
        addr.sin6_family = sa_family_t(AF_INET6)
        addr.sin6_port = UInt16(port).bigEndian
        guard inet_pton(AF_INET6, "::1", &addr.sin6_addr) == 1 else {
            return false
        }

        let rc = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.connect(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_in6>.size))
            }
        }
        return finishNonBlockingConnectCheck(fd: fd, connectResult: rc)
    }

    private func finishNonBlockingConnectCheck(fd: Int32, connectResult: Int32) -> Bool {
        if connectResult == 0 { return true }
        guard errno == EINPROGRESS else { return false }

        var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
        let pollRC = Darwin.poll(&pfd, 1, 150)
        guard pollRC > 0,
              (pfd.revents & Int16(POLLOUT)) != 0,
              (pfd.revents & Int16(POLLERR | POLLNVAL)) == 0 else {
            return false
        }

        var soError: Int32 = 0
        var len = socklen_t(MemoryLayout<Int32>.size)
        guard Darwin.getsockopt(fd, SOL_SOCKET, SO_ERROR, &soError, &len) == 0 else {
            return false
        }
        return soError == 0
    }

    private func isDeadLoopbackEndpoint(_ settings: Settings, scheme: String, cache: inout [Int: Bool]) -> Bool {
        guard settings[scheme + "Enable"] as? Int == 1,
              let host = settings[scheme + "Proxy"] as? String,
              isLoopbackHost(host) else {
            return false
        }
        guard let port = settings[scheme + "Port"] as? Int, (1...65535).contains(port) else {
            return true
        }
        if let alive = cache[port] {
            return !alive
        }
        let alive = isLoopbackPortAlive(port)
        cache[port] = alive
        return !alive
    }

    private func sanitizedOriginal(_ settings: Settings) -> Settings {
        var result = settings
        var probedPorts = [Int: Bool]()
        for scheme in Self.endpointSchemes where isDeadLoopbackEndpoint(result, scheme: scheme, cache: &probedPorts) {
            for key in endpointKeys(scheme) { result.removeValue(forKey: key) }
            result[scheme + "Enable"] = 0
        }
        return result
    }

    private func proxySettings(_ current: Settings, socks: Int, http: Int) -> Settings {
        var result = current
        for (scheme, port) in [("HTTP", http), ("HTTPS", http), ("SOCKS", socks)] {
            // Credentials belong to the previous endpoint, never to our loopback listener.
            for key in endpointKeys(scheme) { result.removeValue(forKey: key) }
            result[scheme + "Enable"] = 1
            result[scheme + "Proxy"] = "127.0.0.1"
            result[scheme + "Port"] = port
        }
        for key in ["ProxyAutoConfigEnable", "ProxyAutoDiscoveryEnable"] where current[key] != nil {
            result[key] = 0
        }
        result[kSCPropNetProxiesExceptionsList as String] = Self.defaultBypassDomains
        result[kSCPropNetProxiesExcludeSimpleHostnames as String] = Self.defaultExcludeSimpleHostnames
        result.removeValue(forKey: kSCResvInactive as String)
        return result
    }

    private func restored(_ current: Settings, original: Settings?, written: Settings) -> Settings? {
        var result = current
        var probedPorts = [Int: Bool]()
        for scheme in Self.endpointSchemes {
            let group = endpointKeys(scheme)
            guard matches(group, current, written) else { continue }
            if let original, isDeadLoopbackEndpoint(original, scheme: scheme, cache: &probedPorts) {
                // Never restore a dead loopback proxy (e.g., exited Clash 7890); force it off.
                for key in group { result.removeValue(forKey: key) }
                result[scheme + "Enable"] = 0
            } else {
                for key in group where !sameValue(original?[key], written[key]) {
                    result[key] = original?[key]
                }
            }
        }
        for group in nonEndpointManagedGroups where matches(group, current, written) {
            // Do not disable the whole entity over another client's edits.
            if group == [kSCResvInactive as String], !equal(current, written) { continue }
            for key in group where !sameValue(original?[key], written[key]) {
                result[key] = original?[key]
            }
        }
        return original == nil && result.isEmpty ? nil : result
    }

    private func matches(_ keys: [String], _ lhs: Settings, _ rhs: Settings) -> Bool {
        keys.allSatisfy { sameValue(lhs[$0], rhs[$0]) }
    }

    private func sameValue(_ lhs: Any?, _ rhs: Any?) -> Bool {
        guard let lhs, let rhs else { return lhs == nil && rhs == nil }
        let a = lhs as AnyObject, b = rhs as AnyObject
        return CFGetTypeID(a) == CFGetTypeID(b) && CFEqual(a, b)
    }

    private func equal(_ lhs: Settings?, _ rhs: Settings?) -> Bool {
        guard let lhs, let rhs else { return lhs == nil && rhs == nil }
        return lhs.count == rhs.count && lhs.keys.allSatisfy { sameValue(lhs[$0], rhs[$0]) }
    }

    private func readReceipt(_ prefs: SCPreferences) throws -> Receipt? {
        guard let raw = SCPreferencesGetValue(prefs, receiptKey) else {
            guard let keys = SCPreferencesCopyKeyList(prefs) as? [String],
                  !keys.contains(receiptKey as String) else { throw scError("读取系统代理恢复记录") }
            return nil
        }
        guard let records = raw as? Receipt, records.allSatisfy({ id, entry in
            validServiceID(id) && entry["written"] != nil &&
                entry.keys.allSatisfy { $0 == "written" || $0 == "original" }
        }) else { throw ProxyError("系统代理恢复记录损坏，请检查系统网络设置。") }
        return records
    }

    private func stageReceipt(_ receipt: Receipt, in prefs: SCPreferences) throws {
        guard SCPreferencesSetValue(prefs, receiptKey, receipt as CFDictionary) else {
            throw scError("保存系统代理恢复记录")
        }
    }

    private func stage(_ settings: Settings?, at path: CFString, in prefs: SCPreferences) throws {
        if let settings {
            guard SCPreferencesPathSetValue(prefs, path, settings as CFDictionary) else {
                throw scError("写入网络服务代理")
            }
        } else if !SCPreferencesPathRemoveValue(prefs, path), SCError() != kSCStatusNoKey {
            throw scError("移除网络服务代理")
        }
    }

    private func commitAndApply(_ prefs: SCPreferences) throws {
        guard SCPreferencesCommitChanges(prefs) else { throw scError("提交网络设置") }
        guard SCPreferencesApplyChanges(prefs) else { throw scError("应用网络设置") }
    }

    private func clearReceipt(_ prefs: SCPreferences) throws {
        guard SCPreferencesRemoveValue(prefs, receiptKey), SCPreferencesCommitChanges(prefs) else {
            throw scError("清理系统代理恢复记录")
        }
    }

    private func scError(_ action: String) -> ProxyError {
        let status = SCError()
        return ProxyError("\(action)失败（\(status)，\(String(cString: SCErrorString(status)))）。")
    }

    private struct ProxyError: LocalizedError {
        let message: String
        init(_ message: String) { self.message = message }
        var errorDescription: String? { message }
    }
}

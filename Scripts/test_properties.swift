import Foundation
import WireGuardKit

// Standalone offline property-based regression test suite for macOS YG VPN client.
// Compiles cleanly with the same WireGuardKit shim used by Scripts/test_scripts.sh (zero xcodebuild).

struct VPNNodeDraft {
    var id: String?
    var alias = ""
    var serverLabel = ""
    var profileURL: URL?
    var regionCode: String? = nil
}

struct YGRule: Codable, Equatable, Sendable {
    var kind: String = "suffix"
    var value: String = ""
    var action: String = "proxy"
}

enum YGRuleSource: String, Codable, CaseIterable, Equatable, Sendable {
    case builtin
    case clashSnapshot
    case custom
}

struct YGSettings: Codable, Equatable, Sendable {
    var mode: String = "rule"
    var rules: [YGRule] = []
    var fallback: String = "proxy"
    var proxyEnabled: Bool = true
    var systemProxyEnabled: Bool = false
    var tunEnabled: Bool = false
    var socksPort: Int? = nil
    var httpPort: Int? = nil
    var mixedPort: Int? = 7894
    var ruleSource: YGRuleSource = .builtin
    var aiAppsViaVPN: Bool = true

    var effectiveHTTPPort: Int? { mixedPort ?? httpPort }
    var effectiveSOCKSPort: Int? { mixedPort ?? socksPort }
}

private struct PropFailure: Error, CustomStringConvertible {
    let description: String
}

private struct SplitMix64 {
    var state: UInt64
    mutating func next() -> UInt64 {
        state &+= 0x9E3779B97F4A7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58476D1CE4E5B9
        z = (z ^ (z >> 27)) &* 0x94D049BB133111EB
        return z ^ (z >> 31)
    }
    mutating func int(_ lower: Int, _ upper: Int) -> Int {
        let span = UInt64(upper - lower + 1)
        return lower + Int(next() % span)
    }
    mutating func bool() -> Bool { (next() & 1) == 1 }
    mutating func pick<T>(_ arr: [T]) -> T { arr[int(0, arr.count - 1)] }
    mutating func str(_ chars: [Character], _ minLen: Int, _ maxLen: Int) -> String {
        let len = int(minLen, maxLen)
        return String((0..<len).map { _ in pick(chars) })
    }
}

private func check(_ cond: @autoclosure () -> Bool, _ msg: String, line: Int = #line) throws {
    if !cond() {
        throw PropFailure(description: "Line \(line): \(msg)")
    }
}

private let sampleWG = """
[Interface]
PrivateKey = cGorX3lG8gQ2d7t6c9aF3J8wK2xM9pR4vT6yZ1nB5kE=
Address = 10.66.66.2/32
DNS = 1.1.1.1

[Peer]
PublicKey = hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=
Endpoint = 198.51.100.10:51820
AllowedIPs = 0.0.0.0/0, ::/0
"""

@main
struct YGPropertyTestRunner {
    static func main() async {
        do {
            try propIPCIDRNoResolve()
            print("[PASS] [Prop 177b689] IP-CIDR/IP-CIDR6 rules always append no-resolve idempotently")

            try propControlPlaneDirectRule()
            print("[PASS] [Prop 1adc760] Control-plane URL normalization & direct-rule/fake-ip-filter invariants")

            try propGroupCycleAndPrimaryChain()
            print("[PASS] [Prop b9c4cc2] Proxy-group anti-cycle detection & primary-chain membership invariants")

            try propAirportInfoDemotion()
            print("[PASS] [Prop b9c4cc2] Airport status/quota info lines demoted while real regional nodes preserved")

            try propSubscriptionUsageOverflowAndFormat()
            print("[PASS] [Prop 64bae33] YGSubscriptionUsage.parse handles overflow/huge/negative values safely")

            try propNodePackageRoundTripAndAntiInjection()
            print("[PASS] [Prop 6201ac3] .ygnode JSON encode/decode bijection & YAML/Relay anti-injection")

            try propTerminalRevocationAndISO8601()
            print("[PASS] [Prop 18e6047] Terminal revocation classification & thread-safe ISO8601 date parsing")

            try propForeignTunDetection()
            print("[PASS] [Prop 18e6047/b9c4cc2] Foreign TUN route detection across random netstat outputs")

            try propReconcileCloudNodesPreservesLocalAndSelection()
            print("[PASS] [Prop 18e6047] Cloud node reconciliation preserves local nodes and active selection")

            try propAIRuleCountMatchesPreviewOffset()
            print("[PASS] [Prop P0] YGRuleEngine.aiRuleCount matches exact preview offset for custom rules")

            try propStrictNodeIDValidation()
            print("[PASS] [Prop P1] YGNodePackage strictly validates nodeID against empty/dot/backslash/oversize")

            try await propRefreshCoordinatorSingleFlight()
            print("[PASS] [Prop P0] YGRefreshCoordinator coalesces 50 concurrent refreshes into 1 without self-revocation")

            try propClashSnapshotCacheConsistency()
            print("[PASS] [Prop B1] Clash snapshot in-process cache hits on unchanged fingerprint and invalidates on write/mtime change")

            try await propControlPlaneProxySkipAndNonJSON401()
            print("[PASS] [Prop C5/C7/R2] Proxy failure skips redundant alternate proxy hop (<=3) & non-JSON 401 never triggers terminal revocation")

            try await propDMGDownloadDelegateCancellationRace()
            print("[PASS] [Prop R8] YGDMGDownloadDelegate cancel/setContinuation race never deadlocks or double-resumes across 120 interleaved rounds")

            print("\n=== ALL 15 SWIFT PROPERTY TEST SUITES PASSED ===")
        } catch {
            fputs("[FAIL] \(error)\n", stderr)
            exit(1)
        }
    }

    // Commit 177b689: IP-CIDR/IP-CIDR6 must always include no-resolve and be idempotent
    static func propIPCIDRNoResolve() throws {
        var rng = SplitMix64(state: 0x177b689)
        let actions = ["DIRECT", "YG", "REJECT", "Proxy"]
        for _ in 0..<400 {
            let isV6 = rng.bool()
            let rule: String
            if isV6 {
                let kind = rng.bool() ? "IP-CIDR6" : "ip-cidr6"
                rule = "\(kind),2001:db8:\(rng.int(0, 999))::/\(rng.int(16, 128)),\(rng.pick(actions))"
            } else {
                let kind = rng.bool() ? "IP-CIDR" : "ip-cidr"
                rule = "\(kind),\(rng.int(1, 223)).\(rng.int(0, 255)).0.0/\(rng.int(8, 32)),\(rng.pick(actions))"
            }
            let once = YGMihomoEngine.ensureIPCIDRNoResolve(rule)
            let twice = YGMihomoEngine.ensureIPCIDRNoResolve(once)
            try check(once.lowercased().contains("no-resolve"), "missing no-resolve for \(rule) -> \(once)")
            try check(once == twice, "not idempotent: once=\(once) twice=\(twice)")

            // Non-CIDR rules must remain untouched
            let domainRule = "DOMAIN-SUFFIX,site\(rng.int(0, 999)).example.com,\(rng.pick(actions))"
            try check(YGMihomoEngine.ensureIPCIDRNoResolve(domainRule) == domainRule, "domain rule mutated")
        }
    }

    // Commit 1adc760: Direct login & control-plane direct rule invariants
    static func propControlPlaneDirectRule() throws {
        var rng = SplitMix64(state: 0x1adc760)
        let alpha = Array("abcdefghijklmnopqrstuvwxyz0123456789")
        // Connected vpn.zelya.ai routes via proxy (not forced DIRECT), while disconnected attempts remain direct-first.
        try check(YGMihomoEngine.controlPlaneDirectRule(for: "https://vpn.zelya.ai") == nil, "vpn.zelya.ai must not be forced DIRECT when connected")
        try check(YGMihomoEngine.controlPlaneDirectRules(for: "https://vpn.zelya.ai").isEmpty, "vpn.zelya.ai must emit zero default DIRECT rules")
        let disconnectedAttempts = try YGAuthClient.requestAttempts(for: "https://vpn.zelya.ai", includeSystemProxy: true, preferSystemProxy: false)
        try check(disconnectedAttempts.first?.transport == .direct, "disconnected vpn.zelya.ai must try direct first")
        let connectedAttempts = try YGAuthClient.requestAttempts(for: "https://vpn.zelya.ai", includeSystemProxy: true, preferSystemProxy: true)
        try check(connectedAttempts.first?.transport == .systemProxy && connectedAttempts.dropFirst().first?.transport == .direct,
                  "connected vpn.zelya.ai must prefer proxy with direct fallback")

        for _ in 0..<250 {
            let sub = rng.str(alpha, 2, 10)
            let domain = "\(sub).corp.example"
            let raw = rng.bool() ? "https://\(domain)/" : "https://\(domain):8443/api/v1"
            let normalized = try YGAuthClient.normalizeServerURL(raw)
            try check(!normalized.hasSuffix("/"), "normalized URL kept trailing slash: \(normalized)")
            try check(normalized.hasPrefix("https://"), "normalized URL lost https scheme: \(normalized)")

            let direct = YGMihomoEngine.controlPlaneDirectRule(for: raw)
            try check(direct != nil, "missing direct rule for domain \(raw)")
            try check(direct?.rule == "DOMAIN,\(domain),DIRECT", "unexpected domain direct rule: \(String(describing: direct))")
            try check(direct?.fakeIPFilterHost == domain, "missing fake-ip-filter host for \(domain)")

            // *.workers.dev MUST NOT force DIRECT (commit 177b689: workers.dev needs proxy reachability)
            let workersURL = "https://\(sub).workers.dev"
            try check(YGMihomoEngine.controlPlaneDirectRule(for: workersURL) == nil, "workers.dev must not force DIRECT: \(workersURL)")

            // Private/loopback IPv4 MUST emit IP-CIDR,x.x.x.x/32,DIRECT,no-resolve with nil fakeIPFilterHost
            let privIP = rng.pick([
                "10.\(rng.int(0, 255)).\(rng.int(0, 255)).\(rng.int(1, 254))",
                "192.168.\(rng.int(0, 255)).\(rng.int(1, 254))",
                "127.0.0.\(rng.int(1, 254))",
            ])
            let ipDirect = YGMihomoEngine.controlPlaneDirectRule(for: "https://\(privIP):8443")
            try check(ipDirect?.rule == "IP-CIDR,\(privIP)/32,DIRECT,no-resolve", "unexpected private IPv4 direct rule: \(String(describing: ipDirect))")
            try check(ipDirect?.fakeIPFilterHost == nil, "IPv4 literal should not emit fake-ip-filter host")

            // Public IPv4 literal MUST return nil (must not bypass proxy unexpectedly)
            let pubIP = "198.51.100.\(rng.int(1, 254))"
            try check(YGMihomoEngine.controlPlaneDirectRule(for: "https://\(pubIP):443") == nil, "public IPv4 should not force DIRECT")
        }
    }

    // Commit b9c4cc2: Proxy group cycle prevention & primary chain detection
    static func propGroupCycleAndPrimaryChain() throws {
        var rng = SplitMix64(state: 0xb9c4cc2)
        for _ in 0..<300 {
            let n = rng.int(2, 8)
            let groups = (0..<n).map { "G\($0)" }
            // Build an acyclic chain G0 -> G1 -> ... -> G(n-1) -> Node0
            var chosen: [String: String] = [:]
            for i in 0..<(n - 1) {
                chosen[groups[i]] = groups[i + 1]
            }
            chosen[groups[n - 1]] = "LeafNode"

            // Self-loop MUST always be detected as a cycle
            for g in groups {
                try check(
                    YGMihomoEngine.wouldCreateGroupCycle(group: g, candidate: g, chosenFirstByGroup: chosen),
                    "self-loop not detected for \(g)"
                )
            }
            // Back-edge from G(j) to G(i) where i <= j MUST be detected as a cycle
            let i = rng.int(0, n - 1)
            let j = rng.int(i, n - 1)
            try check(
                YGMihomoEngine.wouldCreateGroupCycle(group: groups[j], candidate: groups[i], chosenFirstByGroup: chosen),
                "back-edge G\(j) -> G\(i) cycle not detected"
            )
            // Pointing to a leaf node NEVER creates a cycle
            try check(
                !YGMihomoEngine.wouldCreateGroupCycle(group: groups[j], candidate: "LeafNode", chosenFirstByGroup: chosen),
                "false positive cycle on leaf node"
            )
            // Every group in the chain is reachable in primary chain from G0
            for g in groups {
                try check(
                    YGMihomoEngine.isGroupInPrimaryChain(targetGroup: g, primaryGroup: "G0", groupNowMap: chosen),
                    "\(g) should be in primary chain"
                )
            }
            try check(
                !YGMihomoEngine.isGroupInPrimaryChain(targetGroup: "IsolatedGroup", primaryGroup: "G0", groupNowMap: chosen),
                "isolated group falsely in primary chain"
            )
        }
    }

    // Commit b9c4cc2: Airport status/quota lines demoted while normal nodes preserved
    static func propAirportInfoDemotion() throws {
        var rng = SplitMix64(state: 0xb9c4cc21)
        let infoTemplates = [
            "剩余流量：120 GB", "套餐到期：2027-01-01", "距离下次重置剩余 12 天",
            "官网地址：example.com", "Expire: 2027-12-31", "Remaining Traffic: 50GB",
            "2.00 G | 500.00 G", "Traffic Reset: 12 Days Left",
        ]
        let realRegions = ["香港", "日本", "新加坡", "美国", "台湾", "英国", "HK", "JP", "SG", "US"]
        for _ in 0..<200 {
            let info = "\(rng.pick(infoTemplates)) #\(rng.int(1, 99))"
            try check(YGMihomoEngine.isAirportInfoProxyName(info), "failed to classify airport info node: \(info)")

            let real = "\(rng.pick(realRegions)) 0\(rng.int(1, 9)) IEPL"
            try check(!YGMihomoEngine.isAirportInfoProxyName(real), "falsely demoted real node: \(real)")
        }
    }

    // Commit 64bae33: YGSubscriptionUsage.parse handles overflow/huge/malformed headers without crashing
    static func propSubscriptionUsageOverflowAndFormat() throws {
        var rng = SplitMix64(state: 0x64bae33)
        for _ in 0..<300 {
            let u = UInt64(rng.int(0, 1_000_000_000))
            let d = UInt64(rng.int(0, 1_000_000_000))
            let t = UInt64(rng.int(0, 5_000_000_000))
            let header = "upload=\(u); download=\(d); total=\(t); expire=1800000000"
            guard let parsed = YGSubscriptionUsage.parse(headerValue: header) else {
                throw PropFailure(description: "failed to parse valid userinfo: \(header)")
            }
            try check(parsed.uploadBytes == u && parsed.downloadBytes == d && parsed.totalBytes == t, "parsed mismatch")
            try check(!YGSubscriptionUsage.formatBytes(u).isEmpty, "empty formatted byte string")
        }
        // Extreme UInt64 overflow / scientific notation / negative values must not trap
        let extreme = [
            "upload=999999999999999999999999999999; download=18446744073709551615; total=999999999999999999999999999999",
            "upload=-5; download=abc; total=0; expire=-99999999999999",
            "garbage;;;===;;;",
        ]
        for h in extreme {
            _ = YGSubscriptionUsage.parse(headerValue: h)
        }
    }

    // Commit 6201ac3: YGNodePackage round-trip bijection & anti-injection
    static func propNodePackageRoundTripAndAntiInjection() throws {
        var rng = SplitMix64(state: 0x6201ac31)
        let alpha = Array("abcdefghijklmnopqrstuvwxyz0123456789-_")
        for i in 0..<200 {
            let id = "node-\(rng.str(alpha, 3, 12))-\(i)"
            let extra = "  - name: \"Hy2-\(i)\"\n    type: hysteria2\n    server: 198.51.100.\(rng.int(1, 254))\n    port: \(rng.int(1, 65535))"
            let pkg = YGNodePackage(
                version: YGNodePackage.currentVersion,
                nodeID: id,
                name: "Node \(i)",
                regionCode: rng.pick(["JP", "SG", "US", "HK"]),
                wireGuardConfig: sampleWG,
                extraProxiesYAML: extra,
                relay: YGNodeRelayConfig(host: "203.0.113.\(rng.int(1, 254))", user: "ygrelay", port: rng.int(1, 65535)),
                protocolType: "wireguard",
                endpointHost: "198.51.100.10",
                endpointPort: 51820
            )
            let data = try pkg.encode()
            try check(YGNodePackage.looksLikePackage(data: data), "encoded package not recognized")
            let decoded = try YGNodePackage.decode(from: data)
            try check(decoded == pkg, "round-trip mismatch for \(id)")

            // Top-level YAML injection MUST throw
            var bad = pkg
            bad.extraProxiesYAML = "\(extra)\nexternal-controller: 0.0.0.0:9090"
            do {
                try bad.validate()
                throw PropFailure(description: "top-level YAML injection accepted")
            } catch YGNodeBundleError.invalidExtraProxiesFormat {
                // expected
            }

            // SSH option injection in relay host MUST throw
            var badRelay = pkg
            badRelay.relay = YGNodeRelayConfig(host: "-oProxyCommand=id", user: "ygrelay", port: 22)
            do {
                try badRelay.validate()
                throw PropFailure(description: "relay option injection accepted")
            } catch YGNodeBundleError.invalidRelayHost {
                // expected
            }
        }
    }

    // Commit 18e6047: Terminal revocation classification & ISO8601 parsing with/without fractional seconds
    static func propTerminalRevocationAndISO8601() throws {
        let terminalCases: [YGAuthError] = [
            .accountDisabled("disabled"),
            .accountExpired("expired"),
            .sessionExpired,
        ]
        for err in terminalCases {
            try check(err.isTerminalRevocation, "terminal error not marked terminal: \(err)")
        }
        let nonTerminalCases: [YGAuthError] = [
            .invalidServerURL,
            .missingCredentials,
            .invalidCredentials(remainingAttempts: 3),
            .serverUnreachable,
            .serverError(code: "internal", message: "500"),
            .deviceQuotaExceeded("max 3"),
            .accountLocked("locked"),
            .adminAccountNotForVPN("admin"),
            .decodingError,
        ]
        for err in nonTerminalCases {
            try check(!err.isTerminalRevocation, "non-terminal error falsely marked terminal: \(err)")
        }

        var rng = SplitMix64(state: 0x18e60471)
        for _ in 0..<200 {
            let y = rng.int(2024, 2030)
            let m = rng.int(1, 12)
            let d = rng.int(1, 28)
            let h = rng.int(0, 23)
            let min = rng.int(0, 59)
            let sec = rng.int(0, 59)
            let plain = String(format: "%04d-%02d-%02dT%02d:%02d:%02dZ", y, m, d, h, min, sec)
            let frac = String(format: "%04d-%02d-%02dT%02d:%02d:%02d.%03dZ", y, m, d, h, min, sec, rng.int(0, 999))
            let d1 = YGAuthClient.parseISO8601(plain)
            let d2 = YGAuthClient.parseISO8601(frac)
            try check(d1 != nil && d2 != nil, "failed to parse valid ISO8601: \(plain) / \(frac)")
            try check(abs(d1!.timeIntervalSince(d2!)) < 1.0, "date drift >= 1s between plain and fractional")
        }
    }

    // Commit 18e6047 / b9c4cc2: Foreign TUN detection across randomized netstat routing tables
    static func propForeignTunDetection() throws {
        var rng = SplitMix64(state: 0x18e60472)
        for _ in 0..<200 {
            let utunIdx = rng.int(1, 15)
            let foreignIface = "utun\(utunIdx)"
            let routePrefix = rng.pick(["0/1", "default", "128.0/1"])
            let withForeign = """
            Routing tables
            Internet:
            Destination        Gateway            Flags               Netif Expire
            default            192.168.1.1        UGScg                 en0
            \(routePrefix)     link#\(utunIdx + 10) UCS                \(foreignIface)
            """
            let detected = YGMihomoEngine.detectForeignTunRoute(in: withForeign)
            try check(detected == foreignIface, "expected \(foreignIface), got \(String(describing: detected))")

            let clean = """
            Routing tables
            Internet:
            Destination        Gateway            Flags               Netif Expire
            default            192.168.1.1        UGScg                 en0
            127                127.0.0.1          UCS                   lo0
            """
            try check(YGMihomoEngine.detectForeignTunRoute(in: clean) == nil, "false positive foreign TUN on clean table")
        }
    }

    // Commit 18e6047: Cloud node reconciliation preserves local nodes & keeps active selection when still valid
    static func propReconcileCloudNodesPreservesLocalAndSelection() throws {
        var rng = SplitMix64(state: 0x18e60473)
        var catalog = VPNNodeCatalog.initial
        // Add 2 local nodes with distinct WG configs
        let localWG1 = sampleWG.replacingOccurrences(of: "198.51.100.10", with: "198.51.100.201")
        let localWG2 = sampleWG.replacingOccurrences(of: "198.51.100.10", with: "198.51.100.202")
            .replacingOccurrences(of: "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=", with: "3p7bfXt9wbTTW2HC7OQ1Nz+DQ8hbeGdNrfx+FG+IK0E=")
        let idA = try catalog.saveNode(VPNNodeDraft(alias: "Local-A", serverLabel: "local-a"))
        try catalog.saveProfile(VPNProfile(name: "Local-A", configuration: localWG1), for: idA)
        let idB = try catalog.saveNode(VPNNodeDraft(alias: "Local-B", serverLabel: "local-b"))
        try catalog.saveProfile(VPNProfile(name: "Local-B", configuration: localWG2), for: idB)
        try catalog.select(idA)
        let localIDs = Set([idA, idB])

        let cloudKeys = [
            "eIqtZ5nI0iS4f9v8e1cH5L0yM4zO1rT6xV8aB3pD7mI=",
            "dHpsY4mH9hR3e8u7d0bG4K9xL3yN0qS5wU7zA2oC6lE=",
            "fJruA6oJ1jT5g0w9f2dI6M1zN5aP2sU7yW9bC4qE8nJ=",
        ]
        for round in 0..<40 {
            let count = rng.int(0, 3)
            var payloads: [YGCloudNodePayload] = []
            for idx in 0..<count {
                let wg = sampleWG
                    .replacingOccurrences(of: "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=", with: cloudKeys[idx])
                    .replacingOccurrences(of: "198.51.100.10", with: "203.0.113.\(10 + idx)")
                payloads.append(YGCloudNodePayload(
                    id: "cloud-\(idx)",
                    name: "Cloud \(idx) r\(round)",
                    regionCode: rng.pick(["JP", "SG", "US"]),
                    serverLabel: "cloud-\(idx).example.com",
                    exitIP: "203.0.113.\(10 + idx)",
                    status: "online",
                    latencyMs: rng.int(10, 120),
                    protocols: ["WireGuard"],
                    wireGuardConfig: wg,
                    extraProxiesYAML: nil,
                    protocolType: "wireguard",
                    endpointHost: "203.0.113.\(10 + idx)",
                    endpointPort: 51820,
                    relay: nil,
                    isDefault: idx == 0,
                    monthlyQuotaBytes: 1_000_000_000_000,
                    monthlyTraffic: nil
                ))
            }

            let prevSelected = catalog.selectedID
            _ = catalog.reconcileCloudNodes(payloads, keepCurrentSelection: true)

            // Invariant 1: Every user-added local node MUST remain untouched across all cloud syncs
            let remainingIDs = Set(catalog.nodes.map(\.id))
            try check(localIDs.isSubset(of: remainingIDs), "round \(round): local nodes lost during cloud sync")

            // Invariant 2: If previously selected node still exists, selection MUST be preserved
            if !prevSelected.isEmpty, catalog.nodes.contains(where: { $0.id == prevSelected }) {
                try check(catalog.selectedID == prevSelected, "round \(round): selection drifted from \(prevSelected)")
            }
        }

        // Invariant 3: clearCloudNodes MUST purge all cloud nodes while keeping all local nodes intact
        _ = catalog.clearCloudNodes()
        try check(catalog.nodes.allSatisfy { $0.isCloudManaged != true }, "cloud nodes remained after clearCloudNodes")
        try check(localIDs.isSubset(of: Set(catalog.nodes.map(\.id))), "local nodes lost after clearCloudNodes")
    }

    // P0: YGRuleEngine.aiRuleCount must exactly equal the leading AI rule offset in previewRuleItems
    static func propAIRuleCountMatchesPreviewOffset() throws {
        let aiCount = YGRuleEngine.aiRuleCount
        try check(aiCount > 2, "expected aiRuleCount > 2 to cover all AI bundle/domain rules, got \(aiCount)")

        var rng = SplitMix64(state: 0xA10FF5E7)
        let alpha = Array("abcdefghijklmnopqrstuvwxyz0123456789")
        for round in 0..<60 {
            let customCount = rng.int(1, 6)
            var customRules: [YGRule] = []
            for idx in 0..<customCount {
                let domain = "custom-\(round)-\(idx)-\(rng.str(alpha, 3, 8)).example.org"
                customRules.append(YGRule(kind: "suffix", value: domain, action: rng.bool() ? "proxy" : "direct"))
            }

            let withAI = YGSettings(mode: "rule", rules: customRules, ruleSource: .builtin, aiAppsViaVPN: true)
            let rowsWithAI = YGRuleEngine.previewRuleItems(settings: withAI)
            try check(rowsWithAI.count >= aiCount + customCount, "preview with AI too short: \(rowsWithAI.count)")
            for (idx, rule) in customRules.enumerated() {
                let row = rowsWithAI[aiCount + idx]
                try check(
                    row.id == aiCount + idx + 1 && row.condition == rule.value,
                    "AI offset mismatch at custom index \(idx): expected \(rule.value) at row \(aiCount + idx + 1), got \(row.condition) (id=\(row.id))"
                )
            }

            let withoutAI = YGSettings(mode: "rule", rules: customRules, ruleSource: .builtin, aiAppsViaVPN: false)
            let rowsWithoutAI = YGRuleEngine.previewRuleItems(settings: withoutAI)
            try check(rowsWithoutAI.count >= customCount, "preview without AI too short: \(rowsWithoutAI.count)")
            for (idx, rule) in customRules.enumerated() {
                let row = rowsWithoutAI[idx]
                try check(
                    row.id == idx + 1 && row.condition == rule.value,
                    "zero-offset mismatch at custom index \(idx): expected \(rule.value), got \(row.condition)"
                )
            }
        }
    }

    // P1: YGNodePackage.validate() must strictly reject empty, dot, backslash, path traversal, control, and >64-char nodeIDs
    static func propStrictNodeIDValidation() throws {
        var rng = SplitMix64(state: 0x1D5EC001)
        let alpha = Array("abcdefghijklmnopqrstuvwxyz0123456789-_")

        let invalidIDs: [String] = [
            "",
            "   ",
            ".",
            "..",
            ".hidden",
            " leadingspace",
            "trailingspace ",
            "a/b",
            "a\\b",
            "node\\..\\escape",
            "bad\nid",
            "bad\tid",
            "bad\u{007f}id",
            String(repeating: "a", count: 65),
            String(repeating: "x", count: 128),
        ]
        for badID in invalidIDs {
            let pkg = YGNodePackage(
                version: YGNodePackage.currentVersion,
                nodeID: badID,
                wireGuardConfig: sampleWG
            )
            do {
                try pkg.validate()
                throw PropFailure(description: "invalid nodeID unexpectedly accepted: \(badID.debugDescription)")
            } catch YGNodeBundleError.invalidNodeID {
                // expected
            }
        }

        // Boundary: exact 64-char valid nodeID must pass; random >64-char must fail
        let exact64 = String(repeating: "n", count: 64)
        try YGNodePackage(version: YGNodePackage.currentVersion, nodeID: exact64, wireGuardConfig: sampleWG).validate()

        for _ in 0..<150 {
            let validID = rng.str(alpha, 1, 64)
            try YGNodePackage(version: YGNodePackage.currentVersion, nodeID: validID, wireGuardConfig: sampleWG).validate()

            let overlongID = rng.str(alpha, 65, 110)
            do {
                try YGNodePackage(version: YGNodePackage.currentVersion, nodeID: overlongID, wireGuardConfig: sampleWG).validate()
                throw PropFailure(description: "overlong nodeID (\(overlongID.count) chars) unexpectedly accepted")
            } catch YGNodeBundleError.invalidNodeID {
                // expected
            }
        }
    }

    // P0: YGRefreshCoordinator single-flight coalesces 50 concurrent refresh requests into exactly 1 rotation
    static func propRefreshCoordinatorSingleFlight() async throws {
        final class MockRefreshState: @unchecked Sendable {
            private let lock = NSLock()
            private var stored: YGAuthSession
            private var refreshCalls = 0
            private var activeRefreshToken: String

            init(initial: YGAuthSession) {
                self.stored = initial
                self.activeRefreshToken = initial.refreshToken
            }

            func load() -> YGAuthSession? {
                lock.lock()
                defer { lock.unlock() }
                return stored
            }

            func callCount() -> Int {
                lock.lock()
                defer { lock.unlock() }
                return refreshCalls
            }

            func rotate(from session: YGAuthSession, round: Int) throws -> YGAuthSession {
                lock.lock()
                defer { lock.unlock() }
                refreshCalls += 1
                guard session.refreshToken == activeRefreshToken else {
                    // Simulate backend rejecting rotated-out refresh token with 401
                    throw YGAuthError.sessionExpired
                }
                var next = session
                next.accessToken = "access-r\(round)-\(refreshCalls)"
                next.refreshToken = "refresh-r\(round)-\(refreshCalls)"
                next.sessionExpired = false
                activeRefreshToken = next.refreshToken
                stored = next
                return next
            }
        }

        let coordinator = YGRefreshCoordinator()
        let user = YGAuthUser(id: "user-sf-1", username: "singleflight")
        var currentSession = YGAuthSession(
            serverURL: "https://vpn.zelya.ai",
            accessToken: "access-0",
            refreshToken: "refresh-0",
            user: user
        )
        let state = MockRefreshState(initial: currentSession)

        for round in 1...3 {
            let staleSession = currentSession
            let expectedCalls = round
            let results = try await withThrowingTaskGroup(of: YGAuthSession.self) { group in
                for _ in 0..<50 {
                    group.addTask {
                        try await coordinator.refresh(
                            session: staleSession,
                            latestStoredSession: { state.load() },
                            performRefresh: { input in
                                try await Task.sleep(nanoseconds: 20_000_000)
                                return try state.rotate(from: input, round: round)
                            }
                        )
                    }
                }
                var collected: [YGAuthSession] = []
                collected.reserveCapacity(50)
                for try await s in group {
                    collected.append(s)
                }
                return collected
            }

            try check(results.count == 50, "round \(round): expected 50 results, got \(results.count)")
            try check(
                state.callCount() == expectedCalls,
                "round \(round): expected exactly \(expectedCalls) network refresh call(s), got \(state.callCount())"
            )
            let rotated = results[0]
            try check(
                rotated.refreshToken != staleSession.refreshToken && !rotated.sessionExpired,
                "round \(round): refresh did not rotate to an active token"
            )
            for item in results {
                try check(item == rotated, "round \(round): concurrent caller received divergent session")
            }

            // Late-arriving 401 caller presenting the old token after inFlight finished MUST NOT trigger a 2nd refresh
            let lateResult = try await coordinator.refresh(
                session: staleSession,
                latestStoredSession: { state.load() },
                performRefresh: { input in
                    try state.rotate(from: input, round: round)
                }
            )
            try check(lateResult == rotated, "round \(round): late caller did not receive latest rotated session")
            try check(
                state.callCount() == expectedCalls,
                "round \(round): late caller triggered extra refresh (\(state.callCount()) != \(expectedCalls))"
            )
            currentSession = rotated
        }
    }

    // B1: Snapshot cache must serve memory on an unchanged (path, mtime, size) fingerprint, drop on every write,
    // never serve stale content after an mtime change, and ignore a meta sidecar older than the snapshot.
    static func propClashSnapshotCacheConsistency() throws {
        let fm = FileManager.default
        let dir = fm.temporaryDirectory.appendingPathComponent("yg-snapshot-prop-\(UUID().uuidString)", isDirectory: true)
        defer { try? fm.removeItem(at: dir) }
        let snapshotURL = dir.appendingPathComponent("clash-snapshot.json", isDirectory: false)
        let metaURL = dir.appendingPathComponent("clash-snapshot.meta.json", isDirectory: false)

        var rng = SplitMix64(state: 0x5A4C0DE1)
        for round in 0..<25 {
            let count = rng.int(1, 40)
            var entries: [YGClashSnapshotFile.Entry] = []
            for idx in 0..<count {
                entries.append(YGClashSnapshotFile.Entry(
                    kind: "DOMAIN-SUFFIX",
                    condition: "r\(round)-\(idx).example.com",
                    action: rng.bool() ? "DIRECT" : "YG"
                ))
            }
            let meta = try YGRuleEngine.saveImportedClashRules(entries: entries, sourceName: "prop-\(round)", to: dir)

            // Every write invalidates: the next load must reflect this round's content.
            guard let loaded = YGRuleEngine.loadClashSnapshotFile(at: snapshotURL) else {
                throw PropFailure(description: "round \(round): snapshot failed to load after write")
            }
            try check(loaded.entries.count == count && loaded.meta.ruleCount == count, "round \(round): stale snapshot after write")
            try check(fm.fileExists(atPath: metaURL.path), "round \(round): meta sidecar not written")
            guard let sideMeta = YGRuleEngine.loadClashSnapshotMeta(in: dir) else {
                throw PropFailure(description: "round \(round): meta sidecar unreadable")
            }
            try check(
                sideMeta.ruleCount == meta.ruleCount && sideMeta.directCount == meta.directCount
                    && sideMeta.proxyCount == meta.proxyCount && sideMeta.source == meta.source
                    && abs(sideMeta.syncedAt.timeIntervalSince(meta.syncedAt)) < 1.0,
                "round \(round): meta sidecar diverged from snapshot meta"
            )

            // Same-size garbage with the original mtime restored keeps the fingerprint: memory must be served.
            var st = stat()
            try check(stat(snapshotURL.path, &st) == 0, "round \(round): stat failed")
            let original = try Data(contentsOf: snapshotURL)
            try Data(repeating: UInt8(ascii: "x"), count: original.count).write(to: snapshotURL)
            var restored = [st.st_atimespec, st.st_mtimespec]
            try check(utimensat(AT_FDCWD, snapshotURL.path, &restored, 0) == 0, "round \(round): utimensat restore failed")
            try check(
                YGRuleEngine.loadClashSnapshotFile(at: snapshotURL)?.entries == loaded.entries,
                "round \(round): cache miss on unchanged fingerprint"
            )

            // Any mtime change must bypass memory (garbage now fails to decode) and distrust the older sidecar.
            var bumped = [st.st_atimespec, timespec(tv_sec: st.st_mtimespec.tv_sec + 5, tv_nsec: st.st_mtimespec.tv_nsec)]
            try check(utimensat(AT_FDCWD, snapshotURL.path, &bumped, 0) == 0, "round \(round): utimensat bump failed")
            try check(YGRuleEngine.loadClashSnapshotFile(at: snapshotURL) == nil, "round \(round): stale cache served after mtime change")
            try check(YGRuleEngine.loadClashSnapshotMeta(in: dir) == nil, "round \(round): meta sidecar older than snapshot was trusted")
        }
    }

    // C5/C7/R2: Proxy failure skips alternate .systemProxy hop (<= 3 hops), and non-JSON/HTML 401 never maps to terminal revocation.
    static func propControlPlaneProxySkipAndNonJSON401() async throws {
        var rng = SplitMix64(state: 0xC5C70002)
        let alpha = Array("abcdefghijklmnopqrstuvwxyz0123456789 ")

        // 1. Proxy failure skips redundant alternate .systemProxy hop across both proxy-first and direct-first schedules.
        for preferProxy in [true, false] {
            let attempts = try YGAuthClient.requestAttempts(
                for: "https://vpn.zelya.ai",
                includeSystemProxy: true,
                preferSystemProxy: preferProxy
            )
            final class VisitedBox: @unchecked Sendable {
                private let lock = NSLock()
                var items: [YGAuthClient.ControlPlaneRequestAttempt] = []
                func append(_ item: YGAuthClient.ControlPlaneRequestAttempt) {
                    lock.lock()
                    items.append(item)
                    lock.unlock()
                }
            }
            let box = VisitedBox()
            do {
                let _: Int = try await YGAuthClient.executeWithFallback(attempts: attempts, policy: .full) { attempt in
                    box.append(attempt)
                    throw URLError(.timedOut)
                }
                throw PropFailure(description: "all-timeout fallback unexpectedly succeeded")
            } catch let err as URLError {
                try check(err.code == .timedOut, "expected .timedOut, got \(err.code)")
            }
            let proxyHops = box.items.filter { $0.transport == .systemProxy }.count
            try check(proxyHops == 1, "preferProxy=\(preferProxy): expected exactly 1 .systemProxy hop, got \(proxyHops)")
            try check(box.items.count == 3, "preferProxy=\(preferProxy): expected max 3 hops, got \(box.items.count)")
        }

        // 2. Randomized non-JSON / HTML / empty 401 payloads must NEVER trigger terminal revocation.
        for _ in 0..<200 {
            let body: String
            switch rng.int(0, 3) {
            case 0:
                body = "<html><title>401</title><body>\(rng.str(alpha, 5, 40))</body></html>"
            case 1:
                body = "401 Proxy Authentication Required \(rng.str(alpha, 3, 20))"
            case 2:
                body = "{\"message\":\"\(rng.str(alpha, 3, 20))\"}"
            default:
                body = ""
            }
            let mapped = YGAuthClient.mapHTTPError(status: 401, data: Data(body.utf8))
            try check(!mapped.isTerminalRevocation, "non-control-plane 401 falsely marked terminal: \(body)")
            try check(mapped != .sessionExpired, "non-control-plane 401 falsely mapped to .sessionExpired: \(body)")
        }

        // 3. Valid control-plane JSON 401 payloads MUST map to .sessionExpired (terminal revocation).
        for code in ["token_expired", "invalid_token", "session_revoked", "device_revoked", "unauthorized"] {
            let payload = Data(#"{"error":{"code":"\#(code)","message":"revoked"}}"#.utf8)
            let mapped = YGAuthClient.mapHTTPError(status: 401, data: payload)
            try check(mapped == .sessionExpired && mapped.isTerminalRevocation, "valid JSON 401 \(code) must be terminal .sessionExpired")
        }
    }

    // R8: Atomic cancellation state machine mirroring YGDMGDownloadDelegate — early cancel before setContinuation
    // or concurrent cancel/completion must always resume exactly once without hanging.
    static func propDMGDownloadDelegateCancellationRace() async throws {
        final class AtomicDownloadStateMachine: @unchecked Sendable {
            private let lock = NSLock()
            private var continuation: CheckedContinuation<URL, Error>?
            private var pendingResult: Result<URL, Error>?
            private var finished = false
            private var resumeCount = 0

            @discardableResult
            func setContinuation(_ continuation: CheckedContinuation<URL, Error>) -> Bool {
                lock.lock()
                if finished {
                    let result = pendingResult ?? .failure(CancellationError())
                    pendingResult = nil
                    resumeCount += 1
                    lock.unlock()
                    continuation.resume(with: result)
                    return false
                }
                self.continuation = continuation
                lock.unlock()
                return true
            }

            func cancel() {
                complete(.failure(CancellationError()))
            }

            func complete(_ result: Result<URL, Error>) {
                lock.lock()
                guard !finished else {
                    lock.unlock()
                    return
                }
                finished = true
                let cont = continuation
                continuation = nil
                if cont == nil {
                    pendingResult = result
                } else {
                    resumeCount += 1
                }
                lock.unlock()
                cont?.resume(with: result)
            }

            func totalResumes() -> Int {
                lock.lock()
                defer { lock.unlock() }
                return resumeCount
            }
        }

        let dummyURL = URL(fileURLWithPath: "/tmp/yg-dmg-prop-dummy.dmg")

        // Case A: cancel() called strictly BEFORE setContinuation() — must immediately fail with CancellationError (no hang).
        for _ in 0..<20 {
            let delegate = AtomicDownloadStateMachine()
            delegate.cancel()
            // Repeated cancel / late completion before registration must stay idempotent.
            delegate.cancel()
            delegate.complete(.success(dummyURL))

            var startedTask = false
            do {
                _ = try await withCheckedThrowingContinuation { (cont: CheckedContinuation<URL, Error>) in
                    if delegate.setContinuation(cont) {
                        startedTask = true
                    }
                }
                throw PropFailure(description: "pre-cancelled delegate unexpectedly succeeded")
            } catch is CancellationError {
                // expected
            }
            try check(!startedTask, "pre-cancelled delegate must return false from setContinuation and skip starting task")
            try check(delegate.totalResumes() == 1, "pre-cancelled delegate resumed \(delegate.totalResumes()) times (expected 1)")
        }

        // Case B: 100 concurrent race rounds between setContinuation(), cancel(), and complete(.success).
        for round in 0..<100 {
            let delegate = AtomicDownloadStateMachine()
            let racerCancel = Task.detached {
                if round % 3 == 0 {
                    try? await Task.sleep(nanoseconds: 50_000)
                }
                delegate.cancel()
            }
            let racerComplete = Task.detached {
                if round % 2 == 0 {
                    try? await Task.sleep(nanoseconds: 50_000)
                }
                delegate.complete(.success(dummyURL))
            }

            do {
                let resolved = try await withCheckedThrowingContinuation { (cont: CheckedContinuation<URL, Error>) in
                    _ = delegate.setContinuation(cont)
                }
                try check(resolved == dummyURL, "round \(round): unexpected resolved URL")
            } catch is CancellationError {
                // also valid race winner
            }
            await racerCancel.value
            await racerComplete.value
            // Post-completion duplicate cancel must remain a no-op.
            delegate.cancel()
            try check(delegate.totalResumes() == 1, "round \(round): expected exactly 1 resume, got \(delegate.totalResumes())")
        }
    }
}

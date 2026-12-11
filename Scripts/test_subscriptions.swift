import CryptoKit
import Darwin
import Foundation
import WireGuardKit

// Minimal data-only stubs so App/VPNNodes.swift, App/YGMihomoEngine.swift, App/YGSubscriptions.swift,
// App/YGYAMLImporter.swift, and App/YGAuthClient.swift compile standalone without AppKit/SwiftUI.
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

// MARK: - Minimal Test Harness

private struct TestFailure: Error, CustomStringConvertible {
    let description: String
}

private func expect(_ condition: @autoclosure () -> Bool, _ message: String, line: Int = #line) throws {
    guard condition() else {
        throw TestFailure(description: "Line \(line): \(message)")
    }
}

private func expectEqual<T: Equatable>(
    _ actual: T,
    _ expected: T,
    _ message: String,
    line: Int = #line
) throws {
    guard actual == expected else {
        throw TestFailure(
            description: "Line \(line): \(message)\n  actual:   \(actual)\n  expected: \(expected)"
        )
    }
}

private func sha256Hex12(_ text: String) -> String {
    let digest = SHA256.hash(data: Data(text.utf8))
    return digest.prefix(6).map { String(format: "%02x", $0) }.joined()
}

private func runCommand(
    executable: String,
    arguments: [String]
) throws -> (exitCode: Int32, stdout: String, stderr: String) {
    let process = Process()
    let outPipe = Pipe()
    let errPipe = Pipe()
    process.executableURL = URL(fileURLWithPath: executable)
    process.arguments = arguments
    process.standardInput = FileHandle.nullDevice
    process.standardOutput = outPipe
    process.standardError = errPipe
    try process.run()
    let outData = outPipe.fileHandleForReading.readDataToEndOfFile()
    let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
    process.waitUntilExit()
    return (
        process.terminationStatus,
        String(data: outData, encoding: .utf8) ?? "",
        String(data: errData, encoding: .utf8) ?? ""
    )
}

// MARK: - Fixtures

private enum SubscriptionFixtures {
    static let sampleWGConfigTokyo = """
    [Interface]
    PrivateKey = cGorX3lG8gQ2d7t6c9aF3J8wK2xM9pR4vT6yZ1nB5kE=
    Address = 10.66.66.2/32
    DNS = 1.1.1.1

    [Peer]
    PublicKey = hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=
    Endpoint = [2001:db8::1]:51820
    AllowedIPs = 0.0.0.0/0, ::/0
    """

    static let sampleWGConfigSG = """
    [Interface]
    PrivateKey = eIqtZ5nI0iS4f9v8e1cH5L0yM4zO1rT6xV8aB3pD7mI=
    Address = 10.66.67.2/32
    DNS = 1.1.1.1

    [Peer]
    PublicKey = 3p7bfXt9wbTTW2HC7OQ1Nz+DQ8hbeGdNrfx+FG+IK0E=
    Endpoint = 198.51.100.20:51820
    AllowedIPs = 0.0.0.0/0, ::/0
    """

    static let sampleLocalYAML = """
      - name: "Local-HK"
        type: vless
        server: hk.example.com
        port: 443
        uuid: "11111111-2222-3333-4444-555555555555"
    """

    static let minimalValidSubscriptionYAML = """
    proxies:
      - name: "🇭🇰 香港 01"
        type: trojan
        server: hk1.example.com
        port: 443
        password: "secret"
      - name: "🇯🇵 日本 01"
        type: trojan
        server: jp1.example.com
        port: 443
        password: "secret"
    proxy-groups:
      - name: "🚀 节点选择"
        type: select
        proxies:
          - "🇭🇰 香港 01"
          - "🇯🇵 日本 01"
    rules:
      - DOMAIN-SUFFIX,google.com,🚀 节点选择
      - MATCH,🚀 节点选择
    """

    static let updatedValidSubscriptionYAML = """
    proxies:
      - name: "🇸🇬 新加坡 01"
        type: trojan
        server: sg1.example.com
        port: 443
        password: "secret"
    proxy-groups:
      - name: "🚀 节点选择"
        type: select
        proxies:
          - "🇸🇬 新加坡 01"
    rules:
      - MATCH,🚀 节点选择
    """
}

// MARK: - Test Runner

@main
struct TestSubscriptionsRunner {
    static func resolveRepoRoot() throws -> URL {
        let fm = FileManager.default
        let cwd = URL(fileURLWithPath: fm.currentDirectoryPath, isDirectory: true)
        for candidate in [cwd, cwd.deletingLastPathComponent()] {
            let script = candidate.appendingPathComponent("Policy/yaml_import.rb", isDirectory: false)
            if fm.fileExists(atPath: script.path) {
                return candidate
            }
        }
        throw TestFailure(description: "Could not locate Policy/yaml_import.rb from \(cwd.path)")
    }

    static func main() async {
        let fm = FileManager.default
        let tempRoot = fm.temporaryDirectory.appendingPathComponent(
            "yg-test-subscriptions-\(UUID().uuidString)",
            isDirectory: true
        )
        var passed = 0
        do {
            try fm.createDirectory(at: tempRoot, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            defer { try? fm.removeItem(at: tempRoot) }

            let repoRoot = try resolveRepoRoot()
            let scriptURL = repoRoot.appendingPathComponent("Policy/yaml_import.rb", isDirectory: false)
            let mihomoURL = repoRoot.appendingPathComponent("Vendor/Mihomo/yg-mihomo", isDirectory: false)

            func run(_ name: String, _ body: () async throws -> Void) async throws {
                try await body()
                passed += 1
                print("[PASS] \(name)")
            }

            try await run("yaml_import.rb parse_subscription: ~/, smart, FINAL, MATCH,,target, direct/reject, dialer-proxy, include-all+filter, URL hash") {
                try await testYAMLImportSubscriptionEdgeCases(scriptURL: scriptURL)
            }

            try await run("yaml_import.rb real-world Clash/Mihomo quirks: Date/Time/Symbol, unquoted dns *.lan, double-quoted regex escapes, flow IPv6/special names & multi-doc") {
                try await testRealWorldClashSubscriptionQuirks(scriptURL: scriptURL)
            }

            try await run("YGYAMLSubscriptionParseResult.primaryGroupName election priority & precomputed caches") {
                try testPrimaryGroupElectionAndCaches()
            }

            try await run("YGSubscriptionUsage.parse (including huge/overflow values) & YGProxyGroupCategory.classify") {
                try testUsageParseAndCategoryClassify()
            }

            try await run("YGSubscriptionStore persistence, millisecond/plain ISO8601 recovery & reconcileCloudSubscriptions") {
                try await testSubscriptionStoreAndCloudReconcile(tempRoot: tempRoot, scriptURL: scriptURL)
            }

            try await run("YGCloudSubscriptionPayload decoding, thread-safe parseISO8601 & VPNNodes.reconcileCloudNodes selection preservation") {
                try await testCloudPayloadAndVPNNodesSelectionPreservation()
            }

            try await run("YGMihomoEngine: fast DNS/sniffer config, IP-CIDR no-resolve, provider scoping, YGProxyDelay, nested chain & rule snapshot") {
                try await testEngineSubscriptionConfigAndHelpers(
                    tempRoot: tempRoot,
                    scriptURL: scriptURL,
                    mihomoURL: mihomoURL
                )
            }

            try await run("YGMihomoEngine: airport info demotion, Google auth group election, anti-drift group rewrite & AI clients6 isolation") {
                try await testAntiDriftOrderingAndGoogleAuthIsolation(
                    tempRoot: tempRoot,
                    scriptURL: scriptURL,
                    mihomoURL: mihomoURL
                )
            }

            try await run("YGMihomoEngine: scoped connection closing (connectionIDsMatchingGroup / closeConnections) & selected cache owner token") {
                try await testScopedConnectionIsolationAndCacheOwnerToken()
            }

            try await run("YGSubscriptionStore.subscriptionUpdateRequiresReconnect: pseudo-info rename, rules/rule-providers, selected node & cold-start disk diff") {
                try await testSubscriptionUpdateRequiresReconnect(tempRoot: tempRoot, scriptURL: scriptURL)
            }

            try await run("YGSubscriptionStore.fetchRemoteSubscription: streaming 16 MiB cap cancellation & proxy <-> direct fallback") {
                try await testRemoteSubscriptionStreamingCapAndFallback()
            }

            try await run("YGMihomoEngine: company node url-test speedup, hybrid fake-ip-filter, QUIC sniffer, SSH relay TUN exclude & foreign TUN guards") {
                try testCompanyNodeSpeedupAndTunConflictGuards(tempRoot: tempRoot, mihomoURL: mihomoURL)
            }

            print("\n=== Subscriptions & Engine 离线测试全部 \(passed) 项 PASS ===")
        } catch {
            fputs("[FAIL] \(error)\n", stderr)
            exit(1)
        }
    }

    // MARK: - 1. yaml_import.rb parse_subscription edge cases

    static func testYAMLImportSubscriptionEdgeCases(scriptURL: URL) async throws {
        let providerURL1 = "https://sub-a.example.com/list.yaml"
        let providerURL2 = "https://sub-b.example.com/list.yaml"
        let ruleURL1 = "https://rules.example.com/apple.yaml"
        let ruleURL2 = "https://rules.example.com/gfw.mrs"

        let yaml = """
        proxies:
          - name: "直连出口"
            type: direct
          - name: "广告阻断"
            type: reject
          - name: "YG"
            type: ss
            server: relay1.example.com
            port: 8388
            cipher: aes-128-gcm
            password: "pw"
          - name: 'Transit "A"'
            type: trojan
            server: relay2.example.com
            port: 443
            password: "pw"
          - name: "🇭🇰 香港 / IPLC 01"
            type: vless
            server: hk.example.com
            port: 443
            uuid: "11111111-2222-3333-4444-555555555555"
            dialer-proxy: "YG"
          - name: "🇭🇰 香港 / 倍率 2x"
            type: trojan
            server: hk2.example.com
            port: 443
            password: "pw"
            dialer-proxy: 'Transit "A"'
          - name: "🇯🇵 日本 / Tokyo 01"
            type: hysteria2
            server: jp.example.com
            port: 8443
            password: "pw"
          - name: "剩余流量: 99GB"
            type: trojan
            server: info.example.com
            port: 443
            password: "pw"
        proxy-providers:
          "中文源A":
            type: http
            url: "\(providerURL1)"
            path: "~/clash/providers/a.yaml"
            interval: 3600
          "中文源B":
            type: http
            url: "\(providerURL2)"
            path: "/etc/clash/providers/b.yaml"
            interval: 3600
        rule-providers:
          "规则源一":
            type: http
            behavior: domain
            url: "\(ruleURL1)"
            path: "~/clash/ruleset/apple.yaml"
          "规则源二":
            type: http
            behavior: domain
            format: mrs
            url: "\(ruleURL2)"
            path: "../escape/gfw.mrs"
        proxy-groups:
          - name: "🛑 广告拦截"
            type: select
            proxies:
              - "广告阻断"
              - "直连出口"
          - name: "🧠 智能选线"
            type: smart
            include-all-proxies: true
            filter: "(?i)港|HK"
            exclude-filter: "倍率|剩余"
          - name: "🚀 节点 / 选择"
            type: select
            proxies:
              - "🧠 智能选线"
              - "🇭🇰 香港 / IPLC 01"
              - "🇯🇵 日本 / Tokyo 01"
              - "直连出口"
        rules:
          - RULE-SET,规则源一,直连出口
          - RULE-SET,规则源二,🚀 节点 / 选择
          - DOMAIN-SUFFIX,ads.example.com,广告阻断
          - AND,((DOMAIN-SUFFIX,openai.com),(DST-PORT,443)),🚀 节点 / 选择
          - DOMAIN-REGEX,^foo,[0-9]+\\.bar\\.com$,🧠 智能选线
          - FINAL,🚀 节点 / 选择
        """

        let parsed = try await YGYAMLImporter.parseSubscriptionData(
            Data(yaml.utf8),
            fileName: "edge-cases.yaml",
            scriptURL: scriptURL
        )

        // Reserved & quoted proxy renaming + dialer-proxy rewrite
        let renamedYG = parsed.proxies.first { $0.name == "YG" }
        try expectEqual(renamedYG?.proxyName, "YG-Node-1", "reserved name YG should be renamed to YG-Node-1")
        let hk1 = parsed.proxies.first { $0.proxyName == "🇭🇰 香港 / IPLC 01" }
        try expect(hk1 != nil, "emoji/CJK/slash proxy name preserved")
        try expect(
            hk1?.proxyYAML.contains("dialer-proxy: \"YG-Node-1\"") == true,
            "dialer-proxy referencing renamed reserved proxy YG must be rewritten to YG-Node-1"
        )
        let hk2 = parsed.proxies.first { $0.proxyName == "🇭🇰 香港 / 倍率 2x" }
        try expect(
            hk2?.proxyYAML.contains("dialer-proxy: \"Transit A\"") == true,
            "dialer-proxy referencing quoted proxy Transit \"A\" must be rewritten to Transit A"
        )

        // Providers with ~/, /abs, ../ paths must NOT be dropped and must contain 12-char URL SHA-256
        let proxyProvidersYAML = parsed.proxyProvidersYAML ?? ""
        let ruleProvidersYAML = parsed.ruleProvidersYAML ?? ""
        try expect(proxyProvidersYAML.contains("中文源A"), "tilde-path proxy provider must be kept")
        try expect(proxyProvidersYAML.contains("中文源B"), "absolute-path proxy provider must be kept")
        try expect(proxyProvidersYAML.contains(sha256Hex12(providerURL1)), "proxy provider 1 filename must contain URL hash")
        try expect(proxyProvidersYAML.contains(sha256Hex12(providerURL2)), "proxy provider 2 filename must contain URL hash")
        try expect(!proxyProvidersYAML.contains("~/") && !proxyProvidersYAML.contains("/etc/"), "unsafe provider paths must be rewritten")

        try expect(ruleProvidersYAML.contains("规则源一"), "tilde-path rule provider must be kept")
        try expect(ruleProvidersYAML.contains("规则源二"), "parent-traversal rule provider must be kept")
        try expect(ruleProvidersYAML.contains(sha256Hex12(ruleURL1)), "rule provider 1 filename must contain URL hash")
        try expect(ruleProvidersYAML.contains(sha256Hex12(ruleURL2)), "rule provider 2 filename must contain URL hash")
        try expect(ruleProvidersYAML.contains(".mrs"), "mrs rule provider keeps .mrs extension")

        // direct/reject proxy references mapped to DIRECT/REJECT in groups and rules
        let adGroup = parsed.proxyGroups.first { $0.name == "🛑 广告拦截" }
        try expectEqual(adGroup?.proxies, ["REJECT", "DIRECT"], "direct/reject proxy names mapped in proxy-groups")

        // smart group supported & include-all + filter + exclude-filter pre-filtered for preview
        let smartGroup = parsed.proxyGroups.first { $0.name == "🧠 智能选线" }
        try expectEqual(smartGroup?.type, "smart", "smart group type must be supported")
        try expectEqual(smartGroup?.hasIncludeAll, true, "smart group keeps hasIncludeAll=true")
        try expectEqual(
            smartGroup?.proxies,
            ["🇭🇰 香港 / IPLC 01"],
            "include-all + filter + exclude-filter should pre-filter static proxies for preview"
        )
        try expect(
            parsed.proxyGroupsYAML.contains("include-all-proxies: true") && parsed.proxyGroupsYAML.contains("filter:"),
            "raw proxyGroupsYAML must preserve include-all-proxies & filter for Mihomo"
        )

        // Rules: direct/reject mapped, FINAL normalized to MATCH, primaryGroup elected to 🚀 节点 / 选择 (NOT 🛑 广告拦截)
        try expect(parsed.rawRules.contains("RULE-SET,规则源一,DIRECT"), "RULE-SET target direct proxy maps to DIRECT")
        try expect(parsed.rawRules.contains("DOMAIN-SUFFIX,ads.example.com,REJECT"), "rule target reject proxy maps to REJECT")
        try expect(parsed.rawRules.contains("MATCH,🚀 节点 / 选择"), "FINAL must normalize to MATCH")
        try expectEqual(parsed.primaryGroupName, "🚀 节点 / 选择", "primaryGroupName must elect MATCH target and never adblock group")

        // 3-field MATCH,,target syntax
        let threeFieldYAML = """
        proxies:
          - name: "Node-1"
            type: trojan
            server: n1.example.com
            port: 443
            password: "pw"
        proxy-groups:
          - name: "🛑 AdBlock"
            type: select
            proxies: [REJECT, DIRECT]
          - name: "MainProxy"
            type: select
            proxies: ["Node-1"]
        rules:
          - MATCH,,MainProxy
        """
        let parsedThree = try await YGYAMLImporter.parseSubscriptionData(
            Data(threeFieldYAML.utf8),
            fileName: "three-field-match.yaml",
            scriptURL: scriptURL
        )
        try expectEqual(parsedThree.rawRules, ["MATCH,MainProxy"], "3-field MATCH,,target must normalize to MATCH,target")
        try expectEqual(parsedThree.primaryGroupName, "MainProxy", "3-field MATCH target elected as primaryGroupName")
    }

    // MARK: - 1.5. Real-world Clash/Mihomo YAML quirks (Psych Date/Time/Symbol, dns *.lan, regex escapes, flow quirks)

    static func testRealWorldClashSubscriptionQuirks(scriptURL: URL) async throws {
        // 1. Unquoted Date, ISO Time, :symbol scalar, leading-zero short-id, and extra leading `---`
        let dateTimeSymbolYAML = """
        ---
        ---
        expire-date: 2027-02-04
        updated-at: 2026-12-07T08:30:00Z
        meta-tag: :zenith
        proxies:
          - name: "🇭🇰 香港 01"
            type: vless
            server: 198.51.100.71
            port: 443
            uuid: 11111111-2222-3333-4444-555555555555
            reality-opts:
              public-key: abcdef
              short-id: 01234567
        proxy-groups:
          - name: "🚀 节点选择"
            type: select
            proxies:
              - "🇭🇰 香港 01"
        rules:
          - MATCH,🚀 节点选择
        """
        let parsedDate = try await YGYAMLImporter.parseSubscriptionData(
            Data(dateTimeSymbolYAML.utf8),
            fileName: "dates.yaml",
            scriptURL: scriptURL
        )
        try expectEqual(parsedDate.proxies.count, 1, "Date/Time/Symbol YAML must parse without Psych::DisallowedClass")
        try expect(parsedDate.proxies[0].proxyYAML.contains("\"01234567\""), "leading-zero short-id must remain exact string")

        // 2. Real airport YAML quirks: unquoted `*.lan` in stripped `dns:`, double-quoted regex escapes,
        //    flow mapping with missing spaces / IPv6 / unquoted `[IEPL]` / `剩余流量: 100G`, tab indent, and 1 malformed flow line.
        let quirkyAirportYAML = """
        port: 7890
        dns:
          enable: true
          fake-ip-filter:
            - *.lan
            - +.msftconnecttest.com
        proxies:
        \t- {name: [IEPL] 香港 01, type: vmess, server: 2001:db8::1, port:443, uuid: 11111111-2222-3333-4444-555555555555, alterId:0, cipher: auto}
          - {name: 剩余流量: 100 GB, type: ss, server: 198.51.100.72, port: 8388, cipher: aes-128-gcm, password: demo}
          - {name: @官网通知, type: trojan, server: 198.51.100.73, port: 443, password: demo}
          - {name: "坏行测试" "多余引号", type: ss, server: 198.51.100.74, port: 443}
        proxy-groups:
          - name: 🚀 节点选择
            type: select
            include-all-proxies: true
            filter: "(?i)\\(hk\\)|香港|\\.com|\\d+"
        rules:
          - MATCH,🚀 节点选择
        """
        let parsedQuirky = try await YGYAMLImporter.parseSubscriptionData(
            Data(quirkyAirportYAML.utf8),
            fileName: "zenithgrid-quirks.yaml",
            scriptURL: scriptURL
        )
        try expectEqual(parsedQuirky.proxies.count, 3, "3 valid quirky flow proxies should be rescued while 1 malformed flow line is skipped")
        try expect(parsedQuirky.skippedProxyCount >= 1, "dropped broken flow line counted in skippedProxyCount")
        try expectEqual(parsedQuirky.proxies[0].server, "2001:db8::1", "unquoted IPv6 in flow proxy rescued")
        try expectEqual(parsedQuirky.proxies[0].port, 443, "missing-space port:443 rescued")
        try expectEqual(parsedQuirky.proxies[1].name, "剩余流量: 100 GB", "colon-space proxy name rescued")
        try expectEqual(parsedQuirky.proxies[2].name, "@官网通知", "@-prefixed proxy name rescued")
    }

    // MARK: - 2. primaryGroupName election & precomputed caches

    static func testPrimaryGroupElectionAndCaches() throws {
        let sampleProxies = [
            YGYAMLImportedProxy(
                name: "HK-01",
                proxyName: "HK-01",
                type: "trojan",
                server: "hk.example.com",
                port: 443,
                proxyYAML: "  - name: \"HK-01\"\n    type: trojan\n    server: \"hk.example.com\"\n    port: 443"
            )
        ]

        // Priority 1: last MATCH rule pointing to non-builtin group
        let r1 = YGYAMLSubscriptionParseResult(
            fileName: "a.yaml",
            proxies: sampleProxies,
            proxiesYAML: "",
            proxyGroups: [
                YGYAMLProxyGroup(name: "🛑 广告拦截", type: "select", proxies: ["REJECT", "DIRECT"]),
                YGYAMLProxyGroup(name: "🎯 全球直连", type: "select", proxies: ["DIRECT"]),
                YGYAMLProxyGroup(name: "🚀 节点选择", type: "select", proxies: ["HK-01"]),
                YGYAMLProxyGroup(name: "🐟 漏网之鱼", type: "select", proxies: ["🚀 节点选择", "DIRECT"])
            ],
            proxyGroupsYAML: "",
            proxyProvidersYAML: nil,
            ruleProvidersYAML: nil,
            rawRules: ["MATCH,🐟 漏网之鱼"],
            skippedProxyCount: 0,
            skippedRuleCount: 0
        )
        try expectEqual(r1.primaryGroupName, "🐟 漏网之鱼", "Priority 1: elect last MATCH target group")

        // Priority 2: MATCH points to DIRECT -> skip adblock/direct groups, elect core-named group
        let r2 = YGYAMLSubscriptionParseResult(
            fileName: "b.yaml",
            proxies: sampleProxies,
            proxiesYAML: "",
            proxyGroups: [
                YGYAMLProxyGroup(name: "🛑 广告拦截", type: "select", proxies: ["REJECT", "DIRECT"]),
                YGYAMLProxyGroup(name: "🎯 全球直连", type: "select", proxies: ["DIRECT", "COMPATIBLE"]),
                YGYAMLProxyGroup(name: "🤖 OpenAI", type: "select", proxies: ["HK-01"]),
                YGYAMLProxyGroup(name: "🚀 节点选择", type: "select", proxies: ["HK-01"])
            ],
            proxyGroupsYAML: "",
            proxyProvidersYAML: nil,
            ruleProvidersYAML: nil,
            rawRules: ["MATCH,DIRECT"],
            skippedProxyCount: 0,
            skippedRuleCount: 0
        )
        try expectEqual(r2.primaryGroupName, "🚀 节点选择", "Priority 2: skip adblock/direct/AI and elect core group")

        // Priority 3: no MATCH & no core-named group -> first routable non-builtin or include-all group (including smart)
        let r3 = YGYAMLSubscriptionParseResult(
            fileName: "c.yaml",
            proxies: sampleProxies,
            proxiesYAML: "",
            proxyGroups: [
                YGYAMLProxyGroup(name: "🛑 广告拦截", type: "select", proxies: ["REJECT"]),
                YGYAMLProxyGroup(name: "🇭🇰 香港专线", type: "smart", proxies: [], hasIncludeAll: true)
            ],
            proxyGroupsYAML: "",
            proxyProvidersYAML: nil,
            ruleProvidersYAML: nil,
            rawRules: [],
            skippedProxyCount: 0,
            skippedRuleCount: 0
        )
        try expectEqual(r3.primaryGroupName, "🇭🇰 香港专线", "Priority 3: elect smart group with hasIncludeAll")

        // Precomputed caches & Codable round-trip
        try expectEqual(r2.groupCategories["🤖 OpenAI"], .ai, "precomputed category for OpenAI")
        try expectEqual(r2.groupCategories["🚀 节点选择"], .core, "precomputed category for core group")
        try expectEqual(r2.proxyTypeByName["HK-01"], "trojan", "precomputed proxyTypeByName")
        try expect(r2.proxyGroupNames.contains("🚀 节点选择"), "precomputed proxyGroupNames")

        let encoded = try JSONEncoder().encode(r2)
        let decoded = try JSONDecoder().decode(YGYAMLSubscriptionParseResult.self, from: encoded)
        try expectEqual(decoded.primaryGroupName, r2.primaryGroupName, "Codable round-trip preserves primaryGroupName")
        try expectEqual(decoded.groupCategories, r2.groupCategories, "Codable round-trip recomputes groupCategories")
        try expectEqual(decoded.proxyTypeByName, r2.proxyTypeByName, "Codable round-trip recomputes proxyTypeByName")
    }

    // MARK: - 3. YGSubscriptionUsage.parse & YGProxyGroupCategory.classify

    static func testUsageParseAndCategoryClassify() throws {
        let normal = YGSubscriptionUsage.parse(
            headerValue: "upload=1024; download=2048; total=10737418240; expire=1767225600"
        )
        try expect(normal != nil, "normal usage header should parse")
        try expectEqual(normal?.uploadBytes, 1024, "upload parsed")
        try expectEqual(normal?.downloadBytes, 2048, "download parsed")
        try expectEqual(normal?.usedBytes, 3072, "usedBytes sum")
        try expectEqual(normal?.totalBytes, 10_737_418_240, "total parsed")
        try expect(normal?.expireAt != nil, "expireAt parsed")

        // Overflow / huge numeric values must saturate to UInt64.max without crashing
        let huge = YGSubscriptionUsage.parse(
            headerValue: "upload=99999999999999999999999999; download=1e25; total=999999999999999999999999999; expire=0"
        )
        try expect(huge != nil, "huge usage header must not crash")
        try expectEqual(huge?.uploadBytes, UInt64.max, "huge upload saturates to UInt64.max")
        try expectEqual(huge?.downloadBytes, UInt64.max, "scientific notation huge download saturates to UInt64.max")
        try expectEqual(huge?.totalBytes, UInt64.max, "huge total saturates to UInt64.max")
        try expectEqual(huge?.usedBytes, UInt64.max, "usedBytes saturates without overflow trap")
        try expectEqual(huge?.expireAt, nil, "expire=0 means no expiry")

        try expectEqual(YGSubscriptionUsage.parse(headerValue: "   "), nil, "blank header returns nil")

        // Category classification
        try expectEqual(YGProxyGroupCategory.classify(groupName: "🤖 OpenAI", index: 2), .ai, "OpenAI -> ai")
        try expectEqual(YGProxyGroupCategory.classify(groupName: "AI 服务", index: 2), .ai, "standalone AI -> ai")
        try expectEqual(YGProxyGroupCategory.classify(groupName: "🇹🇼 Taiwan Nodes", index: 2), .other, "Taiwan must NOT match ai")
        try expectEqual(YGProxyGroupCategory.classify(groupName: "Daily Mail", index: 2), .other, "Daily/Mail must NOT match ai")
        try expectEqual(YGProxyGroupCategory.classify(groupName: "📺 YouTube", index: 2), .streaming, "YouTube -> streaming")
        try expectEqual(YGProxyGroupCategory.classify(groupName: "AppleTV+", index: 2), .streaming, "AppleTV -> streaming before social")
        try expectEqual(YGProxyGroupCategory.classify(groupName: "💬 Telegram", index: 2), .social, "Telegram -> social")
        try expectEqual(YGProxyGroupCategory.classify(groupName: "🚀 节点选择", index: 2), .core, "节点选择 -> core")
        try expectEqual(YGProxyGroupCategory.classify(groupName: "Auto Best", index: 2), .core, "standalone Auto -> core")
    }

    // MARK: - 4. YGSubscriptionStore persistence & reconcileCloudSubscriptions

    @MainActor
    static func testSubscriptionStoreAndCloudReconcile(tempRoot: URL, scriptURL: URL) async throws {
        let storeDir = tempRoot.appendingPathComponent("store", isDirectory: true)
        let store = YGSubscriptionStore(baseDirectoryURL: storeDir)

        // Import a local subscription file and persist selections + UI view state
        let localFile = tempRoot.appendingPathComponent("my-sub.yaml", isDirectory: false)
        try Data(SubscriptionFixtures.minimalValidSubscriptionYAML.utf8).write(to: localFile)

        let localRec = try await store.importLocalFile(at: localFile, customName: "自建订阅", scriptURL: scriptURL)
        try expectEqual(localRec.name, "自建订阅", "imported local name")
        try expectEqual(localRec.proxyCount, 2, "imported proxy count")

        store.setActiveSubscription(localRec.id)
        store.setGroupSelection(subscriptionID: localRec.id, group: "🚀 节点选择", proxy: "🇯🇵 日本 01")
        store.setCollapsedGroups(["🛑 广告拦截"], for: localRec.id)
        store.setLastNavigation(page: "代理", settingsTab: "规则")
        store.setProxyViewOptions(categoryFilter: YGProxyGroupCategory.core.rawValue, sortMode: "latency")
        store.setWasConnected(true)

        // Re-open store from disk and verify exact recovery
        let reopened = YGSubscriptionStore(baseDirectoryURL: storeDir)
        try expectEqual(reopened.state.activeSubscriptionID, localRec.id, "reopened activeSubscriptionID")
        try expectEqual(reopened.savedGroupSelections(for: localRec.id)["🚀 节点选择"], "🇯🇵 日本 01", "reopened group selection")
        try expectEqual(reopened.state.collapsedGroups[localRec.id], ["🛑 广告拦截"], "reopened collapsed groups")
        try expectEqual(reopened.state.lastPage, "代理", "reopened lastPage")
        try expectEqual(reopened.state.lastSettingsTab, "规则", "reopened lastSettingsTab")
        try expectEqual(reopened.state.proxyCategoryFilter, YGProxyGroupCategory.core.rawValue, "reopened category filter")
        try expectEqual(reopened.state.proxySortMode, "latency", "reopened sort mode")
        try expectEqual(reopened.state.wasConnected, true, "reopened wasConnected")

        // Verify readStateFile handles both fractional-second and plain ISO8601 dates in app-state.json
        let isoMixedJSON = """
        {
          "activeSubscriptionID": "\(localRec.id)",
          "subscriptions": [
            {
              "id": "\(localRec.id)",
              "name": "自建订阅",
              "source": "localFile",
              "fetchViaProxy": false,
              "contentHash": "\(localRec.contentHash)",
              "proxyCount": 2,
              "groupCount": 1,
              "ruleCount": 2,
              "usage": {
                "uploadBytes": 100,
                "downloadBytes": 200,
                "totalBytes": 1000,
                "expireAt": "2027-01-01T00:00:00Z"
              },
              "updatedAt": "2026-12-07T06:00:14.789Z",
              "yamlFileName": "\(localRec.yamlFileName ?? "")"
            }
          ]
        }
        """
        try Data(isoMixedJSON.utf8).write(to: reopened.stateFileURL)
        let mixedDateStore = YGSubscriptionStore(baseDirectoryURL: storeDir)
        try expectEqual(mixedDateStore.state.subscriptions.count, 1, "millisecond + plain ISO8601 app-state.json must decode")
        try expectEqual(mixedDateStore.state.activeSubscriptionID, localRec.id, "activeSubscriptionID preserved with millisecond ISO8601")

        // Cloud reconciliation: adding cloud subscriptions must NEVER overwrite user's active local subscription
        let cloudSub1 = YGCloudSubscriptionPayload(
            id: "corp-1",
            name: "公司专线",
            rawYaml: SubscriptionFixtures.minimalValidSubscriptionYAML,
            contentHash: "hash-corp-1-v1",
            proxyCount: 2,
            groupCount: 1,
            ruleCount: 2,
            updatedAt: nil
        )
        let rAdd = await mixedDateStore.reconcileCloudSubscriptions([cloudSub1], scriptURL: scriptURL)
        try expectEqual(rAdd.changed, true, "adding cloud sub marks changed")
        try expectEqual(rAdd.activeSubRevoked, false, "local active sub not revoked")
        try expectEqual(mixedDateStore.state.activeSubscriptionID, localRec.id, "cloud sync must NOT override active local subscription")

        let cloudRecordID = YGSubscriptionID.cloud("corp-1")
        let initialUpdatedAt = mixedDateStore.subscription(id: cloudRecordID)?.updatedAt
        try expect(initialUpdatedAt != nil, "cloud record exists")

        // Re-syncing identical payload with nil updatedAt must keep existing.updatedAt and avoid spurious disk writes
        let rUnchanged = await mixedDateStore.reconcileCloudSubscriptions([cloudSub1], scriptURL: scriptURL)
        try expectEqual(rUnchanged.changed, false, "nil updatedAt with unchanged hash must NOT mark changed")
        try expectEqual(mixedDateStore.subscription(id: cloudRecordID)?.updatedAt, initialUpdatedAt, "updatedAt preserved")

        // Activate cloud subscription and save group selection
        mixedDateStore.setActiveSubscription(cloudRecordID)
        mixedDateStore.setGroupSelection(subscriptionID: cloudRecordID, group: "🚀 节点选择", proxy: "🇭🇰 香港 01")

        // Cloud returns broken YAML for corp-1 -> MUST preserve existing local cache & selections (never delete!)
        let brokenCloudSub1 = YGCloudSubscriptionPayload(
            id: "corp-1",
            name: "公司专线",
            rawYaml: "not: [valid: yaml:::",
            contentHash: "hash-corp-1-broken",
            updatedAt: "2026-12-07T07:00:00.123Z"
        )
        let rBroken = await mixedDateStore.reconcileCloudSubscriptions([brokenCloudSub1], scriptURL: scriptURL)
        try expectEqual(rBroken.activeSubRevoked, false, "invalid cloud YAML must NOT revoke existing cached cloud subscription")
        try expectEqual(rBroken.failedSubscriptions.count, 1, "invalid cloud YAML must be reported in failedSubscriptions")
        try expectEqual(rBroken.failedSubscriptions.first?.cloudID, "corp-1", "failedSubscriptions records cloudID")
        try expectEqual(rBroken.failedSubscriptions.first?.name, "公司专线", "failedSubscriptions records display name")
        try expectEqual(mixedDateStore.state.activeSubscriptionID, cloudRecordID, "activeSubscriptionID preserved on parse failure")
        try expectEqual(
            mixedDateStore.subscription(id: cloudRecordID)?.contentHash,
            "hash-corp-1-v1",
            "existing healthy contentHash preserved"
        )
        try expectEqual(
            mixedDateStore.savedGroupSelections(for: cloudRecordID)["🚀 节点选择"],
            "🇭🇰 香港 01",
            "existing groupSelections preserved on parse failure"
        )

        // Cloud updates corp-1 with valid YAML -> activeSubUpdated == true
        let updatedCloudSub1 = YGCloudSubscriptionPayload(
            id: "corp-1",
            name: "公司专线 V2",
            rawYaml: SubscriptionFixtures.updatedValidSubscriptionYAML,
            contentHash: "hash-corp-1-v2",
            updatedAt: "2026-12-07T08:00:00Z"
        )
        let rUpdated = await mixedDateStore.reconcileCloudSubscriptions([updatedCloudSub1], scriptURL: scriptURL)
        try expectEqual(rUpdated.activeSubUpdated, true, "valid cloud update reports activeSubUpdated=true")
        try expectEqual(mixedDateStore.subscription(id: cloudRecordID)?.proxyCount, 1, "updated proxyCount reflected")

        // Cloud genuinely revokes corp-1 -> activeSubRevoked == true, falls back to company-assigned
        let rRevoked = await mixedDateStore.reconcileCloudSubscriptions([], scriptURL: scriptURL)
        try expectEqual(rRevoked.activeSubRevoked, true, "removed cloud subscription marks activeSubRevoked=true")
        try expectEqual(
            mixedDateStore.state.activeSubscriptionID,
            YGSubscriptionID.companyAssigned,
            "revoked active cloud sub falls back to company-assigned"
        )
        try expectEqual(mixedDateStore.savedGroupSelections(for: cloudRecordID), [:], "revoked sub selections cleaned up")
    }

    // MARK: - 5. YGCloudSubscriptionPayload, parseISO8601 & VPNNodes.reconcileCloudNodes (C4)

    static func testCloudPayloadAndVPNNodesSelectionPreservation() async throws {
        // Payload decode with millisecond & plain ISO8601 + huge string byte counters
        let payloadJSON = """
        [
          {
            "id": 101,
            "name": "Corp Sub Millis",
            "rawYaml": "proxies: []",
            "contentHash": "abc123",
            "proxyCount": 5,
            "groupCount": 2,
            "ruleCount": 10,
            "uploadBytes": "1024",
            "downloadBytes": 2048,
            "totalBytes": "999999999999999999999999999",
            "expireAt": "2027-06-01T12:00:00.456Z",
            "updatedAt": "2026-12-07T06:00:14Z"
          }
        ]
        """
        let payloads = try JSONDecoder().decode([YGCloudSubscriptionPayload].self, from: Data(payloadJSON.utf8))
        try expectEqual(payloads.count, 1, "decoded 1 cloud subscription payload")
        try expectEqual(payloads[0].id, "101", "flexible int id decoded as string")
        try expectEqual(payloads[0].totalBytes, UInt64.max, "huge string totalBytes saturates safely to UInt64.max")
        try expect(YGAuthClient.parseISO8601(payloads[0].expireAt) != nil, "millisecond ISO8601 parses")
        try expect(YGAuthClient.parseISO8601(payloads[0].updatedAt) != nil, "plain ISO8601 parses")

        // Concurrent thread-safety check on cached ISO8601 parser
        await withTaskGroup(of: Bool.self) { group in
            for i in 0..<24 {
                group.addTask {
                    let s = (i % 2 == 0) ? "2026-12-07T06:00:14.123Z" : "2026-12-07T06:00:14Z"
                    return YGAuthClient.parseISO8601(s) != nil
                }
            }
            for await ok in group {
                precondition(ok, "concurrent parseISO8601 failed")
            }
        }

        // C4: VPNNodes.reconcileCloudNodes must NEVER overwrite valid user selection even when keepCurrentSelection == false
        var catalog = VPNNodeCatalog(nodes: [], selectedID: "")
        let localID = try catalog.saveNode(VPNNodeDraft(alias: "Local HK", serverLabel: "HK", regionCode: "HK"))
        try catalog.saveYAMLNode(
            YGYAMLNodeInput(
                name: "Local HK",
                protocolType: "vless",
                server: "hk.example.com",
                port: 443,
                proxyYAML: SubscriptionFixtures.sampleLocalYAML
            ),
            for: localID
        )
        let tokyo = YGCloudNodePayload(
            id: "tokyo-01",
            name: "Tokyo 01",
            regionCode: "JP",
            status: "online",
            wireGuardConfig: SubscriptionFixtures.sampleWGConfigTokyo,
            isDefault: true
        )
        let sg = YGCloudNodePayload(
            id: "sg-01",
            name: "Singapore 01",
            regionCode: "SG",
            status: "online",
            wireGuardConfig: SubscriptionFixtures.sampleWGConfigSG,
            isDefault: false
        )

        // User had valid local selection -> cloud sync with keepCurrentSelection=false must preserve localID
        try catalog.select(localID)
        _ = catalog.reconcileCloudNodes([tokyo, sg], keepCurrentSelection: false)
        try expectEqual(catalog.selectedID, localID, "C4: cloud sync must NOT overwrite valid local selection")

        // User explicitly selects non-default cloud node sg-01 -> restart / sync (keepCurrentSelection=false) must preserve sg-01
        try catalog.select("sg-01")
        _ = catalog.reconcileCloudNodes([tokyo, sg], keepCurrentSelection: false)
        try expectEqual(catalog.selectedID, "sg-01", "C4: cloud sync must NOT overwrite non-default valid cloud selection")

        // When selected cloud node enters maintenance while disconnected -> falls back to default online cloud node
        let sgMaintenance = YGCloudNodePayload(
            id: "sg-01",
            name: "Singapore 01",
            regionCode: "SG",
            status: "maintenance",
            wireGuardConfig: SubscriptionFixtures.sampleWGConfigSG,
            isDefault: false
        )
        let maintSummary = catalog.reconcileCloudNodes([tokyo, sgMaintenance], keepCurrentSelection: false)
        try expectEqual(maintSummary.activeNodeInMaintenance, true, "maintenance detected")
        try expectEqual(catalog.selectedID, "tokyo-01", "maintenance node while disconnected falls back to default online node")
    }

    // MARK: - 6. YGMihomoEngine config generation, fast DNS/sniffer, provider scoping, YGProxyDelay & helpers

    static func testEngineSubscriptionConfigAndHelpers(
        tempRoot: URL,
        scriptURL: URL,
        mihomoURL: URL
    ) async throws {
        let yaml = """
        proxies:
          - name: "🇭🇰 香港 01"
            type: trojan
            server: hk1.example.com
            port: 443
            password: "pw"
        proxy-providers:
          "机场A":
            type: http
            url: "https://provider.example.com/sub.yaml"
            path: "~/providers/sub.yaml"
        rule-providers:
          "规则A":
            type: http
            behavior: domain
            url: "https://provider.example.com/rules.yaml"
            path: "/tmp/rules.yaml"
        proxy-groups:
          - name: "🛑 广告拦截"
            type: select
            proxies: [REJECT, DIRECT]
          - name: "🚀 节点 / 选择"
            type: select
            proxies:
              - "🇭🇰 香港 01"
        rules:
          - AND,((DOMAIN-SUFFIX,openai.com),(DST-PORT,443)),🚀 节点 / 选择
          - DOMAIN-REGEX,^foo,[0-9]+\\.bar\\.com$,🚀 节点 / 选择
          - FINAL,🚀 节点 / 选择
        """

        let parsed = try await YGYAMLImporter.parseSubscriptionData(
            Data(yaml.utf8),
            fileName: "engine-test.yaml",
            scriptURL: scriptURL
        )

        let runtimeDir = tempRoot.appendingPathComponent("runtime", isDirectory: true)
        try FileManager.default.createDirectory(at: runtimeDir, withIntermediateDirectories: true)

        let settings = YGSettings(mode: "rule", proxyEnabled: true, tunEnabled: false, mixedPort: 17894)
        let renderedA = try YGMihomoEngine.renderSubscriptionConfigYAML(
            subscriptionID: "cloud:sub-a",
            parsed: parsed,
            settings: settings,
            customRules: ["DOMAIN-SUFFIX,corp.internal,DIRECT"],
            runtimeDir: runtimeDir,
            controlPlaneURL: "https://yg-vpn.juvymark1.workers.dev"
        )
        let renderedB = try YGMihomoEngine.renderSubscriptionConfigYAML(
            subscriptionID: "cloud:sub-b",
            parsed: parsed,
            settings: settings,
            customRules: [],
            runtimeDir: runtimeDir
        )

        // C1: Clash-equivalent fast UDP DNS, sniffer, tcp-concurrent disabled (prevents IPv4/IPv6 race drift for Google sessions),
        // custom direct control-plane domain allowed DIRECT, while *.workers.dev stays routable via proxy
        try expect(renderedA.contains("tcp-concurrent: false"), "C1: tcp-concurrent must be disabled to avoid exit IP drift")
        try expect(renderedA.contains("store-selected: true"), "C1: subscription mode must persist selected proxies")
        try expect(renderedA.contains("sniffer:\n  enable: true"), "C1: sniffer must be enabled")
        try expect(renderedA.contains("dns:\n  enable: true\n  ipv6: false"), "C1: dns.ipv6 must be false while top-level ipv6 remains true")
        try expect(renderedA.contains("  direct-nameserver:\n    - 223.5.5.5\n    - 119.29.29.29"), "C1: direct-nameserver must use fast UDP DNS")
        try expect(renderedA.contains("    - system"), "C4: direct/proxy nameserver must include system DNS fallback")
        try expect(renderedA.contains("  nameserver-policy:\n"), "C4: DNS must emit nameserver-policy for local/portal domains")
        try expect(renderedA.contains("  nameserver:\n    - 223.5.5.5\n    - 119.29.29.29"), "C1: nameserver must use fast UDP DNS")
        try expect(!renderedA.contains("fallback-filter:"), "C1: must not emit blocking fallback-filter")
        try expect(!renderedA.contains("dns-query#"), "C1: must not emit tunneled DoH DNS")
        try expect(!renderedA.contains("YG-DNS-PROXY"), "C1: must not inject dead YG-DNS-PROXY group")
        try expect(!renderedA.contains("DOMAIN,vpn.zelya.ai,DIRECT"), "C1: connected vpn.zelya.ai must route via proxy for fast CF edge")
        try expect(!renderedA.contains("DOMAIN,yg-vpn.juvymark1.workers.dev,DIRECT"), "C1: public workers.dev control plane must not be forced DIRECT")
        try expectEqual(
            YGMihomoEngine.ensureIPCIDRNoResolve("IP-CIDR,173.245.48.0/20,YG"),
            "IP-CIDR,173.245.48.0/20,YG,no-resolve",
            "C1: IP-CIDR without no-resolve gets no-resolve appended"
        )
        try expectEqual(
            YGMihomoEngine.ensureIPCIDRNoResolve("IP-CIDR6,2606:4700::/32,YG,no-resolve"),
            "IP-CIDR6,2606:4700::/32,YG,no-resolve",
            "C1: IP-CIDR6 already having no-resolve stays unchanged"
        )

        // C3: distinct subscription IDs isolate provider cache directories
        let subdirA = YGMihomoEngine.subscriptionProviderSubdir(for: "cloud:sub-a")
        let subdirB = YGMihomoEngine.subscriptionProviderSubdir(for: "cloud:sub-b")
        try expect(subdirA != subdirB, "C3: distinct subscriptions must get distinct provider subdirs")
        try expect(renderedA.contains("./\(subdirA)/proxy-providers/"), "C3: sub A proxy-providers scoped")
        try expect(renderedA.contains("./\(subdirA)/rule-providers/"), "C3: sub A rule-providers scoped")
        try expect(renderedB.contains("./\(subdirB)/proxy-providers/"), "C3: sub B proxy-providers scoped")

        // C5: YGProxyDelay eliminates double-optional deletion trap
        var delayMap: [String: YGProxyDelay] = [:]
        delayMap["🇭🇰 香港 01"] = .ms(42)
        delayMap["🇯🇵 日本 01"] = .timeout
        try expectEqual(delayMap["🇭🇰 香港 01"]?.milliseconds, 42, "YGProxyDelay.ms reports milliseconds")
        try expectEqual(delayMap["🇭🇰 香港 01"]?.isTimeout, false, "YGProxyDelay.ms is not timeout")
        try expectEqual(delayMap["🇯🇵 日本 01"]?.isTimeout, true, "YGProxyDelay.timeout stays in dictionary (not deleted)")
        try expectEqual(delayMap.count, 2, "both ms and timeout keys exist in dictionary")

        let liveGroup = YGLiveProxyGroupState(
            name: "🚀 节点 / 选择",
            type: "Selector",
            now: "🇭🇰 香港 01",
            all: ["🇭🇰 香港 01"],
            delays: ["🇭🇰 香港 01": 42]
        )
        try expectEqual(liveGroup.delays["🇭🇰 香港 01"], 42, "YGLiveProxyGroupState.delays stores non-optional Int")

        // R4: nested primary chain detection (including cycle guard)
        let chainMap: [String: String] = [
            "🐟 漏网之鱼": "🚀 节点选择",
            "🚀 节点选择": "🇭🇰 香港节点",
            "🇭🇰 香港节点": "HK-01",
            "🤖 OpenAI": "🇺🇸 美国节点",
            "LoopA": "LoopB",
            "LoopB": "LoopA"
        ]
        try expectEqual(
            YGMihomoEngine.isGroupInPrimaryChain(targetGroup: "🇭🇰 香港节点", primaryGroup: "🐟 漏网之鱼", groupNowMap: chainMap),
            true,
            "R4: nested child group in active primary chain must trigger refresh"
        )
        try expectEqual(
            YGMihomoEngine.isGroupInPrimaryChain(targetGroup: "🤖 OpenAI", primaryGroup: "🐟 漏网之鱼", groupNowMap: chainMap),
            false,
            "R4: unrelated branch group should not match primary chain"
        )
        try expectEqual(
            YGMihomoEngine.isGroupInPrimaryChain(targetGroup: "Other", primaryGroup: "LoopA", groupNowMap: chainMap),
            false,
            "R4: cycle in group chain must terminate safely"
        )

        // R5: nonisolated static makeSubscriptionRuleSnapshot handles complex comma rules & preserves real target
        let snapshot = YGMihomoEngine.makeSubscriptionRuleSnapshot(
            subscriptionID: "cloud:sub-a",
            parsed: parsed,
            customRules: ["DOMAIN-SUFFIX,corp.internal,DIRECT"]
        )
        let rules = try await snapshot.rules.value
        try expectEqual(rules.count, 4, "1 custom rule + 3 subscription rules")
        try expectEqual(rules[0].action, .direct, "custom direct rule")
        try expectEqual(rules[1].kind, "AND", "AND rule kind preserved")
        try expect(rules[1].condition.contains("((DOMAIN-SUFFIX,openai.com),(DST-PORT,443))"), "AND condition with comma preserved")
        try expect(rules[1].condition.contains("🚀 节点 / 选择"), "real group target preserved in condition")
        try expectEqual(rules[2].kind, "DOMAIN-REGEX", "DOMAIN-REGEX kind preserved")
        try expect(rules[2].condition.contains("^foo,[0-9]+\\.bar\\.com$"), "DOMAIN-REGEX condition with comma preserved")
        try expectEqual(rules[3].kind, "MATCH", "FINAL normalized to MATCH in snapshot")
        try expect(rules[3].condition.contains("🚀 节点 / 选择"), "MATCH real target preserved")

        // Bonus offline sanity check: validate Mihomo config with embedded yg-mihomo -t (without remote providers)
        if FileManager.default.isExecutableFile(atPath: mihomoURL.path) {
            let offlineParsed = try await YGYAMLImporter.parseSubscriptionData(
                Data(SubscriptionFixtures.minimalValidSubscriptionYAML.utf8),
                fileName: "offline-mihomo.yaml",
                scriptURL: scriptURL
            )
            let offlineConfig = try YGMihomoEngine.renderSubscriptionConfigYAML(
                subscriptionID: "local:mihomo-check",
                parsed: offlineParsed,
                settings: settings,
                customRules: [],
                runtimeDir: runtimeDir
            )
            let cfgFile = runtimeDir.appendingPathComponent("mihomo-test.yaml")
            try Data(offlineConfig.utf8).write(to: cfgFile)
            // Copy bundled GeoData if available so yg-mihomo -t validates offline without network
            let geoDir = mihomoURL.deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
                .appendingPathComponent("Assets/GeoData", isDirectory: true)
            if let items = try? FileManager.default.contentsOfDirectory(at: geoDir, includingPropertiesForKeys: nil) {
                for item in items {
                    let dst = runtimeDir.appendingPathComponent(item.lastPathComponent)
                    if !FileManager.default.fileExists(atPath: dst.path) {
                        try? FileManager.default.copyItem(at: item, to: dst)
                    }
                }
            }
            let check = try runCommand(executable: mihomoURL.path, arguments: ["-t", "-d", runtimeDir.path, "-f", cfgFile.path])
            try expectEqual(
                check.exitCode,
                0,
                "yg-mihomo -t must accept generated fast-DNS subscription config:\n\(check.stdout)\n\(check.stderr)"
            )
        }
    }

    // MARK: - 7. Anti-drift proxy-group ordering, Google auth election & AI clients6 isolation

    private static func decodeTestYAMLScalar(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespaces)
        if trimmed.hasPrefix("\""), trimmed.hasSuffix("\""),
           let data = trimmed.data(using: .utf8),
           let decoded = try? JSONSerialization.jsonObject(with: data, options: [.fragmentsAllowed]) as? String {
            return decoded
        }
        if trimmed.hasPrefix("'"), trimmed.hasSuffix("'"), trimmed.count >= 2 {
            return String(trimmed.dropFirst().dropLast()).replacingOccurrences(of: "''", with: "'")
        }
        return trimmed
    }

    private static func extractRenderedProxyGroups(
        from renderedYAML: String
    ) -> [String: (proxies: [String], hasIncludeAll: Bool)] {
        let lines = renderedYAML.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
        guard let startIdx = lines.firstIndex(of: "proxy-groups:") else { return [:] }
        var result: [String: (proxies: [String], hasIncludeAll: Bool)] = [:]
        var currentName: String?
        var inProxies = false

        for line in lines[(startIdx + 1)...] {
            if !line.isEmpty && !line.hasPrefix(" ") && !line.hasPrefix("#") {
                break
            }
            if line.hasPrefix("  - name:") {
                let name = decodeTestYAMLScalar(String(line.dropFirst("  - name:".count)))
                currentName = name
                inProxies = false
                result[name] = (proxies: [], hasIncludeAll: false)
                continue
            }
            guard let name = currentName else { continue }
            if line == "    proxies:" || line.hasPrefix("    proxies: ") {
                inProxies = true
            } else if inProxies && line.hasPrefix("      - ") {
                let item = decodeTestYAMLScalar(String(line.dropFirst("      - ".count)))
                result[name]?.proxies.append(item)
            } else if line.hasPrefix("    ") && !line.hasPrefix("      ") {
                inProxies = false
                if line == "    include-all: true" || line == "    include-all-proxies: true" {
                    result[name]?.hasIncludeAll = true
                }
            }
        }
        return result
    }

    static func testAntiDriftOrderingAndGoogleAuthIsolation(
        tempRoot: URL,
        scriptURL: URL,
        mihomoURL: URL
    ) async throws {
        // (a) isAirportInfoProxyName
        let infoPseudoNodes = [
            "2.00 G | 500.00 G",
            "120GB / 500GB",
            "50G | 剩余流量",
            "剩余流量: 99GB",
            "剩余流量：456.78 GB",
            "套餐到期：2026-12-31",
            "Expire Date: 2026-12-31",
            "EXP: 2026-08-01",
            "Traffic Reset：12 Days Left",
            "最新网址：sub.example.com",
            "官网地址: https://example.com",
            "防失联导航"
        ]
        for pseudo in infoPseudoNodes {
            try expectEqual(
                YGMihomoEngine.isAirportInfoProxyName(pseudo),
                true,
                "isAirportInfoProxyName should detect pseudo-node: \(pseudo)"
            )
        }
        let normalNodes = [
            "US-10G-01",
            "🇭🇰 Hong Kong 18",
            "JP-GIA-2026",
            "DIRECT",
            "REJECT",
            "🇺🇸 美国 10G IEPL 01",
            "🇸🇬 SG-500M-02",
            ""
        ]
        for real in normalNodes {
            try expectEqual(
                YGMihomoEngine.isAirportInfoProxyName(real),
                false,
                "isAirportInfoProxyName must NOT flag normal/builtin node: \(real)"
            )
        }

        // (b) electGoogleAuthGroupName
        let googlePriorityYAML = """
        proxies:
          - name: "🇭🇰 香港 01"
            type: trojan
            server: hk1.example.com
            port: 443
            password: "pw"
        proxy-groups:
          - name: "🚀 节点选择"
            type: select
            proxies: ["🇭🇰 香港 01"]
          - name: "📞 Google Voice"
            type: select
            proxies: ["🇭🇰 香港 01"]
          - name: "🎓 Google Scholar"
            type: select
            proxies: ["🇭🇰 香港 01"]
          - name: "✨ Gemini"
            type: select
            proxies: ["🇭🇰 香港 01"]
          - name: "🤖 AI"
            type: select
            proxies: ["🇭🇰 香港 01"]
          - name: "🔍 Google"
            type: select
            proxies: ["🚀 节点选择", "🇭🇰 香港 01"]
        rules:
          - MATCH,🚀 节点选择
        """
        let googlePriorityParsed = try await YGYAMLImporter.parseSubscriptionData(
            Data(googlePriorityYAML.utf8),
            fileName: "google-priority.yaml",
            scriptURL: scriptURL
        )
        try expectEqual(
            YGMihomoEngine.electGoogleAuthGroupName(in: googlePriorityParsed),
            "🔍 Google",
            "electGoogleAuthGroupName should pick dedicated Google over Voice/Scholar/Gemini/AI"
        )

        let googleCNYAML = """
        proxies:
          - name: "🇭🇰 香港 01"
            type: trojan
            server: hk1.example.com
            port: 443
            password: "pw"
        proxy-groups:
          - name: "🚀 节点选择"
            type: select
            proxies: ["🇭🇰 香港 01"]
          - name: "Google Voice"
            type: select
            proxies: ["🇭🇰 香港 01"]
          - name: "🌐 谷歌服务"
            type: select
            proxies: ["🚀 节点选择", "🇭🇰 香港 01"]
          - name: "AI"
            type: select
            proxies: ["🇭🇰 香港 01"]
        rules:
          - MATCH,🚀 节点选择
        """
        let googleCNParsed = try await YGYAMLImporter.parseSubscriptionData(
            Data(googleCNYAML.utf8),
            fileName: "google-cn.yaml",
            scriptURL: scriptURL
        )
        try expectEqual(
            YGMihomoEngine.electGoogleAuthGroupName(in: googleCNParsed),
            "🌐 谷歌服务",
            "electGoogleAuthGroupName should pick 谷歌服务"
        )

        let noDedicatedGoogleYAML = """
        proxies:
          - name: "🇭🇰 香港 01"
            type: trojan
            server: hk1.example.com
            port: 443
            password: "pw"
        proxy-groups:
          - name: "🚀 节点选择"
            type: select
            proxies: ["🇭🇰 香港 01"]
          - name: "Google"
            type: select
            proxies: [DIRECT, REJECT]
          - name: "Google Voice"
            type: select
            proxies: ["🇭🇰 香港 01"]
          - name: "Google Scholar"
            type: select
            proxies: ["🇭🇰 香港 01"]
          - name: "Google AI"
            type: select
            proxies: ["🇭🇰 香港 01"]
          - name: "Gemini"
            type: select
            proxies: ["🇭🇰 香港 01"]
          - name: "AI"
            type: select
            proxies: ["🇭🇰 香港 01"]
        rules:
          - MATCH,🚀 节点选择
        """
        let noDedicatedGoogleParsed = try await YGYAMLImporter.parseSubscriptionData(
            Data(noDedicatedGoogleYAML.utf8),
            fileName: "no-google.yaml",
            scriptURL: scriptURL
        )
        try expectEqual(
            YGMihomoEngine.electGoogleAuthGroupName(in: noDedicatedGoogleParsed),
            nil,
            "electGoogleAuthGroupName must NOT mis-select Voice/Scholar/Gemini/AI or unroutable Google"
        )

        // (c) rewriteSubscriptionProxyGroupsYAML + (d) googleAuthSessionRules & AI isolation
        let runtimeDir = tempRoot.appendingPathComponent("anti-drift-runtime", isDirectory: true)
        try FileManager.default.createDirectory(at: runtimeDir, withIntermediateDirectories: true)
        let settings = YGSettings(mode: "rule", proxyEnabled: true, tunEnabled: false, mixedPort: 17894)

        let fullSubYAML = """
        proxies:
          - name: "2.00 G | 500.00 G"
            type: trojan
            server: info1.example.com
            port: 443
            password: "pw"
          - name: "剩余流量: 99GB"
            type: trojan
            server: info2.example.com
            port: 443
            password: "pw"
          - name: "🇭🇰 香港 01"
            type: trojan
            server: hk1.example.com
            port: 443
            password: "pw"
          - name: "🇯🇵 日本 01"
            type: trojan
            server: jp1.example.com
            port: 443
            password: "pw"
          - name: "🇺🇸 美国 01"
            type: trojan
            server: us1.example.com
            port: 443
            password: "pw"
        proxy-groups:
          - name: "🚀 节点选择"
            type: select
            proxies:
              - "2.00 G | 500.00 G"
              - "剩余流量: 99GB"
              - "🇭🇰 香港 01"
              - "🇯🇵 日本 01"
              - "🇺🇸 美国 01"
          - name: "🔍 Google"
            type: select
            proxies:
              - "剩余流量: 99GB"
              - "🇺🇸 美国 01"
              - "🚀 节点选择"
              - "🇭🇰 香港 01"
          - name: "📺 YouTube"
            type: select
            proxies:
              - "🇯🇵 日本 01"
              - "🔍 Google"
              - "🚀 节点选择"
          - name: "🎓 Google Scholar"
            type: select
            proxies:
              - "🇭🇰 香港 01"
              - "🇺🇸 美国 01"
              - "🚀 节点选择"
          - name: "🤖 AI"
            type: select
            proxies:
              - "🇺🇸 美国 01"
              - "🇯🇵 日本 01"
        rules:
          - DOMAIN,alkalimakersuite-pa.clients6.google.com,🤖 AI
          - DOMAIN,geminiweb-pa.clients6.google.com,🤖 AI
          - DOMAIN-SUFFIX,google.com,🔍 Google
          - MATCH,🚀 节点选择
        """
        let fullParsed = try await YGYAMLImporter.parseSubscriptionData(
            Data(fullSubYAML.utf8),
            fileName: "anti-drift.yaml",
            scriptURL: scriptURL
        )

        // (c1) Without saved selections: info pseudo-nodes demoted to end; Google/YouTube/Scholar align to primary
        let renderedDefault = try YGMihomoEngine.renderSubscriptionConfigYAML(
            subscriptionID: "local:anti-drift",
            parsed: fullParsed,
            settings: settings,
            customRules: [],
            runtimeDir: runtimeDir,
            savedGroupSelections: [:]
        )
        let defaultGroups = extractRenderedProxyGroups(from: renderedDefault)
        try expectEqual(
            defaultGroups["🚀 节点选择"]?.proxies,
            ["🇭🇰 香港 01", "🇯🇵 日本 01", "🇺🇸 美国 01", "2.00 G | 500.00 G", "剩余流量: 99GB"],
            "c1: airport info pseudo-nodes must be demoted to tail while real nodes stay at front"
        )
        try expectEqual(
            defaultGroups["🔍 Google"]?.proxies.first,
            "🚀 节点选择",
            "c1: unsaved Google group should align with primary group"
        )
        try expectEqual(
            defaultGroups["🔍 Google"]?.proxies.last,
            "剩余流量: 99GB",
            "c1: airport info pseudo-node in Google group must be demoted to tail"
        )
        try expectEqual(
            defaultGroups["📺 YouTube"]?.proxies.first,
            "🚀 节点选择",
            "c1: unsaved YouTube should align with primary group when Google has no explicit selection"
        )
        try expectEqual(
            defaultGroups["🎓 Google Scholar"]?.proxies.first,
            "🚀 节点选择",
            "c1: unsaved Scholar should align with primary group when Google has no explicit selection"
        )

        // (c2) With saved selections: saved proxy promoted to index 0; YouTube/Scholar follow explicit Google selection
        let renderedSaved = try YGMihomoEngine.renderSubscriptionConfigYAML(
            subscriptionID: "local:anti-drift",
            parsed: fullParsed,
            settings: settings,
            customRules: [],
            runtimeDir: runtimeDir,
            savedGroupSelections: [
                "🚀 节点选择": "🇯🇵 日本 01",
                "🔍 Google": "🇺🇸 美国 01"
            ]
        )
        let savedGroups = extractRenderedProxyGroups(from: renderedSaved)
        try expectEqual(
            savedGroups["🚀 节点选择"]?.proxies.first,
            "🇯🇵 日本 01",
            "c2: saved primary selection must be promoted to index 0"
        )
        try expectEqual(
            savedGroups["🚀 节点选择"]?.proxies.suffix(2).map { $0 },
            ["2.00 G | 500.00 G", "剩余流量: 99GB"],
            "c2: airport info nodes remain demoted at tail after promotion"
        )
        try expectEqual(
            savedGroups["🔍 Google"]?.proxies.first,
            "🇺🇸 美国 01",
            "c2: saved Google selection must be promoted to index 0"
        )
        try expectEqual(
            savedGroups["📺 YouTube"]?.proxies.first,
            "🔍 Google",
            "c2: YouTube should follow explicit Google group when Google is a member"
        )
        try expectEqual(
            savedGroups["🎓 Google Scholar"]?.proxies.first,
            "🇺🇸 美国 01",
            "c2: Scholar without Google member should follow Google's selected exit node"
        )

        // (c3) Cycle protection: direct wouldCreateGroupCycle + end-to-end rewrite guard
        try expectEqual(
            YGMihomoEngine.wouldCreateGroupCycle(group: "A", candidate: "A", chosenFirstByGroup: [:]),
            true,
            "wouldCreateGroupCycle detects self loop"
        )
        try expectEqual(
            YGMihomoEngine.wouldCreateGroupCycle(group: "A", candidate: "B", chosenFirstByGroup: ["B": "A"]),
            true,
            "wouldCreateGroupCycle detects 2-node loop"
        )
        try expectEqual(
            YGMihomoEngine.wouldCreateGroupCycle(group: "A", candidate: "B", chosenFirstByGroup: ["B": "C", "C": "A"]),
            true,
            "wouldCreateGroupCycle detects 3-node loop"
        )
        try expectEqual(
            YGMihomoEngine.wouldCreateGroupCycle(group: "A", candidate: "B", chosenFirstByGroup: ["B": "HK-01"]),
            false,
            "wouldCreateGroupCycle permits acyclic chain"
        )

        let cycleYAML = """
        proxies:
          - name: "🇭🇰 香港 01"
            type: trojan
            server: hk1.example.com
            port: 443
            password: "pw"
          - name: "🇺🇸 美国 01"
            type: trojan
            server: us1.example.com
            port: 443
            password: "pw"
        proxy-groups:
          - name: "🚀 节点选择"
            type: select
            proxies:
              - "🇭🇰 香港 01"
              - "🔍 Google"
          - name: "🔍 Google"
            type: select
            proxies:
              - "🇺🇸 美国 01"
              - "🚀 节点选择"
        rules:
          - MATCH,🚀 节点选择
        """
        let cycleParsed = try await YGYAMLImporter.parseSubscriptionData(
            Data(cycleYAML.utf8),
            fileName: "cycle-guard.yaml",
            scriptURL: scriptURL
        )
        let renderedCycleSafe = try YGMihomoEngine.renderSubscriptionConfigYAML(
            subscriptionID: "local:cycle",
            parsed: cycleParsed,
            settings: settings,
            customRules: [],
            runtimeDir: runtimeDir,
            savedGroupSelections: ["🚀 节点选择": "🔍 Google"]
        )
        let cycleGroups = extractRenderedProxyGroups(from: renderedCycleSafe)
        try expectEqual(
            cycleGroups["🚀 节点选择"]?.proxies.first,
            "🔍 Google",
            "c3: primary points to Google as saved"
        )
        try expectEqual(
            cycleGroups["🔍 Google"]?.proxies.first,
            "🇺🇸 美国 01",
            "c3: Google must NOT point back to primary and create a mutual cycle"
        )

        // (c4) include-all: true with airport info pseudo-node as first preview member
        let includeAllInfoYAML = """
        proxies:
          - name: "剩余流量: 99GB"
            type: trojan
            server: info.example.com
            port: 443
            password: "pw"
          - name: "Expire Date: 2026-12-31"
            type: trojan
            server: exp.example.com
            port: 443
            password: "pw"
          - name: "🇭🇰 香港 01"
            type: trojan
            server: hk1.example.com
            port: 443
            password: "pw"
          - name: "🇯🇵 日本 01"
            type: trojan
            server: jp1.example.com
            port: 443
            password: "pw"
        proxy-groups:
          - name: "🚀 节点选择"
            type: select
            include-all: true
        rules:
          - MATCH,🚀 节点选择
        """
        let includeAllParsed = try await YGYAMLImporter.parseSubscriptionData(
            Data(includeAllInfoYAML.utf8),
            fileName: "include-all-info.yaml",
            scriptURL: scriptURL
        )
        let renderedIncludeAll = try YGMihomoEngine.renderSubscriptionConfigYAML(
            subscriptionID: "local:include-all",
            parsed: includeAllParsed,
            settings: settings,
            customRules: [],
            runtimeDir: runtimeDir
        )
        let includeAllGroups = extractRenderedProxyGroups(from: renderedIncludeAll)
        try expectEqual(
            includeAllGroups["🚀 节点选择"]?.hasIncludeAll,
            true,
            "c4: include-all: true must be preserved"
        )
        try expectEqual(
            includeAllGroups["🚀 节点选择"]?.proxies.first,
            "🇭🇰 香港 01",
            "c4: include-all group with info pseudo-node first must insert first non-info node into proxies"
        )

        // (d) googleAuthSessionRules exact DOMAIN pinning & AI clients6 isolation
        try expect(
            renderedDefault.contains("\"DOMAIN,accounts.google.com,🔍 Google\""),
            "d: must inject exact DOMAIN rule for accounts.google.com pinned to Google group"
        )
        try expect(
            renderedDefault.contains("\"DOMAIN,oauth2.googleapis.com,🔍 Google\""),
            "d: must inject exact DOMAIN rule for oauth2.googleapis.com"
        )
        try expect(
            renderedDefault.contains("\"DOMAIN,oauthaccountmanager.googleapis.com,🔍 Google\""),
            "d: must inject exact DOMAIN rule for oauthaccountmanager.googleapis.com"
        )
        try expect(
            renderedDefault.contains("\"DOMAIN,myaccount.google.com,🔍 Google\""),
            "d: must inject exact DOMAIN rule for myaccount.google.com"
        )
        try expect(
            renderedDefault.contains("\"DOMAIN,apis.google.com,🔍 Google\""),
            "d: must inject exact DOMAIN rule for apis.google.com"
        )
        try expect(
            renderedDefault.contains("\"DOMAIN,ssl.gstatic.com,🔍 Google\""),
            "d: must inject exact DOMAIN rule for ssl.gstatic.com"
        )
        try expect(
            renderedDefault.contains("\"DOMAIN,www.gstatic.com,🔍 Google\""),
            "d: must inject exact DOMAIN rule for www.gstatic.com"
        )
        for index in 1...6 {
            try expect(
                renderedDefault.contains("\"DOMAIN,clients\(index).google.com,🔍 Google\""),
                "d: must inject exact DOMAIN rule for clients\(index).google.com"
            )
            try expect(
                !renderedDefault.contains("DOMAIN-SUFFIX,clients\(index).google.com"),
                "d: must NOT inject wildcard DOMAIN-SUFFIX for clients\(index).google.com (would hijack Gemini/AI Studio)"
            )
        }
        try expect(
            renderedDefault.contains("\"DOMAIN,alkalimakersuite-pa.clients6.google.com,🤖 AI\""),
            "d: subscription AI rule for alkalimakersuite-pa.clients6.google.com must remain intact"
        )
        try expect(
            renderedDefault.contains("\"DOMAIN,geminiweb-pa.clients6.google.com,🤖 AI\""),
            "d: subscription AI rule for geminiweb-pa.clients6.google.com must remain intact"
        )

        if FileManager.default.isExecutableFile(atPath: mihomoURL.path) {
            let geoDir = mihomoURL.deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
                .appendingPathComponent("Assets/GeoData", isDirectory: true)
            if let items = try? FileManager.default.contentsOfDirectory(at: geoDir, includingPropertiesForKeys: nil) {
                for item in items {
                    let dst = runtimeDir.appendingPathComponent(item.lastPathComponent)
                    if !FileManager.default.fileExists(atPath: dst.path) {
                        try? FileManager.default.copyItem(at: item, to: dst)
                    }
                }
            }
            for (name, yamlText) in [("anti-drift-default.yaml", renderedDefault), ("anti-drift-include-all.yaml", renderedIncludeAll)] {
                let cfgFile = runtimeDir.appendingPathComponent(name)
                try Data(yamlText.utf8).write(to: cfgFile)
                let check = try runCommand(executable: mihomoURL.path, arguments: ["-t", "-d", runtimeDir.path, "-f", cfgFile.path])
                try expectEqual(
                    check.exitCode,
                    0,
                    "yg-mihomo -t must accept \(name):\n\(check.stdout)\n\(check.stderr)"
                )
            }
        }
    }

    // MARK: - 8. Scoped connection closing & selected cache owner token

    private final class MockUnixHTTPServer: @unchecked Sendable {
        let socketPath: String
        private let listenFD: Int32
        private let lock = NSLock()
        private var stopped = false
        private var recordedRequests: [String] = []
        private let handler: (String, String) -> (status: Int, body: String)

        init(socketPath: String, handler: @escaping (String, String) -> (status: Int, body: String)) throws {
            self.socketPath = socketPath
            self.handler = handler
            Darwin.unlink(socketPath)
            let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
            guard fd >= 0 else {
                throw TestFailure(description: "MockUnixHTTPServer socket() failed: errno \(errno)")
            }
            var tv = timeval(tv_sec: 1, tv_usec: 0)
            _ = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

            var addr = sockaddr_un()
            addr.sun_family = sa_family_t(AF_UNIX)
            let pathBytes = Array(socketPath.utf8)
            let maxLen = MemoryLayout.size(ofValue: addr.sun_path)
            guard pathBytes.count < maxLen else {
                Darwin.close(fd)
                throw TestFailure(description: "MockUnixHTTPServer path too long: \(socketPath)")
            }
            withUnsafeMutablePointer(to: &addr.sun_path) { ptr in
                ptr.withMemoryRebound(to: UInt8.self, capacity: maxLen) { dest in
                    for (i, b) in pathBytes.enumerated() { dest[i] = b }
                    dest[pathBytes.count] = 0
                }
            }
            addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
            let bindRC = withUnsafePointer(to: &addr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
                }
            }
            guard bindRC == 0, Darwin.listen(fd, 16) == 0 else {
                let err = errno
                Darwin.close(fd)
                Darwin.unlink(socketPath)
                throw TestFailure(description: "MockUnixHTTPServer bind/listen failed: errno \(err)")
            }
            self.listenFD = fd
            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                self?.acceptLoop()
            }
        }

        private func isStopped() -> Bool {
            lock.lock()
            defer { lock.unlock() }
            return stopped
        }

        func requests() -> [String] {
            lock.lock()
            defer { lock.unlock() }
            return recordedRequests
        }

        func stop() {
            lock.lock()
            if stopped {
                lock.unlock()
                return
            }
            stopped = true
            lock.unlock()
            _ = Darwin.shutdown(listenFD, SHUT_RDWR)
            Darwin.close(listenFD)
            Darwin.unlink(socketPath)
        }

        private func acceptLoop() {
            while !isStopped() {
                let clientFD = Darwin.accept(listenFD, nil, nil)
                if clientFD < 0 {
                    if errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK {
                        continue
                    }
                    break
                }
                var tv = timeval(tv_sec: 1, tv_usec: 0)
                _ = setsockopt(clientFD, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
                var buf = [UInt8](repeating: 0, count: 4096)
                let n = Darwin.read(clientFD, &buf, buf.count)
                if n > 0, let reqText = String(bytes: buf.prefix(n), encoding: .utf8) {
                    let firstLine = reqText.components(separatedBy: "\r\n").first ?? ""
                    let parts = firstLine.split(separator: " ")
                    let method = parts.count >= 1 ? String(parts[0]) : ""
                    let path = parts.count >= 2 ? String(parts[1]) : ""
                    lock.lock()
                    recordedRequests.append("\(method) \(path)")
                    lock.unlock()
                    let resp = handler(method, path)
                    let bodyBytes = Array(resp.body.utf8)
                    let header = "HTTP/1.1 \(resp.status) OK\r\nContent-Length: \(bodyBytes.count)\r\nConnection: close\r\n\r\n"
                    let payload = Array(header.utf8) + bodyBytes
                    payload.withUnsafeBytes { raw in
                        if let base = raw.baseAddress {
                            _ = Darwin.write(clientFD, base, raw.count)
                        }
                    }
                }
                Darwin.close(clientFD)
            }
        }
    }

    static func testScopedConnectionIsolationAndCacheOwnerToken() async throws {
        // (e) connectionIDsMatchingGroup / connectionIDsMatchingGroups
        let sampleConnectionsJSON = Data("""
        {
          "downloadTotal": 1024,
          "uploadTotal": 512,
          "connections": [
            { "id": "conn-google-1", "chains": ["HK-01", "Google", "Proxy"] },
            { "id": "conn-google-2", "chains": ["JP-01", "Google", "Proxy"] },
            { "id": "conn-google-2", "chains": ["JP-01", "Google", "Proxy"] },
            { "id": "conn-gvoice-1", "chains": ["US-01", "Google Voice", "Proxy"] },
            { "id": "conn-bili-1", "chains": ["CN-01", "Bilibili"] },
            { "id": "conn-direct-1", "chains": ["DIRECT"] },
            { "id": "", "chains": ["HK-01", "Google"] },
            { "id": "   ", "chains": ["HK-01", "Google"] }
          ]
        }
        """.utf8)

        try expectEqual(
            YGMihomoEngine.connectionIDsMatchingGroup("Bilibili", from: sampleConnectionsJSON),
            ["conn-bili-1"],
            "e: switching Bilibili must match ONLY Bilibili connections"
        )
        try expectEqual(
            YGMihomoEngine.connectionIDsMatchingGroup("Google", from: sampleConnectionsJSON),
            ["conn-google-1", "conn-google-2"],
            "e: switching Google must match ONLY exact Google connections (deduped, no Google Voice/Bilibili/DIRECT/empty IDs)"
        )
        try expectEqual(
            YGMihomoEngine.connectionIDsMatchingGroup("Proxy", from: sampleConnectionsJSON),
            ["conn-google-1", "conn-google-2", "conn-gvoice-1"],
            "e: switching Proxy matches all connections routed through Proxy, excluding Bilibili & DIRECT"
        )
        try expectEqual(
            YGMihomoEngine.connectionIDsMatchingGroup("DIRECT", from: sampleConnectionsJSON),
            ["conn-direct-1"],
            "e: exact match works for DIRECT"
        )
        try expectEqual(
            YGMihomoEngine.connectionIDsMatchingGroup("UnrelatedGroup", from: sampleConnectionsJSON),
            [],
            "e: unrelated group matches zero connections"
        )
        try expectEqual(
            YGMihomoEngine.connectionIDsMatchingGroup("", from: sampleConnectionsJSON),
            [],
            "e: empty group name matches zero connections"
        )
        try expectEqual(
            YGMihomoEngine.connectionIDsMatchingGroups(["Bilibili", "Google Voice"], from: sampleConnectionsJSON),
            ["conn-gvoice-1", "conn-bili-1"],
            "e: multi-group helper matches union of requested groups in order"
        )

        // Tolerate empty, null, and corrupted JSON safely
        for malformed in [
            Data(),
            Data("{}".utf8),
            Data("{\"connections\":null}".utf8),
            Data("{\"connections\":[]}".utf8),
            Data("{not-valid-json".utf8)
        ] {
            try expectEqual(
                YGMihomoEngine.connectionIDsMatchingGroup("Google", from: malformed),
                [],
                "e: malformed or empty /connections JSON must safely return []"
            )
        }

        // End-to-end AF_UNIX check of closeConnections:
        // 1) Scoped DELETE only for matched IDs, percent-encoding '/', ignoring 404, never calling global DELETE /connections
        let sockPath1 = "/tmp/yg-c1-\(UUID().uuidString.prefix(8)).sock"
        let mockJSON = """
        {"connections":[
          {"id":"id-bili-ok","chains":["CN-01","Bilibili"]},
          {"id":"id/with/slash","chains":["CN-02","Bilibili"]},
          {"id":"id-bili-gone","chains":["CN-03","Bilibili"]},
          {"id":"id-ssh-keep","chains":["HK-01","Proxy"]},
          {"id":"id-direct-keep","chains":["DIRECT"]}
        ]}
        """
        let server1 = try MockUnixHTTPServer(socketPath: sockPath1) { method, path in
            if method == "GET" && path == "/connections" {
                return (200, mockJSON)
            }
            if method == "DELETE" && path == "/connections/id-bili-gone" {
                return (404, "{\"message\":\"not found\"}")
            }
            if method == "DELETE" && path.hasPrefix("/connections/") {
                return (204, "")
            }
            return (500, "{\"message\":\"unexpected\"}")
        }
        defer { server1.stop() }

        let warn1 = await YGMihomoEngine.closeConnections(socketPath: sockPath1, matchingGroup: "Bilibili")
        try expectEqual(warn1, nil, "e: 204 and 404 per-connection deletes must return nil warning")
        let reqs1 = Set(server1.requests())
        try expect(reqs1.contains("GET /connections"), "e: must query GET /connections first")
        try expect(reqs1.contains("DELETE /connections/id-bili-ok"), "e: must close matched Bilibili connection")
        try expect(reqs1.contains("DELETE /connections/id%2Fwith%2Fslash"), "e: must percent-encode '/' in connection ID")
        try expect(reqs1.contains("DELETE /connections/id-bili-gone"), "e: must attempt delete for 404 connection")
        try expect(!reqs1.contains("DELETE /connections"), "e: must NEVER issue global DELETE /connections")
        try expect(!reqs1.contains("DELETE /connections/id-ssh-keep"), "e: must NOT close unrelated Proxy connection")
        try expect(!reqs1.contains("DELETE /connections/id-direct-keep"), "e: must NOT close unrelated DIRECT connection")

        // 2) GET /connections non-2xx returns warning and NEVER falls back to global DELETE /connections
        let sockPath2 = "/tmp/yg-c2-\(UUID().uuidString.prefix(8)).sock"
        let server2 = try MockUnixHTTPServer(socketPath: sockPath2) { _, _ in
            (500, "{\"message\":\"internal error\"}")
        }
        defer { server2.stop() }

        let warn2 = await YGMihomoEngine.closeConnections(socketPath: sockPath2, matchingGroup: "Bilibili")
        try expect(warn2?.contains("HTTP 500") == true, "e: GET /connections HTTP 500 must return warning")
        try expectEqual(
            server2.requests(),
            ["GET /connections"],
            "e: GET /connections failure must NOT fall back to global DELETE /connections"
        )

        // 3) Per-connection DELETE non-2xx/404 failure is aggregated into warning
        let sockPath3 = "/tmp/yg-c3-\(UUID().uuidString.prefix(8)).sock"
        let server3 = try MockUnixHTTPServer(socketPath: sockPath3) { method, path in
            if method == "GET" && path == "/connections" {
                return (200, "{\"connections\":[{\"id\":\"id-fail\",\"chains\":[\"CN-01\",\"Bilibili\"]}]}")
            }
            return (503, "{\"message\":\"unavailable\"}")
        }
        defer { server3.stop() }

        let warn3 = await YGMihomoEngine.closeConnections(socketPath: sockPath3, matchingGroup: "Bilibili")
        try expect(warn3?.contains("HTTP 503") == true, "e: per-connection DELETE 503 must be reported in warning")
        try expect(
            !server3.requests().contains("DELETE /connections"),
            "e: per-connection DELETE error must NOT trigger global DELETE /connections"
        )

        // (f) makeSelectedCacheOwnerToken
        let tokenOrder1 = YGMihomoEngine.makeSelectedCacheOwnerToken(
            subscriptionID: "cloud:sub-1",
            primaryGroup: "🚀 节点选择",
            savedSelections: [
                "🚀 节点选择": "🇭🇰 香港 01",
                "🔍 Google": "🇺🇸 美国 01",
                "🤖 AI": "🇯🇵 日本 01"
            ]
        )
        let tokenOrder2 = YGMihomoEngine.makeSelectedCacheOwnerToken(
            subscriptionID: "cloud:sub-1",
            primaryGroup: "🚀 节点选择",
            savedSelections: Dictionary(uniqueKeysWithValues: [
                ("🤖 AI", "🇯🇵 日本 01"),
                ("🔍 Google", "🇺🇸 美国 01"),
                ("🚀 节点选择", "🇭🇰 香港 01")
            ])
        )
        try expectEqual(tokenOrder1.count, 64, "f: token should be a 64-char SHA-256 hex digest")
        try expectEqual(tokenOrder1, tokenOrder2, "f: token must be deterministic and dictionary-order independent")

        let tokenWithEmpties = YGMihomoEngine.makeSelectedCacheOwnerToken(
            subscriptionID: "cloud:sub-1",
            primaryGroup: "🚀 节点选择",
            savedSelections: ["": "ignored", "🔍 Google": ""]
        )
        let tokenEmptySelections = YGMihomoEngine.makeSelectedCacheOwnerToken(
            subscriptionID: "cloud:sub-1",
            primaryGroup: "🚀 节点选择",
            savedSelections: [:]
        )
        try expectEqual(tokenWithEmpties, tokenEmptySelections, "f: empty keys/values should not alter token")

        let tokenDiffSub = YGMihomoEngine.makeSelectedCacheOwnerToken(
            subscriptionID: "cloud:sub-2",
            primaryGroup: "🚀 节点选择",
            savedSelections: [
                "🚀 节点选择": "🇭🇰 香港 01",
                "🔍 Google": "🇺🇸 美国 01",
                "🤖 AI": "🇯🇵 日本 01"
            ]
        )
        let tokenDiffPrimary = YGMihomoEngine.makeSelectedCacheOwnerToken(
            subscriptionID: "cloud:sub-1",
            primaryGroup: "Proxy",
            savedSelections: [
                "🚀 节点选择": "🇭🇰 香港 01",
                "🔍 Google": "🇺🇸 美国 01",
                "🤖 AI": "🇯🇵 日本 01"
            ]
        )
        let tokenDiffSelection = YGMihomoEngine.makeSelectedCacheOwnerToken(
            subscriptionID: "cloud:sub-1",
            primaryGroup: "🚀 节点选择",
            savedSelections: [
                "🚀 节点选择": "🇯🇵 日本 01",
                "🔍 Google": "🇺🇸 美国 01",
                "🤖 AI": "🇯🇵 日本 01"
            ]
        )
        try expect(tokenOrder1 != tokenDiffSub, "f: changing subscriptionID must change token")
        try expect(tokenOrder1 != tokenDiffPrimary, "f: changing primaryGroup must change token")
        try expect(tokenOrder1 != tokenDiffSelection, "f: changing saved selection must change token")
    }

    // MARK: - 9. subscriptionUpdateRequiresReconnect & cold-start disk baseline

    @MainActor
    static func testSubscriptionUpdateRequiresReconnect(tempRoot: URL, scriptURL: URL) async throws {
        func makeProxy(_ name: String, server: String = "hk1.example.com", port: Int = 443, password: String = "pw") -> YGYAMLImportedProxy {
            YGYAMLImportedProxy(
                name: name,
                proxyName: name,
                type: "trojan",
                server: server,
                port: port,
                proxyYAML: "  - name: \"\(name)\"\n    type: trojan\n    server: \"\(server)\"\n    port: \(port)\n    password: \"\(password)\""
            )
        }

        func makeParsed(
            proxies: [YGYAMLImportedProxy],
            groupProxies: [String],
            rawRules: [String] = ["DOMAIN-SUFFIX,google.com,🚀 节点选择", "MATCH,🚀 节点选择"],
            ruleProvidersYAML: String? = nil
        ) -> YGYAMLSubscriptionParseResult {
            YGYAMLSubscriptionParseResult(
                fileName: "sub.yaml",
                proxies: proxies,
                proxiesYAML: "",
                proxyGroups: [
                    YGYAMLProxyGroup(name: "🚀 节点选择", type: "select", proxies: groupProxies)
                ],
                proxyGroupsYAML: "",
                proxyProvidersYAML: nil,
                ruleProvidersYAML: ruleProvidersYAML,
                rawRules: rawRules,
                skippedProxyCount: 0,
                skippedRuleCount: 0
            )
        }

        let hk1 = makeProxy("🇭🇰 香港 01", server: "hk1.example.com")
        let jp1 = makeProxy("🇯🇵 日本 01", server: "jp1.example.com")
        let sg1 = makeProxy("🇸🇬 新加坡 01", server: "sg1.example.com")
        let infoOld = makeProxy("2.00 G | 500.00 G", server: "info.example.com")
        let infoNew = makeProxy("3.50 G | 500.00 G", server: "info.example.com")

        let base = makeParsed(
            proxies: [infoOld, hk1, jp1],
            groupProxies: [infoOld.proxyName, hk1.proxyName, jp1.proxyName]
        )
        let savedSelections = ["🚀 节点选择": "🇭🇰 香港 01"]
        let liveSelections = ["🚀 节点选择": "🇭🇰 香港 01"]

        // 1. Pure airport info pseudo-node rename -> false (both with explicit selection and default fallback)
        let infoRenamed = makeParsed(
            proxies: [infoNew, hk1, jp1],
            groupProxies: [infoNew.proxyName, hk1.proxyName, jp1.proxyName]
        )
        try expectEqual(
            YGSubscriptionStore.subscriptionUpdateRequiresReconnect(
                previous: base,
                updated: infoRenamed,
                savedSelections: savedSelections,
                liveGroupSelections: liveSelections
            ),
            false,
            "pure airport info pseudo-node rename with unchanged selection/rules must NOT require reconnect"
        )
        try expectEqual(
            YGSubscriptionStore.subscriptionUpdateRequiresReconnect(
                previous: base,
                updated: infoRenamed,
                savedSelections: [:],
                liveGroupSelections: [:]
            ),
            false,
            "pure airport info pseudo-node rename without explicit selection must NOT require reconnect"
        )

        // 2. rawRules changed -> true (even when proxies & groups are identical)
        let rulesChanged = makeParsed(
            proxies: [infoOld, hk1, jp1],
            groupProxies: [infoOld.proxyName, hk1.proxyName, jp1.proxyName],
            rawRules: [
                "DOMAIN-SUFFIX,openai.com,🚀 节点选择",
                "DOMAIN-SUFFIX,google.com,🚀 节点选择",
                "MATCH,🚀 节点选择"
            ]
        )
        try expectEqual(
            YGSubscriptionStore.subscriptionUpdateRequiresReconnect(
                previous: base,
                updated: rulesChanged,
                savedSelections: savedSelections,
                liveGroupSelections: liveSelections
            ),
            true,
            "rawRules change must require reconnect"
        )

        // 3. ruleProvidersYAML changed -> true (nil -> non-empty and content update)
        let ruleProviderAdded = makeParsed(
            proxies: [infoOld, hk1, jp1],
            groupProxies: [infoOld.proxyName, hk1.proxyName, jp1.proxyName],
            ruleProvidersYAML: "rule-providers:\n  apple:\n    type: http\n    behavior: domain\n    url: \"https://rules.example.com/apple-v1.yaml\"\n"
        )
        let ruleProviderUpdated = makeParsed(
            proxies: [infoOld, hk1, jp1],
            groupProxies: [infoOld.proxyName, hk1.proxyName, jp1.proxyName],
            ruleProvidersYAML: "rule-providers:\n  apple:\n    type: http\n    behavior: domain\n    url: \"https://rules.example.com/apple-v2.yaml\"\n"
        )
        try expectEqual(
            YGSubscriptionStore.subscriptionUpdateRequiresReconnect(
                previous: base,
                updated: ruleProviderAdded,
                savedSelections: savedSelections,
                liveGroupSelections: liveSelections
            ),
            true,
            "adding ruleProvidersYAML must require reconnect"
        )
        try expectEqual(
            YGSubscriptionStore.subscriptionUpdateRequiresReconnect(
                previous: ruleProviderAdded,
                updated: ruleProviderUpdated,
                savedSelections: savedSelections,
                liveGroupSelections: liveSelections
            ),
            true,
            "modifying ruleProvidersYAML must require reconnect"
        )

        // 4. Currently selected proxy deleted or mutated -> true
        let selectedDeleted = makeParsed(
            proxies: [infoOld, jp1],
            groupProxies: [infoOld.proxyName, jp1.proxyName]
        )
        try expectEqual(
            YGSubscriptionStore.subscriptionUpdateRequiresReconnect(
                previous: base,
                updated: selectedDeleted,
                savedSelections: savedSelections,
                liveGroupSelections: liveSelections
            ),
            true,
            "deleting currently selected proxy must require reconnect"
        )

        let hk1Mutated = makeProxy("🇭🇰 香港 01", server: "hk1-new.example.com")
        let selectedMutated = makeParsed(
            proxies: [infoOld, hk1Mutated, jp1],
            groupProxies: [infoOld.proxyName, hk1Mutated.proxyName, jp1.proxyName]
        )
        try expectEqual(
            YGSubscriptionStore.subscriptionUpdateRequiresReconnect(
                previous: base,
                updated: selectedMutated,
                savedSelections: savedSelections,
                liveGroupSelections: liveSelections
            ),
            true,
            "mutating currently selected proxy config must require reconnect"
        )

        // 5. Adding unselected proxy while rules unchanged -> false
        let unselectedAdded = makeParsed(
            proxies: [infoOld, hk1, jp1, sg1],
            groupProxies: [infoOld.proxyName, hk1.proxyName, jp1.proxyName, sg1.proxyName]
        )
        try expectEqual(
            YGSubscriptionStore.subscriptionUpdateRequiresReconnect(
                previous: base,
                updated: unselectedAdded,
                savedSelections: savedSelections,
                liveGroupSelections: liveSelections
            ),
            false,
            "adding an unselected proxy without rule changes must NOT require reconnect"
        )

        // 6. Cold-start reconcileCloudSubscriptions (empty parseCache) captures on-disk previous YAML before overwrite
        let coldDir = tempRoot.appendingPathComponent("cold-reconnect-store", isDirectory: true)
        let store1 = YGSubscriptionStore(baseDirectoryURL: coldDir)
        let yamlV1 = """
        proxies:
          - name: "2.00 G | 500.00 G"
            type: trojan
            server: info.example.com
            port: 443
            password: "pw"
          - name: "🇭🇰 香港 01"
            type: trojan
            server: hk1.example.com
            port: 443
            password: "pw"
        proxy-groups:
          - name: "🚀 节点选择"
            type: select
            proxies:
              - "2.00 G | 500.00 G"
              - "🇭🇰 香港 01"
        rules:
          - DOMAIN-SUFFIX,google.com,🚀 节点选择
          - MATCH,🚀 节点选择
        """
        let yamlV2InfoOnly = yamlV1.replacingOccurrences(of: "2.00 G | 500.00 G", with: "3.50 G | 500.00 G")
        let yamlV3RuleAdded = yamlV2InfoOnly.replacingOccurrences(
            of: "  - MATCH,🚀 节点选择",
            with: "  - DOMAIN-SUFFIX,openai.com,🚀 节点选择\n  - MATCH,🚀 节点选择"
        )
        let subID = YGSubscriptionID.cloud("cold-1")
        _ = await store1.reconcileCloudSubscriptions(
            [YGCloudSubscriptionPayload(id: "cold-1", name: "ColdSub", rawYaml: yamlV1, contentHash: "h-v1")],
            scriptURL: scriptURL
        )
        store1.setActiveSubscription(subID)
        store1.setGroupSelection(subscriptionID: subID, group: "🚀 节点选择", proxy: "🇭🇰 香港 01")

        // Re-instantiate store with empty parseCache (simulating cold launch)
        let coldStore = YGSubscriptionStore(baseDirectoryURL: coldDir)
        let rInfoOnly = await coldStore.reconcileCloudSubscriptions(
            [YGCloudSubscriptionPayload(id: "cold-1", name: "ColdSub", rawYaml: yamlV2InfoOnly, contentHash: "h-v2")],
            liveGroupSelections: ["🚀 节点选择": "🇭🇰 香港 01"],
            scriptURL: scriptURL
        )
        try expectEqual(rInfoOnly.activeSubUpdated, true, "cold-start info rename marks activeSubUpdated=true")
        try expectEqual(rInfoOnly.activeSubRequiresReconnect, false, "cold-start info rename reads previous disk YAML and returns requiresReconnect=false")

        let rRuleChange = await coldStore.reconcileCloudSubscriptions(
            [YGCloudSubscriptionPayload(id: "cold-1", name: "ColdSub", rawYaml: yamlV3RuleAdded, contentHash: "h-v3")],
            liveGroupSelections: ["🚀 节点选择": "🇭🇰 香港 01"],
            scriptURL: scriptURL
        )
        try expectEqual(rRuleChange.activeSubUpdated, true, "rule change marks activeSubUpdated=true")
        try expectEqual(rRuleChange.activeSubRequiresReconnect, true, "rule change returns requiresReconnect=true")

        // 7. R3: Automatic strategy groups (load-balance / url-test) without liveGroupSelections must NOT
        //    false-positive reconnect when idle nodes are renamed/added/removed, while total wipe or relay hop change still reconnects.
        func makeStrategyParsed(
            groupType: String,
            proxies: [YGYAMLImportedProxy],
            groupProxies: [String]
        ) -> YGYAMLSubscriptionParseResult {
            YGYAMLSubscriptionParseResult(
                fileName: "strategy.yaml",
                proxies: proxies,
                proxiesYAML: "",
                proxyGroups: [
                    YGYAMLProxyGroup(name: "🚀 节点选择", type: "select", proxies: ["⚖️ 策略组"]),
                    YGYAMLProxyGroup(name: "⚖️ 策略组", type: groupType, proxies: groupProxies)
                ],
                proxyGroupsYAML: "",
                proxyProvidersYAML: nil,
                ruleProvidersYAML: nil,
                rawRules: ["MATCH,🚀 节点选择"],
                skippedProxyCount: 0,
                skippedRuleCount: 0
            )
        }

        let us1 = makeProxy("🇺🇸 美国 01", server: "us1.example.com")
        let sgRenamed = makeProxy("🇸🇬 新加坡 02", server: "sg2.example.com")

        let lbBase = makeStrategyParsed(
            groupType: "load-balance",
            proxies: [hk1, jp1, sg1],
            groupProxies: [hk1.proxyName, jp1.proxyName, sg1.proxyName]
        )
        let lbIdleChanged = makeStrategyParsed(
            groupType: "load-balance",
            proxies: [hk1, jp1, sgRenamed, us1],
            groupProxies: [hk1.proxyName, jp1.proxyName, sgRenamed.proxyName, us1.proxyName]
        )
        try expectEqual(
            YGSubscriptionStore.subscriptionUpdateRequiresReconnect(
                previous: lbBase,
                updated: lbIdleChanged,
                savedSelections: ["🚀 节点选择": "⚖️ 策略组"],
                liveGroupSelections: [:]
            ),
            false,
            "R3: load-balance without liveGroupSelections must NOT trigger full reconnect on idle node rename/add/remove"
        )

        let lbAllReplaced = makeStrategyParsed(
            groupType: "load-balance",
            proxies: [sgRenamed, us1],
            groupProxies: [sgRenamed.proxyName, us1.proxyName]
        )
        try expectEqual(
            YGSubscriptionStore.subscriptionUpdateRequiresReconnect(
                previous: lbBase,
                updated: lbAllReplaced,
                savedSelections: ["🚀 节点选择": "⚖️ 策略组"],
                liveGroupSelections: [:]
            ),
            true,
            "R3: load-balance where zero previous real members survive MUST trigger reconnect"
        )

        // Builtin fallback (e.g. DIRECT) at tail of an automatic strategy group must NOT mask total real-proxy failure.
        let lbWithDirectFallback = makeStrategyParsed(
            groupType: "fallback",
            proxies: [hk1, jp1],
            groupProxies: [hk1.proxyName, jp1.proxyName, "DIRECT"]
        )
        let lbWithDirectAllProxiesBroken = makeStrategyParsed(
            groupType: "fallback",
            proxies: [sgRenamed, us1],
            groupProxies: [sgRenamed.proxyName, us1.proxyName, "DIRECT"]
        )
        try expectEqual(
            YGSubscriptionStore.subscriptionUpdateRequiresReconnect(
                previous: lbWithDirectFallback,
                updated: lbWithDirectAllProxiesBroken,
                savedSelections: ["🚀 节点选择": "⚖️ 策略组"],
                liveGroupSelections: [:]
            ),
            true,
            "R3: trailing DIRECT fallback must NOT count as surviving proxy when all real proxies in strategy group changed/disappeared"
        )

        let lbWithDirectPartialIdleChange = makeStrategyParsed(
            groupType: "fallback",
            proxies: [hk1, sgRenamed],
            groupProxies: [hk1.proxyName, sgRenamed.proxyName, "DIRECT"]
        )
        try expectEqual(
            YGSubscriptionStore.subscriptionUpdateRequiresReconnect(
                previous: lbWithDirectFallback,
                updated: lbWithDirectPartialIdleChange,
                savedSelections: ["🚀 节点选择": "⚖️ 策略组"],
                liveGroupSelections: [:]
            ),
            false,
            "R3: strategy group with trailing DIRECT still avoids reconnect when a real proxy remains intact"
        )

        let builtinOnlyBase = makeStrategyParsed(
            groupType: "fallback",
            proxies: [],
            groupProxies: ["DIRECT", "REJECT"]
        )
        let builtinOnlyUpdated = makeStrategyParsed(
            groupType: "fallback",
            proxies: [],
            groupProxies: ["DIRECT"]
        )
        try expectEqual(
            YGSubscriptionStore.subscriptionUpdateRequiresReconnect(
                previous: builtinOnlyBase,
                updated: builtinOnlyUpdated,
                savedSelections: ["🚀 节点选择": "⚖️ 策略组"],
                liveGroupSelections: [:]
            ),
            false,
            "R3: builtin-only strategy group keeps surviving builtin action without spurious reconnect"
        )

        let urlTestBase = makeStrategyParsed(
            groupType: "url-test",
            proxies: [hk1, jp1],
            groupProxies: [hk1.proxyName, jp1.proxyName]
        )
        let urlTestIdleRemoved = makeStrategyParsed(
            groupType: "url-test",
            proxies: [hk1, us1],
            groupProxies: [hk1.proxyName, us1.proxyName]
        )
        try expectEqual(
            YGSubscriptionStore.subscriptionUpdateRequiresReconnect(
                previous: urlTestBase,
                updated: urlTestIdleRemoved,
                savedSelections: ["🚀 节点选择": "⚖️ 策略组"],
                liveGroupSelections: [:]
            ),
            false,
            "R3: url-test without liveGroupSelections before first probe must NOT reconnect when surviving members remain intact"
        )

        let relayBase = makeStrategyParsed(
            groupType: "relay",
            proxies: [hk1, jp1],
            groupProxies: [hk1.proxyName, jp1.proxyName]
        )
        let relayHopChanged = makeStrategyParsed(
            groupType: "relay",
            proxies: [hk1, sgRenamed],
            groupProxies: [hk1.proxyName, sgRenamed.proxyName]
        )
        try expectEqual(
            YGSubscriptionStore.subscriptionUpdateRequiresReconnect(
                previous: relayBase,
                updated: relayHopChanged,
                savedSelections: ["🚀 节点选择": "⚖️ 策略组"],
                liveGroupSelections: [:]
            ),
            true,
            "R3: relay chain MUST still reconnect if any hop changes"
        )
    }

    // MARK: - 9.5. Remote subscription streaming 16 MiB cap & proxy <-> direct fallback (R5)

    static func testRemoteSubscriptionStreamingCapAndFallback() async throws {
        // 1. Verify proxy dictionary construction for proxy vs direct configurations.
        let proxyCfg = YGSubscriptionStore.makeSubscriptionSessionConfiguration(proxyPort: 7894)
        try expectEqual(proxyCfg.connectionProxyDictionary?["HTTPPort"] as? Int, 7894, "proxy config sets HTTPPort")
        try expectEqual(proxyCfg.connectionProxyDictionary?["HTTPSPort"] as? Int, 7894, "proxy config sets HTTPSPort")
        try expectEqual(proxyCfg.connectionProxyDictionary?["HTTPProxy"] as? String, "127.0.0.1", "proxy config binds loopback")

        let directCfg = YGSubscriptionStore.makeSubscriptionSessionConfiguration(proxyPort: nil)
        try expectEqual(directCfg.connectionProxyDictionary?.isEmpty, true, "direct config uses empty proxy dictionary")

        // 2. Streaming protocol mock supporting chunked delivery, Content-Length, stopLoading tracking, and per-route behavior.
        enum MockFetchAction: Sendable {
            case fail(Error)
            case status(Int, Data, [String: String])
            case streamChunks(chunkSize: Int, totalChunks: Int, contentLengthHeader: Int?)
        }

        final class MockSubFetchProtocol: URLProtocol, @unchecked Sendable {
            private static let lock = NSLock()
            nonisolated(unsafe) static var handler: ((URLRequest) -> MockFetchAction)?
            nonisolated(unsafe) static var chunksEmittedBeforeStop: Int = 0
            nonisolated(unsafe) static var stopLoadingCalled: Bool = false

            private let stopLock = NSLock()
            private var stopped = false

            static func reset(_ block: @escaping (URLRequest) -> MockFetchAction) {
                lock.lock()
                handler = block
                chunksEmittedBeforeStop = 0
                stopLoadingCalled = false
                lock.unlock()
            }

            static func snapshotStopStats() -> (stopped: Bool, chunksEmitted: Int) {
                lock.lock()
                defer { lock.unlock() }
                return (stopLoadingCalled, chunksEmittedBeforeStop)
            }

            override class func canInit(with request: URLRequest) -> Bool { true }
            override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

            override func startLoading() {
                Self.lock.lock()
                let active = Self.handler
                Self.lock.unlock()
                guard let active, let url = request.url else {
                    client?.urlProtocol(self, didFailWithError: URLError(.badURL))
                    return
                }
                switch active(request) {
                case .fail(let error):
                    client?.urlProtocol(self, didFailWithError: error)
                case .status(let code, let data, let headers):
                    let resp = HTTPURLResponse(url: url, statusCode: code, httpVersion: "HTTP/1.1", headerFields: headers)!
                    client?.urlProtocol(self, didReceive: resp, cacheStoragePolicy: .notAllowed)
                    if !data.isEmpty {
                        client?.urlProtocol(self, didLoad: data)
                    }
                    client?.urlProtocolDidFinishLoading(self)
                case .streamChunks(let chunkSize, let totalChunks, let contentLengthHeader):
                    var headers: [String: String] = ["Content-Type": "text/yaml"]
                    if let contentLengthHeader {
                        headers["Content-Length"] = String(contentLengthHeader)
                    }
                    let resp = HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: headers)!
                    client?.urlProtocol(self, didReceive: resp, cacheStoragePolicy: .notAllowed)
                    let payload = Data(repeating: UInt8(ascii: "a"), count: chunkSize)
                    DispatchQueue.global(qos: .userInitiated).async {
                        for idx in 0..<totalChunks {
                            self.stopLock.lock()
                            let isStopped = self.stopped
                            self.stopLock.unlock()
                            if isStopped {
                                return
                            }
                            self.client?.urlProtocol(self, didLoad: payload)
                            Self.lock.lock()
                            Self.chunksEmittedBeforeStop = idx + 1
                            Self.lock.unlock()
                            Thread.sleep(forTimeInterval: 0.002)
                        }
                        self.stopLock.lock()
                        let isStopped = self.stopped
                        self.stopLock.unlock()
                        if !isStopped {
                            self.client?.urlProtocolDidFinishLoading(self)
                        }
                    }
                }
            }

            override func stopLoading() {
                stopLock.lock()
                stopped = true
                stopLock.unlock()
                Self.lock.lock()
                Self.stopLoadingCalled = true
                Self.lock.unlock()
            }
        }

        final class PortRecorder: @unchecked Sendable {
            private let lock = NSLock()
            var ports: [Int?] = []
            func record(_ port: Int?) {
                lock.lock()
                ports.append(port)
                lock.unlock()
            }
            func snapshot() -> [Int?] {
                lock.lock()
                defer { lock.unlock() }
                return ports
            }
            func clear() {
                lock.lock()
                ports.removeAll()
                lock.unlock()
            }
        }

        let testURL = URL(string: "https://sub.example.com/clash.yaml")!
        let validYAMLData = Data(SubscriptionFixtures.minimalValidSubscriptionYAML.utf8)

        func makeSessionFactory(recorder: PortRecorder) -> (@Sendable (Int?) -> URLSession) {
            return { port in
                recorder.record(port)
                let cfg = URLSessionConfiguration.ephemeral
                cfg.protocolClasses = [MockSubFetchProtocol.self]
                return URLSession(configuration: cfg)
            }
        }

        // 2a. Oversized Content-Length (> 16 MiB default cap) rejects immediately with .fileTooLarge.
        let recHeader = PortRecorder()
        MockSubFetchProtocol.reset { _ in
            .streamChunks(chunkSize: 1024, totalChunks: 4, contentLengthHeader: YGYAMLImporter.maxInputBytes + 1)
        }
        do {
            _ = try await YGSubscriptionStore.fetchRemoteSubscription(
                url: testURL,
                viaProxyPort: 7894,
                preferProxy: true,
                sessionFactory: makeSessionFactory(recorder: recHeader)
            )
            throw TestFailure(description: "oversized Content-Length should fail with .fileTooLarge")
        } catch let err as YGSubscriptionError {
            try expectEqual(err, .fileTooLarge, "oversized Content-Length maps to .fileTooLarge")
        }
        try expectEqual(recHeader.snapshot(), [7894], ".fileTooLarge must NOT retry via fallback route")

        // 2b. Chunked streaming body exceeding limit (no Content-Length) cancels stream early without buffering full payload.
        let recStream = PortRecorder()
        MockSubFetchProtocol.reset { _ in
            // 128 chunks x 32 KiB = 4 MiB total, while cap is 128 KiB (4 chunks).
            .streamChunks(chunkSize: 32 * 1024, totalChunks: 128, contentLengthHeader: nil)
        }
        do {
            _ = try await YGSubscriptionStore.fetchRemoteSubscription(
                url: testURL,
                viaProxyPort: nil,
                maxBytes: 128 * 1024,
                sessionFactory: makeSessionFactory(recorder: recStream)
            )
            throw TestFailure(description: "streaming oversized body should fail with .fileTooLarge")
        } catch let err as YGSubscriptionError {
            try expectEqual(err, .fileTooLarge, "streaming cap overflow throws .fileTooLarge")
        }
        var stopStats = MockSubFetchProtocol.snapshotStopStats()
        if !stopStats.stopped {
            for _ in 0..<100 {
                try await Task.sleep(nanoseconds: 5_000_000)
                stopStats = MockSubFetchProtocol.snapshotStopStats()
                if stopStats.stopped { break }
            }
        }
        try expect(stopStats.stopped, "oversized stream must cancel underlying task (stopLoading called)")
        try expect(stopStats.chunksEmitted < 128, "oversized stream must abort well before reading all 128 chunks (got \(stopStats.chunksEmitted))")

        // 2c. Exact-boundary streaming body (== maxBytes) succeeds cleanly.
        let recExact = PortRecorder()
        MockSubFetchProtocol.reset { _ in
            .streamChunks(chunkSize: 16 * 1024, totalChunks: 4, contentLengthHeader: nil)
        }
        let exactResult = try await YGSubscriptionStore.fetchRemoteSubscription(
            url: testURL,
            viaProxyPort: nil,
            maxBytes: 64 * 1024,
            sessionFactory: makeSessionFactory(recorder: recExact)
        )
        try expectEqual(exactResult.data.count, 64 * 1024, "exact maxBytes streaming response must succeed")

        // 3. Proxy -> Direct automatic fallback on non-cancel, non-4xx error (timeout / 502).
        for proxyFailure: MockFetchAction in [
            .fail(URLError(.timedOut)),
            .status(502, Data("bad gateway".utf8), [:])
        ] {
            let rec = PortRecorder()
            let callLock = NSLock()
            var callCount = 0
            MockSubFetchProtocol.reset { _ in
                callLock.lock()
                callCount += 1
                let current = callCount
                callLock.unlock()
                if current == 1 { return proxyFailure }
                return .status(200, validYAMLData, ["Subscription-Userinfo": "upload=10; download=20; total=100"])
            }
            let fetched = try await YGSubscriptionStore.fetchRemoteSubscription(
                url: testURL,
                viaProxyPort: 7894,
                preferProxy: true,
                sessionFactory: makeSessionFactory(recorder: rec)
            )
            try expectEqual(fetched.data, validYAMLData, "proxy failure must fall back to direct and return YAML")
            try expectEqual(fetched.usage?.usedBytes, 30, "fallback response preserves Subscription-Userinfo header")
            try expectEqual(rec.snapshot(), [7894, nil], "attempted proxy (7894) then fell back to direct (nil)")
        }

        // 3b. Proxy HTTP 4xx must NOT fall back to direct.
        let rec404 = PortRecorder()
        MockSubFetchProtocol.reset { _ in .status(404, Data("not found".utf8), [:]) }
        do {
            _ = try await YGSubscriptionStore.fetchRemoteSubscription(
                url: testURL,
                viaProxyPort: 7894,
                preferProxy: true,
                sessionFactory: makeSessionFactory(recorder: rec404)
            )
            throw TestFailure(description: "HTTP 404 should throw")
        } catch let err as YGSubscriptionError {
            try expectEqual(err, .httpError(404), "HTTP 404 preserved")
        }
        try expectEqual(rec404.snapshot(), [7894], "HTTP 4xx must NOT fall back from proxy to direct")

        // 3c. Proxy cancellation must NOT fall back to direct.
        let recCancel = PortRecorder()
        MockSubFetchProtocol.reset { _ in .fail(URLError(.cancelled)) }
        do {
            _ = try await YGSubscriptionStore.fetchRemoteSubscription(
                url: testURL,
                viaProxyPort: 7894,
                preferProxy: true,
                sessionFactory: makeSessionFactory(recorder: recCancel)
            )
            throw TestFailure(description: "cancelled fetch should throw CancellationError")
        } catch is CancellationError {
            // expected
        }
        try expectEqual(recCancel.snapshot(), [7894], "cancelled fetch must NOT fall back from proxy to direct")

        // 4. Direct -> Proxy automatic fallback when direct fails and proxyPort is provided (preferProxy: false).
        let recDirectToProxy = PortRecorder()
        let d2pLock = NSLock()
        var d2pCalls = 0
        MockSubFetchProtocol.reset { _ in
            d2pLock.lock()
            d2pCalls += 1
            let current = d2pCalls
            d2pLock.unlock()
            if current == 1 { return .fail(URLError(.cannotConnectToHost)) }
            return .status(200, validYAMLData, [:])
        }
        let d2pResult = try await YGSubscriptionStore.fetchRemoteSubscription(
            url: testURL,
            viaProxyPort: 7894,
            preferProxy: false,
            sessionFactory: makeSessionFactory(recorder: recDirectToProxy)
        )
        try expectEqual(d2pResult.data, validYAMLData, "direct failure with proxyPort provided falls back to proxy")
        try expectEqual(recDirectToProxy.snapshot(), [nil, 7894], "attempted direct (nil) then fell back to proxy (7894)")
    }

    // MARK: - 10. Company node url-test speedup, hybrid fake-ip-filter, QUIC sniffer & TUN conflict guards

    static func testCompanyNodeSpeedupAndTunConflictGuards(tempRoot: URL, mihomoURL: URL) throws {
        let runtimeDir = tempRoot.appendingPathComponent("company-node-runtime", isDirectory: true)
        try FileManager.default.createDirectory(at: runtimeDir, withIntermediateDirectories: true)

        let hybridExtraYAML = """
          - name: "Tokyo-Trojan"
            type: trojan
            server: trojan.tokyo.example.com
            port: 443
            password: "secret"
          - name: "Tokyo-VLESS"
            type: vless
            server: vless.tokyo.example.com
            port: 443
            uuid: "11111111-2222-3333-4444-555555555555"
        """
        let validatedExtra = try YGNodePackage.validateExtraProxiesYAML(hybridExtraYAML)
        let profile = VPNProfile(
            name: "Tokyo-Hybrid",
            configuration: SubscriptionFixtures.sampleWGConfigSG,
            extraProxiesYAML: hybridExtraYAML
        )
        let tunnelConfig = try profile.parsed()
        guard let peer = tunnelConfig.peers.first else {
            throw TestFailure(description: "sampleWGConfigSG missing peer")
        }

        // 1. Multi-protocol company node (WG + extraProxiesYAML) upgrades YG to url-test, preserves tcp-concurrent: false,
        //    adds extra proxy hostnames to fake-ip-filter, enables QUIC:443 sniffer, and excludes SSH relay IP under TUN.
        let tunSettings = YGSettings(mode: "rule", proxyEnabled: true, tunEnabled: true, mixedPort: 17894)
        let hybridYAML = try YGMihomoEngine.renderCompanyNodeConfigYAML(
            tunnelConfig: tunnelConfig,
            peer: peer,
            server: "198.51.100.20",
            port: 51820,
            settings: tunSettings,
            rules: ["MATCH,YG"],
            runtimeDir: runtimeDir,
            extraLines: validatedExtra.lines,
            extraNames: validatedExtra.names,
            relayMode: "ssh",
            relayHost: "203.0.113.88",
            controlPlaneURL: "https://yg-vpn.juvymark1.workers.dev"
        )

        try expect(hybridYAML.contains("tcp-concurrent: false"), "hybrid company node must keep tcp-concurrent: false")
        try expect(!hybridYAML.contains("fallback-filter:"), "hybrid company node must not emit fallback-filter")
        try expect(!hybridYAML.contains("dns-query#"), "hybrid company node must not emit tunneled DoH")
        try expect(
            hybridYAML.contains(
                """
                proxy-groups:
                  - name: "YG"
                    type: url-test
                    url: "http://www.gstatic.com/generate_204"
                    interval: 30
                    tolerance: 80
                    timeout: 3000
                    expected-status: "204"
                    max-failed-times: 2
                    lazy: false
                """
            ),
            "multi-protocol company node YG group must use url-test (interval 30, tolerance 80, timeout 3000, expected-status 204, max-failed-times 2, lazy false)"
        )
        try expect(!hybridYAML.contains("type: fallback"), "multi-protocol company node must not stay on slow fallback group")
        try expect(
            hybridYAML.contains("    - \"trojan.tokyo.example.com\"")
                && hybridYAML.contains("    - \"vless.tokyo.example.com\""),
            "hybrid node extraProxiesYAML domain servers must be added to fake-ip-filter"
        )
        try expect(
            hybridYAML.contains(
                """
                    QUIC:
                      ports:
                        - 443
                      override-destination: true
                """
            ),
            "sniffer must include QUIC UDP 443 sniffing"
        )
        try expect(
            hybridYAML.contains("    - \"captive.apple.com\""),
            "fake-ip-filter must include captive.apple.com for macOS captive portal detection"
        )
        try expect(
            hybridYAML.contains("  route-exclude-address:\n    - \"203.0.113.88/32\""),
            "TUN mode with SSH relay IPv4 host must exclude relay /32 from TUN routes"
        )
        try expect(
            !hybridYAML.contains("DOMAIN,203.0.113.88,DIRECT"),
            "TUN mode with IPv4 SSH relay must use route-exclude-address, not a DOMAIN rule"
        )

        // IPv6 SSH relay host exclusion uses /128
        let ipv6RelayYAML = try YGMihomoEngine.renderCompanyNodeConfigYAML(
            tunnelConfig: tunnelConfig,
            peer: peer,
            server: "198.51.100.20",
            port: 51820,
            settings: tunSettings,
            rules: ["MATCH,YG"],
            runtimeDir: runtimeDir,
            relayMode: "ssh",
            relayHost: "[2001:db8::99]"
        )
        try expect(
            ipv6RelayYAML.contains("  route-exclude-address:\n    - \"2001:db8::99/128\""),
            "TUN mode with SSH relay IPv6 host must exclude relay /128 from TUN routes"
        )
        try expect(
            !ipv6RelayYAML.contains("DOMAIN,2001:db8::99,DIRECT"),
            "TUN mode with IPv6 SSH relay must use route-exclude-address, not a DOMAIN rule"
        )

        // Hostname SSH relay in TUN global mode emits top-priority deduplicated DOMAIN,<host>,DIRECT rule
        let tunGlobalSettings = YGSettings(mode: "all", proxyEnabled: true, tunEnabled: true, mixedPort: 17894)
        let hostRelayYAML = try YGMihomoEngine.renderCompanyNodeConfigYAML(
            tunnelConfig: tunnelConfig,
            peer: peer,
            server: "198.51.100.20",
            port: 51820,
            settings: tunGlobalSettings,
            rules: ["DOMAIN-SUFFIX,google.com,YG", "DOMAIN,relay-jp.example.com,DIRECT", "MATCH,YG"],
            runtimeDir: runtimeDir,
            relayMode: "ssh",
            relayHost: "Relay-JP.Example.COM"
        )
        let relayRuleLine = "  - \"DOMAIN,relay-jp.example.com,DIRECT\""
        let proxyRuleLine = "  - \"DOMAIN-SUFFIX,google.com,YG\""
        let matchRuleLine = "  - \"MATCH,YG\""
        let relayRuleCount = hostRelayYAML.components(separatedBy: relayRuleLine).count - 1
        try expectEqual(
            relayRuleCount,
            1,
            "TUN mode with hostname SSH relay must emit deduplicated DOMAIN,<host>,DIRECT rule exactly once"
        )
        if let relayRange = hostRelayYAML.range(of: relayRuleLine),
           let proxyRange = hostRelayYAML.range(of: proxyRuleLine),
           let matchRange = hostRelayYAML.range(of: matchRuleLine) {
            try expect(
                relayRange.lowerBound < proxyRange.lowerBound && relayRange.lowerBound < matchRange.lowerBound,
                "hostname SSH relay DIRECT rule must appear before proxy rules and MATCH"
            )
        } else {
            throw TestFailure(description: "expected relay, proxy, and MATCH rule lines in hostRelayYAML")
        }
        try expect(
            !hostRelayYAML.contains("route-exclude-address:"),
            "hostname SSH relay must not emit invalid IP route-exclude-address"
        )
        try expect(
            hostRelayYAML.contains("    - \"captive.apple.com\""),
            "TUN global config fake-ip-filter must include captive.apple.com"
        )

        // 2. Single-member nodes keep direct binding (no url-test overhead)
        let nonTunSettings = YGSettings(mode: "rule", proxyEnabled: true, tunEnabled: false, mixedPort: 17894)
        let nonTunHostRelayYAML = try YGMihomoEngine.renderCompanyNodeConfigYAML(
            tunnelConfig: tunnelConfig,
            peer: peer,
            server: "198.51.100.20",
            port: 51820,
            settings: nonTunSettings,
            rules: ["MATCH,YG"],
            runtimeDir: runtimeDir,
            relayMode: "ssh",
            relayHost: "relay-jp.example.com"
        )
        try expect(
            !nonTunHostRelayYAML.contains(relayRuleLine),
            "non-TUN mode must not emit TUN-only hostname SSH relay DIRECT rule"
        )
        let wgOnlyYAML = try YGMihomoEngine.renderCompanyNodeConfigYAML(
            tunnelConfig: tunnelConfig,
            peer: peer,
            server: "198.51.100.20",
            port: 51820,
            settings: nonTunSettings,
            rules: ["MATCH,YG"],
            runtimeDir: runtimeDir
        )
        try expect(wgOnlyYAML.contains("  - name: \"YG\"\n    type: wireguard"), "WG-only node binds YG directly")
        try expect(!wgOnlyYAML.contains("proxy-groups:"), "WG-only node does not emit proxy-groups")

        let singleExtra = try YGNodePackage.validateExtraProxiesYAML(SubscriptionFixtures.sampleLocalYAML)
        let mihomoSingleYAML = try YGMihomoEngine.renderCompanyNodeConfigYAML(
            tunnelConfig: nil,
            peer: nil,
            server: nil,
            port: nil,
            settings: nonTunSettings,
            rules: ["MATCH,YG"],
            runtimeDir: runtimeDir,
            extraLines: singleExtra.lines,
            extraNames: singleExtra.names
        )
        try expect(mihomoSingleYAML.contains("  - name: \"YG\"\n    type: select"), "single-member Mihomo-only node keeps direct select binding")
        try expect(!mihomoSingleYAML.contains("type: url-test"), "single-member Mihomo-only node must not use url-test")

        let mihomoMultiYAML = try YGMihomoEngine.renderCompanyNodeConfigYAML(
            tunnelConfig: nil,
            peer: nil,
            server: nil,
            port: nil,
            settings: nonTunSettings,
            rules: ["MATCH,YG"],
            runtimeDir: runtimeDir,
            extraLines: validatedExtra.lines,
            extraNames: validatedExtra.names
        )
        try expect(
            mihomoMultiYAML.contains(
                """
                  - name: "YG"
                    type: url-test
                    url: "http://www.gstatic.com/generate_204"
                    interval: 30
                    tolerance: 80
                    timeout: 3000
                    expected-status: "204"
                    max-failed-times: 2
                    lazy: false
                """
            ),
            "multi-member Mihomo-only node upgrades YG to url-test"
        )

        // 3. Pre-flight foreign TUN detection guards
        try expectEqual(
            YGMihomoEngine.detectForeignTunConflict(tunEnabled: false),
            nil,
            "detectForeignTunConflict(tunEnabled: false) must always return nil"
        )
        try expectEqual(
            YGMihomoEngine.detectForeignTunConflict(tunEnabled: true, ownTunActive: true),
            nil,
            "detectForeignTunConflict(tunEnabled: true, ownTunActive: true) must skip netstat and return nil"
        )
        let hostNetstat = try runCommand(executable: "/usr/sbin/netstat", arguments: ["-rn", "-f", "inet"])
        if hostNetstat.exitCode == 0 {
            let expectedForeignIface = YGMihomoEngine.detectForeignTunRoute(in: hostNetstat.stdout)
            try expectEqual(
                YGMihomoEngine.detectForeignTunConflict(tunEnabled: true, ownTunActive: false),
                expectedForeignIface,
                "detectForeignTunConflict(tunEnabled: true, ownTunActive: false) must always inspect netstat routes"
            )
        }
        let defaultUtunNetstat = """
        Destination        Gateway            Flags               Netif Expire
        default            172.19.0.1         UGScg                 utun7
        """
        try expectEqual(
            YGMihomoEngine.detectForeignTunRoute(in: defaultUtunNetstat),
            "utun7",
            "detectForeignTunRoute must catch foreign utun hijacking default route"
        )
        let fakeIPRangeNetstat = """
        Destination        Gateway            Flags               Netif Expire
        default            192.168.1.1        UGScg                 en0
        198.18/16          link#24            UCS                   utun8
        """
        try expectEqual(
            YGMihomoEngine.detectForeignTunRoute(in: fakeIPRangeNetstat),
            "utun8",
            "detectForeignTunRoute must catch foreign utun hijacking 198.18.0.0/16 Fake-IP range"
        )

        // 4. Validate generated hybrid company node config against embedded yg-mihomo -t
        if FileManager.default.isExecutableFile(atPath: mihomoURL.path) {
            let hybridCheckYAML = try YGMihomoEngine.renderCompanyNodeConfigYAML(
                tunnelConfig: tunnelConfig,
                peer: peer,
                server: "198.51.100.20",
                port: 51820,
                settings: nonTunSettings,
                rules: ["MATCH,YG"],
                runtimeDir: runtimeDir,
                extraLines: validatedExtra.lines,
                extraNames: validatedExtra.names
            )
            let cfgFile = runtimeDir.appendingPathComponent("company-hybrid-test.yaml")
            try Data(hybridCheckYAML.utf8).write(to: cfgFile)
            let geoDir = mihomoURL.deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
                .appendingPathComponent("Assets/GeoData", isDirectory: true)
            if let items = try? FileManager.default.contentsOfDirectory(at: geoDir, includingPropertiesForKeys: nil) {
                for item in items {
                    let dst = runtimeDir.appendingPathComponent(item.lastPathComponent)
                    if !FileManager.default.fileExists(atPath: dst.path) {
                        try? FileManager.default.copyItem(at: item, to: dst)
                    }
                }
            }
            let check = try runCommand(executable: mihomoURL.path, arguments: ["-t", "-d", runtimeDir.path, "-f", cfgFile.path])
            try expectEqual(
                check.exitCode,
                0,
                "yg-mihomo -t must accept hybrid url-test + QUIC sniffer company config:\n\(check.stdout)\n\(check.stderr)"
            )
        }
    }
}

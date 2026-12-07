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

        // C1: Clash-equivalent fast UDP DNS, sniffer, tcp-concurrent, no blocking tunneled fallback, and no forced public control-plane DIRECT
        try expect(renderedA.contains("tcp-concurrent: true"), "C1: tcp-concurrent must be enabled")
        try expect(renderedA.contains("sniffer:\n  enable: true"), "C1: sniffer must be enabled")
        try expect(renderedA.contains("dns:\n  enable: true\n  ipv6: false"), "C1: dns.ipv6 must be false while top-level ipv6 remains true")
        try expect(renderedA.contains("  direct-nameserver:\n    - 223.5.5.5\n    - 119.29.29.29"), "C1: direct-nameserver must use fast UDP DNS")
        try expect(renderedA.contains("  nameserver:\n    - 223.5.5.5\n    - 119.29.29.29"), "C1: nameserver must use fast UDP DNS")
        try expect(!renderedA.contains("fallback-filter:"), "C1: must not emit blocking fallback-filter")
        try expect(!renderedA.contains("dns-query#"), "C1: must not emit tunneled DoH DNS")
        try expect(!renderedA.contains("YG-DNS-PROXY"), "C1: must not inject dead YG-DNS-PROXY group")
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
}

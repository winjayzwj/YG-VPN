import Darwin
import Foundation

// Minimal data-only stubs for YGSettings/YGRule/YGRuleSource so `YGRuleEngine.swift`
// and `YGYAMLImporter.swift` can be compiled standalone with `swiftc -parse-as-library`.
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
    var ruleSource: YGRuleSource = .builtin
    var aiAppsViaVPN: Bool = true
}

// MARK: - Minimal Test Harness

private struct AssertionFailure: Error, CustomStringConvertible {
    let description: String
}

private func expect(_ condition: @autoclosure () -> Bool, _ message: String, line: Int = #line) throws {
    if !condition() {
        throw AssertionFailure(description: "Line \(line): \(message)")
    }
}

private func expectEqual<T: Equatable>(_ actual: T, _ expected: T, _ message: String, line: Int = #line) throws {
    if actual != expected {
        throw AssertionFailure(description: "Line \(line): \(message)\n  actual:   \(actual)\n  expected: \(expected)")
    }
}

private func expectAsyncThrowsError<E: Error & Equatable>(
    _ expected: E,
    _ message: String,
    line: Int = #line,
    _ operation: () async throws -> Void
) async throws {
    do {
        try await operation()
    } catch let error as E {
        guard error == expected else {
            throw AssertionFailure(description: "Line \(line): \(message)\n  actual error:   \(error)\n  expected error: \(expected)")
        }
        return
    } catch {
        throw AssertionFailure(description: "Line \(line): \(message)\n  unexpected error: \(error)")
    }
    throw AssertionFailure(description: "Line \(line): \(message) (did not throw)")
}

private func runProcess(
    executable: String,
    arguments: [String],
    stdinData: Data? = nil
) throws -> (exitCode: Int32, stdout: String, stderr: String) {
    let process = Process()
    let outPipe = Pipe()
    let errPipe = Pipe()
    let inPipe = stdinData != nil ? Pipe() : nil

    process.executableURL = URL(fileURLWithPath: executable)
    process.arguments = arguments
    process.standardOutput = outPipe
    process.standardError = errPipe
    process.standardInput = inPipe ?? FileHandle.nullDevice

    try process.run()
    if let inPipe, let stdinData {
        try inPipe.fileHandleForWriting.write(contentsOf: stdinData)
        try inPipe.fileHandleForWriting.close()
    }
    let outData = outPipe.fileHandleForReading.readDataToEndOfFile()
    let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
    process.waitUntilExit()

    return (
        process.terminationStatus,
        String(data: outData, encoding: .utf8) ?? "",
        String(data: errData, encoding: .utf8) ?? ""
    )
}

// MARK: - Test Cases

@main
struct TestYAMLImportRunner {
    static func resolvePaths() throws -> (scriptURL: URL, mihomoURL: URL) {
        let fm = FileManager.default
        let cwd = URL(fileURLWithPath: fm.currentDirectoryPath, isDirectory: true)
        let candidates = [
            cwd,
            cwd.deletingLastPathComponent()
        ]
        for root in candidates {
            let script = root.appendingPathComponent("Policy/yaml_import.rb", isDirectory: false)
            let mihomo = root.appendingPathComponent("Vendor/Mihomo/yg-mihomo", isDirectory: false)
            if fm.fileExists(atPath: script.path) && fm.fileExists(atPath: mihomo.path) {
                return (script, mihomo)
            }
        }
        throw AssertionFailure(description: "Could not locate Policy/yaml_import.rb and Vendor/Mihomo/yg-mihomo from \(cwd.path)")
    }

    static func main() async {
        let fm = FileManager.default
        let tempRoot = fm.temporaryDirectory.appendingPathComponent("yg-test-yaml-import-\(UUID().uuidString)", isDirectory: true)
        do {
            try fm.createDirectory(at: tempRoot, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            defer { try? fm.removeItem(at: tempRoot) }

            let (scriptURL, mihomoURL) = try resolvePaths()

            let tests: [(String, () async throws -> Void)] = [
                ("testMultiProtocolParsingAndSanitization", {
                    try await testMultiProtocolParsingAndSanitization(scriptURL: scriptURL, mihomoURL: mihomoURL, tempRoot: tempRoot)
                }),
                ("testEmojiReservedAndDuplicateProxyNames", {
                    try await testEmojiReservedAndDuplicateProxyNames(scriptURL: scriptURL, mihomoURL: mihomoURL, tempRoot: tempRoot)
                }),
                ("testAnchorsAliasesAndMergeKeys", {
                    try await testAnchorsAliasesAndMergeKeys(scriptURL: scriptURL, mihomoURL: mihomoURL, tempRoot: tempRoot)
                }),
                ("testRulesAndProxyGroupsResolution", {
                    try await testRulesAndProxyGroupsResolution(scriptURL: scriptURL)
                }),
                ("testRulesOnlyAndProxiesOnlyAndBOMAndStdin", {
                    try await testRulesOnlyAndProxiesOnlyAndBOMAndStdin(scriptURL: scriptURL)
                }),
                ("testSecurityMaliciousTagsAliasBombAndNoSecretLeak", {
                    try await testSecurityMaliciousTagsAliasBombAndNoSecretLeak(scriptURL: scriptURL, mihomoURL: mihomoURL, tempRoot: tempRoot)
                }),
                ("testSaveImportedClashRulesIsolated", {
                    try testSaveImportedClashRulesIsolated(tempRoot: tempRoot)
                }),
                ("testProtocolDisplayNameAndSummary", {
                    try testProtocolDisplayNameAndSummary()
                })
            ]

            var passed = 0
            for (name, body) in tests {
                try await body()
                passed += 1
                print("PASS \(name)")
            }
            print("ALL TESTS PASSED (\(passed)/\(tests.count))")
        } catch {
            fputs("FAIL: \(error)\n", stderr)
            exit(1)
        }
    }

    static func verifyWithMihomo(
        mihomoURL: URL,
        tempRoot: URL,
        tag: String,
        proxies: [YGYAMLImportedProxy],
        extraRules: [String] = ["DOMAIN-SUFFIX,example.com,YG", "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve", "MATCH,YG"]
    ) throws {
        let dir = tempRoot.appendingPathComponent("mihomo-\(tag)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])

        var lines: [String] = [
            "mode: rule",
            "allow-lan: false",
            "bind-address: \"127.0.0.1\"",
            "log-level: silent",
            "geodata-mode: false",
            "geo-auto-update: false",
            "dns:",
            "  enable: false",
            "proxies:"
        ]
        for proxy in proxies {
            let validated = try YGNodePackage.validateExtraProxiesYAML(proxy.proxyYAML)
            try expectEqual(validated.names, [proxy.proxyName], "validateExtraProxiesYAML must extract exact proxyName")
            lines.append(contentsOf: validated.lines)
        }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.withoutEscapingSlashes]
        lines.append("proxy-groups:")
        lines.append("  - name: \"YG\"")
        lines.append("    type: select")
        lines.append("    proxies:")
        for proxy in proxies {
            let quoted = String(data: try encoder.encode(proxy.proxyName), encoding: .utf8)!
            lines.append("      - \(quoted)")
        }
        lines.append("rules:")
        for rule in extraRules {
            let quoted = String(data: try encoder.encode(rule), encoding: .utf8)!
            lines.append("  - \(quoted)")
        }

        let configURL = dir.appendingPathComponent("test.yaml", isDirectory: false)
        try (lines.joined(separator: "\n") + "\n").write(to: configURL, atomically: true, encoding: .utf8)

        let run = try runProcess(
            executable: mihomoURL.path,
            arguments: ["-t", "-d", dir.path, "-f", configURL.path]
        )
        try expectEqual(
            run.exitCode,
            0,
            "yg-mihomo -t failed for \(tag)\nstdout: \(run.stdout)\nstderr: \(run.stderr)"
        )
        let combined = run.stdout + "\n" + run.stderr
        try expect(
            combined.lowercased().contains("successful") || combined.lowercased().contains("ok"),
            "yg-mihomo -t output should indicate success for \(tag): \(combined)"
        )
    }

    static func testMultiProtocolParsingAndSanitization(
        scriptURL: URL,
        mihomoURL: URL,
        tempRoot: URL
    ) async throws {
        let yaml = """
        port: 7890
        mode: rule
        proxies:
          - name: "Tokyo Hy2"
            type: hysteria2
            server: 2001:db8::10
            port: 443
            ports: "20000-30000"
            password: "hy2-test-password"
            sni: example.com
            alpn:
              - h3
            up: "50 Mbps"
            down: "200 Mbps"
            skip-cert-verify: false
            interface-name: en0

          - name: "Tokyo Reality"
            type: vless
            server: 198.51.100.11
            port: "8443"
            uuid: "11111111-2222-3333-4444-555555555555"
            network: tcp
            tls: true
            udp: true
            flow: xtls-rprx-vision
            servername: www.apple.com
            client-fingerprint: chrome
            reality-opts:
              public-key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
              short-id: "0123abcd"
            interface-name: utun9

          - {name: "SS Flow", type: ss, server: 198.51.100.12, port: 8388, cipher: aes-256-gcm, password: "ss-flow-password", udp: true}

          - name: "Trojan WS"
            type: trojan
            server: 198.51.100.13
            port: 443
            password: "trojan-password"
            sni: cdn.example.com
            network: ws
            ws-opts:
              path: "/ws"
              headers:
                Host: cdn.example.com

          - name: "VMess gRPC"
            type: vmess
            server: 198.51.100.14
            port: 443
            uuid: "22222222-3333-4444-5555-666666666666"
            alterId: 0
            cipher: auto
            tls: true
            network: grpc
            grpc-opts:
              grpc-service-name: "gun"

          - name: "WG Peer"
            type: wireguard
            server: 198.51.100.15
            port: 51820
            ip: 10.66.66.2
            private-key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
            public-key: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="
            mtu: 1280
            udp: true
            remote-dns-resolve: true
            dns:
              - 1.1.1.1
              - 8.8.8.8

          - name: "BuiltInDirect"
            type: direct
          - name: "BuiltInReject"
            type: reject
          - name: "InvalidPort"
            type: trojan
            server: 198.51.100.99
            port: 70000
            password: "bad"
          - name: "MissingServer"
            type: ss
            port: 443
            cipher: aes-128-gcm
            password: "bad"
        """

        let result = try await YGYAMLImporter.parseData(Data(yaml.utf8), fileName: "multi-proto.yaml", scriptURL: scriptURL)
        try expectEqual(result.fileName, "multi-proto.yaml", "fileName mismatch")
        try expectEqual(result.proxies.count, 6, "should parse 6 valid remote proxies")
        try expectEqual(result.skippedProxyCount, 4, "should skip direct/reject/invalid-port/missing-server")
        try expect(result.rules == nil, "rules should be nil when YAML has no rules")

        let hy2 = result.proxies[0]
        try expectEqual(hy2.type, "hysteria2", "hy2 type")
        try expectEqual(hy2.port, 443, "hy2 port")
        try expect(!hy2.proxyYAML.contains("interface-name"), "interface-name must be stripped")
        try expect(hy2.proxyYAML.hasPrefix("  - name: \"Tokyo Hy2\"\n"), "proxyYAML must start with 2-space indented - name")

        let reality = result.proxies[1]
        try expectEqual(reality.type, "vless", "vless type")
        try expectEqual(reality.port, 8443, "string port should parse to Int 8443")
        try expect(!reality.proxyYAML.contains("interface-name"), "interface-name must be stripped from vless")
        try expect(reality.proxyYAML.contains("reality-opts:"), "nested reality-opts preserved")
        try expect(reality.proxyYAML.contains("short-id: \"0123abcd\""), "short-id preserved as quoted string")

        let ss = result.proxies[2]
        try expectEqual(ss.name, "SS Flow", "flow-style SS parsed")
        try expectEqual(ss.type, "ss", "ss type")

        try verifyWithMihomo(mihomoURL: mihomoURL, tempRoot: tempRoot, tag: "multi-proto", proxies: result.proxies)
    }

    static func testEmojiReservedAndDuplicateProxyNames(
        scriptURL: URL,
        mihomoURL: URL,
        tempRoot: URL
    ) async throws {
        let yaml = """
        proxies:
          - name: "🇯🇵 东京 01 | Hy2: 主线"
            type: hysteria2
            server: 198.51.100.21
            port: 443
            password: "pw1"
          - name: "YG"
            type: trojan
            server: 198.51.100.22
            port: 443
            password: "pw2"
          - name: "direct"
            type: trojan
            server: 198.51.100.23
            port: 443
            password: "pw3"
          - name: "YG-WG"
            type: trojan
            server: 198.51.100.24
            port: 443
            password: "pw4"
          - name: "Tokyo 01"
            type: ss
            server: 198.51.100.25
            port: 8388
            cipher: aes-128-gcm
            password: "pw5"
          - name: "Tokyo 01"
            type: ss
            server: 198.51.100.26
            port: 8388
            cipher: aes-128-gcm
            password: "pw6"
          - name: "tokyo 01"
            type: ss
            server: 198.51.100.27
            port: 8388
            cipher: aes-128-gcm
            password: "pw7"
          - name: "Quote \\"Test\\" \\\\ Node"
            type: trojan
            server: 198.51.100.28
            port: 443
            password: "pw8"
        """

        let result = try await YGYAMLImporter.parseData(Data(yaml.utf8), fileName: "names.yaml", scriptURL: scriptURL)
        try expectEqual(result.proxies.count, 8, "all 8 proxies should parse")

        let proxyNames = result.proxies.map(\.proxyName)
        try expectEqual(Set(proxyNames.map { $0.lowercased() }).count, 8, "proxyNames must be case-insensitively unique")

        try expectEqual(result.proxies[0].name, "🇯🇵 东京 01 | Hy2: 主线", "emoji name preserved")
        try expectEqual(result.proxies[0].proxyName, "🇯🇵 东京 01 | Hy2: 主线", "emoji proxyName preserved")
        try expectEqual(result.proxies[1].proxyName, "YG-Node-1", "reserved YG renamed")
        try expectEqual(result.proxies[2].proxyName, "YG-Node-2", "reserved direct renamed")
        try expectEqual(result.proxies[3].proxyName, "YG-Node-3", "reserved YG-WG renamed")
        try expectEqual(result.proxies[4].proxyName, "Tokyo 01", "first Tokyo 01 kept")
        try expectEqual(result.proxies[5].proxyName, "Tokyo 01-2", "duplicate Tokyo 01 suffixed")
        try expectEqual(result.proxies[6].proxyName, "tokyo 01-3", "case-insensitive duplicate suffixed")

        for proxy in result.proxies {
            try expect(!proxy.proxyYAML.contains("\r"), "no CR in proxyYAML")
            try expect(!proxy.proxyYAML.contains("\0"), "no NUL in proxyYAML")
            let validated = try YGNodePackage.validateExtraProxiesYAML(proxy.proxyYAML)
            try expectEqual(validated.names, [proxy.proxyName], "validateExtraProxiesYAML name matches proxyName")
        }

        try verifyWithMihomo(mihomoURL: mihomoURL, tempRoot: tempRoot, tag: "names", proxies: result.proxies)
    }

    static func testAnchorsAliasesAndMergeKeys(
        scriptURL: URL,
        mihomoURL: URL,
        tempRoot: URL
    ) async throws {
        let yaml = """
        x-common-alpn: &common_alpn
          - h3
        x-base-hy2: &base_hy2
          type: hysteria2
          port: 443
          alpn: *common_alpn
          skip-cert-verify: false
          up: "100 Mbps"
          down: "200 Mbps"

        proxies:
          - <<: *base_hy2
            name: "Anchor JP-01"
            server: 198.51.100.31
            password: "anchor-password-1"
            sni: jp1.example.com
          - <<: *base_hy2
            name: "Anchor JP-02"
            server: 198.51.100.32
            port: 8443
            password: "anchor-password-2"
            sni: jp2.example.com
        """

        let result = try await YGYAMLImporter.parseData(Data(yaml.utf8), fileName: "anchors.yaml", scriptURL: scriptURL)
        try expectEqual(result.proxies.count, 2, "both anchor-based proxies should parse")
        try expectEqual(result.proxies[0].port, 443, "inherited port from anchor")
        try expectEqual(result.proxies[1].port, 8443, "overridden port")
        try expect(result.proxies[0].proxyYAML.contains("alpn:\n      - \"h3\""), "aliased array expanded")

        try verifyWithMihomo(mihomoURL: mihomoURL, tempRoot: tempRoot, tag: "anchors", proxies: result.proxies)
    }

    static func testRulesAndProxyGroupsResolution(scriptURL: URL) async throws {
        let yaml = """
        proxies:
          - name: "HK-01"
            type: trojan
            server: 198.51.100.41
            port: 443
            password: "pw"
          - name: "LocalDirect"
            type: direct

        proxy-groups:
          - name: "♻️ 自动选择"
            type: url-test
            proxies:
              - HK-01
          - name: "🚀 节点选择"
            type: select
            proxies:
              - "♻️ 自动选择"
              - HK-01
              - DIRECT
          - name: "🎯 全球直连"
            type: select
            proxies:
              - DIRECT
              - "🚀 节点选择"
          - name: "🛑 广告拦截"
            type: select
            proxies:
              - REJECT
              - DIRECT
          - name: "📦 全部直连测试"
            type: fallback
            proxies:
              - DIRECT
              - LocalDirect
          - name: "🌐 动态节点组"
            type: select
            include-all-proxies: true
          - name: "CycleA"
            type: select
            proxies:
              - CycleB
          - name: "CycleB"
            type: select
            proxies:
              - CycleA
          - name: "RecoverCycle"
            type: select
            proxies:
              - CycleA
              - HK-01

        rules:
          - DOMAIN-SUFFIX,google.com,🚀 节点选择
          - DOMAIN,cn.example.com,🎯 全球直连
          - DOMAIN-KEYWORD,ads,🛑 广告拦截
          - GEOIP,CN,📦 全部直连测试,no-resolve
          - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve
          - IP-CIDR6,fc00::/7,LocalDirect,no-resolve
          - GEOSITE,openai,🌐 动态节点组
          - DOMAIN,direct-node.example.com,HK-01
          - DOMAIN,recover.example.com,RecoverCycle
          - DOMAIN,missing-group.example.com,UndefinedGroupName
          - PROCESS-NAME,curl,DIRECT
          - AND,((DOMAIN-SUFFIX,github.com),(DST-PORT,443)),🚀 节点选择
          - DOMAIN,cycle.example.com,CycleA
          - RULE-SET,apple,DIRECT
          - RULE-SET,gfw,🚀 节点选择
          - IP-ASN,13335,DIRECT
          - SRC-IP-CIDR,192.168.1.0/24,DIRECT
          - IN-NAME,mixed,DIRECT
          - SUB-RULE,(NETWORK,tcp),sub1
          - AND,((RULE-SET,foo),(DST-PORT,443)),DIRECT
          - MATCH,🚀 节点选择
        """

        let result = try await YGYAMLImporter.parseData(Data(yaml.utf8), fileName: "rules-groups.yaml", scriptURL: scriptURL)
        try expectEqual(result.proxies.count, 1, "only HK-01 is remote proxy")
        try expectEqual(result.skippedProxyCount, 1, "LocalDirect pseudo-proxy skipped")

        guard let rules = result.rules else {
            throw AssertionFailure(description: "Expected non-nil rules")
        }

        // Expected kept entries: 13
        // 1. google.com -> YG
        // 2. cn.example.com -> DIRECT
        // 3. ads -> REJECT
        // 4. GEOIP,CN,no-resolve -> DIRECT
        // 5. IP-CIDR,192.168.0.0/16,no-resolve -> DIRECT
        // 6. IP-CIDR6,fc00::/7,no-resolve -> DIRECT
        // 7. GEOSITE,openai -> YG
        // 8. direct-node.example.com -> YG
        // 9. recover.example.com -> YG
        // 10. missing-group.example.com -> YG (fallback)
        // 11. PROCESS-NAME,curl -> DIRECT
        // 12. AND,((DOMAIN-SUFFIX,github.com),(DST-PORT,443)) -> YG
        // 13. MATCH -> YG
        // Skipped: CycleA (1) + 2 RULE-SET + IP-ASN + SRC-IP-CIDR + IN-NAME + SUB-RULE + AND(RULE-SET) = 8
        try expectEqual(rules.entries.count, 13, "expected 13 executable rules")
        try expectEqual(rules.directCount, 5, "expected 5 DIRECT rules")
        try expectEqual(rules.proxyCount, 7, "expected 7 YG rules")
        try expectEqual(rules.rejectCount, 1, "expected 1 REJECT rule")
        try expectEqual(rules.skippedRuleSetCount, 2, "expected 2 skipped RULE-SET entries")
        try expectEqual(rules.skippedCount, 8, "expected 8 total skipped rules")

        try expectEqual(rules.entries[0], .init(kind: "DOMAIN-SUFFIX", condition: "google.com", action: "YG"), "google.com")
        try expectEqual(rules.entries[1], .init(kind: "DOMAIN", condition: "cn.example.com", action: "DIRECT"), "cn.example.com")
        try expectEqual(rules.entries[2], .init(kind: "DOMAIN-KEYWORD", condition: "ads", action: "REJECT"), "ads")
        try expectEqual(rules.entries[3], .init(kind: "GEOIP", condition: "CN,no-resolve", action: "DIRECT"), "GEOIP no-resolve preserved")
        try expectEqual(rules.entries[4], .init(kind: "IP-CIDR", condition: "192.168.0.0/16,no-resolve", action: "DIRECT"), "IP-CIDR no-resolve preserved")
        try expectEqual(rules.entries[11], .init(kind: "AND", condition: "((DOMAIN-SUFFIX,github.com),(DST-PORT,443))", action: "YG"), "AND rule")
        try expectEqual(rules.entries[12], .init(kind: "MATCH", condition: "", action: "YG"), "MATCH rule")
    }

    static func testRulesOnlyAndProxiesOnlyAndBOMAndStdin(scriptURL: URL) async throws {
        // 1. Rules-only YAML with UTF-8 BOM
        let bom = Data([0xEF, 0xBB, 0xBF])
        let rulesOnlyText = """
        rules:
          - DOMAIN-SUFFIX,apple.com,DIRECT
          - MATCH,PROXY
        """
        let rulesOnlyResult = try await YGYAMLImporter.parseData(
            bom + Data(rulesOnlyText.utf8),
            fileName: "rules-only.yaml",
            scriptURL: scriptURL
        )
        try expect(rulesOnlyResult.proxies.isEmpty, "rules-only should have 0 proxies")
        try expectEqual(rulesOnlyResult.rules?.entries.count, 2, "rules-only should have 2 rules")
        try expectEqual(rulesOnlyResult.rules?.directCount, 1, "rules-only directCount")
        try expectEqual(rulesOnlyResult.rules?.proxyCount, 1, "rules-only proxyCount")

        // 2. Proxies-only YAML
        let proxiesOnlyText = """
        proxies:
          - name: "OnlyNode"
            type: socks5
            server: 198.51.100.55
            port: 1080
        """
        let proxiesOnlyResult = try await YGYAMLImporter.parseData(
            Data(proxiesOnlyText.utf8),
            fileName: "proxies-only.yaml",
            scriptURL: scriptURL
        )
        try expectEqual(proxiesOnlyResult.proxies.count, 1, "proxies-only should have 1 proxy")
        try expect(proxiesOnlyResult.rules == nil, "proxies-only should have nil rules")

        // 3. All RULE-SET skipped returns non-nil rules summary with empty entries
        let allRuleSetText = """
        rules:
          - RULE-SET,reject,REJECT
          - RULE-SET,proxy,PROXY
        """
        let allRuleSetResult = try await YGYAMLImporter.parseData(
            Data(allRuleSetText.utf8),
            fileName: "ruleset-only.yaml",
            scriptURL: scriptURL
        )
        try expect(allRuleSetResult.proxies.isEmpty, "no proxies")
        try expect(allRuleSetResult.rules != nil, "rules should be non-nil to report skipped rule-sets")
        try expectEqual(allRuleSetResult.rules?.entries.count, 0, "0 executable entries")
        try expectEqual(allRuleSetResult.rules?.skippedRuleSetCount, 2, "2 skipped rule-sets")

        // 4. Empty or unrelated YAML -> emptyContent
        try await expectAsyncThrowsError(YGYAMLImportError.emptyContent, "blank YAML throws emptyContent") {
            _ = try await YGYAMLImporter.parseData(Data("   \n# comment only\n".utf8), fileName: "blank.yaml", scriptURL: scriptURL)
        }
        try await expectAsyncThrowsError(YGYAMLImportError.emptyContent, "unrelated YAML throws emptyContent") {
            _ = try await YGYAMLImporter.parseData(Data("mode: rule\nport: 7890\n".utf8), fileName: "unrelated.yaml", scriptURL: scriptURL)
        }

        // 5. Stdin `-` mode check directly against ruby script
        let stdinRun = try runProcess(
            executable: "/usr/bin/ruby",
            arguments: ["--disable-gems", scriptURL.path, "parse", "-"],
            stdinData: Data(proxiesOnlyText.utf8)
        )
        try expectEqual(stdinRun.exitCode, 0, "stdin parse should succeed: \(stdinRun.stderr)")
        try expect(stdinRun.stdout.contains("\"ok\":true"), "stdin output should be ok")
        try expect(stdinRun.stdout.contains("\"OnlyNode\""), "stdin output should contain OnlyNode")
    }

    static func testSecurityMaliciousTagsAliasBombAndNoSecretLeak(
        scriptURL: URL,
        mihomoURL: URL,
        tempRoot: URL
    ) async throws {
        let secretPassword = "SUPER_SECRET_PASS_99887766"
        let secretUUID = "deadbeef-1234-5678-9abc-def012345678"

        // 1. Malicious !ruby/object tag must be blocked and leak no secrets
        let rubyTagYAML = """
        exploit: !ruby/object:OpenStruct
          table:
            password: "\(secretPassword)"
            uuid: "\(secretUUID)"
        proxies:
          - name: "Node"
            type: vless
            server: 198.51.100.61
            port: 443
            uuid: "\(secretUUID)"
        """
        try await expectAsyncThrowsError(YGYAMLImportError.invalidYAML, "ruby object tag must be rejected") {
            _ = try await YGYAMLImporter.parseData(Data(rubyTagYAML.utf8), fileName: "malicious.yaml", scriptURL: scriptURL)
        }

        // Verify raw ruby stdout/stderr directly never leaks secrets on malicious or broken YAML
        let brokenYAML = """
        proxies:
          - name: "BrokenNode"
            type: vless
            server: 198.51.100.62
            port: 443
            password: "\(secretPassword)"
            uuid: "\(secretUUID)"
            broken: [unclosed: {bad: "\(secretPassword)"
        """
        let brokenURL = tempRoot.appendingPathComponent("broken-secret.yaml", isDirectory: false)
        try brokenYAML.write(to: brokenURL, atomically: true, encoding: .utf8)

        let rawBrokenRun = try runProcess(
            executable: "/usr/bin/ruby",
            arguments: ["--disable-gems", scriptURL.path, "parse", brokenURL.path]
        )
        try expect(rawBrokenRun.exitCode != 0, "broken YAML must exit non-zero")
        let combinedBroken = rawBrokenRun.stdout + "\n" + rawBrokenRun.stderr
        try expect(!combinedBroken.contains(secretPassword), "ruby output must NEVER leak password")
        try expect(!combinedBroken.contains(secretUUID), "ruby output must NEVER leak UUID")
        try expect(!combinedBroken.contains(brokenURL.path), "ruby output must NEVER leak file path")
        try expect(rawBrokenRun.stdout.contains("\"ok\":false"), "ruby stdout must be structured error JSON")

        do {
            _ = try await YGYAMLImporter.parseFile(at: brokenURL, scriptURL: scriptURL)
            throw AssertionFailure(description: "Expected broken YAML to throw")
        } catch let error as YGYAMLImportError {
            try expectEqual(error, .invalidYAML, "broken YAML maps to .invalidYAML")
            let desc = error.localizedDescription
            try expect(!desc.contains(secretPassword), "Swift error must never leak password")
            try expect(!desc.contains(secretUUID), "Swift error must never leak UUID")
        }

        // 2. Alias bomb (Billion Laughs) must be blocked quickly
        let aliasBombYAML = """
        a: &a ["x","x","x","x","x","x","x","x","x","x"]
        b: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a,*a]
        c: &c [*b,*b,*b,*b,*b,*b,*b,*b,*b,*b]
        d: &d [*c,*c,*c,*c,*c,*c,*c,*c,*c,*c]
        e: &e [*d,*d,*d,*d,*d,*d,*d,*d,*d,*d]
        f: &f [*e,*e,*e,*e,*e,*e,*e,*e,*e,*e]
        g: &g [*f,*f,*f,*f,*f,*f,*f,*f,*f,*f]
        proxies: []
        """
        let start = Date()
        try await expectAsyncThrowsError(YGYAMLImportError.invalidYAML, "alias bomb must be rejected") {
            _ = try await YGYAMLImporter.parseData(Data(aliasBombYAML.utf8), fileName: "bomb.yaml", scriptURL: scriptURL)
        }
        let elapsed = Date().timeIntervalSince(start)
        try expect(elapsed < 5.0, "alias bomb rejection must finish fast (took \(elapsed)s)")

        // 3. Newline / Unicode line-separator injection inside string fields cannot break indentation
        let injectionYAML = """
        proxies:
          - name: "SafeNode"
            type: trojan
            server: 198.51.100.63
            port: 443
            password: "pass\\nexternal-controller: 0.0.0.0:9090\\u2028tun: {enable: true}"
        """
        let injResult = try await YGYAMLImporter.parseData(Data(injectionYAML.utf8), fileName: "inj.yaml", scriptURL: scriptURL)
        try expectEqual(injResult.proxies.count, 1, "proxy with escaped newlines should safely parse")
        let yamlOut = injResult.proxies[0].proxyYAML
        let lines = yamlOut.components(separatedBy: .newlines)
        try expect(lines.allSatisfy { $0.hasPrefix("  ") }, "every output line must keep >= 2-space indentation")
        try expect(lines.noneSatisfy { $0.trimmingCharacters(in: .whitespaces).hasPrefix("external-controller:") }, "top-level key injection prevented")
        try verifyWithMihomo(mihomoURL: mihomoURL, tempRoot: tempRoot, tag: "escaped-controls", proxies: injResult.proxies)

        // 4. Oversized (> 16 MB) payload rejected
        let oversized = Data(repeating: 0x20, count: YGYAMLImporter.maxInputBytes + 1)
        try await expectAsyncThrowsError(YGYAMLImportError.fileTooLarge, "oversized data must throw fileTooLarge") {
            _ = try await YGYAMLImporter.parseData(oversized, fileName: "huge.yaml", scriptURL: scriptURL)
        }
    }

    static func testSaveImportedClashRulesIsolated(tempRoot: URL) throws {
        let policyDir = tempRoot.appendingPathComponent("Policy", isDirectory: true)

        let entries: [YGClashSnapshotFile.Entry] = [
            .init(kind: "DOMAIN-SUFFIX", condition: "google.com", action: "YG"),
            .init(kind: "IP-CIDR", condition: "192.168.0.0/16,no-resolve", action: "DIRECT"),
            .init(kind: "RULE-SET", condition: "external-list", action: "YG"), // should be sanitized out
            .init(kind: "DOMAIN", condition: "已隐藏", action: "YG"),           // should be sanitized out
            .init(kind: "MATCH", condition: "", action: "YG")
        ]

        let meta = try YGRuleEngine.saveImportedClashRules(
            entries: entries,
            sourceName: "airport-rules.yaml\n",
            skippedRuleSetCount: 3,
            to: policyDir
        )
        try expectEqual(meta.source, "airport-rules.yaml", "sourceName sanitized")
        try expectEqual(meta.ruleCount, 3, "sanitized executable rule count")
        try expectEqual(meta.directCount, 1, "directCount")
        try expectEqual(meta.proxyCount, 2, "proxyCount")

        let snapshotURL = policyDir.appendingPathComponent("clash-snapshot.json", isDirectory: false)
        try expect(FileManager.default.fileExists(atPath: snapshotURL.path), "snapshot file written")

        let attrs = try FileManager.default.attributesOfItem(atPath: snapshotURL.path)
        let mode = (attrs[.posixPermissions] as? NSNumber)?.intValue ?? 0
        try expectEqual(mode & 0o777, 0o600, "snapshot file must have 0600 permissions")

        let rawData = try Data(contentsOf: snapshotURL)
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let saved = try decoder.decode(YGClashSnapshotFile.self, from: rawData)
        try expectEqual(saved.meta.ruleCount, 3, "persisted ruleCount")
        try expectEqual(saved.entries.count, 3, "persisted entries count")
        try expectEqual(saved.ruleProviders?.first?.ruleCount, 3, "persisted skippedRuleSetCount summary")

        // Empty / all-unsanitizable rules should throw YGTunnelError
        let onlyInvalid: [YGClashSnapshotFile.Entry] = [
            .init(kind: "RULE-SET", condition: "foo", action: "YG"),
            .init(kind: "IP-ASN", condition: "13335", action: "DIRECT")
        ]
        do {
            _ = try YGRuleEngine.saveImportedClashRules(entries: onlyInvalid, sourceName: "empty.yaml", to: policyDir)
            throw AssertionFailure(description: "Expected empty sanitized rules to throw YGTunnelError")
        } catch let error as YGTunnelError {
            try expect(error.message.contains("没有可离线执行的分流规则"), "unexpected error message: \(error.message)")
        }
    }

    static func testProtocolDisplayNameAndSummary() throws {
        try expectEqual(YGYAMLImporter.protocolDisplayName("hysteria2"), "Hysteria2", "hysteria2")
        try expectEqual(YGYAMLImporter.protocolDisplayName("vless"), "VLESS", "vless")
        try expectEqual(YGYAMLImporter.protocolDisplayName("vmess"), "VMess", "vmess")
        try expectEqual(YGYAMLImporter.protocolDisplayName("ss"), "Shadowsocks", "ss")
        try expectEqual(YGYAMLImporter.protocolDisplayName("shadowsocks"), "Shadowsocks", "shadowsocks")
        try expectEqual(YGYAMLImporter.protocolDisplayName("ssr"), "SSR", "ssr")
        try expectEqual(YGYAMLImporter.protocolDisplayName("trojan"), "Trojan", "trojan")
        try expectEqual(YGYAMLImporter.protocolDisplayName("wireguard"), "WireGuard", "wireguard")
        try expectEqual(YGYAMLImporter.protocolDisplayName("tuic"), "TUIC", "tuic")
        try expectEqual(YGYAMLImporter.protocolDisplayName("socks5"), "SOCKS5", "socks5")
        try expectEqual(YGYAMLImporter.protocolDisplayName("http"), "HTTP", "http")
        try expectEqual(YGYAMLImporter.protocolDisplayName("snell"), "Snell", "snell")

        let proxies: [YGYAMLImportedProxy] = [
            .init(name: "a", proxyName: "a", type: "hysteria2", server: "1.1.1.1", port: 443, proxyYAML: "  - name: \"a\""),
            .init(name: "b", proxyName: "b", type: "vless", server: "1.1.1.1", port: 443, proxyYAML: "  - name: \"b\""),
            .init(name: "c", proxyName: "c", type: "vless", server: "1.1.1.1", port: 443, proxyYAML: "  - name: \"c\""),
            .init(name: "d", proxyName: "d", type: "vless", server: "1.1.1.1", port: 443, proxyYAML: "  - name: \"d\""),
            .init(name: "e", proxyName: "e", type: "hysteria2", server: "1.1.1.1", port: 443, proxyYAML: "  - name: \"e\""),
            .init(name: "f", proxyName: "f", type: "ss", server: "1.1.1.1", port: 443, proxyYAML: "  - name: \"f\""),
            .init(name: "g", proxyName: "g", type: "shadowsocks", server: "1.1.1.1", port: 443, proxyYAML: "  - name: \"g\""),
            .init(name: "h", proxyName: "h", type: "trojan", server: "1.1.1.1", port: 443, proxyYAML: "  - name: \"h\"")
        ]
        // Counts: VLESS=3, Hysteria2=2, Shadowsocks=2, Trojan=1 -> tie-break alphabetically (Hysteria2 < Shadowsocks)
        try expectEqual(
            YGYAMLImporter.protocolSummary(for: proxies),
            "VLESS ×3 · Hysteria2 ×2 · Shadowsocks ×2 · Trojan ×1",
            "protocolSummary ordering and formatting"
        )
        try expectEqual(YGYAMLImporter.protocolSummary(for: []), "", "empty summary")
    }
}

private extension Sequence {
    func noneSatisfy(_ predicate: (Element) throws -> Bool) rethrows -> Bool {
        try !contains(where: predicate)
    }
}

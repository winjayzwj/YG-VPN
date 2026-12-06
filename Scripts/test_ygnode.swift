import Foundation

private struct TestFailure: Error, CustomStringConvertible {
    let description: String
}

private func expect(_ condition: @autoclosure () -> Bool, _ message: String, line: Int = #line) throws {
    guard condition() else {
        throw TestFailure(description: "Assertion failed (line \(line)): \(message)")
    }
}

private func expectEqual<T: Equatable>(_ actual: T, _ expected: T, _ message: String, line: Int = #line) throws {
    guard actual == expected else {
        throw TestFailure(description: "Assertion failed (line \(line)): \(message)\n  actual:   \(actual)\n  expected: \(expected)")
    }
}

private func expectThrows<E: Error & Equatable>(
    _ expected: E,
    _ message: String,
    line: Int = #line,
    _ operation: () throws -> Void
) throws {
    do {
        try operation()
    } catch let error as E {
        guard error == expected else {
            throw TestFailure(description: "Assertion failed (line \(line)): \(message)\n  actual error:   \(error)\n  expected error: \(expected)")
        }
        return
    } catch {
        throw TestFailure(description: "Assertion failed (line \(line)): \(message)\n  unexpected error type: \(error)")
    }
    throw TestFailure(description: "Assertion failed (line \(line)): \(message) (did not throw)")
}

private struct LegacyCompatibleVPNProfile: Codable, Equatable {
    let name: String
    let configuration: String
    let extraProxiesYAML: String?
    let relay: YGNodeRelayConfig?
    let protocolType: String?
    let endpointHost: String?
    let endpointPort: Int?
}

@main
struct YGNodeBundleTestRunner {
    static let sampleWGConfig = """
    [Interface]
    PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
    Address = 10.66.66.2/32
    DNS = 1.1.1.1

    [Peer]
    PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
    Endpoint = [2001:db8::1]:51820
    AllowedIPs = 0.0.0.0/0, ::/0
    """

    static let sampleExtraProxies = """
    # Multi-protocol fallback order: Hy2-v6 -> Reality-v6 -> Reality-v4
      - name: "Hy2-v6"
        type: hysteria2
        server: 2001:db8::1
        port: 443
        password: "test-only-password"

      - name: "Reality-v6"
        type: vless
        server: 2001:db8::1
        port: 8443
        uuid: "11111111-2222-3333-4444-555555555555"

      - name: 'Reality-v4'
        type: vless
        server: 198.51.100.10
        port: 8443
        uuid: "11111111-2222-3333-4444-555555555555"
    """

    static func main() {
        let tests: [(String, () throws -> Void)] = [
            ("testStandardRoundTripAndFormatting", testStandardRoundTripAndFormatting),
            ("testBackwardCompatibilityWithLegacyJSON", testBackwardCompatibilityWithLegacyJSON),
            ("testValidateExtraProxiesOrderAndInjection", testValidateExtraProxiesOrderAndInjection),
            ("testRelayConfigValidationAndAntiInjection", testRelayConfigValidationAndAntiInjection),
            ("testSensitiveErrorRedaction", testSensitiveErrorRedaction),
            ("testPureMihomoPackageRoundTripAndValidation", testPureMihomoPackageRoundTripAndValidation)
        ]

        var passed = 0
        for (name, test) in tests {
            do {
                try test()
                passed += 1
                print("PASS: \(name)")
            } catch {
                fputs("FAIL: \(name) -> \(error)\n", stderr)
                exit(1)
            }
        }
        print("ALL \(passed)/\(tests.count) TESTS PASSED")
    }

    static func testStandardRoundTripAndFormatting() throws {
        let relay = YGNodeRelayConfig(
            host: "198.51.100.10",
            user: "ygrelay_test",
            port: 2222,
            identityFile: "/Users/alice/Library/Application Support/YG VPN/Relay/test-001/id_ed25519",
            knownHostsFile: "/Users/alice/Library/Application Support/YG VPN/Relay/test-001/known_hosts"
        )
        let original = YGNodePackage(
            version: YGNodePackage.currentVersion,
            nodeID: "test-node-001",
            name: "Tokyo Test 01",
            regionCode: "JP",
            wireGuardConfig: sampleWGConfig,
            extraProxiesYAML: sampleExtraProxies,
            relay: relay
        )

        let encoded = try original.encode()
        guard let jsonText = String(data: encoded, encoding: .utf8) else {
            throw TestFailure(description: "Encoded .ygnode data is not valid UTF-8")
        }

        // Verify prettyPrinted + sortedKeys ordering.
        try expect(jsonText.contains("\n"), "encoded JSON should be prettyPrinted")
        let keyOrder = ["\"extraProxiesYAML\"", "\"name\"", "\"nodeID\"", "\"regionCode\"", "\"relay\"", "\"version\"", "\"wireGuardConfig\""]
        var lastIndex = jsonText.startIndex
        for key in keyOrder {
            guard let range = jsonText.range(of: key) else {
                throw TestFailure(description: "missing key \(key) in encoded JSON")
            }
            try expect(range.lowerBound >= lastIndex, "keys should be sorted: \(key)")
            lastIndex = range.lowerBound
        }

        // Verify detection helper.
        try expect(YGNodePackage.looksLikePackage(data: encoded, pathExtension: "ygnode"), ".ygnode extension detected")
        try expect(YGNodePackage.looksLikePackage(data: encoded, pathExtension: "json"), "leading '{' detected")
        let bomEncoded = Data([0xEF, 0xBB, 0xBF]) + encoded
        try expect(YGNodePackage.looksLikePackage(data: bomEncoded, pathExtension: ""), "BOM + '{' detected")
        try expect(!YGNodePackage.looksLikePackage(data: Data(sampleWGConfig.utf8), pathExtension: "conf"), ".conf must not be treated as package")

        // Round-trip decode (including with UTF-8 BOM).
        let decoded = try YGNodePackage.decode(from: encoded)
        try expectEqual(decoded, original, "round-trip decode should match original package")
        let decodedFromBOM = try YGNodePackage.decode(from: bomEncoded)
        try expectEqual(decodedFromBOM, original, "BOM-prefixed .ygnode should decode identically")
    }

    static func testBackwardCompatibilityWithLegacyJSON() throws {
        // 1) Legacy keychain VPNProfile JSON containing only name + configuration.
        let legacyProfileJSON = """
        {
          "name": "Japan 01",
          "configuration": "[Interface]\\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\\n"
        }
        """
        let decodedProfile = try JSONDecoder().decode(LegacyCompatibleVPNProfile.self, from: Data(legacyProfileJSON.utf8))
        try expectEqual(decodedProfile.name, "Japan 01", "legacy name decoded")
        try expect(decodedProfile.configuration.contains("[Interface]"), "legacy configuration decoded")
        try expectEqual(decodedProfile.extraProxiesYAML, nil, "legacy missing extraProxiesYAML defaults to nil")
        try expectEqual(decodedProfile.relay, nil, "legacy missing relay defaults to nil")
        try expectEqual(decodedProfile.protocolType, nil, "legacy missing protocolType defaults to nil")
        try expectEqual(decodedProfile.endpointHost, nil, "legacy missing endpointHost defaults to nil")
        try expectEqual(decodedProfile.endpointPort, nil, "legacy missing endpointPort defaults to nil")

        // 2) Minimal .ygnode JSON omitting optional fields and version.
        let minimalPackageJSON = """
        {
          "wireGuardConfig": "[Interface]\\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\\n[Peer]\\nPublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="
        }
        """
        let minimal = try YGNodePackage.decode(from: Data(minimalPackageJSON.utf8))
        try expectEqual(minimal.version, 1, "missing version defaults to 1")
        try expectEqual(minimal.nodeID, nil, "optional nodeID is nil")
        try expectEqual(minimal.name, nil, "optional name is nil")
        try expectEqual(minimal.regionCode, nil, "optional regionCode is nil")
        try expectEqual(minimal.extraProxiesYAML, nil, "optional extraProxiesYAML is nil")
        try expectEqual(minimal.relay, nil, "optional relay is nil")

        // 3) Future unsupported version rejected cleanly.
        let futureVersionJSON = """
        {
          "version": 2,
          "wireGuardConfig": "[Interface]\\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        }
        """
        try expectThrows(YGNodeBundleError.unsupportedVersion(2), "version 2 should be rejected") {
            _ = try YGNodePackage.decode(from: Data(futureVersionJSON.utf8))
        }
    }

    static func testValidateExtraProxiesOrderAndInjection() throws {
        // Preserve Hy2-v6 -> Reality-v6 -> Reality-v4 order, deduplicate repeated name, ignore comments/blank lines/CRLF/BOM.
        let yamlWithCRLFAndDup = "\u{FEFF}# Header comment\r\n\r\n" + sampleExtraProxies.replacingOccurrences(of: "\n", with: "\r\n") + """
        \r\n  # indented comment\r\n  - name: "Hy2-v6"\r\n    type: hysteria2\r\n
        """
        let parsed = try YGNodePackage.validateExtraProxiesYAML(yamlWithCRLFAndDup)
        try expectEqual(parsed.names, ["Hy2-v6", "Reality-v6", "Reality-v4"], "proxy order must stay Hy2-v6 -> Reality-v6 -> Reality-v4 and deduplicate")
        try expect(parsed.lines.allSatisfy { $0.hasPrefix("  ") && !$0.contains("\r") }, "all effective lines must remain indented and free of CR")

        // Reject top-level YAML key injection (`rules:`).
        let injectedRules = """
          - name: "Hy2-v6"
            type: hysteria2
        rules:
          - MATCH,DIRECT
        """
        try expectThrows(YGNodeBundleError.invalidExtraProxiesFormat, "top-level rules: injection must be rejected") {
            _ = try YGNodePackage.validateExtraProxiesYAML(injectedRules)
        }

        // Reject unindented first line.
        let unindentedFirst = """
        - name: "Hy2-v6"
          type: hysteria2
        """
        try expectThrows(YGNodeBundleError.invalidExtraProxiesFormat, "unindented first line must be rejected") {
            _ = try YGNodePackage.validateExtraProxiesYAML(unindentedFirst)
        }

        // Reject single-space indentation.
        let singleSpaceIndent = """
         - name: "Hy2-v6"
           type: hysteria2
        """
        try expectThrows(YGNodeBundleError.invalidExtraProxiesFormat, "single-space indent must be rejected") {
            _ = try YGNodePackage.validateExtraProxiesYAML(singleSpaceIndent)
        }

        // Reject first effective line not starting with `  - name:`.
        let wrongFirstKey = """
          type: hysteria2
          - name: "Hy2-v6"
        """
        try expectThrows(YGNodeBundleError.invalidExtraProxiesFormat, "first line not starting with '  - name:' must be rejected") {
            _ = try YGNodePackage.validateExtraProxiesYAML(wrongFirstKey)
        }

        // Reject comments-only / blank YAML and empty name.
        try expectThrows(YGNodeBundleError.invalidExtraProxiesFormat, "blank/comment-only YAML must be rejected") {
            _ = try YGNodePackage.validateExtraProxiesYAML("# only comment\n   \n")
        }
        try expectThrows(YGNodeBundleError.invalidExtraProxiesFormat, "empty proxy name must be rejected") {
            _ = try YGNodePackage.validateExtraProxiesYAML("  - name: \"\"\n    type: hysteria2\n")
        }
        try expectThrows(YGNodeBundleError.invalidExtraProxiesFormat, "NUL byte must be rejected") {
            _ = try YGNodePackage.validateExtraProxiesYAML("  - name: \"Hy2-v6\"\0\n    type: hysteria2\n")
        }
    }

    static func testRelayConfigValidationAndAntiInjection() throws {
        // Valid IPv4, IPv6, hostname, optional paths, and macOS Application Support path with spaces.
        let validCases = [
            YGNodeRelayConfig(host: "198.51.100.10", user: "relay_user", port: 22),
            YGNodeRelayConfig(host: "2001:db8::42", user: "relay.user-1", port: 2222, identityFile: nil, knownHostsFile: nil),
            YGNodeRelayConfig(
                host: "relay.example.com",
                user: "relayuser",
                port: nil,
                identityFile: "/Users/alice/Library/Application Support/YG VPN/Relay/tokyo3-001/id_ed25519",
                knownHostsFile: "/Users/alice/Library/Application Support/YG VPN/Relay/tokyo3-001/known_hosts"
            )
        ]
        for valid in validCases {
            try valid.validate()
        }
        try expectEqual(validCases[2].effectivePort, 22, "default SSH port is 22")
        try expect(validCases[2].hasCompletePaths, "complete paths reported true")
        try expect(!validCases[0].hasCompletePaths, "missing paths reported false")

        // Host injection / malformed cases.
        let badHosts = [
            "",
            "-oProxyCommand=id",
            "198.51.100.10 -oProxyCommand=id",
            "relay.example.com\nProxyCommand id",
            "\"198.51.100.10\"",
            "'198.51.100.10'",
            "0.0.0.0",
            "224.0.0.1",
            "::",
            "ff02::1",
            "2001:db8::1%en0",
            "999.999.999.999",
            "relay.example.com:22"
        ]
        for host in badHosts {
            let cfg = YGNodeRelayConfig(host: host, user: "relayuser")
            try expectThrows(YGNodeBundleError.invalidRelayHost, "bad host should be rejected: \(host)") {
                try cfg.validate()
            }
        }

        // User injection cases.
        let badUsers = [
            "",
            "-oProxyCommand=id",
            "user name",
            "user\nid",
            "\"user\"",
            "user@host",
            "..",
            "."
        ]
        for user in badUsers {
            let cfg = YGNodeRelayConfig(host: "198.51.100.10", user: user)
            try expectThrows(YGNodeBundleError.invalidRelayUser, "bad user should be rejected: \(user)") {
                try cfg.validate()
            }
        }

        // Port bounds.
        for badPort in [-1, 0, 65536] {
            let cfg = YGNodeRelayConfig(host: "198.51.100.10", user: "relayuser", port: badPort)
            try expectThrows(YGNodeBundleError.invalidRelayPort, "bad port should be rejected: \(badPort)") {
                try cfg.validate()
            }
        }

        // File path injection / relative path / traversal cases.
        let badPaths = [
            "",
            "id_ed25519",
            "./id_ed25519",
            "../id_ed25519",
            "~/Library/Application Support/YG VPN/id_ed25519",
            "-oProxyCommand=id",
            "/tmp/../etc/passwd",
            "/tmp/key\nProxyCommand id",
            "/tmp/key\r",
            "/tmp/\"quoted\"",
            "/tmp/'quoted'",
            "/tmp/%h/key",
            "/tmp/$HOME/key",
            "/tmp/back\\slash",
            "/tmp/trailing-space ",
            "/tmp/dir/"
        ]
        for path in badPaths {
            let cfg1 = YGNodeRelayConfig(host: "198.51.100.10", user: "relayuser", identityFile: path)
            try expectThrows(YGNodeBundleError.invalidRelayFilePath, "bad identityFile should be rejected: \(path)") {
                try cfg1.validate()
            }
            let cfg2 = YGNodeRelayConfig(host: "198.51.100.10", user: "relayuser", knownHostsFile: path)
            try expectThrows(YGNodeBundleError.invalidRelayFilePath, "bad knownHostsFile should be rejected: \(path)") {
                try cfg2.validate()
            }
        }
    }

    static func testSensitiveErrorRedaction() throws {
        let fakePrivateKey = "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXowMTIzNDU="
        let fakePassword = "SuperSecretHysteriaPassword987!"
        let fakeUUID = "a1b2c3d4-e5f6-4789-abcd-ef0123456789"

        // 1) Malformed JSON containing secrets must never echo secrets in error description.
        let malformedSecretJSON = """
        {
          "version": "not-an-int",
          "wireGuardConfig": "PrivateKey = \(fakePrivateKey)",
          "extraProxiesYAML": "password: \(fakePassword), uuid: \(fakeUUID)"
        }
        """
        do {
            _ = try YGNodePackage.decode(from: Data(malformedSecretJSON.utf8))
            throw TestFailure(description: "malformedSecretJSON should have thrown")
        } catch let error as YGNodeBundleError {
            let desc = error.localizedDescription
            try expect(!desc.contains(fakePrivateKey), "error must not leak private key")
            try expect(!desc.contains(fakePassword), "error must not leak password")
            try expect(!desc.contains(fakeUUID), "error must not leak UUID")
        }

        // 2) Invalid extraProxiesYAML containing secrets must never echo secrets.
        let badExtraPkg = YGNodePackage(
            wireGuardConfig: sampleWGConfig,
            extraProxiesYAML: "rules:\n  - password: \(fakePassword)\n  - uuid: \(fakeUUID)\n  - private-key: \(fakePrivateKey)"
        )
        do {
            _ = try badExtraPkg.encode()
            throw TestFailure(description: "badExtraPkg.encode() should have thrown")
        } catch let error as YGNodeBundleError {
            let desc = error.localizedDescription
            try expect(!desc.contains(fakePrivateKey), "encode error must not leak private key")
            try expect(!desc.contains(fakePassword), "encode error must not leak password")
            try expect(!desc.contains(fakeUUID), "encode error must not leak UUID")
        }

        // 3) Explicit text sanitizer redacts keys, UUIDs, and secret assignments.
        let rawLog = "PrivateKey = \(fakePrivateKey); password: \"\(fakePassword)\"; uuid: \(fakeUUID); short-id: deadbeef"
        let sanitized = YGNodePackage.sanitizeSensitiveText(rawLog)
        try expect(!sanitized.contains(fakePrivateKey), "sanitizer removes private key")
        try expect(!sanitized.contains(fakePassword), "sanitizer removes password")
        try expect(!sanitized.contains(fakeUUID), "sanitizer removes UUID")
        try expect(!sanitized.contains("deadbeef"), "sanitizer removes short-id")
    }

    static func testPureMihomoPackageRoundTripAndValidation() throws {
        let singleHy2YAML = """
          - name: "JP-Hy2"
            type: hysteria2
            server: jp.example.com
            port: 443
            password: "test-hy2-password"
        """

        // 1) Pure Mihomo package with empty wireGuardConfig + endpoint metadata round-trips cleanly.
        let pureMihomo = YGNodePackage(
            version: YGNodePackage.currentVersion,
            nodeID: "mihomo-jp-01",
            name: "Tokyo Hy2",
            regionCode: "JP",
            wireGuardConfig: "",
            extraProxiesYAML: singleHy2YAML,
            relay: nil,
            protocolType: "hysteria2",
            endpointHost: "jp.example.com",
            endpointPort: 443
        )
        let encoded = try pureMihomo.encode()
        let decoded = try YGNodePackage.decode(from: encoded)
        try expectEqual(decoded, pureMihomo, "pure Mihomo package round-trip should match original")
        try expectEqual(decoded.wireGuardConfig, "", "wireGuardConfig stays empty string")
        try expectEqual(decoded.protocolType, "hysteria2", "protocolType preserved")
        try expectEqual(decoded.endpointHost, "jp.example.com", "endpointHost preserved")
        try expectEqual(decoded.endpointPort, 443, "endpointPort preserved")

        // 2) JSON omitting wireGuardConfig key altogether is accepted when extraProxiesYAML is valid.
        let omittedWGJSON = """
        {
          "version": 1,
          "name": "SG VLESS",
          "regionCode": "SG",
          "protocolType": "vless",
          "endpointHost": "sg.example.com",
          "endpointPort": 8443,
          "extraProxiesYAML": "  - name: \\"SG-VLESS\\"\\n    type: vless\\n    server: sg.example.com\\n    port: 8443\\n"
        }
        """
        let decodedOmittedWG = try YGNodePackage.decode(from: Data(omittedWGJSON.utf8))
        try expectEqual(decodedOmittedWG.wireGuardConfig, "", "omitted wireGuardConfig defaults to empty string")
        try expectEqual(decodedOmittedWG.protocolType, "vless", "protocolType decoded")
        try expectEqual(decodedOmittedWG.endpointHost, "sg.example.com", "endpointHost decoded")
        try expectEqual(decodedOmittedWG.endpointPort, 8443, "endpointPort decoded")

        // 3) Both wireGuardConfig and extraProxiesYAML empty/omitted must still throw missingWireGuardConfig.
        let bothEmptyCases: [String] = [
            "{}",
            "{\"version\": 1, \"wireGuardConfig\": \"\"}",
            "{\"version\": 1, \"wireGuardConfig\": \"   \\n\\t  \", \"extraProxiesYAML\": \"   \"}"
        ]
        for emptyJSON in bothEmptyCases {
            try expectThrows(YGNodeBundleError.missingWireGuardConfig, "empty config package must throw missingWireGuardConfig: \(emptyJSON)") {
                _ = try YGNodePackage.decode(from: Data(emptyJSON.utf8))
            }
        }
        let emptyPkg = YGNodePackage(wireGuardConfig: "", extraProxiesYAML: nil)
        try expectThrows(YGNodeBundleError.missingWireGuardConfig, "empty struct encode must throw missingWireGuardConfig") {
            _ = try emptyPkg.encode()
        }

        // 4) endpointPort range checks (1...65535).
        for badPort in [-1, 0, 65536] {
            let badPortPkg = YGNodePackage(
                wireGuardConfig: "",
                extraProxiesYAML: singleHy2YAML,
                protocolType: "hysteria2",
                endpointHost: "jp.example.com",
                endpointPort: badPort
            )
            try expectThrows(YGNodeBundleError.invalidEndpointPort, "bad endpointPort \(badPort) must be rejected") {
                try badPortPkg.validate()
            }
        }
        for validPort in [1, 443, 65535] {
            let okPortPkg = YGNodePackage(
                wireGuardConfig: "",
                extraProxiesYAML: singleHy2YAML,
                protocolType: "hysteria2",
                endpointHost: "jp.example.com",
                endpointPort: validPort
            )
            try okPortPkg.validate()
        }
    }
}

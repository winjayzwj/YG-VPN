import Foundation
import WireGuardKit

// Minimal stubs so VPNNodes.swift & YGMihomoEngine.swift compile standalone without AppKit/SwiftUI.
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
    var mixedPort: Int? = 7890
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
        throw TestFailure(description: "Assertion failed (line \(line)): \(message)")
    }
}

private func expectEqual<T: Equatable>(_ actual: T, _ expected: T, _ message: String, line: Int = #line) throws {
    guard actual == expected else {
        throw TestFailure(description: "Assertion failed (line \(line)): \(message)\n  actual:   \(actual)\n  expected: \(expected)")
    }
}

// MARK: - Fixtures

private enum AuthSyncFixtures {
    // RFC 7748 Section 6.1 public test vectors (non-zero 32-byte X25519 keys for offline unit tests only).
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

    static let sampleWGConfigTokyoUpdated = """
    [Interface]
    PrivateKey = dHpsY4mH9hR3e8u7d0bG4K9xL3yN0qS5wU7zA2oC6lE=
    Address = 10.66.66.3/32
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

    static let sampleExtraProxiesTokyo = """
      - name: "Hy2-v6"
        type: hysteria2
        server: 2001:db8::1
        port: 443
        password: "test-password"
      - name: "Reality-v6"
        type: vless
        server: 2001:db8::1
        port: 8443
        uuid: "11111111-2222-3333-4444-555555555555"
    """

    static let sampleExtraProxiesUS = """
      - name: "US-Hy2"
        type: hysteria2
        server: us.example.com
        port: 443
        password: "us-password"
    """

    static let sampleLocalYAML = """
      - name: "Local-HK"
        type: vless
        server: hk.example.com
        port: 443
        uuid: "22222222-3333-4444-5555-666666666666"
    """
}

// MARK: - Test Suite

@main
struct TestAuthSyncRunner {
    static func main() {
        let tests: [(String, () throws -> Void)] = [
            ("testLegacyCatalogBackwardCompatibility", testLegacyCatalogBackwardCompatibility),
            ("testReconcileSingleNodeUpgradesTokyo001", testReconcileSingleNodeUpgradesTokyo001),
            ("testReconcileExpandToThreeNodesAndPreserveLocal", testReconcileExpandToThreeNodesAndPreserveLocal),
            ("testReconcileRevokeOneNodeDetectsActiveRevoked", testReconcileRevokeOneNodeDetectsActiveRevoked),
            ("testReconcileKeepSelectionWhileConnected", testReconcileKeepSelectionWhileConnected),
            ("testReconcileRevokeAllNodesToZero", testReconcileRevokeAllNodesToZero),
            ("testReconcileFiltersInvalidPayloads", testReconcileFiltersInvalidPayloads),
            ("testClearCloudNodesPreservesLocalNodes", testClearCloudNodesPreservesLocalNodes),
            ("testReconcileRemovesBundledDefaultAndLegacyTokyo001WhenUnauthorized", testReconcileRemovesBundledDefaultAndLegacyTokyo001WhenUnauthorized),
            ("testReconcileMaintenanceStatusDetectionAndSelection", testReconcileMaintenanceStatusDetectionAndSelection),
            ("testAdminAccountNotForVPNErrorMapping", testAdminAccountNotForVPNErrorMapping),
            ("testDefaultServerURLIsCloudflareWorker", testDefaultServerURLIsCloudflareWorker),
            ("testDecodeSyncLoginAndErrorJSON", testDecodeSyncLoginAndErrorJSON),
            ("testServerURLNormalizationAndDateParsing", testServerURLNormalizationAndDateParsing),
            ("testTerminalRevocationClassification", testTerminalRevocationClassification),
            ("testTerminalRevocationCloudCleanupAndDisconnectDecision", testTerminalRevocationCloudCleanupAndDisconnectDecision),
            ("testDetectForeignTunRoute", testDetectForeignTunRoute),
            ("testImportedProxyGroupsIsolationAndDeletion", testImportedProxyGroupsIsolationAndDeletion),
            ("testTrafficModelsAvatarDecodeAndReconcilePassthrough", testTrafficModelsAvatarDecodeAndReconcilePassthrough),
            ("testControlPlaneDirectRuleAndFakeIPFilter", testControlPlaneDirectRuleAndFakeIPFilter),
            ("testReconcileAbsorbsLocalDuplicatesAndPublicTemplateByPeerPublicKey", testReconcileAbsorbsLocalDuplicatesAndPublicTemplateByPeerPublicKey),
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
        print("ALL \(passed)/\(tests.count) AUTH SYNC TESTS PASSED")
    }

    static func testLegacyCatalogBackwardCompatibility() throws {
        let legacyJSON = """
        {
          "formatVersion": 2,
          "selectedID": "tokyo3-001",
          "nodes": [
            {
              "id": "tokyo3-001",
              "alias": "Japan 01",
              "serverLabel": "VPN-Tokyo3-Japan-01",
              "regionCode": "JP"
            }
          ]
        }
        """
        let catalog = try VPNNodeCatalog.decode(Data(legacyJSON.utf8))
        try expectEqual(catalog.nodes.count, 1, "legacy catalog should have 1 node")
        try expectEqual(catalog.nodes[0].isCloudManaged, nil, "legacy node isCloudManaged defaults to nil")
        try expectEqual(catalog.nodes[0].cloudStatus, nil, "legacy node cloudStatus defaults to nil")
        try expectEqual(catalog.nodes[0].cloudProtocols, nil, "legacy node cloudProtocols defaults to nil")
    }

    static func testReconcileSingleNodeUpgradesTokyo001() throws {
        var catalog = VPNNodeCatalog.initial
        try expectEqual(catalog.nodes.count, 1, "initial catalog has built-in tokyo3-001")
        try expectEqual(catalog.nodes[0].isCloudManaged, nil, "built-in node starts unmanaged")

        let tokyoPayload = YGCloudNodePayload(
            id: "tokyo3-001",
            name: "Japan 01",
            regionCode: "JP",
            serverLabel: "Japan 01",
            exitIP: "172.237.6.124",
            status: "online",
            latencyMs: 192,
            protocols: ["Hy2 v6", "Reality v6", "Reality v4", "WG"],
            wireGuardConfig: AuthSyncFixtures.sampleWGConfigTokyo,
            extraProxiesYAML: AuthSyncFixtures.sampleExtraProxiesTokyo,
            isDefault: true
        )

        let summary = catalog.reconcileCloudNodes([tokyoPayload])
        try expectEqual(summary.totalCloudNodes, 1, "totalCloudNodes should be 1")
        try expectEqual(summary.addedCount, 0, "existing tokyo3-001 upgraded in place rather than added")
        try expectEqual(summary.updatedCount, 1, "tokyo3-001 should count as updated")
        try expectEqual(summary.removedCount, 0, "no cloud nodes removed")
        try expectEqual(summary.activeNodeRevoked, false, "active node was upgraded, not revoked")
        try expectEqual(catalog.nodes.count, 1, "still 1 node total without duplication")
        try expectEqual(catalog.selectedID, "tokyo3-001", "tokyo3-001 remains selected")
        try expectEqual(catalog.nodes[0].isCloudManaged, true, "tokyo3-001 marked cloud-managed")
        try expectEqual(catalog.nodes[0].cloudStatus, "online", "cloudStatus populated")
        try expectEqual(catalog.nodes[0].cloudProtocols, ["Hy2 v6", "Reality v6", "Reality v4", "WG"], "cloudProtocols populated")
        try expect(catalog.nodes[0].profile != nil, "tokyo3-001 profile populated")

        // Round-trip encode/decode preserves catalog invariants
        let encoded = try JSONEncoder().encode(catalog)
        let decoded = try VPNNodeCatalog.decode(encoded)
        try expectEqual(decoded.nodes.count, 1, "round-trip count matches")
        try expectEqual(decoded.nodes[0].isCloudManaged, true, "round-trip isCloudManaged matches")
    }

    static func testReconcileExpandToThreeNodesAndPreserveLocal() throws {
        var catalog = VPNNodeCatalog.initial
        let localID = try catalog.saveNode(VPNNodeDraft(alias: "Local HK", serverLabel: "HK Manual", regionCode: "HK"))
        try catalog.saveYAMLNode(
            YGYAMLNodeInput(
                name: "Local HK",
                protocolType: "vless",
                server: "hk.example.com",
                port: 443,
                proxyYAML: AuthSyncFixtures.sampleLocalYAML
            ),
            for: localID
        )

        let tokyo = YGCloudNodePayload(
            id: "tokyo3-001",
            name: "Japan 01",
            regionCode: "JP",
            serverLabel: "Japan 01",
            status: "online",
            protocols: ["Hy2 v6", "WG"],
            wireGuardConfig: AuthSyncFixtures.sampleWGConfigTokyo,
            extraProxiesYAML: AuthSyncFixtures.sampleExtraProxiesTokyo,
            isDefault: true
        )
        let s1 = catalog.reconcileCloudNodes([tokyo])
        try expectEqual(s1.totalCloudNodes, 1, "step 1 has 1 cloud node")
        try expectEqual(catalog.nodes.map(\.id), ["tokyo3-001", localID], "cloud first, local preserved after")

        // Expand from 1 to 3 cloud nodes (sg non-default listed first, tokyo default second, us pure-mihomo third)
        let sg = YGCloudNodePayload(
            id: "sg-001",
            name: "Singapore 01",
            regionCode: "SG",
            serverLabel: "Singapore 01",
            status: "online",
            protocols: ["WG"],
            wireGuardConfig: AuthSyncFixtures.sampleWGConfigSG,
            isDefault: false
        )
        let us = YGCloudNodePayload(
            id: "us-001",
            name: "US West 01",
            regionCode: "US",
            serverLabel: "US West 01",
            status: "maintenance",
            protocols: ["Hysteria2"],
            wireGuardConfig: nil,
            extraProxiesYAML: AuthSyncFixtures.sampleExtraProxiesUS,
            protocolType: "hysteria2",
            endpointHost: "us.example.com",
            endpointPort: 443,
            isDefault: false
        )

        let s2 = catalog.reconcileCloudNodes([sg, tokyo, us])
        try expectEqual(s2.totalCloudNodes, 3, "expanded to 3 cloud nodes")
        try expectEqual(s2.addedCount, 2, "2 new cloud nodes added")
        try expectEqual(s2.updatedCount, 0, "unchanged tokyo3-001 not counted as updated")
        try expectEqual(s2.removedCount, 0, "none removed")
        try expectEqual(s2.activeNodeRevoked, false, "none revoked")
        try expectEqual(s2.activeNodeInMaintenance, false, "active tokyo node is online")
        try expectEqual(s2.onlineCount, 2, "2 online cloud nodes")
        try expectEqual(s2.maintenanceCount, 1, "1 maintenance cloud node")
        try expectEqual(
            catalog.nodes.map(\.id),
            ["tokyo3-001", "sg-001", "us-001", localID],
            "default cloud node placed first, other cloud nodes preserve order, local node preserved last"
        )
        try expectEqual(catalog.nodes[2].profile?.isMihomoOnly, true, "pure Mihomo cloud node validated and stored")
        try expectEqual(catalog.nodes[2].cloudStatus, "maintenance", "maintenance status preserved")
        try expectEqual(catalog.nodes[2].isMaintenance, true, "isMaintenance true for maintenance cloud node")
        try expectEqual(catalog.nodes[3].isCloudManaged, nil, "local node remains unmanaged")
        try expectEqual(catalog.nodes[3].isBundledDefault, false, "local node explicitly marked non-bundled")

        // Updating tokyo config increments updatedCount
        let tokyoV2 = YGCloudNodePayload(
            id: "tokyo3-001",
            name: "Japan 01",
            regionCode: "JP",
            serverLabel: "Japan 01",
            status: "online",
            protocols: ["Hy2 v6", "WG"],
            wireGuardConfig: AuthSyncFixtures.sampleWGConfigTokyoUpdated,
            extraProxiesYAML: AuthSyncFixtures.sampleExtraProxiesTokyo,
            isDefault: true
        )
        let s3 = catalog.reconcileCloudNodes([sg, tokyoV2, us])
        try expectEqual(s3.updatedCount, 1, "config change on tokyo3-001 counted as updated")
        try expectEqual(s3.addedCount, 0, "no new nodes added")
    }

    static func testReconcileRevokeOneNodeDetectsActiveRevoked() throws {
        var catalog = VPNNodeCatalog.initial
        let localID = try catalog.saveNode(VPNNodeDraft(alias: "Local HK", serverLabel: "HK Manual", regionCode: "HK"))
        try catalog.saveYAMLNode(
            YGYAMLNodeInput(
                name: "Local HK",
                protocolType: "vless",
                server: "hk.example.com",
                port: 443,
                proxyYAML: AuthSyncFixtures.sampleLocalYAML
            ),
            for: localID
        )

        let tokyo = YGCloudNodePayload(
            id: "tokyo3-001",
            name: "Japan 01",
            regionCode: "JP",
            wireGuardConfig: AuthSyncFixtures.sampleWGConfigTokyo,
            isDefault: true
        )
        let sg = YGCloudNodePayload(
            id: "sg-001",
            name: "Singapore 01",
            regionCode: "SG",
            wireGuardConfig: AuthSyncFixtures.sampleWGConfigSG,
            isDefault: false
        )
        let us = YGCloudNodePayload(
            id: "us-001",
            name: "US West 01",
            regionCode: "US",
            extraProxiesYAML: AuthSyncFixtures.sampleExtraProxiesUS,
            protocolType: "hysteria2",
            endpointHost: "us.example.com",
            endpointPort: 443,
            isDefault: false
        )

        _ = catalog.reconcileCloudNodes([tokyo, sg, us])
        try catalog.select("sg-001")
        try expectEqual(catalog.selectedID, "sg-001", "sg-001 selected before revoke")

        // Admin revokes sg-001
        let summary = catalog.reconcileCloudNodes([tokyo, us], keepCurrentSelection: true)
        try expectEqual(summary.totalCloudNodes, 2, "2 cloud nodes remain")
        try expectEqual(summary.removedCount, 1, "sg-001 removed")
        try expectEqual(summary.activeNodeRevoked, true, "activeNodeRevoked must be true when selected cloud node is revoked")
        try expectEqual(catalog.selectedID, "tokyo3-001", "selection falls back to first available node")
        try expectEqual(catalog.nodes.map(\.id), ["tokyo3-001", "us-001", localID], "local node remains intact")
    }

    static func testReconcileKeepSelectionWhileConnected() throws {
        var catalog = VPNNodeCatalog.initial
        let tokyo = YGCloudNodePayload(
            id: "tokyo3-001",
            name: "Japan 01",
            regionCode: "JP",
            wireGuardConfig: AuthSyncFixtures.sampleWGConfigTokyo,
            isDefault: true
        )
        let sg = YGCloudNodePayload(
            id: "sg-001",
            name: "Singapore 01",
            regionCode: "SG",
            wireGuardConfig: AuthSyncFixtures.sampleWGConfigSG,
            isDefault: false
        )

        _ = catalog.reconcileCloudNodes([tokyo, sg])
        try catalog.select("sg-001")

        let summary = catalog.reconcileCloudNodes([tokyo, sg], keepCurrentSelection: true)
        try expectEqual(summary.activeNodeRevoked, false, "sg-001 not revoked")
        try expectEqual(catalog.selectedID, "sg-001", "active connection stays on sg-001 even when tokyo is default")
    }

    static func testReconcileRevokeAllNodesToZero() throws {
        // Case A: cloud-only catalog -> empty catalog
        var cloudOnly = VPNNodeCatalog.initial
        let tokyo = YGCloudNodePayload(
            id: "tokyo3-001",
            name: "Japan 01",
            regionCode: "JP",
            wireGuardConfig: AuthSyncFixtures.sampleWGConfigTokyo,
            isDefault: true
        )
        _ = cloudOnly.reconcileCloudNodes([tokyo])
        let zeroSummary = cloudOnly.reconcileCloudNodes([])
        try expectEqual(zeroSummary.totalCloudNodes, 0, "zero cloud nodes")
        try expectEqual(zeroSummary.removedCount, 1, "1 cloud node removed")
        try expectEqual(zeroSummary.activeNodeRevoked, true, "active node revoked")
        try expectEqual(cloudOnly.nodes.count, 0, "no nodes left")
        try expectEqual(cloudOnly.selectedID, "", "selectedID cleared when nodes is empty")

        let roundTripped = try VPNNodeCatalog.decode(try JSONEncoder().encode(cloudOnly))
        try expectEqual(roundTripped.nodes.count, 0, "empty catalog decodes validly")
        try expectEqual(roundTripped.selectedID, "", "empty catalog selectedID stays empty")

        // Case B: mixed catalog -> local node survives and becomes selected
        var mixed = VPNNodeCatalog.initial
        let localID = try mixed.saveNode(VPNNodeDraft(alias: "Local HK", serverLabel: "HK Manual", regionCode: "HK"))
        try mixed.saveYAMLNode(
            YGYAMLNodeInput(
                name: "Local HK",
                protocolType: "vless",
                server: "hk.example.com",
                port: 443,
                proxyYAML: AuthSyncFixtures.sampleLocalYAML
            ),
            for: localID
        )
        _ = mixed.reconcileCloudNodes([tokyo])
        try expectEqual(mixed.selectedID, localID, "existing valid local selection preserved on cloud sync")
        try mixed.select("tokyo3-001")
        try expectEqual(mixed.selectedID, "tokyo3-001", "cloud node explicitly selected")

        let mixedZero = mixed.reconcileCloudNodes([])
        try expectEqual(mixedZero.totalCloudNodes, 0, "zero cloud nodes remain")
        try expectEqual(mixedZero.removedCount, 1, "cloud node removed")
        try expectEqual(mixedZero.activeNodeRevoked, true, "active cloud node revoked")
        try expectEqual(mixed.nodes.map(\.id), [localID], "local node preserved")
        try expectEqual(mixed.selectedID, localID, "selection falls back to local configured node")
    }

    static func testReconcileFiltersInvalidPayloads() throws {
        var catalog = VPNNodeCatalog.initial
        let valid = YGCloudNodePayload(
            id: "sg-001",
            name: "Singapore 01",
            regionCode: "SG",
            wireGuardConfig: AuthSyncFixtures.sampleWGConfigSG,
            isDefault: true
        )
        let duplicate = YGCloudNodePayload(
            id: "sg-001",
            name: "Duplicate SG",
            regionCode: "SG",
            wireGuardConfig: AuthSyncFixtures.sampleWGConfigSG
        )
        let badID = YGCloudNodePayload(
            id: "../escape",
            name: "Bad ID",
            wireGuardConfig: AuthSyncFixtures.sampleWGConfigSG
        )
        let emptyConfig = YGCloudNodePayload(
            id: "empty-001",
            name: "Empty Node",
            wireGuardConfig: nil,
            extraProxiesYAML: nil
        )
        let badYAML = YGCloudNodePayload(
            id: "bad-yaml",
            name: "Bad YAML",
            extraProxiesYAML: "proxies:\n  - name: bad\n"
        )
        let badPort = YGCloudNodePayload(
            id: "bad-port",
            name: "Bad Port",
            extraProxiesYAML: AuthSyncFixtures.sampleExtraProxiesUS,
            protocolType: "hysteria2",
            endpointHost: "us.example.com",
            endpointPort: 70000
        )

        let summary = catalog.reconcileCloudNodes([badID, emptyConfig, badYAML, badPort, valid, duplicate])
        try expectEqual(summary.totalCloudNodes, 1, "only 1 valid unique payload accepted")
        try expectEqual(summary.addedCount, 1, "sg-001 added")
        try expectEqual(catalog.nodes.first?.id, "sg-001", "valid cloud node placed first")
    }

    static func testClearCloudNodesPreservesLocalNodes() throws {
        var catalog = VPNNodeCatalog.initial
        let localID = try catalog.saveNode(VPNNodeDraft(alias: "Local HK", serverLabel: "HK Manual", regionCode: "HK"))
        try catalog.saveYAMLNode(
            YGYAMLNodeInput(
                name: "Local HK",
                protocolType: "vless",
                server: "hk.example.com",
                port: 443,
                proxyYAML: AuthSyncFixtures.sampleLocalYAML
            ),
            for: localID
        )
        let tokyo = YGCloudNodePayload(
            id: "tokyo3-001",
            name: "Japan 01",
            regionCode: "JP",
            wireGuardConfig: AuthSyncFixtures.sampleWGConfigTokyo,
            isDefault: true
        )
        let sg = YGCloudNodePayload(
            id: "sg-001",
            name: "Singapore 01",
            regionCode: "SG",
            wireGuardConfig: AuthSyncFixtures.sampleWGConfigSG
        )

        _ = catalog.reconcileCloudNodes([tokyo, sg])
        try expectEqual(catalog.selectedID, localID, "existing valid local selection preserved on cloud sync")
        try catalog.select("tokyo3-001")
        try expectEqual(catalog.selectedID, "tokyo3-001", "cloud node currently selected")

        let activeRemoved = catalog.clearCloudNodes()
        try expectEqual(activeRemoved, true, "clearCloudNodes reports active cloud node was removed")
        try expectEqual(catalog.nodes.map(\.id), [localID], "only local node remains")
        try expectEqual(catalog.selectedID, localID, "falls back to local node")

        let secondClear = catalog.clearCloudNodes()
        try expectEqual(secondClear, false, "second clearCloudNodes does nothing when only local nodes remain")
        try expectEqual(catalog.nodes.map(\.id), [localID], "local node still intact")
    }

    static func testReconcileRemovesBundledDefaultAndLegacyTokyo001WhenUnauthorized() throws {
        // Case A: bundled default node marked with isBundledDefault = true is removed on empty cloud sync,
        // while a manually imported local node survives.
        var catalog = VPNNodeCatalog.initial
        let bundledProfile = VPNProfile(name: "Japan 01", configuration: AuthSyncFixtures.sampleWGConfigTokyo)
        try catalog.saveProfile(bundledProfile, for: "tokyo3-001")
        catalog.markBundledDefault(for: "tokyo3-001")
        try expectEqual(catalog.nodes[0].isBundledDefault, true, "bundled default marked true")

        let manualID = try catalog.saveNode(VPNNodeDraft(alias: "Manual SG", serverLabel: "SG Manual", regionCode: "SG"))
        try catalog.saveProfile(VPNProfile(name: "Manual SG", configuration: AuthSyncFixtures.sampleWGConfigSG), for: manualID)
        try expectEqual(catalog.nodes.first(where: { $0.id == manualID })?.isBundledDefault, false, "manual node marked false")

        let summaryA = catalog.reconcileCloudNodes([])
        try expectEqual(summaryA.totalCloudNodes, 0, "no cloud nodes assigned")
        try expectEqual(summaryA.removedCount, 1, "unauthorized bundled default removed")
        try expectEqual(summaryA.activeNodeRevoked, true, "selected bundled default counted as revoked")
        try expectEqual(summaryA.onlineCount, 0, "onlineCount is 0")
        try expectEqual(summaryA.maintenanceCount, 0, "maintenanceCount is 0")
        try expectEqual(catalog.nodes.map(\.id), [manualID], "only manually imported local node survives")
        try expectEqual(catalog.selectedID, manualID, "selection falls back to surviving manual local node")

        // Case B: legacy untagged bundled Japan 01 (decoded from older keychain JSON without isBundledDefault)
        // is also cleaned up when cloud sync returns [], while manual local nodes remain.
        let legacyJSON = """
        {
          "formatVersion": 2,
          "selectedID": "tokyo3-001",
          "nodes": [
            {
              "id": "tokyo3-001",
              "alias": "Japan 01",
              "serverLabel": "VPN-Tokyo3-Japan-01",
              "regionCode": "JP",
              "profile": {
                "name": "Japan 01",
                "configuration": "[Interface]\\nPrivateKey = cGorX3lG8gQ2d7t6c9aF3J8wK2xM9pR4vT6yZ1nB5kE=\\nAddress = 10.66.66.2/32\\n\\n[Peer]\\nPublicKey = hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=\\nEndpoint = [2001:db8::1]:51820\\nAllowedIPs = 0.0.0.0/0\\n"
              }
            }
          ]
        }
        """
        var legacyCatalog = try VPNNodeCatalog.decode(Data(legacyJSON.utf8))
        try expectEqual(legacyCatalog.nodes[0].isCloudManaged, nil, "legacy bundled node has nil isCloudManaged")
        try expectEqual(legacyCatalog.nodes[0].isBundledDefault, nil, "legacy bundled node has nil isBundledDefault")
        let legacyLocalID = try legacyCatalog.saveNode(VPNNodeDraft(alias: "Local HK", serverLabel: "HK Manual", regionCode: "HK"))
        try legacyCatalog.saveYAMLNode(
            YGYAMLNodeInput(
                name: "Local HK",
                protocolType: "vless",
                server: "hk.example.com",
                port: 443,
                proxyYAML: AuthSyncFixtures.sampleLocalYAML
            ),
            for: legacyLocalID
        )

        let summaryB = legacyCatalog.reconcileCloudNodes([])
        try expectEqual(summaryB.removedCount, 1, "legacy untagged Japan 01 removed")
        try expectEqual(summaryB.activeNodeRevoked, true, "active legacy Japan 01 flagged revoked")
        try expectEqual(legacyCatalog.nodes.map(\.id), [legacyLocalID], "manual local node preserved")
        try expectEqual(legacyCatalog.selectedID, legacyLocalID, "selection moves to manual local node")

        // Case C: user manually replaces tokyo3-001 via saveProfile -> marked isBundledDefault = false -> preserved!
        var manualTokyo = VPNNodeCatalog.initial
        try manualTokyo.saveProfile(bundledProfile, for: "tokyo3-001")
        try expectEqual(manualTokyo.nodes[0].isBundledDefault, false, "manual saveProfile clears bundled flag")
        let summaryC = manualTokyo.reconcileCloudNodes([])
        try expectEqual(summaryC.removedCount, 0, "user-replaced tokyo3-001 is preserved as manual local node")
        try expectEqual(manualTokyo.nodes.map(\.id), ["tokyo3-001"], "manual tokyo3-001 remains")
    }

    static func testReconcileMaintenanceStatusDetectionAndSelection() throws {
        var catalog = VPNNodeCatalog.initial
        let tokyoOnline = YGCloudNodePayload(
            id: "tokyo3-001",
            name: "Japan 01",
            regionCode: "JP",
            status: "online",
            wireGuardConfig: AuthSyncFixtures.sampleWGConfigTokyo,
            isDefault: true
        )
        let sgOnline = YGCloudNodePayload(
            id: "sg-001",
            name: "Singapore 01",
            regionCode: "SG",
            status: "online",
            wireGuardConfig: AuthSyncFixtures.sampleWGConfigSG,
            isDefault: false
        )
        _ = catalog.reconcileCloudNodes([tokyoOnline, sgOnline])
        try expectEqual(catalog.selectedID, "tokyo3-001", "tokyo selected initially")

        // 1. Active node enters maintenance while connected (only node left is maintenance)
        let tokyoMaintenance = YGCloudNodePayload(
            id: "tokyo3-001",
            name: "Japan 01",
            regionCode: "JP",
            status: "maintenance",
            wireGuardConfig: AuthSyncFixtures.sampleWGConfigTokyo,
            isDefault: true
        )
        let maintOnly = catalog.reconcileCloudNodes([tokyoMaintenance], keepCurrentSelection: true)
        try expectEqual(maintOnly.activeNodeInMaintenance, true, "activeNodeInMaintenance must be true")
        try expectEqual(maintOnly.activeNodeRevoked, false, "maintenance is not revoked")
        try expectEqual(maintOnly.maintenanceCount, 1, "maintenanceCount should be 1")
        try expectEqual(maintOnly.onlineCount, 0, "onlineCount should be 0")
        try expectEqual(catalog.nodes.count, 1, "maintenance node remains visible")
        try expectEqual(catalog.nodes[0].isMaintenance, true, "node.isMaintenance should be true")
        try expectEqual(catalog.selectedID, "tokyo3-001", "fallback keeps first node when all are maintenance")

        // 2. When disconnected (keepCurrentSelection: false) and an online node exists, selection moves off maintenance node
        let mixed = catalog.reconcileCloudNodes([tokyoMaintenance, sgOnline], keepCurrentSelection: false)
        try expectEqual(mixed.activeNodeInMaintenance, true, "previous selection tokyo is in maintenance")
        try expectEqual(mixed.maintenanceCount, 1, "1 maintenance node")
        try expectEqual(mixed.onlineCount, 1, "1 online node")
        try expectEqual(catalog.selectedID, "sg-001", "selection prefers first online configured node")

        // 3. Offline status payload is ignored / treated as revoked
        let sgOffline = YGCloudNodePayload(
            id: "sg-001",
            name: "Singapore 01",
            regionCode: "SG",
            status: "offline",
            wireGuardConfig: AuthSyncFixtures.sampleWGConfigSG,
            isDefault: false
        )
        let offlineSummary = catalog.reconcileCloudNodes([tokyoMaintenance, sgOffline], keepCurrentSelection: true)
        try expectEqual(offlineSummary.totalCloudNodes, 1, "offline payload excluded from catalog")
        try expectEqual(offlineSummary.removedCount, 1, "offline sg-001 removed")
        try expectEqual(offlineSummary.activeNodeRevoked, true, "active sg-001 flagged revoked")
        try expectEqual(catalog.nodes.map(\.id), ["tokyo3-001"], "only maintenance tokyo remains")
    }

    static func testAdminAccountNotForVPNErrorMapping() throws {
        let withServerMsg = """
        {"error":{"code":"admin_account_not_for_vpn","message":"管理员账号仅用于登录管理后台，请使用成员 VPN 账号登录。"}}
        """
        let mappedWithMsg = YGAuthClient.mapHTTPError(status: 403, data: Data(withServerMsg.utf8))
        try expectEqual(
            mappedWithMsg,
            .adminAccountNotForVPN("管理员账号仅用于登录管理后台，请使用成员 VPN 账号登录。"),
            "maps admin_account_not_for_vpn preserving server message"
        )
        try expectEqual(
            mappedWithMsg.localizedDescription,
            "管理员账号仅用于登录管理后台，请使用成员 VPN 账号登录。",
            "localizedDescription uses server message when non-empty"
        )
        try expectEqual(mappedWithMsg.isWarningStyle, true, "admin mismatch uses warning banner tone")

        let emptyMsg = """
        {"error":{"code":"admin_account_not_for_vpn","message":"   "}}
        """
        let mappedFallback = YGAuthClient.mapHTTPError(status: 403, data: Data(emptyMsg.utf8))
        try expect(
            mappedFallback.localizedDescription.contains("管理员账号") && mappedFallback.localizedDescription.contains("VPN 用户"),
            "fallback message clearly guides user to create a member account in VPN 用户"
        )
    }

    static func testDefaultServerURLIsCloudflareWorker() throws {
        try expectEqual(
            YGAuthClient.defaultServerURL,
            "https://yg-vpn.juvymark1.workers.dev",
            "defaultServerURL points to production Cloudflare Worker"
        )
        try expectEqual(
            YGAuthClient.displayHost(for: YGAuthClient.defaultServerURL),
            "yg-vpn.juvymark1.workers.dev",
            "displayHost extracts worker host cleanly"
        )
    }

    static func testDecodeSyncLoginAndErrorJSON() throws {
        let syncJSON = """
        {
          "user": {
            "id": "usr_01",
            "username": "winjay",
            "email": "winjay@ygvpn.example",
            "role": "admin",
            "isAdmin": true,
            "status": "active",
            "maxDevices": 5,
            "expiresAt": null,
            "syncVersion": 4
          },
          "device": {
            "id": "dev_01",
            "deviceName": "WinJay 的 MacBook Pro",
            "osVersion": "macOS 15.2",
            "tunnelIP": "10.66.66.2",
            "lastSeenAt": "2026-12-06T11:35:00Z",
            "isCurrent": true
          },
          "syncVersion": 4,
          "syncedAt": "2026-12-06T11:35:00Z",
          "nodes": [
            {
              "id": "tokyo3-001",
              "name": "Japan 01",
              "regionCode": "JP",
              "serverLabel": "Japan 01",
              "exitIP": "172.237.6.124",
              "status": "online",
              "latencyMs": 192,
              "protocols": ["Hy2 v6", "Reality v6", "Reality v4", "WG"],
              "wireGuardConfig": "[Interface]\\nPrivateKey = cGorX3lG8gQ2d7t6c9aF3J8wK2xM9pR4vT6yZ1nB5kE=\\nAddress = 10.66.66.2/32\\n\\n[Peer]\\nPublicKey = hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=\\nEndpoint = [2001:db8::1]:51820\\nAllowedIPs = 0.0.0.0/0\\n",
              "extraProxiesYAML": "  - name: \\"Hy2-v6\\"\\n    type: hysteria2\\n    server: 2001:db8::1\\n    port: 443\\n",
              "protocolType": null,
              "endpointHost": null,
              "endpointPort": null,
              "relay": null,
              "isDefault": true
            }
          ],
          "devices": [
            {
              "id": "dev_01",
              "deviceName": "WinJay 的 MacBook Pro",
              "osVersion": "macOS 15.2",
              "tunnelIP": "10.66.66.2",
              "lastSeenAt": "2026-12-06T11:35:00Z",
              "isCurrent": true
            },
            {
              "id": "dev_02",
              "deviceName": "Mac mini",
              "osVersion": null,
              "tunnelIP": "10.66.66.3",
              "lastSeenAt": "2026-12-06T09:10:00.123456Z",
              "isCurrent": false
            }
          ]
        }
        """
        let syncDecoded = try JSONDecoder().decode(YGClientSyncResponse.self, from: Data(syncJSON.utf8))
        try expectEqual(syncDecoded.user.username, "winjay", "user decoded")
        try expectEqual(syncDecoded.user.isAdminUser, true, "admin flag decoded")
        try expectEqual(syncDecoded.syncVersion, 4, "syncVersion decoded")
        try expectEqual(syncDecoded.nodes.count, 1, "1 node decoded")
        try expectEqual(syncDecoded.nodes[0].protocols, ["Hy2 v6", "Reality v6", "Reality v4", "WG"], "protocols decoded")
        try expectEqual(syncDecoded.nodes[0].protocolType, nil, "null protocolType decoded as nil")
        try expectEqual(syncDecoded.nodes[0].relay, nil, "null relay decoded as nil")
        try expectEqual(syncDecoded.devices.count, 2, "2 devices decoded")

        // Go nil slice ("nodes": null, "devices": null) must decode safely as empty arrays
        let nullSliceSyncJSON = """
        {
          "user": { "id": "usr_02", "username": "guest" },
          "device": null,
          "syncVersion": 0,
          "syncedAt": null,
          "nodes": null,
          "devices": null
        }
        """
        let nullDecoded = try JSONDecoder().decode(YGClientSyncResponse.self, from: Data(nullSliceSyncJSON.utf8))
        try expectEqual(nullDecoded.nodes.count, 0, "null nodes becomes empty array")
        try expectEqual(nullDecoded.devices.count, 0, "null devices becomes empty array")
        try expectEqual(nullDecoded.device, nil, "null device decoded as nil")

        // Login response decoding
        let loginJSON = """
        {
          "accessToken": "eyJhbGciOiJIUzI1NiJ9.access",
          "expiresIn": 3600,
          "refreshToken": "eyJhbGciOiJIUzI1NiJ9.refresh",
          "user": {
            "id": "usr_01",
            "username": "winjay",
            "email": "winjay@ygvpn.example",
            "role": "member",
            "isAdmin": false,
            "status": "active",
            "maxDevices": 3,
            "expiresAt": null,
            "syncVersion": 1
          },
          "device": null
        }
        """
        let loginDecoded = try JSONDecoder().decode(YGAuthLoginResponse.self, from: Data(loginJSON.utf8))
        try expectEqual(loginDecoded.accessToken, "eyJhbGciOiJIUzI1NiJ9.access", "accessToken decoded")
        try expectEqual(loginDecoded.expiresIn, 3600, "expiresIn decoded")
        try expectEqual(loginDecoded.user.effectiveMaxDevices, 3, "maxDevices decoded")
        try expectEqual(loginDecoded.device, nil, "nullable device decoded")

        // Error response decoding & HTTP error mapping
        let wrongCredsJSON = """
        {"error":{"code":"invalid_credentials","message":"bad password","remainingAttempts":4}}
        """
        let errDecoded = try JSONDecoder().decode(YGAuthErrorResponse.self, from: Data(wrongCredsJSON.utf8))
        try expectEqual(errDecoded.error.code, "invalid_credentials", "error code decoded")
        try expectEqual(errDecoded.error.remainingAttempts, 4, "remainingAttempts decoded")

        let mappedCreds = YGAuthClient.mapHTTPError(status: 401, data: Data(wrongCredsJSON.utf8))
        try expectEqual(mappedCreds, .invalidCredentials(remainingAttempts: 4), "invalid_credentials mapped with remainingAttempts")
        try expect(mappedCreds.localizedDescription.contains("剩余 4 次"), "localized message mentions remaining attempts")

        let lockedJSON = """
        {"error":{"code":"account_locked","message":"账号已锁定 15 分钟","remainingAttempts":null}}
        """
        let mappedLocked = YGAuthClient.mapHTTPError(status: 429, data: Data(lockedJSON.utf8))
        try expectEqual(mappedLocked, .accountLocked("账号已锁定 15 分钟"), "account_locked mapped")

        let quotaJSON = """
        {"error":{"code":"device_quota_exceeded","message":"超过设备上限"}}
        """
        let mappedQuota = YGAuthClient.mapHTTPError(status: 403, data: Data(quotaJSON.utf8))
        try expectEqual(mappedQuota, .deviceQuotaExceeded("超过设备上限"), "device_quota_exceeded mapped")

        let bare401 = YGAuthClient.mapHTTPError(status: 401, data: Data())
        try expectEqual(bare401, .sessionExpired, "bare 401 maps to sessionExpired")
    }

    static func testServerURLNormalizationAndDateParsing() throws {
        try expectEqual(
            try YGAuthClient.normalizeServerURL("  HTTP://127.0.0.1:8787///  "),
            "http://127.0.0.1:8787",
            "normalizes scheme and strips trailing slashes"
        )
        try expectEqual(
            try YGAuthClient.normalizeServerURL("https://auth.ygvpn.example/api/"),
            "https://auth.ygvpn.example/api",
            "strips single trailing slash"
        )
        try expectEqual(
            YGAuthClient.displayHost(for: "http://127.0.0.1:8787"),
            "127.0.0.1:8787",
            "displayHost keeps non-default port"
        )
        try expectEqual(
            YGAuthClient.displayHost(for: "https://auth.ygvpn.example:443"),
            "auth.ygvpn.example",
            "displayHost hides default 443 port"
        )

        var invalidRejected = false
        do {
            _ = try YGAuthClient.normalizeServerURL("ftp://example.com")
        } catch let error as YGAuthError {
            invalidRejected = (error == .invalidServerURL)
        }
        try expect(invalidRejected, "non-http(s) URL rejected")

        try expect(YGAuthClient.parseISO8601("2026-12-06T11:35:00Z") != nil, "RFC3339 plain parses")
        try expect(YGAuthClient.parseISO8601("2026-12-06T11:35:00.123456Z") != nil, "RFC3339 fractional parses")
        try expect(YGAuthClient.parseISO8601(nil) == nil, "nil date returns nil")
    }

    static func testTerminalRevocationClassification() throws {
        // Positive cases: terminal revocation errors must trigger auto-disconnect & cloud cache purge.
        let terminalCases: [YGAuthError] = [
            .accountDisabled(nil),
            .accountDisabled("该账号已被停用"),
            .accountExpired(nil),
            .accountExpired("该账号已过期"),
            .sessionExpired
        ]
        for err in terminalCases {
            try expectEqual(err.isTerminalRevocation, true, "\(err) must be terminal revocation")
        }

        // Negative cases: transient network, 5xx, validation, or login-only errors must NOT drop connection or cache.
        let nonTerminalCases: [YGAuthError] = [
            .serverUnreachable,
            .serverError(code: "http_500", message: "internal error"),
            .serverError(code: "http_502", message: "bad gateway"),
            .serverError(code: "http_503", message: "service unavailable"),
            .serverError(code: "forbidden", message: "waf blocked"),
            .decodingError,
            .invalidServerURL,
            .keychainFailure(-25300),
            .invalidCredentials(remainingAttempts: 3),
            .missingCredentials,
            .accountLocked("locked"),
            .deviceQuotaExceeded("max devices"),
            .adminAccountNotForVPN("admin only")
        ]
        for err in nonTerminalCases {
            try expectEqual(err.isTerminalRevocation, false, "\(err) must NOT be terminal revocation")
        }

        // HTTP wire error mapping -> isTerminalRevocation
        let disabledJSON = #"{"error":{"code":"account_disabled","message":"该账号已被停用"}}"#
        let disabledErr = YGAuthClient.mapHTTPError(status: 403, data: Data(disabledJSON.utf8))
        try expectEqual(disabledErr, .accountDisabled("该账号已被停用"), "403 account_disabled maps accurately")
        try expectEqual(disabledErr.isTerminalRevocation, true, "403 account_disabled is terminal")

        let expiredJSON = #"{"error":{"code":"account_expired","message":"该账号已过期"}}"#
        let expiredErr = YGAuthClient.mapHTTPError(status: 403, data: Data(expiredJSON.utf8))
        try expectEqual(expiredErr, .accountExpired("该账号已过期"), "403 account_expired maps accurately")
        try expectEqual(expiredErr.isTerminalRevocation, true, "403 account_expired is terminal")

        for code in ["token_expired", "unauthorized", "device_revoked", "session_revoked"] {
            let payload = #"{"error":{"code":"\#(code)","message":"revoked"}}"#
            let mapped = YGAuthClient.mapHTTPError(status: 401, data: Data(payload.utf8))
            try expectEqual(mapped, .sessionExpired, "401 \(code) maps to sessionExpired")
            try expectEqual(mapped.isTerminalRevocation, true, "401 \(code) is terminal")
        }

        for status in [500, 502, 503, 504] {
            let mapped = YGAuthClient.mapHTTPError(status: status, data: Data())
            try expectEqual(mapped.isTerminalRevocation, false, "HTTP \(status) must NOT be terminal")
        }
        let wafForbidden = #"{"error":{"code":"forbidden","message":"blocked by proxy"}}"#
        let mappedWaf = YGAuthClient.mapHTTPError(status: 403, data: Data(wafForbidden.utf8))
        try expectEqual(mappedWaf.isTerminalRevocation, false, "unknown 403 forbidden must NOT be terminal")
    }

    static func testTerminalRevocationCloudCleanupAndDisconnectDecision() throws {
        let tokyo = YGCloudNodePayload(
            id: "tokyo3-001",
            name: "Japan 01",
            regionCode: "JP",
            wireGuardConfig: AuthSyncFixtures.sampleWGConfigTokyo,
            isDefault: true
        )
        let sg = YGCloudNodePayload(
            id: "sg-001",
            name: "Singapore 01",
            regionCode: "SG",
            wireGuardConfig: AuthSyncFixtures.sampleWGConfigSG
        )

        // Scenario 1: Active cloud node selected -> clearCloudNodes returns true (disconnect active tunnel) & keeps local node.
        var mixed = VPNNodeCatalog.initial
        let localID = try mixed.saveNode(VPNNodeDraft(alias: "Local HK", serverLabel: "HK Manual", regionCode: "HK"))
        try mixed.saveYAMLNode(
            YGYAMLNodeInput(
                name: "Local HK",
                protocolType: "vless",
                server: "hk.example.com",
                port: 443,
                proxyYAML: AuthSyncFixtures.sampleLocalYAML
            ),
            for: localID
        )
        _ = mixed.reconcileCloudNodes([tokyo, sg])
        try mixed.select("sg-001")
        let shouldDisconnectCloud = mixed.clearCloudNodes()
        try expectEqual(shouldDisconnectCloud, true, "removing active cloud node must signal disconnect")
        try expectEqual(mixed.nodes.map(\.id), [localID], "all cloud nodes purged while local node survives")
        try expectEqual(mixed.selectedID, localID, "selection falls back to surviving local node")

        // Scenario 2: Active local node selected -> clearCloudNodes returns false (do not drop local tunnel), yet still purges cloud cache.
        _ = mixed.reconcileCloudNodes([tokyo, sg], keepCurrentSelection: true)
        try mixed.select(localID)
        let shouldDisconnectLocal = mixed.clearCloudNodes()
        try expectEqual(shouldDisconnectLocal, false, "local node connection must not be disconnected on cloud revocation")
        try expectEqual(mixed.nodes.map(\.id), [localID], "cached cloud nodes still purged even when idle/on local node")
        try expectEqual(mixed.selectedID, localID, "local selection preserved")

        // Scenario 3: Cloud-only catalog -> clearCloudNodes empties catalog cleanly and round-trips safely.
        var cloudOnly = VPNNodeCatalog.initial
        _ = cloudOnly.reconcileCloudNodes([tokyo])
        let removedOnly = cloudOnly.clearCloudNodes()
        try expectEqual(removedOnly, true, "sole cloud node flagged as removed")
        try expectEqual(cloudOnly.nodes.count, 0, "no cloud nodes remain")
        try expectEqual(cloudOnly.selectedID, "", "selectedID cleared")
        let roundTripped = try VPNNodeCatalog.decode(try JSONEncoder().encode(cloudOnly))
        try expectEqual(roundTripped.nodes.count, 0, "empty catalog round-trips cleanly")
    }

    static func testDetectForeignTunRoute() throws {
        let clashPartyNetstat = """
        Routing tables

        Internet:
        Destination        Gateway            Flags               Netif Expire
        default            192.168.1.1        UGScg                 en0
        1                  198.18.0.1         UGSc               utun1500
        2/7                198.18.0.1         UGSc               utun1500
        127                127.0.0.1          UCS                   lo0
        127.0.0.1          127.0.0.1          UH                    lo0
        128.0/1            198.18.0.1         UGSc               utun1500
        192.168.1          link#7             UCS                   en0      !
        198.18/15          link#24            UCS                utun1500
        198.18.0.1         198.18.0.1         UH                 utun1500
        """
        try expectEqual(
            YGMihomoEngine.detectForeignTunRoute(in: clashPartyNetstat),
            "utun1500",
            "detects Clash Party FakeIP / half-global route on utun1500"
        )

        let fakeIPGatewayOnly = """
        Destination        Gateway            Flags               Netif Expire
        default            198.18.0.1         UGScg                 utun6
        """
        try expectEqual(
            YGMihomoEngine.detectForeignTunRoute(in: fakeIPGatewayOnly),
            "utun6",
            "detects FakeIP gateway 198.18.0.1 on utun6"
        )

        let halfGlobalZeroSlashOne = """
        Destination        Gateway            Flags               Netif Expire
        default            192.168.1.1        UGScg                 en0
        0/1                172.19.0.1         UGSc                  utun4
        128.0/1            172.19.0.1         UGSc                  utun4
        """
        try expectEqual(
            YGMihomoEngine.detectForeignTunRoute(in: halfGlobalZeroSlashOne),
            "utun4",
            "detects 0/1 half-global route on utun4"
        )

        let halfGlobal128Only = """
        Destination        Gateway            Flags               Netif Expire
        default            192.168.1.1        UGScg                 en0
        128.0/1            link#22            UCS                   utun9
        """
        try expectEqual(
            YGMihomoEngine.detectForeignTunRoute(in: halfGlobal128Only),
            "utun9",
            "detects 128.0/1 half-global route on utun9"
        )

        let normalEn0Netstat = """
        Routing tables

        Internet:
        Destination        Gateway            Flags               Netif Expire
        default            192.168.1.1        UGScg                 en0
        default            192.168.1.1        UGScIg                en1
        127                127.0.0.1          UCS                   lo0
        127.0.0.1          127.0.0.1          UH                    lo0
        169.254            link#7             UCS                   en0      !
        192.168.0/23       link#7             UCS                   en0      !
        10.255.255.1       10.255.255.2       UH                    utun0
        224.0.0/4          link#7             UmCS                  en0      !
        """
        try expectEqual(
            YGMihomoEngine.detectForeignTunRoute(in: normalEn0Netstat),
            nil,
            "normal en0/en1 routes with benign system utun0 must return nil"
        )

        let malformedIface = """
        Destination        Gateway            Flags               Netif Expire
        1                  198.18.0.1         UGSc                  utun
        128.0/1            198.18.0.1         UGSc               utunabc
        0/1                198.18.0.1         UGSc                  en0
        """
        try expectEqual(
            YGMihomoEngine.detectForeignTunRoute(in: malformedIface),
            nil,
            "non-utunN interfaces must not trigger false positive"
        )
        try expectEqual(YGMihomoEngine.detectForeignTunRoute(in: ""), nil, "empty output returns nil")

        try expectEqual(
            YGMihomoEngine.foreignTunConflictMessage(for: "utun1500"),
            "连接超时：检测到本机开启了其他代理的 TUN 模式（utun1500，如 Clash Party），可能拦截了节点流量；请先关闭对方 TUN 后重试。",
            "foreignTunConflictMessage matches expected user-facing copy"
        )
    }

    static func testImportedProxyGroupsIsolationAndDeletion() throws {
        try expectEqual(VPNNodeCatalog.normalizedImportedGroupName(from: "机场A.yaml"), "机场A", "strips .yaml extension")
        try expectEqual(VPNNodeCatalog.normalizedImportedGroupName(from: "/tmp/My Sub.yml"), "My Sub", "strips path and .yml")
        try expectEqual(VPNNodeCatalog.normalizedImportedGroupName(from: "   .yaml "), nil, "blank stem returns nil")

        var catalog = VPNNodeCatalog.initial
        let tokyo = YGCloudNodePayload(
            id: "tokyo3-001",
            name: "Japan 01",
            regionCode: "JP",
            wireGuardConfig: AuthSyncFixtures.sampleWGConfigTokyo,
            isDefault: true
        )
        _ = catalog.reconcileCloudNodes([tokyo])

        // Import group A containing a node with the same name as the company node ("Japan 01") plus "HK 01".
        let groupAInputs = [
            YGYAMLNodeInput(name: "Japan 01", protocolType: "vless", server: "jp-a.example.com", port: 443, proxyYAML: AuthSyncFixtures.sampleLocalYAML),
            YGYAMLNodeInput(name: "HK 01", protocolType: "vless", server: "hk-a.example.com", port: 443, proxyYAML: AuthSyncFixtures.sampleLocalYAML),
        ]
        let sumA = try catalog.importYAMLNodes(groupAInputs, groupName: "机场A", replaceMatchingNames: true)
        try expectEqual(sumA.addedCount, 2, "group A adds 2 nodes without overwriting company Japan 01")
        try expectEqual(sumA.updatedCount, 0, "company node must not be updated by local YAML")
        let companyTokyo = catalog.nodes.first(where: { $0.id == "tokyo3-001" })
        try expectEqual(companyTokyo?.isCloudManaged, true, "company Japan 01 remains cloud-managed")
        try expectEqual(companyTokyo?.groupName, nil, "company node keeps nil groupName")

        // Import group B with same alias "HK 01" -> must NOT overwrite group A's HK 01.
        let groupBInputs = [
            YGYAMLNodeInput(name: "HK 01", protocolType: "vless", server: "hk-b.example.com", port: 443, proxyYAML: AuthSyncFixtures.sampleLocalYAML),
        ]
        let sumB = try catalog.importYAMLNodes(groupBInputs, groupName: "机场B", replaceMatchingNames: true)
        try expectEqual(sumB.addedCount, 1, "group B creates distinct node in its own group")
        try expectEqual(catalog.nodes.filter { $0.groupName == "机场A" }.count, 2, "group A still has 2 nodes")
        try expectEqual(catalog.nodes.filter { $0.groupName == "机场B" }.count, 1, "group B has 1 node")

        // Re-importing group A updates its existing node in-place.
        let reimportA = try catalog.importYAMLNodes([groupAInputs[1]], groupName: "机场A", replaceMatchingNames: true)
        try expectEqual(reimportA.addedCount, 0, "re-importing into same group does not duplicate")
        try expectEqual(reimportA.updatedCount, 1, "re-importing into same group updates in-place")

        // Keychain JSON round-trip preserves groupName.
        let decoded = try VPNNodeCatalog.decode(try JSONEncoder().encode(catalog))
        try expectEqual(decoded.nodes.filter { $0.groupName == "机场A" }.count, 2, "groupName survives JSON round-trip")
        try expectEqual(decoded.nodes.filter { $0.groupName == "机场B" }.count, 1, "group B survives JSON round-trip")

        // Deleting group A removes only group A and leaves company + group B intact.
        let groupANodeID = catalog.nodes.first(where: { $0.groupName == "机场A" })!.id
        try catalog.select(groupANodeID)
        let deleted = catalog.removeImportedGroup(named: "机场A")
        try expectEqual(deleted.removedCount, 2, "removed 2 nodes in group A")
        try expectEqual(deleted.removedSelected, true, "detected active selection belonged to deleted group")
        try expectEqual(catalog.nodes.filter { $0.groupName == "机场A" }.count, 0, "group A completely removed")
        try expectEqual(catalog.nodes.filter { $0.isCloudManaged == true }.count, 1, "company node untouched")
        try expectEqual(catalog.nodes.filter { $0.groupName == "机场B" }.count, 1, "group B untouched")
    }

    static func testTrafficModelsAvatarDecodeAndReconcilePassthrough() throws {
        // 1. Flexible decoding of YGTrafficTotals (Double / String / omitted totalBytes)
        let flexTotalsJSON = """
        {
          "periodMonth": "2026-12",
          "rxBytes": 123456.0,
          "txBytes": "654321"
        }
        """
        let flexTotals = try JSONDecoder().decode(YGTrafficTotals.self, from: Data(flexTotalsJSON.utf8))
        try expectEqual(flexTotals.periodMonth, "2026-12", "periodMonth decoded")
        try expectEqual(flexTotals.rxBytes, 123_456, "Double rxBytes decoded")
        try expectEqual(flexTotals.txBytes, 654_321, "String txBytes decoded")
        try expectEqual(flexTotals.totalBytes, 777_777, "omitted totalBytes derived from rx+tx")

        // 2. YGNodeTrafficSummary default quota & warning levels
        try expectEqual(YGNodeTrafficSummary.defaultMonthlyQuotaBytes, 1_000_000_000_000, "default quota is 1 TB decimal")
        let warningNodeJSON = """
        {
          "periodMonth": "2026-12",
          "rxBytes": 700000000000,
          "txBytes": 150000000000
        }
        """
        let warningNode = try JSONDecoder().decode(YGNodeTrafficSummary.self, from: Data(warningNodeJSON.utf8))
        try expectEqual(warningNode.monthlyQuotaBytes, 1_000_000_000_000, "missing quota falls back to 1 TB")
        try expectEqual(warningNode.totalBytes, 850_000_000_000, "totalBytes derived")
        try expectEqual(warningNode.usagePercent, 85.0, "usagePercent computed")
        try expectEqual(warningNode.warningLevel, "warning", "85% maps to warning")
        try expectEqual(warningNode.isWarning, true, "isWarning true")
        try expectEqual(warningNode.isExceeded, false, "isExceeded false")

        let exceededNodeJSON = """
        {
          "periodMonth": "2026-12",
          "rxBytes": 900000000000,
          "txBytes": 200000000000,
          "totalBytes": 1100000000000,
          "monthlyQuotaBytes": 1000000000000,
          "usagePercent": 110.0,
          "warningLevel": "exceeded"
        }
        """
        let exceededNode = try JSONDecoder().decode(YGNodeTrafficSummary.self, from: Data(exceededNodeJSON.utf8))
        try expectEqual(exceededNode.isExceeded, true, "110% maps to exceeded")

        // 3. Full sync JSON with avatarId, periodMonth, monthlyTraffic on user/device/node
        let syncJSON = """
        {
          "periodMonth": "2026-12",
          "monthlyTraffic": {
            "periodMonth": "2026-12",
            "rxBytes": 400000000000,
            "txBytes": 100000000000,
            "totalBytes": 500000000000
          },
          "user": {
            "id": "usr_09",
            "username": "alice",
            "email": "alice@example.com",
            "role": "member",
            "avatarId": "A03",
            "monthlyTraffic": {
              "periodMonth": "2026-12",
              "rxBytes": 400000000000,
              "txBytes": 100000000000,
              "totalBytes": 500000000000
            }
          },
          "syncVersion": 9,
          "syncedAt": "2026-12-07T03:00:00Z",
          "nodes": [
            {
              "id": "tokyo3-001",
              "name": "Japan 01",
              "regionCode": "JP",
              "status": "online",
              "wireGuardConfig": "[Interface]\\nPrivateKey = cGorX3lG8gQ2d7t6c9aF3J8wK2xM9pR4vT6yZ1nB5kE=\\nAddress = 10.66.66.2/32\\n\\n[Peer]\\nPublicKey = hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=\\nEndpoint = [2001:db8::1]:51820\\nAllowedIPs = 0.0.0.0/0\\n",
              "isDefault": true,
              "monthlyQuotaBytes": 2000000000000,
              "monthlyTraffic": {
                "periodMonth": "2026-12",
                "rxBytes": 1500000000000,
                "txBytes": 200000000000,
                "totalBytes": 1700000000000,
                "monthlyQuotaBytes": 2000000000000,
                "usagePercent": 85.0,
                "warningLevel": "warning"
              }
            }
          ],
          "devices": [
            {
              "id": "dev_09",
              "deviceName": "Alice MacBook",
              "isCurrent": true,
              "monthlyTraffic": {
                "periodMonth": "2026-12",
                "rxBytes": 250000000000,
                "txBytes": 50000000000,
                "totalBytes": 300000000000
              }
            }
          ]
        }
        """
        let syncResp = try JSONDecoder().decode(YGClientSyncResponse.self, from: Data(syncJSON.utf8))
        try expectEqual(syncResp.periodMonth, "2026-12", "sync periodMonth decoded")
        try expectEqual(syncResp.user.avatarId, "A03", "user avatarId decoded")
        try expectEqual(syncResp.monthlyTraffic?.totalBytes, 500_000_000_000, "top-level monthlyTraffic decoded")
        try expectEqual(syncResp.devices[0].monthlyTraffic?.totalBytes, 300_000_000_000, "device monthlyTraffic decoded")
        try expectEqual(syncResp.nodes[0].monthlyQuotaBytes, 2_000_000_000_000, "node monthlyQuotaBytes decoded")
        try expectEqual(syncResp.nodes[0].monthlyTraffic?.warningLevel, "warning", "node monthlyTraffic decoded")

        // 4. Legacy YGAuthSession JSON (without avatarId & monthlyTraffic) decodes safely
        let legacySessionJSON = """
        {
          "serverURL": "https://yg-vpn.juvymark1.workers.dev",
          "accessToken": "acc",
          "refreshToken": "ref",
          "user": { "id": "u1", "username": "legacy" },
          "syncVersion": 2,
          "devices": [],
          "sessionExpired": false
        }
        """
        let legacySession = try JSONDecoder().decode(YGAuthSession.self, from: Data(legacySessionJSON.utf8))
        try expectEqual(legacySession.avatarId, "", "legacy session avatarId defaults to empty")
        try expectEqual(legacySession.monthlyTraffic, nil, "legacy session monthlyTraffic defaults to nil")

        // 5. reconcileCloudNodes passes monthlyQuotaBytes/monthlyTraffic through for cloud nodes only
        var catalog = VPNNodeCatalog.initial
        let localID = try catalog.saveNode(VPNNodeDraft(alias: "Local HK", serverLabel: "HK", regionCode: "HK"))
        try catalog.saveYAMLNode(
            YGYAMLNodeInput(name: "Local HK", protocolType: "vless", server: "hk.example.com", port: 443, proxyYAML: AuthSyncFixtures.sampleLocalYAML),
            for: localID
        )
        _ = catalog.reconcileCloudNodes(syncResp.nodes)
        let cloudNode = catalog.nodes.first(where: { $0.id == "tokyo3-001" })
        let localNode = catalog.nodes.first(where: { $0.id == localID })
        try expectEqual(cloudNode?.monthlyQuotaBytes, 2_000_000_000_000, "cloud node preserves monthlyQuotaBytes")
        try expectEqual(cloudNode?.monthlyTraffic?.totalBytes, 1_700_000_000_000, "cloud node preserves monthlyTraffic")
        try expectEqual(localNode?.monthlyQuotaBytes, nil, "local node monthlyQuotaBytes stays nil")
        try expectEqual(localNode?.monthlyTraffic, nil, "local node monthlyTraffic stays nil")

        // updateNodeTraffic updates cloud node only
        let refreshedNodeTraffic = YGNodeTrafficSummary(
            periodMonth: "2026-12",
            rxBytes: 1_800_000_000_000,
            txBytes: 300_000_000_000,
            monthlyQuotaBytes: 2_000_000_000_000
        )
        catalog.updateNodeTraffic(nodeID: "tokyo3-001", monthlyTraffic: refreshedNodeTraffic)
        catalog.updateNodeTraffic(nodeID: localID, monthlyTraffic: refreshedNodeTraffic)
        try expectEqual(catalog.nodes.first(where: { $0.id == "tokyo3-001" })?.monthlyTraffic?.isExceeded, true, "cloud node traffic updated in memory")
        try expectEqual(catalog.nodes.first(where: { $0.id == localID })?.monthlyTraffic, nil, "local node ignored by updateNodeTraffic")

        // 6. 409 conflict HTTP error maps to clear Chinese non-terminal error
        let conflictJSON = #"{"error":{"code":"conflict","message":"username already exists"}}"#
        let conflictErr = YGAuthClient.mapHTTPError(status: 409, data: Data(conflictJSON.utf8))
        try expectEqual(conflictErr.isTerminalRevocation, false, "409 conflict is not terminal revocation")
        try expect(conflictErr.localizedDescription.contains("用户名已被占用"), "409 conflict provides clear Chinese message")
    }

    static func testControlPlaneDirectRuleAndFakeIPFilter() throws {
        // Public control-plane endpoints (e.g. *.workers.dev) must NOT be forced DIRECT so they can route via proxy.
        try expect(YGMihomoEngine.controlPlaneDirectRule(for: "https://yg-vpn.juvymark1.workers.dev") == nil, "public worker domain returns nil")
        try expect(YGMihomoEngine.controlPlaneDirectRule(for: "https://[2001:db8::1]:8443") == nil, "public IPv6 returns nil")
        try expect(YGMihomoEngine.controlPlaneDirectRule(for: "http://172.32.0.1:8787") == nil, "non-RFC1918 IPv4 returns nil")

        let loopbackV4 = YGMihomoEngine.controlPlaneDirectRule(for: "http://127.0.0.1:8787")
        try expectEqual(loopbackV4?.rule, "IP-CIDR,127.0.0.1/32,DIRECT,no-resolve", "loopback IPv4 produces IP-CIDR/32 direct rule")
        try expectEqual(loopbackV4?.fakeIPFilterHost, nil, "IPv4 does not enter fake-ip-filter")

        let lanV4 = YGMihomoEngine.controlPlaneDirectRule(for: "http://192.168.1.10:8787")
        try expectEqual(lanV4?.rule, "IP-CIDR,192.168.1.10/32,DIRECT,no-resolve", "RFC1918 IPv4 produces direct rule")

        let rfc10 = YGMihomoEngine.controlPlaneDirectRule(for: "http://10.0.0.5:8787")
        try expectEqual(rfc10?.rule, "IP-CIDR,10.0.0.5/32,DIRECT,no-resolve", "10.0.0.0/8 IPv4 produces direct rule")

        let rfc172 = YGMihomoEngine.controlPlaneDirectRule(for: "http://172.16.0.1:8787")
        try expectEqual(rfc172?.rule, "IP-CIDR,172.16.0.1/32,DIRECT,no-resolve", "172.16.0.0/12 IPv4 produces direct rule")

        let loopbackV6 = YGMihomoEngine.controlPlaneDirectRule(for: "http://[::1]:8787")
        try expectEqual(loopbackV6?.rule, "IP-CIDR6,::1/128,DIRECT,no-resolve", "loopback IPv6 produces IP-CIDR6/128 direct rule")
        try expectEqual(loopbackV6?.fakeIPFilterHost, nil, "IPv6 does not enter fake-ip-filter")

        let ulaV6 = YGMihomoEngine.controlPlaneDirectRule(for: "http://[fd00::1]:8787")
        try expectEqual(ulaV6?.rule, "IP-CIDR6,fd00::1/128,DIRECT,no-resolve", "ULA IPv6 produces IP-CIDR6/128 direct rule")

        let localhostDirect = YGMihomoEngine.controlPlaneDirectRule(for: "http://localhost:8787")
        try expectEqual(localhostDirect?.rule, "DOMAIN,localhost,DIRECT", "localhost produces DOMAIN direct rule")
        try expectEqual(localhostDirect?.fakeIPFilterHost, "localhost", "localhost enters fake-ip-filter")

        let mdnsLocal = YGMihomoEngine.controlPlaneDirectRule(for: "http://vpn-api.local:8787")
        try expectEqual(mdnsLocal?.rule, "DOMAIN,vpn-api.local,DIRECT", "*.local produces DOMAIN direct rule")
        try expectEqual(mdnsLocal?.fakeIPFilterHost, "vpn-api.local", "*.local enters fake-ip-filter")

        try expect(YGMihomoEngine.controlPlaneDirectRule(for: "") == nil, "empty URL returns nil")
        try expect(YGMihomoEngine.controlPlaneDirectRule(for: "https://bad,host.example") == nil, "malformed host rejected")
    }

    static func testReconcileAbsorbsLocalDuplicatesAndPublicTemplateByPeerPublicKey() throws {
        var catalog = VPNNodeCatalog.initial

        // Manually imported copy of SG (same Peer PublicKey as cloud sg-001, but random local UUID)
        let localSGID = try catalog.saveNode(VPNNodeDraft(alias: "Japan 02", serverLabel: "Local Manual JP02", regionCode: "JP"))
        try catalog.saveProfile(VPNProfile(name: "Japan 02", configuration: AuthSyncFixtures.sampleWGConfigSG), for: localSGID)

        // Independent local VLESS node that must never be touched
        let localHKID = try catalog.saveNode(VPNNodeDraft(alias: "Local HK", serverLabel: "HK", regionCode: "HK"))
        try catalog.saveYAMLNode(
            YGYAMLNodeInput(name: "Local HK", protocolType: "vless", server: "hk.example.com", port: 443, proxyYAML: AuthSyncFixtures.sampleLocalYAML),
            for: localHKID
        )
        try catalog.select(localSGID)

        // 1. Server returns full Tokyo + public template (no PrivateKey/Address) for SG
        let sgPublicTemplate = """
        # Public template without PrivateKey/Address
        [Interface]
        DNS = 1.1.1.1
        MTU = 1280

        [Peer]
        PublicKey = 3p7bfXt9wbTTW2HC7OQ1Nz+DQ8hbeGdNrfx+FG+IK0E=
        Endpoint = 198.51.100.20:51820
        AllowedIPs = 0.0.0.0/0
        """
        let tokyoCloud = YGCloudNodePayload(
            id: "tokyo3-001",
            name: "Japan 01",
            regionCode: "JP",
            wireGuardConfig: AuthSyncFixtures.sampleWGConfigTokyo,
            isDefault: true
        )
        let sgTemplateCloud = YGCloudNodePayload(
            id: "tokyo3-002",
            name: "Japan 02",
            regionCode: "JP",
            wireGuardConfig: sgPublicTemplate
        )

        let summary1 = catalog.reconcileCloudNodes([tokyoCloud, sgTemplateCloud])
        try expectEqual(summary1.totalCloudNodes, 2, "template node promoted to cloud using local profile")
        try expectEqual(catalog.nodes.filter { $0.isCloudManaged == true }.map(\.id), ["tokyo3-001", "tokyo3-002"], "both nodes under company bucket")
        try expectEqual(catalog.nodes.filter { $0.isCloudManaged != true }.map(\.id), [localHKID], "duplicate local SG absorbed, unrelated local HK kept")
        try expectEqual(catalog.selectedID, "tokyo3-002", "selection migrated smoothly from absorbed local UUID to cloud ID")

        // 2. Now server returns full config for tokyo3-002 while another local duplicate with same Peer PublicKey exists
        let dupLocalID = try catalog.saveNode(VPNNodeDraft(alias: "Japan 02 Local Dup", serverLabel: "Dup", regionCode: "JP"))
        try catalog.saveProfile(VPNProfile(name: "Japan 02 Local Dup", configuration: AuthSyncFixtures.sampleWGConfigSG), for: dupLocalID)
        let sgFullCloud = YGCloudNodePayload(
            id: "tokyo3-002",
            name: "Japan 02",
            regionCode: "JP",
            wireGuardConfig: AuthSyncFixtures.sampleWGConfigSG
        )
        _ = catalog.reconcileCloudNodes([tokyoCloud, sgFullCloud])
        try expectEqual(catalog.nodes.filter { $0.isCloudManaged == true }.map(\.id), ["tokyo3-001", "tokyo3-002"], "two company nodes")
        try expectEqual(catalog.nodes.filter { $0.isCloudManaged != true }.map(\.id), [localHKID], "duplicate local copy deduplicated cleanly")
    }
}

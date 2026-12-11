import CFNetwork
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
            ("testLegacyServerURLMigrationAndPreservation", testLegacyServerURLMigrationAndPreservation),
            ("testSystemProxyDetection", testSystemProxyDetection),
            ("testControlPlaneTransportAndFallbackPlan", testControlPlaneTransportAndFallbackPlan),
            ("testControlPlaneFallbackPolicyAndSendData", testControlPlaneFallbackPolicyAndSendData),
            ("testDecodeSyncLoginAndErrorJSON", testDecodeSyncLoginAndErrorJSON),
            ("testServerURLNormalizationAndDateParsing", testServerURLNormalizationAndDateParsing),
            ("testTerminalRevocationClassification", testTerminalRevocationClassification),
            ("testTerminalRevocationCloudCleanupAndDisconnectDecision", testTerminalRevocationCloudCleanupAndDisconnectDecision),
            ("testDetectForeignTunRoute", testDetectForeignTunRoute),
            ("testImportedProxyGroupsIsolationAndDeletion", testImportedProxyGroupsIsolationAndDeletion),
            ("testTrafficModelsAvatarDecodeAndReconcilePassthrough", testTrafficModelsAvatarDecodeAndReconcilePassthrough),
            ("testControlPlaneDirectRuleAndFakeIPFilter", testControlPlaneDirectRuleAndFakeIPFilter),
            ("testReconcileAbsorbsLocalDuplicatesAndPublicTemplateByPeerPublicKey", testReconcileAbsorbsLocalDuplicatesAndPublicTemplateByPeerPublicKey),
            ("testNonJSON401AndConcurrentLogoutGuards", testNonJSON401AndConcurrentLogoutGuards),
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
            "https://vpn.zelya.ai",
            "defaultServerURL points to direct-accessible custom domain"
        )
        try expectEqual(
            YGAuthClient.legacyDefaultServerURL,
            "https://yg-vpn.juvymark1.workers.dev",
            "legacyDefaultServerURL keeps workers.dev as fallback"
        )
        try expectEqual(
            YGAuthClient.displayHost(for: YGAuthClient.defaultServerURL),
            "vpn.zelya.ai",
            "displayHost extracts custom domain cleanly"
        )
    }

    static func testLegacyServerURLMigrationAndPreservation() throws {
        // 1. Legacy workers.dev variants migrate cleanly to vpn.zelya.ai.
        for legacy in [
            "https://yg-vpn.juvymark1.workers.dev",
            "https://yg-vpn.juvymark1.workers.dev/",
            "HTTPS://YG-VPN.JUVYMARK1.WORKERS.DEV///",
            "https://yg-vpn.juvymark1.workers.dev:443"
        ] {
            try expectEqual(
                YGAuthClient.migrateLegacyServerURL(legacy),
                "https://vpn.zelya.ai",
                "legacy URL \(legacy) migrates to default custom domain"
            )
        }

        // 2. Custom private/local domains and non-root paths must never be overwritten.
        for custom in [
            "https://vpn.zelya.ai",
            "https://vpn.private.example",
            "https://vpn.private.example:8443/api",
            "http://127.0.0.1:8787",
            "https://yg-vpn.juvymark1.workers.dev/custom"
        ] {
            try expectEqual(
                YGAuthClient.migrateLegacyServerURL(custom),
                custom,
                "non-legacy URL \(custom) must be preserved"
            )
        }

        // 3. UserDefaults savedServerURL migration via isolated suite.
        let suiteName = "com.winjay.personalvpn.test.\(UUID().uuidString)"
        guard let defaults = UserDefaults(suiteName: suiteName) else {
            throw TestFailure(description: "Failed to create isolated UserDefaults suite")
        }
        defer { defaults.removePersistentDomain(forName: suiteName) }

        try expectEqual(
            YGAuthClient.resolvedSavedServerURL(in: defaults),
            "https://vpn.zelya.ai",
            "fresh defaults returns new defaultServerURL"
        )

        defaults.set("https://yg-vpn.juvymark1.workers.dev/", forKey: YGAuthClient.serverURLDefaultsKey)
        try expectEqual(
            YGAuthClient.resolvedSavedServerURL(in: defaults),
            "https://vpn.zelya.ai",
            "legacy workers.dev in defaults auto-upgrades to vpn.zelya.ai"
        )
        try expectEqual(
            defaults.string(forKey: YGAuthClient.serverURLDefaultsKey),
            "https://vpn.zelya.ai",
            "upgraded defaultServerURL is persisted back to defaults"
        )

        defaults.set("https://private.corp.example", forKey: YGAuthClient.serverURLDefaultsKey)
        try expectEqual(
            YGAuthClient.resolvedSavedServerURL(in: defaults),
            "https://private.corp.example",
            "custom serverURL in defaults is never overwritten"
        )

        // 4. Persisted YGAuthSession migration.
        var legacySession = YGAuthSession(
            serverURL: "https://yg-vpn.juvymark1.workers.dev",
            accessToken: "acc",
            refreshToken: "ref",
            user: YGAuthUser(id: "u1", username: "tester")
        )
        let migratedLegacy = YGAuthClient.migrateLegacyServerURLIfNeeded(&legacySession)
        try expectEqual(migratedLegacy, true, "legacy session reports migration occurred")
        try expectEqual(legacySession.serverURL, "https://vpn.zelya.ai", "legacy session upgraded to vpn.zelya.ai")

        var customSession = YGAuthSession(
            serverURL: "https://private.corp.example",
            accessToken: "acc",
            refreshToken: "ref",
            user: YGAuthUser(id: "u2", username: "corp")
        )
        let migratedCustom = YGAuthClient.migrateLegacyServerURLIfNeeded(&customSession)
        try expectEqual(migratedCustom, false, "custom session is untouched")
        try expectEqual(customSession.serverURL, "https://private.corp.example", "custom session serverURL preserved")

        // 5. Login canonicalization & persistence path (canonicalServerURL + saveServerURL).
        for legacyInput in [
            "https://yg-vpn.juvymark1.workers.dev",
            "  https://yg-vpn.juvymark1.workers.dev/  ",
            "HTTPS://YG-VPN.JUVYMARK1.WORKERS.DEV:443///"
        ] {
            let canonical = try YGAuthClient.canonicalServerURL(for: legacyInput)
            try expectEqual(canonical, "https://vpn.zelya.ai", "login canonicalServerURL upgrades \(legacyInput) to primary domain")

            let persisted = YGAuthClient.saveServerURL(legacyInput, in: defaults)
            try expectEqual(persisted, "https://vpn.zelya.ai", "saveServerURL returns migrated primary domain")
            try expectEqual(
                defaults.string(forKey: YGAuthClient.serverURLDefaultsKey),
                "https://vpn.zelya.ai",
                "saveServerURL never persists legacy workers.dev domain"
            )

            // Login request planning starts from migrated primary domain and keeps workers.dev as fallback.
            let attempts = try YGAuthClient.requestAttempts(for: canonical, includeSystemProxy: false)
            try expectEqual(
                attempts,
                [
                    .init(baseURL: "https://vpn.zelya.ai", transport: .direct),
                    .init(baseURL: "https://yg-vpn.juvymark1.workers.dev", transport: .direct),
                ],
                "migrated login URL tries vpn.zelya.ai first and falls back to workers.dev"
            )
        }

        let canonicalCorp = try YGAuthClient.canonicalServerURL(for: "  HTTPS://vpn.corp.example:8443/api///  ")
        try expectEqual(canonicalCorp, "https://vpn.corp.example:8443/api", "custom corporate URL is normalized without domain rewrite")
        try expectEqual(YGAuthClient.saveServerURL("https://vpn.corp.example:8443/api/", in: defaults), "https://vpn.corp.example:8443/api", "custom corporate URL saved verbatim")
        try expectEqual(defaults.string(forKey: YGAuthClient.serverURLDefaultsKey), "https://vpn.corp.example:8443/api", "custom corporate URL preserved in defaults")

        let canonicalWorkersSubpath = try YGAuthClient.canonicalServerURL(for: "https://yg-vpn.juvymark1.workers.dev/custom/")
        try expectEqual(canonicalWorkersSubpath, "https://yg-vpn.juvymark1.workers.dev/custom", "workers.dev with custom path is preserved")

        // Verify login() validates and canonicalizes legacy serverURL before credential check (no UserDefaults/Keychain side effects).
        final class LoginErrorBox: @unchecked Sendable { var error: Error? }
        let loginClient = YGAuthClient(service: "com.winjay.personalvpn.unit-test.\(UUID().uuidString)")
        let legacyLoginBox = LoginErrorBox()
        let legacySem = DispatchSemaphore(value: 0)
        Task {
            do {
                _ = try await loginClient.login(
                    serverURL: "https://yg-vpn.juvymark1.workers.dev/",
                    identifier: "   ",
                    password: "",
                    remember: false
                )
            } catch {
                legacyLoginBox.error = error
            }
            legacySem.signal()
        }
        legacySem.wait()
        try expectEqual(
            legacyLoginBox.error as? YGAuthError,
            .missingCredentials,
            "login accepts legacy workers.dev URL and reaches credential validation"
        )

        let badLoginBox = LoginErrorBox()
        let badSem = DispatchSemaphore(value: 0)
        Task {
            do {
                _ = try await loginClient.login(
                    serverURL: "ftp://yg-vpn.juvymark1.workers.dev",
                    identifier: "tester",
                    password: "secret",
                    remember: false
                )
            } catch {
                badLoginBox.error = error
            }
            badSem.signal()
        }
        badSem.wait()
        try expectEqual(
            badLoginBox.error as? YGAuthError,
            .invalidServerURL,
            "login rejects non-http(s) server URL"
        )
    }

    static func testSystemProxyDetection() throws {
        // 1. Empty settings -> no active system proxy.
        try expectEqual(YGAuthClient.hasActiveSystemProxy(settings: [:]), false, "empty proxy settings report no active proxy")

        // 2. All switches disabled (even with stale host/URL values present) -> false.
        let allDisabled: [AnyHashable: Any] = [
            kCFNetworkProxiesHTTPEnable as String: 0,
            kCFNetworkProxiesHTTPProxy as String: "127.0.0.1",
            kCFNetworkProxiesHTTPSEnable as String: 0,
            kCFNetworkProxiesHTTPSProxy as String: "127.0.0.1",
            kCFNetworkProxiesSOCKSEnable as String: 0,
            kCFNetworkProxiesSOCKSProxy as String: "127.0.0.1",
            kCFNetworkProxiesProxyAutoConfigEnable as String: 0,
            kCFNetworkProxiesProxyAutoConfigURLString as String: "http://127.0.0.1/proxy.pac",
            kCFNetworkProxiesProxyAutoDiscoveryEnable as String: 0,
        ]
        try expectEqual(YGAuthClient.hasActiveSystemProxy(settings: allDisabled), false, "all disabled proxies return false")

        // 3. Enabled flags without a non-empty proxy host / PAC URL -> false.
        try expectEqual(
            YGAuthClient.hasActiveSystemProxy(settings: [
                kCFNetworkProxiesHTTPEnable as String: 1,
                kCFNetworkProxiesHTTPProxy as String: "   ",
            ]),
            false,
            "HTTP enabled with blank proxy host returns false"
        )
        try expectEqual(
            YGAuthClient.hasActiveSystemProxy(settings: [
                kCFNetworkProxiesHTTPSEnable as String: true,
            ]),
            false,
            "HTTPS enabled without proxy host returns false"
        )
        try expectEqual(
            YGAuthClient.hasActiveSystemProxy(settings: [
                kCFNetworkProxiesProxyAutoConfigEnable as String: 1,
                kCFNetworkProxiesProxyAutoConfigURLString as String: "",
            ]),
            false,
            "PAC enabled with empty URL returns false"
        )

        // 4. Individual proxy protocols enabled -> true.
        try expectEqual(
            YGAuthClient.hasActiveSystemProxy(settings: [
                kCFNetworkProxiesHTTPEnable as String: 1,
                kCFNetworkProxiesHTTPProxy as String: "127.0.0.1",
            ]),
            true,
            "HTTP proxy enabled returns true"
        )
        try expectEqual(
            YGAuthClient.hasActiveSystemProxy(settings: [
                kCFNetworkProxiesHTTPEnable: NSNumber(value: 1),
                kCFNetworkProxiesHTTPProxy: "127.0.0.1",
            ]),
            true,
            "CFString keys with NSNumber enabled flag return true"
        )
        try expectEqual(
            YGAuthClient.hasActiveSystemProxy(settings: [
                kCFNetworkProxiesHTTPSEnable as String: 1,
                kCFNetworkProxiesHTTPSProxy as String: "127.0.0.1",
            ]),
            true,
            "HTTPS proxy enabled returns true"
        )
        try expectEqual(
            YGAuthClient.hasActiveSystemProxy(settings: [
                kCFNetworkProxiesSOCKSEnable as String: 1,
                kCFNetworkProxiesSOCKSProxy as String: "127.0.0.1",
            ]),
            true,
            "SOCKS proxy enabled returns true"
        )
        try expectEqual(
            YGAuthClient.hasActiveSystemProxy(settings: [
                kCFNetworkProxiesProxyAutoConfigEnable as String: 1,
                kCFNetworkProxiesProxyAutoConfigURLString as String: "http://127.0.0.1:7890/proxy.pac",
            ]),
            true,
            "PAC URL enabled returns true"
        )
        try expectEqual(
            YGAuthClient.hasActiveSystemProxy(settings: [
                kCFNetworkProxiesProxyAutoConfigEnable as String: true,
                kCFNetworkProxiesProxyAutoConfigJavaScript as String: "function FindProxyForURL() { return 'DIRECT'; }",
            ]),
            true,
            "PAC JavaScript enabled returns true"
        )
    }

    static func testControlPlaneTransportAndFallbackPlan() throws {
        // 1. URLSession proxy configuration invariants.
        let directConfig = YGAuthClient.makeDirectSessionConfiguration()
        try expectEqual(directConfig.timeoutIntervalForRequest, 8, "direct session uses 8s request timeout")
        try expect(directConfig.connectionProxyDictionary != nil, "direct session sets empty proxy dictionary")
        try expectEqual(directConfig.connectionProxyDictionary?.isEmpty, true, "direct session proxy dictionary is empty")

        let proxyConfig = YGAuthClient.makeSystemProxySessionConfiguration()
        try expectEqual(proxyConfig.timeoutIntervalForRequest, 5, "system proxy session uses shortened 5s request timeout")
        try expect(proxyConfig.connectionProxyDictionary == nil, "system proxy session keeps connectionProxyDictionary nil to inherit macOS proxies")
        YGAuthClient.resetConnectionPools()

        // 2. Local hosts strictly use directSession only regardless of system proxy state.
        for localURL in [
            "http://127.0.0.1:8787",
            "http://localhost:8787",
            "http://[::1]:8787",
            "http://dev-box.local:8787"
        ] {
            for includeProxy in [true, false] {
                let attempts = try YGAuthClient.requestAttempts(for: localURL, includeSystemProxy: includeProxy)
                try expectEqual(
                    attempts,
                    [YGAuthClient.ControlPlaneRequestAttempt(baseURL: localURL, transport: .direct)],
                    "local control plane \(localURL) (includeSystemProxy=\(includeProxy)) must only use direct transport"
                )
            }
        }

        // 3. Primary default control plane with active system proxy tries direct -> systemProxy -> legacy direct -> legacy systemProxy.
        let primaryAttempts = try YGAuthClient.requestAttempts(for: "https://vpn.zelya.ai", includeSystemProxy: true)
        try expectEqual(
            primaryAttempts,
            [
                .init(baseURL: "https://vpn.zelya.ai", transport: .direct),
                .init(baseURL: "https://vpn.zelya.ai", transport: .systemProxy),
                .init(baseURL: "https://yg-vpn.juvymark1.workers.dev", transport: .direct),
                .init(baseURL: "https://yg-vpn.juvymark1.workers.dev", transport: .systemProxy),
            ],
            "primary control plane attempt order matches direct-first + proxy + legacy fallback"
        )

        // 3b. Without an active system proxy, skip .systemProxy completely (avoid duplicate 10s timeouts).
        let primaryDirectOnly = try YGAuthClient.requestAttempts(for: "https://vpn.zelya.ai", includeSystemProxy: false)
        try expectEqual(
            primaryDirectOnly,
            [
                .init(baseURL: "https://vpn.zelya.ai", transport: .direct),
                .init(baseURL: "https://yg-vpn.juvymark1.workers.dev", transport: .direct),
            ],
            "primary control plane skips systemProxy when no system proxy is active"
        )

        // 4. Legacy workers.dev falls back symmetrically to vpn.zelya.ai.
        let legacyAttempts = try YGAuthClient.requestAttempts(for: "https://yg-vpn.juvymark1.workers.dev", includeSystemProxy: true)
        try expectEqual(
            legacyAttempts,
            [
                .init(baseURL: "https://yg-vpn.juvymark1.workers.dev", transport: .direct),
                .init(baseURL: "https://yg-vpn.juvymark1.workers.dev", transport: .systemProxy),
                .init(baseURL: "https://vpn.zelya.ai", transport: .direct),
                .init(baseURL: "https://vpn.zelya.ai", transport: .systemProxy),
            ],
            "legacy control plane falls back to primary custom domain"
        )

        let legacyDirectOnly = try YGAuthClient.requestAttempts(for: "https://yg-vpn.juvymark1.workers.dev", includeSystemProxy: false)
        try expectEqual(
            legacyDirectOnly,
            [
                .init(baseURL: "https://yg-vpn.juvymark1.workers.dev", transport: .direct),
                .init(baseURL: "https://vpn.zelya.ai", transport: .direct),
            ],
            "legacy control plane skips systemProxy when inactive"
        )

        // 5. Custom remote control plane tries direct -> systemProxy (when active) and NEVER leaks to public domains.
        let customAttempts = try YGAuthClient.requestAttempts(for: "https://vpn.corp.example", includeSystemProxy: true)
        try expectEqual(
            customAttempts,
            [
                .init(baseURL: "https://vpn.corp.example", transport: .direct),
                .init(baseURL: "https://vpn.corp.example", transport: .systemProxy),
            ],
            "custom control plane only retries across direct/proxy without leaking to public domains"
        )
        let customDirectOnly = try YGAuthClient.requestAttempts(for: "https://vpn.corp.example", includeSystemProxy: false)
        try expectEqual(
            customDirectOnly,
            [
                .init(baseURL: "https://vpn.corp.example", transport: .direct),
            ],
            "custom control plane without system proxy only tries direct once"
        )

        // 6. Download attempt planning preserves paths and swaps only official control-plane hosts.
        let cpDownloadURL = URL(string: "https://vpn.zelya.ai/api/v1/client/releases/r1/download")!
        let cpDownloadAttempts = YGAuthClient.downloadAttempts(for: cpDownloadURL, includeSystemProxy: true)
        try expectEqual(cpDownloadAttempts.count, 4, "control-plane DMG download gets 4 attempts when system proxy is active")
        try expectEqual(
            cpDownloadAttempts[2],
            .init(url: URL(string: "https://yg-vpn.juvymark1.workers.dev/api/v1/client/releases/r1/download")!, transport: .direct),
            "control-plane DMG fallback preserves download path on alternate domain"
        )

        let cpDownloadDirectOnly = YGAuthClient.downloadAttempts(for: cpDownloadURL, includeSystemProxy: false)
        try expectEqual(
            cpDownloadDirectOnly,
            [
                .init(url: cpDownloadURL, transport: .direct),
                .init(url: URL(string: "https://yg-vpn.juvymark1.workers.dev/api/v1/client/releases/r1/download")!, transport: .direct),
            ],
            "control-plane DMG download skips systemProxy when inactive"
        )

        let cpDownloadConnected = YGAuthClient.downloadAttempts(
            for: cpDownloadURL,
            includeSystemProxy: true,
            preferSystemProxy: true
        )
        try expectEqual(
            cpDownloadConnected,
            [
                .init(url: cpDownloadURL, transport: .systemProxy),
                .init(url: cpDownloadURL, transport: .direct),
                .init(url: URL(string: "https://yg-vpn.juvymark1.workers.dev/api/v1/client/releases/r1/download")!, transport: .systemProxy),
                .init(url: URL(string: "https://yg-vpn.juvymark1.workers.dev/api/v1/client/releases/r1/download")!, transport: .direct),
            ],
            "connected vpn.zelya.ai DMG download prefers systemProxy with direct fallback"
        )

        let ghDownloadURL = URL(string: "https://github.com/org/repo/releases/download/v1.0.10/YG-VPN.dmg")!
        let ghDownloadAttempts = YGAuthClient.downloadAttempts(for: ghDownloadURL, includeSystemProxy: true)
        try expectEqual(
            ghDownloadAttempts,
            [
                .init(url: ghDownloadURL, transport: .direct),
                .init(url: ghDownloadURL, transport: .systemProxy),
            ],
            "third-party DMG download falls back direct -> systemProxy when active"
        )

        let ghDownloadDirectOnly = YGAuthClient.downloadAttempts(for: ghDownloadURL, includeSystemProxy: false)
        try expectEqual(
            ghDownloadDirectOnly,
            [
                .init(url: ghDownloadURL, transport: .direct),
            ],
            "third-party DMG download skips systemProxy when inactive"
        )

        // 7. URLError fallback classification (legacy single-arg compatibility == .full).
        for code: URLError.Code in [
            .timedOut, .cannotConnectToHost, .cannotFindHost, .dnsLookupFailed,
            .notConnectedToInternet, .networkConnectionLost, .secureConnectionFailed,
            .serverCertificateUntrusted
        ] {
            try expectEqual(YGAuthClient.shouldFallback(for: URLError(code)), true, "\(code) should trigger fallback")
        }
        for code: URLError.Code in [.cancelled, .userCancelledAuthentication, .badURL, .unsupportedURL] {
            try expectEqual(YGAuthClient.shouldFallback(for: URLError(code)), false, "\(code) must NOT trigger fallback")
        }

        // 8. Async fallback execution behavior (network errors retry; HTTP status & cancellation stop immediately).
        final class AsyncBox<T>: @unchecked Sendable {
            var value: Result<T, Error>?
            var visited: [YGAuthClient.ControlPlaneRequestAttempt] = []
        }

        func runFallbackTest(
            attempts: [YGAuthClient.ControlPlaneRequestAttempt],
            policy: YGAuthClient.ControlPlaneFallbackPolicy = .full,
            handler: @escaping @Sendable (YGAuthClient.ControlPlaneRequestAttempt) async throws -> Int
        ) -> (Result<Int, Error>, [YGAuthClient.ControlPlaneRequestAttempt]) {
            let box = AsyncBox<Int>()
            let sem = DispatchSemaphore(value: 0)
            Task {
                do {
                    let result = try await YGAuthClient.executeWithFallback(attempts: attempts, policy: policy) { attempt in
                        box.visited.append(attempt)
                        return try await handler(attempt)
                    }
                    box.value = .success(result)
                } catch {
                    box.value = .failure(error)
                }
                sem.signal()
            }
            sem.wait()
            return (box.value!, box.visited)
        }

        // 8a. Direct timeout falls back to systemProxy and succeeds on attempt 2 under .full policy.
        let (resProxy, visitedProxy) = runFallbackTest(attempts: primaryAttempts, policy: .full) { attempt in
            if attempt.transport == .direct {
                throw URLError(.timedOut)
            }
            return 200
        }
        try expectEqual(try resProxy.get(), 200, "falls back to systemProxy on direct timeout")
        try expectEqual(visitedProxy.count, 2, "stops immediately once systemProxy succeeds")
        try expectEqual(visitedProxy[1].transport, .systemProxy, "second attempt used systemProxy")

        // 8a2. Under .full policy, once .systemProxy fails in a round, alternate domain .systemProxy is skipped (max 3 hops).
        let (resAllTimedOut, visitedAllTimedOut) = runFallbackTest(attempts: primaryAttempts, policy: .full) { _ in
            throw URLError(.timedOut)
        }
        if case .failure(let err as URLError) = resAllTimedOut {
            try expectEqual(err.code, .timedOut, "exhausted .full timeout surfaces .timedOut")
        } else {
            throw TestFailure(description: "all timed out should fail with URLError.timedOut")
        }
        try expectEqual(
            visitedAllTimedOut,
            [
                .init(baseURL: "https://vpn.zelya.ai", transport: .direct),
                .init(baseURL: "https://vpn.zelya.ai", transport: .systemProxy),
                .init(baseURL: "https://yg-vpn.juvymark1.workers.dev", transport: .direct),
            ],
            ".full policy skips redundant alternate .systemProxy hop after primary .systemProxy timeout (3 hops max)"
        )

        // 8a3. Proxy-first (connected state): primary .systemProxy failure skips alternate .systemProxy -> max 3 hops.
        let connectedAttempts = try YGAuthClient.requestAttempts(
            for: "https://vpn.zelya.ai",
            includeSystemProxy: true,
            preferSystemProxy: true
        )
        let (resProxyFirstTimeout, visitedProxyFirst) = runFallbackTest(attempts: connectedAttempts, policy: .full) { _ in
            throw URLError(.timedOut)
        }
        if case .failure(let err as URLError) = resProxyFirstTimeout {
            try expectEqual(err.code, .timedOut, "proxy-first exhausted timeout surfaces .timedOut")
        } else {
            throw TestFailure(description: "proxy-first all timed out should fail with URLError.timedOut")
        }
        try expectEqual(
            visitedProxyFirst,
            [
                .init(baseURL: "https://vpn.zelya.ai", transport: .systemProxy),
                .init(baseURL: "https://vpn.zelya.ai", transport: .direct),
                .init(baseURL: "https://yg-vpn.juvymark1.workers.dev", transport: .direct),
            ],
            "proxy-first skips alternate .systemProxy after first-hop proxy failure (3 hops instead of 4)"
        )

        // 8b. Primary domain unreachable via direct & proxy -> falls back to alternate domain direct.
        let (resAlt, visitedAlt) = runFallbackTest(attempts: primaryAttempts, policy: .full) { attempt in
            if attempt.baseURL == "https://vpn.zelya.ai" {
                throw URLError(.cannotConnectToHost)
            }
            return 200
        }
        try expectEqual(try resAlt.get(), 200, "falls back to legacy domain when primary is unreachable")
        try expectEqual(visitedAlt.count, 3, "reaches alternate domain on 3rd attempt")
        try expectEqual(visitedAlt[2], .init(baseURL: "https://yg-vpn.juvymark1.workers.dev", transport: .direct), "3rd attempt uses legacy direct")

        // 8c. HTTP error response (e.g. 401/500) returned directly MUST NOT trigger retries.
        let (resHTTP401, visitedHTTP401) = runFallbackTest(attempts: primaryAttempts, policy: .full) { _ in
            return 401
        }
        try expectEqual(try resHTTP401.get(), 401, "HTTP 401 returned without retry")
        try expectEqual(visitedHTTP401.count, 1, "HTTP response stops after 1st attempt")

        // 8d. Cancellation MUST abort immediately without fallback.
        let (resCancelled, visitedCancelled) = runFallbackTest(attempts: primaryAttempts, policy: .full) { _ in
            throw URLError(.cancelled)
        }
        if case .failure(let err) = resCancelled {
            try expect(err is CancellationError, "URLError.cancelled surfaces as CancellationError")
        } else {
            throw TestFailure(description: "cancelled request should fail")
        }
        try expectEqual(visitedCancelled.count, 1, "cancelled request stops after 1st attempt")
    }

    static func testControlPlaneFallbackPolicyAndSendData() throws {
        // 1. Default policy inference from HTTP method.
        for safeMethod in ["GET", "get", "HEAD", "OPTIONS"] {
            try expectEqual(
                YGAuthClient.defaultFallbackPolicy(forMethod: safeMethod),
                .full,
                "\(safeMethod) defaults to .full fallback policy"
            )
        }
        for writeMethod in ["POST", "post", "PATCH", "PUT", "DELETE"] {
            try expectEqual(
                YGAuthClient.defaultFallbackPolicy(forMethod: writeMethod),
                .preConnectOnly,
                "\(writeMethod) defaults to .preConnectOnly fallback policy"
            )
        }

        // 2. .preConnectOnly allows ONLY pre-connect/DNS/TLS errors and blocks ambiguous post-send failures.
        let preConnectAllowed: [URLError.Code] = [
            .cannotFindHost,
            .dnsLookupFailed,
            .cannotConnectToHost,
            .notConnectedToInternet,
            .internationalRoamingOff,
            .callIsActive,
            .dataNotAllowed,
            .secureConnectionFailed,
            .serverCertificateHasBadDate,
            .serverCertificateUntrusted,
            .serverCertificateHasUnknownRoot,
            .serverCertificateNotYetValid,
            .clientCertificateRejected,
            .clientCertificateRequired,
            .cannotLoadFromNetwork,
        ]
        for code in preConnectAllowed {
            try expectEqual(
                YGAuthClient.shouldFallback(for: URLError(code), policy: .preConnectOnly),
                true,
                ".preConnectOnly must allow fallback for pre-connect error \(code)"
            )
            try expectEqual(
                YGAuthClient.shouldFallback(for: URLError(code), policy: .full),
                true,
                ".full must allow fallback for \(code)"
            )
        }

        let preConnectForbidden: [URLError.Code] = [
            .timedOut,
            .networkConnectionLost,
            .badServerResponse,
            .cancelled,
            .userCancelledAuthentication,
            .badURL,
            .unsupportedURL,
        ]
        for code in preConnectForbidden {
            try expectEqual(
                YGAuthClient.shouldFallback(for: URLError(code), policy: .preConnectOnly),
                false,
                ".preConnectOnly MUST NOT retry \(code)"
            )
        }

        // 3. executeWithFallback under .preConnectOnly stops immediately on .timedOut / .networkConnectionLost / .badServerResponse.
        let primaryAttempts = try YGAuthClient.requestAttempts(for: "https://vpn.zelya.ai", includeSystemProxy: true)

        final class ExecBox<T>: @unchecked Sendable {
            var result: Result<T, Error>?
            var visited: [YGAuthClient.ControlPlaneRequestAttempt] = []
        }

        func runPolicyExec(
            policy: YGAuthClient.ControlPlaneFallbackPolicy,
            handler: @escaping @Sendable (YGAuthClient.ControlPlaneRequestAttempt) async throws -> Int
        ) -> (Result<Int, Error>, [YGAuthClient.ControlPlaneRequestAttempt]) {
            let box = ExecBox<Int>()
            let sem = DispatchSemaphore(value: 0)
            Task {
                do {
                    let val = try await YGAuthClient.executeWithFallback(attempts: primaryAttempts, policy: policy) { attempt in
                        box.visited.append(attempt)
                        return try await handler(attempt)
                    }
                    box.result = .success(val)
                } catch {
                    box.result = .failure(error)
                }
                sem.signal()
            }
            sem.wait()
            return (box.result!, box.visited)
        }

        for stopCode: URLError.Code in [.timedOut, .networkConnectionLost, .badServerResponse] {
            let (res, visited) = runPolicyExec(policy: .preConnectOnly) { _ in
                throw URLError(stopCode)
            }
            if case .failure(let err as URLError) = res {
                try expectEqual(err.code, stopCode, ".preConnectOnly surfaces \(stopCode)")
            } else {
                throw TestFailure(description: ".preConnectOnly must fail with \(stopCode)")
            }
            try expectEqual(visited.count, 1, ".preConnectOnly stops after 1st attempt on \(stopCode)")
        }

        for retryCode: URLError.Code in [.cannotFindHost, .cannotConnectToHost, .dnsLookupFailed, .secureConnectionFailed] {
            let (res, visited) = runPolicyExec(policy: .preConnectOnly) { attempt in
                if attempt == primaryAttempts[0] {
                    throw URLError(retryCode)
                }
                return 200
            }
            try expectEqual(try res.get(), 200, ".preConnectOnly falls back cleanly on \(retryCode)")
            try expectEqual(visited.count, 2, ".preConnectOnly advances to attempt 2 on \(retryCode)")
        }

        // 4. End-to-end sendControlPlaneData verification using isolated mock URLProtocol sessions.
        final class MockControlPlaneProtocol: URLProtocol, @unchecked Sendable {
            private static let lock = NSLock()
            nonisolated(unsafe) static var handler: ((URLRequest) -> Result<(Int, Data), Error>)?
            nonisolated(unsafe) static var recordedRequests: [(method: String, url: String)] = []

            static func reset(handler: @escaping (URLRequest) -> Result<(Int, Data), Error>) {
                lock.lock()
                self.handler = handler
                self.recordedRequests = []
                lock.unlock()
            }

            static func snapshotRequests() -> [(method: String, url: String)] {
                lock.lock()
                defer { lock.unlock() }
                return recordedRequests
            }

            override class func canInit(with request: URLRequest) -> Bool { true }
            override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

            override func startLoading() {
                Self.lock.lock()
                Self.recordedRequests.append((request.httpMethod ?? "GET", request.url?.absoluteString ?? ""))
                let activeHandler = Self.handler
                Self.lock.unlock()

                guard let activeHandler, let url = request.url else {
                    client?.urlProtocol(self, didFailWithError: URLError(.badURL))
                    return
                }
                switch activeHandler(request) {
                case .success(let (status, data)):
                    let response = HTTPURLResponse(url: url, statusCode: status, httpVersion: "HTTP/1.1", headerFields: ["Content-Type": "application/json"])!
                    client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
                    client?.urlProtocol(self, didLoad: data)
                    client?.urlProtocolDidFinishLoading(self)
                case .failure(let err):
                    client?.urlProtocol(self, didFailWithError: err)
                }
            }

            override func stopLoading() {}
        }

        let mockConfig = URLSessionConfiguration.ephemeral
        mockConfig.protocolClasses = [MockControlPlaneProtocol.self]
        let mockDirect = URLSession(configuration: mockConfig)
        let mockProxy = URLSession(configuration: mockConfig)
        defer {
            mockDirect.invalidateAndCancel()
            mockProxy.invalidateAndCancel()
        }

        func runSendData(
            method: String,
            path: String,
            fallbackPolicy: YGAuthClient.ControlPlaneFallbackPolicy? = nil,
            includeSystemProxy: Bool = true,
            preferSystemProxy: Bool = false
        ) -> Result<Int, Error> {
            final class Box: @unchecked Sendable { var res: Result<Int, Error>? }
            let box = Box()
            let sem = DispatchSemaphore(value: 0)
            Task {
                do {
                    let (_, http) = try await YGAuthClient.sendControlPlaneData(
                        baseURL: "https://vpn.zelya.ai",
                        path: path,
                        method: method,
                        bodyData: method == "GET" ? nil : Data("{}".utf8),
                        fallbackPolicy: fallbackPolicy,
                        includeSystemProxy: includeSystemProxy,
                        preferSystemProxy: preferSystemProxy,
                        directSession: mockDirect,
                        standardSession: mockProxy
                    )
                    box.res = .success(http.statusCode)
                } catch {
                    box.res = .failure(error)
                }
                sem.signal()
            }
            sem.wait()
            return box.res!
        }

        // 4a. Non-idempotent POST /api/v1/client/traffic defaults to .preConnectOnly -> NO duplicate send on timeout!
        MockControlPlaneProtocol.reset { _ in .failure(URLError(.timedOut)) }
        let trafficTimeoutRes = runSendData(method: "POST", path: "/api/v1/client/traffic", includeSystemProxy: true)
        if case .failure(let err as URLError) = trafficTimeoutRes {
            try expectEqual(err.code, .timedOut, "POST /client/traffic surfaces timeout without retrying")
        } else {
            throw TestFailure(description: "POST /client/traffic timeout should fail")
        }
        try expectEqual(MockControlPlaneProtocol.snapshotRequests().count, 1, "POST /client/traffic MUST send only once on timeout")

        // 4b. Non-idempotent POST /api/v1/client/traffic still falls back on pre-connect .cannotConnectToHost.
        let trafficAttemptCounter = NSLock()
        var trafficAttempts = 0
        MockControlPlaneProtocol.reset { _ in
            trafficAttemptCounter.lock()
            trafficAttempts += 1
            let current = trafficAttempts
            trafficAttemptCounter.unlock()
            if current == 1 {
                return .failure(URLError(.cannotConnectToHost))
            }
            return .success((200, Data(#"{"ok":true}"#.utf8)))
        }
        let trafficPreConnectRes = runSendData(method: "POST", path: "/api/v1/client/traffic", includeSystemProxy: false)
        try expectEqual(try trafficPreConnectRes.get(), 200, "POST /client/traffic falls back to alternate domain on pre-connect failure")
        try expectEqual(
            MockControlPlaneProtocol.snapshotRequests().map(\.url),
            [
                "https://vpn.zelya.ai/api/v1/client/traffic",
                "https://yg-vpn.juvymark1.workers.dev/api/v1/client/traffic",
            ],
            "POST /client/traffic skips systemProxy when inactive and retries alternate domain on cannotConnectToHost"
        )

        // 4c. POST /api/v1/auth/login with explicit .full policy DOES fall back on direct timeout.
        let loginAttemptCounter = NSLock()
        var loginAttempts = 0
        MockControlPlaneProtocol.reset { _ in
            loginAttemptCounter.lock()
            loginAttempts += 1
            let current = loginAttempts
            loginAttemptCounter.unlock()
            if current == 1 {
                return .failure(URLError(.timedOut))
            }
            return .success((200, Data(#"{"ok":true}"#.utf8)))
        }
        let loginFallbackRes = runSendData(method: "POST", path: "/api/v1/auth/login", fallbackPolicy: .full, includeSystemProxy: true)
        try expectEqual(try loginFallbackRes.get(), 200, "POST /auth/login with .full policy falls back on direct timeout")
        try expectEqual(MockControlPlaneProtocol.snapshotRequests().count, 2, "POST /auth/login advances to attempt 2 on timeout")

        // 4d. C5: Connected-state POST /api/v1/auth/refresh falls back once from .systemProxy timeout/reset to .direct,
        //     and stops if .direct also times out (never double-sends across alternate domains).
        try expectEqual(
            YGAuthClient.defaultFallbackPolicy(forMethod: "POST", path: "/api/v1/auth/refresh"),
            .preConnectWithProxyFallback,
            "POST /api/v1/auth/refresh uses .preConnectWithProxyFallback by default"
        )
        for proxyFailure: URLError.Code in [.timedOut, .networkConnectionLost, .cannotConnectToHost] {
            let counterLock = NSLock()
            var count = 0
            MockControlPlaneProtocol.reset { _ in
                counterLock.lock()
                count += 1
                let current = count
                counterLock.unlock()
                if current == 1 {
                    return .failure(URLError(proxyFailure))
                }
                return .success((200, Data(#"{"ok":true}"#.utf8)))
            }
            let refreshRes = runSendData(
                method: "POST",
                path: "/api/v1/auth/refresh",
                includeSystemProxy: true,
                preferSystemProxy: true
            )
            try expectEqual(try refreshRes.get(), 200, "POST /auth/refresh falls back to .direct on proxy \(proxyFailure)")
            try expectEqual(
                MockControlPlaneProtocol.snapshotRequests().map(\.url),
                [
                    "https://vpn.zelya.ai/api/v1/auth/refresh",
                    "https://vpn.zelya.ai/api/v1/auth/refresh",
                ],
                "POST /auth/refresh retries once via .direct on primary domain after proxy \(proxyFailure)"
            )
        }

        // If both .systemProxy and .direct time out on /auth/refresh, stop after 2 attempts (do not hit workers.dev).
        MockControlPlaneProtocol.reset { _ in .failure(URLError(.timedOut)) }
        let refreshBothTimedOut = runSendData(
            method: "POST",
            path: "/api/v1/auth/refresh",
            includeSystemProxy: true,
            preferSystemProxy: true
        )
        if case .failure(let err as URLError) = refreshBothTimedOut {
            try expectEqual(err.code, .timedOut, "POST /auth/refresh surfaces .timedOut after direct fallback also times out")
        } else {
            throw TestFailure(description: "POST /auth/refresh double timeout should fail")
        }
        try expectEqual(
            MockControlPlaneProtocol.snapshotRequests().map(\.url),
            [
                "https://vpn.zelya.ai/api/v1/auth/refresh",
                "https://vpn.zelya.ai/api/v1/auth/refresh",
            ],
            "POST /auth/refresh stops after 1 .direct fallback on timeout without retrying alternate domain"
        )

        // 4e. C7: Non-JSON HTML 401 from proxy triggers fallback to .direct and succeeds; valid JSON 401 does NOT retry.
        let html401Lock = NSLock()
        var html401Calls = 0
        MockControlPlaneProtocol.reset { _ in
            html401Lock.lock()
            html401Calls += 1
            let current = html401Calls
            html401Lock.unlock()
            if current == 1 {
                return .success((401, Data("<html><body>401 Captive Portal</body></html>".utf8)))
            }
            return .success((200, Data(#"{"ok":true}"#.utf8)))
        }
        let htmlFallbackRes = runSendData(
            method: "GET",
            path: "/api/v1/client/sync",
            includeSystemProxy: true,
            preferSystemProxy: true
        )
        try expectEqual(try htmlFallbackRes.get(), 200, "HTML 401 on proxy triggers fallback to .direct")
        try expectEqual(MockControlPlaneProtocol.snapshotRequests().count, 2, "HTML 401 retried on .direct")

        MockControlPlaneProtocol.reset { _ in
            .success((401, Data(#"{"error":{"code":"token_expired","message":"expired"}}"#.utf8)))
        }
        let json401Res = runSendData(
            method: "GET",
            path: "/api/v1/client/sync",
            includeSystemProxy: true,
            preferSystemProxy: true
        )
        try expectEqual(try json401Res.get(), 401, "valid JSON 401 returns 401 immediately without transport fallback")
        try expectEqual(MockControlPlaneProtocol.snapshotRequests().count, 1, "valid JSON 401 stops after 1st attempt")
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
        try expectEqual(bare401.isTerminalRevocation, false, "bare empty 401 must NOT map to terminal sessionExpired")
        let html401 = YGAuthClient.mapHTTPError(status: 401, data: Data("<html>401 Unauthorized</html>".utf8))
        try expectEqual(html401.isTerminalRevocation, false, "HTML 401 must NOT map to terminal sessionExpired")
        let validJSON401 = YGAuthClient.mapHTTPError(
            status: 401,
            data: Data(#"{"error":{"code":"token_expired","message":"expired"}}"#.utf8)
        )
        try expectEqual(validJSON401, .sessionExpired, "valid JSON 401 maps to sessionExpired")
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
        // Public *.workers.dev and vpn.zelya.ai endpoints must NOT be forced DIRECT while connected so
        // they route via proxy for fast overseas CF edge, while custom self-hosted domains stay DIRECT.
        try expect(YGMihomoEngine.controlPlaneDirectRule(for: "https://yg-vpn.juvymark1.workers.dev") == nil, "public workers.dev domain returns nil")
        try expect(YGMihomoEngine.controlPlaneDirectRule(for: "https://vpn.zelya.ai") == nil, "vpn.zelya.ai routes via proxy when connected")
        let customCP = YGMihomoEngine.controlPlaneDirectRule(for: "https://cp.corp.example")
        try expectEqual(customCP?.rule, "DOMAIN,cp.corp.example,DIRECT", "custom self-hosted control-plane domain produces DOMAIN direct rule")
        try expectEqual(customCP?.fakeIPFilterHost, "cp.corp.example", "custom self-hosted control-plane domain enters fake-ip-filter")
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

    static func testNonJSON401AndConcurrentLogoutGuards() throws {
        final class InMemorySessionStore: @unchecked Sendable {
            private let lock = NSLock()
            private var current: YGAuthSession?

            init(_ initial: YGAuthSession?) {
                self.current = initial
            }

            func load() -> YGAuthSession? {
                lock.lock()
                defer { lock.unlock() }
                return current
            }

            func save(_ session: YGAuthSession) {
                lock.lock()
                current = session
                lock.unlock()
            }

            func clear() {
                lock.lock()
                current = nil
                lock.unlock()
            }

            var storage: YGAuthClient.SessionStorage {
                YGAuthClient.SessionStorage(
                    load: { self.load() },
                    save: { self.save($0) },
                    clear: { self.clear() }
                )
            }
        }

        final class MockLifecycleProtocol: URLProtocol, @unchecked Sendable {
            private static let lock = NSLock()
            nonisolated(unsafe) static var handler: ((URLRequest) -> Result<(Int, Data), Error>)?

            static func setHandler(_ block: @escaping (URLRequest) -> Result<(Int, Data), Error>) {
                lock.lock()
                handler = block
                lock.unlock()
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
                case .success(let (status, data)):
                    let resp = HTTPURLResponse(url: url, statusCode: status, httpVersion: "HTTP/1.1", headerFields: nil)!
                    client?.urlProtocol(self, didReceive: resp, cacheStoragePolicy: .notAllowed)
                    client?.urlProtocol(self, didLoad: data)
                    client?.urlProtocolDidFinishLoading(self)
                case .failure(let err):
                    client?.urlProtocol(self, didFailWithError: err)
                }
            }

            override func stopLoading() {}
        }

        let sessionConfig = URLSessionConfiguration.ephemeral
        sessionConfig.protocolClasses = [MockLifecycleProtocol.self]
        let mockSession = URLSession(configuration: sessionConfig)
        defer { mockSession.invalidateAndCancel() }

        let initialSession = YGAuthSession(
            serverURL: "http://127.0.0.1:8787",
            accessToken: "acc-1",
            refreshToken: "ref-1",
            user: YGAuthUser(id: "usr-A", username: "alice"),
            sessionExpired: false
        )
        let store = InMemorySessionStore(initialSession)
        let client = YGAuthClient(
            service: "com.winjay.personalvpn.unit-test.\(UUID().uuidString)",
            directSession: mockSession,
            standardSession: mockSession,
            sessionStorage: store.storage
        )

        // 1. C7: mapAndPersistAuthError ignores non-JSON / HTML / malformed 401 and keeps session active.
        for badPayload in [
            Data("<html><body>401 Captive Portal</body></html>".utf8),
            Data("Unauthorized".utf8),
            Data(#"{"status":401}"#.utf8),
            Data(),
        ] {
            let err = client.mapAndPersistAuthError(status: 401, data: badPayload, session: initialSession)
            try expectEqual(err.isTerminalRevocation, false, "non-JSON 401 must not be terminal revocation")
            try expect(err != .sessionExpired, "non-JSON 401 must not map to .sessionExpired")
            try expectEqual(store.load()?.sessionExpired, false, "non-JSON 401 must not persist sessionExpired")
        }

        // Valid JSON 401 maps to .sessionExpired and persists sessionExpired = true.
        let valid401Payload = Data(#"{"error":{"code":"token_expired","message":"expired"}}"#.utf8)
        let terminalErr = client.mapAndPersistAuthError(status: 401, data: valid401Payload, session: initialSession)
        try expectEqual(terminalErr, .sessionExpired, "valid JSON 401 maps to .sessionExpired")
        try expectEqual(terminalErr.isTerminalRevocation, true, "valid JSON 401 is terminal revocation")
        try expectEqual(store.load()?.sessionExpired, true, "valid JSON 401 persists sessionExpired = true")

        // Restore active session for end-to-end async tests.
        store.save(initialSession)

        func runAsync<T>(_ work: @escaping @Sendable () async throws -> T) -> Result<T, Error> {
            let box = AsyncResultBox<T>()
            let sem = DispatchSemaphore(value: 0)
            Task {
                do {
                    box.result = .success(try await work())
                } catch {
                    box.result = .failure(error)
                }
                sem.signal()
            }
            sem.wait()
            return box.result!
        }

        // 2. End-to-end sync() receiving HTML 401 must surface non-terminal error and never expire session.
        MockLifecycleProtocol.setHandler { _ in
            .success((401, Data("<html>401 Proxy Auth Required</html>".utf8)))
        }
        let htmlSyncRes = runAsync { try await client.sync(session: initialSession) }
        if case .failure(let err as YGAuthError) = htmlSyncRes {
            try expectEqual(err.isTerminalRevocation, false, "HTML 401 during sync must remain non-terminal")
        } else {
            throw TestFailure(description: "HTML 401 during sync should fail with non-terminal YGAuthError")
        }
        try expectEqual(store.load()?.sessionExpired, false, "HTML 401 during sync must not mark Keychain session expired")

        // 3. R8: sync() racing with concurrent logout (clearSession) must NOT resurrect the logged-out session.
        let syncOKJSON = Data("""
        {
          "user": { "id": "usr-A", "username": "alice", "syncVersion": 2 },
          "syncVersion": 2,
          "syncedAt": "2026-12-11T10:00:00Z",
          "nodes": [],
          "devices": []
        }
        """.utf8)
        store.save(initialSession)
        MockLifecycleProtocol.setHandler { _ in
            // Simulate user signing out while /api/v1/client/sync is in flight.
            client.clearSession()
            return .success((200, syncOKJSON))
        }
        let syncAfterLogout = runAsync { try await client.sync(session: initialSession) }
        if case .failure(let err as YGAuthError) = syncAfterLogout {
            try expectEqual(err, .sessionExpired, "sync() after concurrent logout throws .sessionExpired")
        } else {
            throw TestFailure(description: "sync() after concurrent logout must not succeed")
        }
        try expectEqual(store.load(), nil, "sync() must NOT resurrect logged-out Keychain session")

        // 4. R8: sync() racing with concurrent account switch must NOT overwrite the new account's session.
        let otherAccountSession = YGAuthSession(
            serverURL: "http://127.0.0.1:8787",
            accessToken: "acc-B",
            refreshToken: "ref-B",
            user: YGAuthUser(id: "usr-B", username: "bob"),
            sessionExpired: false
        )
        store.save(initialSession)
        MockLifecycleProtocol.setHandler { _ in
            store.save(otherAccountSession)
            return .success((200, syncOKJSON))
        }
        let syncAfterSwitch = runAsync { try await client.sync(session: initialSession) }
        if case .failure(let err as YGAuthError) = syncAfterSwitch {
            try expectEqual(err, .sessionExpired, "sync() after concurrent account switch throws .sessionExpired")
        } else {
            throw TestFailure(description: "sync() after concurrent account switch must not succeed")
        }
        try expectEqual(store.load()?.user.id, "usr-B", "sync() must preserve newly signed-in account")

        // 5. R8: changePassword() racing with concurrent logout must NOT resurrect the logged-out session.
        let passwordOKJSON = Data(#"{"ok":true,"revokedOtherDevices":1,"devices":[]}"#.utf8)
        store.save(initialSession)
        MockLifecycleProtocol.setHandler { _ in
            client.clearSession()
            return .success((200, passwordOKJSON))
        }
        let pwAfterLogout = runAsync {
            try await client.changePassword(currentPassword: "old", newPassword: "new-password", session: initialSession)
        }
        if case .failure(let err as YGAuthError) = pwAfterLogout {
            try expectEqual(err, .sessionExpired, "changePassword() after concurrent logout throws .sessionExpired")
        } else {
            throw TestFailure(description: "changePassword() after concurrent logout must not succeed")
        }
        try expectEqual(store.load(), nil, "changePassword() must NOT resurrect logged-out Keychain session")

        // 6. Control check: without concurrent logout, sync() and changePassword() persist normally.
        store.save(initialSession)
        MockLifecycleProtocol.setHandler { req in
            if req.url?.path == "/api/v1/client/sync" {
                return .success((200, syncOKJSON))
            }
            return .success((200, passwordOKJSON))
        }
        let normalSync = runAsync { try await client.sync(session: initialSession) }
        try expectEqual(try normalSync.get().session.syncVersion, 2, "normal sync() persists updated syncVersion")
        try expectEqual(store.load()?.syncVersion, 2, "normal sync() updates stored session")
        let normalPw = runAsync {
            try await client.changePassword(currentPassword: "old", newPassword: "new-password", session: initialSession)
        }
        try expectEqual(try normalPw.get().revokedOtherDevices, 1, "normal changePassword() succeeds")
        try expectEqual(store.load()?.user.id, "usr-A", "normal changePassword() keeps session stored")
    }
}

private final class AsyncResultBox<T>: @unchecked Sendable {
    var result: Result<T, Error>?
}

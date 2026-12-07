import Darwin
import Foundation

// Minimal data-only stubs for YGSettings/YGRule/YGRuleSource so `YGRuleEngine.swift`
// can be compiled standalone with `swiftc -parse-as-library` without AppKit/SwiftUI.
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
        throw AssertionFailure(description: "Line \(line): \(message) (actual=\(actual), expected=\(expected))")
    }
}

private func expectThrows(_ message: String, line: Int = #line, _ body: () throws -> Void) throws {
    do {
        try body()
    } catch {
        return
    }
    throw AssertionFailure(description: "Line \(line): expected error was not thrown: \(message)")
}

private func expectAsyncThrows(_ message: String, line: Int = #line, _ body: () async throws -> Void) async throws {
    do {
        try await body()
    } catch {
        return
    }
    throw AssertionFailure(description: "Line \(line): expected async error was not thrown: \(message)")
}

// MARK: - Fixtures

private let mmdbMarker: Data = Data([0xAB, 0xCD, 0xEF]) + Data("MaxMind.com".utf8)

private func makeMockGeoData(size: Int, includeMMDBMarker: Bool, fillByte: UInt8 = 0x5A) -> Data {
    var data = Data(repeating: fillByte, count: size)
    if !includeMMDBMarker, !data.isEmpty {
        // Protobuf GeoSiteList field 1 length-delimited tag (0x0A)
        data[0] = 0x0A
    }
    if includeMMDBMarker, size >= mmdbMarker.count + 16 {
        let offset = size - mmdbMarker.count - 8
        data.replaceSubrange(offset..<(offset + mmdbMarker.count), with: mmdbMarker)
    }
    return data
}

private func writeFile(_ data: Data, to url: URL) throws {
    try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
    try data.write(to: url, options: .atomic)
}

// MARK: - Offline Mock URLProtocol

private final class MockGeoDataStore: @unchecked Sendable {
    private let lock = NSLock()
    private var responses: [String: (statusCode: Int, data: Data)] = [:]
    private var requestedURLs: [String] = []

    func reset(responses: [String: (statusCode: Int, data: Data)]) {
        lock.withLock {
            self.responses = responses
            self.requestedURLs = []
        }
    }

    func setResponse(_ value: (statusCode: Int, data: Data), for urlString: String) {
        lock.withLock {
            responses[urlString] = value
        }
    }

    func recordAndLookup(_ urlString: String) -> (statusCode: Int, data: Data)? {
        lock.withLock {
            requestedURLs.append(urlString)
            return responses[urlString]
        }
    }
}

private final class MockGeoDataURLProtocol: URLProtocol, @unchecked Sendable {
    static let store = MockGeoDataStore()

    override class func canInit(with request: URLRequest) -> Bool {
        true
    }

    override class func canonicalRequest(for request: URLRequest) -> URLRequest {
        request
    }

    override func startLoading() {
        let urlString = request.url?.absoluteString ?? ""
        let entry = Self.store.recordAndLookup(urlString)

        guard let url = request.url, let entry else {
            client?.urlProtocol(self, didFailWithError: URLError(.fileDoesNotExist))
            return
        }

        let response = HTTPURLResponse(
            url: url,
            statusCode: entry.statusCode,
            httpVersion: "HTTP/1.1",
            headerFields: ["Content-Type": "application/octet-stream"]
        )!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: entry.data)
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}
}

// MARK: - Test Cases

private func testValidateGeoDataFile(tempRoot: URL) throws {
    let dir = tempRoot.appendingPathComponent("validate", isDirectory: true)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)

    // 1. Missing file
    let missingURL = dir.appendingPathComponent("missing.mmdb")
    try expectThrows("missing file") {
        try YGRuleEngine.validateGeoDataFile(named: "country.mmdb", at: missingURL)
    }

    // 2. Empty file
    let emptyURL = dir.appendingPathComponent("empty.dat")
    try writeFile(Data(), to: emptyURL)
    try expectThrows("empty geosite.dat") {
        try YGRuleEngine.validateGeoDataFile(named: "geosite.dat", at: emptyURL)
    }
    try expectThrows("empty country.mmdb") {
        try YGRuleEngine.validateGeoDataFile(named: "country.mmdb", at: emptyURL)
    }

    // 3. Undersized files
    let smallGeosite = dir.appendingPathComponent("small-geosite.dat")
    try writeFile(makeMockGeoData(size: 512 * 1024 - 1, includeMMDBMarker: false), to: smallGeosite)
    try expectThrows("geosite.dat smaller than 512 KB") {
        try YGRuleEngine.validateGeoDataFile(named: "geosite.dat", at: smallGeosite)
    }

    let htmlGeosite = dir.appendingPathComponent("html-geosite.dat")
    var fakeHTML = Data("<!DOCTYPE html><html><body>error</body></html>".utf8)
    fakeHTML.append(Data(repeating: 0x20, count: 520 * 1024))
    try writeFile(fakeHTML, to: htmlGeosite)
    try expectThrows("geosite.dat containing HTML error page") {
        try YGRuleEngine.validateGeoDataFile(named: "geosite.dat", at: htmlGeosite)
    }

    let smallMetadb = dir.appendingPathComponent("small-geoip.metadb")
    try writeFile(makeMockGeoData(size: 512 * 1024 - 1, includeMMDBMarker: true), to: smallMetadb)
    try expectThrows("geoip.metadb smaller than 512 KB") {
        try YGRuleEngine.validateGeoDataFile(named: "geoip.metadb", at: smallMetadb)
    }

    let smallCountry = dir.appendingPathComponent("small-country.mmdb")
    try writeFile(makeMockGeoData(size: 64 * 1024 - 1, includeMMDBMarker: true), to: smallCountry)
    try expectThrows("country.mmdb smaller than 64 KB") {
        try YGRuleEngine.validateGeoDataFile(named: "country.mmdb", at: smallCountry)
    }

    // 4. Fake MMDB / MetaDB without MaxMind marker
    let fakeCountry = dir.appendingPathComponent("fake-country.mmdb")
    try writeFile(makeMockGeoData(size: 70 * 1024, includeMMDBMarker: false), to: fakeCountry)
    try expectThrows("country.mmdb missing MaxMind marker") {
        try YGRuleEngine.validateGeoDataFile(named: "country.mmdb", at: fakeCountry)
    }

    let fakeMetadb = dir.appendingPathComponent("fake-geoip.metadb")
    try writeFile(makeMockGeoData(size: 520 * 1024, includeMMDBMarker: false), to: fakeMetadb)
    try expectThrows("geoip.metadb missing MaxMind marker") {
        try YGRuleEngine.validateGeoDataFile(named: "geoip.metadb", at: fakeMetadb)
    }

    // 5. Unsupported / traversal / padded file names
    let validCountry = dir.appendingPathComponent("valid-country.mmdb")
    try writeFile(makeMockGeoData(size: 64 * 1024, includeMMDBMarker: true), to: validCountry)
    try expectThrows("unsupported filename") {
        try YGRuleEngine.validateGeoDataFile(named: "../country.mmdb", at: validCountry)
    }
    try expectThrows("whitespace padded filename") {
        try YGRuleEngine.validateGeoDataFile(named: " country.mmdb ", at: validCountry)
    }

    // 6. Valid mock files pass
    let validGeosite = dir.appendingPathComponent("valid-geosite.dat")
    try writeFile(makeMockGeoData(size: 512 * 1024, includeMMDBMarker: false), to: validGeosite)
    try YGRuleEngine.validateGeoDataFile(named: "geosite.dat", at: validGeosite)

    let validMetadb = dir.appendingPathComponent("valid-geoip.metadb")
    try writeFile(makeMockGeoData(size: 512 * 1024, includeMMDBMarker: true), to: validMetadb)
    try YGRuleEngine.validateGeoDataFile(named: "geoip.metadb", at: validMetadb)

    try YGRuleEngine.validateGeoDataFile(named: "country.mmdb", at: validCountry)

    // 7. Also validate real bundled GeoData assets if run from repo root
    let repoGeoDir = URL(fileURLWithPath: FileManager.default.currentDirectoryPath)
        .appendingPathComponent("Assets/GeoData", isDirectory: true)
    if FileManager.default.fileExists(atPath: repoGeoDir.path) {
        for name in YGRuleEngine.geoDataFileNames {
            let assetURL = repoGeoDir.appendingPathComponent(name)
            try YGRuleEngine.validateGeoDataFile(named: name, at: assetURL)
        }
    }
}

private func testInstallValidatedGeoDataFilesAndRollback(tempRoot: URL) throws {
    let fm = FileManager.default
    let stage1 = tempRoot.appendingPathComponent("stage1", isDirectory: true)
    let stageBad = tempRoot.appendingPathComponent("stageBad", isDirectory: true)
    let stageRollback = tempRoot.appendingPathComponent("stageRollback", isDirectory: true)
    let destDir = tempRoot.appendingPathComponent("dest", isDirectory: true)
    let bundleRes = tempRoot.appendingPathComponent("bundleRes", isDirectory: true)

    // Populate bundled fallback GeoData for currentGeoDataStatus test
    let bundleGeoDir = bundleRes.appendingPathComponent("GeoData", isDirectory: true)
    try writeFile(makeMockGeoData(size: 520 * 1024, includeMMDBMarker: false, fillByte: 0x10), to: bundleGeoDir.appendingPathComponent("geosite.dat"))
    try writeFile(makeMockGeoData(size: 520 * 1024, includeMMDBMarker: true, fillByte: 0x11), to: bundleGeoDir.appendingPathComponent("geoip.metadb"))
    try writeFile(makeMockGeoData(size: 68 * 1024, includeMMDBMarker: true, fillByte: 0x12), to: bundleGeoDir.appendingPathComponent("country.mmdb"))

    let beforeStatuses = YGRuleEngine.currentGeoDataStatus(customDirectoryURL: destDir, bundleResourceURL: bundleRes)
    try expectEqual(beforeStatuses.count, 3, "should report all 3 GeoData files")
    try expect(beforeStatuses.allSatisfy { $0.source == "应用内置" }, "should fall back to bundled assets before custom install")

    // 1. Atomic install of 3 valid files
    let v1GeositeData = makeMockGeoData(size: 512 * 1024 + 100, includeMMDBMarker: false, fillByte: 0x21)
    let v1MetadbData = makeMockGeoData(size: 512 * 1024 + 200, includeMMDBMarker: true, fillByte: 0x22)
    let v1CountryData = makeMockGeoData(size: 64 * 1024 + 300, includeMMDBMarker: true, fillByte: 0x23)

    let v1Files: [String: URL] = [
        "geosite.dat": stage1.appendingPathComponent("geosite.dat"),
        "geoip.metadb": stage1.appendingPathComponent("geoip.metadb"),
        "country.mmdb": stage1.appendingPathComponent("country.mmdb")
    ]
    try writeFile(v1GeositeData, to: v1Files["geosite.dat"]!)
    try writeFile(v1MetadbData, to: v1Files["geoip.metadb"]!)
    try writeFile(v1CountryData, to: v1Files["country.mmdb"]!)

    let result1 = try YGRuleEngine.installValidatedGeoDataFiles(v1Files, into: destDir)
    try expectEqual(result1.files.map(\.name), ["geosite.dat", "geoip.metadb", "country.mmdb"], "installed file order")
    try expect(result1.files.allSatisfy { $0.source == "用户更新" }, "installed files source should be 用户更新")

    for (name, expectedData) in [("geosite.dat", v1GeositeData), ("geoip.metadb", v1MetadbData), ("country.mmdb", v1CountryData)] {
        let installedURL = destDir.appendingPathComponent(name)
        let actualData = try Data(contentsOf: installedURL)
        try expectEqual(actualData, expectedData, "installed content mismatch for \(name)")
        let perms = (try fm.attributesOfItem(atPath: installedURL.path)[.posixPermissions] as? NSNumber)?.intValue
        try expectEqual(perms, 0o644, "file permissions for \(name) should be 0644")
    }

    let afterStatuses = YGRuleEngine.currentGeoDataStatus(customDirectoryURL: destDir, bundleResourceURL: bundleRes)
    try expect(afterStatuses.allSatisfy { $0.source == "用户更新" }, "custom files should override bundled assets")

    // 2. Failed validation on 3rd file must leave all old files completely intact
    let v2GeositeData = makeMockGeoData(size: 512 * 1024 + 500, includeMMDBMarker: false, fillByte: 0x31)
    let v2MetadbData = makeMockGeoData(size: 512 * 1024 + 600, includeMMDBMarker: true, fillByte: 0x32)
    let badCountryData = makeMockGeoData(size: 64 * 1024 + 700, includeMMDBMarker: false, fillByte: 0x33)

    let badBatch: [String: URL] = [
        "geosite.dat": stageBad.appendingPathComponent("geosite.dat"),
        "geoip.metadb": stageBad.appendingPathComponent("geoip.metadb"),
        "country.mmdb": stageBad.appendingPathComponent("country.mmdb")
    ]
    try writeFile(v2GeositeData, to: badBatch["geosite.dat"]!)
    try writeFile(v2MetadbData, to: badBatch["geoip.metadb"]!)
    try writeFile(badCountryData, to: badBatch["country.mmdb"]!)

    try expectThrows("batch with invalid country.mmdb should fail") {
        _ = try YGRuleEngine.installValidatedGeoDataFiles(badBatch, into: destDir)
    }

    try expectEqual(try Data(contentsOf: destDir.appendingPathComponent("geosite.dat")), v1GeositeData, "old geosite.dat must remain untouched")
    try expectEqual(try Data(contentsOf: destDir.appendingPathComponent("geoip.metadb")), v1MetadbData, "old geoip.metadb must remain untouched")
    try expectEqual(try Data(contentsOf: destDir.appendingPathComponent("country.mmdb")), v1CountryData, "old country.mmdb must remain untouched")

    let leftoversAfterBad = try fm.contentsOfDirectory(atPath: destDir.path).filter { $0.hasSuffix(".tmp") }
    try expect(leftoversAfterBad.isEmpty, "no .tmp files should remain after validation failure")

    // 3. Mid-commit rename failure must roll back already-replaced earlier files
    let countryDirObstacle = destDir.appendingPathComponent("country.mmdb")
    try fm.removeItem(at: countryDirObstacle)
    try fm.createDirectory(at: countryDirObstacle, withIntermediateDirectories: true)
    try writeFile(Data("obstacle".utf8), to: countryDirObstacle.appendingPathComponent("keep"))

    let rollbackBatch: [String: URL] = [
        "geosite.dat": stageRollback.appendingPathComponent("geosite.dat"),
        "country.mmdb": stageRollback.appendingPathComponent("country.mmdb")
    ]
    try writeFile(makeMockGeoData(size: 512 * 1024 + 900, includeMMDBMarker: false, fillByte: 0x41), to: rollbackBatch["geosite.dat"]!)
    try writeFile(makeMockGeoData(size: 64 * 1024 + 900, includeMMDBMarker: true, fillByte: 0x42), to: rollbackBatch["country.mmdb"]!)

    try expectThrows("rename over non-empty directory should trigger rollback") {
        _ = try YGRuleEngine.installValidatedGeoDataFiles(rollbackBatch, into: destDir)
    }

    try expectEqual(try Data(contentsOf: destDir.appendingPathComponent("geosite.dat")), v1GeositeData, "geosite.dat must roll back to v1 when country.mmdb rename fails")
    let leftoversAfterRollback = try fm.contentsOfDirectory(atPath: destDir.path).filter { $0.hasSuffix(".tmp") }
    try expect(leftoversAfterRollback.isEmpty, "no .tmp files should remain after rollback")
}

private func testOnDemandSessionConfigAndOfflineDownload(tempRoot: URL) async throws {
    // 1. Verify official fixed GitHub Release URLs
    try expectEqual(
        YGRuleEngine.officialGeoDataURLs.map(\.url.absoluteString),
        [
            "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geosite.dat",
            "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geoip.metadb",
            "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/country.mmdb"
        ],
        "official release asset URLs must match MetaCubeX/meta-rules-dat"
    )

    // 2. Verify URLSessionConfiguration proxy & timeout settings
    let proxied = YGRuleEngine.makeGeoDataURLSessionConfiguration(proxyPort: 7890)
    try expectEqual(proxied.timeoutIntervalForRequest, 45, "request timeout should be 45s")
    try expectEqual(proxied.timeoutIntervalForResource, 45, "resource timeout should be 45s")
    let proxyDict = proxied.connectionProxyDictionary
    try expectEqual(proxyDict?["HTTPProxy"] as? String, "127.0.0.1", "HTTP proxy host")
    try expectEqual(proxyDict?["HTTPPort"] as? Int, 7890, "HTTP proxy port")
    try expectEqual(proxyDict?["HTTPSProxy"] as? String, "127.0.0.1", "HTTPS proxy host")
    try expectEqual(proxyDict?["HTTPSPort"] as? Int, 7890, "HTTPS proxy port")

    let direct = YGRuleEngine.makeGeoDataURLSessionConfiguration(proxyPort: nil)
    try expectEqual(direct.timeoutIntervalForRequest, 45, "direct request timeout should be 45s")
    try expect(direct.connectionProxyDictionary == nil, "direct config should not set proxy dictionary")

    // Invalid proxy port should fail immediately without network access
    try await expectAsyncThrows("invalid proxy port should fail") {
        _ = try await YGRuleEngine.updateGeoDataOnDemand(proxyPort: 70000)
    }

    // 3. Offline mock download -> validate -> atomic install flow
    let destDir = tempRoot.appendingPathComponent("downloadDest", isDirectory: true)
    let mockGeosite = makeMockGeoData(size: 512 * 1024 + 16, includeMMDBMarker: false, fillByte: 0x61)
    let mockMetadb = makeMockGeoData(size: 512 * 1024 + 32, includeMMDBMarker: true, fillByte: 0x62)
    let mockCountry = makeMockGeoData(size: 64 * 1024 + 48, includeMMDBMarker: true, fillByte: 0x63)

    let assets: [(name: String, url: URL)] = YGRuleEngine.officialGeoDataURLs
    MockGeoDataURLProtocol.store.reset(responses: [
        assets[0].url.absoluteString: (200, mockGeosite),
        assets[1].url.absoluteString: (200, mockMetadb),
        assets[2].url.absoluteString: (200, mockCountry)
    ])

    let mockConfig = YGRuleEngine.makeGeoDataURLSessionConfiguration(proxyPort: nil)
    mockConfig.protocolClasses = [MockGeoDataURLProtocol.self]

    let downloadResult = try await YGRuleEngine.downloadAndInstallGeoData(
        assets: assets,
        sessionConfiguration: mockConfig,
        destinationDir: destDir
    )
    try expectEqual(downloadResult.files.count, 3, "download should install 3 files")
    try expectEqual(try Data(contentsOf: destDir.appendingPathComponent("geosite.dat")), mockGeosite, "downloaded geosite.dat mismatch")
    try expectEqual(try Data(contentsOf: destDir.appendingPathComponent("geoip.metadb")), mockMetadb, "downloaded geoip.metadb mismatch")
    try expectEqual(try Data(contentsOf: destDir.appendingPathComponent("country.mmdb")), mockCountry, "downloaded country.mmdb mismatch")

    // HTTP 500 on one asset must fail without altering already-installed files
    MockGeoDataURLProtocol.store.setResponse((500, Data("internal error".utf8)), for: assets[2].url.absoluteString)
    try await expectAsyncThrows("HTTP 500 should fail update") {
        _ = try await YGRuleEngine.downloadAndInstallGeoData(
            assets: assets,
            sessionConfiguration: mockConfig,
            destinationDir: destDir
        )
    }
    try expectEqual(try Data(contentsOf: destDir.appendingPathComponent("country.mmdb")), mockCountry, "failed download must preserve previous country.mmdb")
}

private func testDiagnosticsSanitizeAndBuild() throws {
    let wgKey1 = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=" // 44 chars, single =
    let wgKey2 = "8f/2+aB3cD4eF5gH6iJ7kL8mN9oP0qR1sT2uV3wX4y==" // 44 chars, double ==
    let wgKey3 = "aB3cD4eF5gH6iJ7kL8mN9oP0qR1sT2uV3wX4yZ5+12=" // 43 chars, 42 base64 + '='
    let sampleUUID = "550e8400-e29b-41d4-a716-446655440000"
    let upperUUID = "A1B2C3D4-E5F6-7890-ABCD-EF1234567890"
    let secretPassword = "MySuperSecretPass!987"
    let secretToken = "ghp_ExampleSecretTokenValue123456"
    let secretPSK = "presharedSecretValueXYZ"
    let username = "winjay"

    let rawText = """
    PrivateKey = \(wgKey1)
    peer key=\(wgKey2)
    bare \(wgKey3)
    uuid: \(sampleUUID)
    device \(upperUUID)
    password: \(secretPassword)
    "password": "quoted secret with spaces"
    private-key: rawPrivateKeyValue
    pre-shared-key=\(secretPSK)
    secret: topSecretValue
    token: \(secretToken)
    Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload.sig
    file /Users/\(username)/Library/Application Support/YG VPN/config.yaml
    home=/Users/\(username)
    """

    let sanitized = YGDiagnosticsReport.sanitize(rawText)
    let forbiddenTokens = [
        wgKey1,
        wgKey2,
        wgKey3,
        sampleUUID,
        upperUUID,
        secretPassword,
        "quoted secret with spaces",
        "rawPrivateKeyValue",
        secretPSK,
        "topSecretValue",
        secretToken,
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
        "/Users/\(username)"
    ]
    for forbidden in forbiddenTokens {
        try expect(!sanitized.contains(forbidden), "sanitized output leaked secret: \(forbidden)\nOutput:\n\(sanitized)")
    }
    try expect(sanitized.contains("/Users/<user>/Library/Application Support/YG VPN/config.yaml"), "user path structure should be preserved with <user>")
    try expect(sanitized.contains("home=/Users/<user>"), "trailing /Users/<name> should be redacted")

    // Idempotency check
    let sanitizedTwice = YGDiagnosticsReport.sanitize(sanitized)
    try expectEqual(sanitizedTwice, sanitized, "sanitize must be idempotent")

    // Full diagnostics report build test
    let now = Date(timeIntervalSince1970: 1_796_415_000)
    let handshake = now.addingTimeInterval(-35)
    let geoModified = now.addingTimeInterval(-3600)

    let input = YGDiagnosticsInput(
        appVersion: "1.2.0 (42)",
        osVersion: "macOS 15.4",
        phaseDescription: "已连接",
        nodeDisplayName: "Japan 01 \(sampleUUID)",
        regionCode: "JP",
        mode: "rule",
        ruleSource: "自动分流",
        ruleCount: 186,
        mixedPort: 7890,
        httpPort: 8080,
        socksPort: 1080,
        systemProxyEnabled: false,
        tunEnabled: true,
        helperInstalled: true,
        exitIP: "172.237.6.124",
        latencyMS: 42,
        handshakeTime: handshake,
        geoDataFiles: [
            YGGeoDataFileStatus(name: "geosite.dat", sizeBytes: 4_359_441, modifiedAt: geoModified, source: "应用内置"),
            YGGeoDataFileStatus(name: "geoip.metadb", sizeBytes: 8_434_612, modifiedAt: geoModified, source: "用户更新"),
            YGGeoDataFileStatus(name: "country.mmdb", sizeBytes: 405_799, modifiedAt: geoModified, source: "应用内置")
        ],
        lastError: "WireGuard handshake failed for /Users/\(username)/Relay/key.pem private-key=\(wgKey1) password: \(secretPassword) uuid=\(upperUUID)"
    )

    let report = YGDiagnosticsReport.build(input, now: now)

    // Must redact every secret across all free-text fields
    for forbidden in [wgKey1, sampleUUID, upperUUID, secretPassword, "/Users/\(username)"] {
        try expect(!report.contains(forbidden), "report leaked secret: \(forbidden)\nReport:\n\(report)")
    }

    // Must preserve useful troubleshooting context
    let expectedSubstrings = [
        "=== YG VPN 诊断摘要（已脱敏）===",
        "1.2.0 (42)",
        "macOS 15.4",
        "已连接",
        "Japan 01",
        "(JP)",
        "172.237.6.124",
        "42 ms",
        "规则分流 (rule)",
        "自动分流（186 条）",
        "混合 7890",
        "HTTP 8080",
        "SOCKS5 1080",
        "系统代理: 关闭",
        "TUN 模式: 开启（后台服务：已安装）",
        "geosite.dat",
        "geoip.metadb",
        "country.mmdb",
        "用户更新",
        "应用内置",
        "/Users/<user>/Relay/key.pem"
    ]
    for expected in expectedSubstrings {
        try expect(report.contains(expected), "report missing expected troubleshooting info: \(expected)\nReport:\n\(report)")
    }

    // Idempotency of built report
    try expectEqual(YGDiagnosticsReport.sanitize(report), report, "built report must be completely sanitized and idempotent")

    // Verify "all" and "global" modes both format as "全局代理 (global)"
    for mode in ["all", "global"] {
        let modeInput = YGDiagnosticsInput(
            appVersion: "1.2.0",
            osVersion: "macOS 15.4",
            phaseDescription: "已连接",
            nodeDisplayName: "Japan 01",
            regionCode: "JP",
            mode: mode,
            ruleSource: "自动分流",
            ruleCount: 10,
            mixedPort: 7890,
            httpPort: nil,
            socksPort: nil,
            systemProxyEnabled: true,
            tunEnabled: false,
            helperInstalled: false,
            exitIP: nil,
            latencyMS: nil,
            handshakeTime: nil,
            geoDataFiles: [],
            lastError: nil
        )
        let modeReport = YGDiagnosticsReport.build(modeInput, now: now)
        try expect(modeReport.contains("分流模式: 全局代理 (global)"), "mode=\(mode) should format as 全局代理 (global)")
    }
}

// MARK: - Entry Point

@main
struct TestGeoDataDiagRunner {
    static func main() async {
        let fm = FileManager.default
        let tempRoot = fm.temporaryDirectory.appendingPathComponent("yg-test-geodata-diag-\(UUID().uuidString)", isDirectory: true)
        do {
            try fm.createDirectory(at: tempRoot, withIntermediateDirectories: true)
            defer { try? fm.removeItem(at: tempRoot) }

            try testValidateGeoDataFile(tempRoot: tempRoot)
            print("PASS testValidateGeoDataFile")

            try testInstallValidatedGeoDataFilesAndRollback(tempRoot: tempRoot)
            print("PASS testInstallValidatedGeoDataFilesAndRollback")

            try await testOnDemandSessionConfigAndOfflineDownload(tempRoot: tempRoot)
            print("PASS testOnDemandSessionConfigAndOfflineDownload")

            try testDiagnosticsSanitizeAndBuild()
            print("PASS testDiagnosticsSanitizeAndBuild")

            print("ALL TESTS PASSED (4/4)")
        } catch {
            fputs("FAIL: \(error)\n", stderr)
            exit(1)
        }
    }
}

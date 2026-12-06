import Darwin
import Foundation
import Security
import SystemConfiguration

// MARK: - Auth & Sync Wire Models

struct YGAuthUser: Codable, Equatable, Sendable {
    let id: String
    let username: String
    let email: String?
    let role: String?
    let isAdmin: Bool?
    let status: String?
    let maxDevices: Int?
    let expiresAt: String?
    let syncVersion: Int?

    enum CodingKeys: String, CodingKey {
        case id, username, email, role, isAdmin, status, maxDevices, expiresAt, syncVersion
    }

    init(
        id: String,
        username: String,
        email: String? = nil,
        role: String? = nil,
        isAdmin: Bool? = nil,
        status: String? = nil,
        maxDevices: Int? = nil,
        expiresAt: String? = nil,
        syncVersion: Int? = nil
    ) {
        self.id = id
        self.username = username
        self.email = email
        self.role = role
        self.isAdmin = isAdmin
        self.status = status
        self.maxDevices = maxDevices
        self.expiresAt = expiresAt
        self.syncVersion = syncVersion
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.id = try container.decodeFlexibleString(forKey: .id)
        self.username = try container.decode(String.self, forKey: .username)
        self.email = try container.decodeIfPresent(String.self, forKey: .email)
        self.role = try container.decodeIfPresent(String.self, forKey: .role)
        self.isAdmin = try container.decodeIfPresent(Bool.self, forKey: .isAdmin)
        self.status = try container.decodeIfPresent(String.self, forKey: .status)
        self.maxDevices = try container.decodeIfPresent(Int.self, forKey: .maxDevices)
        self.expiresAt = try container.decodeIfPresent(String.self, forKey: .expiresAt)
        self.syncVersion = try container.decodeIfPresent(Int.self, forKey: .syncVersion)
    }

    var isAdminUser: Bool {
        isAdmin == true || role?.lowercased() == "admin"
    }

    var roleDisplayName: String {
        if isAdminUser { return "管理员" }
        switch role?.lowercased() {
        case "vip", "pro": return "高级成员"
        default: return "成员"
        }
    }

    var effectiveMaxDevices: Int {
        max(1, maxDevices ?? 5)
    }
}

struct YGAuthDevice: Codable, Equatable, Identifiable, Sendable {
    let id: String
    let deviceName: String
    let osVersion: String?
    let tunnelIP: String?
    let lastSeenAt: String?
    let isCurrent: Bool?

    enum CodingKeys: String, CodingKey {
        case id, deviceName, osVersion, tunnelIP, lastSeenAt, isCurrent
    }

    init(
        id: String,
        deviceName: String,
        osVersion: String? = nil,
        tunnelIP: String? = nil,
        lastSeenAt: String? = nil,
        isCurrent: Bool? = nil
    ) {
        self.id = id
        self.deviceName = deviceName
        self.osVersion = osVersion
        self.tunnelIP = tunnelIP
        self.lastSeenAt = lastSeenAt
        self.isCurrent = isCurrent
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.id = try container.decodeFlexibleString(forKey: .id)
        self.deviceName = try container.decode(String.self, forKey: .deviceName)
        self.osVersion = try container.decodeIfPresent(String.self, forKey: .osVersion)
        self.tunnelIP = try container.decodeIfPresent(String.self, forKey: .tunnelIP)
        self.lastSeenAt = try container.decodeIfPresent(String.self, forKey: .lastSeenAt)
        self.isCurrent = try container.decodeIfPresent(Bool.self, forKey: .isCurrent)
    }
}

struct YGAuthLoginResponse: Codable, Equatable, Sendable {
    let accessToken: String
    let expiresIn: Int?
    let refreshToken: String
    let user: YGAuthUser
    let device: YGAuthDevice?
}

struct YGClientSyncResponse: Codable, Equatable, Sendable {
    let user: YGAuthUser
    let device: YGAuthDevice?
    let syncVersion: Int
    let syncedAt: String?
    let nodes: [YGCloudNodePayload]
    let devices: [YGAuthDevice]

    enum CodingKeys: String, CodingKey {
        case user, device, syncVersion, syncedAt, nodes, devices
    }

    init(
        user: YGAuthUser,
        device: YGAuthDevice? = nil,
        syncVersion: Int,
        syncedAt: String? = nil,
        nodes: [YGCloudNodePayload],
        devices: [YGAuthDevice]
    ) {
        self.user = user
        self.device = device
        self.syncVersion = syncVersion
        self.syncedAt = syncedAt
        self.nodes = nodes
        self.devices = devices
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.user = try container.decode(YGAuthUser.self, forKey: .user)
        self.device = try container.decodeIfPresent(YGAuthDevice.self, forKey: .device)
        self.syncVersion = try container.decodeIfPresent(Int.self, forKey: .syncVersion) ?? user.syncVersion ?? 0
        self.syncedAt = try container.decodeIfPresent(String.self, forKey: .syncedAt)
        self.nodes = try container.decodeIfPresent([YGCloudNodePayload].self, forKey: .nodes) ?? []
        self.devices = try container.decodeIfPresent([YGAuthDevice].self, forKey: .devices) ?? []
    }
}

struct YGAuthErrorDetail: Codable, Equatable, Sendable {
    let code: String
    let message: String
    let remainingAttempts: Int?
}

struct YGAuthErrorResponse: Codable, Equatable, Sendable {
    let error: YGAuthErrorDetail
}

struct YGAuthSession: Codable, Equatable, Sendable {
    var serverURL: String
    var accessToken: String
    var refreshToken: String
    var user: YGAuthUser
    var device: YGAuthDevice?
    var syncVersion: Int
    var lastSyncedAt: Date?
    var devices: [YGAuthDevice]
    var sessionExpired: Bool

    init(
        serverURL: String,
        accessToken: String,
        refreshToken: String,
        user: YGAuthUser,
        device: YGAuthDevice? = nil,
        syncVersion: Int = 0,
        lastSyncedAt: Date? = nil,
        devices: [YGAuthDevice] = [],
        sessionExpired: Bool = false
    ) {
        self.serverURL = serverURL
        self.accessToken = accessToken
        self.refreshToken = refreshToken
        self.user = user
        self.device = device
        self.syncVersion = syncVersion
        self.lastSyncedAt = lastSyncedAt
        self.devices = devices
        self.sessionExpired = sessionExpired
    }
}

enum YGAccountState: Equatable, Sendable {
    case signedOut
    case signedIn
    case expired
}

struct YGCloudNodeSummary: Identifiable, Equatable, Sendable {
    let id: String
    let name: String
    let regionCode: String?
    let status: String
    let protocols: [String]
    let isSelected: Bool
}

struct YGAccountUIState: Equatable, Sendable {
    var state: YGAccountState = .signedOut
    var username: String = ""
    var email: String = ""
    var role: String = "成员"
    var isAdmin: Bool = false
    var serverURL: String = YGAuthClient.defaultServerURL
    var serverHost: String = YGAuthClient.displayHost(for: YGAuthClient.defaultServerURL)
    var syncVersion: Int = 0
    var lastSyncedAt: Date? = nil
    var maxDevices: Int = 5
    var currentDeviceID: String? = nil
    var cloudNodes: [YGCloudNodeSummary] = []
    var devices: [YGAuthDevice] = []
    var isSyncing: Bool = false
    var errorMessage: String? = nil
    var autoSyncOnLaunch: Bool = true

    static var signedOut: YGAccountUIState {
        let saved = YGAuthClient.savedServerURL
        return YGAccountUIState(
            state: .signedOut,
            serverURL: saved,
            serverHost: YGAuthClient.displayHost(for: saved),
            autoSyncOnLaunch: YGAuthClient.autoSyncOnLaunch
        )
    }

    var isSignedIn: Bool { state == .signedIn }
    var isExpired: Bool { state == .expired }
    var hasSession: Bool { state != .signedOut }

    var avatarInitial: String {
        let trimmed = username.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let first = trimmed.first else { return "Y" }
        return String(first).uppercased()
    }
}

// MARK: - Auth Errors

enum YGAuthError: LocalizedError, Equatable, Sendable {
    case invalidServerURL
    case missingCredentials
    case invalidCredentials(remainingAttempts: Int?)
    case accountLocked(String?)
    case accountDisabled(String?)
    case accountExpired(String?)
    case deviceQuotaExceeded(String?)
    case adminAccountNotForVPN(String?)
    case sessionExpired
    case serverUnreachable
    case serverError(code: String?, message: String)
    case decodingError
    case keychainFailure(Int32)

    var isWarningStyle: Bool {
        switch self {
        case .serverUnreachable, .sessionExpired, .accountLocked, .deviceQuotaExceeded, .adminAccountNotForVPN:
            return true
        default:
            return false
        }
    }

    var isTerminalRevocation: Bool {
        switch self {
        case .accountDisabled, .accountExpired, .sessionExpired:
            return true
        default:
            return false
        }
    }

    var errorDescription: String? {
        switch self {
        case .invalidServerURL:
            return "服务器地址无效，请输入以 http:// 或 https:// 开头的完整地址。"
        case .missingCredentials:
            return "请输入邮箱或用户名与登录密码。"
        case .invalidCredentials(let remaining):
            if let remaining, remaining > 0 {
                return "账号或密码不正确（剩余 \(remaining) 次尝试机会）。"
            }
            return "账号或密码不正确，请核对后重试。"
        case .accountLocked(let message):
            return Self.nonEmpty(message) ?? "登录失败次数过多，账号已暂时锁定，请稍后再试。"
        case .accountDisabled(let message):
            return Self.nonEmpty(message) ?? "此账号已被管理员停用，请联系管理员。"
        case .accountExpired(let message):
            return Self.nonEmpty(message) ?? "此账号已过期，请联系管理员续期。"
        case .deviceQuotaExceeded(let message):
            return Self.nonEmpty(message) ?? "已达到该账号的设备数量上限，请先移除不常用设备后再试。"
        case .adminAccountNotForVPN(let message):
            return Self.nonEmpty(message) ?? "这是管理后台管理员账号，不能直接登录 VPN 客户端；请在管理后台「VPN 用户」中创建成员账号并分配节点。"
        case .sessionExpired:
            return "登录会话已过期或当前设备已被吊销，请重新登录。"
        case .serverUnreachable:
            return "无法连接认证服务器，请检查网络或切换服务器地址。"
        case .serverError(_, let message):
            return Self.nonEmpty(message) ?? "认证服务器返回异常，请稍后重试。"
        case .decodingError:
            return "服务器响应格式无法解析，请确认客户端与控制面版本匹配。"
        case .keychainFailure(let status):
            return "无法保存登录会话到钥匙串（\(status)）。"
        }
    }

    private static func nonEmpty(_ text: String?) -> String? {
        guard let text else { return nil }
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }
}

// MARK: - Device Identity

enum YGDeviceIdentity {
    private static let fingerprintDefaultsKey = "ygAuthDeviceFingerprint"
    private static let fingerprintAccount = "auth-device-fingerprint"

    static func hardwareModelIdentifier() -> String {
        var size: size_t = 0
        guard sysctlbyname("hw.model", nil, &size, nil, 0) == 0, size > 1 else {
            return "Mac"
        }
        var buffer = [CChar](repeating: 0, count: size)
        guard sysctlbyname("hw.model", &buffer, &size, nil, 0) == 0 else {
            return "Mac"
        }
        return String(cString: buffer)
    }

    static func friendlyModelName() -> String {
        let model = hardwareModelIdentifier()
        let lower = model.lowercased()
        if lower.hasPrefix("macbookpro") { return "MacBook Pro" }
        if lower.hasPrefix("macbookair") { return "MacBook Air" }
        if lower.hasPrefix("macmini") { return "Mac mini" }
        if lower.hasPrefix("macstudio") { return "Mac Studio" }
        if lower.hasPrefix("macpro") { return "Mac Pro" }
        if lower.hasPrefix("imac") { return "iMac" }
        // Modern Apple Silicon identifiers (e.g. Mac14,x / Mac15,x / Mac16,x)
        if lower.hasPrefix("mac") {
            let computer = computerName()
            if computer.localizedCaseInsensitiveContains("MacBook Pro") { return "MacBook Pro" }
            if computer.localizedCaseInsensitiveContains("MacBook Air") { return "MacBook Air" }
            if computer.localizedCaseInsensitiveContains("Mac mini") { return "Mac mini" }
            if computer.localizedCaseInsensitiveContains("Mac Studio") { return "Mac Studio" }
            if computer.localizedCaseInsensitiveContains("iMac") { return "iMac" }
            if computer.localizedCaseInsensitiveContains("Mac Pro") { return "Mac Pro" }
            return "Mac"
        }
        return model
    }

    static func computerName() -> String {
        if let cfName = SCDynamicStoreCopyComputerName(nil, nil) as String? {
            let trimmed = cfName.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty { return trimmed }
        }
        let host = ProcessInfo.processInfo.hostName
            .replacingOccurrences(of: ".local", with: "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        if !host.isEmpty { return host }
        return friendlyModelName()
    }

    static func displayDeviceName() -> String {
        let name = computerName()
        let model = friendlyModelName()
        if name.localizedCaseInsensitiveContains(model) || name.count >= 4 {
            return name
        }
        return "\(name) (\(model))"
    }

    static func osVersionString() -> String {
        let v = ProcessInfo.processInfo.operatingSystemVersion
        if v.patchVersion > 0 {
            return "macOS \(v.majorVersion).\(v.minorVersion).\(v.patchVersion)"
        }
        return "macOS \(v.majorVersion).\(v.minorVersion)"
    }

    static func stableFingerprint(service: String) -> String {
        if let saved = UserDefaults.standard.string(forKey: fingerprintDefaultsKey),
           !saved.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return saved
        }
        if let fromKeychain = loadFingerprintFromKeychain(service: service), !fromKeychain.isEmpty {
            UserDefaults.standard.set(fromKeychain, forKey: fingerprintDefaultsKey)
            return fromKeychain
        }
        let generated = "mac-\(UUID().uuidString.lowercased())"
        UserDefaults.standard.set(generated, forKey: fingerprintDefaultsKey)
        saveFingerprintToKeychain(generated, service: service)
        return generated
    }

    private static func loadFingerprintFromKeychain(service: String) -> String? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: fingerprintAccount,
            kSecUseDataProtectionKeychain as String: false,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess, let data = item as? Data else { return nil }
        return String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private static func saveFingerprintToKeychain(_ fingerprint: String, service: String) {
        guard let data = fingerprint.data(using: .utf8) else { return }
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: fingerprintAccount,
            kSecUseDataProtectionKeychain as String: false
        ]
        var item = query
        item[kSecValueData as String] = data
        item[kSecAttrLabel as String] = "YG VPN · 本机设备标识"
        let status = SecItemAdd(item as CFDictionary, nil)
        if status == errSecDuplicateItem {
            _ = SecItemUpdate(query as CFDictionary, [kSecValueData as String: data] as CFDictionary)
        }
    }
}

// MARK: - Auth Client

final class YGAuthClient: Sendable {
    static let defaultServerURL = "https://yg-vpn.juvymark1.workers.dev"
    static let serverURLDefaultsKey = "ygAuthServerURL"
    static let rememberedIdentifierDefaultsKey = "ygAuthRememberedIdentifier"
    static let rememberAccountDefaultsKey = "ygAuthRememberAccount"
    static let autoSyncDefaultsKey = "ygAuthAutoSyncOnLaunch"
    private static let sessionAccount = "auth-session"

    let service: String
    private let directSession: URLSession
    private let standardSession: URLSession

    init(service: String) {
        self.service = service

        let directConfig = URLSessionConfiguration.ephemeral
        directConfig.timeoutIntervalForRequest = 15
        directConfig.timeoutIntervalForResource = 25
        directConfig.waitsForConnectivity = false
        directConfig.connectionProxyDictionary = [:]
        self.directSession = URLSession(configuration: directConfig)

        let stdConfig = URLSessionConfiguration.ephemeral
        stdConfig.timeoutIntervalForRequest = 15
        stdConfig.timeoutIntervalForResource = 25
        stdConfig.waitsForConnectivity = false
        stdConfig.connectionProxyDictionary = [
            kCFNetworkProxiesExceptionsList as String: ["127.0.0.1", "localhost", "::1", "*.local"]
        ]
        self.standardSession = URLSession(configuration: stdConfig)
    }

    // MARK: - UserDefaults Preferences

    static var savedServerURL: String {
        get {
            let stored = UserDefaults.standard.string(forKey: serverURLDefaultsKey) ?? defaultServerURL
            return (try? normalizeServerURL(stored)) ?? defaultServerURL
        }
        set {
            if let normalized = try? normalizeServerURL(newValue) {
                UserDefaults.standard.set(normalized, forKey: serverURLDefaultsKey)
            }
        }
    }

    static var rememberedIdentifier: String {
        get { UserDefaults.standard.string(forKey: rememberedIdentifierDefaultsKey) ?? "" }
        set { UserDefaults.standard.set(newValue, forKey: rememberedIdentifierDefaultsKey) }
    }

    static var rememberAccount: Bool {
        get {
            if UserDefaults.standard.object(forKey: rememberAccountDefaultsKey) == nil {
                return true
            }
            return UserDefaults.standard.bool(forKey: rememberAccountDefaultsKey)
        }
        set { UserDefaults.standard.set(newValue, forKey: rememberAccountDefaultsKey) }
    }

    static var autoSyncOnLaunch: Bool {
        get {
            if UserDefaults.standard.object(forKey: autoSyncDefaultsKey) == nil {
                return true
            }
            return UserDefaults.standard.bool(forKey: autoSyncDefaultsKey)
        }
        set { UserDefaults.standard.set(newValue, forKey: autoSyncDefaultsKey) }
    }

    // MARK: - URL & Date Helpers

    static func normalizeServerURL(_ raw: String) throws -> String {
        var trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { throw YGAuthError.invalidServerURL }
        while trimmed.hasSuffix("/") {
            trimmed.removeLast()
        }
        guard let components = URLComponents(string: trimmed),
              let scheme = components.scheme?.lowercased(),
              scheme == "http" || scheme == "https",
              let host = components.host, !host.isEmpty else {
            throw YGAuthError.invalidServerURL
        }
        var normalized = components
        normalized.scheme = scheme
        guard let finalString = normalized.string else {
            throw YGAuthError.invalidServerURL
        }
        var result = finalString
        while result.hasSuffix("/") {
            result.removeLast()
        }
        return result
    }

    static func displayHost(for rawURL: String) -> String {
        let trimmed = rawURL.trimmingCharacters(in: .whitespacesAndNewlines)
        if let components = URLComponents(string: trimmed), let host = components.host, !host.isEmpty {
            if let port = components.port {
                let isDefault = (components.scheme?.lowercased() == "http" && port == 80)
                    || (components.scheme?.lowercased() == "https" && port == 443)
                return isDefault ? host : "\(host):\(port)"
            }
            return host
        }
        let stripped = trimmed
            .replacingOccurrences(of: "https://", with: "")
            .replacingOccurrences(of: "http://", with: "")
            .trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        return stripped.isEmpty ? "未设置" : stripped
    }

    static func parseISO8601(_ text: String?) -> Date? {
        guard let text else { return nil }
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }

        let withFrac = ISO8601DateFormatter()
        withFrac.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let date = withFrac.date(from: trimmed) {
            return date
        }
        let plain = ISO8601DateFormatter()
        plain.formatOptions = [.withInternetDateTime]
        return plain.date(from: trimmed)
    }

    static func relativeTimeText(from date: Date?, now: Date = Date()) -> String {
        guard let date else { return "尚未同步" }
        let delta = max(0, now.timeIntervalSince(date))
        if delta < 45 { return "刚刚" }
        if delta < 3600 {
            return "\(Int(delta / 60)) 分钟前"
        }
        if delta < 86_400 {
            return "\(Int(delta / 3600)) 小时前"
        }
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = .autoupdatingCurrent
        formatter.dateFormat = "MM-dd HH:mm"
        return formatter.string(from: date)
    }

    static func relativeTimeText(fromISO text: String?, now: Date = Date()) -> String {
        guard let date = parseISO8601(text) else { return "近期活跃" }
        return relativeTimeText(from: date, now: now)
    }

    // MARK: - Keychain Persistence (Dedicated account "auth-session")

    private func sessionKeychainQuery() -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: Self.sessionAccount,
            kSecUseDataProtectionKeychain as String: false
        ]
    }

    func loadSession() -> YGAuthSession? {
        var request = sessionKeychainQuery()
        request[kSecReturnData as String] = true
        request[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(request as CFDictionary, &item)
        guard status == errSecSuccess, let data = item as? Data else {
            return nil
        }
        return try? JSONDecoder().decode(YGAuthSession.self, from: data)
    }

    func saveSession(_ session: YGAuthSession) throws {
        let data = try JSONEncoder().encode(session)
        let query = sessionKeychainQuery()
        var item = query
        item[kSecValueData as String] = data
        item[kSecAttrLabel as String] = "YG VPN · 账号登录会话"

        var status = SecItemAdd(item as CFDictionary, nil)
        if status == errSecDuplicateItem {
            status = SecItemUpdate(query as CFDictionary, [kSecValueData as String: data] as CFDictionary)
        }
        guard status == errSecSuccess else {
            throw YGAuthError.keychainFailure(status)
        }
    }

    func clearSession() {
        let query = sessionKeychainQuery()
        _ = SecItemDelete(query as CFDictionary)
    }

    // MARK: - REST API Operations

    func login(
        serverURL: String,
        identifier: String,
        password: String,
        remember: Bool
    ) async throws -> YGAuthSession {
        let normalizedURL = try Self.normalizeServerURL(serverURL)
        let cleanIdentifier = identifier.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanIdentifier.isEmpty, !password.isEmpty else {
            throw YGAuthError.missingCredentials
        }

        Self.savedServerURL = normalizedURL
        Self.rememberAccount = remember
        Self.rememberedIdentifier = remember ? cleanIdentifier : ""

        struct LoginRequestBody: Encodable {
            let identifier: String
            let password: String
            let deviceName: String
            let deviceFingerprint: String
            let osVersion: String
            let clientType: String
        }

        let body = LoginRequestBody(
            identifier: cleanIdentifier,
            password: password,
            deviceName: YGDeviceIdentity.displayDeviceName(),
            deviceFingerprint: YGDeviceIdentity.stableFingerprint(service: service),
            osVersion: YGDeviceIdentity.osVersionString(),
            clientType: "macos"
        )

        let (data, status) = try await sendJSON(
            baseURL: normalizedURL,
            path: "/api/v1/auth/login",
            method: "POST",
            bearerToken: nil,
            body: body
        )
        guard (200...299).contains(status) else {
            throw Self.mapHTTPError(status: status, data: data)
        }
        let decoded: YGAuthLoginResponse
        do {
            decoded = try JSONDecoder().decode(YGAuthLoginResponse.self, from: data)
        } catch {
            throw YGAuthError.decodingError
        }

        let initialDevices = decoded.device.map { [$0] } ?? []
        let session = YGAuthSession(
            serverURL: normalizedURL,
            accessToken: decoded.accessToken,
            refreshToken: decoded.refreshToken,
            user: decoded.user,
            device: decoded.device,
            syncVersion: decoded.user.syncVersion ?? 0,
            lastSyncedAt: nil,
            devices: initialDevices,
            sessionExpired: false
        )
        try saveSession(session)
        return session
    }

    func sync(session: YGAuthSession) async throws -> (session: YGAuthSession, response: YGClientSyncResponse) {
        let (activeSession, data, status) = try await performAuthenticatedRequest(
            session: session,
            path: "/api/v1/client/sync",
            method: "GET"
        )
        guard (200...299).contains(status) else {
            throw mapAndPersistAuthError(status: status, data: data, session: activeSession)
        }
        let syncResponse: YGClientSyncResponse
        do {
            syncResponse = try JSONDecoder().decode(YGClientSyncResponse.self, from: data)
        } catch {
            throw YGAuthError.decodingError
        }

        var updated = activeSession
        updated.user = syncResponse.user
        if let device = syncResponse.device {
            updated.device = device
        }
        updated.syncVersion = syncResponse.syncVersion
        updated.lastSyncedAt = Self.parseISO8601(syncResponse.syncedAt) ?? Date()
        updated.devices = syncResponse.devices
        updated.sessionExpired = false
        try saveSession(updated)
        return (updated, syncResponse)
    }

    func revokeDevice(id: String, session: YGAuthSession) async throws -> YGAuthSession {
        let encodedID = id.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? id
        let (activeSession, data, status) = try await performAuthenticatedRequest(
            session: session,
            path: "/api/v1/client/devices/\(encodedID)",
            method: "DELETE"
        )
        guard (200...299).contains(status) else {
            throw mapAndPersistAuthError(status: status, data: data, session: activeSession)
        }
        var updated = activeSession
        updated.devices.removeAll { $0.id == id }
        updated.sessionExpired = false
        try saveSession(updated)
        return updated
    }

    func logout(session: YGAuthSession) async {
        if let normalizedURL = try? Self.normalizeServerURL(session.serverURL),
           !session.accessToken.isEmpty {
            _ = try? await sendRaw(
                baseURL: normalizedURL,
                path: "/api/v1/auth/logout",
                method: "POST",
                bearerToken: session.accessToken,
                bodyData: nil
            )
        }
        clearSession()
    }

    // MARK: - Authenticated Request with Single Refresh Retry

    private func performAuthenticatedRequest(
        session: YGAuthSession,
        path: String,
        method: String
    ) async throws -> (session: YGAuthSession, data: Data, status: Int) {
        let baseURL = try Self.normalizeServerURL(session.serverURL)
        let (firstData, firstStatus) = try await sendRaw(
            baseURL: baseURL,
            path: path,
            method: method,
            bearerToken: session.accessToken,
            bodyData: nil
        )
        if firstStatus != 401 {
            return (session, firstData, firstStatus)
        }

        // 401: try refresh once; surface terminal revocation errors while keeping transient errors untouched.
        let refreshed = try await refreshSession(session, baseURL: baseURL)
        let (retryData, retryStatus) = try await sendRaw(
            baseURL: baseURL,
            path: path,
            method: method,
            bearerToken: refreshed.accessToken,
            bodyData: nil
        )
        if retryStatus == 401 || retryStatus == 403 {
            throw mapAndPersistAuthError(status: retryStatus, data: retryData, session: refreshed)
        }
        return (refreshed, retryData, retryStatus)
    }

    private func markSessionExpired(_ session: YGAuthSession) {
        var expired = session
        expired.sessionExpired = true
        try? saveSession(expired)
    }

    private func mapAndPersistAuthError(status: Int, data: Data, session: YGAuthSession) -> YGAuthError {
        let mapped = Self.mapHTTPError(status: status, data: data)
        let resolved: YGAuthError = (status == 401 && !mapped.isTerminalRevocation) ? .sessionExpired : mapped
        if resolved.isTerminalRevocation {
            markSessionExpired(session)
        }
        return resolved
    }

    private func refreshSession(_ session: YGAuthSession, baseURL: String) async throws -> YGAuthSession {
        guard !session.refreshToken.isEmpty else {
            markSessionExpired(session)
            throw YGAuthError.sessionExpired
        }
        struct RefreshBody: Encodable {
            let refreshToken: String
        }
        let (data, status) = try await sendJSON(
            baseURL: baseURL,
            path: "/api/v1/auth/refresh",
            method: "POST",
            bearerToken: nil,
            body: RefreshBody(refreshToken: session.refreshToken)
        )
        if status == 401 || status == 403 {
            throw mapAndPersistAuthError(status: status, data: data, session: session)
        }
        guard (200...299).contains(status) else {
            throw Self.mapHTTPError(status: status, data: data)
        }
        let decoded: YGAuthLoginResponse
        do {
            decoded = try JSONDecoder().decode(YGAuthLoginResponse.self, from: data)
        } catch {
            throw YGAuthError.decodingError
        }
        var updated = session
        updated.accessToken = decoded.accessToken
        updated.refreshToken = decoded.refreshToken
        updated.user = decoded.user
        if let device = decoded.device {
            updated.device = device
        }
        updated.sessionExpired = false
        try saveSession(updated)
        return updated
    }

    // MARK: - Low-level HTTP Helpers

    private func session(for url: URL) -> URLSession {
        guard let host = url.host?.lowercased() else { return standardSession }
        if host == "127.0.0.1" || host == "localhost" || host == "::1" || host == "[::1]" || host.hasSuffix(".local") {
            return directSession
        }
        return standardSession
    }

    private func sendJSON<T: Encodable>(
        baseURL: String,
        path: String,
        method: String,
        bearerToken: String?,
        body: T
    ) async throws -> (Data, Int) {
        let encoded = try JSONEncoder().encode(body)
        return try await sendRaw(
            baseURL: baseURL,
            path: path,
            method: method,
            bearerToken: bearerToken,
            bodyData: encoded
        )
    }

    private func sendRaw(
        baseURL: String,
        path: String,
        method: String,
        bearerToken: String?,
        bodyData: Data?
    ) async throws -> (Data, Int) {
        guard let url = URL(string: baseURL + path) else {
            throw YGAuthError.invalidServerURL
        }
        var request = URLRequest(url: url)
        request.httpMethod = method
        request.timeoutInterval = 15
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        if let bearerToken, !bearerToken.isEmpty {
            request.setValue("Bearer \(bearerToken)", forHTTPHeaderField: "Authorization")
        }
        if let bodyData {
            request.setValue("application/json; charset=utf-8", forHTTPHeaderField: "Content-Type")
            request.httpBody = bodyData
        }

        do {
            let (data, response) = try await session(for: url).data(for: request)
            guard let http = response as? HTTPURLResponse else {
                throw YGAuthError.serverUnreachable
            }
            return (data, http.statusCode)
        } catch let authError as YGAuthError {
            throw authError
        } catch let urlError as URLError {
            switch urlError.code {
            case .cannotConnectToHost, .timedOut, .notConnectedToInternet, .cannotFindHost,
                 .networkConnectionLost, .dnsLookupFailed, .secureConnectionFailed,
                 .serverCertificateUntrusted, .serverCertificateHasBadDate, .serverCertificateHasUnknownRoot:
                throw YGAuthError.serverUnreachable
            default:
                throw YGAuthError.serverUnreachable
            }
        } catch {
            throw YGAuthError.serverUnreachable
        }
    }

    static func mapHTTPError(status: Int, data: Data) -> YGAuthError {
        if let decoded = try? JSONDecoder().decode(YGAuthErrorResponse.self, from: data) {
            let detail = decoded.error
            let code = detail.code.lowercased()
            switch code {
            case "invalid_credentials", "wrong_password", "invalid_password":
                return .invalidCredentials(remainingAttempts: detail.remainingAttempts)
            case "account_locked", "too_many_attempts", "rate_limited":
                return .accountLocked(detail.message)
            case "account_disabled", "user_disabled", "suspended":
                return .accountDisabled(detail.message)
            case "account_expired", "user_expired":
                return .accountExpired(detail.message)
            case "device_quota_exceeded", "max_devices_exceeded", "device_limit_reached":
                return .deviceQuotaExceeded(detail.message)
            case "admin_account_not_for_vpn":
                return .adminAccountNotForVPN(detail.message)
            case "token_expired", "invalid_token", "session_revoked", "device_revoked", "unauthorized":
                return .sessionExpired
            default:
                return .serverError(code: detail.code, message: detail.message)
            }
        }
        if status == 401 {
            return .sessionExpired
        }
        if status >= 500 {
            return .serverError(code: "http_\(status)", message: "认证服务暂时不可用（HTTP \(status)），请稍后重试。")
        }
        return .serverError(code: "http_\(status)", message: "请求失败（HTTP \(status)）。")
    }
}

// MARK: - Decoding Helper

private extension KeyedDecodingContainer {
    func decodeFlexibleString(forKey key: Key) throws -> String {
        if let stringVal = try? decode(String.self, forKey: key) {
            return stringVal
        }
        if let intVal = try? decode(Int64.self, forKey: key) {
            return String(intVal)
        }
        return try decode(String.self, forKey: key)
    }
}

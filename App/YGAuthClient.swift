import CFNetwork
import Darwin
import Foundation
import Security
import SystemConfiguration

// MARK: - Traffic & Auth Wire Models

struct YGTrafficTotals: Codable, Equatable, Sendable {
    let periodMonth: String
    let rxBytes: UInt64
    let txBytes: UInt64
    let totalBytes: UInt64

    enum CodingKeys: String, CodingKey {
        case periodMonth, rxBytes, txBytes, totalBytes
    }

    init(
        periodMonth: String,
        rxBytes: UInt64,
        txBytes: UInt64,
        totalBytes: UInt64? = nil
    ) {
        self.periodMonth = periodMonth
        self.rxBytes = rxBytes
        self.txBytes = txBytes
        self.totalBytes = totalBytes ?? Self.saturatingAdd(rxBytes, txBytes)
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.periodMonth = try container.decodeIfPresent(String.self, forKey: .periodMonth) ?? ""
        let rx = container.decodeFlexibleUInt64IfPresent(forKey: .rxBytes) ?? 0
        let tx = container.decodeFlexibleUInt64IfPresent(forKey: .txBytes) ?? 0
        self.rxBytes = rx
        self.txBytes = tx
        self.totalBytes = container.decodeFlexibleUInt64IfPresent(forKey: .totalBytes) ?? Self.saturatingAdd(rx, tx)
    }

    private static func saturatingAdd(_ lhs: UInt64, _ rhs: UInt64) -> UInt64 {
        let (sum, overflow) = lhs.addingReportingOverflow(rhs)
        return overflow ? UInt64.max : sum
    }
}

struct YGNodeTrafficSummary: Codable, Equatable, Sendable {
    static let defaultMonthlyQuotaBytes: UInt64 = 1_000_000_000_000

    let periodMonth: String
    let rxBytes: UInt64
    let txBytes: UInt64
    let totalBytes: UInt64
    let monthlyQuotaBytes: UInt64
    let usagePercent: Double
    let warningLevel: String

    enum CodingKeys: String, CodingKey {
        case periodMonth, rxBytes, txBytes, totalBytes, monthlyQuotaBytes, usagePercent, warningLevel
    }

    init(
        periodMonth: String,
        rxBytes: UInt64,
        txBytes: UInt64,
        totalBytes: UInt64? = nil,
        monthlyQuotaBytes: UInt64 = YGNodeTrafficSummary.defaultMonthlyQuotaBytes,
        usagePercent: Double? = nil,
        warningLevel: String? = nil
    ) {
        let resolvedTotal = totalBytes ?? Self.saturatingAdd(rxBytes, txBytes)
        let resolvedQuota = monthlyQuotaBytes > 0 ? monthlyQuotaBytes : Self.defaultMonthlyQuotaBytes
        let resolvedPercent = usagePercent ?? Self.computeUsagePercent(totalBytes: resolvedTotal, quotaBytes: resolvedQuota)
        let resolvedWarning = warningLevel?.trimmingCharacters(in: .whitespacesAndNewlines).nonEmpty
            ?? Self.computeWarningLevel(usagePercent: resolvedPercent)
        self.periodMonth = periodMonth
        self.rxBytes = rxBytes
        self.txBytes = txBytes
        self.totalBytes = resolvedTotal
        self.monthlyQuotaBytes = resolvedQuota
        self.usagePercent = resolvedPercent
        self.warningLevel = resolvedWarning
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.periodMonth = try container.decodeIfPresent(String.self, forKey: .periodMonth) ?? ""
        let rx = container.decodeFlexibleUInt64IfPresent(forKey: .rxBytes) ?? 0
        let tx = container.decodeFlexibleUInt64IfPresent(forKey: .txBytes) ?? 0
        let total = container.decodeFlexibleUInt64IfPresent(forKey: .totalBytes) ?? Self.saturatingAdd(rx, tx)
        let decodedQuota = container.decodeFlexibleUInt64IfPresent(forKey: .monthlyQuotaBytes)
        let quota = (decodedQuota ?? 0) > 0 ? decodedQuota! : Self.defaultMonthlyQuotaBytes
        let decodedPercent = container.decodeFlexibleDoubleIfPresent(forKey: .usagePercent)
        let percent = decodedPercent ?? Self.computeUsagePercent(totalBytes: total, quotaBytes: quota)
        let decodedLevel = try container.decodeIfPresent(String.self, forKey: .warningLevel)?
            .trimmingCharacters(in: .whitespacesAndNewlines)
        self.rxBytes = rx
        self.txBytes = tx
        self.totalBytes = total
        self.monthlyQuotaBytes = quota
        self.usagePercent = percent
        self.warningLevel = (decodedLevel?.isEmpty == false ? decodedLevel! : Self.computeWarningLevel(usagePercent: percent))
    }

    var isWarning: Bool {
        warningLevel.lowercased() == "warning"
    }

    var isExceeded: Bool {
        warningLevel.lowercased() == "exceeded"
    }

    var progressFraction: Double {
        min(1.0, max(0.0, usagePercent / 100.0))
    }

    static func computeUsagePercent(totalBytes: UInt64, quotaBytes: UInt64) -> Double {
        guard quotaBytes > 0 else { return 0 }
        return ((Double(totalBytes) / Double(quotaBytes)) * 1000.0).rounded() / 10.0
    }

    static func computeWarningLevel(usagePercent: Double) -> String {
        if usagePercent >= 100.0 { return "exceeded" }
        if usagePercent >= 80.0 { return "warning" }
        return "normal"
    }

    private static func saturatingAdd(_ lhs: UInt64, _ rhs: UInt64) -> UInt64 {
        let (sum, overflow) = lhs.addingReportingOverflow(rhs)
        return overflow ? UInt64.max : sum
    }
}

private extension String {
    var nonEmpty: String? {
        isEmpty ? nil : self
    }
}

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
    let avatarId: String?
    let monthlyTraffic: YGTrafficTotals?

    enum CodingKeys: String, CodingKey {
        case id, username, email, role, isAdmin, status, maxDevices, expiresAt, syncVersion, avatarId, monthlyTraffic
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
        syncVersion: Int? = nil,
        avatarId: String? = nil,
        monthlyTraffic: YGTrafficTotals? = nil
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
        self.avatarId = avatarId
        self.monthlyTraffic = monthlyTraffic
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
        self.avatarId = try container.decodeIfPresent(String.self, forKey: .avatarId)
        self.monthlyTraffic = try container.decodeIfPresent(YGTrafficTotals.self, forKey: .monthlyTraffic)
    }

    func withMonthlyTraffic(_ traffic: YGTrafficTotals?) -> YGAuthUser {
        YGAuthUser(
            id: id,
            username: username,
            email: email,
            role: role,
            isAdmin: isAdmin,
            status: status,
            maxDevices: maxDevices,
            expiresAt: expiresAt,
            syncVersion: syncVersion,
            avatarId: avatarId,
            monthlyTraffic: traffic
        )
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
    let monthlyTraffic: YGTrafficTotals?

    enum CodingKeys: String, CodingKey {
        case id, deviceName, osVersion, tunnelIP, lastSeenAt, isCurrent, monthlyTraffic
    }

    init(
        id: String,
        deviceName: String,
        osVersion: String? = nil,
        tunnelIP: String? = nil,
        lastSeenAt: String? = nil,
        isCurrent: Bool? = nil,
        monthlyTraffic: YGTrafficTotals? = nil
    ) {
        self.id = id
        self.deviceName = deviceName
        self.osVersion = osVersion
        self.tunnelIP = tunnelIP
        self.lastSeenAt = lastSeenAt
        self.isCurrent = isCurrent
        self.monthlyTraffic = monthlyTraffic
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.id = try container.decodeFlexibleString(forKey: .id)
        self.deviceName = try container.decode(String.self, forKey: .deviceName)
        self.osVersion = try container.decodeIfPresent(String.self, forKey: .osVersion)
        self.tunnelIP = try container.decodeIfPresent(String.self, forKey: .tunnelIP)
        self.lastSeenAt = try container.decodeIfPresent(String.self, forKey: .lastSeenAt)
        self.isCurrent = try container.decodeIfPresent(Bool.self, forKey: .isCurrent)
        self.monthlyTraffic = try container.decodeIfPresent(YGTrafficTotals.self, forKey: .monthlyTraffic)
    }
}

struct YGAuthLoginResponse: Codable, Equatable, Sendable {
    let accessToken: String
    let expiresIn: Int?
    let refreshToken: String
    let user: YGAuthUser
    let device: YGAuthDevice?
}

struct YGCloudSubscriptionPayload: Codable, Equatable, Identifiable, Sendable {
    let id: String
    let name: String
    let rawYaml: String
    let contentHash: String
    let proxyCount: Int
    let groupCount: Int
    let ruleCount: Int
    let uploadBytes: UInt64
    let downloadBytes: UInt64
    let totalBytes: UInt64
    let expireAt: String?
    let updatedAt: String?

    enum CodingKeys: String, CodingKey {
        case id, name, rawYaml, contentHash
        case proxyCount, groupCount, ruleCount
        case uploadBytes, downloadBytes, totalBytes
        case expireAt, updatedAt
    }

    init(
        id: String,
        name: String,
        rawYaml: String,
        contentHash: String = "",
        proxyCount: Int = 0,
        groupCount: Int = 0,
        ruleCount: Int = 0,
        uploadBytes: UInt64 = 0,
        downloadBytes: UInt64 = 0,
        totalBytes: UInt64 = 0,
        expireAt: String? = nil,
        updatedAt: String? = nil
    ) {
        self.id = id
        self.name = name
        self.rawYaml = rawYaml
        self.contentHash = contentHash
        self.proxyCount = proxyCount
        self.groupCount = groupCount
        self.ruleCount = ruleCount
        self.uploadBytes = uploadBytes
        self.downloadBytes = downloadBytes
        self.totalBytes = totalBytes
        self.expireAt = expireAt
        self.updatedAt = updatedAt
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.id = try container.decodeFlexibleString(forKey: .id)
        self.name = try container.decodeIfPresent(String.self, forKey: .name) ?? ""
        self.rawYaml = try container.decodeIfPresent(String.self, forKey: .rawYaml) ?? ""
        self.contentHash = try container.decodeIfPresent(String.self, forKey: .contentHash) ?? ""
        self.proxyCount = try container.decodeIfPresent(Int.self, forKey: .proxyCount) ?? 0
        self.groupCount = try container.decodeIfPresent(Int.self, forKey: .groupCount) ?? 0
        self.ruleCount = try container.decodeIfPresent(Int.self, forKey: .ruleCount) ?? 0
        self.uploadBytes = container.decodeFlexibleUInt64IfPresent(forKey: .uploadBytes) ?? 0
        self.downloadBytes = container.decodeFlexibleUInt64IfPresent(forKey: .downloadBytes) ?? 0
        self.totalBytes = container.decodeFlexibleUInt64IfPresent(forKey: .totalBytes) ?? 0
        self.expireAt = try container.decodeIfPresent(String.self, forKey: .expireAt)
        self.updatedAt = try container.decodeIfPresent(String.self, forKey: .updatedAt)
    }
}

struct YGAppReleasePayload: Codable, Equatable, Identifiable, Sendable {
    let id: String
    let platform: String
    let version: String
    let build: Int
    let downloadUrl: String
    let sha256: String
    let releaseNotes: String
    let forceUpdate: Bool
    let isActive: Bool
    let publishedAt: String?
    let updatedAt: String?

    enum CodingKeys: String, CodingKey {
        case id, platform, version, build, downloadUrl, sha256, releaseNotes, forceUpdate, isActive, publishedAt, updatedAt
    }

    init(
        id: String,
        platform: String = "macos",
        version: String,
        build: Int = 1,
        downloadUrl: String,
        sha256: String = "",
        releaseNotes: String = "",
        forceUpdate: Bool = false,
        isActive: Bool = true,
        publishedAt: String? = nil,
        updatedAt: String? = nil
    ) {
        self.id = id
        self.platform = platform
        self.version = version
        self.build = max(1, build)
        self.downloadUrl = downloadUrl
        self.sha256 = sha256
        self.releaseNotes = releaseNotes
        self.forceUpdate = forceUpdate
        self.isActive = isActive
        self.publishedAt = publishedAt
        self.updatedAt = updatedAt
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.id = try container.decodeFlexibleString(forKey: .id)
        self.platform = try container.decodeIfPresent(String.self, forKey: .platform) ?? "macos"
        self.version = try container.decode(String.self, forKey: .version)
        self.build = max(1, (try? container.decodeIfPresent(Int.self, forKey: .build)) ?? 1)
        self.downloadUrl = try container.decode(String.self, forKey: .downloadUrl)
        self.sha256 = try container.decodeIfPresent(String.self, forKey: .sha256) ?? ""
        self.releaseNotes = try container.decodeIfPresent(String.self, forKey: .releaseNotes) ?? ""
        self.forceUpdate = try container.decodeIfPresent(Bool.self, forKey: .forceUpdate) ?? false
        self.isActive = try container.decodeIfPresent(Bool.self, forKey: .isActive) ?? true
        self.publishedAt = try container.decodeIfPresent(String.self, forKey: .publishedAt)
        self.updatedAt = try container.decodeIfPresent(String.self, forKey: .updatedAt)
    }
}

struct YGClientSyncResponse: Codable, Equatable, Sendable {
    let user: YGAuthUser
    let device: YGAuthDevice?
    let syncVersion: Int
    let syncedAt: String?
    let periodMonth: String?
    let monthlyTraffic: YGTrafficTotals?
    let nodes: [YGCloudNodePayload]
    let devices: [YGAuthDevice]
    let subscriptions: [YGCloudSubscriptionPayload]
    let latestRelease: YGAppReleasePayload?

    enum CodingKeys: String, CodingKey {
        case user, device, syncVersion, syncedAt, periodMonth, monthlyTraffic, nodes, devices, subscriptions, latestRelease
    }

    init(
        user: YGAuthUser,
        device: YGAuthDevice? = nil,
        syncVersion: Int,
        syncedAt: String? = nil,
        periodMonth: String? = nil,
        monthlyTraffic: YGTrafficTotals? = nil,
        nodes: [YGCloudNodePayload],
        devices: [YGAuthDevice],
        subscriptions: [YGCloudSubscriptionPayload] = [],
        latestRelease: YGAppReleasePayload? = nil
    ) {
        self.user = user
        self.device = device
        self.syncVersion = syncVersion
        self.syncedAt = syncedAt
        self.periodMonth = periodMonth
        self.monthlyTraffic = monthlyTraffic
        self.nodes = nodes
        self.devices = devices
        self.subscriptions = subscriptions
        self.latestRelease = latestRelease
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.user = try container.decode(YGAuthUser.self, forKey: .user)
        self.device = try container.decodeIfPresent(YGAuthDevice.self, forKey: .device)
        self.syncVersion = try container.decodeIfPresent(Int.self, forKey: .syncVersion) ?? user.syncVersion ?? 0
        self.syncedAt = try container.decodeIfPresent(String.self, forKey: .syncedAt)
        self.periodMonth = try container.decodeIfPresent(String.self, forKey: .periodMonth)
        self.monthlyTraffic = try container.decodeIfPresent(YGTrafficTotals.self, forKey: .monthlyTraffic)
        self.nodes = try container.decodeIfPresent([YGCloudNodePayload].self, forKey: .nodes) ?? []
        self.devices = try container.decodeIfPresent([YGAuthDevice].self, forKey: .devices) ?? []
        self.subscriptions = try container.decodeIfPresent([YGCloudSubscriptionPayload].self, forKey: .subscriptions) ?? []
        self.latestRelease = try container.decodeIfPresent(YGAppReleasePayload.self, forKey: .latestRelease)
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
    var avatarId: String
    var monthlyTraffic: YGTrafficTotals?

    enum CodingKeys: String, CodingKey {
        case serverURL, accessToken, refreshToken, user, device, syncVersion, lastSyncedAt, devices, sessionExpired, avatarId, monthlyTraffic
    }

    init(
        serverURL: String,
        accessToken: String,
        refreshToken: String,
        user: YGAuthUser,
        device: YGAuthDevice? = nil,
        syncVersion: Int = 0,
        lastSyncedAt: Date? = nil,
        devices: [YGAuthDevice] = [],
        sessionExpired: Bool = false,
        avatarId: String? = nil,
        monthlyTraffic: YGTrafficTotals? = nil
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
        self.avatarId = avatarId ?? (user.avatarId ?? "")
        self.monthlyTraffic = monthlyTraffic ?? user.monthlyTraffic
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.serverURL = try container.decode(String.self, forKey: .serverURL)
        self.accessToken = try container.decode(String.self, forKey: .accessToken)
        self.refreshToken = try container.decode(String.self, forKey: .refreshToken)
        let decodedUser = try container.decode(YGAuthUser.self, forKey: .user)
        self.user = decodedUser
        self.device = try container.decodeIfPresent(YGAuthDevice.self, forKey: .device)
        self.syncVersion = try container.decodeIfPresent(Int.self, forKey: .syncVersion) ?? decodedUser.syncVersion ?? 0
        self.lastSyncedAt = try container.decodeIfPresent(Date.self, forKey: .lastSyncedAt)
        self.devices = try container.decodeIfPresent([YGAuthDevice].self, forKey: .devices) ?? []
        self.sessionExpired = try container.decodeIfPresent(Bool.self, forKey: .sessionExpired) ?? false
        self.avatarId = try container.decodeIfPresent(String.self, forKey: .avatarId) ?? decodedUser.avatarId ?? ""
        self.monthlyTraffic = try container.decodeIfPresent(YGTrafficTotals.self, forKey: .monthlyTraffic) ?? decodedUser.monthlyTraffic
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
    let monthlyQuotaBytes: UInt64?
    let monthlyTraffic: YGNodeTrafficSummary?

    init(
        id: String,
        name: String,
        regionCode: String?,
        status: String,
        protocols: [String],
        isSelected: Bool,
        monthlyQuotaBytes: UInt64? = nil,
        monthlyTraffic: YGNodeTrafficSummary? = nil
    ) {
        self.id = id
        self.name = name
        self.regionCode = regionCode
        self.status = status
        self.protocols = protocols
        self.isSelected = isSelected
        self.monthlyQuotaBytes = monthlyQuotaBytes
        self.monthlyTraffic = monthlyTraffic
    }
}

struct YGAccountUIState: Equatable, Sendable {
    var state: YGAccountState = .signedOut
    var username: String = ""
    var email: String = ""
    var role: String = "成员"
    var isAdmin: Bool = false
    var avatarId: String = ""
    var monthlyTraffic: YGTrafficTotals? = nil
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

// MARK: - Refresh Token Single-Flight Coordinator

/// Serializes concurrent refresh-token rotations so parallel 401 retries share a single
/// `/api/v1/auth/refresh` call and late callers presenting a rotated token reuse the newer session.
actor YGRefreshCoordinator {
    private var generation: UInt64 = 0
    private var inFlight: (generation: UInt64, token: String, task: Task<YGAuthSession, Error>)?
    private var lastRotatedFromToken: String?
    private var lastRotatedSession: YGAuthSession?

    func refresh(
        session: YGAuthSession,
        latestStoredSession: @Sendable () -> YGAuthSession?,
        performRefresh: @escaping @Sendable (YGAuthSession) async throws -> YGAuthSession
    ) async throws -> YGAuthSession {
        let startGen = generation
        while let active = inFlight {
            if active.generation == startGen, active.token == session.refreshToken {
                let value = try await active.task.value
                guard generation == startGen else { throw YGAuthError.sessionExpired }
                return value
            }
            _ = try? await active.task.value
        }
        guard generation == startGen else { throw YGAuthError.sessionExpired }

        if let newer = Self.newerSession(
            for: session,
            stored: latestStoredSession(),
            cachedFrom: lastRotatedFromToken,
            cachedSession: lastRotatedSession
        ) {
            return newer
        }

        let tokenBeingRefreshed = session.refreshToken
        let task = Task { try await performRefresh(session) }
        inFlight = (generation: startGen, token: tokenBeingRefreshed, task: task)
        defer {
            if inFlight?.generation == startGen, inFlight?.token == tokenBeingRefreshed {
                inFlight = nil
            }
        }

        let refreshed = try await task.value
        guard generation == startGen else { throw YGAuthError.sessionExpired }
        lastRotatedFromToken = tokenBeingRefreshed
        lastRotatedSession = refreshed
        return refreshed
    }

    func reset() {
        generation &+= 1
        inFlight?.task.cancel()
        inFlight = nil
        lastRotatedFromToken = nil
        lastRotatedSession = nil
    }

    private static func newerSession(
        for session: YGAuthSession,
        stored: YGAuthSession?,
        cachedFrom: String?,
        cachedSession: YGAuthSession?
    ) -> YGAuthSession? {
        if let stored,
           !stored.sessionExpired,
           !stored.refreshToken.isEmpty,
           stored.refreshToken != session.refreshToken,
           stored.user.id == session.user.id,
           stored.serverURL == session.serverURL {
            return stored
        }
        // Only fall back to in-memory cache if Keychain still holds an active session for the same account
        // (or if Keychain is unavailable in unit tests, where stored may be nil only when cachedSession matches
        // and was never cleared by reset()).
        if let stored,
           stored.sessionExpired || stored.user.id != session.user.id || stored.serverURL != session.serverURL {
            return nil
        }
        if let cachedFrom,
           cachedFrom == session.refreshToken,
           let cachedSession,
           !cachedSession.sessionExpired,
           !cachedSession.refreshToken.isEmpty,
           cachedSession.refreshToken != session.refreshToken,
           cachedSession.user.id == session.user.id,
           cachedSession.serverURL == session.serverURL {
            return cachedSession
        }
        return nil
    }
}

// MARK: - Auth Client

final class YGAuthClient: Sendable {
    static let defaultServerURL = "https://vpn.zelya.ai"
    static let legacyDefaultServerURL = "https://yg-vpn.juvymark1.workers.dev"
    static let serverURLDefaultsKey = "ygAuthServerURL"
    static let rememberedIdentifierDefaultsKey = "ygAuthRememberedIdentifier"
    static let rememberAccountDefaultsKey = "ygAuthRememberAccount"
    static let autoSyncDefaultsKey = "ygAuthAutoSyncOnLaunch"
    private static let sessionAccount = "auth-session"

    static let directRequestTimeout: TimeInterval = 8
    static let proxyRequestTimeout: TimeInterval = 5

    enum ControlPlaneTransport: Equatable, Sendable {
        case direct
        case systemProxy
    }

    enum ControlPlaneFallbackPolicy: Equatable, Sendable {
        /// Retries most transport errors (including timeouts and connection resets).
        /// Safe for idempotent reads (GET/HEAD/OPTIONS) and login/logout.
        case full
        /// Retries only pre-connect / DNS / TLS handshake errors where the request body
        /// could not have been delivered to the server. Required for non-idempotent writes.
        case preConnectOnly
        /// Like `preConnectOnly`, except a `.systemProxy` transport failure (including timeout,
        /// connection reset, or proxy gateway error) may fall back once to `.direct`.
        case preConnectWithProxyFallback
    }

    struct SessionStorage: Sendable {
        let load: @Sendable () -> YGAuthSession?
        let save: @Sendable (YGAuthSession) throws -> Void
        let clear: @Sendable () -> Void
    }

    struct ControlPlaneRequestAttempt: Equatable, Sendable {
        let baseURL: String
        let transport: ControlPlaneTransport
    }

    struct ControlPlaneDownloadAttempt: Equatable, Sendable {
        let url: URL
        let transport: ControlPlaneTransport
    }

    static func makeDirectSessionConfiguration(
        requestTimeout: TimeInterval = directRequestTimeout,
        resourceTimeout: TimeInterval = 12
    ) -> URLSessionConfiguration {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = requestTimeout
        config.timeoutIntervalForResource = resourceTimeout
        config.waitsForConnectivity = false
        // Empty proxy dictionary forces direct connections and bypasses any stale or broken system proxy.
        config.connectionProxyDictionary = [:]
        return config
    }

    static func makeSystemProxySessionConfiguration(
        requestTimeout: TimeInterval = proxyRequestTimeout,
        resourceTimeout: TimeInterval = 10
    ) -> URLSessionConfiguration {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = requestTimeout
        config.timeoutIntervalForResource = resourceTimeout
        config.waitsForConnectivity = false
        // Keep nil so macOS CFNetwork inherits active system HTTP/HTTPS/SOCKS proxy settings.
        config.connectionProxyDictionary = nil
        return config
    }

    private static let sharedDirectSession = URLSession(configuration: makeDirectSessionConfiguration())
    private static let sharedStandardSession = URLSession(configuration: makeSystemProxySessionConfiguration())

    /// Resets shared URLSession connection pools after node/proxy switches so stale half-open sockets are dropped.
    static func resetConnectionPools() {
        sharedDirectSession.reset {}
        sharedStandardSession.reset {}
    }

    let service: String
    private let directSession: URLSession
    private let standardSession: URLSession
    private let sessionStorage: SessionStorage?
    private let refreshCoordinator = YGRefreshCoordinator()

    init(
        service: String,
        directSession: URLSession = YGAuthClient.sharedDirectSession,
        standardSession: URLSession = YGAuthClient.sharedStandardSession,
        sessionStorage: SessionStorage? = nil
    ) {
        self.service = service
        self.directSession = directSession
        self.standardSession = standardSession
        self.sessionStorage = sessionStorage
    }

    // MARK: - UserDefaults Preferences

    static func resolvedSavedServerURL(in defaults: UserDefaults = .standard) -> String {
        let stored = defaults.string(forKey: serverURLDefaultsKey) ?? defaultServerURL
        guard let normalized = try? normalizeServerURL(stored) else {
            return defaultServerURL
        }
        if isLegacyDefaultServerURL(normalized) {
            defaults.set(defaultServerURL, forKey: serverURLDefaultsKey)
            return defaultServerURL
        }
        return normalized
    }

    @discardableResult
    static func saveServerURL(_ raw: String, in defaults: UserDefaults = .standard) -> String? {
        guard let canonical = try? canonicalServerURL(for: raw) else {
            return nil
        }
        defaults.set(canonical, forKey: serverURLDefaultsKey)
        return canonical
    }

    static var savedServerURL: String {
        get { resolvedSavedServerURL(in: .standard) }
        set {
            _ = saveServerURL(newValue, in: .standard)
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

    private static func matchesControlPlaneOrigin(_ raw: String, expectedHost: String) -> Bool {
        guard let normalized = try? normalizeServerURL(raw),
              let components = URLComponents(string: normalized),
              components.scheme?.lowercased() == "https",
              components.host?.lowercased() == expectedHost else {
            return false
        }
        if let port = components.port, port != 443 {
            return false
        }
        let path = components.path
        guard path.isEmpty || path == "/",
              components.query == nil,
              components.fragment == nil else {
            return false
        }
        return true
    }

    static func isPrimaryDefaultServerURL(_ raw: String) -> Bool {
        matchesControlPlaneOrigin(raw, expectedHost: "vpn.zelya.ai")
    }

    static func isLegacyDefaultServerURL(_ raw: String) -> Bool {
        matchesControlPlaneOrigin(raw, expectedHost: "yg-vpn.juvymark1.workers.dev")
    }

    static func migrateLegacyServerURL(_ raw: String) -> String {
        guard isLegacyDefaultServerURL(raw) else {
            return raw
        }
        return defaultServerURL
    }

    static func canonicalServerURL(for raw: String) throws -> String {
        let normalized = try normalizeServerURL(raw)
        return migrateLegacyServerURL(normalized)
    }

    @discardableResult
    static func migrateLegacyServerURLIfNeeded(_ session: inout YGAuthSession) -> Bool {
        let migrated = migrateLegacyServerURL(session.serverURL)
        guard migrated != session.serverURL else { return false }
        session.serverURL = migrated
        return true
    }

    static func alternateControlPlaneBaseURL(for raw: String) -> String? {
        if isPrimaryDefaultServerURL(raw) {
            return legacyDefaultServerURL
        }
        if isLegacyDefaultServerURL(raw) {
            return defaultServerURL
        }
        return nil
    }

    static func alternateControlPlaneURL(for url: URL) -> URL? {
        guard var components = URLComponents(url: url, resolvingAgainstBaseURL: false),
              components.scheme?.lowercased() == "https",
              let host = components.host?.lowercased() else {
            return nil
        }
        if let port = components.port, port != 443 {
            return nil
        }
        if host == "vpn.zelya.ai" {
            components.host = "yg-vpn.juvymark1.workers.dev"
            return components.url
        }
        if host == "yg-vpn.juvymark1.workers.dev" {
            components.host = "vpn.zelya.ai"
            return components.url
        }
        return nil
    }

    static func isLocalHost(_ host: String) -> Bool {
        let lower = host.lowercased()
        return lower == "127.0.0.1"
            || lower == "localhost"
            || lower == "::1"
            || lower == "[::1]"
            || lower.hasSuffix(".local")
    }

    static func hasActiveSystemProxy(settings: [AnyHashable: Any]? = nil) -> Bool {
        let resolvedSettings: [AnyHashable: Any]
        if let settings {
            resolvedSettings = settings
        } else if let unmanaged = CFNetworkCopySystemProxySettings(),
                  let dict = unmanaged.takeRetainedValue() as? [AnyHashable: Any] {
            resolvedSettings = dict
        } else {
            return false
        }

        func value(for key: CFString) -> Any? {
            if let direct = resolvedSettings[key as String] {
                return direct
            }
            return resolvedSettings[key]
        }

        func isEnabled(_ key: CFString) -> Bool {
            guard let raw = value(for: key) else { return false }
            if let boolVal = raw as? Bool { return boolVal }
            if let intVal = raw as? Int { return intVal != 0 }
            if let numVal = raw as? NSNumber { return numVal.intValue != 0 }
            return false
        }

        func hasNonEmptyString(_ key: CFString) -> Bool {
            guard let raw = value(for: key) as? String else { return false }
            return !raw.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        }

        if isEnabled(kCFNetworkProxiesHTTPEnable) && hasNonEmptyString(kCFNetworkProxiesHTTPProxy) {
            return true
        }
        if isEnabled(kCFNetworkProxiesHTTPSEnable) && hasNonEmptyString(kCFNetworkProxiesHTTPSProxy) {
            return true
        }
        if isEnabled(kCFNetworkProxiesSOCKSEnable) && hasNonEmptyString(kCFNetworkProxiesSOCKSProxy) {
            return true
        }
        if isEnabled(kCFNetworkProxiesProxyAutoConfigEnable)
            && (hasNonEmptyString(kCFNetworkProxiesProxyAutoConfigURLString)
                || hasNonEmptyString(kCFNetworkProxiesProxyAutoConfigJavaScript)) {
            return true
        }
        if isEnabled(kCFNetworkProxiesProxyAutoDiscoveryEnable) {
            return true
        }
        return false
    }

    private static let preferProxyLock = NSLock()
    private nonisolated(unsafe) static var _preferSystemProxyForPrimaryControlPlane = false

    static func setPreferSystemProxyForPrimaryControlPlane(_ enabled: Bool) {
        preferProxyLock.withLock { _preferSystemProxyForPrimaryControlPlane = enabled }
    }

    static var preferSystemProxyForPrimaryControlPlane: Bool {
        preferProxyLock.withLock { _preferSystemProxyForPrimaryControlPlane }
    }

    static func requestAttempts(
        for baseURL: String,
        includeSystemProxy: Bool = hasActiveSystemProxy(),
        preferSystemProxy: Bool = preferSystemProxyForPrimaryControlPlane
    ) throws -> [ControlPlaneRequestAttempt] {
        let normalized = try normalizeServerURL(baseURL)
        guard let components = URLComponents(string: normalized),
              let host = components.host, !host.isEmpty else {
            throw YGAuthError.invalidServerURL
        }
        if isLocalHost(host) {
            return [ControlPlaneRequestAttempt(baseURL: normalized, transport: .direct)]
        }
        var attempts: [ControlPlaneRequestAttempt] = []
        let proxyFirst = preferSystemProxy && includeSystemProxy && host.lowercased() == "vpn.zelya.ai"
        if proxyFirst {
            attempts.append(ControlPlaneRequestAttempt(baseURL: normalized, transport: .systemProxy))
            attempts.append(ControlPlaneRequestAttempt(baseURL: normalized, transport: .direct))
        } else {
            attempts.append(ControlPlaneRequestAttempt(baseURL: normalized, transport: .direct))
            if includeSystemProxy {
                attempts.append(ControlPlaneRequestAttempt(baseURL: normalized, transport: .systemProxy))
            }
        }
        if let alternate = alternateControlPlaneBaseURL(for: normalized) {
            if proxyFirst {
                attempts.append(ControlPlaneRequestAttempt(baseURL: alternate, transport: .systemProxy))
                attempts.append(ControlPlaneRequestAttempt(baseURL: alternate, transport: .direct))
            } else {
                attempts.append(ControlPlaneRequestAttempt(baseURL: alternate, transport: .direct))
                if includeSystemProxy {
                    attempts.append(ControlPlaneRequestAttempt(baseURL: alternate, transport: .systemProxy))
                }
            }
        }
        return attempts
    }

    static func downloadAttempts(
        for url: URL,
        includeSystemProxy: Bool = hasActiveSystemProxy(),
        preferSystemProxy: Bool = preferSystemProxyForPrimaryControlPlane
    ) -> [ControlPlaneDownloadAttempt] {
        if let host = url.host, isLocalHost(host) {
            return [ControlPlaneDownloadAttempt(url: url, transport: .direct)]
        }
        let proxyFirst = preferSystemProxy && includeSystemProxy && url.host?.lowercased() == "vpn.zelya.ai"
        var attempts: [ControlPlaneDownloadAttempt] = []
        if proxyFirst {
            attempts.append(ControlPlaneDownloadAttempt(url: url, transport: .systemProxy))
            attempts.append(ControlPlaneDownloadAttempt(url: url, transport: .direct))
        } else {
            attempts.append(ControlPlaneDownloadAttempt(url: url, transport: .direct))
            if includeSystemProxy {
                attempts.append(ControlPlaneDownloadAttempt(url: url, transport: .systemProxy))
            }
        }
        if let alternate = alternateControlPlaneURL(for: url) {
            if proxyFirst {
                attempts.append(ControlPlaneDownloadAttempt(url: alternate, transport: .systemProxy))
                attempts.append(ControlPlaneDownloadAttempt(url: alternate, transport: .direct))
            } else {
                attempts.append(ControlPlaneDownloadAttempt(url: alternate, transport: .direct))
                if includeSystemProxy {
                    attempts.append(ControlPlaneDownloadAttempt(url: alternate, transport: .systemProxy))
                }
            }
        }
        return attempts
    }

    static func defaultFallbackPolicy(forMethod method: String) -> ControlPlaneFallbackPolicy {
        switch method.trimmingCharacters(in: .whitespacesAndNewlines).uppercased() {
        case "GET", "HEAD", "OPTIONS":
            return .full
        default:
            return .preConnectOnly
        }
    }

    static func defaultFallbackPolicy(forMethod method: String, path: String) -> ControlPlaneFallbackPolicy {
        let normalizedMethod = method.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        if normalizedMethod == "POST", path == "/api/v1/auth/refresh" || path.hasPrefix("/api/v1/auth/refresh?") {
            return .preConnectWithProxyFallback
        }
        return defaultFallbackPolicy(forMethod: normalizedMethod)
    }

    static func shouldFallback(for error: URLError) -> Bool {
        shouldFallback(for: error, policy: .full, transport: .direct)
    }

    static func shouldFallback(
        for error: URLError,
        policy: ControlPlaneFallbackPolicy,
        transport: ControlPlaneTransport = .direct
    ) -> Bool {
        switch policy {
        case .full:
            switch error.code {
            case .cancelled, .userCancelledAuthentication, .badURL, .unsupportedURL:
                return false
            default:
                return true
            }
        case .preConnectWithProxyFallback:
            if transport == .systemProxy {
                return shouldFallback(for: error, policy: .full, transport: transport)
            }
            return shouldFallback(for: error, policy: .preConnectOnly, transport: transport)
        case .preConnectOnly:
            switch error.code {
            case .cannotFindHost,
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
                 .cannotLoadFromNetwork:
                return true
            default:
                return false
            }
        }
    }

    static func executeWithFallback<Response>(
        attempts: [ControlPlaneRequestAttempt],
        policy: ControlPlaneFallbackPolicy = .full,
        perform: (ControlPlaneRequestAttempt) async throws -> Response
    ) async throws -> Response {
        var lastError: Error?
        var skipRemainingSystemProxy = false
        for attempt in attempts {
            if Task.isCancelled {
                throw CancellationError()
            }
            if attempt.transport == .systemProxy && skipRemainingSystemProxy {
                continue
            }
            do {
                return try await perform(attempt)
            } catch is CancellationError {
                throw CancellationError()
            } catch let urlError as URLError {
                if urlError.code == .cancelled || Task.isCancelled {
                    throw CancellationError()
                }
                lastError = urlError
                if attempt.transport == .systemProxy {
                    // System proxy failed on this round (timeout/connection/gateway error); skip redundant proxy hops on alternate domains.
                    skipRemainingSystemProxy = true
                }
                if shouldFallback(for: urlError, policy: policy, transport: attempt.transport) {
                    continue
                }
                throw urlError
            } catch {
                throw error
            }
        }
        throw lastError ?? URLError(.cannotConnectToHost)
    }

    static func sendControlPlaneData(
        baseURL: String,
        path: String,
        method: String = "GET",
        bearerToken: String? = nil,
        bodyData: Data? = nil,
        cachePolicy: URLRequest.CachePolicy = .useProtocolCachePolicy,
        fallbackPolicy: ControlPlaneFallbackPolicy? = nil,
        includeSystemProxy: Bool = hasActiveSystemProxy(),
        preferSystemProxy: Bool = preferSystemProxyForPrimaryControlPlane,
        directSession: URLSession = sharedDirectSession,
        standardSession: URLSession = sharedStandardSession
    ) async throws -> (Data, HTTPURLResponse) {
        let attempts = try requestAttempts(
            for: baseURL,
            includeSystemProxy: includeSystemProxy,
            preferSystemProxy: preferSystemProxy
        )
        let resolvedPolicy = fallbackPolicy ?? defaultFallbackPolicy(forMethod: method, path: path)
        return try await executeWithFallback(attempts: attempts, policy: resolvedPolicy) { attempt in
            guard let url = URL(string: attempt.baseURL + path) else {
                throw YGAuthError.invalidServerURL
            }
            var request = URLRequest(url: url)
            request.httpMethod = method
            request.cachePolicy = cachePolicy
            request.timeoutInterval = attempt.transport == .direct ? directRequestTimeout : proxyRequestTimeout
            request.setValue("application/json", forHTTPHeaderField: "Accept")
            if let bearerToken, !bearerToken.isEmpty {
                request.setValue("Bearer \(bearerToken)", forHTTPHeaderField: "Authorization")
            }
            if let bodyData {
                request.setValue("application/json; charset=utf-8", forHTTPHeaderField: "Content-Type")
                request.httpBody = bodyData
            }

            let activeSession = attempt.transport == .direct ? directSession : standardSession
            let (data, response) = try await activeSession.data(for: request)
            guard let http = response as? HTTPURLResponse else {
                throw URLError(.badServerResponse)
            }
            if http.statusCode == 401 && decodeAuthErrorResponse(from: data) == nil {
                // Non-JSON / HTML 401 (Captive Portal or proxy auth error page) is not a real control-plane revocation;
                // treat as a bad gateway response so eligible fallback paths can retry without revoking the session.
                throw URLError(.badServerResponse)
            }
            return (data, http)
        }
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

    private final class CachedISO8601Parser: @unchecked Sendable {
        private let lock = NSLock()
        private let withFractional: ISO8601DateFormatter
        private let plain: ISO8601DateFormatter

        init() {
            let frac = ISO8601DateFormatter()
            frac.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
            self.withFractional = frac

            let base = ISO8601DateFormatter()
            base.formatOptions = [.withInternetDateTime]
            self.plain = base
        }

        func parse(_ text: String) -> Date? {
            lock.lock()
            defer { lock.unlock() }
            return withFractional.date(from: text) ?? plain.date(from: text)
        }
    }

    private static let iso8601Parser = CachedISO8601Parser()

    static func parseISO8601(_ text: String?) -> Date? {
        guard let text else { return nil }
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        return iso8601Parser.parse(trimmed)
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
        return relativeDateFormatter.string(from: date)
    }

    /// Configured once and only read afterwards; `DateFormatter.string(from:)` is thread-safe.
    private static let relativeDateFormatter: DateFormatter = {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = .autoupdatingCurrent
        formatter.dateFormat = "MM-dd HH:mm"
        return formatter
    }()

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
        if let sessionStorage {
            return sessionStorage.load()
        }
        var request = sessionKeychainQuery()
        request[kSecReturnData as String] = true
        request[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(request as CFDictionary, &item)
        guard status == errSecSuccess, let data = item as? Data else {
            return nil
        }
        guard var session = try? JSONDecoder().decode(YGAuthSession.self, from: data) else {
            return nil
        }
        if Self.migrateLegacyServerURLIfNeeded(&session) {
            try? saveSession(session)
        }
        return session
    }

    func saveSession(_ session: YGAuthSession) throws {
        if let sessionStorage {
            try sessionStorage.save(session)
            return
        }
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
        if let sessionStorage {
            sessionStorage.clear()
            return
        }
        let query = sessionKeychainQuery()
        _ = SecItemDelete(query as CFDictionary)
    }

    /// Persists an updated session only if the stored session is still present for the same account and server,
    /// preventing in-flight requests from resurrecting a logged-out or switched session in Keychain.
    private func saveSessionIfStillActive(_ updated: YGAuthSession, matching original: YGAuthSession) throws {
        guard let currentStored = loadSession(),
              currentStored.user.id == original.user.id,
              Self.migrateLegacyServerURL(currentStored.serverURL) == Self.migrateLegacyServerURL(original.serverURL) else {
            throw YGAuthError.sessionExpired
        }
        try saveSession(updated)
    }

    // MARK: - REST API Operations

    func login(
        serverURL: String,
        identifier: String,
        password: String,
        remember: Bool
    ) async throws -> YGAuthSession {
        let normalizedURL = try Self.canonicalServerURL(for: serverURL)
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
            body: body,
            fallbackPolicy: .full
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
        await refreshCoordinator.reset()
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
        let mergedMonthly = syncResponse.monthlyTraffic ?? syncResponse.user.monthlyTraffic
        updated.user = syncResponse.user.monthlyTraffic == nil && mergedMonthly != nil
            ? syncResponse.user.withMonthlyTraffic(mergedMonthly)
            : syncResponse.user
        updated.avatarId = syncResponse.user.avatarId ?? updated.avatarId
        updated.monthlyTraffic = mergedMonthly
        if let device = syncResponse.device {
            updated.device = device
        }
        updated.syncVersion = syncResponse.syncVersion
        updated.lastSyncedAt = Self.parseISO8601(syncResponse.syncedAt) ?? Date()
        updated.devices = syncResponse.devices
        updated.sessionExpired = false
        try saveSessionIfStillActive(updated, matching: session)
        return (updated, syncResponse)
    }

    func updateProfile(
        username: String?,
        avatarId: String?,
        session: YGAuthSession
    ) async throws -> YGAuthSession {
        struct UpdateProfileBody: Encodable {
            let username: String?
            let avatarId: String?

            enum CodingKeys: String, CodingKey {
                case username, avatarId
            }

            func encode(to encoder: Encoder) throws {
                var container = encoder.container(keyedBy: CodingKeys.self)
                if let username {
                    try container.encode(username, forKey: .username)
                }
                if let avatarId {
                    try container.encode(avatarId, forKey: .avatarId)
                }
            }
        }

        struct UpdateProfileResponse: Decodable {
            let user: YGAuthUser
        }

        let bodyData = try JSONEncoder().encode(UpdateProfileBody(username: username, avatarId: avatarId))
        let (activeSession, data, status) = try await performAuthenticatedRequest(
            session: session,
            path: "/api/v1/client/profile",
            method: "PATCH",
            bodyData: bodyData
        )
        guard (200...299).contains(status) else {
            throw mapAndPersistAuthError(status: status, data: data, session: activeSession)
        }
        let decoded: UpdateProfileResponse
        do {
            decoded = try JSONDecoder().decode(UpdateProfileResponse.self, from: data)
        } catch {
            throw YGAuthError.decodingError
        }

        var updated = activeSession
        let mergedTraffic = decoded.user.monthlyTraffic ?? updated.monthlyTraffic
        updated.user = decoded.user.monthlyTraffic == nil && mergedTraffic != nil
            ? decoded.user.withMonthlyTraffic(mergedTraffic)
            : decoded.user
        updated.avatarId = decoded.user.avatarId ?? avatarId ?? updated.avatarId
        updated.monthlyTraffic = mergedTraffic
        updated.sessionExpired = false
        try saveSessionIfStillActive(updated, matching: session)
        return updated
    }

    func changePassword(
        currentPassword: String,
        newPassword: String,
        session: YGAuthSession
    ) async throws -> (session: YGAuthSession, revokedOtherDevices: Int) {
        struct ChangePasswordBody: Encodable {
            let currentPassword: String
            let newPassword: String
        }

        struct ChangePasswordResponse: Decodable {
            let ok: Bool?
            let revokedOtherDevices: Int?
            let devices: [YGAuthDevice]?
        }

        let bodyData = try JSONEncoder().encode(
            ChangePasswordBody(currentPassword: currentPassword, newPassword: newPassword)
        )
        let (activeSession, data, status) = try await performAuthenticatedRequest(
            session: session,
            path: "/api/v1/client/password",
            method: "POST",
            bodyData: bodyData
        )
        guard (200...299).contains(status) else {
            let mapped = Self.mapHTTPError(status: status, data: data)
            if case .invalidCredentials = mapped {
                throw YGAuthError.serverError(code: "invalid_credentials", message: "当前密码不正确，请核对后重试。")
            }
            throw mapAndPersistAuthError(status: status, data: data, session: activeSession)
        }
        let decoded: ChangePasswordResponse
        do {
            decoded = try JSONDecoder().decode(ChangePasswordResponse.self, from: data)
        } catch {
            throw YGAuthError.decodingError
        }

        var updated = activeSession
        if let devices = decoded.devices {
            updated.devices = devices
        }
        updated.sessionExpired = false
        try saveSessionIfStillActive(updated, matching: session)
        return (updated, decoded.revokedOtherDevices ?? 0)
    }

    func reportTraffic(
        nodeId: String,
        rxDelta: UInt64,
        txDelta: UInt64,
        session: YGAuthSession
    ) async throws -> (session: YGAuthSession, userMonthly: YGTrafficTotals?, nodeMonthly: YGNodeTrafficSummary?) {
        struct ReportTrafficBody: Encodable {
            let nodeId: String
            let rxDelta: UInt64
            let txDelta: UInt64
        }

        struct ReportTrafficResponse: Decodable {
            let ok: Bool?
            let periodMonth: String?
            let userMonthly: YGTrafficTotals?
            let nodeMonthly: YGNodeTrafficSummary?
        }

        let bodyData = try JSONEncoder().encode(
            ReportTrafficBody(nodeId: nodeId, rxDelta: rxDelta, txDelta: txDelta)
        )
        let (activeSession, data, status) = try await performAuthenticatedRequest(
            session: session,
            path: "/api/v1/client/traffic",
            method: "POST",
            bodyData: bodyData
        )
        guard (200...299).contains(status) else {
            throw mapAndPersistAuthError(status: status, data: data, session: activeSession)
        }
        let decoded: ReportTrafficResponse
        do {
            decoded = try JSONDecoder().decode(ReportTrafficResponse.self, from: data)
        } catch {
            throw YGAuthError.decodingError
        }

        var updated = activeSession
        if let userMonthly = decoded.userMonthly {
            updated.monthlyTraffic = userMonthly
            updated.user = updated.user.withMonthlyTraffic(userMonthly)
        }
        updated.sessionExpired = false
        return (updated, decoded.userMonthly, decoded.nodeMonthly)
    }

    /// Best-effort synchronous traffic report used exclusively when the app is terminating.
    func reportTrafficSynchronouslyOnTerminate(
        nodeId: String,
        rxDelta: UInt64,
        txDelta: UInt64,
        session: YGAuthSession,
        timeout: TimeInterval = 1.2
    ) {
        guard !session.accessToken.isEmpty,
              let baseURL = try? Self.canonicalServerURL(for: session.serverURL),
              let url = URL(string: baseURL + "/api/v1/client/traffic") else {
            return
        }
        struct ReportTrafficBody: Encodable {
            let nodeId: String
            let rxDelta: UInt64
            let txDelta: UInt64
        }
        guard let bodyData = try? JSONEncoder().encode(
            ReportTrafficBody(nodeId: nodeId, rxDelta: rxDelta, txDelta: txDelta)
        ) else {
            return
        }

        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.timeoutInterval = max(0.5, timeout)
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.setValue("application/json; charset=utf-8", forHTTPHeaderField: "Content-Type")
        request.setValue("Bearer \(session.accessToken)", forHTTPHeaderField: "Authorization")
        request.httpBody = bodyData

        let semaphore = DispatchSemaphore(value: 0)
        // Prefer direct connection on terminate since VPN/system proxy is typically tearing down.
        let task = self.directSession.dataTask(with: request) { _, _, _ in
            semaphore.signal()
        }
        task.resume()
        if semaphore.wait(timeout: .now() + timeout) == .timedOut {
            task.cancel()
        }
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
        try saveSessionIfStillActive(updated, matching: session)
        return updated
    }

    func logout(session: YGAuthSession) async {
        if let normalizedURL = try? Self.canonicalServerURL(for: session.serverURL),
           !session.accessToken.isEmpty {
            _ = try? await sendRaw(
                baseURL: normalizedURL,
                path: "/api/v1/auth/logout",
                method: "POST",
                bearerToken: session.accessToken,
                bodyData: nil,
                fallbackPolicy: .full
            )
        }
        clearSession()
        await refreshCoordinator.reset()
    }

    // MARK: - Authenticated Request with Single Refresh Retry

    private func performAuthenticatedRequest(
        session: YGAuthSession,
        path: String,
        method: String,
        bodyData: Data? = nil
    ) async throws -> (session: YGAuthSession, data: Data, status: Int) {
        let baseURL = try Self.canonicalServerURL(for: session.serverURL)
        let (firstData, firstStatus) = try await sendRaw(
            baseURL: baseURL,
            path: path,
            method: method,
            bearerToken: session.accessToken,
            bodyData: bodyData
        )
        if firstStatus != 401 || Self.decodeAuthErrorResponse(from: firstData) == nil {
            return (session, firstData, firstStatus)
        }

        // Preserve business credential errors (e.g. wrong currentPassword on /client/password) without refreshing or expiring session.
        if case .invalidCredentials = Self.mapHTTPError(status: firstStatus, data: firstData) {
            return (session, firstData, firstStatus)
        }

        // 401: try refresh once; surface terminal revocation errors while keeping transient errors untouched.
        let refreshed = try await refreshSession(session, baseURL: baseURL)
        let (retryData, retryStatus) = try await sendRaw(
            baseURL: baseURL,
            path: path,
            method: method,
            bearerToken: refreshed.accessToken,
            bodyData: bodyData
        )
        if retryStatus == 401 || retryStatus == 403 {
            if case .invalidCredentials = Self.mapHTTPError(status: retryStatus, data: retryData) {
                return (refreshed, retryData, retryStatus)
            }
            throw mapAndPersistAuthError(status: retryStatus, data: retryData, session: refreshed)
        }
        return (refreshed, retryData, retryStatus)
    }

    private func markSessionExpired(_ session: YGAuthSession) {
        guard let stored = loadSession() else {
            // Session was already cleared (e.g. logout); never resurrect a stale session in Keychain.
            return
        }
        let sameAccount = stored.user.id == session.user.id && stored.serverURL == session.serverURL
        let sameTokens = stored.refreshToken == session.refreshToken && stored.accessToken == session.accessToken
        if !sameAccount || (!stored.sessionExpired && !sameTokens) {
            // Another concurrent refresh or fresh re-login already persisted a newer active session.
            return
        }
        var expired = session
        expired.sessionExpired = true
        try? saveSession(expired)
    }

    func mapAndPersistAuthError(status: Int, data: Data, session: YGAuthSession) -> YGAuthError {
        let hasValidControlPlaneError = Self.decodeAuthErrorResponse(from: data) != nil
        let mapped = Self.mapHTTPError(status: status, data: data)
        if case .invalidCredentials = mapped {
            return mapped
        }
        let resolved: YGAuthError = (status == 401 && hasValidControlPlaneError && !mapped.isTerminalRevocation)
            ? .sessionExpired
            : mapped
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
        return try await refreshCoordinator.refresh(
            session: session,
            latestStoredSession: { [self] in self.loadSession() },
            performRefresh: { [self] current in
                try await self.performRefreshRequest(current, baseURL: baseURL)
            }
        )
    }

    private func performRefreshRequest(_ session: YGAuthSession, baseURL: String) async throws -> YGAuthSession {
        struct RefreshBody: Encodable {
            let refreshToken: String
        }
        let (data, status) = try await sendJSON(
            baseURL: baseURL,
            path: "/api/v1/auth/refresh",
            method: "POST",
            bearerToken: nil,
            body: RefreshBody(refreshToken: session.refreshToken),
            fallbackPolicy: .preConnectWithProxyFallback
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
        let mergedMonthly = decoded.user.monthlyTraffic ?? updated.monthlyTraffic
        updated.user = decoded.user.monthlyTraffic == nil && mergedMonthly != nil
            ? decoded.user.withMonthlyTraffic(mergedMonthly)
            : decoded.user
        updated.avatarId = decoded.user.avatarId ?? updated.avatarId
        updated.monthlyTraffic = mergedMonthly
        if let device = decoded.device {
            updated.device = device
        }
        updated.sessionExpired = false
        try saveSessionIfStillActive(updated, matching: session)
        return updated
    }

    // MARK: - Low-level HTTP Helpers

    private func sendJSON<T: Encodable>(
        baseURL: String,
        path: String,
        method: String,
        bearerToken: String?,
        body: T,
        fallbackPolicy: ControlPlaneFallbackPolicy? = nil
    ) async throws -> (Data, Int) {
        let encoded = try JSONEncoder().encode(body)
        return try await sendRaw(
            baseURL: baseURL,
            path: path,
            method: method,
            bearerToken: bearerToken,
            bodyData: encoded,
            fallbackPolicy: fallbackPolicy
        )
    }

    private func sendRaw(
        baseURL: String,
        path: String,
        method: String,
        bearerToken: String?,
        bodyData: Data?,
        fallbackPolicy: ControlPlaneFallbackPolicy? = nil
    ) async throws -> (Data, Int) {
        do {
            let (data, http) = try await Self.sendControlPlaneData(
                baseURL: baseURL,
                path: path,
                method: method,
                bearerToken: bearerToken,
                bodyData: bodyData,
                fallbackPolicy: fallbackPolicy,
                directSession: directSession,
                standardSession: standardSession
            )
            return (data, http.statusCode)
        } catch let authError as YGAuthError {
            throw authError
        } catch {
            throw YGAuthError.serverUnreachable
        }
    }

    static func decodeAuthErrorResponse(from data: Data) -> YGAuthErrorResponse? {
        guard !data.isEmpty,
              let decoded = try? JSONDecoder().decode(YGAuthErrorResponse.self, from: data),
              !decoded.error.code.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            return nil
        }
        return decoded
    }

    static func mapHTTPError(status: Int, data: Data) -> YGAuthError {
        if let decoded = decodeAuthErrorResponse(from: data) {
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
            case "conflict", "username_taken", "duplicate_username":
                return .serverError(
                    code: detail.code,
                    message: localizedConflictOrServerMessage(code: code, rawMessage: detail.message, fallback: "该用户名已被占用，请更换后重试。")
                )
            case "bad_request":
                return .serverError(
                    code: detail.code,
                    message: localizedConflictOrServerMessage(code: code, rawMessage: detail.message, fallback: "提交的参数格式无效，请检查后重试。")
                )
            default:
                if status == 409 {
                    return .serverError(
                        code: detail.code,
                        message: localizedConflictOrServerMessage(code: "conflict", rawMessage: detail.message, fallback: "该用户名已被占用，请更换后重试。")
                    )
                }
                return .serverError(code: detail.code, message: detail.message)
            }
        }
        if status == 401 {
            // Non-JSON / HTML 401 (Captive Portal / proxy error page) must never be misclassified as terminal session revocation.
            return .serverError(
                code: "gateway_401",
                message: "认证网关返回异常（HTTP 401），请检查网络或代理设置后重试。"
            )
        }
        if status == 409 {
            return .serverError(code: "conflict", message: "该用户名已被占用或存在数据冲突，请修改后重试。")
        }
        if status >= 500 {
            return .serverError(code: "http_\(status)", message: "认证服务暂时不可用（HTTP \(status)），请稍后重试。")
        }
        return .serverError(code: "http_\(status)", message: "请求失败（HTTP \(status)）。")
    }

    private static func localizedConflictOrServerMessage(code: String, rawMessage: String, fallback: String) -> String {
        let trimmed = rawMessage.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return fallback }
        // Preserve Chinese messages directly from backend.
        if trimmed.unicodeScalars.contains(where: { (0x4E00...0x9FFF).contains($0.value) }) {
            return trimmed
        }
        let lower = trimmed.lowercased()
        if code == "conflict" || lower.contains("username") && (lower.contains("exist") || lower.contains("taken") || lower.contains("in use") || lower.contains("conflict")) {
            return "该用户名已被占用，请更换后重试。"
        }
        if lower.contains("avatar") {
            return "所选头像无效，请重新选择内置动物头像。"
        }
        if lower.contains("username") {
            return "用户名格式无效（仅支持字母、数字、下划线或连字符，长度 2–32 位）。"
        }
        if lower.contains("password") && (lower.contains("6") || lower.contains("short") || lower.contains("length")) {
            return "新密码至少需要 6 位字符。"
        }
        return trimmed
    }
}

// MARK: - Decoding Helper

extension KeyedDecodingContainer {
    func decodeFlexibleString(forKey key: Key) throws -> String {
        if let stringVal = try? decode(String.self, forKey: key) {
            return stringVal
        }
        if let intVal = try? decode(Int64.self, forKey: key) {
            return String(intVal)
        }
        return try decode(String.self, forKey: key)
    }

    func decodeFlexibleUInt64IfPresent(forKey key: Key) -> UInt64? {
        let uint64UpperBoundDouble: Double = 18446744073709551616.0 // 2^64
        if let val = try? decodeIfPresent(UInt64.self, forKey: key) {
            return val
        }
        if let intVal = try? decodeIfPresent(Int64.self, forKey: key) {
            return intVal >= 0 ? UInt64(intVal) : 0
        }
        if let doubleVal = try? decodeIfPresent(Double.self, forKey: key), doubleVal.isFinite {
            guard doubleVal >= 0 else { return 0 }
            let rounded = doubleVal.rounded()
            return rounded >= uint64UpperBoundDouble ? UInt64.max : UInt64(rounded)
        }
        if let strVal = try? decodeIfPresent(String.self, forKey: key) {
            let trimmed = strVal.trimmingCharacters(in: .whitespacesAndNewlines)
            if let parsed = UInt64(trimmed) {
                return parsed
            }
            if let parsedDouble = Double(trimmed), parsedDouble.isFinite, parsedDouble >= 0 {
                let rounded = parsedDouble.rounded()
                return rounded >= uint64UpperBoundDouble ? UInt64.max : UInt64(rounded)
            }
        }
        return nil
    }

    func decodeFlexibleDoubleIfPresent(forKey key: Key) -> Double? {
        if let doubleVal = try? decodeIfPresent(Double.self, forKey: key), doubleVal.isFinite {
            return doubleVal
        }
        if let intVal = try? decodeIfPresent(Int64.self, forKey: key) {
            return Double(intVal)
        }
        if let strVal = try? decodeIfPresent(String.self, forKey: key),
           let parsed = Double(strVal.trimmingCharacters(in: .whitespacesAndNewlines)),
           parsed.isFinite {
            return parsed
        }
        return nil
    }
}
